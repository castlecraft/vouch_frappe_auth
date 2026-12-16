import base64
import datetime
import gzip
import sys
from unittest.mock import MagicMock

import jwt
import pytest

# --- 1. Mock Frappe module before importing auth ---
frappe_mock = MagicMock()
frappe_mock.local = MagicMock()
frappe_mock.local.form_dict = {}

sys.modules["frappe"] = frappe_mock

# isort: off
from vouch_frappe_auth.auth import (  # noqa: E402
    extract_token,
    get_groups_from_payload,
    login_user,
    parse_groups,
    sync_mapped_roles,
    validate_vouch_jwt,
)

# isort: on


def _to_bool(val, default=False) -> bool:
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    return str(val).strip().lower() in ("1", "true", "yes", "on")


TEST_HMAC_SECRET = "super_secret_vouch_jwt_signing_key_32_bytes!!"


# --- 2. Pytest Fixtures ---
@pytest.fixture(autouse=True)
def reset_frappe_state():
    frappe_mock.reset_mock()
    frappe_mock.get_request_header.side_effect = None
    frappe_mock.get_request_header.return_value = None
    frappe_mock.db.exists.side_effect = None
    frappe_mock.db.exists.return_value = False
    frappe_mock.set_user.side_effect = None
    frappe_mock.new_doc.side_effect = None
    frappe_mock.get_hooks.side_effect = lambda name: []
    frappe_mock.get_attr.side_effect = None
    frappe_mock.request = None

    config_store = {}
    frappe_mock.conf = config_store
    frappe_mock.get_conf.return_value = config_store
    frappe_mock.local.form_dict = {}

    # Strict in-memory cache mock (default get_value to None, not a MagicMock)
    cache_store = {}
    cache_mock = MagicMock()
    cache_mock.get_value.side_effect = lambda k: cache_store.get(k, None)
    cache_mock.set_value.side_effect = lambda k, v, **kw: cache_store.update({k: v})
    cache_mock.delete_key.side_effect = lambda k: cache_store.pop(k, None)
    frappe_mock.cache.return_value = cache_mock

    frappe_mock.log_error.side_effect = lambda title="", message="": None
    yield


def set_frappe_config(conf_dict: dict):
    frappe_mock.conf.clear()
    frappe_mock.conf.update(conf_dict)
    frappe_mock.get_conf.return_value = frappe_mock.conf


# --- 3. Unit Tests: Utilities ---
@pytest.mark.parametrize(
    "input_val, expected",
    [
        (True, True),
        ("true", True),
        ("1", True),
        ("yes", True),
        (False, False),
        ("false", False),
        ("0", False),
        (None, False),
    ],
)
def test_to_bool(input_val, expected):
    assert _to_bool(input_val) == expected


@pytest.mark.parametrize(
    "header_name, prefix, incoming_header, expected_token",
    [
        ("Authorization", "Bearer", "Bearer my_jwt_token", "my_jwt_token"),
        ("Authorization", "Bearer", "bearer my_jwt_token", "my_jwt_token"),
        ("X-Vouch-Token", "", "raw_jwt_token", "raw_jwt_token"),
        ("Authorization", "Bearer", "Basic credentials", None),
        ("Authorization", "Bearer", "", None),
    ],
)
def test_extract_token_from_header(
    header_name, prefix, incoming_header, expected_token
):
    frappe_mock.get_request_header.return_value = incoming_header
    config = {"header_name": header_name, "header_prefix": prefix}
    assert extract_token(config) == expected_token


def test_extract_token_from_vouch_cookie_fallback():
    raw_jwt = "header.payload.signature"
    compressed_b64 = base64.urlsafe_b64encode(
        gzip.compress(raw_jwt.encode("utf-8"))
    ).decode("utf-8")

    def get_header(name, default=""):
        if name == "Cookie":
            return f"other_cookie=123; VouchCookie={compressed_b64}; session_id=xyz"
        return default

    frappe_mock.get_request_header.side_effect = get_header
    config = {"header_name": "X-Vouch-Token", "header_prefix": ""}
    assert extract_token(config) == raw_jwt


# --- 4. Functional Tests ---
def test_validate_vouch_jwt_disabled():
    set_frappe_config({"vouch_jwt_enabled": False})
    frappe_mock.get_request_header.return_value = "Bearer test-token"

    validate_vouch_jwt()
    frappe_mock.set_user.assert_not_called()


def test_validate_vouch_jwt_hs256_success():
    user_email = "dev@example.com"
    exp = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=30)
    token = jwt.encode(
        {"username": user_email, "exp": int(exp.timestamp())},
        TEST_HMAC_SECRET,
        algorithm="HS256",
    )

    set_frappe_config(
        {
            "vouch_jwt_enabled": True,
            "vouch_header_name": "X-Vouch-Token",
            "vouch_header_prefix": "",
            "vouch_jwt_secret": TEST_HMAC_SECRET,
            "vouch_jwt_algorithms": ["HS256"],
            "vouch_email_claim": "username",
            "vouch_cache_disabled": True,
            "vouch_enable_logging": True,
        }
    )
    frappe_mock.get_request_header.return_value = token
    frappe_mock.db.exists.return_value = True

    validate_vouch_jwt()

    frappe_mock.set_user.assert_called_once_with(user_email)


def test_validate_vouch_jwt_via_vouch_cookie():
    user_email = "cookie_user@example.com"
    exp = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=30)
    token = jwt.encode(
        {"username": user_email, "exp": int(exp.timestamp())},
        TEST_HMAC_SECRET,
        algorithm="HS256",
    )
    compressed_b64 = base64.urlsafe_b64encode(
        gzip.compress(token.encode("utf-8"))
    ).decode("utf-8")

    set_frappe_config(
        {
            "vouch_jwt_enabled": True,
            "vouch_header_name": "X-Vouch-Token",
            "vouch_header_prefix": "",
            "vouch_jwt_secret": TEST_HMAC_SECRET,
            "vouch_email_claim": "username",
            "vouch_cache_disabled": True,
            "vouch_enable_logging": True,
        }
    )

    def get_header(name, default=""):
        if name == "Cookie":
            return f"VouchCookie={compressed_b64}"
        return default

    frappe_mock.get_request_header.side_effect = get_header
    frappe_mock.db.exists.return_value = True

    validate_vouch_jwt()

    frappe_mock.set_user.assert_called_once_with(user_email)


def test_validate_vouch_jwt_auto_creates_user():
    user_email = "newbie@example.com"
    exp = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=30)
    token = jwt.encode(
        {
            "username": user_email,
            "given_name": "Alex",
            "family_name": "Doe",
            "exp": int(exp.timestamp()),
        },
        TEST_HMAC_SECRET,
        algorithm="HS256",
    )

    set_frappe_config(
        {
            "vouch_jwt_enabled": True,
            "vouch_header_name": "X-Vouch-Token",
            "vouch_header_prefix": "",
            "vouch_jwt_secret": TEST_HMAC_SECRET,
            "vouch_jwt_algorithms": ["HS256"],
            "vouch_email_claim": "username",
            "vouch_create_user": True,
            "vouch_cache_disabled": True,
            "vouch_enable_logging": True,
        }
    )
    frappe_mock.get_request_header.return_value = token

    # User does not exist, Role exists
    frappe_mock.db.exists.side_effect = lambda dt, val=None: (
        False if dt == "User" else True
    )

    fake_user_doc = MagicMock()
    frappe_mock.new_doc.return_value = fake_user_doc

    validate_vouch_jwt()

    fake_user_doc.insert.assert_called_once()
    frappe_mock.set_user.assert_called_once_with(user_email)


def _login_hooks(hooks: dict, user_exists: bool = False):
    """Registers `vouch_on_login` hooks (method path -> function)."""
    frappe_mock.get_hooks.side_effect = lambda name: (
        list(hooks) if name == "vouch_on_login" else []
    )
    frappe_mock.get_attr.side_effect = lambda path: hooks[path]
    frappe_mock.db.exists.side_effect = lambda dt, val=None: (
        user_exists if dt == "User" else True
    )
    frappe_mock.new_doc.return_value = MagicMock()


HOOK_CONFIG = {"create_user": True, "enable_logging": True, "default_roles": []}


def test_login_hooks_get_user_info_for_new_user():
    hook = MagicMock()
    _login_hooks({"my_app.link_employee": hook})
    payload = {"email": "new@example.com", "CustomClaims": {"SAPuserID": "30004320"}}

    login_user("new@example.com", HOOK_CONFIG, payload)

    hook.assert_called_once_with(
        user="new@example.com", user_info=payload, is_new_user=True
    )
    frappe_mock.set_user.assert_called_once_with("new@example.com")


def test_login_hooks_also_run_for_existing_user():
    hook = MagicMock()
    _login_hooks({"my_app.link_employee": hook}, user_exists=True)

    login_user("old@example.com", HOOK_CONFIG, {"SAPuserID": "30004320"})

    hook.assert_called_once_with(
        user="old@example.com", user_info={"SAPuserID": "30004320"}, is_new_user=False
    )
    frappe_mock.new_doc.assert_not_called()
    frappe_mock.set_user.assert_called_once_with("old@example.com")


def test_failing_login_hook_does_not_block_login():
    failing, after = MagicMock(side_effect=Exception("no employee")), MagicMock()
    _login_hooks({"app.failing": failing, "app.after": after})

    login_user("new@example.com", HOOK_CONFIG, {})

    frappe_mock.db.rollback.assert_called_once()
    frappe_mock.log_error.assert_called_once()
    after.assert_called_once_with(
        user="new@example.com", user_info={}, is_new_user=True
    )
    frappe_mock.set_user.assert_called_once_with("new@example.com")


def test_concurrent_login_hook_failure_is_not_logged():
    class TimestampMismatchError(Exception):
        pass

    _login_hooks({"app.racing": MagicMock(side_effect=TimestampMismatchError())})

    login_user("new@example.com", HOOK_CONFIG, {})

    frappe_mock.db.rollback.assert_called_once()
    frappe_mock.log_error.assert_not_called()
    frappe_mock.set_user.assert_called_once_with("new@example.com")


def test_no_login_hooks_when_user_is_not_created():
    hook = MagicMock()
    _login_hooks({"my_app.link_employee": hook})

    login_user("new@example.com", {**HOOK_CONFIG, "create_user": False}, {})

    hook.assert_not_called()
    frappe_mock.set_user.assert_not_called()


def test_validate_vouch_jwt_expired_token():
    expired = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)
    token = jwt.encode(
        {"username": "expired@example.com", "exp": int(expired.timestamp())},
        TEST_HMAC_SECRET,
        algorithm="HS256",
    )

    set_frappe_config(
        {
            "vouch_jwt_enabled": True,
            "vouch_header_name": "Authorization",
            "vouch_header_prefix": "Bearer",
            "vouch_jwt_secret": TEST_HMAC_SECRET,
            "vouch_cache_disabled": True,
            "vouch_enable_logging": False,
        }
    )
    frappe_mock.get_request_header.return_value = f"Bearer {token}"

    validate_vouch_jwt()
    frappe_mock.set_user.assert_not_called()


def test_validate_vouch_jwt_invalid_signature():
    # Token signed with a different key
    bad_secret = "completely_wrong_secret_key_that_does_not_match!"
    user_email = "attacker@example.com"
    exp = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=30)
    token = jwt.encode(
        {"username": user_email, "exp": int(exp.timestamp())},
        bad_secret,
        algorithm="HS256",
    )

    set_frappe_config(
        {
            "vouch_jwt_enabled": True,
            "vouch_header_name": "Authorization",
            "vouch_header_prefix": "Bearer",
            "vouch_jwt_secret": TEST_HMAC_SECRET,
            "vouch_jwt_algorithms": ["HS256"],
            "vouch_email_claim": "username",
            "vouch_cache_disabled": True,
            "vouch_enable_logging": False,
        }
    )
    frappe_mock.get_request_header.return_value = f"Bearer {token}"

    validate_vouch_jwt()
    frappe_mock.set_user.assert_not_called()


def test_preserves_form_dict_after_set_user():
    token = jwt.encode(
        {
            "username": "test@example.com",
            "exp": int(
                (
                    datetime.datetime.now(datetime.timezone.utc)
                    + datetime.timedelta(hours=1)
                ).timestamp()
            ),
        },
        TEST_HMAC_SECRET,
        algorithm="HS256",
    )

    set_frappe_config(
        {
            "vouch_jwt_enabled": True,
            "vouch_header_name": "Authorization",
            "vouch_header_prefix": "Bearer",
            "vouch_jwt_secret": TEST_HMAC_SECRET,
            "vouch_email_claim": "username",
            "vouch_cache_disabled": True,
            "vouch_enable_logging": False,
        }
    )
    frappe_mock.get_request_header.return_value = f"Bearer {token}"
    frappe_mock.db.exists.return_value = True

    frappe_mock.local.form_dict = {"cmd": "ping", "data": "123"}

    def reset_form_dict(user):
        frappe_mock.local.form_dict = {}

    frappe_mock.set_user.side_effect = reset_form_dict

    validate_vouch_jwt()

    assert frappe_mock.local.form_dict == {"cmd": "ping", "data": "123"}


def test_forward_auth_header_mode():
    set_frappe_config(
        {
            "vouch_jwt_enabled": True,
            "forward_auth_mode": "header",
            "forward_auth_user_headers": ["X-Forwarded-User", "X-Auth-Request-Email"],
            "vouch_cache_disabled": True,
        }
    )
    frappe_mock.get_request_header.side_effect = lambda h: (
        "forward_user@example.org" if h == "X-Forwarded-User" else None
    )
    frappe_mock.db.exists.return_value = True

    validate_vouch_jwt()
    frappe_mock.set_user.assert_called_once_with("forward_user@example.org")


def test_forward_auth_trusted_proxies_rejects_untrusted_ip():
    set_frappe_config(
        {
            "vouch_jwt_enabled": True,
            "forward_auth_mode": "header",
            "forward_auth_user_headers": ["X-Forwarded-User"],
            "forward_auth_trusted_proxies": ["10.0.0.1"],
        }
    )
    mock_req = MagicMock()
    mock_req.remote_addr = "192.168.1.50"
    frappe_mock.request = mock_req
    frappe_mock.get_request_header.return_value = "spoofed_user@example.org"

    validate_vouch_jwt()
    frappe_mock.set_user.assert_not_called()


def test_forward_auth_trusted_proxies_allows_trusted_ip():
    set_frappe_config(
        {
            "vouch_jwt_enabled": True,
            "forward_auth_mode": "header",
            "forward_auth_user_headers": ["X-Forwarded-User"],
            "forward_auth_trusted_proxies": ["10.0.0.0/24"],
        }
    )
    mock_req = MagicMock()
    mock_req.remote_addr = "10.0.0.5"
    frappe_mock.request = mock_req
    frappe_mock.get_request_header.return_value = "trusted_user@example.org"
    frappe_mock.db.exists.return_value = True

    validate_vouch_jwt()
    frappe_mock.set_user.assert_called_once_with("trusted_user@example.org")


# --- vouch_role_map / sync_vouch_roles ---
@pytest.mark.parametrize(
    "value, expected",
    [
        (None, None),
        ("", []),
        ('["faculty", "staff"]', ["faculty", "staff"]),
        ("faculty, staff", ["faculty", "staff"]),
        (["faculty"], ["faculty"]),
    ],
)
def test_parse_groups(value, expected):
    assert parse_groups(value) == expected


def test_get_groups_from_other_claim_ignores_case():
    payload = {"CustomClaims": {"employeetype": "fac"}}
    assert get_groups_from_payload(payload, "employeeType") == ["fac"]
    assert get_groups_from_payload(payload, "groups") is None


def test_get_groups_from_vouch_custom_claims():
    assert get_groups_from_payload({"CustomClaims": {"groups": ["students"]}}) == [
        "students"
    ]
    assert get_groups_from_payload({"groups": ["faculty"]}) == ["faculty"]
    assert get_groups_from_payload({"email": "a@x.org"}) is None


def _user_with_roles(*roles):
    rows = [MagicMock(role=r) for r in roles]
    user = MagicMock()
    user.get.side_effect = lambda key: rows if key == "roles" else None
    user.append_roles.side_effect = lambda *new: rows.extend(
        MagicMock(role=r) for r in new
    )
    user.set.side_effect = lambda key, value: rows.__setitem__(slice(None), value)
    frappe_mock.get_doc.return_value = user
    frappe_mock.get_roles.return_value = list(roles)
    return user, rows


ROLE_MAP = {"faculty": ["Instructor"], "students": ["Student"]}


def test_sync_mapped_roles_adds_and_removes():
    user, rows = _user_with_roles("Instructor", "System Manager")
    frappe_mock.db.exists.return_value = True

    sync_mapped_roles("s@x.org", ["students"], ROLE_MAP)

    # Student added, Instructor (mapped, group gone) removed, System Manager kept
    assert {r.role for r in rows} == {"Student", "System Manager"}
    user.save.assert_called_once()


def test_sync_mapped_roles_no_change_no_save():
    user, _ = _user_with_roles("Student")
    sync_mapped_roles("s@x.org", ["students"], ROLE_MAP)
    user.save.assert_not_called()


def test_sync_mapped_roles_skips_role_that_does_not_exist():
    user, _ = _user_with_roles()
    frappe_mock.db.exists.return_value = False
    sync_mapped_roles("s@x.org", ["students"], ROLE_MAP)
    user.save.assert_not_called()


def _header_login(sync_roles):
    frappe_mock.conf.update(
        {
            "vouch_jwt_enabled": 1,
            "forward_auth_mode": "header",
            "vouch_role_map": ROLE_MAP,
            "sync_vouch_roles": sync_roles,
        }
    )
    headers = {"X-Forwarded-User": "s@x.org", "X-Forwarded-Groups": '["students"]'}
    frappe_mock.get_request_header.side_effect = lambda name: headers.get(name)
    frappe_mock.db.exists.return_value = True
    return _user_with_roles()


def test_login_maps_from_configured_header():
    frappe_mock.conf.update(
        {
            "vouch_jwt_enabled": 1,
            "forward_auth_mode": "header",
            "vouch_role_map": {"fac": ["Instructor"]},
            "sync_vouch_roles": 1,
            "vouch_role_header": "X-Vouch-IdP-empType",
        }
    )
    headers = {"X-Forwarded-User": "f@x.org", "X-Vouch-IdP-empType": "fac"}
    frappe_mock.get_request_header.side_effect = lambda name: headers.get(name)
    frappe_mock.db.exists.return_value = True
    user, rows = _user_with_roles()

    validate_vouch_jwt()
    assert {r.role for r in rows} == {"Instructor"}


def test_login_syncs_roles_only_when_flag_on():
    user, rows = _header_login(sync_roles=0)
    validate_vouch_jwt()
    user.save.assert_not_called()

    user, rows = _header_login(sync_roles=1)
    validate_vouch_jwt()
    assert {r.role for r in rows} == {"Student"}


# --- Employee linking (vouch_frappe_auth.employee) ---
from vouch_frappe_auth import employee as employee_link  # noqa: E402

LINK_CONFIG = {"vouch_link_employee": 1}  # default claim order


def _employees(records: dict):
    """Fakes Employee lookups: records maps Employee name -> current user_id."""
    frappe_mock.db.exists.side_effect = lambda dt, val=None: dt == "DocType"

    def get_value(doctype, filters=None, fieldname=None):
        if fieldname == "user_id":
            return records.get(filters)
        if isinstance(filters, dict):
            return None
        return filters if filters in records else None

    frappe_mock.db.get_value.side_effect = get_value
    doc = MagicMock()
    frappe_mock.get_doc.return_value = doc
    return doc


def test_link_employee_off_by_default():
    set_frappe_config({})
    doc = _employees({"I0004": None})

    employee_link.link_employee(
        user="new@example.com", user_info={"SAPuserID": "I0004"}
    )

    doc.save.assert_not_called()


def test_link_employee_from_token_custom_claims():
    set_frappe_config(LINK_CONFIG)
    doc = _employees({"I0004": None})

    employee_link.link_employee(
        user="new@example.com", user_info={"CustomClaims": {"sapuserid": "I0004"}}
    )

    frappe_mock.get_doc.assert_called_once_with("Employee", "I0004")
    assert doc.user_id == "new@example.com"
    doc.save.assert_called_once_with(ignore_permissions=True)


def test_link_employee_from_proxy_headers_on_header_login():
    set_frappe_config(LINK_CONFIG)
    doc = _employees({"I0002": None})
    frappe_mock.request = MagicMock()
    headers = {"X-Vouch-IdP-employeeNumber": "I0002"}
    frappe_mock.get_request_header.side_effect = lambda name: headers.get(name)

    employee_link.link_employee(user="new@example.com", user_info={})

    assert doc.user_id == "new@example.com"
    doc.save.assert_called_once()


def test_link_employee_ignores_headers_on_token_login():
    set_frappe_config(LINK_CONFIG)
    doc = _employees({"I0002": None})
    frappe_mock.request = MagicMock()
    frappe_mock.get_request_header.side_effect = lambda name: "I0002"

    employee_link.link_employee(user="new@example.com", user_info={"email": "x"})

    doc.save.assert_not_called()


def test_link_employee_skips_employee_linked_to_someone_else():
    set_frappe_config(LINK_CONFIG)
    doc = _employees({"I0004": "other@example.com"})

    employee_link.link_employee(
        user="new@example.com", user_info={"idNumber": "I0004"}, is_new_user=True
    )

    doc.save.assert_not_called()
    frappe_mock.log_error.assert_called_once()


def test_link_employee_logs_conflict_only_on_first_login():
    set_frappe_config(LINK_CONFIG)
    doc = _employees({"I0004": "other@example.com"})

    employee_link.link_employee(
        user="old@example.com", user_info={"idNumber": "I0004"}, is_new_user=False
    )

    doc.save.assert_not_called()
    frappe_mock.log_error.assert_not_called()


def test_link_employee_links_existing_unlinked_user_on_later_login():
    set_frappe_config(LINK_CONFIG)
    doc = _employees({"I0004": None})

    employee_link.link_employee(
        user="old@example.com", user_info={"SAPuserID": "I0004"}, is_new_user=False
    )

    assert doc.user_id == "old@example.com"
    doc.save.assert_called_once()


def test_link_employee_returns_early_for_already_linked_user():
    set_frappe_config(LINK_CONFIG)
    doc = _employees({"I0004": None})
    frappe_mock.db.exists.side_effect = lambda dt, val=None: True  # user already linked

    employee_link.link_employee(
        user="old@example.com", user_info={"SAPuserID": "I0004"}
    )

    frappe_mock.db.get_value.assert_not_called()
    doc.save.assert_not_called()


@pytest.mark.parametrize(
    "user_info, expected_id",
    [
        ({"SAPuserID": "S1", "idNumber": "I1", "employeeNumber": "E1"}, "S1"),
        ({"idNumber": "I1", "employeeNumber": "E1"}, "I1"),
        ({"employeeNumber": "E1"}, "E1"),
        ({"SAPuserID": "", "idNumber": "I1"}, "I1"),
        ({"email": "x"}, None),
    ],
)
def test_employee_id_priority_sapuserid_then_idnumber_then_employeenumber(
    user_info, expected_id
):
    set_frappe_config(LINK_CONFIG)
    config = employee_link.get_employee_link_config()

    assert employee_link.get_employee_id(user_info, config) == expected_id


def test_present_sapuserid_without_employee_does_not_fall_back():
    set_frappe_config(LINK_CONFIG)
    doc = _employees({"I0004": None})

    employee_link.link_employee(
        user="new@example.com",
        user_info={"SAPuserID": "S-UNKNOWN", "idNumber": "I0004"},
    )

    doc.save.assert_not_called()
