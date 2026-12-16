import base64
import datetime
import gzip
import ipaddress
import json
import os
import traceback

import frappe
import jwt
import requests


def _to_bool(val, default=False) -> bool:
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    return str(val).strip().lower() in ("1", "true", "yes", "on")


def get_vouch_config():
    conf = frappe.conf or {}

    enabled = conf.get(
        "vouch_jwt_enabled",
        conf.get(
            "forward_auth_enabled",
            os.getenv(
                "FORWARD_AUTH_ENABLED",
                os.getenv("VOUCH_JWT_ENABLED", "0"),
            ),
        ),
    )

    trusted_proxies_conf = conf.get(
        "forward_auth_trusted_proxies",
        os.getenv(
            "FORWARD_AUTH_TRUSTED_PROXIES",
            "127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16",
        ),
    )
    if isinstance(trusted_proxies_conf, str):
        trusted_proxies = [
            item.strip() for item in trusted_proxies_conf.split(",") if item.strip()
        ]
    elif isinstance(trusted_proxies_conf, list):
        trusted_proxies = trusted_proxies_conf
    else:
        trusted_proxies = []

    user_headers_conf = conf.get(
        "forward_auth_user_headers",
        os.getenv(
            "FORWARD_AUTH_USER_HEADERS",
            "X-Forwarded-User,X-Forwarded-Email,X-Auth-Request-Email,X-Auth-Request-User",
        ),
    )
    if isinstance(user_headers_conf, str):
        user_headers = [h.strip() for h in user_headers_conf.split(",") if h.strip()]
    elif isinstance(user_headers_conf, list):
        user_headers = user_headers_conf
    else:
        user_headers = ["X-Forwarded-User", "X-Forwarded-Email"]

    algorithms_val = conf.get(
        "vouch_jwt_algorithms",
        conf.get(
            "forward_auth_jwt_algorithms",
            os.getenv(
                "VOUCH_JWT_ALGORITHMS",
                os.getenv("FORWARD_AUTH_JWT_ALGORITHMS", '["HS256", "RS256"]'),
            ),
        ),
    )
    if isinstance(algorithms_val, str):
        try:
            algorithms_val = json.loads(algorithms_val)
        except Exception:
            algorithms_val = [algorithms_val]

    default_roles_val = conf.get(
        "vouch_default_roles",
        conf.get(
            "forward_auth_default_roles",
            os.getenv(
                "VOUCH_DEFAULT_ROLES",
                os.getenv("FORWARD_AUTH_DEFAULT_ROLES", '["System User"]'),
            ),
        ),
    )
    if isinstance(default_roles_val, str):
        try:
            default_roles_val = json.loads(default_roles_val)
        except Exception:
            default_roles_val = [default_roles_val]

    role_map_val = conf.get("vouch_role_map", {})
    if isinstance(role_map_val, str):
        try:
            role_map_val = json.loads(role_map_val)
        except Exception:
            role_map_val = {}
    if not isinstance(role_map_val, dict):
        role_map_val = {}

    return {
        "enabled": _to_bool(enabled, default=False),
        # Group -> Frappe role(s), e.g. {"students": ["Student"]}
        "role_map": role_map_val,
        # Where the values vouch_role_map is keyed by come from: a token claim
        # (looked up without case, also in Vouch's CustomClaims) and a header
        "role_claim": conf.get("vouch_role_claim", "groups"),
        "role_header": conf.get("vouch_role_header", "X-Forwarded-Groups"),
        # Sync the user's roles from their Vouch groups on login (off by default)
        "sync_roles": _to_bool(
            conf.get("sync_vouch_roles", os.getenv("SYNC_VOUCH_ROLES", "0")),
            default=False,
        ),
        # Mode: 'auto', 'header', 'jwt'
        "mode": conf.get("forward_auth_mode", os.getenv("FORWARD_AUTH_MODE", "auto")),
        # Forward Auth trusted headers
        "user_headers": user_headers,
        "trusted_proxies": trusted_proxies,
        # Header settings: e.g., "X-Vouch-Token" (no prefix) or "Authorization" ("Bearer")
        "header_name": conf.get(
            "vouch_header_name",
            conf.get(
                "forward_auth_header_name",
                os.getenv(
                    "FORWARD_AUTH_HEADER_NAME",
                    os.getenv("VOUCH_HEADER_NAME", "X-Vouch-Token"),
                ),
            ),
        ),
        "header_prefix": conf.get(
            "vouch_header_prefix",
            conf.get(
                "forward_auth_header_prefix",
                os.getenv(
                    "FORWARD_AUTH_HEADER_PREFIX", os.getenv("VOUCH_HEADER_PREFIX", "")
                ),
            ),
        ),
        # Vouch Proxy symmetric secret (vouch.jwt.secret) or forward auth secret
        "jwt_secret": conf.get(
            "vouch_jwt_secret",
            conf.get(
                "forward_auth_jwt_secret",
                os.getenv("FORWARD_AUTH_JWT_SECRET", os.getenv("VOUCH_JWT_SECRET")),
            ),
        ),
        # JWKS URL or Public Key for asymmetric tokens (e.g. Dex / OIDC / RS256)
        "jwks_url": conf.get(
            "forward_auth_jwks_url",
            conf.get("vouch_jwks_url", os.getenv("FORWARD_AUTH_JWKS_URL")),
        ),
        "algorithms": algorithms_val,
        # Claim mapping: standard token payload uses "username", "email", or "CustomClaims"
        "email_claim": conf.get(
            "vouch_email_claim",
            conf.get(
                "forward_auth_email_claim",
                os.getenv(
                    "FORWARD_AUTH_EMAIL_CLAIM",
                    os.getenv("VOUCH_EMAIL_CLAIM", "username"),
                ),
            ),
        ),
        "create_user": _to_bool(
            conf.get(
                "vouch_create_user",
                conf.get(
                    "forward_auth_create_user",
                    os.getenv(
                        "FORWARD_AUTH_CREATE_USER", os.getenv("VOUCH_CREATE_USER", "1")
                    ),
                ),
            ),
            default=True,
        ),
        "default_roles": default_roles_val,
        "cache_disabled": _to_bool(
            conf.get(
                "vouch_cache_disabled",
                conf.get(
                    "forward_auth_cache_disabled",
                    os.getenv(
                        "FORWARD_AUTH_CACHE_DISABLED",
                        os.getenv("VOUCH_CACHE_DISABLED", "0"),
                    ),
                ),
            ),
            default=False,
        ),
        "enable_logging": _to_bool(
            conf.get(
                "vouch_enable_logging",
                conf.get(
                    "forward_auth_enable_logging",
                    os.getenv(
                        "FORWARD_AUTH_ENABLE_LOGGING",
                        os.getenv("VOUCH_ENABLE_LOGGING", "1"),
                    ),
                ),
            ),
            default=True,
        ),
    }


def is_trusted_remote_ip(client_ip: str | None, trusted_proxies: list) -> bool:
    """Verifies that the request's immediate remote IP is an authorized reverse proxy."""
    if not client_ip:
        return False
    if not trusted_proxies:
        return True

    try:
        c_ip = ipaddress.ip_address(client_ip.strip())
        for proxy_rule in trusted_proxies:
            proxy_rule = proxy_rule.strip()
            if "/" in proxy_rule:
                if c_ip in ipaddress.ip_network(proxy_rule, strict=False):
                    return True
            else:
                if c_ip == ipaddress.ip_address(proxy_rule):
                    return True
    except Exception:
        return False
    return False


def get_remote_ip() -> str | None:
    req = getattr(frappe, "request", None)
    if not req:
        return None
    # Use remote_addr directly (immediate client/proxy IP)
    remote_addr = getattr(req, "remote_addr", None)
    if remote_addr:
        return str(remote_addr)
    environ = getattr(req, "environ", {}) or {}
    return environ.get("REMOTE_ADDR")


def extract_user_from_trusted_headers(config: dict) -> str | None:
    """Extract authenticated username/email forwarded directly by trusted reverse proxy."""
    # Check proxy trust if configured
    remote_ip = get_remote_ip()
    if remote_ip and not is_trusted_remote_ip(
        remote_ip, config.get("trusted_proxies", [])
    ):
        return None

    # Exclude the configured token header to prevent treating raw JWT as username
    token_header = (config.get("header_name") or "").lower()

    for header_name in config.get("user_headers", []):
        if header_name.lower() == token_header:
            continue
        val = frappe.get_request_header(header_name)
        if val and isinstance(val, str) and val.strip():
            # If the value looks like a bearer token or raw JWT, do not treat it as a username
            val_clean = val.strip()
            if val_clean.lower().startswith("bearer ") or (
                val_clean.count(".") == 2 and len(val_clean) > 50
            ):
                continue
            return val_clean

    return None


def extract_token(config: dict) -> str | None:
    # 1. Try configured header (e.g. X-Vouch-Token or Authorization: Bearer ...)
    header_name = config["header_name"]
    header_val = frappe.get_request_header(header_name)
    if header_val and isinstance(header_val, str) and header_val.strip():
        header_val = header_val.strip()
        prefix = (config["header_prefix"] or "").strip()
        if prefix:
            if header_val.lower().startswith(prefix.lower() + " "):
                start_index = len(prefix) + 1
                return header_val[start_index:].strip()
            return None
        return header_val

    # 2. Fallback: Extract from Cookie header or request.cookies
    vouch_cookie = None
    cookie_str = (
        frappe.get_request_header("Cookie") or frappe.get_request_header("cookie") or ""
    )
    if isinstance(cookie_str, str) and "VouchCookie=" in cookie_str:
        for item in cookie_str.split(";"):
            item = item.strip()
            if item.startswith("VouchCookie="):
                vouch_cookie = item.split("=", 1)[1]
                break

    if not vouch_cookie:
        req = getattr(frappe, "request", None)
        cookies = getattr(req, "cookies", None)
        if cookies and (isinstance(cookies, dict) or hasattr(cookies, "get")):
            val = cookies.get("VouchCookie")
            if val and isinstance(val, str):
                vouch_cookie = val

    if vouch_cookie and isinstance(vouch_cookie, str):
        try:
            clean_cookie = vouch_cookie.strip()
            clean_cookie += "=" * (-len(clean_cookie) % 4)
            compressed = base64.urlsafe_b64decode(clean_cookie)
            return gzip.decompress(compressed).decode("utf-8")
        except Exception:
            if "." in clean_cookie and len(clean_cookie.split(".")) == 3:
                return clean_cookie

    return None


def resolve_email_from_payload(payload: dict, claim_key: str) -> str | None:
    """Resolves email from direct claims, CustomClaims, or fallback fields."""
    if not payload:
        return None

    # Check direct claim
    if payload.get(claim_key):
        return str(payload[claim_key])

    # Check nested Vouch CustomClaims dict
    for custom_key in ("CustomClaims", "customClaims", "custom_claims"):
        custom = payload.get(custom_key)
        if isinstance(custom, dict):
            if custom.get(claim_key):
                return str(custom[claim_key])
            if custom.get("email"):
                return str(custom["email"])
            if custom.get("username"):
                return str(custom["username"])

    # Standard fallback fields
    return payload.get("email") or payload.get("username") or payload.get("sub")


def parse_groups(value) -> list[str] | None:
    """Turns a list, a JSON list string or a comma-separated string into a list.

    Returns None when no groups were sent at all, so roles are left alone.
    """
    if value is None:
        return None
    if not value:
        return []
    if isinstance(value, str):
        text = value.strip()
        try:
            value = json.loads(text) if text.startswith("[") else text.split(",")
        except Exception:
            value = text.strip("[]").split(",")
    if not isinstance(value, (list, tuple)):
        value = [value]
    return [str(g).strip().strip('"').strip() for g in value if str(g).strip()]


def get_groups_from_payload(payload: dict, claim: str = "groups") -> list[str] | None:
    """Reads the role claim (e.g. "groups" or "employeeType") from the token.

    The claim name is matched without case, at the top level or in Vouch's
    CustomClaims, because Vouch and IdPs differ in how they case claim names.
    """
    if not payload:
        return None
    wanted = str(claim).lower()
    sources = [payload] + [
        payload.get(key)
        for key in ("CustomClaims", "customClaims", "custom_claims")
        if isinstance(payload.get(key), dict)
    ]
    for source in sources:
        for key, value in source.items():
            if str(key).lower() == wanted:
                return parse_groups(value)
    return None


def get_groups_from_header(config: dict) -> list[str] | None:
    return parse_groups(frappe.get_request_header(config["role_header"]))


def sync_mapped_roles(email: str, groups: list[str], role_map: dict):
    """Makes the user's mapped roles match their Vouch groups.

    Adds the roles their groups give and removes roles named in vouch_role_map
    that their groups no longer give. Roles not named in the map (given by hand
    or by other apps) are never touched.
    """
    if email in ("Administrator", "Guest"):
        return

    def roles_of(group):
        roles = role_map.get(group) or []
        return [roles] if isinstance(roles, str) else list(roles)

    wanted = {role for group in groups for role in roles_of(group)}
    managed = {role for group in role_map for role in roles_of(group)}

    # frappe.get_roles is cached, so a user whose roles already match costs no query
    current = set(frappe.get_roles(email))
    to_add = [r for r in sorted(wanted - current) if frappe.db.exists("Role", r)]
    to_remove = (managed - wanted) & current
    if not to_add and not to_remove:
        return

    user = frappe.get_doc("User", email)
    user.flags.ignore_permissions = True
    if to_remove:
        user.set("roles", [d for d in user.get("roles") if d.role not in to_remove])
    user.append_roles(*to_add)
    user.save(ignore_permissions=True)
    frappe.db.commit()


def get_signing_key(token: str, config: dict):
    """Retrieves signing key based on algorithm: symmetric secret for HS* or JWKS/public key for RS*."""
    # Check if RS256/asymmetric with JWKS
    jwks_url = config.get("jwks_url")
    if jwks_url:
        try:
            unverified_header = jwt.get_unverified_header(token)
            kid = unverified_header.get("kid")
            jwks_cache_key = f"jwks_keys|{jwks_url}"
            cached_jwks = None
            if not config.get("cache_disabled"):
                cached_jwks = frappe.cache().get_value(jwks_cache_key)

            if cached_jwks:
                keys = json.loads(cached_jwks)
            else:
                resp = requests.get(jwks_url, timeout=5)
                keys = resp.json().get("keys", [])
                if not config.get("cache_disabled"):
                    frappe.cache().set_value(
                        jwks_cache_key, json.dumps(keys), expires_in_sec=3600
                    )

            for jwk in keys:
                if not kid or jwk.get("kid") == kid:
                    return jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(jwk))
        except Exception:
            if config.get("enable_logging"):
                frappe.log_error(
                    title="JWKS Fetch Failed", message=traceback.format_exc()
                )

    # Fallback to symmetric jwt_secret
    return config.get("jwt_secret")


def login_user(
    email: str,
    config: dict,
    payload: dict | None = None,
    groups: list[str] | None = None,
):
    """Logs in the user in Frappe session and creates user if missing."""
    user_exists = frappe.db.exists("User", email)
    is_new_user = False

    if not user_exists and config["create_user"]:
        create_vouch_user(email, payload or {}, config)
        user_exists = True
        is_new_user = True

    if (
        user_exists
        and groups is not None
        and config.get("sync_roles")
        and config.get("role_map")
    ):
        try:
            sync_mapped_roles(email, groups, config["role_map"])
        except Exception as e:
            frappe.db.rollback()
            # The shell sends several requests at the first login; when two add
            # the roles at once, the loser is harmless and not worth logging.
            concurrent = type(e).__name__ in (
                "QueryDeadlockError",
                "TimestampMismatchError",
            )
            if config["enable_logging"] and not concurrent:
                frappe.log_error(
                    title="Vouch Role Map Failed", message=traceback.format_exc()
                )

    if user_exists:
        run_login_hooks(email, payload or {}, config, is_new_user)

    if user_exists:
        saved_form_dict = getattr(getattr(frappe, "local", None), "form_dict", None)
        frappe.set_user(email)
        if hasattr(frappe, "session"):
            frappe.session.user = email
        if hasattr(getattr(frappe, "local", None), "session") and frappe.local.session:
            frappe.local.session.user = email
        if (
            hasattr(getattr(frappe, "local", None), "login_manager")
            and frappe.local.login_manager
        ):
            frappe.local.login_manager.user = email
        if saved_form_dict is not None and getattr(frappe, "local", None):
            frappe.local.form_dict = saved_form_dict


def validate_vouch_jwt():
    """
    Frappe auth_hook to authenticate users via Forward Auth / Vouch Proxy.
    Supports:
    1. Direct reverse proxy trusted headers (X-Forwarded-User, X-Auth-Request-Email, etc.)
    2. Bearer token or VouchCookie JWT verification (HS256 or RS256/JWKS)
    """
    config = get_vouch_config()
    if not config["enabled"]:
        return

    mode = config.get("mode", "auto")

    # 1. Trusted Header Forward Auth (if mode is 'auto' or 'header')
    if mode in ("auto", "header"):
        user = extract_user_from_trusted_headers(config)
        if user:
            try:
                login_user(
                    user,
                    config,
                    groups=get_groups_from_header(config),
                )
                return
            except Exception:
                if config["enable_logging"]:
                    frappe.log_error(
                        title="Forward Auth Header Login Failed",
                        message=traceback.format_exc(),
                    )
        if mode == "header":
            return

    # 2. JWT / Cookie Authentication (if mode is 'auto' or 'jwt')
    if not (config["jwt_secret"] or config["jwks_url"]):
        return

    token = extract_token(config)
    if not token:
        return

    try:
        now = datetime.datetime.now(datetime.timezone.utc)
        payload = None

        # Check Redis cache
        if not config["cache_disabled"]:
            cached_data = frappe.cache().get_value(f"vouch_jwt|{token}")
            if cached_data:
                cached_payload = json.loads(cached_data)
                exp = cached_payload.get("exp")
                if exp and now < datetime.datetime.fromtimestamp(
                    int(exp), tz=datetime.timezone.utc
                ):
                    payload = cached_payload
                else:
                    frappe.cache().delete_key(f"vouch_jwt|{token}")

        # Decode & verify signature
        if not payload:
            key = get_signing_key(token, config)
            if not key:
                return

            payload = jwt.decode(
                token,
                key=key,
                algorithms=config["algorithms"],
                options={"verify_aud": False},
            )

        # Resolve user identity from claims (direct, CustomClaims, or fallback)
        email = resolve_email_from_payload(payload, config["email_claim"])
        if not email:
            return

        groups = get_groups_from_payload(payload, config["role_claim"])
        if groups is None:
            # Not in the token: the proxy may still pass it as a header
            groups = get_groups_from_header(config)
        login_user(email, config, payload, groups=groups)

        # Cache verified payload up to token exp
        if not config["cache_disabled"] and payload.get("exp"):
            exp_dt = datetime.datetime.fromtimestamp(
                int(payload["exp"]), tz=datetime.timezone.utc
            )
            ttl = int((exp_dt - now).total_seconds())
            if ttl > 0:
                frappe.cache().set_value(
                    f"vouch_jwt|{token}",
                    json.dumps(payload),
                    expires_in_sec=ttl,
                )

    except Exception:
        if config["enable_logging"]:
            frappe.log_error(
                title="Vouch JWT Auth Failed",
                message=traceback.format_exc(),
            )


def create_vouch_user(email: str, payload: dict, config: dict):
    user = frappe.new_doc("User")
    user.name = email
    user.email = email

    # Resolve first and last name from payload or CustomClaims
    payload = payload or {}
    custom_claims = payload.get("CustomClaims") or payload.get("customClaims") or {}
    first_name = (
        payload.get("given_name")
        or payload.get("name")
        or custom_claims.get("given_name")
        or custom_claims.get("name")
        or email.split("@")[0]
    )
    last_name = payload.get("family_name") or custom_claims.get("family_name") or ""

    user.first_name = first_name
    user.last_name = last_name
    user.enabled = 1
    user.flags.ignore_permissions = 1
    user.flags.no_welcome_mail = True

    for role in config.get("default_roles", []):
        if frappe.db.exists("Role", role):
            user.append("roles", {"role": role})

    user.insert(ignore_permissions=True)
    frappe.db.commit()


def run_login_hooks(email: str, payload: dict, config: dict, is_new_user: bool):
    """Calls each app's `vouch_on_login` hook for a user logged in by this app.

    Login runs on every request, so hooks must be cheap when there is nothing
    to do. They get `user` (the email), `user_info` (the details the verified
    login token carries about the user, empty for header logins) and
    `is_new_user` (True only on the request that created the user). A failing
    hook is rolled back and logged so it never blocks the login.
    """
    for method in frappe.get_hooks("vouch_on_login"):
        try:
            frappe.get_attr(method)(
                user=email, user_info=payload, is_new_user=is_new_user
            )
            frappe.db.commit()
        except Exception as e:
            frappe.db.rollback()
            # Several first-login requests can update the same record at once;
            # the loser is harmless and not worth logging.
            concurrent = type(e).__name__ in (
                "QueryDeadlockError",
                "TimestampMismatchError",
            )
            if config["enable_logging"] and not concurrent:
                frappe.log_error(
                    title=f"Vouch Login Hook Failed: {method}",
                    message=traceback.format_exc(),
                )
