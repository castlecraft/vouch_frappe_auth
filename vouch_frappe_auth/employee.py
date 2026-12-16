import os

import frappe

from vouch_frappe_auth.auth import _to_bool


def get_employee_link_config():
    """Opt-in settings for linking a newly created SSO user to their Employee."""
    conf = frappe.conf or {}

    fields = conf.get(
        "vouch_employee_id_fields",
        os.getenv("VOUCH_EMPLOYEE_ID_FIELDS", "SAPuserID,idNumber,employeeNumber"),
    )
    if isinstance(fields, str):
        fields = [f.strip() for f in fields.split(",") if f.strip()]

    return {
        "enabled": _to_bool(
            conf.get("vouch_link_employee", os.getenv("VOUCH_LINK_EMPLOYEE", "0"))
        ),
        # Priority order: the first field present in the login is the employee ID
        "id_fields": fields or [],
        # Header logins carry no token, so the IDs come from <prefix><field> headers
        "id_header_prefix": conf.get(
            "vouch_employee_id_header_prefix",
            os.getenv("VOUCH_EMPLOYEE_ID_HEADER_PREFIX", "X-Vouch-IdP-"),
        ),
    }


def get_field(user_info: dict, field: str):
    """Reads a field without case, from the login token or Vouch's CustomClaims."""
    sources = [user_info or {}]
    for key in ("CustomClaims", "customClaims", "custom_claims"):
        if isinstance(sources[0].get(key), dict):
            sources.append(sources[0][key])

    field = field.lower()
    for source in sources:
        for key, value in source.items():
            if key.lower() == field and value not in (None, "", []):
                # IdPs may send multi-valued LDAP attributes as lists
                return str(value[0] if isinstance(value, list) else value).strip()
    return None


def get_header_field(field: str, prefix: str):
    """Reads a field the trusted proxy forwards as a <prefix><field> header."""
    value = frappe.get_request_header(f"{prefix}{field}") if frappe.request else None
    return value.strip() if value and value.strip() else None


def get_employee_id(user_info: dict, config: dict) -> str | None:
    """The employee ID from the first configured field present in the login.

    With the default order: SAPuserID, else idNumber, else employeeNumber. Empty
    user_info means the user was logged in from trusted proxy headers, so the IDs
    come from the proxy's headers instead. They are not read for token logins,
    where a client could add them itself.
    """
    for field in config["id_fields"]:
        if user_info:
            employee_id = get_field(user_info, field)
        else:
            employee_id = get_header_field(field, config["id_header_prefix"])
        if employee_id:
            return employee_id
    return None


def find_employee(user_info: dict, config: dict) -> str | None:
    """Employee whose name, else employee_number, is the login's employee ID."""
    employee_id = get_employee_id(user_info, config)
    if not employee_id:
        return None
    return frappe.db.get_value("Employee", employee_id) or frappe.db.get_value(
        "Employee", {"employee_number": employee_id}
    )


def link_employee(user: str, user_info: dict, is_new_user: bool = False, **kwargs):
    """`vouch_on_login` hook: sets the user as their Employee's User ID.

    Runs on every login (every request), so it returns at once for a user who is
    already linked to an Employee. Does nothing unless `vouch_link_employee` is on
    and the site has an Employee DocType (ERPNext / HRMS). Leaves the Employee
    alone when the login's employee ID matches none, or when it is already linked
    to another user (logged on the user's first login only, so HR can fix it).
    """
    config = get_employee_link_config()
    if not config["enabled"] or not frappe.db.exists("DocType", "Employee"):
        return
    if frappe.db.exists("Employee", {"user_id": user}):
        return

    employee = find_employee(user_info, config)
    if not employee:
        return

    current_user = frappe.db.get_value("Employee", employee, "user_id")
    if current_user:
        if not is_new_user:
            return
        frappe.log_error(
            title="Vouch Employee Link Skipped",
            message=f"Employee {employee} is already linked to {current_user}, not to new SSO user {user}.",
        )
        return

    doc = frappe.get_doc("Employee", employee)
    doc.user_id = user
    doc.save(ignore_permissions=True)
