### Vouch & Forward Auth for Frappe

Frappe authentication hook for **Vouch Proxy** and generic **Forward Auth / Reverse Proxies** (e.g. `oauth2-proxy`, Traefik ForwardAuth, Nginx `auth_request`, Envoy).

### Features

- **Generic Forward Auth Header Support**: Authenticate requests using trusted reverse-proxy headers (`X-Forwarded-User`, `X-Forwarded-Email`, `X-Auth-Request-User`, `X-Auth-Request-Email`, or custom headers).
- **IP / Proxy Allowlisting**: Restrict header-based authentication to trusted proxy CIDRs/IPs via `forward_auth_trusted_proxies`.
- **JWKS & RS256 Verification**: Verify upstream OIDC / IdP tokens directly via JWKS endpoint (`forward_auth_jwks_url`).
- **Full Backward Compatibility**: Retains complete compatibility with legacy Vouch Proxy (`VouchCookie`, HS256 secret verification).
- **Automatic User Provisioning**: Auto-creates Frappe users if not found, assigning configurable default roles.

### Installation

You can install this app using the [bench](https://github.com/frappe/bench) CLI:

```bash
cd $PATH_TO_YOUR_BENCH
bench get-app $URL_OF_THIS_REPO --branch develop
bench install-app vouch_frappe_auth
```

---

### How Authentication Works

`vouch_frappe_auth` supports two authentication modes:

1. **Forward Auth Header / Proxy Mode (Recommended for modern stacks like `oauth2-proxy`)**:
   - The reverse proxy (Nginx, Traefik, Envoy) validates the user session using forward-auth (e.g., `oauth2-proxy` + OIDC / Dex).
   - Once validated, the proxy injects identity headers (`X-Forwarded-User`, `X-Forwarded-Email`, etc.) into the upstream request to Frappe.
   - When `forward_auth_mode` is set to `"headers"` (or `"auto"`), Frappe verifies the client IP against `forward_auth_trusted_proxies` and establishes the user session.
   - If `forward_auth_jwks_url` is configured, bearer tokens are cryptographically verified using the IdP's public keys.

2. **Vouch Proxy JWT Mode (Legacy)**:
   - Extracts the JWT from `VouchCookie` (with base64 + gzip decompression) or a configured header.
   - Validates the symmetric HMAC (`HS256`) signature using `vouch_jwt_secret`.

---

### Configuration

Add the relevant keys to your site's `site_config.json` or `common_site_config.json`:

#### Mode 1: Generic Forward Auth (`oauth2-proxy`, Traefik, Nginx)

```json
{
  "vouch_jwt_enabled": 1,
  "forward_auth_mode": "auto",
  "forward_auth_user_header": "X-Forwarded-User",
  "forward_auth_email_header": "X-Forwarded-Email",
  "forward_auth_trusted_proxies": ["127.0.0.1", "172.16.0.0/12", "10.0.0.0/8"],
  "vouch_create_user": 1,
  "vouch_default_roles": ["System User"]
}
```

If validating OIDC Bearer tokens via JWKS:

```json
{
  "vouch_jwt_enabled": 1,
  "forward_auth_jwks_url": "http://dex:5556/dex/keys",
  "vouch_jwt_algorithms": ["RS256"]
}
```

#### Mode 2: Legacy Vouch Proxy (`VouchCookie` / HS256)

```json
{
  "vouch_jwt_enabled": 1,
  "forward_auth_mode": "jwt",
  "vouch_header_name": "X-Vouch-Token",
  "vouch_jwt_secret": "your_vouch_jwt_secret_32_bytes_min!!",
  "vouch_jwt_algorithms": ["HS256"],
  "vouch_email_claim": "username",
  "vouch_create_user": 1,
  "vouch_default_roles": ["System User"]
}
```

---

#### Configuration Reference

| Option                         | Default                | Description                                                                                                                                                    |
| ------------------------------ | ---------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `vouch_jwt_enabled`            | `0`                    | Enable authentication hook (`1` / `true`)                                                                                                                      |
| `forward_auth_mode`            | `"auto"`               | Mode: `"auto"`, `"headers"`, or `"jwt"`                                                                                                                        |
| `forward_auth_trusted_proxies` | `["127.0.0.1", ...]`   | Allowed proxy IP addresses / CIDR ranges for header-based auth                                                                                                 |
| `forward_auth_user_header`     | `"X-Forwarded-User"`   | Header containing username / user ID                                                                                                                           |
| `forward_auth_email_header`    | `"X-Forwarded-Email"`  | Header containing user email                                                                                                                                   |
| `forward_auth_jwks_url`        | `null`                 | URL of OIDC JWKS endpoint for RS256 token verification                                                                                                         |
| `vouch_jwt_secret`             | `null`                 | Symmetric secret for Vouch Proxy HS256 validation                                                                                                              |
| `vouch_jwt_algorithms`         | `["HS256", "RS256"]`   | Allowed JWT signing algorithms                                                                                                                                 |
| `vouch_header_name`            | `"X-Vouch-Token"`      | Custom HTTP header to inspect for token                                                                                                                        |
| `vouch_email_claim`            | `"username"`           | JWT claim mapped to Frappe User (`"username"`, `"email"`)                                                                                                      |
| `vouch_create_user`            | `1`                    | Automatically create User document if not existing                                                                                                             |
| `vouch_default_roles`          | `["System User"]`      | Roles assigned to newly auto-created users                                                                                                                     |
| `vouch_cache_disabled`         | `0`                    | Set to `1` to disable Redis token verification caching                                                                                                         |
| `vouch_enable_logging`         | `1`                    | Log authentication failures to Frappe Error Log                                                                                                                |
| `vouch_role_map`               | `{}`                   | Group -> Frappe role(s), e.g. `{"students": ["Student"]}`. Used when `sync_vouch_roles` is on; keys are the values of `vouch_role_claim` / `vouch_role_header` |
| `sync_vouch_roles`             | `0`                    | `1`: on each login, add the mapped roles of the user's groups and remove mapped roles they no longer give. Roles not in the map are never touched              |
| `vouch_role_claim`             | `"groups"`             | Token claim whose values key `vouch_role_map`, e.g. `"employeeType"`. Matched without case, also inside Vouch `CustomClaims`                                   |
| `vouch_role_header`            | `"X-Forwarded-Groups"` | Header read for those values when the token has no such claim, or in header mode, e.g. `"X-Vouch-IdP-empType"`                                                 |

#### Hook: `vouch_on_login`

Other apps can run code each time this app logs a user in, for example to link them to an Employee. Register the function in your app's `hooks.py`:

```python
vouch_on_login = ["my_app.auth.link_employee"]
```

It is called as `link_employee(user=..., user_info=..., is_new_user=...)`:

- `user`: the User's name (email).
- `user_info`: the details the SSO login sent about the user, such as their email, name and employee ID, taken from the verified login token (`{}` for header-based logins).
- `is_new_user`: `True` only on the request that auto-created the User.

This app logs the user in on **every request**, so a hook runs on every request too: keep it cheap when there is nothing to do. Each hook is committed on its own; one that raises is rolled back and logged as "Vouch Login Hook Failed" without blocking the login (except deadlocks and timestamp mismatches from several first requests at once, which are harmless and not logged).

#### Linking users to their Employee (opt-in)

On sites with ERPNext / HRMS, this app can set an SSO user as the **User ID** of their Employee, so HR does not have to link it by hand. It runs through the hook above and is off unless enabled:

| Option                            | Default                                       | Description                                                                                                                      |
| --------------------------------- | --------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| `vouch_link_employee`             | `0`                                           | `1`: link each SSO user who is not yet linked to their Employee when they log in                                                 |
| `vouch_employee_id_fields`        | `["SAPuserID", "idNumber", "employeeNumber"]` | Fields of the SSO login that can hold the employee ID, in priority order. Matched without case, also inside Vouch `CustomClaims` |
| `vouch_employee_id_header_prefix` | `"X-Vouch-IdP-"`                              | For header logins (no token), each field is read from the `<prefix><field>` header instead, e.g. `X-Vouch-IdP-employeeNumber`    |

**Which ID is used:** the first field in the list that the login actually contains. With the default order that is `SAPuserID`; if the login has no `SAPuserID`, then `idNumber`; if it has no `idNumber` either, then `employeeNumber`. A later field is used only when the earlier ones are missing, not when an earlier one is present but matches no Employee.

A user who is already linked to an Employee is skipped straight away. Otherwise the Employee is found by name, else by `employee_number`. If it has no User ID it is saved with this user, and ERPNext/HRMS then add the Employee role as usual. This covers new users on their first login and existing users who were never linked. Nothing changes when the ID matches no Employee, or when the Employee is already linked to another user (logged once, on the user's first login, as "Vouch Employee Link Skipped").

---

### Contributing

This app uses `pre-commit` for code formatting and linting. Please [install pre-commit](https://pre-commit.com/#installation) and enable it for this repository:

```bash
cd apps/vouch_frappe_auth
pre-commit install
```

Pre-commit is configured to use the following tools for checking and formatting your code:

- ruff
- eslint
- prettier
- pyupgrade

### License

apache-2.0
