app_name = "vouch_frappe_auth"
app_title = "Vouch Frappe Auth"
app_publisher = "Castlecraft Ecommerce Pvt. Ltd."
app_description = "Frappe middleware for Vouch auth"
app_email = "support@castlecraft.in"
app_license = "apache-2.0"

auth_hooks = ["vouch_frappe_auth.auth.validate_vouch_jwt"]

# Opt-in (vouch_link_employee): links an SSO user to their Employee
vouch_on_login = ["vouch_frappe_auth.employee.link_employee"]
