# Descope SDK for Python

The Descope SDK for python provides convenient access to the Descope user management and authentication API
for a backend written in python. You can read more on the [Descope Website](https://descope.com).

## Requirements

The SDK supports Python 3.9 and above.

## Installing the SDK

Install the package with:

```bash
pip install descope
```

#### If you would like to use the Flask decorators, make sure to install the Flask extras:

```bash
pip install descope[Flask]
```

## Setup

A Descope `Project ID` is required to initialize the SDK. Find it on the
[project page in the Descope Console](https://app.descope.com/settings/project).

**Note:** Authentication APIs public access can be disabled via the Descope console.
If disabled, it's still possible to use the authentication API by providing a management key with
the appropriate access (`Authentication` / `Full Access`).
If not provided directly, this value is retrieved from the `DESCOPE_AUTH_MANAGEMENT_KEY` environment variable instead.
If neither values are set then any disabled authentication methods API calls will fail.

```python
from descope import DescopeClient

# Initialized after setting the DESCOPE_PROJECT_ID and DESCOPE_AUTH_MANAGEMENT_KEY env vars
descope_client = DescopeClient()

# ** Or directly (w/ optional base URL) **
descope_client = DescopeClient(
    project_id="<Project ID>",
    auth_management_key="<Descope Project Management Key>,
    base_url="<Descope Base URL>"
)
```

## Authentication Functions

These sections show how to use the SDK to perform various authentication/authorization functions:

1. [OTP Authentication](#otp-authentication)
2. [Magic Link](#magic-link)
3. [Enchanted Link](#enchanted-link)
4. [OAuth](#oauth)
5. [SSO (SAML / OIDC)](#sso-saml--oidc)
6. [TOTP Authentication](#totp-authentication)
7. [Passwords](#passwords)
8. [Session Validation](#session-validation)
9. [Roles & Permission Validation](#roles--permission-validation)
10. [Tenant selection](#tenant-selection)
11. [Logging Out](#logging-out)
12. [History](#history)
13. [My Tenants](#my-tenants)

## API Management Function

These sections show how to use the SDK to perform permission and user management functions. You will need to create an instance of `DescopeClient` by following the [Setup](#setup-1) guide, before you can use any of these functions:

1. [Manage Tenants](#manage-tenants)
2. [Manage Users](#manage-users)
3. [Manage Families](#manage-families)
4. [Manage Access Keys](#manage-access-keys)
5. [Manage SCIM Access Keys](#manage-scim-access-keys)
6. [Manage SSO Setting](#manage-sso-setting)
7. [Manage Permissions](#manage-permissions)
8. [Manage Roles](#manage-roles)
9. [Query SSO Groups](#query-sso-groups)
10. [Manage Flows](#manage-flows-and-theme)
11. [Manage JWTs](#manage-jwts)
12. [Impersonate](#impersonate)
13. [Embedded links](#embedded-links)
14. [Audit](#audit)
15. [Manage FGA (Fine-grained Authorization)](#manage-fga-fine-grained-authorization)
16. [Manage Project](#manage-project)
17. [Manage SSO Applications](#manage-sso-applications)
18. [Manage Outbound Applications](#manage-outbound-applications)
19. [Manage Descopers](#manage-descopers)
20. [Manage Management Keys](#manage-management-keys)
21. [Manage Engines](#manage-engines)
22. [Manage Custom Groups](#manage-custom-groups)

If you wish to run any of our code samples and play with them, check out our [Code Samples](#code-samples) section.

If you're performing end-to-end testing, check out the [Utils for your end to end (e2e) tests and integration tests](#utils-for-your-end-to-end-e2e-tests-and-integration-tests) section. You will need to use the `DescopeClient` object created under [Setup](#setup-1) guide.

For rate limiting information, please confer to the [API Rate Limits](#api-rate-limits) section.

### OTP Authentication

Send a user a one-time password (OTP) using your preferred delivery method (_email / SMS / Voice call / WhatsApp_). An email address or phone number must be provided accordingly.

The user can either `sign up`, `sign in` or `sign up or in`

```python
from descope import DeliveryMethod

# Every user must have a login ID. All other user information is optional
email = "desmond@descope.com"
user = {"name": "Desmond Copeland", "phone": "212-555-1234", "email": email}
masked_address = descope_client.otp.sign_up(method=DeliveryMethod.EMAIL, login_id=email, user=user)
```

The user will receive a code using the selected delivery method. Verify that code using:

```python
jwt_response = descope_client.otp.verify_code(method=DeliveryMethod.EMAIL, login_id=email, code=value)
session_token = jwt_response[SESSION_TOKEN_NAME].get("jwt")
refresh_token = jwt_response[REFRESH_SESSION_TOKEN_NAME].get("jwt")
```

The session and refresh JWTs should be returned to the caller, and passed with every request in the session. Read more on [session validation](#session-validation)

### Magic Link

Send a user a Magic Link using your preferred delivery method (_email / SMS / Voice call / WhatsApp_).
The Magic Link will redirect the user to page where the its token needs to be verified.
This redirection can be configured in code, or generally in the [Descope Console](https://app.descope.com/settings/authentication/magiclink)

The user can either `sign up`, `sign in` or `sign up or in`

```python
from descope import DeliveryMethod

masked_address = descope_client.magiclink.sign_up_or_in(
    method=DeliveryMethod.EMAIL,
    login_id="desmond@descope.com",
    uri="http://myapp.com/verify-magic-link",  # Set redirect URI here or via console
)
```

To verify a magic link, your redirect page must call the validation function on the token (`t`) parameter (`https://your-redirect-address.com/verify?t=<token>`):

```python
jwt_response = descope_client.magiclink.verify(token=token)
session_token = jwt_response[SESSION_TOKEN_NAME].get("jwt")
refresh_token = jwt_response[REFRESH_SESSION_TOKEN_NAME].get("jwt")
```

The session and refresh JWTs should be returned to the caller, and passed with every request in the session. Read more on [session validation](#session-validation)

### Enchanted Link

Using the Enchanted Link APIs enables users to sign in by clicking a link
delivered to their email address. The email will include 3 different links,
and the user will have to click the right one, based on the 2-digit number that is
displayed when initiating the authentication process.

This method is similar to [Magic Link](#magic-link) but differs in two major ways:

- The user must choose the correct link out of the three, instead of having just one
  single link.
- This supports cross-device clicking, meaning the user can try to log in on one device,
  like a computer, while clicking the link on another device, for instance a mobile phone.

The Enchanted Link will redirect the user to page where the its token needs to be verified.
This redirection can be configured in code per request, or set globally in the [Descope Console](https://app.descope.com/settings/authentication/enchantedlink).

The user can either `sign up`, `sign in` or `sign up or in`

```python
resp = descope_client.enchantedlink.sign_up_or_in(
    login_id=email,
    uri="http://myapp.com/verify-enchanted-link",  # Set redirect URI here or via console
)
link_identifier = resp["linkId"]  # Show the user which link they should press in their email
pending_ref = resp["pendingRef"]  # Used to poll for a valid session
masked_email = resp["maskedEmail"]  # The email that the message was sent to in a masked format
```

To deliver the link by SMS instead, use the phone variants — `sign_up_with_phone`,
`sign_in_with_phone` and `sign_up_or_in_with_phone`. They return `maskedPhone` in place
of `maskedEmail`. The SMS carries only the correct link, so there is nothing for the
user to choose:

```python
resp = descope_client.enchantedlink.sign_up_or_in_with_phone(
    phone=phone,
    uri="http://myapp.com/verify-enchanted-link",  # Set redirect URI here or via console
)
link_identifier = resp["linkId"]  # Show the user which link they should press in their SMS
pending_ref = resp["pendingRef"]  # Used to poll for a valid session
masked_phone = resp["maskedPhone"]  # The phone number that the message was sent to in a masked format
```

An existing user's email or phone can be updated with an enchanted link sent to the new
address, which the user must click to confirm the change:

```python
descope_client.enchantedlink.update_user_email(login_id, new_email, refresh_token)
descope_client.enchantedlink.update_user_phone(login_id, new_phone, refresh_token)
```

After sending the link, you must poll to receive a valid session using the `pending_ref` from
the previous step. A valid session will be returned only after the user clicks the right link.

```python
i = 0
while not done and i < max_tries:
    try:
        i = i + 1
        sleep(4)
        jwt_response = descope_client.enchantedlink.get_session(pending_ref)
        done = True
    except AuthException as e:  # Poll while still receiving 401 Unauthorized
        if e.status_code != 401:  # Other failures means something's wrong, abort
            logging.info(f"Failed pending session, err: {e}")
            done = True

if jwt_response:
    session_token = jwt_response[SESSION_TOKEN_NAME].get("jwt")
    refresh_token = jwt_response[REFRESH_SESSION_TOKEN_NAME].get("jwt")
```

To verify an enchanted link, your redirect page must call the validation function on the token (`t`) parameter (`https://your-redirect-address.com/verify?t=<token>`). Once the token is verified, the session polling will receive a valid `jwt_response`.

```python
try:
    descope_client.enchantedlink.verify(token=token)
    # Token is valid
except AuthException as e:
    # Token is invalid
```

The session and refresh JWTs should be returned to the caller, and passed with every request in the session. Read more on [session validation](#session-validation)

### OAuth

Users can authenticate using their social logins, using the OAuth protocol. Configure your OAuth settings on the [Descope console](https://app.descope.com/settings/authentication/social). To start a flow call:

```python
descope_client.oauth.start(
    provider="google",  # Choose an oauth provider out of the supported providers
    return_url="https://my-app.com/handle-oauth",  # Can be configured in the console instead of here
)
```

The user will authenticate with the authentication provider, and will be redirected back to the redirect URL, with an appended `code` HTTP URL parameter. Exchange it to validate the user:

```python
jwt_response = descope_client.oauth.exchange_token(code)
session_token = jwt_response[SESSION_TOKEN_NAME].get("jwt")
refresh_token = jwt_response[REFRESH_SESSION_TOKEN_NAME].get("jwt")
```

The session and refresh JWTs should be returned to the caller, and passed with every request in the session. Read more on [session validation](#session-validation)

### SSO (SAML / OIDC)

Users can authenticate to a specific tenant using SAML/OIDC based on the tenant settings. Configure your SAML/OIDC tenant settings on the [Descope console](https://app.descope.com/tenants). To start a flow call:

```python
descope_client.sso.start(
    tenant="my-tenant-ID",  # Choose which tenant to log into
    return_url="https://my-app.com/handle-sso",  # Can be configured in the console instead of here
)
```

The user will authenticate with the authentication provider configured for that tenant, and will be redirected back to the redirect URL, with an appended `code` HTTP URL parameter. Exchange it to validate the user:

```python
jwt_response = descope_client.sso.exchange_token(code)
session_token = jwt_response[SESSION_TOKEN_NAME].get("jwt")
refresh_token = jwt_response[REFRESH_SESSION_TOKEN_NAME].get("jwt")
```

The session and refresh JWTs should be returned to the caller, and passed with every request in the session. Read more on [session validation](#session-validation)

Note: the descope_client.saml.start(..) and descope_client.saml.exchange_token(..) functions are DEPRECATED, use the above sso functions instead

### TOTP Authentication

The user can authenticate using an authenticator app, such as Google Authenticator.
Sign up like you would using any other authentication method. The sign up response
will then contain a QR code `image` that can be displayed to the user to scan using
their mobile device camera app, or the user can enter the `key` manually or click
on the link provided by the `provisioning_url`.

Existing users can add TOTP using the `update` function.

```python
from descope import DeliveryMethod

# Every user must have a login ID. All other user information is optional
email = "desmond@descope.com"
user = {"name": "Desmond Copeland", "phone": "212-555-1234", "email": email}
totp_response = descope_client.totp.sign_up(method=DeliveryMethod.EMAIL, login_id=email, user=user)

# Use one of the provided options to have the user add their credentials to the authenticator
provisioning_url = totp_response["provisioningURL"]
image = totp_response["image"]
key = totp_response["key"]
```

There are 3 different ways to allow the user to save their credentials in
their authenticator app - either by clicking the provisioning URL, scanning the QR
image or inserting the key manually. After that, signing in is done using the code
the app produces.

```python
jwt_response = descope_client.totp.sign_in_code(
    login_id=email,
    code=code,  # Code from authenticator app
)
session_token = jwt_response[SESSION_TOKEN_NAME].get("jwt")
refresh_token = jwt_response[REFRESH_SESSION_TOKEN_NAME].get("jwt")
```

The session and refresh JWTs should be returned to the caller, and passed with every request in the session. Read more on [session validation](#session-validation)

#### Deleting the TOTP Seed

Pass the loginId to the function to remove the user's TOTP seed.

```python
response = descope_client.mgmt.user.remove_totp_seed(login_id=login_id)
```

#### Deleting Recovery Codes

Pass the user's login ID or user ID to the function to revoke all of the user's recovery codes.

```python
response = descope_client.mgmt.user.remove_recovery_codes(login_id=login_id)
```

### Passwords

The user can also authenticate with a password, though it's recommended to
prefer passwordless authentication methods if possible. Sign up requires the
caller to provide a valid password that meets all the requirements configured
for the [password authentication method](https://app.descope.com/settings/authentication/password) in the Descope console.

```python
# Every user must have a login_id and a password. All other user information is optional
login_id = "desmond@descope.com"
password = "qYlvi65KaX"
user = {
    "name": "Desmond Copeland",
    "email": login_id,
}
jwt_response = descope_client.password.sign_up(
    login_id=login_id,
    password=password,
    user=user,
)
session_token = jwt_response[SESSION_TOKEN_NAME].get("jwt")
refresh_token = jwt_response[REFRESH_SESSION_TOKEN_NAME].get("jwt")
```

The user can later sign in using the same login_id and password.

```python
jwt_response = descope_client.password.sign_in(login_id, password)
session_token = jwt_response[SESSION_TOKEN_NAME].get("jwt")
refresh_token = jwt_response[REFRESH_SESSION_TOKEN_NAME].get("jwt")
```

The session and refresh JWTs should be returned to the caller, and passed with every request in the session. Read more on [session validation](#session-validation)

In case the user needs to update their password, one of two methods are available: Resetting their password or replacing their password

**Changing Passwords**

_NOTE: send_reset will only work if the user has a validated email address. Otherwise password reset prompts cannot be sent._

In the [password authentication method](https://app.descope.com/settings/authentication/password) in the Descope console, it is possible to define which alternative authentication method can be used in order to authenticate the user, in order to reset and update their password.

```python
# Start the reset process by sending a password reset prompt. In this example we'll assume
# that magic link is configured as the reset method. The optional redirect URL is used in the
# same way as in regular magic link authentication.
login_id = "desmond@descope.com"
redirect_url = "https://myapp.com/password-reset"
descope_client.password.send_reset(login_id, redirect_url)
```

The magic link, in this case, must then be verified like any other magic link (see the [magic link section](#magic-link) for more details). However, after verifying the user, it is expected
to allow them to provide a new password instead of the old one. Since the user is now authenticated, this is possible via:

```python
# The refresh token is required to make sure the user is authenticated.
err = descope_client.password.update(login_id, new_password, token)
```

`update` can always be called when the user is authenticated and has a valid session.

Alternatively, it is also possible to replace an existing active password with a new one.

```python
# Replaces the user's current password with a new one
jwt_response = descope_client.password.replace(login_id, old_password, new_password)
session_token = jwt_response[SESSION_TOKEN_NAME].get("jwt")
refresh_token = jwt_response[REFRESH_SESSION_TOKEN_NAME].get("jwt")
```

### Session Validation

Every secure request performed between your client and server needs to be validated. The client sends
the session and refresh tokens with every request, and they are validated using one of the following:

```python
# Validate the session. Will raise if expired or invalid
try:
    jwt_response = descope_client.validate_session(session_token)
except AuthException:
    # Session expired or invalid

# If validate_session raises an exception, you will need to refresh the session using
jwt_response = descope_client.refresh_session(refresh_token)

# Alternatively, you could combine the two and
# have the session validated and automatically refreshed when expired or invalid
jwt_response = descope_client.validate_and_refresh_session(session_token, refresh_token)
```

Choose the right session validation and refresh combination that suits your needs.

Note: all those validation apis can receive an optional 'audience' parameter that should be provided when using jwt that has the 'aud' claim.

Note: session tokens signed with ML-DSA-44 (post-quantum) are verified when the installed `cryptography` package is 48 or later. With an older version the SDK skips ML-DSA keys, does not ask Descope for ML-DSA session tokens, and keeps verifying classical tokens. ML-DSA session tokens are too large to store in a cookie next to the refresh token, so return the session token to the client in the response body and have it send the token in the `Authorization: Bearer` header. The Flask helpers never set an ML-DSA session token as a cookie, and `descope_validate_auth` reads the bearer token. When no session token arrives, `validate_and_refresh_session` refreshes the session with the refresh token; that costs a refresh call per request, so treat it as a recovery path and send the bearer token on later requests.

Refreshed sessions return the same response as is returned when users first sign up / log in,
containing the session and refresh tokens, as well as all of the JWT claims.
Make sure to return the tokens from the response to the client, or updated the cookie if you're using it.

Usually, the tokens can be passed in and out via HTTP headers or via a cookie.
The implementation can defer according to your framework of choice. See our [samples](#code-samples) for a few examples.

If Roles & Permissions are used, validate them immediately after validating the session. See the [next section](#roles--permission-validation)
for more information.

### Roles & Permission Validation

When using Roles & Permission, it's important to validate the user has the required
authorization immediately after making sure the session is valid. Taking the `jwt_response`
received by the [session validation](#session-validation), call the following functions:

For multi-tenant uses:

```python
# You can validate specific permissions
valid_permissions = descope_client.validate_tenant_permissions(
    jwt_response, "my-tenant-ID", ["Permission to validate"]
)
if not valid_permissions:
    # Deny access

# Or validate roles directly
valid_roles = descope_client.validate_tenant_roles(
    jwt_response, "my-tenant-ID", ["Role to validate"]
)
if not valid_roles:
    # Deny access

# Or get the matched roles/permissions
matched_tenant_roles = descope_client.get_matched_tenant_roles(
		jwt_response, "my-tenant-ID", ["role-name1", "role-name2"]
)

matched_tenant_permissions = descope_client.get_matched_tenant_permissions(
		jwt_response, "my-tenant-ID", ["permission-name1", "permission-name2"]
)
```

When not using tenants use:

```python
# You can validate specific permissions
valid_permissions = descope_client.validate_permissions(
    jwt_response, ["Permission to validate"]
)
if not valid_permissions:
    # Deny access

# Or validate roles directly
valid_roles = descope_client.validate_roles(
    jwt_response, ["Role to validate"]
)
if not valid_roles:
    # Deny access

# Or get the matched roles/permissions
matched_roles = descope_client.get_matched_roles(
		jwt_response, ["role-name1", "role-name2"]
)

matched_permissions = descope_client.get_matched_permissions(
		jwt_response, ["permission-name1", "permission-name2"]
)
```

### Tenant selection

For a user that has permissions to multiple tenants, you can set a specific tenant as the current selected one
This will add an extra attribute to the refresh JWT and the session JWT with the selected tenant ID

```python
tenant_id_ = "t1"
jwt_response = descope_client.select_tenant(tenant_id, refresh_token)
```

When the project's `restoreLastTenant` setting is on and the selection names an application, the selected tenant is
remembered for that application, and selected again at the user's next sign-in to it when no tenant is specified.
To name the application, pass its ID:

```python
jwt_response = descope_client.select_tenant(tenant_id, refresh_token, sso_app_id="appId1")
```

To sign in to a specific application and get the tenant the user last selected in it, pass its ID as `sso_app_id` in `LoginOptions`:

```python
masked_email = descope_client.otp.sign_in(DeliveryMethod.EMAIL, login_id, LoginOptions(sso_app_id="appId1"))
```

### Logging Out

You can log out a user from an active session by providing their `refresh_token` for that session.
After calling this function, you must invalidate or remove any cookies you have created.

```python
descope_client.logout(refresh_token)
```

It is also possible to sign the user out of all the devices they are currently signed-in with. Calling `logout_all` will
invalidate all user's refresh tokens. After calling this function, you must invalidate or remove any cookies you have created.

```python
descope_client.logout_all(refresh_token)
```

If the user signed in through a tenant's SAML SSO configuration with single logout turned on, pass `sso_logout=True`
(to `logout` or `logout_all`) to log them out at the identity provider (IdP) too. The response then holds `ssoLogoutUrl`:
send the browser there. The IdP logs the user out and the browser comes back to `redirect_url`, which must be in the
project's approved domains (omit it to use the SSO configuration's redirect URL). `ssoLogoutUrl` is absent when there is
nothing to do at the IdP. The Descope session ends either way.

```python
res = descope_client.logout(refresh_token, sso_logout=True, redirect_url="https://your.domain.com/signed-out")
sso_logout_url = res.json().get("ssoLogoutUrl")
# Redirect the browser to sso_logout_url when set, or straight to your signed-out page otherwise
```

### History

You can get the current session user history.
The request requires a valid refresh token.

```python
users_history_resp = descope_client.history(refresh_token)
for user_history in users_history_resp:
    # Do something
```

### My Tenants

You can get the current session user tenants.
The request requires a valid refresh token.
And either a boolean to receive the current selected tenant
Or a list of tenant IDs that this user is part of

```python
tenants_resp = descope_client.my_tenants(refresh_token, False, ["tenant_id"])
for tenant in tenants_resp.tenants:
    # Do something
```

## Management API

It is very common for some form of management or automation to be required. These can be performed
using the management API. Please note that these actions are more sensitive as they are administrative
in nature. Please use responsibly.

### Setup

To use the management API you'll need a `Management Key` along with your `Project ID`.
Create one in the [Descope Console](https://app.descope.com/settings/company/managementkeys).

```python
from descope import DescopeClient

# Initialized after setting the DESCOPE_PROJECT_ID and the DESCOPE_MANAGEMENT_KEY env vars
descope_client = DescopeClient()

# ** Or directly **
descope_client = DescopeClient(project_id="<Project ID>", management_key="<Management Key>")
```

### Verbose Mode for Debugging

When debugging failed API requests, you can enable verbose mode to capture HTTP response metadata like headers (`cf-ray`, `x-request-id`), status codes, and raw response bodies. This is especially useful when working with Descope support to troubleshoot issues.

```python
from descope import DescopeClient, AuthException
import logging

logger = logging.getLogger(__name__)

# Enable verbose mode during client initialization
client = DescopeClient(
    project_id="<Project ID>",
    management_key="<Management Key>",
    verbose=True,  # Enable response metadata capture
)

try:
    # Make any API call
    client.mgmt.user.create(login_id="test@example.com", email="test@example.com")
except AuthException as e:
    # Access the last response metadata for debugging
    response = client.get_last_response()
    if response:
        logger.error(f"Request failed with status {response.status_code}")
        logger.error(f"cf-ray: {response.headers.get('cf-ray')}")
        logger.error(f"x-request-id: {response.headers.get('x-request-id')}")
        logger.error(f"Response body: {response.text}")

        # Provide cf-ray to Descope support for debugging
        print(f"Please provide this cf-ray to support: {response.headers.get('cf-ray')}")
```

**Important Notes:**
- Verbose mode is **disabled by default** (no performance impact when not needed)
- When enabled, only the **most recent** HTTP response is stored
- `get_last_response()` returns `None` when verbose mode is disabled
- The response object provides dict-like access to JSON data while also exposing HTTP metadata
- A response object is always truthy, including when the body is empty or not JSON, so `if response:` is a safe presence check

**Available metadata on response objects:**
- `response.headers` - HTTP response headers (dict-like object)
- `response.status_code` - HTTP status code (int)
- `response.text` - Raw response body as text (str)
- `response.url` - Request URL (str)
- `response.ok` - Whether status code is < 400 (bool)
- `response.json()` - Parsed JSON response (dict/list), raises if the body is not JSON
- `response.is_json` - Whether the body can be parsed as JSON (bool)
- `response.raw` - The underlying `httpx.Response`
- `response["key"]` - Dict-like access to JSON data (for backward compatibility)

For a complete example, see [samples/verbose_mode_example.py](https://github.com/descope/python-sdk/blob/main/samples/verbose_mode_example.py).

### Manage Tenants

You can create, update, delete or load tenants:

```Python
# You can optionally set your own ID when creating a tenant
descope_client.mgmt.tenant.create(
    name="My First Tenant",
    id="my-custom-id", # This is optional.
    self_provisioning_domains=["domain.com"],
    custom_attributes={"attribute-name": "value"},
)

# Update will override all fields as is. Use carefully.
descope_client.mgmt.tenant.update(
    id="my-custom-id",
    name="My First Tenant",
    self_provisioning_domains=["domain.com", "another-domain.com"],
    custom_attributes={"attribute-name": "value"},
)

# Patch only updates the fields you pass in - everything else on the tenant is left untouched.
descope_client.mgmt.tenant.patch_tenant(
    id="my-custom-id",
    disabled=True,
)

# Managing the tenant's settings
# Getting the settings
descope_client.mgmt.tenant.load_settings(id="my-custom-id")

# updating the settings
descope_client.mgmt.tenant.update_settings(id="my-custom-id", self_provisioning_domains=["domain.com"], session_settings_enabled=True, refresh_token_expiration=1, refresh_token_expiration_unit="hours")


# Tenant deletion cannot be undone. Use carefully.
# Pass true to cascade value, in case you want to delete all users/keys associated only with this tenant
descope_client.mgmt.tenant.delete(id="my-custom-id", cascade=False)

# Load tenant by id
tenant_resp = descope_client.mgmt.tenant.load("my-custom-id")

# Load all tenants
tenants_resp = descope_client.mgmt.tenant.load_all()
tenants = tenants_resp["tenants"]
    for tenant in tenants:
        # Do something

# search all tenants
tenants_resp = descope_client.mgmt.tenant.search_all(ids=["id1"], names=["name1"], custom_attributes={"k1":"v1"}, self_provisioning_domains=["spd1"])
tenants = tenants_resp["tenants"]
    for tenant in tenants:
        # Do something

# Generate tenant admin self-service link for SSO configuration
# The link will be valid for the specified duration in seconds (e.g., 21600 seconds = 6 hours)
sso_link = descope_client.mgmt.tenant.generate_sso_configuration_link(
    tenant_id="my-custom-id",
    expire_time=21600  # 6 hours in seconds
)

# Optionally set an actor id, recorded as the audit actor for actions taken inside the SSO
# Suite (instead of the temporary user). It is used as-is for audit attribution and is not validated.
sso_link = descope_client.mgmt.tenant.generate_sso_configuration_link(
    tenant_id="my-custom-id",
    expire_time=21600,
    actor_id="my-admin-actor-id",
)

# Verify ownership of a tenant's SSO domain with a DNS TXT record.
# First get the TXT value(s) and publish one of them on the domain.
record = descope_client.mgmt.tenant.get_domain_verification_record(
    tenant_id="my-custom-id",
    domain="acme.com",
)
txt_values = record["txtValues"]

# Once the TXT record is published, verify the domain.
# Raises AuthException if the TXT record is not found. Nothing is saved: when the project
# requires verified SSO domains, the record is checked again when the domain is added to
# the tenant, so keep it published until then.
result = descope_client.mgmt.tenant.verify_domain(
    tenant_id="my-custom-id",
    domain="acme.com",
)
verified = result["verified"]

# To skip the TXT record check for the domains a request adds, pass
# ignore_domain_verification=True to tenant.update_settings, sso.configure_saml_settings,
# sso.configure_saml_settings_by_metadata or sso.configure_oidc_settings.
# Only a project-wide management key may set it: tenant-scoped keys get an error.
# update_settings replaces the tenant's settings, so keep the current domains (and pass
# any other setting you have changed from its default).
current = descope_client.mgmt.tenant.load_settings("my-custom-id")
descope_client.mgmt.tenant.update_settings(
    "my-custom-id",
    self_provisioning_domains=current.get("selfProvisioningDomains", []),
    domains=current.get("domains", []) + ["acme.com"],
    ignore_domain_verification=True,
)
```

### Manage Users

You can create, update, patch, delete or load users, as well as setting new password, expire password and search according to filters:

```Python
# A user must have a login ID, other fields are optional.
# Roles should be set directly if no tenants exist, otherwise set
# on a per-tenant basis.
descope_client.mgmt.user.create(
    login_id="desmond@descope.com",
    email="desmond@descope.com",
    display_name="Desmond Copeland",
    user_tenants=[
        AssociatedTenant("my-tenant-id", ["role-name1"]),
    ],
	sso_app_ids=["appId1"],
)

# Alternatively, a user can be created and invited via an email message.
# Make sure to configure the invite URL in the Descope console prior to using this function,
# and that an email address is provided in the information.
descope_client.mgmt.user.invite(
    login_id="desmond@descope.com",
    email="desmond@descope.com",
    display_name="Desmond Copeland",
    user_tenants=[
        AssociatedTenant("my-tenant-id", ["role-name1"]),
    ],
    sso_app_ids=["appId1"],
# You can override the project's User Invitation Redirect URL with this parameter
    invite_url="invite.me"
)

# NOTE: `invite` only controls whether an invitation message is sent - it does NOT
# change the user's status. A newly invited user starts out in the "invited" status,
# not "enabled". If your use case requires the user to be active immediately, set
# `status="enabled"` explicitly via `create`/`patch`, or call `activate()` afterwards.

# Batch invite
descope_client.mgmt.user.invite_batch(
    users=[
        UserObj(
            login_id="desmond@descope.com",
            email="desmond@descope.com",
            display_name="Desmond Copeland",
            user_tenants=[
                AssociatedTenant("my-tenant-id", ["role-name1"]),
            ],
            custom_attributes={"ak": "av"},
			sso_app_ids=["appId1"],
        )
    ],
    invite_url="invite.me",
    send_mail=True,
    send_sms=True,
)

# Update will override all fields as is, including family memberships: omitting
# family_associations removes the user from all of their families, and updating a dependent
# requires family_associations with the dependent's family. Use carefully, or use patch instead.
descope_client.mgmt.user.update(
    login_id="desmond@descope.com",
    email="desmond@descope.com",
    display_name="Desmond Copeland",
    user_tenants=[
        AssociatedTenant("my-tenant-id", ["role-name1", "role-name2"]),
    ],
	sso_app_ids=["appId1"],
)

# Patch will override only the set fields in the user
descope_client.mgmt.user.patch(
    login_id="desmond@descope.com",
    email="desmond@descope.com",
    display_name="Desmond Copeland",
)

# Update explicit data for a user rather than overriding all fields
descope_client.mgmt.user.update_login_id(
    login_id="desmond@descope.com",
    new_login_id="bane@descope.com"
)
descope_client.mgmt.user.update_phone(
    login_id="desmond@descope.com",
    phone="+18005551234",
    verified=True,
)
descope_client.mgmt.user.remove_tenant_roles(
    login_id="desmond@descope.com",
    tenant_id="my-tenant-id",
    role_names=["role-name1"],
)

# Set SSO applications association to a user.
user = descope_client.mgmt.user.set_sso_apps(
	login_id="desmond@descope.com",
	sso_app_ids=["appId1", "appId2"]
)

# Add SSO applications association to a user.
user = descope_client.mgmt.user.add_sso_apps(
	login_id="desmond@descope.com",
	sso_app_ids=["appId1", "appId2"]
)

# Remove SSO applications association from a user.
user = descope_client.mgmt.user.remove_sso_apps(
	login_id="desmond@descope.com",
	sso_app_ids=["appId1", "appId2"]
)

# Manage the tenant a user last selected in each application. When the project's
# restoreLastTenant setting is on, that tenant is selected again at the user's next
# sign-in to the application when no tenant is specified.
last_tenants_resp = descope_client.mgmt.user.list_last_tenants("desmond@descope.com")
for last_tenant in last_tenants_resp["lastTenants"]:
    # Do something with last_tenant["appId"], last_tenant["tenantId"] and last_tenant["modifiedTime"]
    pass
# The user must be a member of the tenant
descope_client.mgmt.user.set_last_tenant("desmond@descope.com", app_id="appId1", tenant_id="tenantId1")
descope_client.mgmt.user.delete_last_tenant("desmond@descope.com", app_id="appId1")
# Omit the application ID to delete the user's values for all applications
descope_client.mgmt.user.delete_last_tenant("desmond@descope.com")

# User deletion cannot be undone. Use carefully.
descope_client.mgmt.user.delete("desmond@descope.com")

# Load specific user
user_resp = descope_client.mgmt.user.load("desmond@descope.com")
user = user_resp["user"]

# If needed, users can be loaded using the user ID as well
user_resp = descope_client.mgmt.user.load_by_user_id("<user-id>")
user = user_resp["user"]

# Logout user from all devices by login ID
descope_client.mgmt.user.logout_user("<login-id>")

# Logout user from all devices by user ID
descope_client.mgmt.user.logout_user_by_user_id("<user-id>")

# Logout all sessions created in a time range. before and after are both optional, but at least one is required.
# Omit before to use the server's current time (don't pass the current time yourself, a before in the future is rejected),
# omit after for an open-ended range. Datetimes must be timezone-aware.
# Each session is logged out on its next refresh or validation. The range stays active for a year.
# The returned range is what the server stored, which may have a later after than requested.
from datetime import datetime, timedelta, timezone
# Log out sessions created in the last hour
logout_range = descope_client.mgmt.user.logout_sessions_created_between(
    after=datetime.now(timezone.utc) - timedelta(hours=1),
)

# List active ranges, and delete one. Deleting stops it from logging out matching sessions
# it hasn't logged out yet; sessions already logged out stay logged out.
ranges = descope_client.mgmt.user.list_logout_session_ranges()
descope_client.mgmt.user.delete_logout_session_range(logout_range.id)

# Load users by their user id
users_resp = descope_client.mgmt.user.load_users(user_ids=["<user-id>"])
users = users_resp["users"]
    for user in users:
        # Do something

# Search all users, optionally according to tenant and/or role filter
# results can be paginated using the limit and page parameters, as well as by time with the from_created_time, to_created_time, from_modified_time, and to_modified_time
users_resp = descope_client.mgmt.user.search_all(tenant_ids=["my-tenant-id"])
users = users_resp["users"]
    for user in users:
        # Do something

# Search the users disabled in a tenant: status_tenant_id matches each user's status in that tenant
# instead of the project status
users_resp = descope_client.mgmt.user.search_all(
    tenant_ids=["my-tenant-id"],
    statuses=["disabled"],
    status_tenant_id="my-tenant-id",
)

# Get users' authentication history
users_history_resp = descope_client.mgmt.user.history(["user-id-1", "user-id-2"])
    for user_history in users_history_resp:
        # Do something
```

#### Set or Expire User Password

You can set a new active password for a user that they can sign in with.
You can also set a temporary password that the user will be forced to change on the next login.
For a user that already has an active password, you can expire their current password, effectively requiring them to change it on the next login.

```Python
# Set a user's temporary password
descope_client.mgmt.user.set_temporary_password("<login-id>", "<some-password>")
# Set a user's password
descope_client.mgmt.user.set_active_password("<login-id>", "<some-password>")
# Or alternatively, expire a user password
descope_client.mgmt.user.expirePassword("<login-id>")
```

### Manage Families

Family accounts group users - for example a guardian and their dependents - that share access and
family-scoped attributes. Enable family accounts for the project, then create families, add users to them
and manage dependents:

```Python
from descope import AssociatedFamily, CustomAttribute

# Get and configure the project's family account settings. Omitted fields are left unchanged.
settings = descope_client.mgmt.family.get_settings()
descope_client.mgmt.family.configure_settings(
    enabled=True,
    max_family_members=6,
    allow_multiple_families_users=True,
)

# Define custom attributes on the family entity itself (type 1 is a string attribute)
descope_client.mgmt.family.create_custom_attributes([CustomAttribute("plan", 1, display_name="Plan")])
attributes = descope_client.mgmt.family.load_custom_attributes()["data"]
descope_client.mgmt.family.delete_custom_attributes(["plan"])

# Create a family. You can optionally set your own family ID.
family = descope_client.mgmt.family.create(
    name="Demo Family",
    custom_attributes={"plan": "free"},
    id="my-family-id",  # This is optional.
)["family"]

# Update only changes the fields you pass in - everything else on the family is left untouched.
# custom_attributes replaces all of the family's custom attributes, it is not merged.
descope_client.mgmt.family.update(id="my-family-id", name="Demo Family (renamed)")

# Search families. Called with no arguments, returns all families.
families = descope_client.mgmt.family.search_all(ids=["my-family-id"])["families"]
for family in families:
    print(family["name"])

# Family deletion cannot be undone. Use carefully.
descope_client.mgmt.family.delete(id="my-family-id")
```

Users are added to families with `AssociatedFamily`, which can also set the user's roles in the family and
family-scoped attribute values - user attributes whose values are held per family membership:

```Python
# Define family-scoped user attributes (a separate set from the plain user custom attributes)
descope_client.mgmt.user.create_family_scoped_custom_attributes(
    [CustomAttribute("nickname", 1, display_name="Nickname")]
)
attributes = descope_client.mgmt.user.load_family_scoped_custom_attributes()["data"]
descope_client.mgmt.user.delete_family_scoped_custom_attributes(["nickname"])

# Create a user straight into a family. family_associations is also accepted by
# create_test_user, invite, update, patch and on UserObj for batch operations.
descope_client.mgmt.user.create(
    login_id="guardian@example.com",
    email="guardian@example.com",
    family_associations=[
        AssociatedFamily("my-family-id", ["Family Admin"], {"nickname": "Mom"}),
    ],
)

# Add a user to families. For a family the user already belongs to, given roles and
# family-scoped attributes are merged, and omitting them leaves the existing values unchanged.
descope_client.mgmt.user.add_families(
    login_id="guardian@example.com",
    family_associations=[AssociatedFamily("my-family-id", family_scoped_attributes={"nickname": "Mommy"})],
)

# Remove a user from families
descope_client.mgmt.user.remove_families(login_id="guardian@example.com", family_ids=["my-family-id"])

# Search users by family, optionally only dependents
users = descope_client.mgmt.user.search_all(family_ids=["my-family-id"], dependent=True)["users"]
```

User responses include `dependent` (whether the user is a family dependent) and `userFamilies`, a list of
`{"familyId", "roleNames", "permissions", "familyScopedAttributes"}` entries.

A dependent is a user with no login credentials of their own, managed by the family's members. Family members
holding the "Family Impersonate Dependents" permission in the family can impersonate its dependents:

```Python
# Create a dependent. The login ID is derived from the name when omitted - the email and
# phone are never used as the login ID, since a dependent may share them with their guardian.
dependent = descope_client.mgmt.family.create_dependent(
    family_id="my-family-id",
    name="Demo Kid",
    family_scoped_attributes={"nickname": "Kiddo"},
)["user"]

# Impersonate the dependent, optionally scoping the session to the dependent's family
jwt = descope_client.mgmt.family.impersonate_dependent(
    impersonator_user_id_or_login_id="guardian@example.com",
    dependent_login_id=dependent["loginIds"][0],
    selected_family="my-family-id",
)

# Stop impersonating and return to the family member's own session
jwt = descope_client.mgmt.family.stop_impersonation(jwt)

# Delete a dependent. The family is inferred from the dependent. Regular family members
# are removed with user.remove_families instead.
descope_client.mgmt.family.delete_dependent(user_id=dependent["userId"])
```

For a complete end-to-end example, see [samples/management/family_sample_app.py](https://github.com/descope/python-sdk/blob/main/samples/management/family_sample_app.py).

### Manage Access Keys

You can create, update, delete or load access keys, as well as search according to filters:

```Python
# An access key must have a name and expiration, other fields are optional.
# Roles should be set directly if no tenants exist, otherwise set
# on a per-tenant basis.
# If user_id is supplied, then authorization would be ignored, and access key would be bound to the users authorization.
# If description is supplied, then the access key will hold a descriptive text.
# If permitted_ips is supplied, then the access key can only be used from that list of IP addresses or CIDR ranges
create_resp = descope_client.mgmt.access_key.create(
    name="name",
    expire_time=1677844931,
    key_tenants=[
        AssociatedTenant("my-tenant-id", ["role-name1"]),
    ],
    description="this is my access key",
    permitted_ips=['10.0.0.1', '192.168.1.0/24'],
    custom_attributes={'attrName': 'attrValue'},
)
key = create_resp["key"]
cleartext = create_resp["cleartext"] # make sure to save the returned cleartext securely. It will not be returned again.

# An access key can be bound to a resource and a selection of the resource's permission scopes.
# Every exchange puts the permissions the selected scopes resolve to in the session token, with
# the token's aud set to the resource's URIs. For a key bound to a user, the permissions are capped
# by the user's current permissions. A key bound to a resource has no roles. To bind the key to a
# user too, add user_id="user-id"; the resource of such a key can't be removed later.
create_resp = descope_client.mgmt.access_key.create(
    name="name",
    resource=AccessKeyResource("resource-id", ["read", "write"]),
)

# Load a specific access key
access_key_resp = descope_client.mgmt.access_key.load("key-id")
access_key = access_key_resp["key"]

# Search all access keys, optionally according to a tenant filter
keys_resp = descope_client.mgmt.access_key.search_all_access_keys(tenant_ids=["my-tenant-id"], bound_user_id='buid',
        creating_user='cu', custom_attributes={'attrName': 'attrValue'})
keys = keys_resp["keys"]
    for key in keys:
        # Do something

# Update will override all fields as is. Use carefully.
descope_client.mgmt.access_key.update(
    id="key-id",
    name="new name",
    custom_claims={"k1":"v1"},
    permitted_ips=['10.0.0.1', '192.168.1.0/24'],
    custom_attributes={'attrName': 'attrValue'},
)

# Update can change the key's resource. Leaving it out keeps the resource and scopes as they are.
# Replace the scopes of the key's current resource:
descope_client.mgmt.access_key.update(
    id="key-id",
    name="name",
    resource=AccessKeyResource(scopes=["read"]),
)
# Bind the key to another resource (or a key without roles to a resource). update cannot change roles,
# so a key that has roles cannot be bound to a resource; create a new key with the resource instead:
descope_client.mgmt.access_key.update(
    id="key-id",
    name="name",
    resource=AccessKeyResource("other-resource-id", ["read"]),
)
# Remove the resource explicitly, turning the key back into a regular key without roles (update
# cannot add roles). Not allowed for a key bound to a user. An empty AccessKeyResource() or an
# empty scopes list never removes the resource.
descope_client.mgmt.access_key.update(
    id="key-id",
    name="name",
    remove_resource=True,
)

# Access keys can be deactivated to prevent usage. This can be undone using "activate".
descope_client.mgmt.access_key.deactivate("key-id")

# Disabled access keys can be activated once again.
descope_client.mgmt.access_key.activate("key-id")

# Access key deletion cannot be undone. Use carefully.
descope_client.mgmt.access_key.delete("key-id")
```

Exchange the access key and provide optional access key login options:

```python
loc = AccessKeyLoginOptions(custom_claims={"k1": "v1"})
jwt_response = descope_client.exchange_access_key(access_key="accessKey", login_options=loc)

# A key bound to a resource gets a token whose aud is the resource's URIs, so the token
# must be validated against one of them. Pass one of the resource's URIs as the resource
# option: it must match exactly, or the exchange fails, and it is then used as the audience.
loc = AccessKeyLoginOptions(resource="https://api.example.com")
jwt_response = descope_client.exchange_access_key(access_key="accessKey", login_options=loc)

# Without the resource option, pass the audience to validate against yourself.
jwt_response = descope_client.exchange_access_key(access_key="accessKey", audience="https://api.example.com")
```

### Manage SCIM Access Keys

You can create, rotate, update, revoke, activate and load the SCIM access keys of a tenant. Each key
belongs to one SSO configuration of the tenant: omitting `sso_id` targets the tenant's default
configuration, not every configuration (except for `load`, which then returns the keys of every
configuration).

```python
from descope import SCIMKeyRevokeMode

# Create a SCIM access key. The cleartext is the bearer token to configure in the identity
# provider, alongside the returned scimUrl. It is only visible once. Save it immediately.
# expire_time is in epoch seconds, omitted or 0 means the key never expires.
resp = descope_client.mgmt.scim_key.create(
    tenant_id="tenant-id",
    sso_id="sso-id",
    name="okta",
    permitted_ips=["10.0.0.0/8"],
)
cleartext = resp["cleartext"]
scim_url = resp["scimUrl"]
key = resp["key"]

# Rotate: create a new key and revoke the existing keys of the same SSO configuration.
# permitted_ips=None keeps the IPs of the replaced key, [] clears them, a list replaces them.
# expire_time is never inherited from the replaced key.
# SCIMKeyRevokeMode.DEACTIVATE keeps the replaced keys so they can be activated again later,
# the default SCIMKeyRevokeMode.DELETE deletes them.
resp = descope_client.mgmt.scim_key.rotate(
    tenant_id="tenant-id",
    sso_id="sso-id",
    revoke_mode=SCIMKeyRevokeMode.DEACTIVATE,
)
revoked_key_ids = resp.get("revokedKeyIds", [])

# Update the expiry and permitted IPs of a key. Arguments left as None keep their current value.
# expire_time=0 makes the key never expire, permitted_ips=[] removes the key's own IPs.
descope_client.mgmt.scim_key.update(
    tenant_id="tenant-id",
    key_id="key-id",
    sso_id="sso-id",
    expire_time=0,
    permitted_ips=[],
)

# Load the SCIM keys of a tenant, metadata only.
keys_resp = descope_client.mgmt.scim_key.load(tenant_id="tenant-id", sso_id="sso-id")
for scim_key in keys_resp.get("keys", []):
    key = scim_key["key"]
    sso_id = scim_key["ssoId"]

# Revoke every SCIM key of the SSO configuration. This stops SCIM provisioning for it.
descope_client.mgmt.scim_key.revoke(
    tenant_id="tenant-id",
    sso_id="sso-id",
    revoke_mode=SCIMKeyRevokeMode.DEACTIVATE,
)

# Activate keys that were deactivated. Deleted keys cannot be restored.
descope_client.mgmt.scim_key.activate(tenant_id="tenant-id", key_ids=["key-id"], sso_id="sso-id")
```

### Manage SSO Setting

You can manage SSO settings and map SSO group roles and user attributes.

```Python
# You can load all tenant SSO settings
sso_settings_res = descope_client.mgmt.sso.load_settings("tenant-id")

# import based on your configuration needs:
from descope import (
    SSOOIDCSettings,
    OIDCAttributeMapping,
    SSOSAMLSettings,
    AttributeMapping,
    RoleMapping,
    SSOSAMLSettingsByMetadata,
    FGAGroupMappingRelation,
)

# You can Configure SSO SAML settings for a tenant manually.
settings = SSOSAMLSettings(
    idp_url="https://dummy.com/saml",
    idp_entity_id="entity1234",
    idp_cert="my certificate",
    attribute_mapping=AttributeMapping(
        name="name",
        given_name="givenName",
        middle_name="middleName",
        family_name="familyName",
        picture="picture",
        email="email",
        phone_number="phoneNumber",
        group="groups",
    ),
    role_mappings=[RoleMapping(groups=["grp1"], role="rl1")],
)
descope_client.mgmt.sso.configure_saml_settings(
    tenant_id,  # Which tenant this configuration is for
    settings,  # The SAML settings
    redirect_url="https://your.domain.com",  # Global redirection after successful authentication
    domains=["tenant-users.com"],  # Users authentication with these domains will be logged in to this tenant
)

# You can Configure SSO SAML settings for a tenant by fetching them from an IDP metadata URL.
settings = SSOSAMLSettingsByMetadata(
    idp_metadata_url="https://dummy.com/metadata",
    attribute_mapping=AttributeMapping(
        name="myName",
        given_name="givenName",
        middle_name="middleName",
        family_name="familyName",
        picture="picture",
        email="email",
        phone_number="phoneNumber",
        group="groups",
    ),
    role_mappings=[RoleMapping(groups=["grp1"], role="rl1")],
)
descope_client.mgmt.sso.configure_saml_settings_by_metadata(
    tenant_id,  # Which tenant this configuration is for
    settings,  # The SAML settings
    redirect_url="https://your.domain.com",  # Global redirection after successful authentication
    domains=["tenant-users.com"],  # Users authentication with these domains will be logged in to this tenant
)

# default_fga_relations grants FGA relations to every user who logs in through this SSO configuration when no FGA
# group mapping applies. It works the same on SSOSAMLSettingsByMetadata, SSOOIDCSettings and XAASettings.
# None keeps the stored relations; an empty list clears them.
settings = SSOSAMLSettings(
    idp_url="https://dummy.com",
    idp_entity_id="my-idp-entity-id",
    idp_cert="my-idp-certificate",
    default_fga_relations=[FGAGroupMappingRelation(resource="doc-1", relation_definition="viewer", namespace="doc")],
)

# Descope signs the SAML AuthnRequest it sends to the IdP. A few IdPs reject a signed request because
# their trusted provider entry holds no signing certificate for Descope - pass disable_sign_request
# (available on both settings classes above) to send the request unsigned for that configuration only.
settings = SSOSAMLSettings(
    idp_url="https://dummy.com",
    idp_entity_id="my-idp-entity-id",
    idp_cert="my-idp-certificate",
    disable_sign_request=True,
)

# A SAML assertion's audience must match the configuration's SP entity ID. For an IdP that sends a different audience
# and cannot be changed, list the extra values it may send in accepted_audiences (both settings classes above take it).
# Values match exactly (surrounding whitespace ignored), and "" accepts an empty audience. Up to 20 values.
# Omitted (None) keeps the stored values, a list replaces them, and an empty list clears them.
# load_settings returns them under "saml" as "acceptedAudiences".
settings = SSOSAMLSettingsByMetadata(
    idp_metadata_url="https://dummy.com/metadata",
    accepted_audiences=["https://idp-sends-this-audience.com"],
)

# SAML Single Logout (SLO), off by default, lets a logout with sso_logout=True log the user out at the IdP too
# (see Logging Out). Both settings classes above take it. Omitted (None) keeps the stored value.
# load_settings returns it under "saml", along with "spSingleLogoutUrl": Descope's single logout URL to set in the IdP.
settings = SSOSAMLSettingsByMetadata(
    idp_metadata_url="https://dummy.com/metadata",
    single_logout_enabled=True,
    idp_single_logout_url="https://dummy.com/slo",  # Optional, the IdP's SingleLogoutService URL. Empty string: from the IdP metadata
)

# You can Configure SSO OIDC settings for a tenant manually.
settings = SSOOIDCSettings(
    name="myProvider",
    client_id="myId",
    client_secret="secret",
    redirect_url="https://your.domain.com",
    auth_url="https://dummy.com/auth",
    token_url="https://dummy.com/token",
    user_data_url="https://dummy.com/userInfo",
    scope=["openid", "profile", "email"],
    attribute_mapping=OIDCAttributeMapping(
        login_id="subject",
        name="name",
        given_name="givenName",
        middle_name="middleName",
        family_name="familyName",
        email="email",
        verified_email="verifiedEmail",
        username="username",
        phone_number="phoneNumber",
        verified_phone="verifiedPhone",
        picture="picture",
    ),
    use_pkce=True,  # Optional, send a PKCE code challenge to the IdP; omit (None) to keep the stored value
)
descope_client.mgmt.sso.configure_oidc_settings(
    tenant_id,  # Which tenant this configuration is for
    settings,  # The OIDC provider settings
    domains=["tenant-users.com"],  # Users authentication with these domains will be logged in to this tenant
)

# You can disable an SSO configuration without deleting it, and enable it again later.
# Its settings, mappings and domains are kept, so re-enabling needs no payload.
descope_client.mgmt.sso.configure_auth_type(
    tenant_id,  # Which tenant the configuration belongs to
    "none",  # "none" disables it; "saml" or "oidc" enable it on that protocol
    sso_id="my-sso-id",  # Optional, omit for the tenant's default SSO configuration
)

# DEPRECATED (use load_settings(..) function instead)
# You can get SSO settings for a tenant
sso_settings_res = descope_client.mgmt.sso.get_settings("tenant-id")

# DEPRECATED (use configure_saml_settings(..) function instead)
# You can configure SSO settings manually by setting the required fields directly
descope_client.mgmt.sso.configure(
    tenant_id,  # Which tenant this configuration is for
    idp_url="https://idp.com",
    entity_id="my-idp-entity-id",
    idp_cert="<your-cert-here>",
    redirect_url="https://your.domain.com",  # Global redirection after successful authentication
    domains=["tenant-users.com"],  # Users authentication with these domains will be logged in to this tenant
)

# DEPRECATED (use configure_saml_settings_by_metadata(..) function instead)
# Alternatively, configure using an SSO metadata URL
descope_client.mgmt.sso.configure_via_metadata(
    tenant_id,  # Which tenant this configuration is for
    idp_metadata_url="https://idp.com/my-idp-metadata",
    redirect_url="",  # Redirect URL will have to be provided in every authentication call
    domains=None,  # Remove the current domains configuration if a value was previously set
)

# DEPRECATED (use configure_saml_settings() or configure_saml_settings_by_metadata(..) functions instead)
# Map IDP groups to Descope roles, or map user attributes.
# This function overrides any previous mapping (even when empty). Use carefully.
descope_client.mgmt.sso.mapping(
    tenant_id,  # Which tenant this mapping is for
    role_mappings=[RoleMapping(["IDP_ADMIN"], "Tenant Admin")],
    attribute_mapping=AttributeMapping(name="IDP_NAME", phone_number="IDP_PHONE"),
)
```

Note: Certificates should have a similar structure to:

```
-----BEGIN CERTIFICATE-----
Certificate contents
-----END CERTIFICATE-----
```

### Manage Permissions

You can create, update, delete or load permissions:

```Python
# You can optionally set a description for a permission.
descope_client.mgmt.permission.create(
    name="My Permission",
    description="Optional description to briefly explain what this permission allows."
)

# Create a batch of permissions in a single atomic transaction.
descope_client.mgmt.permission.create_batch(
    permissions=[
        {"name": "Permission 1", "description": "First permission"},
        {"name": "Permission 2", "description": "Second permission"},
    ]
)

# Update will override all fields as is. Use carefully.
descope_client.mgmt.permission.update(
    name="My Permission",
    new_name="My Updated Permission",
    description="A revised description"
)

# Update a batch of permissions in a single atomic transaction.
descope_client.mgmt.permission.update_batch(
    permissions=[
        {"name": "Permission 1", "newName": "Updated Permission 1", "description": "Updated description"},
    ]
)

# Permission deletion cannot be undone. Use carefully.
descope_client.mgmt.permission.delete("My Updated Permission")

# Delete a batch of permissions in a single atomic transaction. Cannot be undone. Use carefully.
descope_client.mgmt.permission.delete_batch(["Permission 1", "Permission 2"])

# Load all permissions
permissions_resp = descope_client.mgmt.permission.load_all()
permissions = permissions_resp["permissions"]
    for permission in permissions:
        # Do something
```

### Manage Roles

You can create, update, delete or load roles:

```Python
# You can optionally set a description and associated permission for a roles.
descope_client.mgmt.role.create(
    name="My Role",
    description="Optional description to briefly explain what this role allows.",
    permission_names=["My Updated Permission"],
    tenant_id="Optionally scope this role for this specific tenant. If left empty, the role will be available to all tenants.",
    default=False,  # Optional, marks this role as default role
    private=False  # Optional, marks this role as private role
)

# Create a batch of roles in a single atomic transaction.
descope_client.mgmt.role.create_batch(
    roles=[
        {"name": "Role 1", "description": "First role", "permissionNames": ["Permission 1"]},
        {"name": "Role 2", "description": "Second role", "permissionNames": ["Permission 2"], "default": True},
    ]
)

# Update will override all fields as is. Use carefully.
descope_client.mgmt.role.update(
    name="My Role",
    new_name="My Updated Role",
    description="A revised description",
    permission_names=["My Updated Permission", "Another Permission"],
    tenant_id="The tenant ID to which this role is associated, leave empty, if role is a global one",
    default=False,  # Optional, marks this role as default role
    private=True  # Optional, marks this role as private role
)

# Update a batch of roles in a single atomic transaction.
descope_client.mgmt.role.update_batch(
    roles=[
        {"name": "Role 1", "newName": "Updated Role 1", "description": "Updated description", "permissionNames": ["Permission 1"]},
    ]
)

# Delete a batch of roles in a single atomic transaction. This action is irreversible. Use carefully.
descope_client.mgmt.role.delete_batch(
    roles=["Role 1", "Role 2"],
    tenant_id="<tenant_id>",  # Optional, the tenant the roles belong to
)

# Role objects are also accepted, as long as they all belong to the same tenant.
descope_client.mgmt.role.delete_batch(
    roles=[
        {"name": "Role 1"},
        {"name": "Role 2", "tenantId": "<tenant_id>"},
    ]
)

# Roles can also be deleted in a batch by their IDs.
descope_client.mgmt.role.delete_batch_by_ids(
    role_ids=["<role_id_1>", "<role_id_2>"],
    tenant_id="<tenant_id>",  # Optional, the tenant the roles belong to
)

# Role deletion cannot be undone. Use carefully.
descope_client.mgmt.role.delete("My Updated Role", "<tenant_id>")

# Load all roles
roles_resp = descope_client.mgmt.role.load_all()
roles = roles_resp["roles"]
    for role in roles:
        # Do something

# Search roles
roles_resp = descope_client.mgmt.role.search(["t1", "t2"], ["r1", "r2"])
roles = roles_resp["roles"]
    for role in roles:
        # Do something
```

### Manage Flows and Theme

You can list your flows and also import and export flows and screens, or the project theme:

```Python
# List all project flows
flows_resp = descope_client.mgmt.flow.list_flows()
print(f'Total number of flows: {flows_resp["total"]}')
flows = flows_resp["flows"]
for flow in flows:
    # Do something

# Delete flows by ids
descope_client.mgmt.flow.delete_flows(
    flow_ids=["flow-1", "flow-2"],
)

# Export a selected flow by id for the flow and matching screens.
exported_flow_and_screens = descope_client.mgmt.flow.export_flow(
    flow_id="sign-up-or-in",
)

# Import a given flow and screens to the flow matching the id provided.
imported_flow_and_screens = descope_client.mgmt.flow.import_flow(
    flow_id="sign-up-or-in",
    flow={},
    screens=[]
)

# Export your project theme.
exported_theme = descope_client.mgmt.flow.export_theme()

# Import a theme to your project.
imported_theme = descope_client.mgmt.flow.import_flow(
    theme={}
)

# Run a flow with the given flow id and options.
# You can use the FlowRunOptions class or pass a dict directly.
from descope import FlowRunOptions

# Using FlowRunOptions class
result = descope_client.mgmt.flow.run_flow(
    flow_id="my-flow-id",
    options=FlowRunOptions(
        input={"key": "value"},
        preview=True,
        tenant="tenant-id",
    ),
)

# Or using a dict
result = descope_client.mgmt.flow.run_flow(
    flow_id="my-flow-id",
    options={
        "input": {"key": "value"},
        "preview": True,
        "tenant": "tenant-id",
    },
)

# Run a flow asynchronously for long-running flows.
# This returns immediately with an execution ID that can be used to check the result later.
from descope import FlowRunOptions

# Start an async flow run
async_result = descope_client.mgmt.flow.run_flow_async(
    flow_id="my-flow-id",
    options=FlowRunOptions(
        flow_input={"key": "value"},
        preview=True,
        tenant="tenant-id",
    ),
)
execution_id = async_result["executionId"]

# Or using a dict
async_result = descope_client.mgmt.flow.run_flow_async(
    flow_id="my-flow-id",
    options={
        "input": {"key": "value"},
        "preview": True,
        "tenant": "tenant-id",
    },
)
execution_id = async_result["executionId"]

# Check the result of an async flow execution
# Poll this endpoint until the flow completes
result = descope_client.mgmt.flow.get_flow_async_result(
    execution_id=execution_id,
)
```

### Query SSO Groups

You can query SSO groups:

```Python
# Load all groups for a given tenant id
groups_resp = descope_client.mgmt.group.load_all_groups(
    tenant_id="tenant-id",
)

# Load only the groups that came from a specific SSO configuration (each returned group
# carries an "ssoId" field identifying its origin; use "default_ssoid" for the tenant's
# default SSO configuration)
groups_resp = descope_client.mgmt.group.load_all_groups(
    tenant_id="tenant-id",
    sso_id="sso-config-id",
)

# Load all groups for the given user IDs (can be found in the user's JWT)
groups_resp = descope_client.mgmt.group.load_all_groups_for_members(
    tenant_id="tenant-id",
    user_ids=["user-id-1", "user-id-2"],
)

# Load all groups for the given user's login IDs (used for sign-in)
groups_resp = descope_client.mgmt.group.load_all_groups_for_members(
    tenant_id="tenant-id",
    login_ids=["login-id-1", "login-id-2"],
)

# Load all group's members by the given group id
groups_resp = descope_client.mgmt.group.load_all_group_members(
    tenant_id="tenant-id",
    group_id="group-id,
)

for group in groups_resp:
    # Do something
```

### Manage Custom Groups

Custom groups are tenant groups that are managed only through Descope. Unlike SSO groups, which come from an IdP (SCIM or SSO login), they are never changed by an IdP. A custom group has a name, a description, roles, optional FGA relations and members. Every member of a custom group has the group's roles in the group's tenant.

The functions in [Query SSO Groups](#query-sso-groups) also return custom groups: their `source` is `custom`, their `ssoId` is empty, and they carry `description`, `roleNames` and `fgaRelations`.

You can create, update, delete or import custom groups, and manage their members and roles:

```Python
from descope import FGAGroupMappingRelation

# Create a custom group in a tenant. Only the tenant ID and the name are required.
# The name must be unique among the tenant's custom groups.
group_resp = descope_client.mgmt.group.create(
    tenant_id="tenant-id",
    name="Engineering",
    description="All engineers",
    role_names=["Editor"],  # Project level roles or roles of the same tenant
    user_ids=["user-id-1", "user-id-2"],  # Every member must already be a member of the tenant
    login_ids=["login-id-3"],
    fga_relations=[
        FGAGroupMappingRelation(resource="doc1", relation_definition="viewer", namespace="doc"),
    ],
)
group = group_resp["group"]
group_id = group["id"]

# Update will override the name, description, roles and FGA relations as is. Use carefully.
# Pass the current values to keep them. The members are not changed.
group_resp = descope_client.mgmt.group.update(
    tenant_id="tenant-id",
    group_id=group_id,
    name="R&D",
    description="A revised description",
    role_names=["Editor", "Viewer"],
    fga_relations=group.get("fgaRelations"),  # The relations of a loaded group can be passed back as is
)

# Add members to a group by their user IDs and / or login IDs, up to 1,000 members per call.
# Adding a user that is already a member is not an error.
group_resp = descope_client.mgmt.group.add_members(
    tenant_id="tenant-id",
    group_id=group_id,
    user_ids=["user-id-4"],
    login_ids=["login-id-5"],
)

# Remove members from a group by their user IDs and / or login IDs.
# Removing a user that is not a member is not an error.
group_resp = descope_client.mgmt.group.remove_members(
    tenant_id="tenant-id",
    group_id=group_id,
    user_ids=["user-id-1"],
)

# Add roles to a group. Adding a role the group already has is not an error.
group_resp = descope_client.mgmt.group.add_roles(
    tenant_id="tenant-id",
    group_id=group_id,
    role_names=["Auditor"],
)

# Remove roles from a group. Removing a role the group does not have is not an error.
group_resp = descope_client.mgmt.group.remove_roles(
    tenant_id="tenant-id",
    group_id=group_id,
    role_names=["Viewer"],
)

# Import a batch of up to 100 groups. A group whose name already exists among the tenant's custom groups
# is updated additively (its roles and members are added, nothing is removed), otherwise it is created.
# Running the same import again therefore does not create duplicates.
import_resp = descope_client.mgmt.group.import_groups(
    groups=[
        {
            "tenantId": "tenant-id",
            "name": "Engineering",
            "description": "All engineers",
            "roleNames": ["Editor"],
            "userIds": ["user-id-1"],
            "loginIds": ["login-id-3"],
        },
        {"tenantId": "tenant-id", "name": "Sales"},
    ]
)

# There is one result per group, in the same order. A group that failed does not fail the others.
for result in import_resp["results"]:
    if result.get("failure"):
        # Handle the group that failed to import
    else:
        # result["groupId"] was created if result.get("created") is True, otherwise it was updated

# Group deletion cannot be undone. Use carefully.
# The members lose the roles they only had through the group.
descope_client.mgmt.group.delete(tenant_id="tenant-id", group_id=group_id)
```

### Manage JWTs

You can add custom claims to a valid JWT.

```python
updated_jwt = descope_client.mgmt.jwt.update_jwt(
    jwt="original-jwt",
    custom_claims={"custom-key1": "custom-value1", "custom-key2": "custom-value2"},
)
```

Generate a JWT for a user, simulating a signin request.

```python
jwt_response = descope_client.mgmt.jwt.sign_in(login_id="dummy")
```

Generate a JWT for a user, simulating a signup request.

```python
jwt_response = descope_client.mgmt.jwt.sign_up(login_id="dummy")
```

Generate a JWT for a user, simulating a signup or in request.

```python
jwt_response = descope_client.mgmt.jwt.sign_up_or_in(login_id="dummy")
```

### Impersonate

You can impersonate to another user
The impersonator user must have the `impersonation` permission in order for this request to work.
The response would be a refresh JWT of the impersonated user

```python
refresh_jwt = descope_client.mgmt.jwt.impersonate(
    impersonator_id="<Login ID impersonator>",
    login_id="<Login ID of impersonated person>",
    validate_consent=True,
    custom_claims={"key1": "value1"},
    tenant_id="<One of the tenants the impersonated user belongs to>",
)
```

# Note 1: The generate code/link functions, work only for test users, will not work for regular users.

# Note 2: In case of testing sign-in / sign-up operations with test users, need to make sure to generate the code prior calling the sign-in / sign-up operations.

### Embedded links

Embedded links can be created to directly receive a verifiable token without sending it.

This token can then be verified using the magic link 'verify' function, either directly or through a flow.

```python
token = descope_client.mgmt.user.generate_embedded_link("desmond@descope.com", {"key1": "value1"}, 120)
```

### Audit

You can perform an audit search for either specific values or full-text across the fields. Audit search is limited to the last 30 days.
Below are some examples. For a full list of available search criteria options, see the function documentation.

```python
# Full text search on last 10 days
audits = descope_client.mgmt.audit.search(text="some-text", from_ts=datetime.now(timezone.utc) - timedelta(days=10))
# Search successful logins in the last 30 days
audits = descope_client.mgmt.audit.search(actions=["LoginSucceed"])
```

You can also create audit event with data

```python
await descopeClient.management.audit.create_event(
    action="pencil.created",
    type="info", # info/warn/error
    actor_id="UXXX",
    tenant_id="tenant-id"
    data={"some": "data"}
)
```

### Manage FGA (Fine-grained Authorization)

Descope supports full relation based access control (ReBAC) using a zanzibar like schema and operations.
A schema is comprized of types (entities like documents, folders, orgs, etc.) and each type has relation definitions and permission to define relations to other types.

A simple example for a file system like schema would be:

```yaml
model AuthZ 1.0

type user

type org
  relation member: user
  relation parent: org

type folder
  relation parent: folder
  relation owner: user | org#member
  relation editor: user
  relation viewer: user

  permission can_create: owner | parent.owner
  permission can_edit: editor | can_create
  permission can_view: viewer | can_edit

type doc
  relation parent: folder
  relation owner: user | org#member
  relation editor: user
  relation viewer: user

  permission can_create: owner | parent.owner
  permission can_edit: editor | can_create
  permission can_view: viewer | can_edit
```

Descope SDK allows you to fully manage the schema and relations as well as perform simple (and not so simple) checks regarding the existence of relations.

```python
# Save schema (where schema is an str as defined above)
descope_client.mgmt.fga.save_schema(schema)

# Create a relation between a resource and user
descope_client.mgmt.fga.create_relations(
    [
        {
            "resource": "some-doc",
            "resourceType": "doc",
            "relation": "owner",
            "target": "u1",
            "targetType": "user",
        }
    ]
)

# Check if target has a relevant relation
# The answer should be true because an owner can also view
relations = descope_client.mgmt.fga.check(
    [
        {
            "resource": "some-doc",
            "resourceType": "doc",
            "relation": "owner",
            "target": "u1",
            "targetType": "user",
        }
    ]
)
```

Response times of repeated FGA `check` calls, especially in high volume scenarios, can be reduced to sub-millisecond scales by re-directing the calls to a Descope FGA Cache Proxy running in the same backend cluster as your application.
After setting up the proxy server via the Descope provided Docker image, set the `fga_cache_url` parameter to be equal to the proxy URL to enable its use in the SDK, as shown in the example below:

```python
# Initialize client with FGA cache URL
descope_client = DescopeClient(
    project_id="<Project ID>",
    management_key="<Management Key>",
    fga_cache_url="https://10.0.0.4",  # example FGA Cache Proxy URL, running inside the same backend cluster
)
```

When the `fga_cache_url` is configured, the following FGA methods will automatically use the cache proxy instead of the default Descope API:

- `save_schema`
- `create_relations`
- `delete_relations`
- `check`

Other FGA operations like `load_schema` will continue to use the standard Descope API endpoints.

### Manage Project

You can change the project name, as well as clone the current project to
create a new one.

```python
# Change the project name
descope_client.mgmt.project.change_name("new-project-name")

# Change project's tags
descope_client.mgmt.project.update_tags(["new", "python"])

# Clone the current project, including its settings and configurations.
# Note that this action is supported only with a pro license or above.
# Users, tenants and access keys are not cloned.
clone_resp = descope_client.mgmt.project.clone("new-project-name")
```

You can manage your project's settings and configurations by exporting your
project's environment. You can also import previously exported data into
the same project or a different one.

```python
# Exports the current state of the project
export = descope_client.mgmt.project.export_project()

# Import the previously exported data into the current project
descope_client.mgmt.project.import_project(export)
```

### Manage SSO Applications

You can create, update, delete or load sso applications:

```python
# Create OIDC SSO application
descope_client.mgmt.sso_application.create_oidc_application(
    name="My First sso app",
	login_page_url="http://dummy.com",
	id="my-custom-id", # This is optional.
	client_type="confidential", # "confidential" or "public". If omitted, the account's default is used.
	back_channel_logout_url="https://dummy.com/backchannel-logout", # Optional
	notify_on_force_logout=True, # Optional: send the app's back-channel logout URL a logout token when the user is force logged out.
)

# Create SAML SSO application
descope_client.mgmt.sso_application.create_saml_application(
    name="My First sso app",
	login_page_url="http://dummy.com",
	id="my-custom-id", # This is optional.
	use_metadata_info=True,
	metadata_url="http://dummy.com/metadata,
	default_relay_state="relayState",
	force_authentication=False,
	logout_redirect_url="http://dummy.com/logout",
	# Optional SAML Single Logout (SLO): the SP can log the user out with a signed LogoutRequest,
	# and it is sent one when a logout reaches the user's applications
	single_logout_enabled=True,
	single_logout_propagation="allApps", # "none" (default) or "allApps"
	single_logout_scope="session", # "session" or "allSessions"
	notify_on_force_logout=True, # also send it a LogoutRequest on a force logout (requires the "soap" binding)
)

# Update OIDC SSO application
# Update will override all fields as is. Use carefully.
descope_client.mgmt.sso_application.update_oidc_application(
    id="my-custom-id",
    name="My First sso app",
    login_page_url="http://dummy.com",
    client_type="confidential", # Update overrides all fields, so pass the app's current client type.
    back_channel_logout_url="https://dummy.com/backchannel-logout", # An update without it clears it.
)

# Update SAML SSO application
# Update will override all fields as is. Use carefully.
descope_client.mgmt.sso_application.update_saml_application(
    id="my-custom-id",
    name="My First sso app",
    login_page_url="http://dummy.com",
	use_metadata_info=False,
	entity_id="ent1234",
	acs_url="http://dummy.com/acs,
	certificate="my cert"
)

# SSO application deletion cannot be undone. Use carefully.
descope_client.mgmt.sso_application.delete("my-custom-id")

# Load SSO application by id
app_resp = descope_client.mgmt.sso_application.load("my-custom-id")

# Load all SSO applications
apps_resp = descope_client.mgmt.sso_application.load_all()
apps = apps_resp["apps"]
    for app in apps:
        # Do something
```

### Manage Outbound Applications

You can create, update, delete, load outbound applications and fetch tokens for them:

```python
# Create a basic outbound application
response = descope_client.mgmt.outbound_application.create_application(
    name="my new app",
    description="my desc",
    client_secret="secret123",  # Optional
    id="my-custom-id",  # Optional
)
app_id = response["app"]["id"]

# Create a full OAuth outbound application with all parameters
from descope.management.common import URLParam, AccessType, PromptType

# Create URL parameters for authorization
auth_params = [
    URLParam("response_type", "code"),
    URLParam("client_id", "my-client-id"),
    URLParam("redirect_uri", "https://myapp.com/callback")
]

# Create URL parameters for token endpoint
token_params = [
    URLParam("grant_type", "authorization_code"),
    URLParam("client_id", "my-client-id")
]

# Create prompt types
prompts = [PromptType.LOGIN, PromptType.CONSENT]

full_app = descope_client.mgmt.outbound_application.create_application(
    name="My OAuth App",
    description="A full OAuth outbound application",
    logo="https://example.com/logo.png",
    id="my-custom-id",  # Optional custom ID
    client_secret="my-secret-key",
    client_id="my-client-id",
    discovery_url="https://accounts.google.com/.well-known/openid_configuration",
    authorization_url="https://accounts.google.com/o/oauth2/v2/auth",
    authorization_url_params=auth_params,
    token_url="https://oauth2.googleapis.com/token",
    token_url_params=token_params,
    revocation_url="https://oauth2.googleapis.com/revoke",
    default_scopes=["https://www.googleapis.com/auth/userinfo.profile"],
    default_redirect_url="https://myapp.com/callback",
    callback_domain="myapp.com",
    pkce=True,  # Enable PKCE
    access_type=AccessType.OFFLINE,  # Request refresh tokens
    prompt=prompts,
)

# Create an outbound application that uses Dynamic Client Registration (DCR) instead.
# DCR registration only happens on create: the provider issues its own client_id/client_secret
# and overwrites authorization_url, token_url, revocation_url, pkce and default_scopes with its
# response, so don't set those fields when use_dcr is True.
dcr_app = descope_client.mgmt.outbound_application.create_application(
    name="My DCR App",
    description="An outbound application registered via Dynamic Client Registration",
    use_dcr=True,
    dcr_url="https://auth.example.com/register",
)

# Update an outbound application with all parameters
# Update will override all fields as is. Use carefully.
# Update never performs DCR registration - it only runs on create. useDcr/dcrUrl are always sent,
# so an update that omits them turns DCR off; pass back the app's current use_dcr/dcr_url to keep it on.
descope_client.mgmt.outbound_application.update_application(
    id="my-app-id",
    name="my updated app",
    description="updated description",
    logo="https://example.com/logo.png",
    client_secret="new-secret",  # Optional
    client_id="new-client-id",
    discovery_url="https://accounts.google.com/.well-known/openid_configuration",
    authorization_url="https://accounts.google.com/o/oauth2/v2/auth",
    authorization_url_params=auth_params,
    token_url="https://oauth2.googleapis.com/token",
    token_url_params=token_params,
    revocation_url="https://oauth2.googleapis.com/revoke",
    default_scopes=["https://www.googleapis.com/auth/userinfo.profile", "https://www.googleapis.com/auth/userinfo.email"],
    default_redirect_url="https://myapp.com/updated-callback",
    callback_domain="myapp.com",
    pkce=True,
    access_type=AccessType.OFFLINE,
    prompt=[PromptType.LOGIN, PromptType.CONSENT, PromptType.SELECT_ACCOUNT],
)

# Delete an outbound application by id
# Outbound application deletion cannot be undone. Use carefully.
descope_client.mgmt.outbound_application.delete_application("my-app-id")

# Load an outbound application by id
app = descope_client.mgmt.outbound_application.load_application("my-app-id")

# Load all outbound applications
apps_resp = descope_client.mgmt.outbound_application.load_all_applications()
apps = apps_resp["apps"]
for app in apps:
    # Do something with each app

# Fetch user token with specific scopes
user_token = descope_client.mgmt.outbound_application.fetch_token_by_scopes(
    "my-app-id",
    "user-id",
    ["read", "write"],
    {"refreshToken": True},  # Optional
    "tenant-id"  # Optional
)

# Fetch latest user token
latest_user_token = descope_client.mgmt.outbound_application.fetch_token(
    "my-app-id",
    "user-id",
    "tenant-id",  # Optional
    {"forceRefresh": True}  # Optional
)

# Fetch tenant token with specific scopes
tenant_token = descope_client.mgmt.outbound_application.fetch_tenant_token_by_scopes(
    "my-app-id",
    "tenant-id",
    ["read", "write"],
    {"refreshToken": True}  # Optional
)

# Fetch latest tenant token
latest_tenant_token = descope_client.mgmt.outbound_application.fetch_tenant_token(
    "my-app-id",
    "tenant-id",
    {"forceRefresh": True}  # Optional
)

# List the IDs of the outbound apps a user currently holds a valid token for.
# Use this for connection-status views instead of calling fetch_token once per app.
connected = descope_client.mgmt.outbound_application.list_apps_with_user_token(
    "user-id",
    tenant_id="tenant-id",  # Optional
)
# connected => {"appIds": ["app-1", "app-2"]}

# Store a static API key for a user / tenant on an apikey-type outbound app
descope_client.mgmt.outbound_application.upload_user_api_key(
    "my-app-id",
    "user-id",
    "the-users-api-key",
    tenant_id="tenant-id",  # Optional
)
descope_client.mgmt.outbound_application.upload_tenant_api_key(
    "my-app-id",
    "tenant-id",
    "the-tenants-api-key",
)

# Upload (migrate) an existing OAuth token for a user / tenant on an oauth-type outbound app,
# without requiring the user to re-run the OAuth flow.
descope_client.mgmt.outbound_application.upload_user_token(
    "my-app-id",
    "user-id",
    refresh_token="the-refresh-token",
    scopes=["read", "write"],
)
descope_client.mgmt.outbound_application.upload_tenant_token(
    "my-app-id",
    "tenant-id",
    access_token="the-access-token",
)

# Batch upload OAuth tokens (all-or-nothing): inspect "failures" to see rejected items
batch_resp = descope_client.mgmt.outbound_application.batch_upload_user_tokens([
    {"appId": "my-app-id", "userId": "user-1", "accessToken": "token-1"},
    {"appId": "my-app-id", "userId": "user-2", "accessToken": "token-2"},
])
# batch_resp => {"failures": [{"appId": ..., "userId": ..., "errorCode": ..., "reason": ...}, ...]}
```

Fetch outbound application tokens using an inbound application token that includes the "outbound.token.fetch" scope (no management key required)

```python
# Fetch user token with specific scopes
user_token = descope_client.mgmt.outbound_application_by_token.fetch_token_by_scopes(
    "inbound-app-token",
    "my-app-id",
    "user-id",
    ["read", "write"],
    {"refreshToken": True},  # Optional
    "tenant-id",  # Optional
)

# Fetch latest user token
latest_user_token = descope_client.mgmt.outbound_application_by_token.fetch_token(
    "inbound-app-token",
    "my-app-id",
    "user-id",
    "tenant-id",  # Optional
    {"forceRefresh": True},  # Optional
)

# Fetch tenant token with specific scopes
tenant_token = descope_client.mgmt.outbound_application_by_token.fetch_tenant_token_by_scopes(
    "inbound-app-token",
    "my-app-id",
    "tenant-id",
    ["read", "write"],
    {"refreshToken": True},  # Optional
)

# Fetch latest tenant token
latest_tenant_token = descope_client.mgmt.outbound_application_by_token.fetch_tenant_token(
    "inbound-app-token",
    "my-app-id",
    "tenant-id",
    {"forceRefresh": True},  # Optional
)
```

### Manage Third Party Applications

Third party applications let external apps use Descope as an identity provider via OAuth/OIDC.

```python
# Create a third party application (returns the generated id and secret)
resp = descope_client.mgmt.third_party_application.create(
    name="my-app",
    login_page_url="https://my-app.com/login",
    description="My third party app",  # Optional
    approved_callback_urls=["https://my-app.com/callback"],  # Optional
    permissions_scopes=[{"name": "read", "description": "Read access", "values": ["roleA"]}],  # Optional
    force_pkce=True,  # Optional
    client_type="confidential",  # "confidential" or "public". If omitted, the account's default is used.
)
app_id = resp["id"]

# Update will override all fields as is. Use carefully.
descope_client.mgmt.third_party_application.update(
    id=app_id,
    name="my-app",
    login_page_url="https://my-app.com/login",
    client_type="confidential",  # Update overrides all fields, so pass the app's current client type.
)

# Patch only the provided fields
descope_client.mgmt.third_party_application.patch(id=app_id, description="updated")

# Load / load all
app = descope_client.mgmt.third_party_application.load(app_id)
all_apps = descope_client.mgmt.third_party_application.load_all()

# Rotate or fetch the application secret
new_secret = descope_client.mgmt.third_party_application.rotate_secret(app_id)
secret = descope_client.mgmt.third_party_application.get_secret(app_id)

# Create a user consent, e.g. to migrate consents users already granted in another system.
# Scopes are merged into the user's existing consent for the same application and tenant.
consent = descope_client.mgmt.third_party_application.create_consent(
    app_id=app_id,
    user_id="user-id",
    scopes=["openid", "read"],  # Must include the application's mandatory scopes
    tenant_id="tenant-id",  # Optional, the user must be a member of the tenant
    expire_time=1767225600,  # Optional, seconds since the epoch. 0 (default) means never expires
)["consent"]

# Search and delete user consents
consents = descope_client.mgmt.third_party_application.search_consents(app_id=app_id, limit=10)
descope_client.mgmt.third_party_application.delete_consents(app_id=app_id, user_ids=["u1"])
descope_client.mgmt.third_party_application.delete_tenant_consents("tenant-id")

# Application deletion cannot be undone. Use carefully.
descope_client.mgmt.third_party_application.delete(app_id)
descope_client.mgmt.third_party_application.delete_batch([app_id])
```

### Manage Cross-App Access (XAA / ID-JAG)

Cross-App Access (XAA), built on the OAuth identity-assertion authorization grant (ID-JAG), lets a tenant trust external OIDC issuers so a token minted by a trusted issuer can be exchanged for a Descope token (the RFC 7523 `jwt-bearer` grant). XAA trust is configured **per SSO configuration** of a tenant through the SSO management API, addressed by its `sso_id` (omit it, or pass an empty string, for the tenant's default SSO configuration). The trusted issuers are set together with the config-level shared group/role mapping. The exported `XAASettings`, `XAAJWTBearerSettings`, and `XAAIssuerSettings` classes describe the write payload; the same shape is returned by the dedicated Load XAA settings API (`load_xaa_settings` / `load_all_xaa_settings`), not on tenant load.

```python
from descope import AttributeMapping, RoleMapping, XAAIssuerSettings, XAAJWTBearerSettings, XAASettings

# Configure XAA trust for a single SSO configuration ('' / omit sso_id = the default SSO configuration).
descope_client.mgmt.sso.configure_xaa_settings(
    "my-tenant-id",
    XAASettings(
        enabled=True,
        settings=XAAJWTBearerSettings(
            issuers={
                # Key is the trusted issuer URL.
                "https://issuer.example.com": XAAIssuerSettings(
                    jwks_uri="https://issuer.example.com/.well-known/jwks.json",
                    sign_algorithm="RS256",
                    user_info_uri="https://issuer.example.com/userinfo",
                    external_id_field_name="sub",  # assertion claim used as the login id
                    jit_disabled=False,  # JIT provisioning on
                    attribute_mapping=AttributeMapping(
                        email="email",
                        name="name",
                        group="groups",  # assertion claim that carries the user's groups
                    ),
                ),
            },
        ),
        # Config-level shared group/role mapping (shared across SAML / OIDC / SCIM / XAA for this sso_id).
        role_mappings=[RoleMapping(groups=["admins"], role_name="Tenant Admin")],
        default_sso_roles=["Member"],
    ),
    sso_id="",  # optional; omit for the default SSO configuration
)

# Load the XAA settings for a single SSO configuration.
xaa = descope_client.mgmt.sso.load_xaa_settings("my-tenant-id", "")

# Load the XAA settings for every SSO configuration of the tenant.
all_xaa = descope_client.mgmt.sso.load_all_xaa_settings("my-tenant-id")

# Delete the XAA settings of a single SSO configuration.
descope_client.mgmt.sso.delete_xaa_settings("my-tenant-id", "")
```

> Group-to-role mapping is **not** configured per issuer. `role_mappings`, `default_sso_roles`, and `fga_mappings` passed to `configure_xaa_settings` are the config-level shared mapping: the same mapping is shared across SAML / OIDC / SCIM / XAA for that `sso_id`. Each issuer only maps the assertion's groups claim (via `attribute_mapping.group`); how those group names resolve to roles is defined once, per SSO configuration. On load, this shared mapping is returned as `groupsMapping` (role references by id and name), mirroring the SAML settings load shape.

### Manage Lists

Manage allow/deny lists of texts, IPs, or arbitrary JSON.

```python
# Create a list. list_type is one of "texts", "ips", or "json".
resp = descope_client.mgmt.list.create(
    name="blocked-ips",
    list_type="ips",
    description="Blocked addresses",  # Optional
    data=["1.2.3.0/24"],  # Optional initial data
)
list_id = resp["list"]["id"]

# Load
descope_client.mgmt.list.load(list_id)
descope_client.mgmt.list.load_by_name("blocked-ips")
descope_client.mgmt.list.load_all()

# Update / delete (deletion cannot be undone)
descope_client.mgmt.list.update(id=list_id, name="blocked-ips", description="updated")
descope_client.mgmt.list.delete(list_id)

# Import multiple lists at once
descope_client.mgmt.list.import_lists([{"name": "deny", "type": "texts", "data": ["foo"]}])

# IP lists
descope_client.mgmt.list.add_ips(list_id, ["10.0.0.1"])
descope_client.mgmt.list.remove_ips(list_id, ["10.0.0.1"])
is_blocked = descope_client.mgmt.list.check_ip(list_id, "10.0.0.1")

# Text lists
descope_client.mgmt.list.add_texts(list_id, ["spam@example.com"])
descope_client.mgmt.list.remove_texts(list_id, ["spam@example.com"])
has_text = descope_client.mgmt.list.check_text(list_id, "spam@example.com")
# Check up to 100 texts in one call: True if any exists, or only if all exist with match_all=True
has_any = descope_client.mgmt.list.check_texts(list_id, ["spam@example.com", "+15555555555"])
has_all = descope_client.mgmt.list.check_texts(list_id, ["spam@example.com", "+15555555555"], match_all=True)

# Clear all entries
descope_client.mgmt.list.clear(list_id)
```

### Manage Password Settings

Get and configure the password policy for the project or a specific tenant.

```python
# Get password settings (omit tenant_id for project-level settings)
settings = descope_client.mgmt.password.get_settings()
tenant_settings = descope_client.mgmt.password.get_settings("tenant-id")

# Configure settings. The settings dict mirrors the fields returned by get_settings,
# e.g. {"minLength": 8, "expiration": True, "expirationWeeks": 4, "reuse": True, "reuseAmount": 6}
descope_client.mgmt.password.configure_settings(
    tenant_id="tenant-id",
    settings={"minLength": 10, "nonAlphanumeric": True, "number": True, "uppercase": True},
)
```

### Analytics

Search analytics records, optionally filtered and grouped.

```python
from datetime import datetime, timedelta

results = descope_client.mgmt.analytics.search(
    from_ts=datetime.now() - timedelta(days=7),  # Optional, no older than 12 months
    methods=["password", "otp"],  # Optional auth methods
    geos=["US", "IL"],  # Optional country codes
    group_by_action=True,  # Optional grouping flags
)
```

### Manage Scope Claim Mapping

Map OAuth/OIDC scopes to JWT claims for the project.

```python
# Get the current mappings
mappings = descope_client.mgmt.scope_claim_mapping.get()

# Set replaces all existing mappings. Each entry: {"scope": str, "claims": dict, "description": str}
descope_client.mgmt.scope_claim_mapping.set(
    mappings=[{"scope": "profile", "claims": {"name": "name"}, "description": "Profile scope"}],
)

# Delete all mappings
descope_client.mgmt.scope_claim_mapping.delete()
```

### Manage Descopers

You can create, update, delete, load or list Descopers (users who have access to the Descope console):

```python
from descope import (
    DescoperAttributes,
    DescoperCreate,
    DescoperProjectRole,
    DescoperRBAC,
    DescoperRole,
)

# Create a new Descoper
resp = descope_client.mgmt.descoper.create(
    descopers=[
        DescoperCreate(
            login_id="user@example.com",
            attributes=DescoperAttributes(
                display_name="John Doe",
                email="user@example.com",
                phone="+1234567890",
            ),
            send_invite=True,  # Send an invitation email
            rbac=DescoperRBAC(
                is_company_admin=False,
                projects=[
                    DescoperProjectRole(
                        project_ids=["project-id-1"],
                        role=DescoperRole.ADMIN,
                    )
                ],
            ),
        )
    ]
)
descopers = resp["descopers"]
total = resp["total"]

# Load a Descoper by ID
resp = descope_client.mgmt.descoper.load("descoper-id")
descoper = resp["descoper"]

# Update a Descoper's attributes and/or RBAC
# Note: All fields that are set will override existing values
resp = descope_client.mgmt.descoper.update(
    id="descoper-id",
    attributes=DescoperAttributes(
        display_name="Updated Name",
    ),
    rbac=DescoperRBAC(
        is_company_admin=True,
    ),
)
updated_descoper = resp["descoper"]

# List all Descopers
resp = descope_client.mgmt.descoper.list()
descopers = resp["descopers"]
total = resp["total"]
for descoper in descopers:
    # Do something

# Delete a Descoper
# Descoper deletion cannot be undone. Use carefully.
descope_client.mgmt.descoper.delete("descoper-id")
```

### Manage Management Keys

You can create, update, delete, load or search management keys:

```python
from descope import (
    MgmtKeyReBac,
    MgmtKeyProjectRole,
    MgmtKeyTagRole,
    MgmtKeyStatus,
)

# Create a new management key with RBAC configuration
# The rebac parameter defines the key's access permissions
rebac = MgmtKeyReBac(
    company_roles=["company-full-access"],  # Company-level roles
    project_roles=[  # Project-specific roles
        MgmtKeyProjectRole(
            project_ids=["project-id-1", "project-id-2"],
            roles=["project-admin"]
        )
    ],
    tag_roles=[  # Tag-based roles
        MgmtKeyTagRole(
            tags=["production"],
            roles=["read-only"]
        )
    ],
)

create_resp = descope_client.mgmt.management_key.create(
    name="My Management Key",
    rebac=rebac,
    description="Optional description for the management key",
    expires_in=0,  # Expiration time in seconds (0 for no expiration)
    permitted_ips=["10.0.0.1", "192.168.1.0/24"],  # Optional IP allowlist
)
key = create_resp["key"]
cleartext = create_resp["cleartext"]  # Save this securely - it will not be returned again!

# Load a specific management key by ID
load_resp = descope_client.mgmt.management_key.load("key-id")
loaded_key = load_resp["key"]

# Search all management keys
search_resp = descope_client.mgmt.management_key.search()
keys = search_resp["keys"]
for key in keys:
    # Do something

# Update a management key
# IMPORTANT: All parameters will override existing values, except rebac. Use carefully.
update_resp = descope_client.mgmt.management_key.update(
    id="key-id",
    name="Updated Key Name",
    description="Updated description",
    permitted_ips=["10.0.0.2"],
    status=MgmtKeyStatus.ACTIVE,  # Can be ACTIVE or INACTIVE
)
updated_key = update_resp["key"]

# Update a management key's roles
# The optional rebac parameter replaces the key's current roles without rotating its secret.
# When rebac is omitted, the key keeps its current roles.
update_resp = descope_client.mgmt.management_key.update(
    id="key-id",
    name="Updated Key Name",
    description="Updated description",
    permitted_ips=["10.0.0.2"],
    status=MgmtKeyStatus.ACTIVE,
    rebac=MgmtKeyReBac(
        project_roles=[
            MgmtKeyProjectRole(
                project_ids=["project-id-1"],
                roles=["read-only"]
            )
        ],
    ),
)
updated_key = update_resp["key"]

# Delete management keys
# IMPORTANT: This action is irreversible. Use carefully.
delete_resp = descope_client.mgmt.management_key.delete(["key-id-1", "key-id-2"])
total_deleted = delete_resp["total"]
```

### Manage Engines

You can create, update, delete, load engines, and rotate their secrets. The engine secret
is returned only on create and rotate — store it securely, as it cannot be retrieved again.

```python
# Create a new engine. The response includes the generated id and secret.
create_resp = descope_client.mgmt.engine.create(name="my-engine")
engine_id = create_resp["engine"]["id"]
engine_secret = create_resp["engine"]["secret"]  # Save this securely!

# Update an engine's name (the response does not include the secret).
descope_client.mgmt.engine.update(id=engine_id, name="renamed-engine")

# Load a specific engine by id (the secret is always empty).
engine = descope_client.mgmt.engine.load(engine_id)["engine"]

# Load all engines (secrets are always empty).
engines = descope_client.mgmt.engine.load_all()["engines"]
for engine in engines:
    # Do something
    pass

# Rotate an engine's secret. The previous secret is invalidated and the new one returned.
new_secret = descope_client.mgmt.engine.rotate_secret(engine_id)["secret"]

# Delete an engine. IMPORTANT: This action is irreversible. Use carefully.
descope_client.mgmt.engine.delete(engine_id)
```

### Utils for your end to end (e2e) tests and integration tests

To ease your e2e tests, we exposed dedicated management methods,
that way, you don't need to use 3rd party messaging services in order to receive sign-in/up Email, SMS, Voice call, WhatsApp, and avoid the need of parsing the code and token from them.

```Python
# User for test can be created, this user will be able to generate code/link without
# the need of 3rd party messaging services.
# Test user must have a loginId, other fields are optional.
# Roles should be set directly if no tenants exist, otherwise set
# on a per-tenant basis.
descope_client.mgmt.user.create_test_user(
    login_id="desmond@descope.com",
    email="desmond@descope.com",
    display_name="Desmond Copeland",
    user_tenants=[
        AssociatedTenant("my-tenant-id", ["role-name1"]),
    ],
)

# Search all test users, optionally according to tenant and/or role filter
# results can be paginated using the limit and page parameters
users_resp = descope_client.mgmt.user.search_all_test_users()
users = users_resp["users"]
    for user in users:
        # Do something

# Now test user got created, and this user will be available until you delete it,
# you can use any management operation for test user CRUD.
# You can also delete all test users.
descope_client.mgmt.user.delete_all_test_users()

# OTP code can be generated for test user, for example:
resp = descope_client.mgmt.user.generate_otp_for_test_user(
    DeliveryMethod.EMAIL, "login-id"
)
code = resp["code"]
# Now you can verify the code is valid (using descope_client.*.verify for example)
# login_options can be provided to set custom claims to the generated jwt.

# Same as OTP, magic link can be generated for test user, for example:
resp = descope_client.mgmt.user.generate_magic_link_for_test_user(
    DeliveryMethod.EMAIL, "login-id", ""
)
link = resp["link"]

# Enchanted link can be generated for test user, for example:
resp = descope_client.mgmt.user.generate_enchanted_link_for_test_user(
    "login-id", ""
)
link = resp["link"]
pending_ref = resp["pendingRef"]
```

## API Rate Limits

Handle API rate limits by comparing the exception to the APIRateLimitExceeded exception, which includes the RateLimitParameters map with the key "Retry-After." This key indicates how many seconds until the next valid API call can take place.

```python
try:
    descope_client.magiclink.sign_up_or_in(
        method=DeliveryMethod.EMAIL,
        login_id="desmond@descope.com",
        uri="http://myapp.com/verify-magic-link",
    )
except RateLimitException as e:
    retry_after_seconds = e.rate_limit_parameters.get(API_RATE_LIMIT_RETRY_AFTER_HEADER)
    # This variable indicates how many seconds until the next valid API call can take place.
```

## Code Samples

You can find various usage samples in the [samples folder](https://github.com/descope/python-sdk/blob/main/samples).

## Run Locally

### Prerequisites

- Python 3.9 or higher
- [uv](https://docs.astral.sh/uv/) installed

### Install dependencies

```bash
uv sync --all-extras
```

### Run tests

Running all tests:

```bash
uv run pytest tests
```

Running all tests with coverage:

```bash
uv run pytest --junitxml=/tmp/pytest.xml --cov-report=term-missing:skip-covered --cov=descope tests/ --cov-report=xml:/tmp/cov.xml
```

### Lint and format

```bash
uv run ruff check --fix .
uv run ruff format .
```

## Learn More

To learn more please see the [Descope Documentation and API reference page](https://docs.descope.com/).

## Contact Us

If you need help you can email [Descope Support](mailto:support@descope.com)

## License

The Descope SDK for Python is licensed for use under the terms and conditions of the [MIT license Agreement](https://github.com/descope/python-sdk/blob/main/LICENSE).
