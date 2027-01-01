---
title: API reference: administration
purpose: Every HTTP endpoint tagged `administration`, generated from the running application's routes.
scope: Method, path, authentication, permissions, parameters, request and response schemas. Behaviour is explained in the functional docs.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py, backend/veyrs/main.py, backend/veyrs/api/v1]
related: [api/reference/README.md, API.md]
---

# API reference: administration

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.


110 operations. Authentication classes are explained in the [reference index](README.md#authentication-classes).

| Method | Path | Summary | Auth | Permissions |
|---|---|---|---|---|
| `DELETE` | [`/api/v1/admin/intel-refresh`](#delete-apiv1adminintel-refresh) | Cancel a queued refresh, or stop a running one before its next feed | Platform admin | - |
| `GET` | [`/api/v1/admin/intel-refresh`](#get-apiv1adminintel-refresh) | State of the feed refresh, the NVD history load and each feed | Platform admin | - |
| `POST` | [`/api/v1/admin/intel-refresh`](#post-apiv1adminintel-refresh) | Refresh CWE, NVD, EPSS and KEV now (the intelligence worker starts within a minute) | Platform admin | - |
| `GET` | [`/api/v1/admin/modules`](#get-apiv1adminmodules) | Every optional module: switch, effective state, jobs | Platform admin | - |
| `PUT` | [`/api/v1/admin/modules/{key}`](#put-apiv1adminmoduleskey) | Switch a module on or off (dependency-checked, audited) | Platform admin | - |
| `GET` | [`/api/v1/admin/nvd-api-key`](#get-apiv1adminnvd-api-key) | Whether an NVD API key is in use and where it comes from (never the key) | Platform admin | - |
| `PUT` | [`/api/v1/admin/nvd-api-key`](#put-apiv1adminnvd-api-key) | Set, replace or remove the NVD API key | Platform admin | - |
| `GET` | [`/api/v1/admin/organizations`](#get-apiv1adminorganizations) | Organizations of this installation | Platform admin | - |
| `POST` | [`/api/v1/admin/organizations`](#post-apiv1adminorganizations) | Create an organization with its first administrator | Platform admin | - |
| `GET` | [`/api/v1/admin/organizations/{org_id}`](#get-apiv1adminorganizationsorg_id) | One organization: people linked to it and the roles they can hold | Platform admin | - |
| `POST` | [`/api/v1/admin/organizations/{org_id}/intake/{kind}/{item_id}/assign`](#post-apiv1adminorganizationsorg_idintakekinditem_idassign) | Assign one of this organization's data sources to another organization | Platform admin | - |
| `POST` | [`/api/v1/admin/organizations/{org_id}/members`](#post-apiv1adminorganizationsorg_idmembers) | Give somebody of the home organization access to this one | Platform admin | - |
| `DELETE` | [`/api/v1/admin/organizations/{org_id}/members/{member_id}`](#delete-apiv1adminorganizationsorg_idmembersmember_id) | Take away a linked person's access to this organization | Platform admin | - |
| `PATCH` | [`/api/v1/admin/organizations/{org_id}/members/{member_id}`](#patch-apiv1adminorganizationsorg_idmembersmember_id) | Change a linked person's roles or access here | Platform admin | - |
| `POST` | [`/api/v1/admin/organizations/{org_id}/reactivate`](#post-apiv1adminorganizationsorg_idreactivate) | Open a suspended organization again | Platform admin | - |
| `PUT` | [`/api/v1/admin/organizations/{org_id}/shared`](#put-apiv1adminorganizationsorg_idshared) | Choose which settings this organization takes from the main one | Platform admin | - |
| `POST` | [`/api/v1/admin/organizations/{org_id}/suspend`](#post-apiv1adminorganizationsorg_idsuspend) | Close an organization without deleting anything | Platform admin | - |
| `GET` | [`/api/v1/admin/outbound-proxy`](#get-apiv1adminoutbound-proxy) | The outbound proxy setting (the password is never returned) | Platform admin | - |
| `PUT` | [`/api/v1/admin/outbound-proxy`](#put-apiv1adminoutbound-proxy) | Set, change or switch off the outbound proxy | Platform admin | - |
| `POST` | [`/api/v1/admin/outbound-proxy/test`](#post-apiv1adminoutbound-proxytest) | Fetch an address from this node through the proxy | Platform admin | - |
| `GET` | [`/api/v1/admin/system/network`](#get-apiv1adminsystemnetwork) | Every network destination VEYRS needs, and why | Platform admin | - |
| `GET` | [`/api/v1/admin/system/software`](#get-apiv1adminsystemsoftware) | OS components and Python packages installed on this node | Platform admin | - |
| `GET` | [`/api/v1/admin/trust-store`](#get-apiv1admintrust-store) | Trusted certificate authorities, health and chain gaps | Platform admin | - |
| `POST` | [`/api/v1/admin/trust-store`](#post-apiv1admintrust-store) | Import a CA certificate or chain (PEM) | Platform admin | - |
| `POST` | [`/api/v1/admin/trust-store/probe`](#post-apiv1admintrust-storeprobe) | Test a server's certificate against the current trust store | Platform admin | - |
| `DELETE` | [`/api/v1/admin/trust-store/{ca_id}`](#delete-apiv1admintrust-storeca_id) | Remove a CA from the trust store | Platform admin | - |
| `GET` | [`/api/v1/admin/trust-store/{ca_id}`](#get-apiv1admintrust-storeca_id) | Decoded content of one trusted CA | Platform admin | - |
| `PATCH` | [`/api/v1/admin/trust-store/{ca_id}`](#patch-apiv1admintrust-storeca_id) | Enable, disable, rename or annotate a trusted CA | Platform admin | - |
| `GET` | [`/api/v1/admin/updates`](#get-apiv1adminupdates) | Installed version, latest release and updater history | Platform admin | - |
| `POST` | [`/api/v1/admin/updates/apply`](#post-apiv1adminupdatesapply) | Queue the latest signed release for the root updater (native installs) | Platform admin | - |
| `PUT` | [`/api/v1/admin/updates/git`](#put-apiv1adminupdatesgit) | Set the git repository updates are taken from (unless .env pins one) | Platform admin | - |
| `PUT` | [`/api/v1/admin/updates/methods`](#put-apiv1adminupdatesmethods) | Choose how this installation takes updates: packages, git or both | Platform admin | - |
| `POST` | [`/api/v1/admin/updates/uploads`](#post-apiv1adminupdatesuploads) | Start uploading a release | Platform admin | - |
| `POST` | [`/api/v1/admin/updates/uploads/{upload_id}/finish`](#post-apiv1adminupdatesuploadsupload_idfinish) | Finish an upload: stage it under its version | Platform admin | - |
| `PUT` | [`/api/v1/admin/updates/uploads/{upload_id}/{name}`](#put-apiv1adminupdatesuploadsupload_idname) | Append one chunk of a release file | Platform admin | - |
| `DELETE` | [`/api/v1/admin/updates/uploads/{version}`](#delete-apiv1adminupdatesuploadsversion) | Delete an uploaded release copy | Platform admin | - |
| `GET` | [`/api/v1/admin/web-certificate`](#get-apiv1adminweb-certificate) | Served certificate, requests, history and what each node serves | Platform admin | - |
| `POST` | [`/api/v1/admin/web-certificate/certificate`](#post-apiv1adminweb-certificatecertificate) | Attach the certificate the CA signed to its pending request | Platform admin | - |
| `POST` | [`/api/v1/admin/web-certificate/import`](#post-apiv1adminweb-certificateimport) | Import a certificate AND its private key issued elsewhere (PEM or PKCS#12) | Platform admin | - |
| `PUT` | [`/api/v1/admin/web-certificate/policy`](#put-apiv1adminweb-certificatepolicy) | Redirect plain HTTP to HTTPS on the app nodes | Platform admin | - |
| `POST` | [`/api/v1/admin/web-certificate/publish`](#post-apiv1adminweb-certificatepublish) | Docker: ask the host to publish (or stop publishing) HTTPS | Platform admin | - |
| `POST` | [`/api/v1/admin/web-certificate/requests`](#post-apiv1adminweb-certificaterequests) | Generate a private key here and a certificate signing request (CSR) | Platform admin | - |
| `POST` | [`/api/v1/admin/web-certificate/uninstall`](#post-apiv1adminweb-certificateuninstall) | Stop serving HTTPS from the app nodes | Platform admin | - |
| `DELETE` | [`/api/v1/admin/web-certificate/{cert_id}`](#delete-apiv1adminweb-certificatecert_id) | Discard a request or certificate (its key is destroyed) | Platform admin | - |
| `GET` | [`/api/v1/admin/web-certificate/{cert_id}/csr`](#get-apiv1adminweb-certificatecert_idcsr) | Download the CSR (PEM) to take to the CA | Platform admin | - |
| `POST` | [`/api/v1/admin/web-certificate/{cert_id}/install`](#post-apiv1adminweb-certificatecert_idinstall) | Serve this certificate on every app node | Platform admin | - |
| `GET` | [`/api/v1/api-key-policy`](#get-apiv1api-key-policy) | May API keys of this organization live without expiry? | Authenticated | `settings:read` |
| `PUT` | [`/api/v1/api-key-policy`](#put-apiv1api-key-policy) | Allow or forbid API keys without expiry | Authenticated | `settings:admin` |
| `GET` | [`/api/v1/api-keys`](#get-apiv1api-keys) | List API keys | Authenticated | `apikey:read` |
| `POST` | [`/api/v1/api-keys`](#post-apiv1api-keys) | Issue an API key (secret shown once) | Authenticated | `apikey:write` |
| `DELETE` | [`/api/v1/api-keys/{key_id}`](#delete-apiv1api-keyskey_id) | Revoke an API key | Authenticated | `apikey:delete` |
| `GET` | [`/api/v1/audit`](#get-apiv1audit) | Query the audit trail | Authenticated | `audit:read` |
| `GET` | [`/api/v1/auth-events`](#get-apiv1auth-events) | Sign-in and session events (the SOC log) | Authenticated | `audit:read` |
| `GET` | [`/api/v1/departments`](#get-apiv1departments) | List departments | Authenticated | `team:read` |
| `POST` | [`/api/v1/departments`](#post-apiv1departments) | Create a department | Authenticated | `team:write` |
| `GET` | [`/api/v1/ldap`](#get-apiv1ldap) | Directory authentication settings | Authenticated | `settings:admin` |
| `PUT` | [`/api/v1/ldap`](#put-apiv1ldap) | Configure directory authentication | Authenticated | `settings:admin` |
| `POST` | [`/api/v1/ldap/test`](#post-apiv1ldaptest) | Test the directory connection | Authenticated | `settings:admin` |
| `GET` | [`/api/v1/mfa-policy`](#get-apiv1mfa-policy) | Does this organization require a second factor? | Authenticated | `settings:read` |
| `PUT` | [`/api/v1/mfa-policy`](#put-apiv1mfa-policy) | Require a second factor for everyone, and choose the methods | Authenticated | `settings:admin` |
| `GET` | [`/api/v1/notifications/templates`](#get-apiv1notificationstemplates) | Notification templates: variables and this organization's overrides | Authenticated | `notification:read` |
| `DELETE` | [`/api/v1/notifications/templates/{event}/{locale}`](#delete-apiv1notificationstemplateseventlocale) | Remove an override; the built-in template applies again | Authenticated | `notification:admin` |
| `PUT` | [`/api/v1/notifications/templates/{event}/{locale}`](#put-apiv1notificationstemplateseventlocale) | Override one notification template for this organization | Authenticated | `notification:admin` |
| `GET` | [`/api/v1/notifications/webhooks`](#get-apiv1notificationswebhooks) | Outbound webhooks | Authenticated | `notification:read` |
| `POST` | [`/api/v1/notifications/webhooks`](#post-apiv1notificationswebhooks) | Add an outbound webhook; answers its signing secret once | Authenticated | `notification:admin` |
| `DELETE` | [`/api/v1/notifications/webhooks/{webhook_id}`](#delete-apiv1notificationswebhookswebhook_id) | Delete a webhook | Authenticated | `notification:admin` |
| `PATCH` | [`/api/v1/notifications/webhooks/{webhook_id}`](#patch-apiv1notificationswebhookswebhook_id) | Change a webhook | Authenticated | `notification:admin` |
| `POST` | [`/api/v1/notifications/webhooks/{webhook_id}/secret`](#post-apiv1notificationswebhookswebhook_idsecret) | Mint a new signing secret for a webhook; shown once | Authenticated | `notification:admin` |
| `GET` | [`/api/v1/oidc`](#get-apiv1oidc) | Single sign-on (OIDC) settings | Authenticated | `settings:admin` |
| `PUT` | [`/api/v1/oidc`](#put-apiv1oidc) | Configure single sign-on (OIDC) | Authenticated | `settings:admin` |
| `POST` | [`/api/v1/oidc/test`](#post-apiv1oidctest) | Check the saved identity provider (discovery, keys, PKCE) | Authenticated | `settings:admin` |
| `GET` | [`/api/v1/organization`](#get-apiv1organization) | Own organization | Authenticated | `organization:read` |
| `PATCH` | [`/api/v1/organization`](#patch-apiv1organization) | Update own organization | Authenticated | `organization:write` |
| `PUT` | [`/api/v1/organization/slug`](#put-apiv1organizationslug) | Change the organization slug (the sign-in identifier) | Authenticated | `settings:admin` |
| `GET` | [`/api/v1/password-policy`](#get-apiv1password-policy) | The password rules of this organization | Authenticated | `settings:read` |
| `PUT` | [`/api/v1/password-policy`](#put-apiv1password-policy) | Change the password rules of this organization | Authenticated | `settings:admin` |
| `GET` | [`/api/v1/permissions`](#get-apiv1permissions) | Every assignable permission | Authenticated | `role:read` |
| `GET` | [`/api/v1/radius`](#get-apiv1radius) | RADIUS authentication settings | Authenticated | `settings:admin` |
| `PUT` | [`/api/v1/radius`](#put-apiv1radius) | Configure RADIUS authentication | Authenticated | `settings:admin` |
| `POST` | [`/api/v1/radius/test`](#post-apiv1radiustest) | Test RADIUS with a test account (real exchange) | Authenticated | `settings:admin` |
| `GET` | [`/api/v1/risk-register`](#get-apiv1risk-register) | Does this organization keep a risk register? | Authenticated | `settings:read` |
| `PUT` | [`/api/v1/risk-register`](#put-apiv1risk-register) | Turn the risk register on or off | Authenticated | `settings:admin` |
| `GET` | [`/api/v1/roles`](#get-apiv1roles) | List roles (built-in + tenant) | Authenticated | `role:read` |
| `POST` | [`/api/v1/roles`](#post-apiv1roles) | Create a custom role | Authenticated | `role:admin` |
| `PATCH` | [`/api/v1/roles/{role_id}`](#patch-apiv1rolesrole_id) | Update a custom role | Authenticated | `role:admin` |
| `GET` | [`/api/v1/scanning`](#get-apiv1scanning) | Is VEYRS allowed to run scans itself? | Authenticated | `settings:read` |
| `PUT` | [`/api/v1/scanning`](#put-apiv1scanning) | Turn active scanning on or off | Authenticated | `settings:admin` |
| `GET` | [`/api/v1/secret-storage`](#get-apiv1secret-storage) | Where stored credentials live (read-only) | Authenticated | `settings:admin` |
| `GET` | [`/api/v1/system/diagnostics`](#get-apiv1systemdiagnostics) | Diagnostics: services that run and should run, and what to do | Platform admin | - |
| `DELETE` | [`/api/v1/system/diagnostics/nodes/{node_name}`](#delete-apiv1systemdiagnosticsnodesnode_name) | Forget a retired node's last report (audited) | Platform admin | - |
| `GET` | [`/api/v1/system/jobs`](#get-apiv1systemjobs) | Health of every module job, and the latest runs | Platform admin | - |
| `GET` | [`/api/v1/system/modules`](#get-apiv1systemmodules) | What the console loads: enabled modules, assets, languages | Authenticated | - |
| `GET` | [`/api/v1/system/schedule`](#get-apiv1systemschedule) | Everything VEYRS reads on its own: how often, last, next, status | Authenticated | - |
| `GET` | [`/api/v1/teams`](#get-apiv1teams) | List teams | Authenticated | `team:read` |
| `POST` | [`/api/v1/teams`](#post-apiv1teams) | Create a team | Authenticated | `team:write` |
| `PATCH` | [`/api/v1/teams/{team_id}`](#patch-apiv1teamsteam_id) | Update a team | Authenticated | `team:write` |
| `GET` | [`/api/v1/teams/{team_id}/members`](#get-apiv1teamsteam_idmembers) | Members of a team, with their role and extra addresses | Authenticated | `team:read` |
| `DELETE` | [`/api/v1/teams/{team_id}/members/{user_id}`](#delete-apiv1teamsteam_idmembersuser_id) | Remove a team member | Authenticated | `team:write` |
| `PATCH` | [`/api/v1/teams/{team_id}/members/{user_id}`](#patch-apiv1teamsteam_idmembersuser_id) | Make a member a responsible (lead) or not, and set their extra addresses | Authenticated | `team:write` |
| `POST` | [`/api/v1/teams/{team_id}/members/{user_id}`](#post-apiv1teamsteam_idmembersuser_id) | Add a team member | Authenticated | `team:write` |
| `GET` | [`/api/v1/ticketing`](#get-apiv1ticketing) | Which system owns remediation work | Authenticated | `settings:read` |
| `PUT` | [`/api/v1/ticketing`](#put-apiv1ticketing) | Choose the internal queue or an external ITSM | Authenticated | `settings:admin` |
| `GET` | [`/api/v1/users`](#get-apiv1users) | List users | Authenticated | `user:read` |
| `POST` | [`/api/v1/users`](#post-apiv1users) | Create a user | Authenticated | `user:write` |
| `DELETE` | [`/api/v1/users/{user_id}`](#delete-apiv1usersuser_id) | Deactivate a user (soft delete) | Authenticated | `user:delete` |
| `GET` | [`/api/v1/users/{user_id}`](#get-apiv1usersuser_id) | Get a user | Authenticated | `user:read` |
| `PATCH` | [`/api/v1/users/{user_id}`](#patch-apiv1usersuser_id) | Update a user | Authenticated | `user:write` |
| `POST` | [`/api/v1/users/{user_id}/password`](#post-apiv1usersuser_idpassword) | Set a local account's password (administrator) | Authenticated | `user:write` |
| `POST` | [`/api/v1/users/{user_id}/require-password-change`](#post-apiv1usersuser_idrequire-password-change) | Make a local account choose a new password at its next sign-in | Authenticated | `user:write` |
| `PUT` | [`/api/v1/users/{user_id}/scope`](#put-apiv1usersuser_idscope) | Narrow a user's grants to teams | Authenticated | `role:admin` |

## DELETE /api/v1/admin/intel-refresh

**Cancel a queued refresh, or stop a running one before its next feed**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/intel_refresh.py:52` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## GET /api/v1/admin/intel-refresh

**State of the feed refresh, the NVD history load and each feed**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/intel_refresh.py:31` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## POST /api/v1/admin/intel-refresh

**Refresh CWE, NVD, EPSS and KEV now (the intelligence worker starts within a minute)**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 202 |
| Handler | `backend/veyrs/api/v1/intel_refresh.py:36` |

**Request body** (`application/json`): `veyrs__api__v1__intel_refresh__RefreshRequest` (nullable)

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `202` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## GET /api/v1/admin/modules

**Every optional module: switch, effective state, jobs**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/module_admin.py:51` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## PUT /api/v1/admin/modules/{key}

**Switch a module on or off (dependency-checked, audited)**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/module_admin.py:62` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `key` | path | string | yes |  |  |

**Request body** (`application/json`, required): `ModuleSwitch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## GET /api/v1/admin/nvd-api-key

**Whether an NVD API key is in use and where it comes from (never the key)**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/nvd_api_key.py:29` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## PUT /api/v1/admin/nvd-api-key

**Set, replace or remove the NVD API key**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/nvd_api_key.py:34` |

**Request body** (`application/json`, required): `NvdApiKey`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## GET /api/v1/admin/organizations

**Organizations of this installation**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/organizations.py:122` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## POST /api/v1/admin/organizations

**Create an organization with its first administrator**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 201 |
| Handler | `backend/veyrs/api/v1/organizations.py:132` |

**Request body** (`application/json`, required): `OrganizationCreate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## GET /api/v1/admin/organizations/{org_id}

**One organization: people linked to it and the roles they can hold**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/organizations.py:127` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `org_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## POST /api/v1/admin/organizations/{org_id}/intake/{kind}/{item_id}/assign

**Assign one of this organization's data sources to another organization**

It is created there with its configuration and credential and starts from zero; what it already brought in stays here. The original is turned off without its credential, or removed if it was never used.

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/organizations.py:239` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `org_id` | path | string (uuid) | yes |  |  |
| `kind` | path | string | yes |  |  |
| `item_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `IntakeAssign`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## POST /api/v1/admin/organizations/{org_id}/members

**Give somebody of the home organization access to this one**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 201 |
| Handler | `backend/veyrs/api/v1/organizations.py:269` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `org_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `MemberAdd`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## DELETE /api/v1/admin/organizations/{org_id}/members/{member_id}

**Take away a linked person's access to this organization**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 204 |
| Handler | `backend/veyrs/api/v1/organizations.py:321` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `org_id` | path | string (uuid) | yes |  |  |
| `member_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## PATCH /api/v1/admin/organizations/{org_id}/members/{member_id}

**Change a linked person's roles or access here**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/organizations.py:296` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `org_id` | path | string (uuid) | yes |  |  |
| `member_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `MemberUpdate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## POST /api/v1/admin/organizations/{org_id}/reactivate

**Open a suspended organization again**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/organizations.py:215` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `org_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## PUT /api/v1/admin/organizations/{org_id}/shared

**Choose which settings this organization takes from the main one**

Turning a section on sets the organization's own values aside and gives it a read-only copy that follows the original; turning it off deletes the copy and puts them back. Deadlines and risk scores of its open findings are recomputed.

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/organizations.py:221` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `org_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `SharedSections`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## POST /api/v1/admin/organizations/{org_id}/suspend

**Close an organization without deleting anything**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/organizations.py:209` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `org_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## GET /api/v1/admin/outbound-proxy

**The outbound proxy setting (the password is never returned)**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/outbound_proxy.py:45` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## PUT /api/v1/admin/outbound-proxy

**Set, change or switch off the outbound proxy**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/outbound_proxy.py:50` |

**Request body** (`application/json`, required): `OutboundProxySettings`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## POST /api/v1/admin/outbound-proxy/test

**Fetch an address from this node through the proxy**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/outbound_proxy.py:66` |

**Request body** (`application/json`, required): `OutboundProxyTest`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## GET /api/v1/admin/system/network

**Every network destination VEYRS needs, and why**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/system.py:34` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## GET /api/v1/admin/system/software

**OS components and Python packages installed on this node**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/system.py:22` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `refresh` | query | boolean | no | default `false` | bypass the one-minute cache |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## GET /api/v1/admin/trust-store

**Trusted certificate authorities, health and chain gaps**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/trust_store.py:53` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## POST /api/v1/admin/trust-store

**Import a CA certificate or chain (PEM)**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 201 |
| Handler | `backend/veyrs/api/v1/trust_store.py:58` |

**Request body** (`application/json`, required): `TrustCaImport`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## POST /api/v1/admin/trust-store/probe

**Test a server's certificate against the current trust store**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/trust_store.py:135` |

**Request body** (`application/json`, required): `TrustProbe`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## DELETE /api/v1/admin/trust-store/{ca_id}

**Remove a CA from the trust store**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 204 |
| Handler | `backend/veyrs/api/v1/trust_store.py:120` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `ca_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## GET /api/v1/admin/trust-store/{ca_id}

**Decoded content of one trusted CA**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/trust_store.py:86` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `ca_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## PATCH /api/v1/admin/trust-store/{ca_id}

**Enable, disable, rename or annotate a trusted CA**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/trust_store.py:92` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `ca_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `TrustCaUpdate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## GET /api/v1/admin/updates

**Installed version, latest release and updater history**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/updates.py:68` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `refresh` | query | boolean | no | default `false` | bypass the one-hour cache |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## POST /api/v1/admin/updates/apply

**Queue the latest signed release for the root updater (native installs)**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 202 |
| Handler | `backend/veyrs/api/v1/updates.py:132` |

**Request body** (`application/json`): `ApplyRequest` (nullable)

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `202` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## PUT /api/v1/admin/updates/git

**Set the git repository updates are taken from (unless .env pins one)**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/updates.py:82` |

**Request body** (`application/json`, required): `GitSourceChange`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## PUT /api/v1/admin/updates/methods

**Choose how this installation takes updates: packages, git or both**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/updates.py:111` |

**Request body** (`application/json`, required): `UpdateMethodChange`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## POST /api/v1/admin/updates/uploads

**Start uploading a release**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 201 |
| Handler | `backend/veyrs/api/v1/updates.py:213` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## POST /api/v1/admin/updates/uploads/{upload_id}/finish

**Finish an upload: stage it under its version**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/updates.py:232` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `upload_id` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## PUT /api/v1/admin/updates/uploads/{upload_id}/{name}

**Append one chunk of a release file**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/updates.py:218` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `upload_id` | path | string | yes |  |  |
| `name` | path | string | yes |  |  |
| `offset` | query | integer | yes | ≥ 0 |  |
| `total` | query | integer | yes | > 0 |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## DELETE /api/v1/admin/updates/uploads/{version}

**Delete an uploaded release copy**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 204 |
| Handler | `backend/veyrs/api/v1/updates.py:252` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `version` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## GET /api/v1/admin/web-certificate

**Served certificate, requests, history and what each node serves**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/web_tls.py:95` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## POST /api/v1/admin/web-certificate/certificate

**Attach the certificate the CA signed to its pending request**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/web_tls.py:131` |

**Request body** (`application/json`, required): `WebCertAttach`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## POST /api/v1/admin/web-certificate/import

**Import a certificate AND its private key issued elsewhere (PEM or PKCS#12)**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 201 |
| Handler | `backend/veyrs/api/v1/web_tls.py:152` |

**Request body** (`application/json`, required): `WebCertImport`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## PUT /api/v1/admin/web-certificate/policy

**Redirect plain HTTP to HTTPS on the app nodes**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/web_tls.py:244` |

**Request body** (`application/json`, required): `WebCertPolicy`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## POST /api/v1/admin/web-certificate/publish

**Docker: ask the host to publish (or stop publishing) HTTPS**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 202 |
| Handler | `backend/veyrs/api/v1/web_tls.py:228` |

**Request body** (`application/json`, required): `WebCertPublish`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `202` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## POST /api/v1/admin/web-certificate/requests

**Generate a private key here and a certificate signing request (CSR)**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 201 |
| Handler | `backend/veyrs/api/v1/web_tls.py:100` |

**Request body** (`application/json`, required): `WebCertRequestCreate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## POST /api/v1/admin/web-certificate/uninstall

**Stop serving HTTPS from the app nodes**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/web_tls.py:196` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## DELETE /api/v1/admin/web-certificate/{cert_id}

**Discard a request or certificate (its key is destroyed)**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 204 |
| Handler | `backend/veyrs/api/v1/web_tls.py:212` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `cert_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## GET /api/v1/admin/web-certificate/{cert_id}/csr

**Download the CSR (PEM) to take to the CA**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/web_tls.py:120` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `cert_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## POST /api/v1/admin/web-certificate/{cert_id}/install

**Serve this certificate on every app node**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/web_tls.py:179` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `cert_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## GET /api/v1/api-key-policy

**May API keys of this organization live without expiry?**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `settings:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:1466` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/api-key-policy

**Allow or forbid API keys without expiry**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `settings:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:1473` |

**Request body** (`application/json`, required): `ApiKeyPolicyUpdate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/api-keys

**List API keys**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `apikey:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:1494` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | array of `ApiKeyOut` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/api-keys

**Issue an API key (secret shown once)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `apikey:write` |
| Success status | 201 |
| Handler | `backend/veyrs/api/v1/admin.py:1503` |

**Request body** (`application/json`, required): `ApiKeyCreate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | `ApiKeyCreated` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/api-keys/{key_id}

**Revoke an API key**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `apikey:delete` |
| Success status | 204 |
| Handler | `backend/veyrs/api/v1/admin.py:1552` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `key_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/audit

**Query the audit trail**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `audit:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:1568` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `100` |  |
| `offset` | query | integer | no | ≥ 0; default `0` |  |
| `action` | query | string (nullable) | no | max length 80 |  |
| `object_type` | query | string (nullable) | no | max length 80 |  |
| `object_id` | query | string (nullable) | no | max length 80 |  |
| `since` | query | string (date-time) (nullable) | no |  |  |
| `order` | query | string | no | pattern ^(newest\|oldest\|actor\|action\|object)$; default `"newest"` | 0.50.5: the console's sortable columns. Default newest first. |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | `Page_AuditOut_` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/auth-events

**Sign-in and session events (the SOC log)**

`auth_events`, newest first, for the caller's organization.

Row level security does the tenant filtering too (`schema_steps/step_auth`). Attempts that named nobody this installation knows belong to no tenant; only a platform administrator can list them, with `unattributed=true`.

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `audit:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:1606` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `100` |  |
| `offset` | query | integer | no | ≥ 0; default `0` |  |
| `event` | query | string (nullable) | no | max length 60 |  |
| `success` | query | boolean (nullable) | no |  |  |
| `user_id` | query | string (uuid) (nullable) | no |  |  |
| `email` | query | string (nullable) | no | max length 255 |  |
| `ip` | query | string (nullable) | no | max length 64 |  |
| `reason` | query | string (nullable) | no | max length 160 |  |
| `since` | query | string (date-time) (nullable) | no |  |  |
| `until` | query | string (date-time) (nullable) | no |  |  |
| `unattributed` | query | boolean | no | default `false` | Platform administrators only: the attempts that named no known account (no organization). |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/departments

**List departments**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `team:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:1354` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | array of `DepartmentOut` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/departments

**Create a department**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `team:write` |
| Success status | 201 |
| Handler | `backend/veyrs/api/v1/admin.py:1363` |

**Request body** (`application/json`, required): `DepartmentCreate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | `DepartmentOut` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/ldap

**Directory authentication settings**

`settings:admin`, and NOT read-open like `/scanning`.

The scanning switch is read-open because an operator staring at an empty queue has to be able to tell "nothing scheduled" from "this deployment does not scan". Nothing here is that: this payload names the directory host, the service-account DN, the search base and the exact group-to-role mapping -- a map of how to become an administrator, drawn for whoever asks. The password never leaves the process at all (`ldap_auth.state`).

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `settings:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:466` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/ldap

**Configure directory authentication**

Same refusal as the scanning switch, for the same reason.

A team-scoped identity that could point this at a directory it controls would own every account in the tenant on the next login. This is the single most privileged write in the API and it takes an estate-wide grant.

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `settings:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:488` |

**Request body** (`application/json`, required): `LdapSettingsUpdate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/ldap/test

**Test the directory connection**

Diagnose the CURRENTLY SAVED configuration, step by step.

It tests what is stored, not what is on screen, and that is deliberate: the thing an operator needs to know is whether the configuration the login path will actually use works. A test that ran against unsaved form values could pass and leave sign-in broken.

Never 500s on a bad directory. Unreachable, wrong service account, wrong base DN and wrong filter are four different fixes, so they are four different steps with their own outcome rather than one boolean.

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `settings:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:544` |

**Request body** (`application/json`, required): `LdapTestRequest`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/mfa-policy

**Does this organization require a second factor?**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `settings:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:208` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/mfa-policy

**Require a second factor for everyone, and choose the methods**

Accounts without a factor are sent to enrolment at their next sign-in.

Never a lock-out: the password still opens the enrolment screen. Applies to platform administrators of this organization too.

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `settings:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:216` |

**Request body** (`application/json`, required): `MfaPolicyUpdate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/notifications/templates

**Notification templates: variables and this organization's overrides**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `notification:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/notification_admin.py:270` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/notifications/templates/{event}/{locale}

**Remove an override; the built-in template applies again**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `notification:admin` |
| Success status | 204 |
| Handler | `backend/veyrs/api/v1/notification_admin.py:317` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `event` | path | string | yes |  |  |
| `locale` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/notifications/templates/{event}/{locale}

**Override one notification template for this organization**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `notification:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/notification_admin.py:289` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `event` | path | string | yes |  |  |
| `locale` | path | string | yes |  |  |

**Request body** (`application/json`, required): `TemplateWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | `TemplateOut` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/notifications/webhooks

**Outbound webhooks**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `notification:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/notification_admin.py:123` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | array of `WebhookOut` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/notifications/webhooks

**Add an outbound webhook; answers its signing secret once**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `notification:admin` |
| Success status | 201 |
| Handler | `backend/veyrs/api/v1/notification_admin.py:135` |

**Request body** (`application/json`, required): `WebhookWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/notifications/webhooks/{webhook_id}

**Delete a webhook**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `notification:admin` |
| Success status | 204 |
| Handler | `backend/veyrs/api/v1/notification_admin.py:199` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `webhook_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/notifications/webhooks/{webhook_id}

**Change a webhook**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `notification:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/notification_admin.py:160` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `webhook_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `WebhookUpdate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | `WebhookOut` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/notifications/webhooks/{webhook_id}/secret

**Mint a new signing secret for a webhook; shown once**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `notification:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/notification_admin.py:181` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `webhook_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/oidc

**Single sign-on (OIDC) settings**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `settings:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:574` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/oidc

**Configure single sign-on (OIDC)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `settings:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:584` |

**Request body** (`application/json`, required): `OidcSettingsUpdate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/oidc/test

**Check the saved identity provider (discovery, keys, PKCE)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `settings:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:613` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/organization

**Own organization**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `organization:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:67` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | `OrganizationOut` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/organization

**Update own organization**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `organization:write` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:82` |

**Request body** (`application/json`, required): `OrganizationUpdate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | `OrganizationOut` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/organization/slug

**Change the organization slug (the sign-in identifier)**

0.52.0. The old slug is kept as an alias (services/org_slug.py): people who type it at sign-in still get in, and the Sentinel feed, SOAR inbound webhook and SSO start URLs that carry it keep working. New links use the new one. `settings:admin` and estate-wide: it changes what everybody types.

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `settings:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:102` |

**Request body** (`application/json`, required): `OrganizationSlugUpdate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | `OrganizationOut` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/password-policy

**The password rules of this organization**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `settings:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:258` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/password-policy

**Change the password rules of this organization**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `settings:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:269` |

**Request body** (`application/json`, required): `PasswordPolicyUpdate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/permissions

**Every assignable permission**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `role:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:1395` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | array of string |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/radius

**RADIUS authentication settings**

Same rules as the directory: it decides who gets in, so it is not read-open.

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `settings:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:626` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/radius

**Configure RADIUS authentication**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `settings:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:637` |

**Request body** (`application/json`, required): `RadiusSettingsUpdate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/radius/test

**Test RADIUS with a test account (real exchange)**

Runs against the SAVED configuration. The password is used once, never stored or logged.

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `settings:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:666` |

**Request body** (`application/json`, required): `RadiusTestRequest`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/risk-register

**Does this organization keep a risk register?**

Read-open, like `/scanning` and `/ticketing`.

The console needs this on every page load to decide whether the Risk Register section exists at all, so gating it on `settings:admin` would hide the menu from every non-admin -- which looks exactly like the bug the switch is supposed to make visible. It names no host, no account and no secret.

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `settings:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:400` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/risk-register

**Turn the risk register on or off**

Same refusal as the scanning and ticketing switches, for the same reason.

Nothing is deleted. Entries written before the flip stay readable and stay exportable -- a switch that tidied a menu by dropping the record of an accepted risk would be destroying the only evidence that it was ever accepted.

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `settings:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:415` |

**Request body** (`application/json`, required): `RiskRegisterUpdate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/roles

**List roles (built-in + tenant)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `role:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:1384` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | array of `RoleOut` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/roles

**Create a custom role**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `role:admin` |
| Success status | 201 |
| Handler | `backend/veyrs/api/v1/admin.py:1400` |

**Request body** (`application/json`, required): `RoleCreate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | `RoleOut` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/roles/{role_id}

**Update a custom role**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `role:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:1424` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `role_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `RoleUpdate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | `RoleOut` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/scanning

**Is VEYRS allowed to run scans itself?**

Read-open on purpose.

An operator looking at an empty scan queue has to be able to tell "nothing is scheduled" from "this platform does not scan"; making that answer an admin secret is how the first one gets debugged for an afternoon.

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `settings:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:143` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/scanning

**Turn active scanning on or off**

`settings:admin`, and never a team-scoped grant.

The switch governs the whole estate: a team that could turn scanning off would silently stop the sweeps every other team's findings depend on. The refusal is the same one policy writes take in `policies` (phase 28).

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `settings:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:159` |

**Request body** (`application/json`, required): `ScanningUpdate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/secret-storage

**Where stored credentials live (read-only)**

Mode, vault health and this organization's credential counts.

`settings:admin` and estate-wide, like `/ldap`: the answer names the vault address and says how many credentials sit on the host. It never names the token, the secret-id or a value. There is deliberately no PUT: moving every tenant's credentials is `veyrs secrets migrate` on the host, by whoever holds the host and the vault policy -- not a button in one tenant's console.

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `settings:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:689` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/system/diagnostics

**Diagnostics: services that run and should run, and what to do**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/diagnostics.py:30` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## DELETE /api/v1/system/diagnostics/nodes/{node_name}

**Forget a retired node's last report (audited)**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 204 |
| Handler | `backend/veyrs/api/v1/diagnostics.py:40` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `node_name` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## GET /api/v1/system/jobs

**Health of every module job, and the latest runs**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/module_admin.py:106` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `job` | query | string (nullable) | no | max length 120 | only this job's runs |
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `50` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## GET /api/v1/system/modules

**What the console loads: enabled modules, assets, languages**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/module_admin.py:128` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## GET /api/v1/system/schedule

**Everything VEYRS reads on its own: how often, last, next, status**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/module_admin.py:122` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## GET /api/v1/teams

**List teams**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `team:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:1190` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `100` |  |
| `offset` | query | integer | no | ≥ 0; default `0` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | `Page_TeamOut_` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/teams

**Create a team**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `team:write` |
| Success status | 201 |
| Handler | `backend/veyrs/api/v1/admin.py:1223` |

**Request body** (`application/json`, required): `TeamCreate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | `TeamOut` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/teams/{team_id}

**Update a team**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `team:write` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:1243` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `team_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `TeamUpdate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | `TeamOut` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/teams/{team_id}/members

**Members of a team, with their role and extra addresses**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `team:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:1293` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `team_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | array of `TeamMemberOut` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/teams/{team_id}/members/{user_id}

**Remove a team member**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `team:write` |
| Success status | 204 |
| Handler | `backend/veyrs/api/v1/admin.py:1338` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `team_id` | path | string (uuid) | yes |  |  |
| `user_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/teams/{team_id}/members/{user_id}

**Make a member a responsible (lead) or not, and set their extra addresses**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `team:write` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:1308` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `team_id` | path | string (uuid) | yes |  |  |
| `user_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `TeamMemberUpdate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | `TeamMemberOut` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/teams/{team_id}/members/{user_id}

**Add a team member**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `team:write` |
| Success status | 204 |
| Handler | `backend/veyrs/api/v1/admin.py:1267` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `team_id` | path | string (uuid) | yes |  |  |
| `user_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/ticketing

**Which system owns remediation work**

Read-open, like `/scanning` and unlike `/ldap`.

The console needs this on EVERY page load to decide whether the Tickets section exists at all, so gating it on `settings:admin` would hide the menu from every non-admin -- which looks exactly like the bug this mode is supposed to fix. It is also safe to read: unlike the directory payload, it names no host, no service account and no secret. The connector's own credentials stay behind `ticket:admin` in `/integrations/connectors`.

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `settings:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:329` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/ticketing

**Choose the internal queue or an external ITSM**

Same refusal as the scanning switch, for the same reason.

Nothing is migrated or closed. Internal tickets that already exist stay open and stay transitionable -- see the table in `services/ticketing_mode`. A switch that tidied the menu by closing 40 tickets in flight would be destroying the record of work somebody is doing.

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `settings:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:346` |

**Request body** (`application/json`, required): `TicketingUpdate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/users

**List users**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `user:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:712` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `50` |  |
| `offset` | query | integer | no | ≥ 0; default `0` |  |
| `q` | query | string (nullable) | no | max length 120 |  |
| `active` | query | boolean (nullable) | no |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | `Page_UserOut_` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/users

**Create a user**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `user:write` |
| Success status | 201 |
| Handler | `backend/veyrs/api/v1/admin.py:740` |

**Request body** (`application/json`, required): `UserCreate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | `UserOut` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/users/{user_id}

**Deactivate a user (soft delete)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `user:delete` |
| Success status | 204 |
| Handler | `backend/veyrs/api/v1/admin.py:1164` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `user_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/users/{user_id}

**Get a user**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `user:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:966` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `user_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | `UserOut` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/users/{user_id}

**Update a user**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `user:write` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:1060` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `user_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `UserUpdate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | `UserOut` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/users/{user_id}/password

**Set a local account's password (administrator)**

For a person who forgot their password where self-service reset is off or no e-mail reaches them (0.51.0, SI-0018).

The organization's policy applies, the account's sessions end, and by default the next sign-in asks for a password of the person's own. Directory and SSO accounts are refused: their password lives elsewhere, and giving one a VEYRS password would open a second way in. The audit row names who set it, never the value or its hash.

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `user:write` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:1014` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `user_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `UserSetPassword`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | `UserOut` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/users/{user_id}/require-password-change

**Make a local account choose a new password at its next sign-in**

For a password that may be known to somebody else (0.45.0).

Ends the account's sessions now -- otherwise a session already open would carry on until it next renewed -- and the next sign-in opens only the change-password screen. Directory and SSO accounts are refused: their password lives elsewhere and VEYRS cannot make anybody change it.

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `user:write` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:979` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `user_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | `UserOut` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/users/{user_id}/scope

**Narrow a user's grants to teams**

Re-point every one of the user's role grants at the given teams.

Needs `role:admin`, not `user:write`: clearing the list restores estate-wide visibility, which grants privilege rather than merely editing a profile.

A caller cannot narrow their own grants. Not paternalism -- an administrator who scopes themselves loses `role:admin` reach over the users outside that scope and cannot undo it, which turns a mistake into a support call. Nor can a team-scoped caller use this at all: they could lift their own restriction.

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `role:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/admin.py:915` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `user_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `UserScopeUpdate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## Schemas

Request and response models used on this page.

#### `ApiKeyCreate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string | yes | min length 2; max length 160 |  |
| `scopes` | array of string | no |  |  |
| `expires_in_days` | integer (nullable) | no | ≥ 1.0; ≤ 3650.0; default `365` |  |

#### `ApiKeyCreated`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `id` | string (uuid) | yes |  |  |
| `name` | string | yes |  |  |
| `prefix` | string | yes |  |  |
| `scopes` | array of string | yes |  |  |
| `expires_at` | string (date-time) (nullable) | yes |  |  |
| `last_used_at` | string (date-time) (nullable) | yes |  |  |
| `revoked_at` | string (date-time) (nullable) | yes |  |  |
| `created_at` | string (date-time) | yes |  |  |
| `api_key` | string | yes |  | Shown exactly once. VEYRS stores only its hash. |

#### `ApiKeyOut`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `id` | string (uuid) | yes |  |  |
| `name` | string | yes |  |  |
| `prefix` | string | yes |  |  |
| `scopes` | array of string | yes |  |  |
| `expires_at` | string (date-time) (nullable) | yes |  |  |
| `last_used_at` | string (date-time) (nullable) | yes |  |  |
| `revoked_at` | string (date-time) (nullable) | yes |  |  |
| `created_at` | string (date-time) | yes |  |  |

#### `ApiKeyPolicyUpdate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `allow_no_expiry` | boolean | yes |  |  |

#### `ApplyRequest`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `version` | string (nullable) | no | max length 32 |  |
| `source` | string enum | no | one of `release`, `upload`, `local`, `git`; default `"release"` |  |

#### `AuditOut`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `id` | string (uuid) | yes |  |  |
| `created_at` | string (date-time) | yes |  |  |
| `actor_label` | string | yes |  |  |
| `action` | string | yes |  |  |
| `object_type` | string | yes |  |  |
| `object_id` | string (nullable) | yes |  |  |
| `object_label` | string (nullable) | yes |  |  |
| `changes` | object | yes |  |  |
| `correlation_id` | string (nullable) | yes |  |  |
| `ip_address` | string (nullable) | yes |  |  |

#### `DepartmentCreate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string | yes | min length 2; max length 160 |  |
| `description` | string (nullable) | no |  |  |
| `manager_id` | string (uuid) (nullable) | no |  |  |

#### `DepartmentOut`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `id` | string (uuid) | yes |  |  |
| `name` | string | yes |  |  |
| `description` | string (nullable) | yes |  |  |
| `manager_id` | string (uuid) (nullable) | yes |  |  |
| `created_at` | string (date-time) | yes |  |  |

#### `FirstAdministrator`

Either somebody of the home organization, or a new account of its own.

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `user_id` | string (uuid) (nullable) | no |  |  |
| `email` | string (email) (nullable) | no |  |  |
| `full_name` | string (nullable) | no | min length 2; max length 200 |  |
| `password` | string (nullable) | no | max length 512 |  |

#### `GitSourceChange`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `url` | string | no | max length 500; default `""` |  |
| `token` | string (nullable) | no | max length 1000 |  |
| `clear_token` | boolean | no | default `false` |  |
| `allowed_signers` | string | no | max length 20000; default `""` |  |

#### `HTTPValidationError`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `detail` | array of `ValidationError` | no |  |  |

#### `IntakeAssign`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `organization_id` | string (uuid) | yes |  |  |

#### `LdapSettingsUpdate`

Directory (LDAP / Active Directory) configuration for this tenant.

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `enabled` | boolean (nullable) | no |  |  |
| `host` | string (nullable) | no | max length 255 |  |
| `port` | integer (nullable) | no | ≥ 1.0; ≤ 65535.0 |  |
| `use_ssl` | boolean (nullable) | no |  |  |
| `start_tls` | boolean (nullable) | no |  |  |
| `verify_certificate` | boolean (nullable) | no |  |  |
| `timeout_seconds` | integer (nullable) | no | ≥ 1.0; ≤ 60.0 |  |
| `bind_dn` | string (nullable) | no | max length 512 |  |
| `bind_password` | string (nullable) | no | max length 512 |  |
| `clear_bind_password` | boolean | no | default `false` |  |
| `base_dn` | string (nullable) | no | max length 512 |  |
| `user_filter` | string (nullable) | no | max length 1024 |  |
| `attr_username` | string (nullable) | no | max length 64 |  |
| `attr_email` | string (nullable) | no | max length 64 |  |
| `attr_full_name` | string (nullable) | no | max length 64 |  |
| `attr_member_of` | string (nullable) | no | max length 64 |  |
| `group_role_map` | object (nullable) | no |  |  |
| `jit_provisioning` | boolean (nullable) | no |  |  |
| `default_role_slugs` | array of string (nullable) | no |  |  |
| `sync_roles_on_login` | boolean (nullable) | no |  |  |

#### `LdapTestRequest`

Optionally name somebody to look up, to prove the filter finds them.

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `sample_identifier` | string (nullable) | no | max length 320 |  |

#### `MemberAdd`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `user_id` | string (uuid) | yes |  |  |
| `role_slugs` | array of string | yes | min items 1; max items 12 |  |
| `convert` | boolean | no | default `false` |  |

#### `MemberUpdate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `role_slugs` | array of string (nullable) | no | min items 1; max items 12 |  |
| `is_active` | boolean (nullable) | no |  |  |

#### `MfaPolicyUpdate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `require_mfa` | boolean (nullable) | no |  |  |
| `methods` | array of string enum (nullable) | no |  |  |

#### `ModuleSwitch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `enabled` | boolean | yes |  |  |

#### `NvdApiKey`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `key` | string | no | max length 100; default `""` |  |

#### `OidcSettingsUpdate`

Single sign-on for this tenant. Absent keys are left alone.

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `enabled` | boolean (nullable) | no |  |  |
| `issuer` | string (nullable) | no | max length 500 |  |
| `client_id` | string (nullable) | no | max length 255 |  |
| `redirect_uri` | string (nullable) | no | max length 500 |  |
| `scopes` | string (nullable) | no | max length 300 |  |
| `email_claim` | string (nullable) | no | max length 100 |  |
| `groups_claim` | string (nullable) | no | max length 100 |  |
| `group_role_map` | object (nullable) | no |  |  |
| `jit_provisioning` | boolean (nullable) | no |  |  |
| `require_mfa_amr` | boolean (nullable) | no |  |  |
| `button_label` | string (nullable) | no | max length 60 |  |
| `client_secret` | string (nullable) | no | min length 8; max length 500 |  |

#### `OrganizationCreate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string | yes | min length 2; max length 200 |  |
| `slug` | string | yes | min length 2; max length 80 |  |
| `default_locale` | string | no | pattern ^(en\|es\|de\|fr\|it)$; default `"en"` |  |
| `administrator` | `FirstAdministrator` | yes |  |  |
| `shared` | array of string | no | max items 40 |  |

#### `OrganizationOut`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `id` | string (uuid) | yes |  |  |
| `name` | string | yes |  |  |
| `slug` | string | yes |  |  |
| `invoicing_code` | string (nullable) | yes |  |  |
| `default_locale` | string | yes |  |  |
| `timezone` | string | yes |  |  |
| `is_active` | boolean | yes |  |  |
| `created_at` | string (date-time) | yes |  |  |
| `previous_slugs` | array of string | no |  |  |

#### `OrganizationSlugUpdate`

The sign-in organization identifier (0.52.0, services/org_slug.py).

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `slug` | string | yes | min length 2; max length 80 |  |

#### `OrganizationUpdate`

Profile fields only.

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string (nullable) | no | min length 2; max length 200 |  |
| `invoicing_code` | string (nullable) | no | max length 40 |  |
| `default_locale` | string (nullable) | no | pattern ^(en\|es\|de\|fr\|it)$ |  |
| `timezone` | string (nullable) | no |  |  |

#### `OutboundProxySettings`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `enabled` | boolean | no | default `false` |  |
| `url` | string (nullable) | no | max length 300 |  |
| `username` | string (nullable) | no | max length 255 |  |
| `password` | string (nullable) | no | max length 500 |  |
| `bypass` | array of string | no | max items 400 |  |
| `bypass_private` | boolean | no | default `true` |  |

#### `OutboundProxyTest`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `url` | string (nullable) | no | max length 2000 |  |
| `settings` | `OutboundProxySettings` (nullable) | no |  |  |

#### `Page_AuditOut_`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `items` | array of `AuditOut` | yes |  |  |
| `total` | integer | yes |  |  |
| `limit` | integer | yes |  |  |
| `offset` | integer | yes |  |  |
| `page` | integer | no | default `1` |  |
| `size` | integer | no | default `50` |  |

#### `Page_TeamOut_`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `items` | array of `TeamOut` | yes |  |  |
| `total` | integer | yes |  |  |
| `limit` | integer | yes |  |  |
| `offset` | integer | yes |  |  |
| `page` | integer | no | default `1` |  |
| `size` | integer | no | default `50` |  |

#### `Page_UserOut_`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `items` | array of `UserOut` | yes |  |  |
| `total` | integer | yes |  |  |
| `limit` | integer | yes |  |  |
| `offset` | integer | yes |  |  |
| `page` | integer | no | default `1` |  |
| `size` | integer | no | default `50` |  |

#### `PasswordPolicyUpdate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `min_length` | integer (nullable) | no | ≥ 8.0; ≤ 128.0 |  |
| `require_uppercase` | boolean (nullable) | no |  |  |
| `require_lowercase` | boolean (nullable) | no |  |  |
| `require_digit` | boolean (nullable) | no |  |  |
| `require_symbol` | boolean (nullable) | no |  |  |
| `forbid_personal` | boolean (nullable) | no |  |  |
| `history` | integer (nullable) | no | ≥ 0.0; ≤ 24.0 |  |
| `max_age_days` | integer (nullable) | no | ≥ 0.0; ≤ 3650.0 |  |
| `warn_days` | integer (nullable) | no | ≥ 0.0; ≤ 90.0 |  |
| `self_service_reset` | boolean (nullable) | no |  |  |

#### `RadiusSettingsUpdate`

RADIUS for this tenant. Absent keys are left alone (`exclude_unset`).

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `enabled` | boolean (nullable) | no |  |  |
| `servers` | array of string (nullable) | no | max items 4 |  |
| `timeout_seconds` | integer (nullable) | no | ≥ 1.0; ≤ 120.0 |  |
| `retries` | integer (nullable) | no | ≥ 0.0; ≤ 3.0 |  |
| `nas_identifier` | string (nullable) | no | max length 64 |  |
| `role_attribute` | string (nullable) | no | max length 20 |  |
| `value_role_map` | object (nullable) | no |  |  |
| `secret` | string (nullable) | no | min length 16; max length 128 |  |

#### `RadiusTestRequest`

A real exchange needs a real account: use a dedicated test account.

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `user_name` | string | yes | min length 1; max length 253 |  |
| `password` | string | yes | min length 1; max length 128 |  |
| `code` | string (nullable) | no | max length 64 |  |

#### `RiskRegisterUpdate`

Turn this tenant's risk register on or off.

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `risk_register_enabled` | boolean | yes |  |  |
| `reason` | string (nullable) | no |  |  |

#### `RoleCreate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string | yes | min length 2; max length 120 |  |
| `slug` | string | yes | min length 2; max length 80; pattern ^[a-z0-9][a-z0-9-]*$ |  |
| `description` | string (nullable) | no |  |  |
| `permissions` | array of string | no |  |  |

#### `RoleOut`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `id` | string (uuid) | yes |  |  |
| `name` | string | yes |  |  |
| `slug` | string | yes |  |  |
| `description` | string (nullable) | yes |  |  |
| `is_builtin` | boolean | yes |  |  |
| `permissions` | array of string | yes |  |  |
| `organization_id` | string (uuid) (nullable) | yes |  |  |
| `guide` | object | yes |  |  |

#### `RoleUpdate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string (nullable) | no | min length 2; max length 120 |  |
| `description` | string (nullable) | no |  |  |
| `permissions` | array of string (nullable) | no |  |  |

#### `ScanningUpdate`

Turn this tenant's active scanning on or off.

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `active_scanning_enabled` | boolean | yes |  |  |
| `reason` | string (nullable) | no |  |  |
| `cancel_queued_jobs` | boolean | no | default `true` |  |

#### `SharedSections`

The sections this organization takes from the main one. Empty = all its own.

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `sections` | array of string | yes | max items 40 |  |

#### `TeamCreate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string | yes | min length 2; max length 160 |  |
| `slug` | string | yes | min length 2; max length 80; pattern ^[a-z0-9][a-z0-9-]*$ |  |
| `description` | string (nullable) | no |  |  |
| `email` | string (nullable) | no |  |  |
| `emails` | array of string (nullable) | no | max items 20 |  |
| `department_id` | string (uuid) (nullable) | no |  |  |
| `manager_id` | string (uuid) (nullable) | no |  |  |
| `escalation_chain` | object | no |  |  |

#### `TeamMemberOut`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `user_id` | string (uuid) | yes |  |  |
| `email` | string | yes |  |  |
| `full_name` | string (nullable) | no |  |  |
| `role_in_team` | string | yes |  |  |
| `emails` | array of string | no |  |  |

#### `TeamMemberUpdate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `role_in_team` | string enum (nullable) | no | one of `member`, `lead` |  |
| `emails` | array of string (nullable) | no | max items 20 |  |

#### `TeamOut`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `id` | string (uuid) | yes |  |  |
| `name` | string | yes |  |  |
| `slug` | string | yes |  |  |
| `description` | string (nullable) | yes |  |  |
| `email` | string (nullable) | yes |  |  |
| `department_id` | string (uuid) (nullable) | yes |  |  |
| `manager_id` | string (uuid) (nullable) | yes |  |  |
| `escalation_chain` | object | yes |  |  |
| `created_at` | string (date-time) | yes |  |  |
| `member_count` | integer | no | default `0` |  |
| `emails` | array of string | no |  |  |
| `leads` | array of string | no |  |  |

#### `TeamUpdate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string (nullable) | no | min length 2; max length 160 |  |
| `description` | string (nullable) | no |  |  |
| `email` | string (nullable) | no |  |  |
| `emails` | array of string (nullable) | no | max items 20 |  |
| `department_id` | string (uuid) (nullable) | no |  |  |
| `manager_id` | string (uuid) (nullable) | no |  |  |
| `escalation_chain` | object (nullable) | no |  |  |

#### `TemplateOut`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `id` | string (uuid) | yes |  |  |
| `slug` | string | yes |  |  |
| `locale` | string | yes |  |  |
| `subject` | string | yes |  |  |
| `body` | string | yes |  |  |

#### `TemplateWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `subject` | string | yes | min length 1; max length 300 |  |
| `body` | string | yes | min length 1; max length 20000 |  |

#### `TicketingUpdate`

Choose which system owns remediation work for this tenant.

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `mode` | string | yes |  |  |
| `connector_id` | string (uuid) (nullable) | no |  |  |
| `reason` | string (nullable) | no |  |  |

#### `TrustCaImport`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `pem` | string | yes | min length 1; max length 200000 |  |
| `name` | string (nullable) | no | max length 180 |  |
| `note` | string (nullable) | no | max length 500 |  |

#### `TrustCaUpdate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `is_enabled` | boolean (nullable) | no |  |  |
| `name` | string (nullable) | no | min length 1; max length 200 |  |
| `note` | string (nullable) | no | max length 500 |  |

#### `TrustProbe`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `host` | string | yes | min length 1; max length 253 |  |
| `port` | integer | no | ≥ 1.0; ≤ 65535.0; default `443` |  |

#### `UpdateMethodChange`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `method` | string enum | yes | one of `packages`, `git`, `both` |  |

#### `UserCreate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `email` | string | yes |  |  |
| `username` | string (nullable) | no |  |  |
| `full_name` | string | yes | min length 2; max length 200 |  |
| `password` | string (nullable) | no | max length 512 |  |
| `job_title` | string (nullable) | no | max length 160 |  |
| `locale` | string | no | pattern ^(en\|es\|de\|fr\|it)$; default `"en"` |  |
| `role_slugs` | array of string | no |  |  |
| `team_ids` | array of string (uuid) | no |  |  |
| `scope_team_ids` | array of string (uuid) | no |  |  |
| `require_password_change` | boolean | no | default `false` |  |
| `require_mfa` | boolean | no | default `false` |  |

#### `UserOut`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `id` | string (uuid) | yes |  |  |
| `email` | string | yes |  |  |
| `username` | string (nullable) | no |  |  |
| `ldap_dn` | string (nullable) | no |  |  |
| `full_name` | string | yes |  |  |
| `job_title` | string (nullable) | yes |  |  |
| `locale` | string | yes |  |  |
| `is_active` | boolean | yes |  |  |
| `is_superuser` | boolean | yes |  |  |
| `mfa_enabled` | boolean | yes |  |  |
| `mfa_required` | boolean | no | default `false` |  |
| `last_login_at` | string (date-time) (nullable) | yes |  |  |
| `created_at` | string (date-time) | yes |  |  |
| `roles` | array of string | no |  |  |
| `password_changed_at` | string (date-time) (nullable) | no |  |  |
| `password_must_change` | boolean | no | default `false` |  |
| `password_expires_at` | string (date-time) (nullable) | no |  |  |
| `password_state` | string (nullable) | no |  |  |
| `teams` | array of object | no |  |  |
| `linked` | boolean | no | default `false` |  |

#### `UserScopeUpdate`

Rewrite which teams a user's role grants are narrowed to.

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `team_ids` | array of string (uuid) | no |  |  |

#### `UserSetPassword`

An administrator sets a local account's password (0.51.0, SI-0018).

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `password` | string | yes | max length 512 |  |
| `require_password_change` | boolean | no | default `true` |  |

#### `UserUpdate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `email` | string (nullable) | no |  |  |
| `full_name` | string (nullable) | no | min length 2; max length 200 |  |
| `username` | string (nullable) | no |  |  |
| `job_title` | string (nullable) | no | max length 160 |  |
| `locale` | string (nullable) | no | pattern ^(en\|es\|de\|fr\|it)$ |  |
| `is_active` | boolean (nullable) | no |  |  |
| `role_slugs` | array of string (nullable) | no |  |  |
| `mfa_required` | boolean (nullable) | no |  |  |

#### `ValidationError`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `loc` | array of string \| integer | yes |  |  |
| `msg` | string | yes |  |  |
| `type` | string | yes |  |  |
| `input` | object | no |  |  |
| `ctx` | object | no |  |  |

#### `WebCertAttach`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `certificate` | string | yes | min length 1; max length 400000 |  |
| `chain` | string (nullable) | no | max length 400000 |  |
| `request_id` | string (uuid) (nullable) | no |  |  |

#### `WebCertImport`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `certificate` | string (nullable) | no | max length 400000 |  |
| `private_key` | string (nullable) | no | max length 100000 |  |
| `chain` | string (nullable) | no | max length 400000 |  |
| `pkcs12_base64` | string (nullable) | no | max length 600000 |  |
| `passphrase` | string (nullable) | no | max length 1024 |  |
| `note` | string (nullable) | no | max length 500 |  |

#### `WebCertPolicy`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `redirect_http` | boolean | yes |  |  |

#### `WebCertPublish`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `https_bind` | string | no | max length 32; default `""` |  |
| `public_url` | string (nullable) | no | max length 300 |  |

#### `WebCertRequestCreate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `common_name` | string | yes | min length 1; max length 253 |  |
| `extra_names` | string (nullable) | no | max length 20000 |  |
| `key_type` | string | no | max length 16; default `"rsa-3072"` |  |
| `organization` | string (nullable) | no | max length 64 |  |
| `organizational_unit` | string (nullable) | no | max length 64 |  |
| `locality` | string (nullable) | no | max length 64 |  |
| `state` | string (nullable) | no | max length 64 |  |
| `country` | string (nullable) | no | max length 2 |  |
| `note` | string (nullable) | no | max length 500 |  |

#### `WebhookOut`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `id` | string (uuid) | yes |  |  |
| `slug` | string | yes |  |  |
| `name` | string | yes |  |  |
| `url` | string | yes |  |  |
| `is_enabled` | boolean | yes |  |  |
| `events` | array of string | yes |  |  |
| `last_status` | integer (nullable) | yes |  |  |
| `last_error` | string (nullable) | yes |  |  |
| `last_sent_at` | string (date-time) (nullable) | yes |  |  |
| `created_at` | string (date-time) | yes |  |  |
| `signed` | boolean | no | default `false` |  |

#### `WebhookUpdate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string (nullable) | no | min length 1; max length 200 |  |
| `url` | string (nullable) | no | min length 1; max length 1000 |  |
| `is_enabled` | boolean (nullable) | no |  |  |
| `events` | array of string (nullable) | no | max items 100 |  |

#### `WebhookWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `slug` | string | yes | min length 1; max length 80; pattern ^[a-z0-9][a-z0-9-]*$ |  |
| `name` | string | yes | min length 1; max length 200 |  |
| `url` | string | yes | min length 1; max length 1000 |  |
| `is_enabled` | boolean | no | default `true` |  |
| `events` | array of string | no | max items 100 |  |

#### `veyrs__api__v1__intel_refresh__RefreshRequest`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `full_nvd` | boolean | no | default `false` |  |
