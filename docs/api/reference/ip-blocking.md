---
title: API reference: ip blocking
purpose: Every HTTP endpoint tagged `ip blocking`, generated from the running application's routes.
scope: Method, path, authentication, permissions, parameters, request and response schemas. Behaviour is explained in the functional docs.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py, backend/veyrs/main.py, backend/veyrs/api/v1]
related: [api/reference/README.md, API.md]
---

# API reference: ip blocking

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.


20 operations. Authentication classes are explained in the [reference index](README.md#authentication-classes).

| Method | Path | Summary | Auth | Permissions |
|---|---|---|---|---|
| `GET` | [`/api/v1/ip-blocking/blocks`](#get-apiv1ip-blockingblocks) | Blocked addresses: the current ones or the past ones | Authenticated | `ipblock:read` |
| `POST` | [`/api/v1/ip-blocking/blocks`](#post-apiv1ip-blockingblocks) | Block an address (in force within a minute) | Authenticated | `ipblock:write` |
| `PATCH` | [`/api/v1/ip-blocking/blocks/{block_id}`](#patch-apiv1ip-blockingblocksblock_id) | Change a block, or switch it off and on | Authenticated | `ipblock:write` |
| `POST` | [`/api/v1/ip-blocking/blocks/{block_id}/release`](#post-apiv1ip-blockingblocksblock_idrelease) | Unblock an address (lifted within a minute) | Authenticated | `ipblock:write` |
| `GET` | [`/api/v1/ip-blocking/log`](#get-apiv1ip-blockinglog) | Everything done here: by whom, asked by whom, and what each device did with it | Authenticated | `ipblock:read` |
| `GET` | [`/api/v1/ip-blocking/points`](#get-apiv1ip-blockingpoints) | The firewalls and Cloudflare zones that enforce the blocks | Authenticated | `ipblock:read` |
| `POST` | [`/api/v1/ip-blocking/points`](#post-apiv1ip-blockingpoints) | Add a firewall or a Cloudflare zone | Authenticated | `ipblock:admin` |
| `DELETE` | [`/api/v1/ip-blocking/points/{point_id}`](#delete-apiv1ip-blockingpointspoint_id) | Remove a firewall or a Cloudflare zone | Authenticated | `ipblock:admin` |
| `PUT` | [`/api/v1/ip-blocking/points/{point_id}`](#put-apiv1ip-blockingpointspoint_id) | Change a firewall or a Cloudflare zone | Authenticated | `ipblock:admin` |
| `POST` | [`/api/v1/ip-blocking/points/{point_id}/check`](#post-apiv1ip-blockingpointspoint_idcheck) | Read the device now (changes nothing on it) | Authenticated | `ipblock:admin` |
| `POST` | [`/api/v1/ip-blocking/preview`](#post-apiv1ip-blockingpreview) | The expression Cloudflare would get for these entries (writes nothing) | Authenticated | `ipblock:write` |
| `GET` | [`/api/v1/ip-blocking/quarantine`](#get-apiv1ip-blockingquarantine) | Addresses a FortiGate quarantines that were not blocked from here | Authenticated | `ipblock:read` |
| `POST` | [`/api/v1/ip-blocking/quarantine/release`](#post-apiv1ip-blockingquarantinerelease) | Lift an address a FortiGate quarantined | Authenticated | `ipblock:write` |
| `POST` | [`/api/v1/ip-blocking/refresh`](#post-apiv1ip-blockingrefresh) | Do what the job does, now: carry out what is pending and read every device | Authenticated | `ipblock:read` |
| `GET` | [`/api/v1/ip-blocking/settings`](#get-apiv1ip-blockingsettings) | The never-block list | Authenticated | `ipblock:read` |
| `PUT` | [`/api/v1/ip-blocking/settings`](#put-apiv1ip-blockingsettings) | Change the never-block list | Authenticated | `ipblock:admin` |
| `GET` | [`/api/v1/ip-blocking/waf`](#get-apiv1ip-blockingwaf) | The WAF rules of each connected Cloudflare zone, or the firewall policies of each account | Authenticated | `ipblock:read` |
| `POST` | [`/api/v1/ip-blocking/waf/{point_id}/rules`](#post-apiv1ip-blockingwafpoint_idrules) | Add a WAF rule to a Cloudflare zone (in force at once) | Authenticated | `ipblock:admin` |
| `DELETE` | [`/api/v1/ip-blocking/waf/{point_id}/rules/{rule_id}`](#delete-apiv1ip-blockingwafpoint_idrulesrule_id) | Delete a WAF rule made in VEYRS | Authenticated | `ipblock:admin` |
| `PUT` | [`/api/v1/ip-blocking/waf/{point_id}/rules/{rule_id}`](#put-apiv1ip-blockingwafpoint_idrulesrule_id) | Change a WAF rule made in VEYRS, or switch it off and on | Authenticated | `ipblock:admin` |

## GET /api/v1/ip-blocking/blocks

**Blocked addresses: the current ones or the past ones**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ipblock:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/ip_blocking/api.py:134` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `state` | query | string enum | no | one of `current`, `past`; default `"current"` |  |
| `direction` | query | string enum (nullable) | no | one of `source`, `destination` |  |
| `q` | query | string (nullable) | no | max length 100 |  |
| `limit` | query | integer | no | ≥ 1; ≤ 200; default `50` |  |
| `offset` | query | integer | no | ≥ 0; default `0` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/ip-blocking/blocks

**Block an address (in force within a minute)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ipblock:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/ip_blocking/api.py:164` |

**Request body** (`application/json`, required): `IpBlockIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/ip-blocking/blocks/{block_id}

**Change a block, or switch it off and on**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ipblock:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/ip_blocking/api.py:194` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `block_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `IpBlockEditIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/ip-blocking/blocks/{block_id}/release

**Unblock an address (lifted within a minute)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ipblock:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/ip_blocking/api.py:214` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `block_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `IpBlockReleaseIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/ip-blocking/log

**Everything done here: by whom, asked by whom, and what each device did with it**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ipblock:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/ip_blocking/api.py:490` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `q` | query | string (nullable) | no | max length 100 |  |
| `limit` | query | integer | no | ≥ 1; ≤ 200; default `50` |  |
| `offset` | query | integer | no | ≥ 0; default `0` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/ip-blocking/points

**The firewalls and Cloudflare zones that enforce the blocks**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ipblock:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/ip_blocking/api.py:342` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/ip-blocking/points

**Add a firewall or a Cloudflare zone**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ipblock:admin` |
| Success status | 201 |
| Handler | `backend/veyrs/features/ip_blocking/api.py:356` |

**Request body** (`application/json`, required): `IpBlockPointIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/ip-blocking/points/{point_id}

**Remove a firewall or a Cloudflare zone**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ipblock:admin` |
| Success status | 204 |
| Handler | `backend/veyrs/features/ip_blocking/api.py:390` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `point_id` | path | string (uuid) | yes |  |  |
| `force` | query | boolean | no | default `false` | Remove it although it still holds blocks; they stay on the device |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/ip-blocking/points/{point_id}

**Change a firewall or a Cloudflare zone**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ipblock:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/ip_blocking/api.py:364` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `point_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `IpBlockPointIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/ip-blocking/points/{point_id}/check

**Read the device now (changes nothing on it)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ipblock:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/ip_blocking/api.py:380` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `point_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/ip-blocking/preview

**The expression Cloudflare would get for these entries (writes nothing)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ipblock:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/ip_blocking/api.py:188` |

**Request body** (`application/json`, required): `IpBlockPreviewIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/ip-blocking/quarantine

**Addresses a FortiGate quarantines that were not blocked from here**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ipblock:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/ip_blocking/api.py:228` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/ip-blocking/quarantine/release

**Lift an address a FortiGate quarantined**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ipblock:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/ip_blocking/api.py:241` |

**Request body** (`application/json`, required): `IpBlockQuarantineReleaseIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/ip-blocking/refresh

**Do what the job does, now: carry out what is pending and read every device**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ipblock:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/ip_blocking/api.py:349` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/ip-blocking/settings

**The never-block list**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ipblock:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/ip_blocking/api.py:519` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/ip-blocking/settings

**Change the never-block list**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ipblock:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/ip_blocking/api.py:524` |

**Request body** (`application/json`, required): `IpBlockSettingsIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/ip-blocking/waf

**The WAF rules of each connected Cloudflare zone, or the firewall policies of each account**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ipblock:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/ip_blocking/api.py:459` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `kind` | query | string enum | no | one of `cloudflare`, `cf_network`; default `"cloudflare"` | `cloudflare`: zones. `cf_network`: accounts. As of the last read |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/ip-blocking/waf/{point_id}/rules

**Add a WAF rule to a Cloudflare zone (in force at once)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ipblock:admin` |
| Success status | 201 |
| Handler | `backend/veyrs/features/ip_blocking/api.py:468` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `point_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `IpBlockWafRuleIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/ip-blocking/waf/{point_id}/rules/{rule_id}

**Delete a WAF rule made in VEYRS**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ipblock:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/ip_blocking/api.py:481` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `point_id` | path | string (uuid) | yes |  |  |
| `rule_id` | path | string | yes | pattern ^[0-9A-Za-z]{1,64}$ |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/ip-blocking/waf/{point_id}/rules/{rule_id}

**Change a WAF rule made in VEYRS, or switch it off and on**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ipblock:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/ip_blocking/api.py:475` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `point_id` | path | string (uuid) | yes |  |  |
| `rule_id` | path | string | yes | pattern ^[0-9A-Za-z]{1,64}$ |  |

**Request body** (`application/json`, required): `IpBlockWafRuleIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## Schemas

Request and response models used on this page.

#### `HTTPValidationError`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `detail` | array of `ValidationError` | no |  |  |

#### `IpBlockEditIn`

What is left out stays as it is.

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `hours` | integer (nullable) | no | ≥ 1.0; ≤ 720.0 | From now; null: no end |
| `until` | string (date-time) (nullable) | no |  | A date instead of `hours` |
| `name` | string (nullable) | no | min length 1; max length 120 |  |
| `requested_by` | string (nullable) | no | min length 1; max length 200 |  |
| `reason` | string (nullable) | no | min length 3; max length 600 |  |
| `enabled` | boolean (nullable) | no |  | false: it stays in the list and no device enforces it |

#### `IpBlockIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `hours` | integer (nullable) | no | ≥ 1.0; ≤ 720.0 | From now; null: no end |
| `until` | string (date-time) (nullable) | no |  | A date instead of `hours` |
| `ip` | string | yes | min length 2; max length 300 | An address or, as a destination, a site (`blog.example.com`), which only the Cloudflare zone it belongs to can block |
| `direction` | string enum | yes | one of `source`, `destination` |  |
| `name` | string | yes | min length 1; max length 120 | What it is about. In a Cloudflare account, the entries with the same name share one firewall policy |
| `requested_by` | string | yes | min length 1; max length 200 | Who asked for it; who adds it is recorded apart |
| `reason` | string | yes | min length 3; max length 600 |  |
| `point_ids` | array of string (uuid) | yes | max items 100 |  |

#### `IpBlockPointIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string | yes | min length 1; max length 120 |  |
| `kind` | string enum | yes | one of `fortigate`, `opnsense`, `cloudflare`, `cf_network` | `cloudflare`: the custom rules of a zone. `cf_network`: the firewall policies of an account |
| `base_url` | string (nullable) | no | max length 500 |  |
| `vdom` | string (nullable) | no | max length 64; pattern ^[\w.-]*$ |  |
| `zone` | string (nullable) | no | max length 253; pattern ^[\w.-]*$ |  |
| `account_id` | string (nullable) | no | max length 64 | cf_network |
| `condition` | string (nullable) | no | max length 500 | cf_network: also in every policy, for example `cf.colo.name ne "test"` |
| `read_only` | boolean | no | default `false` | Queries only: VEYRS reads it and never changes it |
| `verify_tls` | boolean | no | default `true` |  |
| `api_token` | string (nullable) | no | max length 4000 | For OPNsense, `key:secret` |

#### `IpBlockPreviewIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `hours` | integer (nullable) | no | ≥ 1.0; ≤ 720.0 | From now; null: no end |
| `until` | string (date-time) (nullable) | no |  | A date instead of `hours` |
| `ips` | array of string | yes | max items 100 |  |
| `direction` | string enum | yes | one of `source`, `destination` |  |
| `name` | string | no | max length 120; default `""` |  |
| `point_ids` | array of string (uuid) | yes | max items 100 |  |

#### `IpBlockQuarantineReleaseIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `reason` | string | yes | min length 3; max length 600 |  |
| `point_id` | string (uuid) | yes |  |  |
| `ip` | string | yes | min length 2; max length 60 |  |

#### `IpBlockReleaseIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `reason` | string | yes | min length 3; max length 600 |  |

#### `IpBlockSettingsIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `never_block` | array of string | yes | max items 1000 |  |

#### `IpBlockWafRuleIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string | yes | min length 1; max length 120 |  |
| `expression` | string | yes | min length 1; max length 4096 | In the rule language of Cloudflare: `http.request.uri.path eq "/wp-login.php"` |
| `action` | string enum | yes | one of `block`, `managed_challenge`, `js_challenge`, `challenge` |  |
| `enabled` | boolean | no | default `true` |  |

#### `ValidationError`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `loc` | array of string \| integer | yes |  |  |
| `msg` | string | yes |  |  |
| `type` | string | yes |  |  |
| `input` | object | no |  |  |
| `ctx` | object | no |  |  |
