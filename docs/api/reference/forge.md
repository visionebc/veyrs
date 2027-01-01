---
title: API reference: forge
purpose: Every HTTP endpoint tagged `forge`, generated from the running application's routes.
scope: Method, path, authentication, permissions, parameters, request and response schemas. Behaviour is explained in the functional docs.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py, backend/veyrs/main.py, backend/veyrs/api/v1]
related: [api/reference/README.md, API.md]
---

# API reference: forge

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.


5 operations. Authentication classes are explained in the [reference index](README.md#authentication-classes).

| Method | Path | Summary | Auth | Permissions |
|---|---|---|---|---|
| `DELETE` | [`/api/v1/forge-link`](#delete-apiv1forge-link) | Disconnect FORGE | Authenticated | `agent:admin` |
| `GET` | [`/api/v1/forge-link`](#get-apiv1forge-link) | FORGE connection | Authenticated | `agent:read` |
| `PUT` | [`/api/v1/forge-link`](#put-apiv1forge-link) | Connect FORGE | Authenticated | `agent:admin` |
| `GET` | [`/api/v1/forge-link/ips`](#get-apiv1forge-linkips) | Open findings the IPS of a FortiGate stops | Authenticated | `finding:read` |
| `GET` | [`/api/v1/forge-link/protection`](#get-apiv1forge-linkprotection) | Protection FORGE proved with its ARES tests | Authenticated | `risk:read` |

## DELETE /api/v1/forge-link

**Disconnect FORGE**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `agent:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/forge_link.py:69` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/forge-link

**FORGE connection**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `agent:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/forge_link.py:33` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/forge-link

**Connect FORGE**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `agent:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/forge_link.py:41` |

**Request body** (`application/json`, required): `ForgeLinkUpdate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/forge-link/ips

**Open findings the IPS of a FortiGate stops**

From the last reading (every 15 minutes, services/ips_coverage), worst risk first.

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `finding:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/forge_link.py:101` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/forge-link/protection

**Protection FORGE proved with its ARES tests**

Read from FORGE when asked, never stored. A FORGE that does not answer is `error`, not an empty list.

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `risk:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/forge_link.py:86` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## Schemas

Request and response models used on this page.

#### `ForgeLinkUpdate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `base_url` | string | yes | max length 200; pattern ^https://[A-Za-z0-9.\-\[\]:]+/?$ |  |
| `api_key` | string (nullable) | no | max length 200 |  |
| `verify_tls` | boolean | no | default `true` |  |

#### `HTTPValidationError`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `detail` | array of `ValidationError` | no |  |  |

#### `ValidationError`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `loc` | array of string \| integer | yes |  |  |
| `msg` | string | yes |  |  |
| `type` | string | yes |  |  |
| `input` | object | no |  |  |
| `ctx` | object | no |  |  |
