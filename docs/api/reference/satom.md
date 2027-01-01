---
title: API reference: satom
purpose: Every HTTP endpoint tagged `satom`, generated from the running application's routes.
scope: Method, path, authentication, permissions, parameters, request and response schemas. Behaviour is explained in the functional docs.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py, backend/veyrs/main.py, backend/veyrs/api/v1]
related: [api/reference/README.md, API.md]
---

# API reference: satom

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.


5 operations. Authentication classes are explained in the [reference index](README.md#authentication-classes).

| Method | Path | Summary | Auth | Permissions |
|---|---|---|---|---|
| `GET` | [`/api/v1/satom-link`](#get-apiv1satom-link) | SATOM connection state | Authenticated | `agent:read` |
| `PUT` | [`/api/v1/satom-link`](#put-apiv1satom-link) | Turn the SATOM connection on or off | Authenticated | `agent:admin` |
| `POST` | [`/api/v1/satom-link/code`](#post-apiv1satom-linkcode) | Replace the pairing code | Authenticated | `agent:admin` |
| `PUT` | [`/api/v1/satom-link/nuclei`](#put-apiv1satom-linknuclei) | Nuclei scans of SATOM: switch, scanner, profile, schedule | Authenticated | `agent:admin` |
| `POST` | [`/api/v1/satom-link/nuclei/scan`](#post-apiv1satom-linknucleiscan) | Scan every SATOM node with nuclei now | Authenticated | `agent:write` |

## GET /api/v1/satom-link

**SATOM connection state**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `agent:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/satom_link.py:24` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/satom-link

**Turn the SATOM connection on or off**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `agent:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/satom_link.py:32` |

**Request body** (`application/json`, required): `SatomLinkUpdate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/satom-link/code

**Replace the pairing code**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `agent:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/satom_link.py:58` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/satom-link/nuclei

**Nuclei scans of SATOM: switch, scanner, profile, schedule**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `agent:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/satom_link.py:85` |

**Request body** (`application/json`, required): `NucleiUpdate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/satom-link/nuclei/scan

**Scan every SATOM node with nuclei now**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `agent:write` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/satom_link.py:110` |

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

#### `NucleiUpdate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `enabled` | boolean | yes |  |  |
| `agent_id` | string (nullable) | no | max length 64 |  |
| `profile` | string | no | max length 20; default `"quick"` |  |
| `schedule` | string | no | max length 20; default `"off"` |  |

#### `SatomLinkUpdate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `enabled` | boolean | yes |  |  |
| `addresses` | array of string | no | max items 8 |  |
| `servers` | boolean (nullable) | no |  |  |

#### `ValidationError`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `loc` | array of string \| integer | yes |  |  |
| `msg` | string | yes |  |  |
| `type` | string | yes |  |  |
| `input` | object | no |  |  |
| `ctx` | object | no |  |  |
