---
title: API reference: identity exposure
purpose: Every HTTP endpoint tagged `identity exposure`, generated from the running application's routes.
scope: Method, path, authentication, permissions, parameters, request and response schemas. Behaviour is explained in the functional docs.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py, backend/veyrs/main.py, backend/veyrs/api/v1]
related: [api/reference/README.md, API.md]
---

# API reference: identity exposure

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.


13 operations. Authentication classes are explained in the [reference index](README.md#authentication-classes).

| Method | Path | Summary | Auth | Permissions |
|---|---|---|---|---|
| `GET` | [`/api/v1/identity/detections`](#get-apiv1identitydetections) | Identity detections | Authenticated | `identity:read` |
| `PATCH` | [`/api/v1/identity/detections/{detection_id}`](#patch-apiv1identitydetectionsdetection_id) | Resolve, accept or reopen a detection | Authenticated | `identity:write` |
| `GET` | [`/api/v1/identity/directories`](#get-apiv1identitydirectories) | Configured directories | Authenticated | `identity:read` |
| `POST` | [`/api/v1/identity/directories`](#post-apiv1identitydirectories) | Add a directory | Authenticated | `identity:admin` |
| `DELETE` | [`/api/v1/identity/directories/{directory_id}`](#delete-apiv1identitydirectoriesdirectory_id) | Delete a directory and everything collected from it | Authenticated | `identity:admin` |
| `PATCH` | [`/api/v1/identity/directories/{directory_id}`](#patch-apiv1identitydirectoriesdirectory_id) | Change a directory | Authenticated | `identity:admin` |
| `POST` | [`/api/v1/identity/directories/{directory_id}/collect`](#post-apiv1identitydirectoriesdirectory_idcollect) | Collect this directory now | Authenticated | `identity:write` |
| `POST` | [`/api/v1/identity/directories/{directory_id}/test`](#post-apiv1identitydirectoriesdirectory_idtest) | Test the connection (bind / token) without collecting | Authenticated | `identity:admin` |
| `GET` | [`/api/v1/identity/policies`](#get-apiv1identitypolicies) | Password policies, PSOs, conditional-access policies and trusts | Authenticated | `identity:read` |
| `GET` | [`/api/v1/identity/principals`](#get-apiv1identityprincipals) | Principals (users, groups, computers, service principals...) | Authenticated | `identity:read` |
| `GET` | [`/api/v1/identity/principals/{principal_id}`](#get-apiv1identityprincipalsprincipal_id) | One principal with its groups, members, detections and score | Authenticated | `identity:read` |
| `GET` | [`/api/v1/identity/privileged`](#get-apiv1identityprivileged) | Privileged principals inventory | Authenticated | `identity:read` |
| `GET` | [`/api/v1/identity/summary`](#get-apiv1identitysummary) | Identity exposure overview | Authenticated | `identity:read` |

## GET /api/v1/identity/detections

**Identity detections**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `identity:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/identity/api.py:241` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `status` | query | string enum | no | one of `open`, `resolved`, `accepted`, `auto_resolved`, `all`; default `"open"` |  |
| `severity` | query | string (nullable) | no | max length 20 |  |
| `kind` | query | string (nullable) | no | max length 60 |  |
| `directory_id` | query | string (uuid) (nullable) | no |  |  |
| `limit` | query | integer | no | ≥ 1; ≤ 1000; default `100` |  |
| `offset` | query | integer | no | ≥ 0; default `0` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/identity/detections/{detection_id}

**Resolve, accept or reopen a detection**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `identity:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/identity/api.py:266` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `detection_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `IdentityDetectionPatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/identity/directories

**Configured directories**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `identity:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/identity/api.py:83` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/identity/directories

**Add a directory**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `identity:admin` |
| Success status | 201 |
| Handler | `backend/veyrs/features/identity/api.py:91` |

**Request body** (`application/json`, required): `IdentityDirectoryIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/identity/directories/{directory_id}

**Delete a directory and everything collected from it**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `identity:admin` |
| Success status | 204 |
| Handler | `backend/veyrs/features/identity/api.py:147` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `directory_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/identity/directories/{directory_id}

**Change a directory**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `identity:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/identity/api.py:114` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `directory_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `IdentityDirectoryPatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/identity/directories/{directory_id}/collect

**Collect this directory now**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `identity:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/identity/api.py:169` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `directory_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/identity/directories/{directory_id}/test

**Test the connection (bind / token) without collecting**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `identity:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/identity/api.py:158` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `directory_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/identity/policies

**Password policies, PSOs, conditional-access policies and trusts**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `identity:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/identity/api.py:289` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `directory_id` | query | string (uuid) (nullable) | no |  |  |
| `kind` | query | string (nullable) | no | max length 30 |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/identity/principals

**Principals (users, groups, computers, service principals...)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `identity:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/identity/api.py:185` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `directory_id` | query | string (uuid) (nullable) | no |  |  |
| `kind` | query | string (nullable) | no | max length 20 |  |
| `privileged` | query | boolean (nullable) | no |  |  |
| `service_account` | query | boolean (nullable) | no |  |  |
| `enabled` | query | boolean (nullable) | no |  |  |
| `q` | query | string (nullable) | no | max length 200 |  |
| `min_score` | query | number (nullable) | no | ≥ 0.0; ≤ 100.0 |  |
| `sort` | query | string enum | no | one of `score`, `name`, `last_logon`; default `"score"` |  |
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `50` |  |
| `offset` | query | integer | no | ≥ 0; default `0` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/identity/principals/{principal_id}

**One principal with its groups, members, detections and score**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `identity:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/identity/api.py:220` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `principal_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/identity/privileged

**Privileged principals inventory**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `identity:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/identity/api.py:228` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/identity/summary

**Identity exposure overview**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `identity:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/identity/api.py:75` |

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

#### `IdentityDetectionPatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `status` | string enum | yes | one of `open`, `resolved`, `accepted` |  |
| `note` | string (nullable) | no | max length 4000 |  |

#### `IdentityDirectoryIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string | yes | min length 1; max length 160 |  |
| `kind` | string enum | yes | one of `ad`, `ldap`, `entra` |  |
| `enabled` | boolean | no | default `true` |  |
| `config` | object | no |  |  |
| `secret` | string (nullable) | no | max length 4096 |  |
| `collect_interval_hours` | integer | no | ≥ 0.0; ≤ 720.0; default `24` |  |

#### `IdentityDirectoryPatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string (nullable) | no | min length 1; max length 160 |  |
| `enabled` | boolean (nullable) | no |  |  |
| `config` | object (nullable) | no |  |  |
| `secret` | string (nullable) | no | max length 4096 |  |
| `clear_secret` | boolean | no | default `false` |  |
| `collect_interval_hours` | integer (nullable) | no | ≥ 0.0; ≤ 720.0 |  |

#### `ValidationError`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `loc` | array of string \| integer | yes |  |  |
| `msg` | string | yes |  |  |
| `type` | string | yes |  |  |
| `input` | object | no |  |  |
| `ctx` | object | no |  |  |
