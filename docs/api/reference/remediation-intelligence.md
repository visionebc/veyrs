---
title: API reference: Remediation intelligence
purpose: Every HTTP endpoint tagged `Remediation intelligence`, generated from the running application's routes.
scope: Method, path, authentication, permissions, parameters, request and response schemas. Behaviour is explained in the functional docs.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py, backend/veyrs/main.py, backend/veyrs/api/v1]
related: [api/reference/README.md, API.md]
---

# API reference: Remediation intelligence

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.


17 operations. Authentication classes are explained in the [reference index](README.md#authentication-classes).

| Method | Path | Summary | Auth | Permissions |
|---|---|---|---|---|
| `GET` | [`/api/v1/remediation/cves/{cve_id}`](#get-apiv1remediationcvescve_id) | Remediation intelligence for a CVE (optionally one product) | Authenticated | `remediation:read` |
| `GET` | [`/api/v1/remediation/findings/{finding_id}`](#get-apiv1remediationfindingsfinding_id) | Remediation intelligence, fix plan and scripts for a finding | Authenticated | `remediation:read` |
| `GET` | [`/api/v1/remediation/guidance`](#get-apiv1remediationguidance) | Curated guidance of this organization | Authenticated | `remediation:read` |
| `POST` | [`/api/v1/remediation/guidance`](#post-apiv1remediationguidance) | Add curated guidance for a CVE | Authenticated | `remediation:write` |
| `DELETE` | [`/api/v1/remediation/guidance/{guidance_id}`](#delete-apiv1remediationguidanceguidance_id) | Delete curated guidance | Authenticated | `remediation:delete` |
| `PATCH` | [`/api/v1/remediation/guidance/{guidance_id}`](#patch-apiv1remediationguidanceguidance_id) | Change curated guidance | Authenticated | `remediation:write` |
| `GET` | [`/api/v1/remediation/platforms`](#get-apiv1remediationplatforms) | Platforms a procedure/script can be generated for | Authenticated | `remediation:read` |
| `GET` | [`/api/v1/remediation/scripts`](#get-apiv1remediationscripts) | Generated procedures and scripts | Authenticated | `remediation:read` |
| `POST` | [`/api/v1/remediation/scripts`](#post-apiv1remediationscripts) | Generate a draft procedure and script | Authenticated | `remediation:write` |
| `DELETE` | [`/api/v1/remediation/scripts/{script_id}`](#delete-apiv1remediationscriptsscript_id) | Archive a script | Authenticated | `remediation:delete` |
| `GET` | [`/api/v1/remediation/scripts/{script_id}`](#get-apiv1remediationscriptsscript_id) | One script with its history | Authenticated | `remediation:read` |
| `PATCH` | [`/api/v1/remediation/scripts/{script_id}`](#patch-apiv1remediationscriptsscript_id) | Edit a script (an approved script returns to draft) | Authenticated | `remediation:write` |
| `POST` | [`/api/v1/remediation/scripts/{script_id}/approve`](#post-apiv1remediationscriptsscript_idapprove) | Approve (a different person from the author) | Authenticated | `remediation:write` |
| `GET` | [`/api/v1/remediation/scripts/{script_id}/download`](#get-apiv1remediationscriptsscript_iddownload) | Download the script (approved, or clearly marked draft) | Authenticated | `remediation:read` |
| `POST` | [`/api/v1/remediation/scripts/{script_id}/polish`](#post-apiv1remediationscriptsscript_idpolish) | Polish the procedure wording with a LOCAL AI provider | Authenticated | `remediation:write` |
| `POST` | [`/api/v1/remediation/scripts/{script_id}/reject`](#post-apiv1remediationscriptsscript_idreject) | Reject with a reason | Authenticated | `remediation:write` |
| `POST` | [`/api/v1/remediation/scripts/{script_id}/submit`](#post-apiv1remediationscriptsscript_idsubmit) | Submit for review | Authenticated | `remediation:write` |

## GET /api/v1/remediation/cves/{cve_id}

**Remediation intelligence for a CVE (optionally one product)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `remediation:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/remediation_plus/api.py:64` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `cve_id` | path | string | yes |  |  |
| `product_id` | query | string (uuid) (nullable) | no |  |  |
| `platform` | query | string (nullable) | no | max length 40 |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/remediation/findings/{finding_id}

**Remediation intelligence, fix plan and scripts for a finding**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `remediation:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/remediation_plus/api.py:75` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `finding_id` | path | string (uuid) | yes |  |  |
| `platform` | query | string (nullable) | no | max length 40 |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/remediation/guidance

**Curated guidance of this organization**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `remediation:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/remediation_plus/api.py:148` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `cve_id` | query | string (nullable) | no | max length 30 |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/remediation/guidance

**Add curated guidance for a CVE**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `remediation:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/remediation_plus/api.py:157` |

**Request body** (`application/json`, required): `RemediationGuidanceWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/remediation/guidance/{guidance_id}

**Delete curated guidance**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `remediation:delete` |
| Success status | 204 |
| Handler | `backend/veyrs/features/remediation_plus/api.py:200` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `guidance_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/remediation/guidance/{guidance_id}

**Change curated guidance**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `remediation:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/remediation_plus/api.py:182` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `guidance_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `RemediationGuidancePatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/remediation/platforms

**Platforms a procedure/script can be generated for**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `remediation:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/remediation_plus/api.py:55` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/remediation/scripts

**Generated procedures and scripts**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `remediation:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/remediation_plus/api.py:234` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `finding_id` | query | string (uuid) (nullable) | no |  |  |
| `status` | query | string (nullable) | no | max length 20 |  |
| `q` | query | string (nullable) | no | max length 100 |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/remediation/scripts

**Generate a draft procedure and script**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `remediation:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/remediation_plus/api.py:242` |

**Request body** (`application/json`, required): `RemediationGenerate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/remediation/scripts/{script_id}

**Archive a script**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `remediation:delete` |
| Success status | 204 |
| Handler | `backend/veyrs/features/remediation_plus/api.py:349` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `script_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/remediation/scripts/{script_id}

**One script with its history**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `remediation:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/remediation_plus/api.py:263` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `script_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/remediation/scripts/{script_id}

**Edit a script (an approved script returns to draft)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `remediation:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/remediation_plus/api.py:273` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `script_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `RemediationScriptPatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/remediation/scripts/{script_id}/approve

**Approve (a different person from the author)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `remediation:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/remediation_plus/api.py:298` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `script_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`): `RemediationReview` (nullable)

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/remediation/scripts/{script_id}/download

**Download the script (approved, or clearly marked draft)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `remediation:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/remediation_plus/api.py:328` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `script_id` | path | string (uuid) | yes |  |  |
| `approved` | query | boolean | no | default `true` | refuse unless approved and unchanged since |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/remediation/scripts/{script_id}/polish

**Polish the procedure wording with a LOCAL AI provider**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `remediation:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/remediation_plus/api.py:286` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `script_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/remediation/scripts/{script_id}/reject

**Reject with a reason**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `remediation:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/remediation_plus/api.py:298` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `script_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`): `RemediationReview` (nullable)

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/remediation/scripts/{script_id}/submit

**Submit for review**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `remediation:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/remediation_plus/api.py:298` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `script_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`): `RemediationReview` (nullable)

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

#### `RemediationGenerate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `finding_id` | string (uuid) (nullable) | no |  |  |
| `cve_id` | string (nullable) | no | pattern ^CVE-\d{4}-\d{4,}$ |  |
| `asset_id` | string (uuid) (nullable) | no |  |  |
| `platform` | string (nullable) | no | max length 40 |  |
| `params` | object | no |  |  |
| `title` | string (nullable) | no | max length 300 |  |

#### `RemediationGuidancePatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `recommended_patch` | string (nullable) | no | max length 8000 |  |
| `mitigation` | string (nullable) | no | max length 8000 |  |
| `workaround` | string (nullable) | no | max length 8000 |  |
| `dependencies` | array of string (nullable) | no | max items 50 |  |
| `effort` | string enum (nullable) | no | one of `low`, `medium`, `high` |  |
| `effort_hours` | number (nullable) | no | ≥ 0.0; ≤ 10000.0 |  |
| `downtime` | string enum (nullable) | no | one of `none`, `brief`, `maintenance_window`, `extended` |  |
| `downtime_minutes` | integer (nullable) | no | ≥ 0.0; ≤ 100000.0 |  |
| `restart` | string enum (nullable) | no | one of `none`, `service`, `container`, `rolling`, `host`, `device` |  |
| `rollback` | string (nullable) | no | max length 8000 |  |
| `verification` | string (nullable) | no | max length 8000 |  |
| `references` | array of object (nullable) | no | max items 50 |  |
| `notes` | string (nullable) | no | max length 8000 |  |

#### `RemediationGuidanceWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `cve_id` | string | yes | pattern ^CVE-\d{4}-\d{4,}$ |  |
| `vendor_key` | string | no | max length 200; default `""` |  |
| `product_key` | string | no | max length 200; default `""` |  |
| `recommended_patch` | string (nullable) | no | max length 8000 |  |
| `mitigation` | string (nullable) | no | max length 8000 |  |
| `workaround` | string (nullable) | no | max length 8000 |  |
| `dependencies` | array of string | no | max items 50 |  |
| `effort` | string enum (nullable) | no | one of `low`, `medium`, `high` |  |
| `effort_hours` | number (nullable) | no | ≥ 0.0; ≤ 10000.0 |  |
| `downtime` | string enum (nullable) | no | one of `none`, `brief`, `maintenance_window`, `extended` |  |
| `downtime_minutes` | integer (nullable) | no | ≥ 0.0; ≤ 100000.0 |  |
| `restart` | string enum (nullable) | no | one of `none`, `service`, `container`, `rolling`, `host`, `device` |  |
| `rollback` | string (nullable) | no | max length 8000 |  |
| `verification` | string (nullable) | no | max length 8000 |  |
| `references` | array of object | no | max items 50 |  |
| `notes` | string (nullable) | no | max length 8000 |  |

#### `RemediationReview`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `note` | string (nullable) | no | max length 2000 |  |

#### `RemediationScriptPatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `title` | string (nullable) | no | max length 300 |  |
| `body` | string (nullable) | no | max length 200000 |  |
| `procedure` | array of string (nullable) | no | max items 100 |  |
| `verification` | array of string (nullable) | no | max items 50 |  |
| `rollback` | array of string (nullable) | no | max items 50 |  |

#### `ValidationError`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `loc` | array of string \| integer | yes |  |  |
| `msg` | string | yes |  |  |
| `type` | string | yes |  |  |
| `input` | object | no |  |  |
| `ctx` | object | no |  |  |
