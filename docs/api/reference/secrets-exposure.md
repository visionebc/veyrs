---
title: API reference: secrets exposure
purpose: Every HTTP endpoint tagged `secrets exposure`, generated from the running application's routes.
scope: Method, path, authentication, permissions, parameters, request and response schemas. Behaviour is explained in the functional docs.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py, backend/veyrs/main.py, backend/veyrs/api/v1]
related: [api/reference/README.md, API.md]
---

# API reference: secrets exposure

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.


19 operations. Authentication classes are explained in the [reference index](README.md#authentication-classes).

| Method | Path | Summary | Auth | Permissions |
|---|---|---|---|---|
| `GET` | [`/api/v1/secrets-exposure/export`](#get-apiv1secrets-exposureexport) | Export exposed secrets (masked) as CSV or JSON | Authenticated | `secretexposure:read` |
| `GET` | [`/api/v1/secrets-exposure/guidance`](#get-apiv1secrets-exposureguidance) | Remediation guidance per secret type | Authenticated | `secretexposure:read` |
| `POST` | [`/api/v1/secrets-exposure/import`](#post-apiv1secrets-exposureimport) | Import a Gitleaks, TruffleHog or Trivy report (findings + masked sightings) | Authenticated | `secretexposure:write` |
| `GET` | [`/api/v1/secrets-exposure/repositories`](#get-apiv1secrets-exposurerepositories) | Configured repositories (tokens never returned) | Authenticated | `secretexposure:read` |
| `POST` | [`/api/v1/secrets-exposure/repositories`](#post-apiv1secrets-exposurerepositories) | Add a repository | Authenticated | `secretexposure:admin` |
| `DELETE` | [`/api/v1/secrets-exposure/repositories/{repo_id}`](#delete-apiv1secrets-exposurerepositoriesrepo_id) | Remove a repository (its sightings stay) | Authenticated | `secretexposure:admin` |
| `PATCH` | [`/api/v1/secrets-exposure/repositories/{repo_id}`](#patch-apiv1secrets-exposurerepositoriesrepo_id) | Change a repository | Authenticated | `secretexposure:admin` |
| `POST` | [`/api/v1/secrets-exposure/repositories/{repo_id}/scan`](#post-apiv1secrets-exposurerepositoriesrepo_idscan) | Queue a scan of the repository (run by the secrets_exposure.scan job) | Authenticated | `secretexposure:write` |
| `GET` | [`/api/v1/secrets-exposure/rules`](#get-apiv1secrets-exposurerules) | The built-in detection rules of the native scanner | Authenticated | `secretexposure:read` |
| `POST` | [`/api/v1/secrets-exposure/scan`](#post-apiv1secrets-exposurescan) | Scan an uploaded file or archive (zip, tar, tar.gz) for secrets | Authenticated | `secretexposure:write` |
| `GET` | [`/api/v1/secrets-exposure/scans`](#get-apiv1secrets-exposurescans) | Scan jobs (counts only) | Authenticated | `secretexposure:read` |
| `GET` | [`/api/v1/secrets-exposure/scans/{job_id}`](#get-apiv1secrets-exposurescansjob_id) | One scan job | Authenticated | `secretexposure:read` |
| `GET` | [`/api/v1/secrets-exposure/secrets`](#get-apiv1secrets-exposuresecrets) | List exposed secrets (masked) | Authenticated | `secretexposure:read` |
| `GET` | [`/api/v1/secrets-exposure/secrets/{secret_id}`](#get-apiv1secrets-exposuresecretssecret_id) | One exposed secret with its sightings and guidance | Authenticated | `secretexposure:read` |
| `PATCH` | [`/api/v1/secrets-exposure/secrets/{secret_id}`](#patch-apiv1secrets-exposuresecretssecret_id) | Change the status of an exposed secret | Authenticated | `secretexposure:write` |
| `GET` | [`/api/v1/secrets-exposure/secrets/{secret_id}/explain`](#get-apiv1secrets-exposuresecretssecret_idexplain) | The context an explanation may use (masked metadata and places only) | Authenticated | `secretexposure:read` |
| `GET` | [`/api/v1/secrets-exposure/sightings`](#get-apiv1secrets-exposuresightings) | Places where secrets were seen | Authenticated | `secretexposure:read` |
| `GET` | [`/api/v1/secrets-exposure/summary`](#get-apiv1secrets-exposuresummary) | Exposed secrets by status, severity, type and source | Authenticated | `secretexposure:read` |
| `POST` | [`/api/v1/secrets-exposure/sync`](#post-apiv1secrets-exposuresync) | Fold secret findings of ordinary scanner imports into exposed secrets | Authenticated | `secretexposure:write` |

## GET /api/v1/secrets-exposure/export

**Export exposed secrets (masked) as CSV or JSON**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `secretexposure:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/secrets_exposure/api.py:390` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `format` | query | string enum | no | one of `csv`, `json`; default `"csv"` |  |
| `status` | query | string (nullable) | no |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/secrets-exposure/guidance

**Remediation guidance per secret type**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `secretexposure:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/secrets_exposure/api.py:412` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `type` | query | string (nullable) | no |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/secrets-exposure/import

**Import a Gitleaks, TruffleHog or Trivy report (findings + masked sightings)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `secretexposure:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/secrets_exposure/api.py:173` |

**Request body** (`multipart/form-data`, required): `Body_import_report_api_v1_secrets_exposure_import_post`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/secrets-exposure/repositories

**Configured repositories (tokens never returned)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `secretexposure:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/secrets_exposure/api.py:287` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/secrets-exposure/repositories

**Add a repository**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `secretexposure:admin` |
| Success status | 201 |
| Handler | `backend/veyrs/features/secrets_exposure/api.py:295` |

**Request body** (`application/json`, required): `SecretExposureRepoIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/secrets-exposure/repositories/{repo_id}

**Remove a repository (its sightings stay)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `secretexposure:admin` |
| Success status | 204 |
| Handler | `backend/veyrs/features/secrets_exposure/api.py:355` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `repo_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/secrets-exposure/repositories/{repo_id}

**Change a repository**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `secretexposure:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/secrets_exposure/api.py:318` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `repo_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `SecretExposureRepoPatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/secrets-exposure/repositories/{repo_id}/scan

**Queue a scan of the repository (run by the secrets_exposure.scan job)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `secretexposure:write` |
| Success status | 202 |
| Handler | `backend/veyrs/features/secrets_exposure/api.py:366` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `repo_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `202` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/secrets-exposure/rules

**The built-in detection rules of the native scanner**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `secretexposure:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/secrets_exposure/api.py:406` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/secrets-exposure/scan

**Scan an uploaded file or archive (zip, tar, tar.gz) for secrets**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `secretexposure:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/secrets_exposure/api.py:140` |

**Request body** (`multipart/form-data`, required): `Body_scan_upload_api_v1_secrets_exposure_scan_post`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/secrets-exposure/scans

**Scan jobs (counts only)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `secretexposure:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/secrets_exposure/api.py:216` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `50` |  |
| `repository_id` | query | string (uuid) (nullable) | no |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/secrets-exposure/scans/{job_id}

**One scan job**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `secretexposure:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/secrets_exposure/api.py:226` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `job_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/secrets-exposure/secrets

**List exposed secrets (masked)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `secretexposure:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/secrets_exposure/api.py:69` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `status` | query | string (nullable) | no |  |  |
| `type` | query | string (nullable) | no |  |  |
| `severity` | query | string (nullable) | no |  |  |
| `q` | query | string (nullable) | no | max length 200 |  |
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `100` |  |
| `offset` | query | integer | no | ≥ 0; default `0` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/secrets-exposure/secrets/{secret_id}

**One exposed secret with its sightings and guidance**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `secretexposure:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/secrets_exposure/api.py:87` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `secret_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/secrets-exposure/secrets/{secret_id}

**Change the status of an exposed secret**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `secretexposure:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/secrets_exposure/api.py:96` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `secret_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `SecretExposureStatusIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/secrets-exposure/secrets/{secret_id}/explain

**The context an explanation may use (masked metadata and places only)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `secretexposure:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/secrets_exposure/api.py:110` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `secret_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/secrets-exposure/sightings

**Places where secrets were seen**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `secretexposure:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/secrets_exposure/api.py:119` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `secret_id` | query | string (uuid) (nullable) | no |  |  |
| `limit` | query | integer | no | ≥ 1; ≤ 1000; default `200` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/secrets-exposure/summary

**Exposed secrets by status, severity, type and source**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `secretexposure:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/secrets_exposure/api.py:64` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/secrets-exposure/sync

**Fold secret findings of ordinary scanner imports into exposed secrets**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `secretexposure:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/secrets_exposure/api.py:208` |

**Request body** (`application/json`, required): `SecretExposureSyncIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## Schemas

Request and response models used on this page.

#### `Body_import_report_api_v1_secrets_exposure_import_post`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `file` | string | yes |  |  |
| `source` | string (nullable) | no | max length 40 |  |
| `target_asset` | string (nullable) | no | max length 255 |  |
| `repository` | string (nullable) | no | max length 400 |  |

#### `Body_scan_upload_api_v1_secrets_exposure_scan_post`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `file` | string | yes |  |  |
| `asset_id` | string (uuid) (nullable) | no |  |  |
| `repository` | string (nullable) | no | max length 400 |  |

#### `HTTPValidationError`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `detail` | array of `ValidationError` | no |  |  |

#### `SecretExposureRepoIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string | yes | min length 1; max length 200 |  |
| `url` | string | yes | min length 8; max length 2000 |  |
| `branch` | string (nullable) | no | max length 200 |  |
| `mode` | string enum | no | one of `archive`, `git`; default `"archive"` |  |
| `token` | string (nullable) | no | max length 4000 |  |
| `asset_id` | string (uuid) (nullable) | no |  |  |
| `enabled` | boolean | no | default `true` |  |
| `max_bytes` | integer | no | ≥ 1048576.0; ≤ 1073741824.0; default `104857600` |  |

#### `SecretExposureRepoPatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string (nullable) | no | min length 1; max length 200 |  |
| `url` | string (nullable) | no | min length 8; max length 2000 |  |
| `branch` | string (nullable) | no | max length 200 |  |
| `mode` | string enum (nullable) | no | one of `archive`, `git` |  |
| `token` | string (nullable) | no | max length 4000 |  |
| `clear_token` | boolean | no | default `false` |  |
| `asset_id` | string (uuid) (nullable) | no |  |  |
| `clear_asset` | boolean | no | default `false` |  |
| `enabled` | boolean (nullable) | no |  |  |
| `max_bytes` | integer (nullable) | no | ≥ 1048576.0; ≤ 1073741824.0 |  |

#### `SecretExposureStatusIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `status` | string enum | yes | one of `open`, `rotated`, `revoked`, `false_positive`, `accepted` |  |
| `reason` | string (nullable) | no | max length 2000 |  |

#### `SecretExposureSyncIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `full` | boolean | no | default `false` |  |

#### `ValidationError`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `loc` | array of string \| integer | yes |  |  |
| `msg` | string | yes |  |  |
| `type` | string | yes |  |  |
| `input` | object | no |  |  |
| `ctx` | object | no |  |  |
