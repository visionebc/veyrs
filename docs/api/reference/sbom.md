---
title: API reference: sbom
purpose: Every HTTP endpoint tagged `sbom`, generated from the running application's routes.
scope: Method, path, authentication, permissions, parameters, request and response schemas. Behaviour is explained in the functional docs.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py, backend/veyrs/main.py, backend/veyrs/api/v1]
related: [api/reference/README.md, API.md]
---

# API reference: sbom

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.


20 operations. Authentication classes are explained in the [reference index](README.md#authentication-classes).

| Method | Path | Summary | Auth | Permissions |
|---|---|---|---|---|
| `GET` | [`/api/v1/sbom/diff`](#get-apiv1sbomdiff) | Component changes between two versions of one subject | Authenticated | `sbom:read` |
| `POST` | [`/api/v1/sbom/import`](#post-apiv1sbomimport) | Import a CycloneDX (JSON/XML) or SPDX (JSON/tag-value) document | Authenticated | `sbom:write` |
| `GET` | [`/api/v1/sbom/settings`](#get-apiv1sbomsettings) | SBOM settings of this organization | Authenticated | `sbom:read` |
| `PUT` | [`/api/v1/sbom/settings`](#put-apiv1sbomsettings) | Change the SBOM settings | Authenticated | `sbom:admin` |
| `GET` | [`/api/v1/sbom/subjects`](#get-apiv1sbomsubjects) | List SBOM subjects | Authenticated | `sbom:read` |
| `POST` | [`/api/v1/sbom/subjects`](#post-apiv1sbomsubjects) | Create an SBOM subject | Authenticated | `sbom:write` |
| `DELETE` | [`/api/v1/sbom/subjects/{subject_id}`](#delete-apiv1sbomsubjectssubject_id) | Delete a subject | Authenticated | `sbom:delete` |
| `GET` | [`/api/v1/sbom/subjects/{subject_id}`](#get-apiv1sbomsubjectssubject_id) | One SBOM subject | Authenticated | `sbom:read` |
| `PATCH` | [`/api/v1/sbom/subjects/{subject_id}`](#patch-apiv1sbomsubjectssubject_id) | Update or link an SBOM subject | Authenticated | `sbom:write` |
| `GET` | [`/api/v1/sbom/subjects/{subject_id}/versions`](#get-apiv1sbomsubjectssubject_idversions) | Version history of a subject | Authenticated | `sbom:read` |
| `GET` | [`/api/v1/sbom/summary`](#get-apiv1sbomsummary) | SBOM overview counters | Authenticated | `sbom:read` |
| `DELETE` | [`/api/v1/sbom/versions/{version_id}`](#delete-apiv1sbomversionsversion_id) | Delete a version | Authenticated | `sbom:delete` |
| `GET` | [`/api/v1/sbom/versions/{version_id}`](#get-apiv1sbomversionsversion_id) | One SBOM version | Authenticated | `sbom:read` |
| `GET` | [`/api/v1/sbom/versions/{version_id}/components`](#get-apiv1sbomversionsversion_idcomponents) | Components of a version | Authenticated | `sbom:read` |
| `GET` | [`/api/v1/sbom/versions/{version_id}/confusion`](#get-apiv1sbomversionsversion_idconfusion) | Dependency-confusion indicators | Authenticated | `sbom:read` |
| `GET` | [`/api/v1/sbom/versions/{version_id}/export`](#get-apiv1sbomversionsversion_idexport) | Export a version as CycloneDX 1.5 JSON | Authenticated | `sbom:read` |
| `GET` | [`/api/v1/sbom/versions/{version_id}/graph`](#get-apiv1sbomversionsversion_idgraph) | Dependency graph of a version | Authenticated | `sbom:read` |
| `GET` | [`/api/v1/sbom/versions/{version_id}/licenses`](#get-apiv1sbomversionsversion_idlicenses) | License risk summary of a version | Authenticated | `sbom:read` |
| `POST` | [`/api/v1/sbom/versions/{version_id}/rescan`](#post-apiv1sbomversionsversion_idrescan) | Re-match a version against OSV and NVD now | Authenticated | `sbom:write` |
| `GET` | [`/api/v1/sbom/versions/{version_id}/vulnerabilities`](#get-apiv1sbomversionsversion_idvulnerabilities) | Vulnerable and malicious components | Authenticated | `sbom:read` |

## GET /api/v1/sbom/diff

**Component changes between two versions of one subject**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sbom:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sbom/api.py:414` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `from` | query | string (uuid) | yes |  |  |
| `to` | query | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/sbom/import

**Import a CycloneDX (JSON/XML) or SPDX (JSON/tag-value) document**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sbom:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/sbom/api.py:217` |

**Request body** (`multipart/form-data`, required): `Body_import_sbom_api_v1_sbom_import_post`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/sbom/settings

**SBOM settings of this organization**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sbom:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sbom/api.py:441` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/sbom/settings

**Change the SBOM settings**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sbom:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sbom/api.py:447` |

**Request body** (`application/json`, required): `SbomSettingsIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/sbom/subjects

**List SBOM subjects**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sbom:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sbom/api.py:129` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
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

## POST /api/v1/sbom/subjects

**Create an SBOM subject**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sbom:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/sbom/api.py:142` |

**Request body** (`application/json`, required): `SbomSubjectIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/sbom/subjects/{subject_id}

**Delete a subject**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sbom:delete` |
| Success status | 204 |
| Handler | `backend/veyrs/features/sbom/api.py:201` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `subject_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/sbom/subjects/{subject_id}

**One SBOM subject**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sbom:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sbom/api.py:160` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `subject_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/sbom/subjects/{subject_id}

**Update or link an SBOM subject**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sbom:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sbom/api.py:165` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `subject_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `SbomSubjectPatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/sbom/subjects/{subject_id}/versions

**Version history of a subject**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sbom:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sbom/api.py:252` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `subject_id` | path | string (uuid) | yes |  |  |
| `limit` | query | integer | no | ≥ 1; ≤ 1000; default `200` |  |
| `offset` | query | integer | no | ≥ 0; default `0` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/sbom/summary

**SBOM overview counters**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sbom:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sbom/api.py:124` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/sbom/versions/{version_id}

**Delete a version**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sbom:delete` |
| Success status | 204 |
| Handler | `backend/veyrs/features/sbom/api.py:277` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `version_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/sbom/versions/{version_id}

**One SBOM version**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sbom:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sbom/api.py:263` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `version_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/sbom/versions/{version_id}/components

**Components of a version**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sbom:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sbom/api.py:297` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `version_id` | path | string (uuid) | yes |  |  |
| `q` | query | string (nullable) | no | max length 200 |  |
| `ecosystem` | query | string (nullable) | no |  |  |
| `license_class` | query | string (nullable) | no |  |  |
| `direct` | query | boolean (nullable) | no |  |  |
| `vulnerable` | query | boolean (nullable) | no |  |  |
| `limit` | query | integer | no | ≥ 1; ≤ 2000; default `200` |  |
| `offset` | query | integer | no | ≥ 0; default `0` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/sbom/versions/{version_id}/confusion

**Dependency-confusion indicators**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sbom:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sbom/api.py:384` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `version_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/sbom/versions/{version_id}/export

**Export a version as CycloneDX 1.5 JSON**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sbom:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sbom/api.py:404` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `version_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/sbom/versions/{version_id}/graph

**Dependency graph of a version**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sbom:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sbom/api.py:331` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `version_id` | path | string (uuid) | yes |  |  |
| `max_nodes` | query | integer | no | ≥ 1; ≤ 10000; default `2000` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/sbom/versions/{version_id}/licenses

**License risk summary of a version**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sbom:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sbom/api.py:378` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `version_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/sbom/versions/{version_id}/rescan

**Re-match a version against OSV and NVD now**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sbom:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sbom/api.py:394` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `version_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/sbom/versions/{version_id}/vulnerabilities

**Vulnerable and malicious components**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sbom:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sbom/api.py:350` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `version_id` | path | string (uuid) | yes |  |  |
| `inherited` | query | boolean (nullable) | no |  |  |
| `limit` | query | integer | no | ≥ 1; ≤ 5000; default `500` |  |
| `offset` | query | integer | no | ≥ 0; default `0` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## Schemas

Request and response models used on this page.

#### `Body_import_sbom_api_v1_sbom_import_post`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `file` | string | yes |  |  |
| `format` | string enum | no | one of `auto`, `cyclonedx-json`, `cyclonedx-xml`, `spdx-json`, `spdx-tag`; default `"auto"` |  |
| `subject_id` | string (uuid) (nullable) | no |  |  |
| `subject_name` | string (nullable) | no |  |  |
| `asset_id` | string (uuid) (nullable) | no |  |  |

#### `HTTPValidationError`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `detail` | array of `ValidationError` | no |  |  |

#### `SbomNamespace`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `ecosystem` | string | no | max length 40; default `"*"` |  |
| `pattern` | string | yes | min length 1; max length 300 |  |

#### `SbomSettingsIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `license_policy` | object (nullable) | no |  |  |
| `internal_namespaces` | array of `SbomNamespace` (nullable) | no | max items 200 |  |
| `osv_online` | boolean (nullable) | no |  |  |
| `registry_check` | boolean (nullable) | no |  |  |
| `generate_findings` | boolean (nullable) | no |  |  |
| `high_version_threshold` | integer (nullable) | no | ≥ 1.0; ≤ 100000.0 |  |

#### `SbomSubjectIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string | yes | min length 1; max length 300 |  |
| `description` | string (nullable) | no | max length 4000 |  |
| `application` | string (nullable) | no | max length 300 |  |
| `asset_id` | string (uuid) (nullable) | no |  |  |
| `business_service_id` | string (uuid) (nullable) | no |  |  |

#### `SbomSubjectPatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string (nullable) | no | min length 1; max length 300 |  |
| `description` | string (nullable) | no | max length 4000 |  |
| `application` | string (nullable) | no | max length 300 |  |
| `asset_id` | string (uuid) (nullable) | no |  |  |
| `business_service_id` | string (uuid) (nullable) | no |  |  |
| `unlink_asset` | boolean | no | default `false` |  |
| `unlink_business_service` | boolean | no | default `false` |  |

#### `ValidationError`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `loc` | array of string \| integer | yes |  |  |
| `msg` | string | yes |  |  |
| `type` | string | yes |  |  |
| `input` | object | no |  |  |
| `ctx` | object | no |  |  |
