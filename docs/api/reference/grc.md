---
title: API reference: GRC
purpose: Every HTTP endpoint tagged `GRC`, generated from the running application's routes.
scope: Method, path, authentication, permissions, parameters, request and response schemas. Behaviour is explained in the functional docs.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py, backend/veyrs/main.py, backend/veyrs/api/v1]
related: [api/reference/README.md, API.md]
---

# API reference: GRC

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.


41 operations. Authentication classes are explained in the [reference index](README.md#authentication-classes).

| Method | Path | Summary | Auth | Permissions |
|---|---|---|---|---|
| `GET` | [`/api/v1/grc/assessments`](#get-apiv1grcassessments) | List Assessments | Authenticated | `grc:read` |
| `POST` | [`/api/v1/grc/assessments`](#post-apiv1grcassessments) | Create Assessment | Authenticated | `grc:write` |
| `GET` | [`/api/v1/grc/assessments/{assessment_id}`](#get-apiv1grcassessmentsassessment_id) | Get Assessment | Authenticated | `grc:read` |
| `POST` | [`/api/v1/grc/assessments/{assessment_id}/complete`](#post-apiv1grcassessmentsassessment_idcomplete) | Complete Assessment | Authenticated | `grc:write` |
| `GET` | [`/api/v1/grc/assessments/{assessment_id}/results`](#get-apiv1grcassessmentsassessment_idresults) | Results | Authenticated | `grc:read` |
| `PUT` | [`/api/v1/grc/assessments/{assessment_id}/results/{control_id}`](#put-apiv1grcassessmentsassessment_idresultscontrol_id) | Put Result | Authenticated | `grc:write` |
| `GET` | [`/api/v1/grc/assessments/{assessment_id}/results/{control_id}/history`](#get-apiv1grcassessmentsassessment_idresultscontrol_idhistory) | Result History | Authenticated | `grc:read` |
| `PUT` | [`/api/v1/grc/assessments/{assessment_id}/scope`](#put-apiv1grcassessmentsassessment_idscope) | Put Scope | Authenticated | `grc:write` |
| `POST` | [`/api/v1/grc/assessments/{assessment_id}/snapshots`](#post-apiv1grcassessmentsassessment_idsnapshots) | Snapshot | Authenticated | `grc:write` |
| `GET` | [`/api/v1/grc/assessments/{assessment_id}/snapshots/{snapshot_id}`](#get-apiv1grcassessmentsassessment_idsnapshotssnapshot_id) | Get Snapshot | Authenticated | `grc:read` |
| `GET` | [`/api/v1/grc/attack/{technique_id}/controls`](#get-apiv1grcattacktechnique_idcontrols) | Attack Controls | Authenticated | `grc:read` |
| `GET` | [`/api/v1/grc/audit-packages`](#get-apiv1grcaudit-packages) | List Packages | Authenticated | `grc:read` |
| `POST` | [`/api/v1/grc/audit-packages`](#post-apiv1grcaudit-packages) | Create Package | Authenticated | `grc:write` |
| `GET` | [`/api/v1/grc/audit-packages/{package_id}/download`](#get-apiv1grcaudit-packagespackage_iddownload) | Download Package | Authenticated | `grc:read` |
| `GET` | [`/api/v1/grc/collectors`](#get-apiv1grccollectors) | Collectors | Authenticated | `grc:read` |
| `POST` | [`/api/v1/grc/collectors/run`](#post-apiv1grccollectorsrun) | Run Collectors | Authenticated | `grc:write` |
| `GET` | [`/api/v1/grc/controls/{control_id}`](#get-apiv1grccontrolscontrol_id) | Control Detail | Authenticated | `grc:read` |
| `GET` | [`/api/v1/grc/exceptions`](#get-apiv1grcexceptions) | List Exceptions | Authenticated | `grc:read` |
| `POST` | [`/api/v1/grc/exceptions`](#post-apiv1grcexceptions) | Create Exception | Authenticated | `grc:write` |
| `POST` | [`/api/v1/grc/exceptions/{exception_id}/decision`](#post-apiv1grcexceptionsexception_iddecision) | Decide Exception | Authenticated | `grc:admin` |
| `GET` | [`/api/v1/grc/findings/{finding_id}/controls`](#get-apiv1grcfindingsfinding_idcontrols) | Finding Controls | Authenticated | `grc:read` |
| `POST` | [`/api/v1/grc/findings/{finding_id}/controls`](#post-apiv1grcfindingsfinding_idcontrols) | Link Finding | Authenticated | `grc:write` |
| `DELETE` | [`/api/v1/grc/findings/{finding_id}/controls/{control_id}`](#delete-apiv1grcfindingsfinding_idcontrolscontrol_id) | Unlink Finding | Authenticated | `grc:write` |
| `GET` | [`/api/v1/grc/frameworks/{framework_id}/controls`](#get-apiv1grcframeworksframework_idcontrols) | Framework Controls | Authenticated | `grc:read` |
| `GET` | [`/api/v1/grc/frameworks/{framework_id}/soa`](#get-apiv1grcframeworksframework_idsoa) | Soa | Authenticated | `grc:read` |
| `GET` | [`/api/v1/grc/library`](#get-apiv1grclibrary) | Library | Authenticated | `grc:read` |
| `POST` | [`/api/v1/grc/library/seed`](#post-apiv1grclibraryseed) | Seed | Authenticated | `grc:admin` |
| `GET` | [`/api/v1/grc/mappings`](#get-apiv1grcmappings) | Mappings | Authenticated | `grc:read` |
| `GET` | [`/api/v1/grc/policies`](#get-apiv1grcpolicies) | List Policies | Authenticated | `grc:read` |
| `POST` | [`/api/v1/grc/policies`](#post-apiv1grcpolicies) | Create Policy | Authenticated | `grc:write` |
| `GET` | [`/api/v1/grc/policies/{policy_id}`](#get-apiv1grcpoliciespolicy_id) | Get Policy | Authenticated | `grc:read` |
| `PATCH` | [`/api/v1/grc/policies/{policy_id}`](#patch-apiv1grcpoliciespolicy_id) | Patch Policy | Authenticated | `grc:write` |
| `POST` | [`/api/v1/grc/policies/{policy_id}/retire`](#post-apiv1grcpoliciespolicy_idretire) | Retire Policy | Authenticated | `grc:admin` |
| `POST` | [`/api/v1/grc/policies/{policy_id}/submit`](#post-apiv1grcpoliciespolicy_idsubmit) | Submit Policy | Authenticated | `grc:write` |
| `POST` | [`/api/v1/grc/policies/{policy_id}/versions`](#post-apiv1grcpoliciespolicy_idversions) | Add Policy Version | Authenticated | `grc:write` |
| `POST` | [`/api/v1/grc/policies/{policy_id}/versions/{number}/approve`](#post-apiv1grcpoliciespolicy_idversionsnumberapprove) | Approve Policy | Authenticated | `grc:admin` |
| `GET` | [`/api/v1/grc/posture`](#get-apiv1grcposture) | Posture | Authenticated | `grc:read` |
| `GET` | [`/api/v1/grc/treatment-plans`](#get-apiv1grctreatment-plans) | List Plans | Authenticated | `grc:read` |
| `POST` | [`/api/v1/grc/treatment-plans`](#post-apiv1grctreatment-plans) | Create Plan | Authenticated | `grc:write` |
| `DELETE` | [`/api/v1/grc/treatment-plans/{plan_id}`](#delete-apiv1grctreatment-plansplan_id) | Delete Plan | Authenticated | `grc:delete` |
| `PATCH` | [`/api/v1/grc/treatment-plans/{plan_id}`](#patch-apiv1grctreatment-plansplan_id) | Patch Plan | Authenticated | `grc:write` |

## GET /api/v1/grc/assessments

**List Assessments**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:541` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/grc/assessments

**Create Assessment**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/grc/api.py:549` |

**Request body** (`application/json`, required): `GrcAssessmentCreate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/grc/assessments/{assessment_id}

**Get Assessment**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:570` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `assessment_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/grc/assessments/{assessment_id}/complete

**Complete Assessment**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:657` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `assessment_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `GrcCompleteIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/grc/assessments/{assessment_id}/results

**Results**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:594` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `assessment_id` | path | string (uuid) | yes |  |  |
| `status` | query | string (nullable) | no | max length 20 |  |
| `q` | query | string (nullable) | no | max length 200 |  |
| `offset` | query | integer | no | ≥ 0; default `0` |  |
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `100` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/grc/assessments/{assessment_id}/results/{control_id}

**Put Result**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:605` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `assessment_id` | path | string (uuid) | yes |  |  |
| `control_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `GrcResultIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/grc/assessments/{assessment_id}/results/{control_id}/history

**Result History**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:626` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `assessment_id` | path | string (uuid) | yes |  |  |
| `control_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/grc/assessments/{assessment_id}/scope

**Put Scope**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:578` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `assessment_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `GrcScopeIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/grc/assessments/{assessment_id}/snapshots

**Snapshot**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/grc/api.py:633` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `assessment_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `GrcSnapshotIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/grc/assessments/{assessment_id}/snapshots/{snapshot_id}

**Get Snapshot**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:645` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `assessment_id` | path | string (uuid) | yes |  |  |
| `snapshot_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/grc/attack/{technique_id}/controls

**Attack Controls**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:243` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `technique_id` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/grc/audit-packages

**List Packages**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:882` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/grc/audit-packages

**Create Package**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/grc/api.py:890` |

**Request body** (`application/json`, required): `GrcPackageCreate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/grc/audit-packages/{package_id}/download

**Download Package**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:913` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `package_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/grc/collectors

**Collectors**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:278` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/grc/collectors/run

**Run Collectors**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:287` |

**Request body** (`application/json`, required): `GrcCollectorRun`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/grc/controls/{control_id}

**Control Detail**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:187` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `control_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/grc/exceptions

**List Exceptions**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:817` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `status` | query | string (nullable) | no | max length 20 |  |
| `offset` | query | integer | no | ≥ 0; default `0` |  |
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `100` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/grc/exceptions

**Create Exception**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/grc/api.py:838` |

**Request body** (`application/json`, required): `GrcExceptionCreate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/grc/exceptions/{exception_id}/decision

**Decide Exception**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:853` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `exception_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `GrcExceptionDecision`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/grc/findings/{finding_id}/controls

**Finding Controls**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:315` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `finding_id` | path | string (uuid) | yes |  |  |
| `technique` | query | array of string | no |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/grc/findings/{finding_id}/controls

**Link Finding**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/grc/api.py:326` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `finding_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `GrcFindingLink`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/grc/findings/{finding_id}/controls/{control_id}

**Unlink Finding**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:write` |
| Success status | 204 |
| Handler | `backend/veyrs/features/grc/api.py:342` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `finding_id` | path | string (uuid) | yes |  |  |
| `control_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/grc/frameworks/{framework_id}/controls

**Framework Controls**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:148` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `framework_id` | path | string (uuid) | yes |  |  |
| `q` | query | string (nullable) | no | max length 200 |  |
| `leaf` | query | boolean (nullable) | no |  |  |
| `theme` | query | string (nullable) | no | max length 200 |  |
| `ig` | query | integer (nullable) | no | ≥ 1; ≤ 3 |  |
| `baseline` | query | string (nullable) | no | pattern ^(low\|moderate\|high)$ |  |
| `level` | query | string (nullable) | no | pattern ^L[123]$ |  |
| `offset` | query | integer | no | ≥ 0; default `0` |  |
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `100` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/grc/frameworks/{framework_id}/soa

**Soa**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:675` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `framework_id` | path | string (uuid) | yes |  |  |
| `assessment_id` | query | string (uuid) (nullable) | no |  |  |
| `format` | query | string | no | pattern ^(json\|csv\|xlsx\|pdf)$; default `"json"` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/grc/library

**Library**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:98` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/grc/library/seed

**Seed**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:127` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/grc/mappings

**Mappings**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:234` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `framework` | query | string (nullable) | no | max length 60 |  |
| `ref` | query | string (nullable) | no | max length 40 |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/grc/policies

**List Policies**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:390` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `status` | query | string (nullable) | no | max length 20 |  |
| `overdue` | query | boolean (nullable) | no |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/grc/policies

**Create Policy**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/grc/api.py:404` |

**Request body** (`application/json`, required): `GrcPolicyCreate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/grc/policies/{policy_id}

**Get Policy**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:417` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `policy_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/grc/policies/{policy_id}

**Patch Policy**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:422` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `policy_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `GrcPolicyPatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/grc/policies/{policy_id}/retire

**Retire Policy**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:489` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `policy_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/grc/policies/{policy_id}/submit

**Submit Policy**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:459` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `policy_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/grc/policies/{policy_id}/versions

**Add Policy Version**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/grc/api.py:444` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `policy_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `GrcPolicyVersionIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/grc/policies/{policy_id}/versions/{number}/approve

**Approve Policy**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:472` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `policy_id` | path | string (uuid) | yes |  |  |
| `number` | path | integer | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/grc/posture

**Posture**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:255` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/grc/treatment-plans

**List Plans**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:735` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `risk_id` | query | string (uuid) (nullable) | no |  |  |
| `status` | query | string (nullable) | no | max length 20 |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/grc/treatment-plans

**Create Plan**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/grc/api.py:749` |

**Request body** (`application/json`, required): `GrcPlanCreate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/grc/treatment-plans/{plan_id}

**Delete Plan**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:delete` |
| Success status | 204 |
| Handler | `backend/veyrs/features/grc/api.py:787` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `plan_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/grc/treatment-plans/{plan_id}

**Patch Plan**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `grc:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/grc/api.py:767` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `plan_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `GrcPlanPatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## Schemas

Request and response models used on this page.

#### `GrcAssessmentCreate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `framework_id` | string (uuid) | yes |  |  |
| `name` | string | yes | min length 1; max length 240 |  |
| `assessor` | string (nullable) | no | max length 200 |  |
| `started_on` | string (date) (nullable) | no |  |  |
| `scope` | object | no |  |  |

#### `GrcCollectorRun`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `collectors` | array of string | no | max items 20 |  |

#### `GrcCompleteIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `summary` | string (nullable) | no | max length 10000 |  |

#### `GrcExceptionCreate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `control_id` | string (uuid) | yes |  |  |
| `title` | string | yes | min length 1; max length 300 |  |
| `justification` | string | yes | min length 1; max length 10000 |  |
| `compensating_controls` | string (nullable) | no | max length 10000 |  |
| `risk_acceptance_id` | string (uuid) (nullable) | no |  |  |
| `risk_id` | string (uuid) (nullable) | no |  |  |
| `finding_ids` | array of string (uuid) | no | max items 200 |  |
| `expires_on` | string (date) (nullable) | no |  |  |

#### `GrcExceptionDecision`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `decision` | string | yes | pattern ^(approve\|reject\|revoke)$ |  |
| `note` | string (nullable) | no | max length 4000 |  |
| `risk_acceptance_id` | string (uuid) (nullable) | no |  |  |

#### `GrcFindingLink`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `control_ids` | array of string (uuid) | yes | min items 1; max items 100 |  |
| `rationale` | string (nullable) | no | max length 2000 |  |

#### `GrcPackageCreate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `framework_id` | string (uuid) | yes |  |  |
| `assessment_id` | string (uuid) (nullable) | no |  |  |
| `format` | string | no | pattern ^(zip\|pdf)$; default `"zip"` |  |

#### `GrcPlanAction`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `title` | string | yes | min length 1; max length 300 |  |
| `done` | boolean | no | default `false` |  |
| `due_on` | string (date) (nullable) | no |  |  |

#### `GrcPlanCreate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `risk_id` | string (uuid) | yes |  |  |
| `title` | string | yes | min length 1; max length 300 |  |
| `strategy` | string | yes |  |  |
| `owner_id` | string (uuid) (nullable) | no |  |  |
| `owner_label` | string (nullable) | no | max length 200 |  |
| `due_on` | string (date) (nullable) | no |  |  |
| `control_ids` | array of string (uuid) | no | max items 100 |  |
| `actions` | array of `GrcPlanAction` | no | max items 100 |  |
| `target_residual_score` | integer (nullable) | no | ≥ 1.0; ≤ 25.0 |  |
| `notes` | string (nullable) | no | max length 10000 |  |

#### `GrcPlanPatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `title` | string (nullable) | no | min length 1; max length 300 |  |
| `strategy` | string (nullable) | no |  |  |
| `status` | string (nullable) | no |  |  |
| `owner_label` | string (nullable) | no | max length 200 |  |
| `due_on` | string (date) (nullable) | no |  |  |
| `control_ids` | array of string (uuid) (nullable) | no | max items 100 |  |
| `actions` | array of `GrcPlanAction` (nullable) | no | max items 100 |  |
| `target_residual_score` | integer (nullable) | no | ≥ 1.0; ≤ 25.0 |  |
| `notes` | string (nullable) | no | max length 10000 |  |

#### `GrcPolicyCreate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `title` | string | yes | min length 1; max length 300 |  |
| `body` | string | yes | min length 1; max length 200000 |  |
| `category` | string (nullable) | no | max length 80 |  |
| `owner_id` | string (uuid) (nullable) | no |  |  |
| `owner_label` | string (nullable) | no | max length 200 |  |
| `review_period_days` | integer | no | ≥ 0.0; ≤ 3650.0; default `365` |  |
| `control_refs` | array of string | no | max items 200 |  |
| `tags` | array of string | no | max items 30 |  |

#### `GrcPolicyPatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `title` | string (nullable) | no | min length 1; max length 300 |  |
| `category` | string (nullable) | no | max length 80 |  |
| `owner_id` | string (uuid) (nullable) | no |  |  |
| `owner_label` | string (nullable) | no | max length 200 |  |
| `review_period_days` | integer (nullable) | no | ≥ 0.0; ≤ 3650.0 |  |
| `control_refs` | array of string (nullable) | no | max items 200 |  |
| `tags` | array of string (nullable) | no | max items 30 |  |

#### `GrcPolicyVersionIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `body` | string | yes | min length 1; max length 200000 |  |
| `change_note` | string (nullable) | no | max length 2000 |  |

#### `GrcResultIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `status` | string | yes |  |  |
| `justification` | string (nullable) | no | max length 10000 |  |
| `evidence_ids` | array of string (uuid) | no | max items 100 |  |
| `finding_ids` | array of string (uuid) | no | max items 200 |  |

#### `GrcScopeIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `scope` | object | yes |  |  |

#### `GrcSnapshotIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `label` | string | yes | min length 1; max length 200 |  |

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
