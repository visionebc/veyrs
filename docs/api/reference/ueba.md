---
title: API reference: UEBA
purpose: Every HTTP endpoint tagged `UEBA`, generated from the running application's routes.
scope: Method, path, authentication, permissions, parameters, request and response schemas. Behaviour is explained in the functional docs.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py, backend/veyrs/main.py, backend/veyrs/api/v1]
related: [api/reference/README.md, API.md]
---

# API reference: UEBA

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.


13 operations. Authentication classes are explained in the [reference index](README.md#authentication-classes).

| Method | Path | Summary | Auth | Permissions |
|---|---|---|---|---|
| `GET` | [`/api/v1/ueba/anomalies`](#get-apiv1uebaanomalies) | Anomalies (newest first) | Authenticated | `ueba:read` |
| `PATCH` | [`/api/v1/ueba/anomalies/{anomaly_id}`](#patch-apiv1uebaanomaliesanomaly_id) | Review an anomaly (dismiss / reclassify) | Authenticated | `ueba:write` |
| `GET` | [`/api/v1/ueba/entities`](#get-apiv1uebaentities) | Entities by risk | Authenticated | `ueba:read` |
| `GET` | [`/api/v1/ueba/entities/{entity_id}`](#get-apiv1uebaentitiesentity_id) | One entity: profile, features, baselines and anomalies | Authenticated | `ueba:read` |
| `PATCH` | [`/api/v1/ueba/entities/{entity_id}`](#patch-apiv1uebaentitiesentity_id) | Set an entity's peer group / sensitivity / display name | Authenticated | `ueba:write` |
| `GET` | [`/api/v1/ueba/entities/{entity_id}/series`](#get-apiv1uebaentitiesentity_idseries) | Observed values with the baseline band (chart) | Authenticated | `ueba:read` |
| `GET` | [`/api/v1/ueba/overview`](#get-apiv1uebaoverview) | Counts for the UEBA overview | Authenticated | `ueba:read` |
| `POST` | [`/api/v1/ueba/run`](#post-apiv1uebarun) | Run the UEBA pipeline for this tenant now | Authenticated | `ueba:admin` |
| `GET` | [`/api/v1/ueba/settings`](#get-apiv1uebasettings) | UEBA settings and the last pipeline run | Authenticated | `ueba:read` |
| `PUT` | [`/api/v1/ueba/settings`](#put-apiv1uebasettings) | Change UEBA settings | Authenticated | `ueba:admin` |
| `GET` | [`/api/v1/ueba/suppressions`](#get-apiv1uebasuppressions) | Known-good suppressions | Authenticated | `ueba:read` |
| `POST` | [`/api/v1/ueba/suppressions`](#post-apiv1uebasuppressions) | Mark a behaviour as known-good | Authenticated | `ueba:write` |
| `DELETE` | [`/api/v1/ueba/suppressions/{suppression_id}`](#delete-apiv1uebasuppressionssuppression_id) | Remove a suppression | Authenticated | `ueba:write` |

## GET /api/v1/ueba/anomalies

**Anomalies (newest first)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ueba:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/ueba/api.py:122` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `entity_id` | query | string (uuid) (nullable) | no |  |  |
| `detector` | query | string (nullable) | no |  |  |
| `classification` | query | string (nullable) | no |  |  |
| `status` | query | string (nullable) | no |  |  |
| `days` | query | integer | no | ≥ 1; ≤ 365; default `30` |  |
| `limit` | query | integer | no | ≥ 1; ≤ 1000; default `200` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/ueba/anomalies/{anomaly_id}

**Review an anomaly (dismiss / reclassify)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ueba:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/ueba/api.py:150` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `anomaly_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `UebaAnomalyReview`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/ueba/entities

**Entities by risk**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ueba:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/ueba/api.py:46` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `type` | query | string (nullable) | no |  |  |
| `q` | query | string (nullable) | no | max length 200 |  |
| `state` | query | string (nullable) | no |  |  |
| `sort` | query | string enum | no | one of `risk`, `name`, `last_seen`; default `"risk"` |  |
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `100` |  |
| `offset` | query | integer | no | ≥ 0; default `0` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/ueba/entities/{entity_id}

**One entity: profile, features, baselines and anomalies**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ueba:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/ueba/api.py:69` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `entity_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/ueba/entities/{entity_id}

**Set an entity's peer group / sensitivity / display name**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ueba:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/ueba/api.py:101` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `entity_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `UebaEntityPatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/ueba/entities/{entity_id}/series

**Observed values with the baseline band (chart)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ueba:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/ueba/api.py:86` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `entity_id` | path | string (uuid) | yes |  |  |
| `feature` | query | string | yes | max length 40 |  |
| `days` | query | integer | no | ≥ 1; ≤ 56; default `14` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/ueba/overview

**Counts for the UEBA overview**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ueba:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/ueba/api.py:272` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/ueba/run

**Run the UEBA pipeline for this tenant now**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ueba:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/ueba/api.py:263` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `nightly` | query | boolean | no | default `false` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/ueba/settings

**UEBA settings and the last pipeline run**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ueba:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/ueba/api.py:237` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/ueba/settings

**Change UEBA settings**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ueba:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/ueba/api.py:251` |

**Request body** (`application/json`, required): `UebaSettingsIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/ueba/suppressions

**Known-good suppressions**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ueba:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/ueba/api.py:188` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/ueba/suppressions

**Mark a behaviour as known-good**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ueba:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/ueba/api.py:200` |

**Request body** (`application/json`, required): `UebaSuppressionWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/ueba/suppressions/{suppression_id}

**Remove a suppression**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ueba:write` |
| Success status | 204 |
| Handler | `backend/veyrs/features/ueba/api.py:221` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `suppression_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## Schemas

Request and response models used on this page.

#### `HTTPValidationError`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `detail` | array of `ValidationError` | no |  |  |

#### `UebaAnomalyReview`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `status` | string enum (nullable) | no | one of `open`, `dismissed` |  |
| `classification` | string enum (nullable) | no | one of `statistical_anomaly`, `suspicious`, `confirmed_malicious` |  |
| `note` | string (nullable) | no | max length 5000 |  |

#### `UebaEntityPatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `peer_group` | string (nullable) | no | max length 120 |  |
| `sensitive` | boolean (nullable) | no |  |  |
| `display_name` | string (nullable) | no | max length 400 |  |

#### `UebaSettingsIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `min_history_days` | object | no |  |  |
| `min_samples` | object | no |  |  |
| `baseline_weeks` | object | no |  |  |
| `z_threshold` | object | no |  |  |
| `suspicious_z` | object | no |  |  |
| `backfill_days` | object | no |  |  |
| `max_catchup_hours` | object | no |  |  |
| `late_hours` | object | no |  |  |
| `detect_window_hours` | object | no |  |  |
| `abs_floor` | object | no |  |  |
| `rel_floor` | object | no |  |  |
| `service_account_patterns` | object | no |  |  |
| `sensitive_tags` | object | no |  |  |
| `alert_on` | object | no |  |  |
| `detectors` | object | no |  |  |
| `hourly_retention_days` | object | no |  |  |
| `anomaly_retention_days` | object | no |  |  |

#### `UebaSuppressionWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `entity_type` | string (nullable) | no |  |  |
| `entity_pattern` | string (nullable) | no | max length 400 |  |
| `detector` | string (nullable) | no |  |  |
| `value` | string (nullable) | no | max length 400 |  |
| `reason` | string | yes | min length 3; max length 5000 |  |
| `expires_at` | string (date-time) (nullable) | no |  |  |

#### `ValidationError`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `loc` | array of string \| integer | yes |  |  |
| `msg` | string | yes |  |  |
| `type` | string | yes |  |  |
| `input` | object | no |  |  |
| `ctx` | object | no |  |  |
