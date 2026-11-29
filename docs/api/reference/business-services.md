---
title: API reference: Business services
purpose: Every HTTP endpoint tagged `Business services`, generated from the running application's routes.
scope: Method, path, authentication, permissions, parameters, request and response schemas. Behaviour is explained in the functional docs.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py, backend/veyrs/main.py, backend/veyrs/api/v1]
related: [api/reference/README.md, API.md]
---

# API reference: Business services

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.


20 operations. Authentication classes are explained in the [reference index](README.md#authentication-classes).

| Method | Path | Summary | Auth | Permissions |
|---|---|---|---|---|
| `GET` | [`/api/v1/business-services`](#get-apiv1business-services) | Business services with their latest health | Authenticated | `bizservice:read` |
| `POST` | [`/api/v1/business-services`](#post-apiv1business-services) | Add a business service | Authenticated | `bizservice:write` |
| `GET` | [`/api/v1/business-services/for-assets`](#get-apiv1business-servicesfor-assets) | Business services that use these assets | Authenticated | `bizservice:read` |
| `DELETE` | [`/api/v1/business-services/kpis/{kpi_id}`](#delete-apiv1business-serviceskpiskpi_id) | Remove a KPI | Authenticated | `bizservice:delete` |
| `PATCH` | [`/api/v1/business-services/kpis/{kpi_id}`](#patch-apiv1business-serviceskpiskpi_id) | Change a KPI | Authenticated | `bizservice:write` |
| `GET` | [`/api/v1/business-services/kpis/{kpi_id}/samples`](#get-apiv1business-serviceskpiskpi_idsamples) | KPI history | Authenticated | `bizservice:read` |
| `POST` | [`/api/v1/business-services/kpis/{kpi_id}/test`](#post-apiv1business-serviceskpiskpi_idtest) | Run a KPI query once without recording it | Authenticated | `bizservice:write` |
| `GET` | [`/api/v1/business-services/map`](#get-apiv1business-servicesmap) | Service map: services, health and dependencies | Authenticated | `bizservice:read` |
| `GET` | [`/api/v1/business-services/settings`](#get-apiv1business-servicessettings) | Metrics source and health thresholds (token never returned) | Authenticated | `bizservice:read` |
| `PUT` | [`/api/v1/business-services/settings`](#put-apiv1business-servicessettings) | Change the metrics source and health thresholds | Authenticated | `bizservice:admin` |
| `DELETE` | [`/api/v1/business-services/{service_id}`](#delete-apiv1business-servicesservice_id) | Remove a business service (assets keep existing, unlinked) | Authenticated | `bizservice:delete` |
| `GET` | [`/api/v1/business-services/{service_id}`](#get-apiv1business-servicesservice_id) | One service: composition, KPIs, health, exposure, incidents | Authenticated | `bizservice:read` |
| `PATCH` | [`/api/v1/business-services/{service_id}`](#patch-apiv1business-servicesservice_id) | Change a business service | Authenticated | `bizservice:write` |
| `POST` | [`/api/v1/business-services/{service_id}/components`](#post-apiv1business-servicesservice_idcomponents) | Add an asset to a service (critical component or supporting) | Authenticated | `bizservice:write` |
| `DELETE` | [`/api/v1/business-services/{service_id}/components/{asset_id}`](#delete-apiv1business-servicesservice_idcomponentsasset_id) | Remove an asset from a service | Authenticated | `bizservice:write` |
| `POST` | [`/api/v1/business-services/{service_id}/dependencies`](#post-apiv1business-servicesservice_iddependencies) | This service depends on another | Authenticated | `bizservice:write` |
| `DELETE` | [`/api/v1/business-services/{service_id}/dependencies/{depends_on_id}`](#delete-apiv1business-servicesservice_iddependenciesdepends_on_id) | Remove a dependency | Authenticated | `bizservice:write` |
| `POST` | [`/api/v1/business-services/{service_id}/evaluate`](#post-apiv1business-servicesservice_idevaluate) | Evaluate the KPIs and record health now | Authenticated | `bizservice:write` |
| `GET` | [`/api/v1/business-services/{service_id}/health`](#get-apiv1business-servicesservice_idhealth) | Health history | Authenticated | `bizservice:read` |
| `POST` | [`/api/v1/business-services/{service_id}/kpis`](#post-apiv1business-servicesservice_idkpis) | Add a KPI | Authenticated | `bizservice:write` |

## GET /api/v1/business-services

**Business services with their latest health**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `bizservice:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/bizservices/api.py:147` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/business-services

**Add a business service**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `bizservice:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/bizservices/api.py:155` |

**Request body** (`application/json`, required): `BizServiceWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/business-services/for-assets

**Business services that use these assets**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `bizservice:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/bizservices/api.py:181` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `asset_id` | query | array of string (uuid) | yes | max items 500 |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/business-services/kpis/{kpi_id}

**Remove a KPI**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `bizservice:delete` |
| Success status | 204 |
| Handler | `backend/veyrs/features/bizservices/api.py:424` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `kpi_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/business-services/kpis/{kpi_id}

**Change a KPI**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `bizservice:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/bizservices/api.py:399` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `kpi_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `BizKpiPatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/business-services/kpis/{kpi_id}/samples

**KPI history**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `bizservice:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/bizservices/api.py:445` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `kpi_id` | path | string (uuid) | yes |  |  |
| `hours` | query | integer | no | ≥ 1; ≤ 2160; default `24` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/business-services/kpis/{kpi_id}/test

**Run a KPI query once without recording it**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `bizservice:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/bizservices/api.py:435` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `kpi_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/business-services/map

**Service map: services, health and dependencies**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `bizservice:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/bizservices/api.py:176` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/business-services/settings

**Metrics source and health thresholds (token never returned)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `bizservice:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/bizservices/api.py:188` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/business-services/settings

**Change the metrics source and health thresholds**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `bizservice:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/bizservices/api.py:193` |

**Request body** (`application/json`, required): `BizSettingsWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/business-services/{service_id}

**Remove a business service (assets keep existing, unlinked)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `bizservice:delete` |
| Success status | 204 |
| Handler | `backend/veyrs/features/bizservices/api.py:279` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `service_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/business-services/{service_id}

**One service: composition, KPIs, health, exposure, incidents**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `bizservice:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/bizservices/api.py:215` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `service_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/business-services/{service_id}

**Change a business service**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `bizservice:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/bizservices/api.py:249` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `service_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `BizServicePatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/business-services/{service_id}/components

**Add an asset to a service (critical component or supporting)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `bizservice:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/bizservices/api.py:291` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `service_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `BizComponentWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/business-services/{service_id}/components/{asset_id}

**Remove an asset from a service**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `bizservice:write` |
| Success status | 204 |
| Handler | `backend/veyrs/features/bizservices/api.py:315` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `service_id` | path | string (uuid) | yes |  |  |
| `asset_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/business-services/{service_id}/dependencies

**This service depends on another**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `bizservice:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/bizservices/api.py:333` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `service_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `BizDependencyWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/business-services/{service_id}/dependencies/{depends_on_id}

**Remove a dependency**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `bizservice:write` |
| Success status | 204 |
| Handler | `backend/veyrs/features/bizservices/api.py:356` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `service_id` | path | string (uuid) | yes |  |  |
| `depends_on_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/business-services/{service_id}/evaluate

**Evaluate the KPIs and record health now**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `bizservice:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/bizservices/api.py:457` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `service_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/business-services/{service_id}/health

**Health history**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `bizservice:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/bizservices/api.py:472` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `service_id` | path | string (uuid) | yes |  |  |
| `days` | query | integer | no | ≥ 1; ≤ 365; default `7` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/business-services/{service_id}/kpis

**Add a KPI**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `bizservice:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/bizservices/api.py:377` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `service_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `BizKpiWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## Schemas

Request and response models used on this page.

#### `BizComponentWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `asset_id` | string (uuid) | yes |  |  |
| `role` | string enum | no | one of `critical`, `supporting`; default `"supporting"` |  |
| `note` | string (nullable) | no | max length 1000 |  |

#### `BizDependencyWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `depends_on_id` | string (uuid) | yes |  |  |
| `kind` | string enum | no | one of `hard`, `soft`; default `"hard"` |  |
| `note` | string (nullable) | no | max length 1000 |  |

#### `BizKpiPatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string (nullable) | no | min length 1; max length 120 |  |
| `query` | string (nullable) | no | min length 1; max length 4000 |  |
| `unit` | string (nullable) | no | max length 20 |  |
| `category` | string enum (nullable) | no | one of `infrastructure`, `security`, `availability` |  |
| `direction` | string enum (nullable) | no | one of `above`, `below` |  |
| `warning` | number (nullable) | no |  |  |
| `critical` | number (nullable) | no |  |  |
| `weight` | number (nullable) | no | ≥ 0.0; ≤ 100.0 |  |
| `window_minutes` | integer (nullable) | no | ≥ 1.0; ≤ 1440.0 |  |
| `interval_seconds` | integer (nullable) | no | ≥ 60.0; ≤ 86400.0 |  |
| `enabled` | boolean (nullable) | no |  |  |

#### `BizKpiWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string | yes | min length 1; max length 120 |  |
| `source` | string enum | yes | one of `prometheus`, `vql` |  |
| `query` | string | yes | min length 1; max length 4000 |  |
| `unit` | string (nullable) | no | max length 20 |  |
| `category` | string enum | no | one of `infrastructure`, `security`, `availability`; default `"infrastructure"` |  |
| `direction` | string enum | no | one of `above`, `below`; default `"above"` |  |
| `warning` | number | yes |  |  |
| `critical` | number | yes |  |  |
| `weight` | number | no | ≥ 0.0; ≤ 100.0; default `1.0` |  |
| `window_minutes` | integer | no | ≥ 1.0; ≤ 1440.0; default `15` |  |
| `interval_seconds` | integer | no | ≥ 60.0; ≤ 86400.0; default `300` |  |
| `enabled` | boolean | no | default `true` |  |

#### `BizServicePatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string (nullable) | no | min length 1; max length 200 |  |
| `description` | string (nullable) | no | max length 4000 |  |
| `criticality` | string enum (nullable) | no | one of `critical`, `high`, `medium`, `low` |  |
| `owner_id` | string (uuid) (nullable) | no |  |  |
| `team_id` | string (uuid) (nullable) | no |  |  |
| `revenue_per_hour` | integer (nullable) | no | ≥ 0.0 |  |
| `currency` | string (nullable) | no | min length 3; max length 3 |  |
| `sla_tier` | string (nullable) | no | max length 40 |  |
| `data_sensitivity` | string enum (nullable) | no | one of `restricted`, `confidential`, `internal`, `public` |  |
| `owner_label` | string (nullable) | no | max length 200 |  |
| `availability_target` | number (nullable) | no | ≥ 0.0; ≤ 100.0 |  |
| `tags` | array of string (nullable) | no | max items 30 |  |

#### `BizServiceWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string | yes | min length 1; max length 200 |  |
| `description` | string (nullable) | no | max length 4000 |  |
| `criticality` | string enum | no | one of `critical`, `high`, `medium`, `low`; default `"medium"` |  |
| `owner_id` | string (uuid) (nullable) | no |  |  |
| `team_id` | string (uuid) (nullable) | no |  |  |
| `revenue_per_hour` | integer (nullable) | no | ≥ 0.0 |  |
| `currency` | string | no | min length 3; max length 3; default `"CHF"` |  |
| `sla_tier` | string (nullable) | no | max length 40 |  |
| `data_sensitivity` | string enum | no | one of `restricted`, `confidential`, `internal`, `public`; default `"internal"` |  |
| `owner_label` | string (nullable) | no | max length 200 |  |
| `availability_target` | number (nullable) | no | ≥ 0.0; ≤ 100.0 |  |
| `tags` | array of string | no | max items 30 |  |

#### `BizSettingsWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `metrics_url` | string (nullable) | no | max length 600 |  |
| `metrics_token` | string (nullable) | no | max length 4000 | write-only |
| `clear_metrics_token` | boolean | no | default `false` |  |
| `metrics_verify_tls` | boolean (nullable) | no |  |  |
| `metrics_timeout` | number (nullable) | no | ≥ 1.0; ≤ 60.0 |  |
| `warning_below` | number (nullable) | no | ≥ 0.0; ≤ 100.0 |  |
| `critical_below` | number (nullable) | no | ≥ 0.0; ≤ 100.0 |  |
| `signal_window_minutes` | integer (nullable) | no | ≥ 5.0; ≤ 1440.0 |  |
| `retention_days` | integer (nullable) | no | ≥ 7.0; ≤ 3650.0 |  |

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
