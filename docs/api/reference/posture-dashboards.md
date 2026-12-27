---
title: API reference: posture dashboards
purpose: Every HTTP endpoint tagged `posture dashboards`, generated from the running application's routes.
scope: Method, path, authentication, permissions, parameters, request and response schemas. Behaviour is explained in the functional docs.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py, backend/veyrs/main.py, backend/veyrs/api/v1]
related: [api/reference/README.md, API.md]
---

# API reference: posture dashboards

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.


17 operations. Authentication classes are explained in the [reference index](README.md#authentication-classes).

| Method | Path | Summary | Auth | Permissions |
|---|---|---|---|---|
| `GET` | [`/api/v1/dashboards`](#get-apiv1dashboards) | List Dashboards | Authenticated | `dashboard:read` |
| `POST` | [`/api/v1/dashboards`](#post-apiv1dashboards) | Create Dashboard | Authenticated | `dashboard:write` |
| `GET` | [`/api/v1/dashboards-reports/history`](#get-apiv1dashboards-reportshistory) | History | Authenticated | `report:read` |
| `GET` | [`/api/v1/dashboards-reports/history/{snapshot_id}/download`](#get-apiv1dashboards-reportshistorysnapshot_iddownload) | Download | Authenticated | `report:read` |
| `GET` | [`/api/v1/dashboards-reports/run/{key}`](#get-apiv1dashboards-reportsrunkey) | Run Report | Authenticated | `report:read` |
| `GET` | [`/api/v1/dashboards-reports/schedules`](#get-apiv1dashboards-reportsschedules) | List Schedules | Authenticated | `report:read` |
| `POST` | [`/api/v1/dashboards-reports/schedules`](#post-apiv1dashboards-reportsschedules) | Create Schedule | Authenticated | `report:read` |
| `DELETE` | [`/api/v1/dashboards-reports/schedules/{schedule_id}`](#delete-apiv1dashboards-reportsschedulesschedule_id) | Delete Schedule | Authenticated | `report:read` |
| `PATCH` | [`/api/v1/dashboards-reports/schedules/{schedule_id}`](#patch-apiv1dashboards-reportsschedulesschedule_id) | Patch Schedule | Authenticated | `report:read` |
| `POST` | [`/api/v1/dashboards-reports/schedules/{schedule_id}/run`](#post-apiv1dashboards-reportsschedulesschedule_idrun) | Run Schedule Now | Authenticated | `report:read` |
| `GET` | [`/api/v1/dashboards-reports/types`](#get-apiv1dashboards-reportstypes) | Report Types | Authenticated | `report:read` |
| `POST` | [`/api/v1/dashboards/data`](#post-apiv1dashboardsdata) | Batch Data | Authenticated | `dashboard:read` |
| `GET` | [`/api/v1/dashboards/widgets`](#get-apiv1dashboardswidgets) | List Widgets | Authenticated | `dashboard:read` |
| `GET` | [`/api/v1/dashboards/widgets/{key}/data`](#get-apiv1dashboardswidgetskeydata) | Widget Data | Authenticated | `dashboard:read` |
| `GET` | [`/api/v1/dashboards/{key}`](#get-apiv1dashboardskey) | Get Dashboard | Authenticated | `dashboard:read` |
| `DELETE` | [`/api/v1/dashboards/{layout_id}`](#delete-apiv1dashboardslayout_id) | Delete Dashboard | Authenticated | `dashboard:write` |
| `PUT` | [`/api/v1/dashboards/{layout_id}`](#put-apiv1dashboardslayout_id) | Update Dashboard | Authenticated | `dashboard:write` |

## GET /api/v1/dashboards

**List Dashboards**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `dashboard:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/dashboards/api.py:153` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/dashboards

**Create Dashboard**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `dashboard:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/dashboards/api.py:188` |

**Request body** (`application/json`, required): `DashLayoutIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/dashboards-reports/history

**History**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `report:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/dashboards/api.py:437` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `report_type` | query | string (nullable) | no | max length 60 |  |
| `limit` | query | integer | no | ≥ 1; ≤ 200; default `50` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/dashboards-reports/history/{snapshot_id}/download

**Download**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `report:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/dashboards/api.py:452` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `snapshot_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/dashboards-reports/run/{key}

**Run Report**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `report:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/dashboards/api.py:276` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `key` | path | string | yes |  |  |
| `format` | query | string | no | pattern ^(json\|csv\|xlsx\|pdf\|docx)$; default `"json"` |  |
| `store` | query | boolean | no | default `false` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/dashboards-reports/schedules

**List Schedules**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `report:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/dashboards/api.py:358` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/dashboards-reports/schedules

**Create Schedule**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `report:read` |
| Success status | 201 |
| Handler | `backend/veyrs/features/dashboards/api.py:368` |

**Request body** (`application/json`, required): `DashScheduleIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/dashboards-reports/schedules/{schedule_id}

**Delete Schedule**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `report:read` |
| Success status | 204 |
| Handler | `backend/veyrs/features/dashboards/api.py:414` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `schedule_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/dashboards-reports/schedules/{schedule_id}

**Patch Schedule**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `report:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/dashboards/api.py:390` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `schedule_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `DashSchedulePatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/dashboards-reports/schedules/{schedule_id}/run

**Run Schedule Now**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `report:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/dashboards/api.py:425` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `schedule_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/dashboards-reports/types

**Report Types**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `report:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/dashboards/api.py:259` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/dashboards/data

**Batch Data**

Every widget of one dashboard in one request (read-only).

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `dashboard:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/dashboards/api.py:107` |

**Request body** (`application/json`, required): `DashDataRequest`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/dashboards/widgets

**List Widgets**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `dashboard:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/dashboards/api.py:63` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/dashboards/widgets/{key}/data

**Widget Data**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `dashboard:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/dashboards/api.py:89` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `key` | path | string | yes |  |  |
| `days` | query | integer | no | ≥ 1; ≤ 365; default `30` |  |
| `compare` | query | boolean | no | default `false` |  |
| `team_id` | query | string (uuid) (nullable) | no |  |  |
| `accepted` | query | boolean (nullable) | no |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/dashboards/{key}

**Get Dashboard**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `dashboard:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/dashboards/api.py:165` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `key` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/dashboards/{layout_id}

**Delete Dashboard**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `dashboard:write` |
| Success status | 204 |
| Handler | `backend/veyrs/features/dashboards/api.py:242` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `layout_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/dashboards/{layout_id}

**Update Dashboard**

Rename, reorder (the list order is the grid order) and resize widgets.

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `dashboard:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/dashboards/api.py:217` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `layout_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `DashLayoutPatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## Schemas

Request and response models used on this page.

#### `DashDataRequest`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `widgets` | array of `DashWidgetRequest` | yes | min items 1; max items 40 |  |
| `days` | integer | no | ≥ 1.0; ≤ 365.0; default `30` |  |
| `compare` | boolean | no | default `false` |  |
| `accepted` | boolean (nullable) | no |  |  |
| `team_id` | string (uuid) (nullable) | no |  |  |

#### `DashLayoutIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string | yes | min length 1; max length 120 |  |
| `description` | string (nullable) | no | max length 2000 |  |
| `base` | string (nullable) | no | max length 40 |  |
| `shared` | boolean | no | default `false` |  |
| `widgets` | array of `DashLayoutItem` (nullable) | no |  |  |

#### `DashLayoutItem`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `id` | string (nullable) | no | max length 40 |  |
| `widget` | string | yes | min length 1; max length 60 |  |
| `size` | string | no | pattern ^(S\|M\|L)$; default `"M"` |  |
| `params` | object | no |  |  |

#### `DashLayoutPatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string (nullable) | no | min length 1; max length 120 |  |
| `description` | string (nullable) | no | max length 2000 |  |
| `widgets` | array of `DashLayoutItem` (nullable) | no |  |  |

#### `DashScheduleIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string | yes | min length 1; max length 200 |  |
| `report_type` | string | yes | min length 1; max length 60 |  |
| `format` | string | no | pattern ^(json\|csv\|xlsx\|pdf\|docx)$; default `"pdf"` |  |
| `params` | object | no |  |  |
| `cron` | string | yes | min length 9; max length 120 |  |
| `recipient_user_ids` | array of string (uuid) | no | max items 50 |  |
| `enabled` | boolean | no | default `true` |  |

#### `DashSchedulePatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string (nullable) | no | min length 1; max length 200 |  |
| `format` | string (nullable) | no | pattern ^(json\|csv\|xlsx\|pdf\|docx)$ |  |
| `params` | object (nullable) | no |  |  |
| `cron` | string (nullable) | no | min length 9; max length 120 |  |
| `recipient_user_ids` | array of string (uuid) (nullable) | no | max items 50 |  |
| `enabled` | boolean (nullable) | no |  |  |

#### `DashWidgetRequest`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `id` | string | yes | min length 1; max length 40 |  |
| `widget` | string | yes | min length 1; max length 60 |  |
| `params` | object | no |  |  |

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
