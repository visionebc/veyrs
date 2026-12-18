---
title: API reference: Security events
purpose: Every HTTP endpoint tagged `Security events`, generated from the running application's routes.
scope: Method, path, authentication, permissions, parameters, request and response schemas. Behaviour is explained in the functional docs.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py, backend/veyrs/main.py, backend/veyrs/api/v1]
related: [api/reference/README.md, API.md]
---

# API reference: Security events

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.


24 operations. Authentication classes are explained in the [reference index](README.md#authentication-classes).

| Method | Path | Summary | Auth | Permissions |
|---|---|---|---|---|
| `GET` | [`/api/v1/events/fields`](#get-apiv1eventsfields) | The normalized field catalogue | Authenticated | `event:read` |
| `POST` | [`/api/v1/events/ingest`](#post-apiv1eventsingest) | Ingest events (JSON array, NDJSON, CEF lines or syslog lines) | Authenticated | `event:write` |
| `GET` | [`/api/v1/events/maintenance-windows`](#get-apiv1eventsmaintenance-windows) | Maintenance windows | Authenticated | `event:read` |
| `POST` | [`/api/v1/events/maintenance-windows`](#post-apiv1eventsmaintenance-windows) | Add a maintenance window | Authenticated | `event:admin` |
| `DELETE` | [`/api/v1/events/maintenance-windows/{window_id}`](#delete-apiv1eventsmaintenance-windowswindow_id) | Delete a maintenance window | Authenticated | `event:admin` |
| `PATCH` | [`/api/v1/events/maintenance-windows/{window_id}`](#patch-apiv1eventsmaintenance-windowswindow_id) | Change a maintenance window | Authenticated | `event:admin` |
| `GET` | [`/api/v1/events/risk/entities`](#get-apiv1eventsriskentities) | Entity risk ranking | Authenticated | `event:read` |
| `GET` | [`/api/v1/events/risk/observations`](#get-apiv1eventsriskobservations) | Risk observations | Authenticated | `event:read` |
| `POST` | [`/api/v1/events/risk/observations`](#post-apiv1eventsriskobservations) | Attribute risk to an entity | Authenticated | `event:write` |
| `POST` | [`/api/v1/events/search`](#post-apiv1eventssearch) | Run a VQL query | Authenticated | `event:read` |
| `GET` | [`/api/v1/events/settings`](#get-apiv1eventssettings) | Retention, RBA and query limits of this organization | Authenticated | `event:read` |
| `PUT` | [`/api/v1/events/settings`](#put-apiv1eventssettings) | Change retention, RBA and query limits | Authenticated | `event:admin` |
| `GET` | [`/api/v1/events/sources`](#get-apiv1eventssources) | Event sources with their health | Authenticated | `event:read` |
| `POST` | [`/api/v1/events/sources`](#post-apiv1eventssources) | Add an event source | Authenticated | `event:admin` |
| `GET` | [`/api/v1/events/sources/health`](#get-apiv1eventssourceshealth) | Source health overview | Authenticated | `event:read` |
| `GET` | [`/api/v1/events/sources/kinds`](#get-apiv1eventssourceskinds) | Parser kinds a source may use | Authenticated | `event:read` |
| `POST` | [`/api/v1/events/sources/test-parse`](#post-apiv1eventssourcestest-parse) | Parse sample lines without storing them | Authenticated | `event:read` |
| `DELETE` | [`/api/v1/events/sources/{source_id}`](#delete-apiv1eventssourcessource_id) | Delete an event source (its stored events stay) | Authenticated | `event:admin` |
| `PATCH` | [`/api/v1/events/sources/{source_id}`](#patch-apiv1eventssourcessource_id) | Change an event source | Authenticated | `event:admin` |
| `GET` | [`/api/v1/events/trusted-networks`](#get-apiv1eventstrusted-networks) | Trusted networks | Authenticated | `event:read` |
| `POST` | [`/api/v1/events/trusted-networks`](#post-apiv1eventstrusted-networks) | Add a trusted network | Authenticated | `event:admin` |
| `DELETE` | [`/api/v1/events/trusted-networks/{network_id}`](#delete-apiv1eventstrusted-networksnetwork_id) | Remove a trusted network | Authenticated | `event:admin` |
| `PATCH` | [`/api/v1/events/trusted-networks/{network_id}`](#patch-apiv1eventstrusted-networksnetwork_id) | Change a trusted network | Authenticated | `event:admin` |
| `GET` | [`/api/v1/events/{event_id}`](#get-apiv1eventsevent_id) | One stored event with its normalized document | Authenticated | `event:read` |

## GET /api/v1/events/fields

**The normalized field catalogue**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `event:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/events/api.py:185` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/events/ingest

**Ingest events (JSON array, NDJSON, CEF lines or syslog lines)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `event:write` |
| Success status | 202 |
| Handler | `backend/veyrs/features/events/api.py:120` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `format` | query | string enum | no | one of `json`, `ndjson`, `cef`, `syslog`; default `"json"` |  |
| `source` | query | string (nullable) | no |  | event source id or slug |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `202` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/events/maintenance-windows

**Maintenance windows**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `event:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/events/api.py:519` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `active` | query | boolean | no | default `false` | only those active now |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/events/maintenance-windows

**Add a maintenance window**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `event:admin` |
| Success status | 201 |
| Handler | `backend/veyrs/features/events/api.py:529` |

**Request body** (`application/json`, required): `EventsMaintenanceWindowWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/events/maintenance-windows/{window_id}

**Delete a maintenance window**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `event:admin` |
| Success status | 204 |
| Handler | `backend/veyrs/features/events/api.py:566` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `window_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/events/maintenance-windows/{window_id}

**Change a maintenance window**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `event:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/events/api.py:547` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `window_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `EventsMaintenanceWindowPatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/events/risk/entities

**Entity risk ranking**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `event:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/events/api.py:625` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `entity_type` | query | string (nullable) | no |  |  |
| `q` | query | string (nullable) | no | max length 200 |  |
| `above_threshold` | query | boolean | no | default `false` |  |
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `50` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/events/risk/observations

**Risk observations**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `event:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/events/api.py:648` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `entity_type` | query | string (nullable) | no |  |  |
| `entity_value` | query | string (nullable) | no |  |  |
| `source_kind` | query | string (nullable) | no |  |  |
| `limit` | query | integer | no | ≥ 1; ≤ 1000; default `100` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/events/risk/observations

**Attribute risk to an entity**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `event:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/events/api.py:661` |

**Request body** (`application/json`, required): `EventsRiskObservationWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/events/search

**Run a VQL query**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `event:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/events/api.py:173` |

**Request body** (`application/json`, required): `EventSearchRequest`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/events/settings

**Retention, RBA and query limits of this organization**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `event:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/events/api.py:591` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/events/settings

**Change retention, RBA and query limits**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `event:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/events/api.py:596` |

**Request body** (`application/json`, required): `EventsSettingsPut`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/events/sources

**Event sources with their health**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `event:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/events/api.py:247` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/events/sources

**Add an event source**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `event:admin` |
| Success status | 201 |
| Handler | `backend/veyrs/features/events/api.py:284` |

**Request body** (`application/json`, required): `EventSourceWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/events/sources/health

**Source health overview**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `event:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/events/api.py:267` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/events/sources/kinds

**Parser kinds a source may use**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `event:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/events/api.py:262` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/events/sources/test-parse

**Parse sample lines without storing them**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `event:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/events/api.py:308` |

**Request body** (`application/json`, required): `EventsTestParseRequest`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/events/sources/{source_id}

**Delete an event source (its stored events stay)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `event:admin` |
| Success status | 204 |
| Handler | `backend/veyrs/features/events/api.py:375` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `source_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/events/sources/{source_id}

**Change an event source**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `event:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/events/api.py:349` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `source_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `EventSourcePatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/events/trusted-networks

**Trusted networks**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `event:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/events/api.py:407` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/events/trusted-networks

**Add a trusted network**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `event:admin` |
| Success status | 201 |
| Handler | `backend/veyrs/features/events/api.py:413` |

**Request body** (`application/json`, required): `EventsTrustedNetworkWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/events/trusted-networks/{network_id}

**Remove a trusted network**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `event:admin` |
| Success status | 204 |
| Handler | `backend/veyrs/features/events/api.py:457` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `network_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/events/trusted-networks/{network_id}

**Change a trusted network**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `event:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/events/api.py:434` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `network_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `EventsTrustedNetworkPatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/events/{event_id}

**One stored event with its normalized document**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `event:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/events/api.py:679` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `event_id` | path | string (uuid) | yes |  |  |
| `ts` | query | string (date-time) (nullable) | no |  | the event's ts (prunes the scan) |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## Schemas

Request and response models used on this page.

#### `EventSearchRequest`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `query` | string | yes | max length 20000 |  |
| `earliest` | string (nullable) | no | max length 64 |  |
| `latest` | string (nullable) | no | max length 64 |  |
| `limit` | integer (nullable) | no | ≥ 1.0; ≤ 50000.0 |  |

#### `EventSourcePatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string (nullable) | no | min length 1; max length 160 |  |
| `slug` | string (nullable) | no | max length 80 |  |
| `kind` | string (nullable) | no |  |  |
| `description` | string (nullable) | no | max length 2000 |  |
| `enabled` | boolean (nullable) | no |  |  |
| `sender_ips` | array of string (nullable) | no | max items 256 |  |
| `field_map` | object (nullable) | no |  |  |
| `dataset` | string (nullable) | no | max length 120 |  |
| `timezone` | string (nullable) | no | max length 64 |  |
| `expected_interval_minutes` | integer (nullable) | no | ≥ 1.0; ≤ 10080.0 |  |
| `options` | object (nullable) | no |  |  |

#### `EventSourceWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string | yes | min length 1; max length 160 |  |
| `slug` | string (nullable) | no | max length 80 |  |
| `kind` | string | no | default `"auto"` |  |
| `description` | string (nullable) | no | max length 2000 |  |
| `enabled` | boolean | no | default `true` |  |
| `sender_ips` | array of string | no | max items 256 |  |
| `field_map` | object | no |  |  |
| `dataset` | string (nullable) | no | max length 120 |  |
| `timezone` | string | no | max length 64; default `"UTC"` |  |
| `expected_interval_minutes` | integer (nullable) | no | ≥ 1.0; ≤ 10080.0 |  |
| `options` | object | no |  |  |

#### `EventsMaintenanceWindowPatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string (nullable) | no | min length 1; max length 200 |  |
| `description` | string (nullable) | no | max length 4000 |  |
| `kind` | string enum (nullable) | no | one of `one_off`, `weekly` |  |
| `starts_at` | string (date-time) (nullable) | no |  |  |
| `ends_at` | string (date-time) (nullable) | no |  |  |
| `weekdays` | array of integer (nullable) | no | max items 7 |  |
| `start_time` | string (nullable) | no | max length 5 |  |
| `duration_minutes` | integer (nullable) | no |  |  |
| `timezone` | string (nullable) | no | max length 64 |  |
| `asset_ids` | array of string (nullable) | no | max items 1000 |  |
| `hostnames` | array of string (nullable) | no | max items 1000 |  |
| `cidrs` | array of string (nullable) | no | max items 256 |  |
| `enabled` | boolean (nullable) | no |  |  |

#### `EventsMaintenanceWindowWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string | yes | min length 1; max length 200 |  |
| `description` | string (nullable) | no | max length 4000 |  |
| `kind` | string enum | no | one of `one_off`, `weekly`; default `"one_off"` |  |
| `starts_at` | string (date-time) (nullable) | no |  |  |
| `ends_at` | string (date-time) (nullable) | no |  |  |
| `weekdays` | array of integer | no | max items 7 |  |
| `start_time` | string (nullable) | no | max length 5 |  |
| `duration_minutes` | integer (nullable) | no |  |  |
| `timezone` | string | no | max length 64; default `"UTC"` |  |
| `asset_ids` | array of string | no | max items 1000 |  |
| `hostnames` | array of string | no | max items 1000 |  |
| `cidrs` | array of string | no | max items 256 |  |
| `enabled` | boolean | no | default `true` |  |

#### `EventsRiskObservationWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `entity_type` | string enum | yes | one of `user`, `host`, `ip`, `asset`, `application`, `service`, `indicator`, `technique` |  |
| `entity_value` | string | yes | min length 1; max length 400 |  |
| `score` | number | yes | ≤ 1000.0; > 0.0 |  |
| `reason` | string | yes | min length 1; max length 2000 |  |
| `source_kind` | string | no | default `"external"` |  |
| `source_id` | string | yes | min length 1; max length 200 |  |
| `technique_ids` | array of string | no | max items 32 |  |
| `evidence` | array of object | no | max items 100 |  |
| `ts` | string (date-time) (nullable) | no |  |  |

#### `EventsSettingsPut`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `values` | object | yes |  |  |

#### `EventsTestParseRequest`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `sample` | string | yes | max length 262144 |  |
| `kind` | string (nullable) | no |  |  |
| `source_id` | string (nullable) | no |  |  |
| `field_map` | object (nullable) | no |  |  |
| `timezone` | string (nullable) | no | max length 64 |  |
| `dataset` | string (nullable) | no | max length 120 |  |

#### `EventsTrustedNetworkPatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `cidr` | string (nullable) | no | max length 64 |  |
| `reason` | string (nullable) | no | min length 3; max length 2000 |  |

#### `EventsTrustedNetworkWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `cidr` | string | yes | max length 64 |  |
| `reason` | string | yes | min length 3; max length 2000 |  |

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
