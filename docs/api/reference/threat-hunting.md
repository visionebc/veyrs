---
title: API reference: Threat hunting
purpose: Every HTTP endpoint tagged `Threat hunting`, generated from the running application's routes.
scope: Method, path, authentication, permissions, parameters, request and response schemas. Behaviour is explained in the functional docs.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py, backend/veyrs/main.py, backend/veyrs/api/v1]
related: [api/reference/README.md, API.md]
---

# API reference: Threat hunting

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.


22 operations. Authentication classes are explained in the [reference index](README.md#authentication-classes).

| Method | Path | Summary | Auth | Permissions |
|---|---|---|---|---|
| `GET` | [`/api/v1/hunting/coverage`](#get-apiv1huntingcoverage) | ATT&CK coverage: hunts, templates and (if on) deployed detection rules | Authenticated | `hunt:read` |
| `POST` | [`/api/v1/hunting/export`](#post-apiv1huntingexport) | Export a query (VQL text) or its results (CSV / JSON) | Authenticated | `event:read`, `hunt:read` |
| `GET` | [`/api/v1/hunting/hunts`](#get-apiv1huntinghunts) | Hunts | Authenticated | `hunt:read` |
| `POST` | [`/api/v1/hunting/hunts`](#post-apiv1huntinghunts) | Start a hunt (optionally from a template) | Authenticated | `hunt:write` |
| `DELETE` | [`/api/v1/hunting/hunts/{hunt_id}`](#delete-apiv1huntinghuntshunt_id) | Delete a hunt | Authenticated | `hunt:delete` |
| `GET` | [`/api/v1/hunting/hunts/{hunt_id}`](#get-apiv1huntinghuntshunt_id) | A hunt with its queries, notes, evidence and timeline | Authenticated | `hunt:read` |
| `PATCH` | [`/api/v1/hunting/hunts/{hunt_id}`](#patch-apiv1huntinghuntshunt_id) | Change a hunt (status draft/active) | Authenticated | `hunt:write` |
| `POST` | [`/api/v1/hunting/hunts/{hunt_id}/conclude`](#post-apiv1huntinghuntshunt_idconclude) | Conclude a hunt (a true positive can open a case) | Authenticated | `hunt:write` |
| `POST` | [`/api/v1/hunting/hunts/{hunt_id}/evidence`](#post-apiv1huntinghuntshunt_idevidence) | Pin evidence: a query result snapshot or a list of events | Authenticated | `event:read`, `hunt:write` |
| `GET` | [`/api/v1/hunting/hunts/{hunt_id}/evidence/{evidence_id}`](#get-apiv1huntinghuntshunt_idevidenceevidence_id) | One evidence snapshot with its rows | Authenticated | `hunt:read` |
| `POST` | [`/api/v1/hunting/hunts/{hunt_id}/notes`](#post-apiv1huntinghuntshunt_idnotes) | Add a note or a finding | Authenticated | `hunt:write` |
| `POST` | [`/api/v1/hunting/hunts/{hunt_id}/queries`](#post-apiv1huntinghuntshunt_idqueries) | Link a query (inline or a saved query) to a hunt | Authenticated | `hunt:write` |
| `DELETE` | [`/api/v1/hunting/hunts/{hunt_id}/queries/{query_id}`](#delete-apiv1huntinghuntshunt_idqueriesquery_id) | Unlink a query | Authenticated | `hunt:write` |
| `POST` | [`/api/v1/hunting/hunts/{hunt_id}/queries/{query_id}/run`](#post-apiv1huntinghuntshunt_idqueriesquery_idrun) | Run a linked query | Authenticated | `event:read`, `hunt:read` |
| `POST` | [`/api/v1/hunting/pivot`](#post-apiv1huntingpivot) | Quick pivot: search an IOC / IP / domain / hash / user / asset | Authenticated | `event:read`, `hunt:read` |
| `GET` | [`/api/v1/hunting/saved-queries`](#get-apiv1huntingsaved-queries) | Saved queries: mine and shared | Authenticated | `hunt:read` |
| `POST` | [`/api/v1/hunting/saved-queries`](#post-apiv1huntingsaved-queries) | Save a query | Authenticated | `hunt:write` |
| `DELETE` | [`/api/v1/hunting/saved-queries/{saved_id}`](#delete-apiv1huntingsaved-queriessaved_id) | Delete a saved query | Authenticated | `hunt:write` |
| `PATCH` | [`/api/v1/hunting/saved-queries/{saved_id}`](#patch-apiv1huntingsaved-queriessaved_id) | Change a saved query | Authenticated | `hunt:write` |
| `GET` | [`/api/v1/hunting/templates`](#get-apiv1huntingtemplates) | Hunting templates (built-in starter set + this tenant's) | Authenticated | `hunt:read` |
| `POST` | [`/api/v1/hunting/templates`](#post-apiv1huntingtemplates) | Add a hunting template | Authenticated | `hunt:write` |
| `DELETE` | [`/api/v1/hunting/templates/{template_id}`](#delete-apiv1huntingtemplatestemplate_id) | Delete a template | Authenticated | `hunt:delete` |

## GET /api/v1/hunting/coverage

**ATT&CK coverage: hunts, templates and (if on) deployed detection rules**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `hunt:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/hunting/api.py:510` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/hunting/export

**Export a query (VQL text) or its results (CSV / JSON)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `event:read`, `hunt:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/hunting/api.py:342` |

**Request body** (`application/json`, required): `HuntExport`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/hunting/hunts

**Hunts**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `hunt:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/hunting/api.py:75` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `status` | query | string (nullable) | no |  |  |
| `q` | query | string (nullable) | no | max length 200 |  |
| `technique` | query | string (nullable) | no | max length 20 |  |
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `100` |  |
| `offset` | query | integer | no | ≥ 0; default `0` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/hunting/hunts

**Start a hunt (optionally from a template)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `hunt:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/hunting/api.py:84` |

**Request body** (`application/json`, required): `HuntCreate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/hunting/hunts/{hunt_id}

**Delete a hunt**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `hunt:delete` |
| Success status | 204 |
| Handler | `backend/veyrs/features/hunting/api.py:147` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `hunt_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/hunting/hunts/{hunt_id}

**A hunt with its queries, notes, evidence and timeline**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `hunt:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/hunting/api.py:101` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `hunt_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/hunting/hunts/{hunt_id}

**Change a hunt (status draft/active)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `hunt:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/hunting/api.py:118` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `hunt_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `HuntPatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/hunting/hunts/{hunt_id}/conclude

**Conclude a hunt (a true positive can open a case)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `hunt:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/hunting/api.py:297` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `hunt_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `HuntConclusion`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/hunting/hunts/{hunt_id}/evidence

**Pin evidence: a query result snapshot or a list of events**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `event:read`, `hunt:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/hunting/api.py:253` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `hunt_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `HuntEvidenceCreate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/hunting/hunts/{hunt_id}/evidence/{evidence_id}

**One evidence snapshot with its rows**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `hunt:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/hunting/api.py:277` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `hunt_id` | path | string (uuid) | yes |  |  |
| `evidence_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/hunting/hunts/{hunt_id}/notes

**Add a note or a finding**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `hunt:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/hunting/api.py:162` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `hunt_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `HuntNoteCreate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/hunting/hunts/{hunt_id}/queries

**Link a query (inline or a saved query) to a hunt**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `hunt:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/hunting/api.py:181` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `hunt_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `HuntQueryCreate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/hunting/hunts/{hunt_id}/queries/{query_id}

**Unlink a query**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `hunt:write` |
| Success status | 204 |
| Handler | `backend/veyrs/features/hunting/api.py:207` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `hunt_id` | path | string (uuid) | yes |  |  |
| `query_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/hunting/hunts/{hunt_id}/queries/{query_id}/run

**Run a linked query**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `event:read`, `hunt:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/hunting/api.py:224` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `hunt_id` | path | string (uuid) | yes |  |  |
| `query_id` | path | string (uuid) | yes |  |  |
| `limit` | query | integer | no | ≥ 1; ≤ 10000; default `500` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/hunting/pivot

**Quick pivot: search an IOC / IP / domain / hash / user / asset**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `event:read`, `hunt:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/hunting/api.py:324` |

**Request body** (`application/json`, required): `HuntPivot`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/hunting/saved-queries

**Saved queries: mine and shared**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `hunt:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/hunting/api.py:389` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `q` | query | string (nullable) | no | max length 200 |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/hunting/saved-queries

**Save a query**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `hunt:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/hunting/api.py:395` |

**Request body** (`application/json`, required): `HuntSavedWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/hunting/saved-queries/{saved_id}

**Delete a saved query**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `hunt:write` |
| Success status | 204 |
| Handler | `backend/veyrs/features/hunting/api.py:440` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `saved_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/hunting/saved-queries/{saved_id}

**Change a saved query**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `hunt:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/hunting/api.py:415` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `saved_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `HuntSavedPatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/hunting/templates

**Hunting templates (built-in starter set + this tenant's)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `hunt:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/hunting/api.py:463` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `tactic` | query | string (nullable) | no |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/hunting/templates

**Add a hunting template**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `hunt:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/hunting/api.py:473` |

**Request body** (`application/json`, required): `HuntTemplateWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/hunting/templates/{template_id}

**Delete a template**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `hunt:delete` |
| Success status | 204 |
| Handler | `backend/veyrs/features/hunting/api.py:496` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `template_id` | path | string (uuid) | yes |  |  |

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

#### `HuntConclusion`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `outcome` | string enum | yes | one of `true_positive`, `no_finding`, `inconclusive` |  |
| `summary` | string | yes | min length 1; max length 20000 |  |
| `open_case` | boolean | no | default `false` |  |
| `severity` | string enum | no | one of `low`, `medium`, `high`, `critical`; default `"medium"` |  |
| `entities` | array of object | no | max items 50 |  |

#### `HuntCreate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `title` | string | yes | min length 1; max length 300 |  |
| `hypothesis` | string | yes | min length 1; max length 20000 |  |
| `technique_ids` | array of string | no | max items 64 |  |
| `data_sources` | array of string | no | max items 32 |  |
| `tags` | array of string | no | max items 32 |  |
| `priority` | string enum | no | one of `low`, `medium`, `high`, `critical`; default `"medium"` |  |
| `template_id` | string (nullable) | no | max length 80 |  |
| `owner_self` | boolean | no | default `true` |  |

#### `HuntEvidenceCreate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `title` | string | no | max length 300; default `"Evidence"` |  |
| `query` | string (nullable) | no | max length 20000 |  |
| `earliest` | string (nullable) | no | max length 60 |  |
| `latest` | string (nullable) | no | max length 60 |  |
| `events` | array of object | no | max items 500 |  |
| `note` | string (nullable) | no | max length 5000 |  |

#### `HuntExport`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `query` | string | yes | min length 1; max length 20000 |  |
| `format` | string enum | no | one of `vql`, `csv`, `json`; default `"csv"` |  |
| `earliest` | string (nullable) | no | max length 60 |  |
| `latest` | string (nullable) | no | max length 60 |  |
| `limit` | integer | no | ≥ 1.0; ≤ 100000.0; default `10000` |  |

#### `HuntNoteCreate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `body` | string | yes | min length 1; max length 20000 |  |
| `kind` | string enum | no | one of `note`, `finding`; default `"note"` |  |

#### `HuntPatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `title` | string (nullable) | no | min length 1; max length 300 |  |
| `hypothesis` | string (nullable) | no | min length 1; max length 20000 |  |
| `technique_ids` | array of string (nullable) | no | max items 64 |  |
| `data_sources` | array of string (nullable) | no | max items 32 |  |
| `tags` | array of string (nullable) | no | max items 32 |  |
| `priority` | string enum (nullable) | no | one of `critical`, `high`, `medium`, `low` |  |
| `status` | string enum (nullable) | no | one of `draft`, `active` |  |
| `owner_label` | string (nullable) | no | max length 200 |  |

#### `HuntPivot`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `kind` | string enum | no | one of `ioc`, `ip`, `domain`, `url`, `hash`, `user`, `email`, `asset`; default `"ioc"` |  |
| `value` | string | yes | min length 1; max length 500 |  |
| `earliest` | string (nullable) | no | max length 60; default `"-7d"` |  |
| `latest` | string (nullable) | no | max length 60 |  |
| `limit` | integer | no | ≥ 1.0; ≤ 1000.0; default `200` |  |

#### `HuntQueryCreate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `title` | string | no | max length 300; default `"Query"` |  |
| `query` | string (nullable) | no | max length 20000 |  |
| `saved_query_id` | string (uuid) (nullable) | no |  |  |
| `earliest` | string (nullable) | no | max length 60 |  |
| `latest` | string (nullable) | no | max length 60 |  |

#### `HuntSavedPatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string (nullable) | no | min length 1; max length 200 |  |
| `query` | string (nullable) | no | min length 1; max length 20000 |  |
| `description` | string (nullable) | no | max length 5000 |  |
| `visibility` | string enum (nullable) | no | one of `private`, `shared` |  |
| `technique_ids` | array of string (nullable) | no | max items 64 |  |
| `tags` | array of string (nullable) | no | max items 32 |  |

#### `HuntSavedWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string | yes | min length 1; max length 200 |  |
| `query` | string | yes | min length 1; max length 20000 |  |
| `description` | string (nullable) | no | max length 5000 |  |
| `visibility` | string enum | no | one of `private`, `shared`; default `"private"` |  |
| `technique_ids` | array of string | no | max items 64 |  |
| `tags` | array of string | no | max items 32 |  |

#### `HuntTemplateWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string | yes | min length 1; max length 200 |  |
| `tactic` | string | yes | max length 40 |  |
| `technique_ids` | array of string | no | max items 64 |  |
| `hypothesis` | string | yes | min length 1; max length 20000 |  |
| `query` | string | yes | min length 1; max length 20000 |  |
| `data_sources` | array of string | no | max items 32 |  |
| `description` | string (nullable) | no | max length 5000 |  |

#### `ValidationError`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `loc` | array of string \| integer | yes |  |  |
| `msg` | string | yes |  |  |
| `type` | string | yes |  |  |
| `input` | object | no |  |  |
| `ctx` | object | no |  |  |
