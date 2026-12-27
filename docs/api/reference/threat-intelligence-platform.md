---
title: API reference: Threat intelligence platform
purpose: Every HTTP endpoint tagged `Threat intelligence platform`, generated from the running application's routes.
scope: Method, path, authentication, permissions, parameters, request and response schemas. Behaviour is explained in the functional docs.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py, backend/veyrs/main.py, backend/veyrs/api/v1]
related: [api/reference/README.md, API.md]
---

# API reference: Threat intelligence platform

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.


30 operations. Authentication classes are explained in the [reference index](README.md#authentication-classes).

| Method | Path | Summary | Auth | Permissions |
|---|---|---|---|---|
| `POST` | [`/api/v1/tip/export/stix`](#post-apiv1tipexportstix) | Export a STIX 2.1 bundle, filtered by the TLP sharing rule | Authenticated | `tip:read` |
| `GET` | [`/api/v1/tip/feeds`](#get-apiv1tipfeeds) | Feeds and their health | Authenticated | `tip:read` |
| `POST` | [`/api/v1/tip/feeds`](#post-apiv1tipfeeds) | Add a feed | Authenticated | `tip:admin` |
| `DELETE` | [`/api/v1/tip/feeds/{feed_id}`](#delete-apiv1tipfeedsfeed_id) | Delete a feed (its indicators stay) | Authenticated | `tip:admin` |
| `PATCH` | [`/api/v1/tip/feeds/{feed_id}`](#patch-apiv1tipfeedsfeed_id) | Change a feed | Authenticated | `tip:admin` |
| `POST` | [`/api/v1/tip/feeds/{feed_id}/discover`](#post-apiv1tipfeedsfeed_iddiscover) | TAXII: discovery, API root and collections | Authenticated | `tip:admin` |
| `GET` | [`/api/v1/tip/feeds/{feed_id}/runs`](#get-apiv1tipfeedsfeed_idruns) | Recent runs of a feed | Authenticated | `tip:read` |
| `POST` | [`/api/v1/tip/feeds/{feed_id}/sync`](#post-apiv1tipfeedsfeed_idsync) | Synchronise a feed now | Authenticated | `tip:admin` |
| `GET` | [`/api/v1/tip/graph`](#get-apiv1tipgraph) | Object graph around one STIX id | Authenticated | `tip:read` |
| `POST` | [`/api/v1/tip/import/stix`](#post-apiv1tipimportstix) | Import a STIX 2.1 bundle | Authenticated | `tip:write` |
| `GET` | [`/api/v1/tip/indicators`](#get-apiv1tipindicators) | Indicator explorer | Authenticated | `tip:read` |
| `POST` | [`/api/v1/tip/indicators`](#post-apiv1tipindicators) | Create (or merge) an indicator | Authenticated | `tip:write` |
| `DELETE` | [`/api/v1/tip/indicators/{indicator_id}`](#delete-apiv1tipindicatorsindicator_id) | Delete an indicator (and its relationships and sightings) | Authenticated | `tip:delete` |
| `GET` | [`/api/v1/tip/indicators/{indicator_id}`](#get-apiv1tipindicatorsindicator_id) | One indicator with relationships and sightings | Authenticated | `tip:read` |
| `PATCH` | [`/api/v1/tip/indicators/{indicator_id}`](#patch-apiv1tipindicatorsindicator_id) | Change an indicator | Authenticated | `tip:write` |
| `POST` | [`/api/v1/tip/indicators/{indicator_id}/revoke`](#post-apiv1tipindicatorsindicator_idrevoke) | Revoke an indicator (never an active threat again) | Authenticated | `tip:write` |
| `POST` | [`/api/v1/tip/lookup`](#post-apiv1tiplookup) | Active indicators for a list of values | Authenticated | `tip:read` |
| `GET` | [`/api/v1/tip/objects`](#get-apiv1tipobjects) | Threat actors, campaigns, malware, reports, ... | Authenticated | `tip:read` |
| `POST` | [`/api/v1/tip/objects`](#post-apiv1tipobjects) | Create a STIX object | Authenticated | `tip:write` |
| `DELETE` | [`/api/v1/tip/objects/{object_id}`](#delete-apiv1tipobjectsobject_id) | Delete a STIX object | Authenticated | `tip:delete` |
| `GET` | [`/api/v1/tip/objects/{object_id}`](#get-apiv1tipobjectsobject_id) | One STIX object with its relationships | Authenticated | `tip:read` |
| `PATCH` | [`/api/v1/tip/objects/{object_id}`](#patch-apiv1tipobjectsobject_id) | Change a STIX object | Authenticated | `tip:write` |
| `GET` | [`/api/v1/tip/relationships`](#get-apiv1tiprelationships) | Relationships of one STIX id | Authenticated | `tip:read` |
| `POST` | [`/api/v1/tip/relationships`](#post-apiv1tiprelationships) | Relate two STIX objects | Authenticated | `tip:write` |
| `DELETE` | [`/api/v1/tip/relationships/{relationship_id}`](#delete-apiv1tiprelationshipsrelationship_id) | Delete a relationship | Authenticated | `tip:delete` |
| `GET` | [`/api/v1/tip/settings`](#get-apiv1tipsettings) | TIP settings of this tenant | Authenticated | `tip:read` |
| `PUT` | [`/api/v1/tip/settings`](#put-apiv1tipsettings) | Change TIP settings | Authenticated | `tip:admin` |
| `GET` | [`/api/v1/tip/sightings`](#get-apiv1tipsightings) | Sightings (automatic and manual) | Authenticated | `tip:read` |
| `POST` | [`/api/v1/tip/sightings`](#post-apiv1tipsightings) | Record a manual sighting | Authenticated | `tip:write` |
| `GET` | [`/api/v1/tip/stats`](#get-apiv1tipstats) | Counts for the TIP overview | Authenticated | `tip:read` |

## POST /api/v1/tip/export/stix

**Export a STIX 2.1 bundle, filtered by the TLP sharing rule**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `tip:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/tip/api.py:491` |

**Request body** (`application/json`, required): `TipExportRequest`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/tip/feeds

**Feeds and their health**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `tip:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/tip/api.py:567` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/tip/feeds

**Add a feed**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `tip:admin` |
| Success status | 201 |
| Handler | `backend/veyrs/features/tip/api.py:575` |

**Request body** (`application/json`, required): `TipFeedWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/tip/feeds/{feed_id}

**Delete a feed (its indicators stay)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `tip:admin` |
| Success status | 204 |
| Handler | `backend/veyrs/features/tip/api.py:631` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `feed_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/tip/feeds/{feed_id}

**Change a feed**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `tip:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/tip/api.py:599` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `feed_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `TipFeedPatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/tip/feeds/{feed_id}/discover

**TAXII: discovery, API root and collections**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `tip:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/tip/api.py:655` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `feed_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/tip/feeds/{feed_id}/runs

**Recent runs of a feed**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `tip:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/tip/api.py:671` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `feed_id` | path | string (uuid) | yes |  |  |
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `50` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/tip/feeds/{feed_id}/sync

**Synchronise a feed now**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `tip:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/tip/api.py:642` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `feed_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/tip/graph

**Object graph around one STIX id**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `tip:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/tip/api.py:392` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `ref` | query | string | yes | max length 120 |  |
| `depth` | query | integer | no | ≥ 1; ≤ 3; default `1` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/tip/import/stix

**Import a STIX 2.1 bundle**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `tip:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/tip/api.py:452` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `dry_run` | query | boolean | no | default `false` |  |
| `default_tlp` | query | string | no | default `"green"` |  |
| `default_confidence` | query | integer | no | ≥ 0; ≤ 100; default `50` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/tip/indicators

**Indicator explorer**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `tip:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/tip/api.py:88` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `q` | query | string (nullable) | no | max length 400 |  |
| `type` | query | string (nullable) | no |  |  |
| `state` | query | string (nullable) | no |  |  |
| `tlp` | query | string (nullable) | no |  |  |
| `label` | query | string (nullable) | no |  |  |
| `feed_id` | query | string (uuid) (nullable) | no |  |  |
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `100` |  |
| `offset` | query | integer | no | ≥ 0; default `0` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/tip/indicators

**Create (or merge) an indicator**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `tip:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/tip/api.py:101` |

**Request body** (`application/json`, required): `TipIndicatorCreate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/tip/indicators/{indicator_id}

**Delete an indicator (and its relationships and sightings)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `tip:delete` |
| Success status | 204 |
| Handler | `backend/veyrs/features/tip/api.py:196` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `indicator_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/tip/indicators/{indicator_id}

**One indicator with relationships and sightings**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `tip:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/tip/api.py:128` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `indicator_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/tip/indicators/{indicator_id}

**Change an indicator**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `tip:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/tip/api.py:140` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `indicator_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `TipIndicatorPatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/tip/indicators/{indicator_id}/revoke

**Revoke an indicator (never an active threat again)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `tip:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/tip/api.py:185` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `indicator_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/tip/lookup

**Active indicators for a list of values**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `tip:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/tip/api.py:213` |

**Request body** (`application/json`, required): `TipLookupRequest`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/tip/objects

**Threat actors, campaigns, malware, reports, ...**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `tip:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/tip/api.py:251` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `type` | query | string (nullable) | no |  |  |
| `q` | query | string (nullable) | no | max length 400 |  |
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `100` |  |
| `offset` | query | integer | no | ≥ 0; default `0` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/tip/objects

**Create a STIX object**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `tip:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/tip/api.py:260` |

**Request body** (`application/json`, required): `TipObjectWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/tip/objects/{object_id}

**Delete a STIX object**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `tip:delete` |
| Success status | 204 |
| Handler | `backend/veyrs/features/tip/api.py:330` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `object_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/tip/objects/{object_id}

**One STIX object with its relationships**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `tip:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/tip/api.py:288` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `object_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/tip/objects/{object_id}

**Change a STIX object**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `tip:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/tip/api.py:299` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `object_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `TipObjectPatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/tip/relationships

**Relationships of one STIX id**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `tip:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/tip/api.py:352` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `ref` | query | string | yes | max length 120 |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/tip/relationships

**Relate two STIX objects**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `tip:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/tip/api.py:360` |

**Request body** (`application/json`, required): `TipRelationshipWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/tip/relationships/{relationship_id}

**Delete a relationship**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `tip:delete` |
| Success status | 204 |
| Handler | `backend/veyrs/features/tip/api.py:376` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `relationship_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/tip/settings

**TIP settings of this tenant**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `tip:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/tip/api.py:685` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/tip/settings

**Change TIP settings**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `tip:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/tip/api.py:695` |

**Request body** (`application/json`, required): `TipSettingsIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/tip/sightings

**Sightings (automatic and manual)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `tip:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/tip/api.py:411` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `indicator_id` | query | string (uuid) (nullable) | no |  |  |
| `origin` | query | string enum (nullable) | no | one of `auto`, `manual` |  |
| `q` | query | string (nullable) | no | max length 200 |  |
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `100` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/tip/sightings

**Record a manual sighting**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `tip:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/tip/api.py:420` |

**Request body** (`application/json`, required): `TipSightingCreate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/tip/stats

**Counts for the TIP overview**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `tip:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/tip/api.py:707` |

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

#### `TipExportRequest`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `ids` | array of string | no | max items 10000 |  |
| `types` | array of string | no | max items 20 |  |
| `max_tlp` | string | no | default `"green"` |  |
| `active_only` | boolean | no | default `true` |  |
| `include_relationships` | boolean | no | default `true` |  |
| `include_sightings` | boolean | no | default `false` |  |

#### `TipFeedPatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string (nullable) | no | min length 1; max length 160 |  |
| `url` | string (nullable) | no | min length 8; max length 1000 |  |
| `enabled` | boolean (nullable) | no |  |  |
| `interval_minutes` | integer (nullable) | no | ≥ 5.0; ≤ 10080.0 |  |
| `auth_kind` | string enum (nullable) | no | one of `none`, `basic`, `token`, `misp_key`, `header` |  |
| `credentials` | object (nullable) | no |  | write-only; {} clears |
| `verify_tls` | boolean (nullable) | no |  |  |
| `options` | object (nullable) | no |  |  |
| `default_type` | string (nullable) | no |  |  |
| `default_confidence` | integer (nullable) | no | ≥ 0.0; ≤ 100.0 |  |
| `default_tlp` | string (nullable) | no |  |  |
| `default_labels` | array of string (nullable) | no | max items 20 |  |
| `valid_days` | integer (nullable) | no | ≥ 0.0; ≤ 3650.0 |  |
| `reliability` | string (nullable) | no | min length 1; max length 1 |  |
| `credibility` | integer (nullable) | no | ≥ 1.0; ≤ 6.0 |  |
| `max_retries` | integer (nullable) | no | ≥ 0.0; ≤ 10.0 |  |
| `reset_cursor` | boolean | no | default `false` |  |

#### `TipFeedWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string | yes | min length 1; max length 160 |  |
| `kind` | string enum | yes | one of `taxii`, `misp`, `csv`, `plain`, `stix` |  |
| `url` | string | yes | min length 8; max length 1000 |  |
| `enabled` | boolean | no | default `true` |  |
| `interval_minutes` | integer | no | ≥ 5.0; ≤ 10080.0; default `60` |  |
| `auth_kind` | string enum | no | one of `none`, `basic`, `token`, `misp_key`, `header`; default `"none"` |  |
| `credentials` | object (nullable) | no |  | write-only |
| `verify_tls` | boolean | no | default `true` |  |
| `options` | object | no |  |  |
| `default_type` | string | no | default `"auto"` |  |
| `default_confidence` | integer | no | ≥ 0.0; ≤ 100.0; default `50` |  |
| `default_tlp` | string | no | default `"green"` |  |
| `default_labels` | array of string | no | max items 20 |  |
| `valid_days` | integer | no | ≥ 0.0; ≤ 3650.0; default `0` |  |
| `reliability` | string | no | min length 1; max length 1; default `"C"` |  |
| `credibility` | integer | no | ≥ 1.0; ≤ 6.0; default `3` |  |
| `max_retries` | integer | no | ≥ 0.0; ≤ 10.0; default `3` |  |

#### `TipIndicatorCreate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `type` | string | no | default `"auto"` | indicator type, or auto to detect it |
| `value` | string | yes | min length 1; max length 4000 |  |
| `confidence` | integer | no | ≥ 0.0; ≤ 100.0; default `50` |  |
| `valid_from` | string (date-time) (nullable) | no |  |  |
| `valid_until` | string (date-time) (nullable) | no |  |  |
| `tlp` | string | no | default `"green"` |  |
| `labels` | array of string | no | max items 64 |  |
| `name` | string (nullable) | no | max length 400 |  |
| `description` | string (nullable) | no | max length 20000 |  |
| `technique_ids` | array of string | no | max items 64 |  |
| `kill_chain_phases` | array of object | no | max items 20 |  |
| `source` | string (nullable) | no | max length 200 |  |

#### `TipIndicatorPatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `confidence` | integer (nullable) | no | ≥ 0.0; ≤ 100.0 |  |
| `valid_until` | string (date-time) (nullable) | no |  |  |
| `clear_valid_until` | boolean | no | default `false` |  |
| `tlp` | string (nullable) | no |  |  |
| `labels` | array of string (nullable) | no | max items 64 |  |
| `name` | string (nullable) | no | max length 400 |  |
| `description` | string (nullable) | no | max length 20000 |  |
| `technique_ids` | array of string (nullable) | no | max items 64 |  |
| `revoked` | boolean (nullable) | no |  |  |

#### `TipLookupRequest`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `values` | array of string | yes | min items 1; max items 1000 |  |

#### `TipObjectPatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string (nullable) | no | min length 1; max length 400 |  |
| `description` | string (nullable) | no | max length 50000 |  |
| `aliases` | array of string (nullable) | no | max items 64 |  |
| `labels` | array of string (nullable) | no | max items 64 |  |
| `confidence` | integer (nullable) | no | ≥ 0.0; ≤ 100.0 |  |
| `tlp` | string (nullable) | no |  |  |
| `revoked` | boolean (nullable) | no |  |  |
| `first_seen` | string (date-time) (nullable) | no |  |  |
| `last_seen` | string (date-time) (nullable) | no |  |  |
| `technique_ids` | array of string (nullable) | no | max items 64 |  |

#### `TipObjectWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `type` | string | yes |  |  |
| `name` | string | yes | min length 1; max length 400 |  |
| `description` | string (nullable) | no | max length 50000 |  |
| `aliases` | array of string | no | max items 64 |  |
| `labels` | array of string | no | max items 64 |  |
| `confidence` | integer | no | ≥ 0.0; ≤ 100.0; default `50` |  |
| `tlp` | string | no | default `"green"` |  |
| `first_seen` | string (date-time) (nullable) | no |  |  |
| `last_seen` | string (date-time) (nullable) | no |  |  |
| `technique_ids` | array of string | no | max items 64 |  |
| `external_references` | array of object | no | max items 30 |  |
| `kill_chain_phases` | array of object | no | max items 20 |  |
| `properties` | object | no |  |  |
| `article_id` | string (uuid) (nullable) | no |  |  |

#### `TipRelationshipWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `source_ref` | string | yes | max length 120 |  |
| `relationship_type` | string | yes | max length 40 |  |
| `target_ref` | string | yes | max length 120 |  |
| `description` | string (nullable) | no | max length 5000 |  |
| `confidence` | integer | no | ≥ 0.0; ≤ 100.0; default `50` |  |
| `start_time` | string (date-time) (nullable) | no |  |  |
| `stop_time` | string (date-time) (nullable) | no |  |  |
| `tlp` | string | no | default `"green"` |  |

#### `TipSettingsIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `min_active_confidence` | object | no |  |  |
| `alert_min_confidence` | object | no |  |  |
| `sighting_alerts` | object | no |  |  |
| `rba_max_score` | object | no |  |  |
| `decay_half_life_days` | object | no |  |  |
| `default_lifetime_days` | object | no |  |  |
| `match_parent_domains` | object | no |  |  |
| `reliability_weights` | object | no |  |  |
| `credibility_weights` | object | no |  |  |
| `active_campaign_days` | object | no |  |  |
| `priority_points` | object | no |  |  |
| `sighting_retention_days` | object | no |  |  |

#### `TipSightingCreate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `indicator_id` | string (uuid) | yes |  |  |
| `where_kind` | string enum | no | one of `host`, `ip`, `source`, `other`; default `"other"` |  |
| `where_value` | string | yes | min length 1; max length 400 |  |
| `count` | integer | no | ≥ 1.0; ≤ 1000000.0; default `1` |  |
| `first_seen` | string (date-time) (nullable) | no |  |  |
| `last_seen` | string (date-time) (nullable) | no |  |  |
| `note` | string (nullable) | no | max length 5000 |  |

#### `ValidationError`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `loc` | array of string \| integer | yes |  |  |
| `msg` | string | yes |  |  |
| `type` | string | yes |  |  |
| `input` | object | no |  |  |
| `ctx` | object | no |  |  |
