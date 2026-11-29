---
title: API reference: Attack paths
purpose: Every HTTP endpoint tagged `Attack paths`, generated from the running application's routes.
scope: Method, path, authentication, permissions, parameters, request and response schemas. Behaviour is explained in the functional docs.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py, backend/veyrs/main.py, backend/veyrs/api/v1]
related: [api/reference/README.md, API.md]
---

# API reference: Attack paths

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.


17 operations. Authentication classes are explained in the [reference index](README.md#authentication-classes).

| Method | Path | Summary | Auth | Permissions |
|---|---|---|---|---|
| `GET` | [`/api/v1/attack-paths/analyses`](#get-apiv1attack-pathsanalyses) | Entry points, crown jewels, chokepoints, segmentation, permissions | Authenticated | `attackpath:read` |
| `GET` | [`/api/v1/attack-paths/assets/{asset_id}`](#get-apiv1attack-pathsassetsasset_id) | How one asset participates in potential paths | Authenticated | `attackpath:read` |
| `POST` | [`/api/v1/attack-paths/flows`](#post-apiv1attack-pathsflows) | Allow a flow between two zones | Authenticated | `attackpath:admin` |
| `DELETE` | [`/api/v1/attack-paths/flows/{flow_id}`](#delete-apiv1attack-pathsflowsflow_id) | Remove a flow | Authenticated | `attackpath:delete` |
| `GET` | [`/api/v1/attack-paths/graph`](#get-apiv1attack-pathsgraph) | The latest attack graph (nodes, edges with evidence and confidence) | Authenticated | `attackpath:read` |
| `GET` | [`/api/v1/attack-paths/paths`](#get-apiv1attack-pathspaths) | Potential attack paths, highest business impact x likelihood first | Authenticated | `attackpath:read` |
| `GET` | [`/api/v1/attack-paths/paths/{path_id}`](#get-apiv1attack-pathspathspath_id) | One potential path with every edge's evidence | Authenticated | `attackpath:read` |
| `POST` | [`/api/v1/attack-paths/recompute`](#post-apiv1attack-pathsrecompute) | Rebuild the attack graph and its analyses now | Authenticated | `attackpath:write` |
| `GET` | [`/api/v1/attack-paths/relationships`](#get-apiv1attack-pathsrelationships) | Asset and identity relationships (attack direction) | Authenticated | `attackpath:read` |
| `POST` | [`/api/v1/attack-paths/relationships`](#post-apiv1attack-pathsrelationships) | Record that control of src gives `kind` access to dst | Authenticated | `attackpath:write` |
| `DELETE` | [`/api/v1/attack-paths/relationships/{rel_id}`](#delete-apiv1attack-pathsrelationshipsrel_id) | Remove a relationship | Authenticated | `attackpath:delete` |
| `GET` | [`/api/v1/attack-paths/settings`](#get-apiv1attack-pathssettings) | Crown-jewel rules and search bounds | Authenticated | `attackpath:read` |
| `PUT` | [`/api/v1/attack-paths/settings`](#put-apiv1attack-pathssettings) | Change crown-jewel rules and search bounds | Authenticated | `attackpath:admin` |
| `GET` | [`/api/v1/attack-paths/zones`](#get-apiv1attack-pathszones) | Network zones and the allowed-flows matrix | Authenticated | `attackpath:read` |
| `POST` | [`/api/v1/attack-paths/zones`](#post-apiv1attack-pathszones) | Add a zone | Authenticated | `attackpath:admin` |
| `DELETE` | [`/api/v1/attack-paths/zones/{zone_id}`](#delete-apiv1attack-pathszoneszone_id) | Remove a zone | Authenticated | `attackpath:delete` |
| `PATCH` | [`/api/v1/attack-paths/zones/{zone_id}`](#patch-apiv1attack-pathszoneszone_id) | Change a zone | Authenticated | `attackpath:admin` |

## GET /api/v1/attack-paths/analyses

**Entry points, crown jewels, chokepoints, segmentation, permissions**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `attackpath:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/attack_paths/api.py:129` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/attack-paths/assets/{asset_id}

**How one asset participates in potential paths**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `attackpath:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/attack_paths/api.py:181` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `asset_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/attack-paths/flows

**Allow a flow between two zones**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `attackpath:admin` |
| Success status | 201 |
| Handler | `backend/veyrs/features/attack_paths/api.py:257` |

**Request body** (`application/json`, required): `AttackPathFlowWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/attack-paths/flows/{flow_id}

**Remove a flow**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `attackpath:delete` |
| Success status | 204 |
| Handler | `backend/veyrs/features/attack_paths/api.py:283` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `flow_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/attack-paths/graph

**The latest attack graph (nodes, edges with evidence and confidence)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `attackpath:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/attack_paths/api.py:121` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `min_confidence` | query | string enum (nullable) | no | one of `confirmed`, `observed`, `inferred`, `unknown` |  |
| `only_paths` | query | boolean | no | default `false` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/attack-paths/paths

**Potential attack paths, highest business impact x likelihood first**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `attackpath:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/attack_paths/api.py:140` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `min_confidence` | query | string enum (nullable) | no | one of `confirmed`, `observed`, `inferred`, `unknown` |  |
| `kind` | query | string enum (nullable) | no | one of `direct`, `lateral`, `privilege_escalation` |  |
| `asset_id` | query | string (uuid) (nullable) | no |  |  |
| `target` | query | string (nullable) | no | max length 300 |  |
| `limit` | query | integer | no | ≥ 1; ≤ 1000; default `100` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/attack-paths/paths/{path_id}

**One potential path with every edge's evidence**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `attackpath:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/attack_paths/api.py:169` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `path_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/attack-paths/recompute

**Rebuild the attack graph and its analyses now**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `attackpath:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/attack_paths/api.py:104` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/attack-paths/relationships

**Asset and identity relationships (attack direction)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `attackpath:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/attack_paths/api.py:297` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/attack-paths/relationships

**Record that control of src gives `kind` access to dst**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `attackpath:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/attack_paths/api.py:305` |

**Request body** (`application/json`, required): `AttackPathRelationshipWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/attack-paths/relationships/{rel_id}

**Remove a relationship**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `attackpath:delete` |
| Success status | 204 |
| Handler | `backend/veyrs/features/attack_paths/api.py:338` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `rel_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/attack-paths/settings

**Crown-jewel rules and search bounds**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `attackpath:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/attack_paths/api.py:353` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/attack-paths/settings

**Change crown-jewel rules and search bounds**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `attackpath:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/attack_paths/api.py:358` |

**Request body** (`application/json`, required): `AttackPathSettingsWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/attack-paths/zones

**Network zones and the allowed-flows matrix**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `attackpath:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/attack_paths/api.py:191` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/attack-paths/zones

**Add a zone**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `attackpath:admin` |
| Success status | 201 |
| Handler | `backend/veyrs/features/attack_paths/api.py:200` |

**Request body** (`application/json`, required): `AttackPathZoneWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/attack-paths/zones/{zone_id}

**Remove a zone**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `attackpath:delete` |
| Success status | 204 |
| Handler | `backend/veyrs/features/attack_paths/api.py:246` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `zone_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/attack-paths/zones/{zone_id}

**Change a zone**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `attackpath:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/attack_paths/api.py:221` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `zone_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `AttackPathZonePatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## Schemas

Request and response models used on this page.

#### `AttackPathCrownJewels`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `criticality` | array of string enum (nullable) | no |  |  |
| `tags` | array of string (nullable) | no | max items 50 |  |
| `classifications` | array of string enum (nullable) | no |  |  |
| `asset_ids` | array of string (uuid) (nullable) | no | max items 500 |  |
| `critical_service_components` | boolean (nullable) | no |  |  |

#### `AttackPathFlowWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `src_zone_id` | string (uuid) | yes |  |  |
| `dst_zone_id` | string (uuid) | yes |  |  |
| `ports` | array of integer | no | max items 200 |  |
| `note` | string (nullable) | no | max length 2000 |  |
| `source` | string (nullable) | no | max length 200 |  |

#### `AttackPathRelationshipWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `src` | string | yes | max length 300 | asset:<uuid> or identity:<name> |
| `dst` | string | yes | max length 300 |  |
| `kind` | string enum | yes | one of `admin_to`, `credential_access`, `trusts`, `hosts`, `depends_on`, `reachable` |  |
| `confidence` | string enum | no | one of `confirmed`, `observed`, `inferred`, `unknown`; default `"observed"` |  |
| `evidence` | string (nullable) | no | max length 4000 |  |
| `source` | string | no | max length 40; default `"analyst"` |  |

#### `AttackPathSettingsWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `crown_jewels` | `AttackPathCrownJewels` (nullable) | no |  |  |
| `k` | integer (nullable) | no | ≥ 1.0; ≤ 10.0 |  |
| `max_hops` | integer (nullable) | no | ≥ 2.0; ≤ 16.0 |  |
| `max_paths` | integer (nullable) | no | ≥ 10.0; ≤ 5000.0 |  |
| `epss_threshold` | number (nullable) | no | ≥ 0.0; ≤ 1.0 |  |
| `flat_network` | boolean (nullable) | no |  |  |
| `assume_breach_zones` | array of string (uuid) (nullable) | no | max items 20 |  |
| `admin_threshold` | integer (nullable) | no | ≥ 2.0; ≤ 10000.0 |  |
| `keep_snapshots` | integer (nullable) | no | ≥ 1.0; ≤ 50.0 |  |

#### `AttackPathZonePatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string (nullable) | no | min length 1; max length 120 |  |
| `kind` | string enum (nullable) | no | one of `internet`, `dmz`, `internal`, `restricted`, `management`, `cloud`, `ot` |  |
| `cidrs` | array of string (nullable) | no | max items 200 |  |
| `description` | string (nullable) | no | max length 2000 |  |

#### `AttackPathZoneWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string | yes | min length 1; max length 120 |  |
| `kind` | string enum | no | one of `internet`, `dmz`, `internal`, `restricted`, `management`, `cloud`, `ot`; default `"internal"` |  |
| `cidrs` | array of string | no | max items 200 |  |
| `description` | string (nullable) | no | max length 2000 |  |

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
