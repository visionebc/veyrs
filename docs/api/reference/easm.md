---
title: API reference: EASM
purpose: Every HTTP endpoint tagged `EASM`, generated from the running application's routes.
scope: Method, path, authentication, permissions, parameters, request and response schemas. Behaviour is explained in the functional docs.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py, backend/veyrs/main.py, backend/veyrs/api/v1]
related: [api/reference/README.md, API.md]
---

# API reference: EASM

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.


21 operations. Authentication classes are explained in the [reference index](README.md#authentication-classes).

| Method | Path | Summary | Auth | Permissions |
|---|---|---|---|---|
| `GET` | [`/api/v1/easm/certificates`](#get-apiv1easmcertificates) | Observed TLS certificates (soonest expiry first) | Authenticated | `easm:read` |
| `GET` | [`/api/v1/easm/changes`](#get-apiv1easmchanges) | Exposure change events | Authenticated | `easm:read` |
| `POST` | [`/api/v1/easm/changes/{change_id}/acknowledge`](#post-apiv1easmchangeschange_idacknowledge) | Acknowledge a change event | Authenticated | `easm:write` |
| `GET` | [`/api/v1/easm/hosts`](#get-apiv1easmhosts) | Discovered hosts (names, addresses, cloud storage) | Authenticated | `easm:read` |
| `GET` | [`/api/v1/easm/hosts/{host_id}`](#get-apiv1easmhostshost_id) | A host with services, certificates, history and changes | Authenticated | `easm:read` |
| `POST` | [`/api/v1/easm/hosts/{host_id}/link`](#post-apiv1easmhostshost_idlink) | Link a host to an existing asset (or unlink) | Authenticated | `easm:write` |
| `POST` | [`/api/v1/easm/hosts/{host_id}/promote`](#post-apiv1easmhostshost_idpromote) | Create an asset from a discovered host | Authenticated | `easm:write` |
| `GET` | [`/api/v1/easm/overview`](#get-apiv1easmoverview) | External attack surface summary | Authenticated | `easm:read` |
| `GET` | [`/api/v1/easm/runs`](#get-apiv1easmruns) | Discovery runs | Authenticated | `easm:read` |
| `GET` | [`/api/v1/easm/scopes`](#get-apiv1easmscopes) | Authorized scopes | Authenticated | `easm:read` |
| `POST` | [`/api/v1/easm/scopes`](#post-apiv1easmscopes) | Add a scope (pending until verified or attested) | Authenticated | `easm:admin` |
| `DELETE` | [`/api/v1/easm/scopes/{scope_id}`](#delete-apiv1easmscopesscope_id) | Remove a scope (its discovered inventory stays, unlinked) | Authenticated | `easm:delete` |
| `GET` | [`/api/v1/easm/scopes/{scope_id}`](#get-apiv1easmscopesscope_id) | One scope with agent coverage and its last run | Authenticated | `easm:read` |
| `PATCH` | [`/api/v1/easm/scopes/{scope_id}`](#patch-apiv1easmscopesscope_id) | Change a scope's options | Authenticated | `easm:admin` |
| `POST` | [`/api/v1/easm/scopes/{scope_id}/attest`](#post-apiv1easmscopesscope_idattest) | Attest ownership (administrator), with justification and expiry | Authenticated | `easm:admin` |
| `POST` | [`/api/v1/easm/scopes/{scope_id}/revoke`](#post-apiv1easmscopesscope_idrevoke) | Revoke a scope: nothing is probed again | Authenticated | `easm:admin` |
| `POST` | [`/api/v1/easm/scopes/{scope_id}/run`](#post-apiv1easmscopesscope_idrun) | Run discovery of an authorized scope now | Authenticated | `easm:write` |
| `POST` | [`/api/v1/easm/scopes/{scope_id}/verify`](#post-apiv1easmscopesscope_idverify) | Queue a DNS TXT verification lookup on an agent (domain scopes) | Authenticated | `easm:admin` |
| `GET` | [`/api/v1/easm/services`](#get-apiv1easmservices) | Exposed services | Authenticated | `easm:read` |
| `GET` | [`/api/v1/easm/settings`](#get-apiv1easmsettings) | EASM settings of this organization | Authenticated | `easm:read` |
| `PUT` | [`/api/v1/easm/settings`](#put-apiv1easmsettings) | Change EASM settings | Authenticated | `easm:admin` |

## GET /api/v1/easm/certificates

**Observed TLS certificates (soonest expiry first)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `easm:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/easm/api.py:391` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `expiring_days` | query | integer (nullable) | no | ≥ 0; ≤ 3650 |  |
| `limit` | query | integer | no | ≥ 1; ≤ 5000; default `500` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/easm/changes

**Exposure change events**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `easm:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/easm/api.py:405` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `kind` | query | string (nullable) | no | max length 40 |  |
| `severity` | query | string (nullable) | no | max length 16 |  |
| `days` | query | integer | no | ≥ 1; ≤ 3650; default `30` |  |
| `limit` | query | integer | no | ≥ 1; ≤ 2000; default `200` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/easm/changes/{change_id}/acknowledge

**Acknowledge a change event**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `easm:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/easm/api.py:420` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `change_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/easm/hosts

**Discovered hosts (names, addresses, cloud storage)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `easm:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/easm/api.py:281` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `classification` | query | string enum (nullable) | no | one of `known`, `unknown`, `forgotten` |  |
| `kind` | query | string enum (nullable) | no | one of `domain`, `ip`, `bucket` |  |
| `status` | query | string enum (nullable) | no | one of `active`, `gone` |  |
| `scope_id` | query | string (uuid) (nullable) | no |  |  |
| `reachable` | query | boolean (nullable) | no |  |  |
| `q` | query | string (nullable) | no | max length 200 |  |
| `limit` | query | integer | no | ≥ 1; ≤ 2000; default `200` |  |
| `offset` | query | integer | no | ≥ 0; default `0` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/easm/hosts/{host_id}

**A host with services, certificates, history and changes**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `easm:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/easm/api.py:310` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `host_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/easm/hosts/{host_id}/link

**Link a host to an existing asset (or unlink)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `easm:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/easm/api.py:356` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `host_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `EasmLink`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/easm/hosts/{host_id}/promote

**Create an asset from a discovered host**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `easm:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/easm/api.py:339` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `host_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `EasmPromote`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/easm/overview

**External attack surface summary**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `easm:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/easm/api.py:135` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/easm/runs

**Discovery runs**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `easm:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/easm/api.py:267` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `scope_id` | query | string (uuid) (nullable) | no |  |  |
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `50` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/easm/scopes

**Authorized scopes**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `easm:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/easm/api.py:140` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/easm/scopes

**Add a scope (pending until verified or attested)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `easm:admin` |
| Success status | 201 |
| Handler | `backend/veyrs/features/easm/api.py:148` |

**Request body** (`application/json`, required): `EasmScopeCreate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/easm/scopes/{scope_id}

**Remove a scope (its discovered inventory stays, unlinked)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `easm:delete` |
| Success status | 204 |
| Handler | `backend/veyrs/features/easm/api.py:189` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `scope_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/easm/scopes/{scope_id}

**One scope with agent coverage and its last run**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `easm:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/easm/api.py:166` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `scope_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/easm/scopes/{scope_id}

**Change a scope's options**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `easm:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/easm/api.py:171` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `scope_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `EasmScopeOptions`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/easm/scopes/{scope_id}/attest

**Attest ownership (administrator), with justification and expiry**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `easm:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/easm/api.py:218` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `scope_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `EasmAttestation`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/easm/scopes/{scope_id}/revoke

**Revoke a scope: nothing is probed again**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `easm:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/easm/api.py:238` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `scope_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/easm/scopes/{scope_id}/run

**Run discovery of an authorized scope now**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `easm:write` |
| Success status | 202 |
| Handler | `backend/veyrs/features/easm/api.py:250` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `scope_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `EasmRunRequest`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `202` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/easm/scopes/{scope_id}/verify

**Queue a DNS TXT verification lookup on an agent (domain scopes)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `easm:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/easm/api.py:201` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `scope_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/easm/services

**Exposed services**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `easm:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/easm/api.py:375` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `status` | query | string enum (nullable) | no | one of `open`, `closed`; default `"open"` |  |
| `admin` | query | boolean (nullable) | no |  |  |
| `exposed` | query | boolean (nullable) | no |  |  |
| `limit` | query | integer | no | ≥ 1; ≤ 5000; default `500` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/easm/settings

**EASM settings of this organization**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `easm:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/easm/api.py:433` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/easm/settings

**Change EASM settings**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `easm:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/easm/api.py:438` |

**Request body** (`application/json`, required): `EasmSettingsWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## Schemas

Request and response models used on this page.

#### `EasmAttestation`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `justification` | string | yes | min length 20; max length 4000 |  |
| `expires_at` | string (date-time) | yes |  |  |

#### `EasmLink`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `asset_id` | string (uuid) (nullable) | no |  |  |

#### `EasmPromote`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string (nullable) | no | max length 255 |  |
| `criticality` | string enum | no | one of `critical`, `high`, `medium`, `low`; default `"medium"` |  |

#### `EasmRunRequest`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `profile` | string enum (nullable) | no | one of `discover`, `services`, `cloud`, `full` |  |

#### `EasmScopeCreate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `description` | string (nullable) | no | max length 2000 |  |
| `enabled` | boolean (nullable) | no |  |  |
| `exclusions` | array of string (nullable) | no | max items 200 |  |
| `cloud_patterns` | array of string (nullable) | no | max items 50 |  |
| `allow_resolved_addresses` | boolean (nullable) | no |  |  |
| `schedule_seconds` | integer (nullable) | no | ≥ 0.0; ≤ 7776000.0 |  |
| `profile` | string enum (nullable) | no | one of `discover`, `services`, `cloud`, `full` |  |
| `qps` | number (nullable) | no | ≤ 50.0; > 0.0 |  |
| `concurrency` | integer (nullable) | no | ≥ 1.0; ≤ 32.0 |  |
| `max_hosts` | integer (nullable) | no | ≥ 1.0; ≤ 2000.0 |  |
| `ports_profile` | string enum (nullable) | no | one of `top`, `web`, `minimal` |  |
| `ports` | array of integer (nullable) | no | max items 64 |  |
| `http_paths` | string enum (nullable) | no | one of `light`, `admin` |  |
| `ct` | boolean (nullable) | no |  |  |
| `brute` | boolean (nullable) | no |  |  |
| `cloud` | boolean (nullable) | no |  |  |
| `agent_id` | string (uuid) (nullable) | no |  |  |
| `kind` | string enum | yes | one of `domain`, `cidr`, `asn` |  |
| `value` | string | yes | min length 1; max length 253 |  |
| `cidrs` | array of string | no | max items 50 |  |

#### `EasmScopeOptions`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `description` | string (nullable) | no | max length 2000 |  |
| `enabled` | boolean (nullable) | no |  |  |
| `exclusions` | array of string (nullable) | no | max items 200 |  |
| `cloud_patterns` | array of string (nullable) | no | max items 50 |  |
| `allow_resolved_addresses` | boolean (nullable) | no |  |  |
| `schedule_seconds` | integer (nullable) | no | ≥ 0.0; ≤ 7776000.0 |  |
| `profile` | string enum (nullable) | no | one of `discover`, `services`, `cloud`, `full` |  |
| `qps` | number (nullable) | no | ≤ 50.0; > 0.0 |  |
| `concurrency` | integer (nullable) | no | ≥ 1.0; ≤ 32.0 |  |
| `max_hosts` | integer (nullable) | no | ≥ 1.0; ≤ 2000.0 |  |
| `ports_profile` | string enum (nullable) | no | one of `top`, `web`, `minimal` |  |
| `ports` | array of integer (nullable) | no | max items 64 |  |
| `http_paths` | string enum (nullable) | no | one of `light`, `admin` |  |
| `ct` | boolean (nullable) | no |  |  |
| `brute` | boolean (nullable) | no |  |  |
| `cloud` | boolean (nullable) | no |  |  |
| `agent_id` | string (uuid) (nullable) | no |  |  |

#### `EasmSettingsWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `retention_days` | integer (nullable) | no | ≥ 7.0; ≤ 3650.0 |  |
| `expiry_thresholds` | array of integer (nullable) | no | max items 6 |  |
| `max_attestation_days` | integer (nullable) | no | ≥ 1.0; ≤ 730.0 |  |
| `alert_min_severity` | string enum (nullable) | no | one of `critical`, `high`, `medium`, `low` |  |
| `reachable_window_days` | integer (nullable) | no | ≥ 1.0; ≤ 365.0 |  |
| `exposure_points_confirmed` | number (nullable) | no | ≥ 0.0; ≤ 50.0 |  |
| `exposure_points_observed` | number (nullable) | no | ≥ 0.0; ≤ 50.0 |  |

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
