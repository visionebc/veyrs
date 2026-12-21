---
title: API reference: XDR
purpose: Every HTTP endpoint tagged `XDR`, generated from the running application's routes.
scope: Method, path, authentication, permissions, parameters, request and response schemas. Behaviour is explained in the functional docs.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py, backend/veyrs/main.py, backend/veyrs/api/v1]
related: [api/reference/README.md, API.md]
---

# API reference: XDR

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.


16 operations. Authentication classes are explained in the [reference index](README.md#authentication-classes).

| Method | Path | Summary | Auth | Permissions |
|---|---|---|---|---|
| `GET` | [`/api/v1/xdr/chains`](#get-apiv1xdrchains) | Chains | Authenticated | `xdr:read` |
| `GET` | [`/api/v1/xdr/chains/{chain_id}`](#get-apiv1xdrchainschain_id) | Chain | Authenticated | `xdr:read` |
| `POST` | [`/api/v1/xdr/chains/{chain_id}/status`](#post-apiv1xdrchainschain_idstatus) | Chain Status | Authenticated | `xdr:write` |
| `GET` | [`/api/v1/xdr/connectors`](#get-apiv1xdrconnectors) | List Connectors | Authenticated | `xdr:read` |
| `POST` | [`/api/v1/xdr/connectors`](#post-apiv1xdrconnectors) | Create Connector | Authenticated | `xdr:admin` |
| `DELETE` | [`/api/v1/xdr/connectors/{connector_id}`](#delete-apiv1xdrconnectorsconnector_id) | Delete Connector | Authenticated | `xdr:delete` |
| `PATCH` | [`/api/v1/xdr/connectors/{connector_id}`](#patch-apiv1xdrconnectorsconnector_id) | Patch Connector | Authenticated | `xdr:admin` |
| `POST` | [`/api/v1/xdr/connectors/{connector_id}/pull`](#post-apiv1xdrconnectorsconnector_idpull) | Pull Now | Authenticated | `xdr:write` |
| `POST` | [`/api/v1/xdr/correlate`](#post-apiv1xdrcorrelate) | Run Correlation | Authenticated | `xdr:write` |
| `GET` | [`/api/v1/xdr/detections`](#get-apiv1xdrdetections) | Detections | Authenticated | `xdr:read` |
| `GET` | [`/api/v1/xdr/detections/{detection_id}`](#get-apiv1xdrdetectionsdetection_id) | Detection | Authenticated | `xdr:read` |
| `GET` | [`/api/v1/xdr/overview`](#get-apiv1xdroverview) | Overview | Authenticated | `xdr:read` |
| `GET` | [`/api/v1/xdr/settings`](#get-apiv1xdrsettings) | Get Settings | Authenticated | `xdr:read` |
| `PUT` | [`/api/v1/xdr/settings`](#put-apiv1xdrsettings) | Put Settings | Authenticated | `xdr:admin` |
| `GET` | [`/api/v1/xdr/signals`](#get-apiv1xdrsignals) | List Signals | Authenticated | `xdr:read` |
| `GET` | [`/api/v1/xdr/timeline/{entity_type}/{value}`](#get-apiv1xdrtimelineentity_typevalue) | Timeline | Authenticated | `xdr:read` |

## GET /api/v1/xdr/chains

**Chains**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `xdr:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/xdr/api.py:68` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `hours` | query | integer | no | ≥ 1; ≤ 2160; default `168` |  |
| `status` | query | string (nullable) | no | pattern ^(open\|closed)$ |  |
| `limit` | query | integer | no | ≥ 1; ≤ 200; default `50` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/xdr/chains/{chain_id}

**Chain**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `xdr:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/xdr/api.py:86` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `chain_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/xdr/chains/{chain_id}/status

**Chain Status**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `xdr:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/xdr/api.py:96` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `chain_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `XdrChainStatus`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/xdr/connectors

**List Connectors**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `xdr:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/xdr/api.py:224` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/xdr/connectors

**Create Connector**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `xdr:admin` |
| Success status | 201 |
| Handler | `backend/veyrs/features/xdr/api.py:234` |

**Request body** (`application/json`, required): `XdrConnectorIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/xdr/connectors/{connector_id}

**Delete Connector**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `xdr:delete` |
| Success status | 204 |
| Handler | `backend/veyrs/features/xdr/api.py:289` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `connector_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/xdr/connectors/{connector_id}

**Patch Connector**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `xdr:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/xdr/api.py:258` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `connector_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `XdrConnectorPatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/xdr/connectors/{connector_id}/pull

**Pull Now**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `xdr:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/xdr/api.py:299` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `connector_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/xdr/correlate

**Run Correlation**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `xdr:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/xdr/api.py:159` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/xdr/detections

**Detections**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `xdr:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/xdr/api.py:108` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `hours` | query | integer | no | ≥ 1; ≤ 2160; default `168` |  |
| `rule` | query | string (nullable) | no | max length 60 |  |
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `100` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/xdr/detections/{detection_id}

**Detection**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `xdr:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/xdr/api.py:123` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `detection_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/xdr/overview

**Overview**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `xdr:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/xdr/api.py:42` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `hours` | query | integer | no | ≥ 1; ≤ 720; default `24` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/xdr/settings

**Get Settings**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `xdr:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/xdr/api.py:177` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/xdr/settings

**Put Settings**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `xdr:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/xdr/api.py:183` |

**Request body** (`application/json`, required): `XdrSettingsIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/xdr/signals

**List Signals**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `xdr:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/xdr/api.py:131` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `hours` | query | integer | no | ≥ 1; ≤ 336; default `24` |  |
| `domain` | query | string (nullable) | no | max length 20 |  |
| `kind` | query | string (nullable) | no | max length 40 |  |
| `limit` | query | integer | no | ≥ 1; ≤ 1000; default `200` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/xdr/timeline/{entity_type}/{value}

**Timeline**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `xdr:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/xdr/api.py:148` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `entity_type` | path | string | yes |  |  |
| `value` | path | string | yes |  |  |
| `hours` | query | integer | no | ≥ 1; ≤ 336; default `24` |  |
| `events` | query | boolean | no | default `true` |  |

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

#### `ValidationError`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `loc` | array of string \| integer | yes |  |  |
| `msg` | string | yes |  |  |
| `type` | string | yes |  |  |
| `input` | object | no |  |  |
| `ctx` | object | no |  |  |

#### `XdrChainStatus`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `status` | string | yes | pattern ^(open\|closed)$ |  |
| `note` | string (nullable) | no | max length 2000 |  |

#### `XdrConnectorIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `kind` | string | yes |  |  |
| `name` | string | yes | min length 1; max length 120 |  |
| `enabled` | boolean | no | default `true` |  |
| `config` | object | no |  |  |
| `secret` | string (nullable) | no | max length 4000 |  |
| `poll_interval_minutes` | integer | no | ≥ 1.0; ≤ 1440.0; default `5` |  |

#### `XdrConnectorPatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string (nullable) | no | min length 1; max length 120 |  |
| `enabled` | boolean (nullable) | no |  |  |
| `config` | object (nullable) | no |  |  |
| `secret` | string (nullable) | no | max length 4000 |  |
| `poll_interval_minutes` | integer (nullable) | no | ≥ 1.0; ≤ 1440.0 |  |
| `reset_cursor` | boolean | no | default `false` |  |

#### `XdrSettingsIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `window_hours` | integer (nullable) | no |  |  |
| `min_domains` | integer (nullable) | no |  |  |
| `lateral_hosts` | integer (nullable) | no |  |  |
| `lateral_minutes` | integer (nullable) | no |  |  |
| `auth_failures` | integer (nullable) | no |  |  |
| `auth_minutes` | integer (nullable) | no |  |  |
