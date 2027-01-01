---
title: API reference: Sentinel
purpose: Every HTTP endpoint tagged `Sentinel`, generated from the running application's routes.
scope: Method, path, authentication, permissions, parameters, request and response schemas. Behaviour is explained in the functional docs.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py, backend/veyrs/main.py, backend/veyrs/api/v1]
related: [api/reference/README.md, API.md]
---

# API reference: Sentinel

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.


37 operations. Authentication classes are explained in the [reference index](README.md#authentication-classes).

| Method | Path | Summary | Auth | Permissions |
|---|---|---|---|---|
| `GET` | [`/api/v1/sentinel/actions`](#get-apiv1sentinelactions) | Proposals and executions | Authenticated | `sentinel:read` |
| `GET` | [`/api/v1/sentinel/actions/{action_id}`](#get-apiv1sentinelactionsaction_id) | One action with its verification steps | Authenticated | `sentinel:read` |
| `POST` | [`/api/v1/sentinel/actions/{action_id}/approve`](#post-apiv1sentinelactionsaction_idapprove) | Approve a proposal (re-checks the 13 controls) | Authenticated | `sentinel:write` |
| `POST` | [`/api/v1/sentinel/actions/{action_id}/reject`](#post-apiv1sentinelactionsaction_idreject) | Reject a proposal | Authenticated | `sentinel:write` |
| `POST` | [`/api/v1/sentinel/actions/{action_id}/rollback`](#post-apiv1sentinelactionsaction_idrollback) | Ask the responder to roll back now | Authenticated | `sentinel:write` |
| `GET` | [`/api/v1/sentinel/catalog`](#get-apiv1sentinelcatalog) | Action catalog, the 13 controls, scoring weights, modes | Authenticated | `sentinel:read` |
| `GET` | [`/api/v1/sentinel/devices`](#get-apiv1sentineldevices) | Managed WAF devices and their capability check | Authenticated | `sentinel:read` |
| `POST` | [`/api/v1/sentinel/devices`](#post-apiv1sentineldevices) | Add a device | Authenticated | `sentinel:admin` |
| `DELETE` | [`/api/v1/sentinel/devices/{device_id}`](#delete-apiv1sentineldevicesdevice_id) | Remove a device | Authenticated | `sentinel:admin` |
| `PUT` | [`/api/v1/sentinel/devices/{device_id}`](#put-apiv1sentineldevicesdevice_id) | Change a device | Authenticated | `sentinel:admin` |
| `POST` | [`/api/v1/sentinel/devices/{device_id}/check`](#post-apiv1sentineldevicesdevice_idcheck) | Request a capability check by the responder | Authenticated | `sentinel:admin` |
| `GET` | [`/api/v1/sentinel/feed`](#get-apiv1sentinelfeed) | FortiGate external list status and preview | Authenticated | `sentinel:read` |
| `POST` | [`/api/v1/sentinel/feed/rotate`](#post-apiv1sentinelfeedrotate) | Rotate the feed token (shown once) | Authenticated | `sentinel:admin` |
| `GET` | [`/api/v1/sentinel/incidents`](#get-apiv1sentinelincidents) | Incidents, newest first | Authenticated | `sentinel:read` |
| `GET` | [`/api/v1/sentinel/incidents/{incident_id}`](#get-apiv1sentinelincidentsincident_id) | One incident with evidence, timeline, actions, audit | Authenticated | `sentinel:read` |
| `POST` | [`/api/v1/sentinel/incidents/{incident_id}/explain`](#post-apiv1sentinelincidentsincident_idexplain) | Ask the local model for an explanation | Authenticated | `sentinel:write` |
| `POST` | [`/api/v1/sentinel/incidents/{incident_id}/propose`](#post-apiv1sentinelincidentsincident_idpropose) | Propose a catalog action for an incident | Authenticated | `sentinel:write` |
| `POST` | [`/api/v1/sentinel/incidents/{incident_id}/rescore`](#post-apiv1sentinelincidentsincident_idrescore) | Re-correlate and re-score now | Authenticated | `sentinel:write` |
| `POST` | [`/api/v1/sentinel/incidents/{incident_id}/status`](#post-apiv1sentinelincidentsincident_idstatus) | Operator decision on an incident | Authenticated | `sentinel:write` |
| `GET` | [`/api/v1/sentinel/metric-queries`](#get-apiv1sentinelmetric-queries) | Metric queries per asset | Authenticated | `sentinel:read` |
| `POST` | [`/api/v1/sentinel/metric-queries`](#post-apiv1sentinelmetric-queries) | Add a metric query | Authenticated | `sentinel:admin` |
| `DELETE` | [`/api/v1/sentinel/metric-queries/{query_id}`](#delete-apiv1sentinelmetric-queriesquery_id) | Remove a metric query | Authenticated | `sentinel:admin` |
| `PUT` | [`/api/v1/sentinel/metric-queries/{query_id}`](#put-apiv1sentinelmetric-queriesquery_id) | Change a metric query | Authenticated | `sentinel:admin` |
| `PUT` | [`/api/v1/sentinel/metrics-token`](#put-apiv1sentinelmetrics-token) | Set or clear the metrics endpoint bearer token | Authenticated | `sentinel:admin` |
| `GET` | [`/api/v1/sentinel/metrics/health`](#get-apiv1sentinelmetricshealth) | Probe the tenant's metrics endpoint | Authenticated | `sentinel:read` |
| `POST` | [`/api/v1/sentinel/mode`](#post-apiv1sentinelmode) | Apply an operating mode (a preset over real settings) | Authenticated | `sentinel:admin` |
| `DELETE` | [`/api/v1/sentinel/peer`](#delete-apiv1sentinelpeer) | Remove the SATOM peer | Authenticated | `sentinel:admin` |
| `GET` | [`/api/v1/sentinel/peer`](#get-apiv1sentinelpeer) | SATOM peer and coordination record (no token) | Authenticated | `sentinel:read` |
| `PUT` | [`/api/v1/sentinel/peer`](#put-apiv1sentinelpeer) | Configure the SATOM peer | Authenticated | `sentinel:admin` |
| `POST` | [`/api/v1/sentinel/peer/redelegate`](#post-apiv1sentinelpeerredelegate) | Clear a revert (VEYRS may respond again once re-armed) | Authenticated | `sentinel:admin` |
| `POST` | [`/api/v1/sentinel/peer/revert`](#post-apiv1sentinelpeerrevert) | Manually return response to SATOM (disarms VEYRS) | Authenticated | `sentinel:admin` |
| `POST` | [`/api/v1/sentinel/peer/sync`](#post-apiv1sentinelpeersync) | Read the peer now (and request delegation while armed) | Authenticated | `sentinel:admin` |
| `PUT` | [`/api/v1/sentinel/policies/{action_type}`](#put-apiv1sentinelpoliciesaction_type) | Change one action's policy | Authenticated | `sentinel:admin` |
| `GET` | [`/api/v1/sentinel/settings`](#get-apiv1sentinelsettings) | Sentinel settings (no secret values) | Authenticated | `sentinel:read` |
| `PUT` | [`/api/v1/sentinel/settings`](#put-apiv1sentinelsettings) | Change Sentinel settings | Authenticated | `sentinel:admin` |
| `GET` | [`/api/v1/sentinel/status`](#get-apiv1sentinelstatus) | Sentinel posture, pipeline and responder health | Authenticated | `sentinel:read` |
| `POST` | [`/api/v1/sentinel/sweep`](#post-apiv1sentinelsweep) | Run the sweep now for this tenant | Authenticated | `sentinel:admin` |

## GET /api/v1/sentinel/actions

**Proposals and executions**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:361` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `status` | query | string (nullable) | no |  |  |
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `100` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/sentinel/actions/{action_id}

**One action with its verification steps**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:371` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `action_id` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/sentinel/actions/{action_id}/approve

**Approve a proposal (re-checks the 13 controls)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:385` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `action_id` | path | string | yes |  |  |

**Request body** (`application/json`, required): `SentinelDecisionIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/sentinel/actions/{action_id}/reject

**Reject a proposal**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:403` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `action_id` | path | string | yes |  |  |

**Request body** (`application/json`, required): `SentinelDecisionIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/sentinel/actions/{action_id}/rollback

**Ask the responder to roll back now**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:420` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `action_id` | path | string | yes |  |  |

**Request body** (`application/json`, required): `SentinelRollbackIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/sentinel/catalog

**Action catalog, the 13 controls, scoring weights, modes**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:434` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/sentinel/devices

**Managed WAF devices and their capability check**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:625` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/sentinel/devices

**Add a device**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:admin` |
| Success status | 201 |
| Handler | `backend/veyrs/features/sentinel/api.py:634` |

**Request body** (`application/json`, required): `SentinelDeviceIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/sentinel/devices/{device_id}

**Remove a device**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:admin` |
| Success status | 204 |
| Handler | `backend/veyrs/features/sentinel/api.py:663` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `device_id` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/sentinel/devices/{device_id}

**Change a device**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:647` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `device_id` | path | string | yes |  |  |

**Request body** (`application/json`, required): `SentinelDeviceIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/sentinel/devices/{device_id}/check

**Request a capability check by the responder**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:673` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `device_id` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/sentinel/feed

**FortiGate external list status and preview**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:855` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/sentinel/feed/rotate

**Rotate the feed token (shown once)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:870` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/sentinel/incidents

**Incidents, newest first**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:210` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `status` | query | string (nullable) | no |  |  |
| `min_score` | query | integer | no | default `0` |  |
| `q` | query | string (nullable) | no |  |  |
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `100` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/sentinel/incidents/{incident_id}

**One incident with evidence, timeline, actions, audit**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:236` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `incident_id` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/sentinel/incidents/{incident_id}/explain

**Ask the local model for an explanation**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:316` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `incident_id` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/sentinel/incidents/{incident_id}/propose

**Propose a catalog action for an incident**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:341` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `incident_id` | path | string | yes |  |  |

**Request body** (`application/json`, required): `SentinelProposeIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/sentinel/incidents/{incident_id}/rescore

**Re-correlate and re-score now**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:303` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `incident_id` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/sentinel/incidents/{incident_id}/status

**Operator decision on an incident**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:286` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `incident_id` | path | string | yes |  |  |

**Request body** (`application/json`, required): `SentinelIncidentStatusIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/sentinel/metric-queries

**Metric queries per asset**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:699` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/sentinel/metric-queries

**Add a metric query**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:admin` |
| Success status | 201 |
| Handler | `backend/veyrs/features/sentinel/api.py:714` |

**Request body** (`application/json`, required): `SentinelMetricQueryIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/sentinel/metric-queries/{query_id}

**Remove a metric query**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:admin` |
| Success status | 204 |
| Handler | `backend/veyrs/features/sentinel/api.py:742` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `query_id` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/sentinel/metric-queries/{query_id}

**Change a metric query**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:727` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `query_id` | path | string | yes |  |  |

**Request body** (`application/json`, required): `SentinelMetricQueryIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/sentinel/metrics-token

**Set or clear the metrics endpoint bearer token**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:584` |

**Request body** (`application/json`, required): `SentinelSecretIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/sentinel/metrics/health

**Probe the tenant's metrics endpoint**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:202` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/sentinel/mode

**Apply an operating mode (a preset over real settings)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:531` |

**Request body** (`application/json`, required): `SentinelModeIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/sentinel/peer

**Remove the SATOM peer**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:admin` |
| Success status | 204 |
| Handler | `backend/veyrs/features/sentinel/api.py:799` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/sentinel/peer

**SATOM peer and coordination record (no token)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:762` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/sentinel/peer

**Configure the SATOM peer**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:769` |

**Request body** (`application/json`, required): `SentinelPeerIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/sentinel/peer/redelegate

**Clear a revert (VEYRS may respond again once re-armed)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:841` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/sentinel/peer/revert

**Manually return response to SATOM (disarms VEYRS)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:827` |

**Request body** (`application/json`, required): `SentinelRevertIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/sentinel/peer/sync

**Read the peer now (and request delegation while armed)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:810` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/sentinel/policies/{action_type}

**Change one action's policy**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:561` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `action_type` | path | string | yes |  |  |

**Request body** (`application/json`, required): `SentinelPolicyIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/sentinel/settings

**Sentinel settings (no secret values)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:463` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/sentinel/settings

**Change Sentinel settings**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:500` |

**Request body** (`application/json`, required): `SentinelSettingsIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/sentinel/status

**Sentinel posture, pipeline and responder health**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:164` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/sentinel/sweep

**Run the sweep now for this tenant**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `sentinel:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/sentinel/api.py:933` |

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

#### `SentinelDecisionIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `note` | string | no | max length 2000; default `""` |  |

#### `SentinelDeviceIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string | yes | min length 1; max length 200 |  |
| `product` | string enum | no | one of `fortiweb`, `fortiadc`; default `"fortiweb"` |  |
| `observer_name` | string | yes | min length 1; max length 255 |  |
| `base_url` | string (nullable) | no | max length 500 |  |
| `verify_tls` | boolean | no | default `true` |  |
| `vdom` | string (nullable) | no | max length 64 |  |
| `asset_id` | string (nullable) | no |  |  |
| `credential_ref` | string (nullable) | no | max length 120; pattern ^[A-Za-z0-9_.:-]*$ |  |
| `enabled` | boolean | no | default `true` |  |
| `policies` | array of string | no | max items 50 |  |

#### `SentinelIncidentStatusIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `status` | string enum | yes | one of `open`, `verifying`, `mitigated`, `closed`, `false_positive` |  |
| `note` | string | no | max length 4000; default `""` |  |
| `fp_reason` | string | no | max length 60; default `""` |  |

#### `SentinelMetricQueryIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `asset_id` | string | yes |  |  |
| `kind` | string enum | yes | one of `proxmox`, `esxi`, `host`, `vm`, `backend`, `traffic` |  |
| `label` | string | yes | min length 1; max length 120 |  |
| `unit` | string | no | max length 20; default `""` |  |
| `query` | string | yes | min length 1; max length 4000 |  |
| `enabled` | boolean | no | default `true` |  |

#### `SentinelModeIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `mode` | string | yes |  |  |
| `acknowledge` | string (nullable) | no |  |  |

#### `SentinelPeerIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string | no | min length 1; max length 120; default `"SATOM"` |  |
| `url` | string | yes | min length 8; max length 500 |  |
| `token` | string (nullable) | no | max length 4000 |  |
| `verify_tls` | boolean | no | default `true` |  |
| `enabled` | boolean | no | default `true` |  |

#### `SentinelPolicyIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `level` | integer | yes | ≥ 0.0; ≤ 3.0 |  |
| `min_confidence` | integer | yes | ≥ 0.0; ≤ 100.0 |  |
| `ttl_minutes` | integer | yes | ≥ 0.0; ≤ 10080.0 |  |
| `max_ttl_minutes` | integer | yes | ≥ 1.0; ≤ 10080.0 |  |
| `max_per_hour` | integer | yes | ≥ 0.0; ≤ 100.0 |  |
| `enabled` | boolean | yes |  |  |

#### `SentinelProposeIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `action_type` | string | yes | max length 40 |  |
| `note` | string | no | max length 2000; default `""` |  |

#### `SentinelRevertIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `reason` | string | yes | min length 3; max length 2000 |  |

#### `SentinelRollbackIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `reason` | string | yes | min length 3; max length 2000 |  |

#### `SentinelSecretIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `token` | string (nullable) | no | max length 4000 |  |

#### `SentinelSettingsIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `values` | object | yes |  |  |
| `metrics_token` | string (nullable) | no | max length 4000 |  |

#### `ValidationError`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `loc` | array of string \| integer | yes |  |  |
| `msg` | string | yes |  |  |
| `type` | string | yes |  |  |
| `input` | object | no |  |  |
| `ctx` | object | no |  |  |
