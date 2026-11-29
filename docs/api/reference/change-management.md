---
title: API reference: Change management
purpose: Every HTTP endpoint tagged `Change management`, generated from the running application's routes.
scope: Method, path, authentication, permissions, parameters, request and response schemas. Behaviour is explained in the functional docs.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py, backend/veyrs/main.py, backend/veyrs/api/v1]
related: [api/reference/README.md, API.md]
---

# API reference: Change management

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.


22 operations. Authentication classes are explained in the [reference index](README.md#authentication-classes).

| Method | Path | Summary | Auth | Permissions |
|---|---|---|---|---|
| `GET` | [`/api/v1/changes/calendar`](#get-apiv1changescalendar) | Scheduled changes and window occurrences in a period | Authenticated | `change:read` |
| `GET` | [`/api/v1/changes/next-window`](#get-apiv1changesnext-window) | The next approved change window covering these assets | Authenticated | `change:read` |
| `GET` | [`/api/v1/changes/policies`](#get-apiv1changespolicies) | Approval policy per change type | Authenticated | `change:read` |
| `PUT` | [`/api/v1/changes/policies/{change_type}`](#put-apiv1changespolicieschange_type) | Set the approval policy of a change type | Authenticated | `change:admin` |
| `GET` | [`/api/v1/changes/requests`](#get-apiv1changesrequests) | Change requests | Authenticated | `change:read` |
| `POST` | [`/api/v1/changes/requests`](#post-apiv1changesrequests) | Draft a change request | Authenticated | `change:write` |
| `GET` | [`/api/v1/changes/requests/{change_id}`](#get-apiv1changesrequestschange_id) | One change request with approvals and history | Authenticated | `change:read` |
| `PATCH` | [`/api/v1/changes/requests/{change_id}`](#patch-apiv1changesrequestschange_id) | Edit a change (scope only while draft) | Authenticated | `change:write` |
| `POST` | [`/api/v1/changes/requests/{change_id}/backout`](#post-apiv1changesrequestschange_idbackout) | Record a backout (failed change) | Authenticated | `change:write` |
| `POST` | [`/api/v1/changes/requests/{change_id}/cancel`](#post-apiv1changesrequestschange_idcancel) | Cancel a change | Authenticated | `change:delete` |
| `POST` | [`/api/v1/changes/requests/{change_id}/close`](#post-apiv1changesrequestschange_idclose) | Close the change | Authenticated | `change:write` |
| `POST` | [`/api/v1/changes/requests/{change_id}/complete`](#post-apiv1changesrequestschange_idcomplete) | Mark implemented | Authenticated | `change:write` |
| `POST` | [`/api/v1/changes/requests/{change_id}/decide`](#post-apiv1changesrequestschange_iddecide) | Approve or reject (listed approvers only) | Authenticated | `change:read` |
| `POST` | [`/api/v1/changes/requests/{change_id}/schedule`](#post-apiv1changesrequestschange_idschedule) | Schedule inside an approved change window | Authenticated | `change:write` |
| `POST` | [`/api/v1/changes/requests/{change_id}/start`](#post-apiv1changesrequestschange_idstart) | Start the implementation | Authenticated | `change:write` |
| `POST` | [`/api/v1/changes/requests/{change_id}/submit`](#post-apiv1changesrequestschange_idsubmit) | Submit for approval (CAB) | Authenticated | `change:write` |
| `POST` | [`/api/v1/changes/requests/{change_id}/verification`](#post-apiv1changesrequestschange_idverification) | Record the verification result | Authenticated | `change:write` |
| `POST` | [`/api/v1/changes/requests/{change_id}/verify-request`](#post-apiv1changesrequestschange_idverify-request) | Request the post-implementation verification (rescan per asset) | Authenticated | `change:write` |
| `GET` | [`/api/v1/changes/windows`](#get-apiv1changeswindows) | Change windows (the shared maintenance windows) | Authenticated | `change:read` |
| `POST` | [`/api/v1/changes/windows`](#post-apiv1changeswindows) | Add a change window | Authenticated | `change:admin` |
| `DELETE` | [`/api/v1/changes/windows/{window_id}`](#delete-apiv1changeswindowswindow_id) | Delete a change window | Authenticated | `change:admin` |
| `PATCH` | [`/api/v1/changes/windows/{window_id}`](#patch-apiv1changeswindowswindow_id) | Change a change window | Authenticated | `change:admin` |

## GET /api/v1/changes/calendar

**Scheduled changes and window occurrences in a period**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `change:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/changes/api.py:310` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `start` | query | string (date-time) (nullable) | no |  |  |
| `end` | query | string (date-time) (nullable) | no |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/changes/next-window

**The next approved change window covering these assets**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `change:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/changes/api.py:336` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `asset_id` | query | array of string (uuid) | no |  |  |
| `after` | query | string (date-time) (nullable) | no |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/changes/policies

**Approval policy per change type**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `change:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/changes/api.py:464` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/changes/policies/{change_type}

**Set the approval policy of a change type**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `change:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/changes/api.py:469` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `change_type` | path | string enum | yes | one of `standard`, `normal`, `emergency` |  |

**Request body** (`application/json`, required): `ChangePolicyWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/changes/requests

**Change requests**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `change:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/changes/api.py:131` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `state` | query | string (nullable) | no | max length 20 |  |
| `change_type` | query | string (nullable) | no | max length 20 |  |
| `q` | query | string (nullable) | no | max length 100 |  |
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `100` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/changes/requests

**Draft a change request**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `change:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/changes/api.py:149` |

**Request body** (`application/json`, required): `ChangeCreate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/changes/requests/{change_id}

**One change request with approvals and history**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `change:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/changes/api.py:162` |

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

## PATCH /api/v1/changes/requests/{change_id}

**Edit a change (scope only while draft)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `change:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/changes/api.py:167` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `change_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `ChangePatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/changes/requests/{change_id}/backout

**Record a backout (failed change)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `change:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/changes/api.py:184` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `change_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`): `ChangeOutcome` (nullable)

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/changes/requests/{change_id}/cancel

**Cancel a change**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `change:delete` |
| Success status | 200 |
| Handler | `backend/veyrs/features/changes/api.py:294` |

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

## POST /api/v1/changes/requests/{change_id}/close

**Close the change**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `change:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/changes/api.py:184` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `change_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`): `ChangeOutcome` (nullable)

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/changes/requests/{change_id}/complete

**Mark implemented**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `change:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/changes/api.py:184` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `change_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`): `ChangeOutcome` (nullable)

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/changes/requests/{change_id}/decide

**Approve or reject (listed approvers only)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `change:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/changes/api.py:246` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `change_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `ChangeDecision`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/changes/requests/{change_id}/schedule

**Schedule inside an approved change window**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `change:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/changes/api.py:263` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `change_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `ChangeSchedule`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/changes/requests/{change_id}/start

**Start the implementation**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `change:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/changes/api.py:184` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `change_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`): `ChangeOutcome` (nullable)

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/changes/requests/{change_id}/submit

**Submit for approval (CAB)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `change:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/changes/api.py:184` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `change_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`): `ChangeOutcome` (nullable)

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/changes/requests/{change_id}/verification

**Record the verification result**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `change:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/changes/api.py:279` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `change_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `ChangeVerificationResult`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/changes/requests/{change_id}/verify-request

**Request the post-implementation verification (rescan per asset)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `change:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/changes/api.py:184` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `change_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`): `ChangeOutcome` (nullable)

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/changes/windows

**Change windows (the shared maintenance windows)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `change:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/changes/api.py:389` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/changes/windows

**Add a change window**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `change:admin` |
| Success status | 201 |
| Handler | `backend/veyrs/features/changes/api.py:396` |

**Request body** (`application/json`, required): `ChangeWindowWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/changes/windows/{window_id}

**Delete a change window**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `change:admin` |
| Success status | 204 |
| Handler | `backend/veyrs/features/changes/api.py:429` |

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

## PATCH /api/v1/changes/windows/{window_id}

**Change a change window**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `change:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/changes/api.py:411` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `window_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `ChangeWindowPatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## Schemas

Request and response models used on this page.

#### `ChangeCreate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `title` | string | yes | min length 1; max length 300 |  |
| `description` | string (nullable) | no | max length 20000 |  |
| `change_type` | string enum | no | one of `standard`, `normal`, `emergency`; default `"normal"` |  |
| `implementation_plan` | string (nullable) | no | max length 20000 |  |
| `backout_plan` | string (nullable) | no | max length 20000 |  |
| `verification_plan` | `ChangeVerificationPlan` | no |  |  |
| `emergency_justification` | string (nullable) | no | max length 4000 |  |
| `asset_ids` | array of string (uuid) | no | max items 500 |  |
| `finding_ids` | array of string (uuid) | no | max items 500 |  |
| `ticket_ids` | array of string (uuid) | no | max items 100 |  |
| `script_ids` | array of string (uuid) | no | max items 100 |  |
| `risk_override` | string enum (nullable) | no | one of `critical`, `high`, `medium`, `low` |  |
| `impact_summary` | string (nullable) | no | max length 4000 |  |
| `users_affected` | string (nullable) | no | max length 1000 |  |

#### `ChangeDecision`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `decision` | string enum | yes | one of `approved`, `rejected` |  |
| `comment` | string (nullable) | no | max length 2000 |  |

#### `ChangeOutcome`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `note` | string (nullable) | no | max length 4000 |  |

#### `ChangePatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `title` | string (nullable) | no | min length 1; max length 300 |  |
| `description` | string (nullable) | no | max length 20000 |  |
| `change_type` | string enum (nullable) | no | one of `standard`, `normal`, `emergency` |  |
| `implementation_plan` | string (nullable) | no | max length 20000 |  |
| `backout_plan` | string (nullable) | no | max length 20000 |  |
| `verification_plan` | `ChangeVerificationPlan` (nullable) | no |  |  |
| `emergency_justification` | string (nullable) | no | max length 4000 |  |
| `asset_ids` | array of string (uuid) (nullable) | no | max items 500 |  |
| `finding_ids` | array of string (uuid) (nullable) | no | max items 500 |  |
| `ticket_ids` | array of string (uuid) (nullable) | no | max items 100 |  |
| `script_ids` | array of string (uuid) (nullable) | no | max items 100 |  |
| `risk_override` | string enum (nullable) | no | one of `critical`, `high`, `medium`, `low` |  |
| `review_notes` | string (nullable) | no | max length 20000 |  |

#### `ChangePolicyWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `approvers` | array of object | no | max items 20 |  |
| `min_approvals` | integer | no | ≥ 0.0; ≤ 10.0; default `1` |  |
| `auto_approve` | boolean | no | default `false` |  |
| `require_window` | boolean | no | default `true` |  |
| `require_approved_scripts` | boolean | no | default `true` |  |

#### `ChangeSchedule`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `start` | string (date-time) | yes |  |  |
| `end` | string (date-time) | yes |  |  |
| `outside_window_reason` | string (nullable) | no | max length 2000 |  |

#### `ChangeVerificationPlan`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `method` | string enum | no | one of `rescan`, `version_check`, `manual`; default `"rescan"` |  |
| `tool` | string (nullable) | no | max length 40; pattern ^[a-z0-9][a-z0-9_-]*$ |  |
| `notes` | string (nullable) | no | max length 2000 |  |

#### `ChangeVerificationResult`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `passed` | boolean | yes |  |  |
| `evidence` | object | no |  |  |

#### `ChangeWindowPatch`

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

#### `ChangeWindowWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string | yes | min length 1; max length 200 |  |
| `description` | string (nullable) | no | max length 4000 |  |
| `kind` | string enum | no | one of `one_off`, `weekly`; default `"weekly"` |  |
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
