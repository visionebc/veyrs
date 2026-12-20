---
title: API reference: detection
purpose: Every HTTP endpoint tagged `detection`, generated from the running application's routes.
scope: Method, path, authentication, permissions, parameters, request and response schemas. Behaviour is explained in the functional docs.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py, backend/veyrs/main.py, backend/veyrs/api/v1]
related: [api/reference/README.md, API.md]
---

# API reference: detection

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.


43 operations. Authentication classes are explained in the [reference index](README.md#authentication-classes).

| Method | Path | Summary | Auth | Permissions |
|---|---|---|---|---|
| `GET` | [`/api/v1/detection/alerts`](#get-apiv1detectionalerts) | The alert queue | Authenticated | - |
| `POST` | [`/api/v1/detection/alerts/bulk`](#post-apiv1detectionalertsbulk) | Change the status of many alerts | Authenticated | - |
| `GET` | [`/api/v1/detection/alerts/summary`](#get-apiv1detectionalertssummary) | Alert counts for the queue header | Authenticated | - |
| `GET` | [`/api/v1/detection/alerts/{alert_id}`](#get-apiv1detectionalertsalert_id) | One alert with its history and context | Authenticated | - |
| `PATCH` | [`/api/v1/detection/alerts/{alert_id}`](#patch-apiv1detectionalertsalert_id) | Triage an alert (status, resolution, assignee) | Authenticated | - |
| `POST` | [`/api/v1/detection/alerts/{alert_id}/comments`](#post-apiv1detectionalertsalert_idcomments) | Comment on an alert | Authenticated | - |
| `GET` | [`/api/v1/detection/alerts/{alert_id}/events`](#get-apiv1detectionalertsalert_idevents) | The evidence events of an alert | Authenticated | - |
| `GET` | [`/api/v1/detection/attack/coverage`](#get-apiv1detectionattackcoverage) | ATT&CK coverage matrix (techniques x live rules) | Authenticated | `detection:read` |
| `GET` | [`/api/v1/detection/attack/techniques`](#get-apiv1detectionattacktechniques) | ATT&CK techniques (search) | Authenticated | `detection:read` |
| `GET` | [`/api/v1/detection/exceptions`](#get-apiv1detectionexceptions) | Rule exceptions | Authenticated | `detection:read` |
| `POST` | [`/api/v1/detection/exceptions`](#post-apiv1detectionexceptions) | Create an exception (with expiry and reason) | Authenticated | `detection:write` |
| `DELETE` | [`/api/v1/detection/exceptions/{xid}`](#delete-apiv1detectionexceptionsxid) | Delete an exception | Authenticated | `detection:write` |
| `PATCH` | [`/api/v1/detection/exceptions/{xid}`](#patch-apiv1detectionexceptionsxid) | Edit or renew an exception | Authenticated | `detection:write` |
| `GET` | [`/api/v1/detection/hits`](#get-apiv1detectionhits) | Recent rule hits | Authenticated | `detection:read` |
| `GET` | [`/api/v1/detection/meta`](#get-apiv1detectionmeta) | Enumerations for the console | Authenticated | `detection:read` |
| `GET` | [`/api/v1/detection/performance`](#get-apiv1detectionperformance) | Rule performance overview | Authenticated | `detection:read` |
| `GET` | [`/api/v1/detection/rules`](#get-apiv1detectionrules) | Detection rules | Authenticated | `detection:read` |
| `POST` | [`/api/v1/detection/rules`](#post-apiv1detectionrules) | Create a rule (draft, version 1) | Authenticated | `detection:write` |
| `POST` | [`/api/v1/detection/rules/starter`](#post-apiv1detectionrulesstarter) | Install the missing starter rules (deployed, disabled) | Authenticated | `detection:admin` |
| `DELETE` | [`/api/v1/detection/rules/{rule_id}`](#delete-apiv1detectionrulesrule_id) | Delete a rule that was never deployed | Authenticated | `detection:delete` |
| `GET` | [`/api/v1/detection/rules/{rule_id}`](#get-apiv1detectionrulesrule_id) | One rule | Authenticated | `detection:read` |
| `PATCH` | [`/api/v1/detection/rules/{rule_id}`](#patch-apiv1detectionrulesrule_id) | Edit a rule (a new immutable version) | Authenticated | `detection:write` |
| `GET` | [`/api/v1/detection/rules/{rule_id}/diff`](#get-apiv1detectionrulesrule_iddiff) | Diff two versions | Authenticated | `detection:read` |
| `POST` | [`/api/v1/detection/rules/{rule_id}/disable`](#post-apiv1detectionrulesrule_iddisable) | Switch a deployed rule off | Authenticated | `detection:write` |
| `POST` | [`/api/v1/detection/rules/{rule_id}/enable`](#post-apiv1detectionrulesrule_idenable) | Switch a deployed rule on | Authenticated | `detection:write` |
| `GET` | [`/api/v1/detection/rules/{rule_id}/history`](#get-apiv1detectionrulesrule_idhistory) | Lifecycle history | Authenticated | `detection:read` |
| `GET` | [`/api/v1/detection/rules/{rule_id}/hits`](#get-apiv1detectionrulesrule_idhits) | Recent hits of a rule | Authenticated | `detection:read` |
| `GET` | [`/api/v1/detection/rules/{rule_id}/runs`](#get-apiv1detectionrulesrule_idruns) | Scheduled runs (performance) of a rule | Authenticated | `detection:read` |
| `POST` | [`/api/v1/detection/rules/{rule_id}/test`](#post-apiv1detectionrulesrule_idtest) | Test a rule version (historical range or samples) | Authenticated | `detection:write` |
| `GET` | [`/api/v1/detection/rules/{rule_id}/tests`](#get-apiv1detectionrulesrule_idtests) | Test runs of a rule | Authenticated | `detection:read` |
| `POST` | [`/api/v1/detection/rules/{rule_id}/transition`](#post-apiv1detectionrulesrule_idtransition) | Lifecycle action | Authenticated | `detection:write` |
| `GET` | [`/api/v1/detection/rules/{rule_id}/versions`](#get-apiv1detectionrulesrule_idversions) | Versions of a rule | Authenticated | `detection:read` |
| `GET` | [`/api/v1/detection/rules/{rule_id}/versions/{vnum}`](#get-apiv1detectionrulesrule_idversionsvnum) | One immutable version | Authenticated | `detection:read` |
| `GET` | [`/api/v1/detection/settings`](#get-apiv1detectionsettings) | Detection settings of this organization | Authenticated | `detection:read` |
| `PUT` | [`/api/v1/detection/settings`](#put-apiv1detectionsettings) | Change detection settings | Authenticated | `detection:admin` |
| `POST` | [`/api/v1/detection/sigma/compile`](#post-apiv1detectionsigmacompile) | Compile Sigma YAML (preview, nothing saved) | Authenticated | `detection:read` |
| `POST` | [`/api/v1/detection/sigma/import`](#post-apiv1detectionsigmaimport) | Import Sigma rules as drafts | Authenticated | `detection:write` |
| `GET` | [`/api/v1/detection/sigma/logsources`](#get-apiv1detectionsigmalogsources) | Supported Sigma logsources and field mappings | Authenticated | `detection:read` |
| `GET` | [`/api/v1/detection/suppressions`](#get-apiv1detectionsuppressions) | Alert suppressions | Authenticated | `detection:read` |
| `POST` | [`/api/v1/detection/suppressions`](#post-apiv1detectionsuppressions) | Create a suppression | Authenticated | `detection:write` |
| `DELETE` | [`/api/v1/detection/suppressions/{sid}`](#delete-apiv1detectionsuppressionssid) | Delete a suppression | Authenticated | `detection:write` |
| `PATCH` | [`/api/v1/detection/suppressions/{sid}`](#patch-apiv1detectionsuppressionssid) | Edit a suppression | Authenticated | `detection:write` |
| `POST` | [`/api/v1/detection/test`](#post-apiv1detectiontest) | Test an unsaved rule definition | Authenticated | `detection:write` |

## GET /api/v1/detection/alerts

**The alert queue**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:129` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `status` | query | string (nullable) | no |  | comma-separated; 'open' = all open |
| `severity` | query | string (nullable) | no |  | comma-separated |
| `rule_id` | query | string (uuid) (nullable) | no |  |  |
| `source_kind` | query | string (nullable) | no |  |  |
| `q` | query | string (nullable) | no | max length 200 |  |
| `entity` | query | string (nullable) | no | max length 400 | entity value |
| `assignee` | query | string (nullable) | no |  | me \| none \| <user id> |
| `case` | query | string enum (nullable) | no | one of `linked`, `unlinked` |  |
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `50` |  |
| `offset` | query | integer | no | ≥ 0; default `0` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## POST /api/v1/detection/alerts/bulk

**Change the status of many alerts**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:293` |

**Request body** (`application/json`, required): `DetAlertBulk`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## GET /api/v1/detection/alerts/summary

**Alert counts for the queue header**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:175` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## GET /api/v1/detection/alerts/{alert_id}

**One alert with its history and context**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:194` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `alert_id` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## PATCH /api/v1/detection/alerts/{alert_id}

**Triage an alert (status, resolution, assignee)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:248` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `alert_id` | path | string | yes |  |  |

**Request body** (`application/json`, required): `DetAlertPatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## POST /api/v1/detection/alerts/{alert_id}/comments

**Comment on an alert**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | none beyond authentication |
| Success status | 201 |
| Handler | `backend/veyrs/features/detection/api.py:281` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `alert_id` | path | string | yes |  |  |

**Request body** (`application/json`, required): `DetAlertComment`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## GET /api/v1/detection/alerts/{alert_id}/events

**The evidence events of an alert**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:218` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `alert_id` | path | string | yes |  |  |
| `limit` | query | integer | no | ≥ 1; ≤ 50; default `20` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## GET /api/v1/detection/attack/coverage

**ATT&CK coverage matrix (techniques x live rules)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:996` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `include_disabled` | query | boolean | no | default `false` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/detection/attack/techniques

**ATT&CK techniques (search)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:988` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `q` | query | string (nullable) | no | max length 100 |  |
| `limit` | query | integer | no | ≥ 1; ≤ 1000; default `50` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/detection/exceptions

**Rule exceptions**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:910` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `rule_id` | query | string (uuid) (nullable) | no |  |  |
| `include_expired` | query | boolean | no | default `false` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/detection/exceptions

**Create an exception (with expiry and reason)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/detection/api.py:922` |

**Request body** (`application/json`, required): `DetExceptionWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/detection/exceptions/{xid}

**Delete an exception**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:write` |
| Success status | 204 |
| Handler | `backend/veyrs/features/detection/api.py:974` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `xid` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/detection/exceptions/{xid}

**Edit or renew an exception**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:948` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `xid` | path | string | yes |  |  |

**Request body** (`application/json`, required): `DetExceptionPatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/detection/hits

**Recent rule hits**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:766` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `rule_id` | query | string (uuid) (nullable) | no |  |  |
| `suppressed` | query | boolean (nullable) | no |  |  |
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `100` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/detection/meta

**Enumerations for the console**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:1028` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/detection/performance

**Rule performance overview**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:725` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `hours` | query | integer | no | ≥ 1; ≤ 336; default `24` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/detection/rules

**Detection rules**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:379` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `status` | query | string (nullable) | no |  | comma-separated statuses |
| `rule_type` | query | string (nullable) | no |  |  |
| `enabled` | query | boolean (nullable) | no |  |  |
| `technique` | query | string (nullable) | no | max length 20 |  |
| `q` | query | string (nullable) | no | max length 200 |  |
| `limit` | query | integer | no | ≥ 1; ≤ 1000; default `200` |  |
| `offset` | query | integer | no | ≥ 0; default `0` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/detection/rules

**Create a rule (draft, version 1)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/detection/api.py:405` |

**Request body** (`application/json`, required): `DetRuleWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/detection/rules/starter

**Install the missing starter rules (deployed, disabled)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:630` |

**Request body** (`application/json`, required): `DetStarterInstall`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/detection/rules/{rule_id}

**Delete a rule that was never deployed**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:delete` |
| Success status | 204 |
| Handler | `backend/veyrs/features/detection/api.py:448` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `rule_id` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/detection/rules/{rule_id}

**One rule**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:422` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `rule_id` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/detection/rules/{rule_id}

**Edit a rule (a new immutable version)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:427` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `rule_id` | path | string | yes |  |  |

**Request body** (`application/json`, required): `DetRuleWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/detection/rules/{rule_id}/diff

**Diff two versions**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:521` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `rule_id` | path | string | yes |  |  |
| `a` | query | integer | yes | ≥ 1 |  |
| `b` | query | integer | yes | ≥ 1 |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/detection/rules/{rule_id}/disable

**Switch a deployed rule off**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:483` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `rule_id` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/detection/rules/{rule_id}/enable

**Switch a deployed rule on**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:478` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `rule_id` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/detection/rules/{rule_id}/history

**Lifecycle history**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:531` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `rule_id` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/detection/rules/{rule_id}/hits

**Recent hits of a rule**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:621` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `rule_id` | path | string | yes |  |  |
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `50` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/detection/rules/{rule_id}/runs

**Scheduled runs (performance) of a rule**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:612` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `rule_id` | path | string | yes |  |  |
| `limit` | query | integer | no | ≥ 1; ≤ 1000; default `100` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/detection/rules/{rule_id}/test

**Test a rule version (historical range or samples)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:563` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `rule_id` | path | string | yes |  |  |

**Request body** (`application/json`, required): `DetRuleTest`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/detection/rules/{rule_id}/tests

**Test runs of a rule**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:595` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `rule_id` | path | string | yes |  |  |
| `limit` | query | integer | no | ≥ 1; ≤ 100; default `20` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/detection/rules/{rule_id}/transition

**Lifecycle action**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:461` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `rule_id` | path | string | yes |  |  |

**Request body** (`application/json`, required): `DetRuleTransition`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/detection/rules/{rule_id}/versions

**Versions of a rule**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:500` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `rule_id` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/detection/rules/{rule_id}/versions/{vnum}

**One immutable version**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:511` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `rule_id` | path | string | yes |  |  |
| `vnum` | path | integer | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/detection/settings

**Detection settings of this organization**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:1004` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/detection/settings

**Change detection settings**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:1014` |

**Request body** (`application/json`, required): `DetectionSettingsIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/detection/sigma/compile

**Compile Sigma YAML (preview, nothing saved)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:643` |

**Request body** (`application/json`, required): `DetSigmaText`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/detection/sigma/import

**Import Sigma rules as drafts**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/detection/api.py:652` |

**Request body** (`application/json`, required): `DetSigmaImport`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/detection/sigma/logsources

**Supported Sigma logsources and field mappings**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:715` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/detection/suppressions

**Alert suppressions**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:844` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/detection/suppressions

**Create a suppression**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/detection/api.py:851` |

**Request body** (`application/json`, required): `DetSuppressionWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/detection/suppressions/{sid}

**Delete a suppression**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:write` |
| Success status | 204 |
| Handler | `backend/veyrs/features/detection/api.py:899` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `sid` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/detection/suppressions/{sid}

**Edit a suppression**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:873` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `sid` | path | string | yes |  |  |

**Request body** (`application/json`, required): `DetSuppressionPatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/detection/test

**Test an unsaved rule definition**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `detection:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/detection/api.py:578` |

**Request body** (`application/json`, required): `DetAdhocTest`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## Schemas

Request and response models used on this page.

#### `DetAdhocTest`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `mode` | string enum | yes | one of `historical`, `samples` |  |
| `earliest` | string (nullable) | no | max length 64 |  |
| `latest` | string (nullable) | no | max length 64 |  |
| `samples` | array of any (nullable) | no | max items 5000 |  |
| `kind` | string | no | max length 30; default `"auto"` |  |
| `version` | integer (nullable) | no |  |  |
| `rule` | `DetRuleWrite` | yes |  |  |

#### `DetAlertBulk`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `ids` | array of string (uuid) | yes | min items 1; max items 500 |  |
| `status` | string enum | yes | one of `new`, `acknowledged`, `investigating`, `escalated`, `resolved`, `closed` |  |
| `resolution` | string enum (nullable) | no | one of `true_positive`, `benign_positive`, `false_positive`, `duplicate`, `not_applicable` |  |
| `note` | string | no | max length 5000; default `""` |  |

#### `DetAlertComment`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `note` | string | yes | min length 1; max length 20000 |  |

#### `DetAlertPatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `status` | string enum (nullable) | no | one of `new`, `acknowledged`, `investigating`, `escalated`, `resolved`, `closed` |  |
| `resolution` | string enum (nullable) | no | one of `true_positive`, `benign_positive`, `false_positive`, `duplicate`, `not_applicable` |  |
| `note` | string (nullable) | no | max length 20000 |  |
| `assignee_id` | string (uuid) (nullable) | no |  |  |
| `unassign` | boolean | no | default `false` |  |
| `assign_to_me` | boolean | no | default `false` |  |

#### `DetExceptionPatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `conditions` | array of object (nullable) | no | min items 1; max items 20 |  |
| `reason` | string (nullable) | no | min length 3; max length 5000 |  |
| `expires_at` | string (date-time) (nullable) | no |  |  |

#### `DetExceptionWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `rule_id` | string (uuid) (nullable) | no |  |  |
| `conditions` | array of object | yes | min items 1; max items 20 |  |
| `reason` | string | yes | min length 3; max length 5000 |  |
| `expires_at` | string (date-time) | yes |  |  |

#### `DetRuleTest`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `mode` | string enum | yes | one of `historical`, `samples` |  |
| `earliest` | string (nullable) | no | max length 64 |  |
| `latest` | string (nullable) | no | max length 64 |  |
| `samples` | array of any (nullable) | no | max items 5000 |  |
| `kind` | string | no | max length 30; default `"auto"` |  |
| `version` | integer (nullable) | no |  |  |

#### `DetRuleTransition`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `action` | string enum | yes | one of `submit_test`, `submit_review`, `approve`, `reject`, `deploy`, `monitor`, `tune`, `cancel_tuning`, `retire`, `revive` |  |
| `note` | string | no | max length 5000; default `""` |  |
| `enable` | boolean | no | default `true` |  |

#### `DetRuleWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `key` | string (nullable) | no | max length 119 |  |
| `name` | string (nullable) | no | max length 300 |  |
| `description` | string (nullable) | no | max length 20000 |  |
| `rule_type` | string enum (nullable) | no | one of `vql`, `sigma`, `statistical`, `sequence`, `correlation` |  |
| `severity` | string enum (nullable) | no | one of `informational`, `low`, `medium`, `high`, `critical` |  |
| `risk_score` | number (nullable) | no | ≥ 1.0; ≤ 1000.0 |  |
| `rba_only` | boolean (nullable) | no |  |  |
| `technique_ids` | array of string (nullable) | no | max items 32 |  |
| `tactics` | array of string (nullable) | no |  |  |
| `tags` | array of string (nullable) | no |  |  |
| `logic_notes` | string (nullable) | no | max length 20000 |  |
| `data_dependencies` | array of string (nullable) | no |  |  |
| `false_positive_notes` | string (nullable) | no | max length 20000 |  |
| `references` | array of string (nullable) | no |  |  |
| `definition` | object (nullable) | no |  |  |
| `entity_mapping` | array of object (nullable) | no |  |  |
| `interval_seconds` | integer (nullable) | no |  |  |
| `lookback_seconds` | integer (nullable) | no |  |  |
| `lag_seconds` | integer (nullable) | no |  |  |
| `dedupe_window_seconds` | integer (nullable) | no |  |  |
| `title_template` | string (nullable) | no | max length 300 |  |
| `change_note` | string | no | max length 5000; default `""` |  |

#### `DetSigmaImport`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `yaml` | string | yes | min length 1; max length 262144 |  |
| `entity_mapping` | array of object (nullable) | no |  |  |
| `interval_seconds` | integer (nullable) | no |  |  |

#### `DetSigmaText`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `yaml` | string | yes | min length 1; max length 262144 |  |

#### `DetStarterInstall`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `force` | boolean | no | default `false` |  |

#### `DetSuppressionPatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string (nullable) | no | min length 1; max length 200 |  |
| `conditions` | array of object (nullable) | no | min items 1; max items 20 |  |
| `starts_at` | string (date-time) (nullable) | no |  |  |
| `ends_at` | string (date-time) (nullable) | no |  |  |
| `reason` | string (nullable) | no | min length 3; max length 5000 |  |
| `enabled` | boolean (nullable) | no |  |  |

#### `DetSuppressionWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string | yes | min length 1; max length 200 |  |
| `rule_id` | string (uuid) (nullable) | no |  |  |
| `conditions` | array of object | yes | min items 1; max items 20 |  |
| `starts_at` | string (date-time) (nullable) | no |  |  |
| `ends_at` | string (date-time) (nullable) | no |  |  |
| `reason` | string | yes | min length 3; max length 5000 |  |
| `enabled` | boolean | no | default `true` |  |

#### `DetectionSettingsIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `dedupe_window_seconds` | object | no |  |  |
| `max_scan_rows` | object | no |  |  |
| `max_hits_per_run` | object | no |  |  |
| `auto_disable_timeouts` | object | no |  |  |
| `auto_disable_errors` | object | no |  |  |
| `late_window_seconds` | object | no |  |  |
| `max_catchup_seconds` | object | no |  |  |
| `rba_notables` | object | no |  |  |
| `notable_severity` | object | no |  |  |
| `run_retention_days` | object | no |  |  |
| `hit_retention_days` | object | no |  |  |
| `test_retention_days` | object | no |  |  |
| `starter_rules` | object | no |  |  |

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
