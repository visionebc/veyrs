---
title: API reference: cases
purpose: Every HTTP endpoint tagged `cases`, generated from the running application's routes.
scope: Method, path, authentication, permissions, parameters, request and response schemas. Behaviour is explained in the functional docs.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py, backend/veyrs/main.py, backend/veyrs/api/v1]
related: [api/reference/README.md, API.md]
---

# API reference: cases

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.


35 operations. Authentication classes are explained in the [reference index](README.md#authentication-classes).

| Method | Path | Summary | Auth | Permissions |
|---|---|---|---|---|
| `GET` | [`/api/v1/cases`](#get-apiv1cases) | Cases | Authenticated | `case:read` |
| `POST` | [`/api/v1/cases`](#post-apiv1cases) | Open a case | Authenticated | `case:write` |
| `GET` | [`/api/v1/cases/meta`](#get-apiv1casesmeta) | Enumerations for the console | Authenticated | `case:read` |
| `GET` | [`/api/v1/cases/settings`](#get-apiv1casessettings) | Case settings of this organization | Authenticated | `case:read` |
| `PUT` | [`/api/v1/cases/settings`](#put-apiv1casessettings) | Change case settings (grouping, SLA, review policy) | Authenticated | `case:admin` |
| `GET` | [`/api/v1/cases/summary`](#get-apiv1casessummary) | Case counts for the queue header | Authenticated | `case:read` |
| `GET` | [`/api/v1/cases/{case_id}`](#get-apiv1casescase_id) | One case | Authenticated | `case:read` |
| `PATCH` | [`/api/v1/cases/{case_id}`](#patch-apiv1casescase_id) | Edit a case | Authenticated | `case:write` |
| `POST` | [`/api/v1/cases/{case_id}/assign`](#post-apiv1casescase_idassign) | Assign the case | Authenticated | `case:write` |
| `POST` | [`/api/v1/cases/{case_id}/escalate`](#post-apiv1casescase_idescalate) | Escalate the case | Authenticated | `case:write` |
| `GET` | [`/api/v1/cases/{case_id}/evidence`](#get-apiv1casescase_idevidence) | Evidence files (metadata) | Authenticated | `case:read` |
| `POST` | [`/api/v1/cases/{case_id}/evidence`](#post-apiv1casescase_idevidence) | Upload an evidence file | Authenticated | `case:write` |
| `GET` | [`/api/v1/cases/{case_id}/evidence/{ev_id}`](#get-apiv1casescase_idevidenceev_id) | Evidence metadata and text preview | Authenticated | `case:read` |
| `GET` | [`/api/v1/cases/{case_id}/evidence/{ev_id}/download`](#get-apiv1casescase_idevidenceev_iddownload) | Download an evidence file (audited) | Authenticated | `case:read` |
| `POST` | [`/api/v1/cases/{case_id}/evidence/{ev_id}/withdraw`](#post-apiv1casescase_idevidenceev_idwithdraw) | Withdraw an evidence file (kept, marked) | Authenticated | `case:delete` |
| `POST` | [`/api/v1/cases/{case_id}/links`](#post-apiv1casescase_idlinks) | Link a record to the case | Authenticated | `case:write` |
| `DELETE` | [`/api/v1/cases/{case_id}/links/{link_id}`](#delete-apiv1casescase_idlinkslink_id) | Remove a link | Authenticated | `case:delete` |
| `POST` | [`/api/v1/cases/{case_id}/merge`](#post-apiv1casescase_idmerge) | Merge other cases into this one | Authenticated | `case:write` |
| `GET` | [`/api/v1/cases/{case_id}/notes`](#get-apiv1casescase_idnotes) | Notes (with their edit history) | Authenticated | `case:read` |
| `POST` | [`/api/v1/cases/{case_id}/notes`](#post-apiv1casescase_idnotes) | Add a note (or a new version of one) | Authenticated | `case:write` |
| `GET` | [`/api/v1/cases/{case_id}/observables`](#get-apiv1casescase_idobservables) | Observables | Authenticated | `case:read` |
| `POST` | [`/api/v1/cases/{case_id}/observables`](#post-apiv1casescase_idobservables) | Add an observable (looked up in the TIP) | Authenticated | `case:write` |
| `POST` | [`/api/v1/cases/{case_id}/observables/lookup`](#post-apiv1casescase_idobservableslookup) | Look every observable up in the TIP again | Authenticated | `case:write` |
| `DELETE` | [`/api/v1/cases/{case_id}/observables/{obs_id}`](#delete-apiv1casescase_idobservablesobs_id) | Remove an observable | Authenticated | `case:delete` |
| `PATCH` | [`/api/v1/cases/{case_id}/observables/{obs_id}`](#patch-apiv1casescase_idobservablesobs_id) | Edit an observable | Authenticated | `case:write` |
| `GET` | [`/api/v1/cases/{case_id}/related`](#get-apiv1casescase_idrelated) | Linked records | Authenticated | `case:read` |
| `GET` | [`/api/v1/cases/{case_id}/review`](#get-apiv1casescase_idreview) | Post-incident review | Authenticated | `case:read` |
| `PUT` | [`/api/v1/cases/{case_id}/review`](#put-apiv1casescase_idreview) | Write (or complete) the post-incident review | Authenticated | `case:write` |
| `POST` | [`/api/v1/cases/{case_id}/status`](#post-apiv1casescase_idstatus) | Change the status | Authenticated | `case:write` |
| `GET` | [`/api/v1/cases/{case_id}/tasks`](#get-apiv1casescase_idtasks) | Tasks | Authenticated | `case:read` |
| `POST` | [`/api/v1/cases/{case_id}/tasks`](#post-apiv1casescase_idtasks) | Add a task | Authenticated | `case:write` |
| `PATCH` | [`/api/v1/cases/{case_id}/tasks/{task_id}`](#patch-apiv1casescase_idtaskstask_id) | Update a task | Authenticated | `case:write` |
| `POST` | [`/api/v1/cases/{case_id}/ticket`](#post-apiv1casescase_idticket) | Open an incident ticket for the case | Authenticated | `case:write` |
| `GET` | [`/api/v1/cases/{case_id}/timeline`](#get-apiv1casescase_idtimeline) | Reconstructed timeline | Authenticated | `case:read` |
| `GET` | [`/api/v1/cases/{case_id}/vulnerabilities`](#get-apiv1casescase_idvulnerabilities) | Open findings on the involved assets | Authenticated | `case:read` |

## GET /api/v1/cases

**Cases**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cases/api.py:116` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `status` | query | string (nullable) | no |  | comma-separated; 'open' = all open |
| `severity` | query | string (nullable) | no |  |  |
| `assignee` | query | string (nullable) | no |  | me \| none \| id |
| `team_id` | query | string (uuid) (nullable) | no |  |  |
| `tag` | query | string (nullable) | no |  |  |
| `q` | query | string (nullable) | no | max length 200 |  |
| `overdue` | query | boolean | no | default `false` |  |
| `include_merged` | query | boolean | no | default `false` |  |
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `50` |  |
| `offset` | query | integer | no | ≥ 0; default `0` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/cases

**Open a case**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/cases/api.py:182` |

**Request body** (`application/json`, required): `CaseCreate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/cases/meta

**Enumerations for the console**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cases/api.py:226` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/cases/settings

**Case settings of this organization**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cases/api.py:202` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/cases/settings

**Change case settings (grouping, SLA, review policy)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cases/api.py:212` |

**Request body** (`application/json`, required): `CaseSettingsIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/cases/summary

**Case counts for the queue header**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cases/api.py:161` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/cases/{case_id}

**One case**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cases/api.py:234` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `case_id` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/cases/{case_id}

**Edit a case**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cases/api.py:257` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `case_id` | path | string | yes |  |  |

**Request body** (`application/json`, required): `CasePatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/cases/{case_id}/assign

**Assign the case**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cases/api.py:289` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `case_id` | path | string | yes |  |  |

**Request body** (`application/json`, required): `CaseAssign`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/cases/{case_id}/escalate

**Escalate the case**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cases/api.py:305` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `case_id` | path | string | yes |  |  |

**Request body** (`application/json`, required): `CaseEscalate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/cases/{case_id}/evidence

**Evidence files (metadata)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cases/api.py:619` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `case_id` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/cases/{case_id}/evidence

**Upload an evidence file**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/cases/api.py:627` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `case_id` | path | string | yes |  |  |

**Request body** (`multipart/form-data`, required): `Body_case_evidence_upload_api_v1_cases__case_id__evidence_post`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/cases/{case_id}/evidence/{ev_id}

**Evidence metadata and text preview**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cases/api.py:645` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `case_id` | path | string | yes |  |  |
| `ev_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/cases/{case_id}/evidence/{ev_id}/download

**Download an evidence file (audited)**

``raw``: the bytes as an attachment. ``base64``: JSON for the console, which builds the file in the browser (an API call carries the bearer token; a plain link could not).

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cases/api.py:655` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `case_id` | path | string | yes |  |  |
| `ev_id` | path | string (uuid) | yes |  |  |
| `format` | query | string enum | no | one of `raw`, `base64`; default `"raw"` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/cases/{case_id}/evidence/{ev_id}/withdraw

**Withdraw an evidence file (kept, marked)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:delete` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cases/api.py:685` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `case_id` | path | string | yes |  |  |
| `ev_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `CaseEvidenceWithdraw`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/cases/{case_id}/links

**Link a record to the case**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/cases/api.py:366` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `case_id` | path | string | yes |  |  |

**Request body** (`application/json`, required): `CaseLinkCreate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/cases/{case_id}/links/{link_id}

**Remove a link**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:delete` |
| Success status | 204 |
| Handler | `backend/veyrs/features/cases/api.py:381` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `case_id` | path | string | yes |  |  |
| `link_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/cases/{case_id}/merge

**Merge other cases into this one**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cases/api.py:320` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `case_id` | path | string | yes |  |  |

**Request body** (`application/json`, required): `CaseMerge`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/cases/{case_id}/notes

**Notes (with their edit history)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cases/api.py:485` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `case_id` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/cases/{case_id}/notes

**Add a note (or a new version of one)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/cases/api.py:498` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `case_id` | path | string | yes |  |  |

**Request body** (`application/json`, required): `CaseNoteCreate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/cases/{case_id}/observables

**Observables**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cases/api.py:541` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `case_id` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/cases/{case_id}/observables

**Add an observable (looked up in the TIP)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/cases/api.py:549` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `case_id` | path | string | yes |  |  |

**Request body** (`application/json`, required): `CaseObservableCreate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/cases/{case_id}/observables/lookup

**Look every observable up in the TIP again**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cases/api.py:596` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `case_id` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/cases/{case_id}/observables/{obs_id}

**Remove an observable**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:delete` |
| Success status | 204 |
| Handler | `backend/veyrs/features/cases/api.py:582` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `case_id` | path | string | yes |  |  |
| `obs_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/cases/{case_id}/observables/{obs_id}

**Edit an observable**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cases/api.py:566` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `case_id` | path | string | yes |  |  |
| `obs_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `CaseObservablePatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/cases/{case_id}/related

**Linked records**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cases/api.py:341` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `case_id` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/cases/{case_id}/review

**Post-incident review**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cases/api.py:726` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `case_id` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/cases/{case_id}/review

**Write (or complete) the post-incident review**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cases/api.py:732` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `case_id` | path | string | yes |  |  |

**Request body** (`application/json`, required): `CaseReviewWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/cases/{case_id}/status

**Change the status**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cases/api.py:273` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `case_id` | path | string | yes |  |  |

**Request body** (`application/json`, required): `CaseStatusChange`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/cases/{case_id}/tasks

**Tasks**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cases/api.py:436` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `case_id` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/cases/{case_id}/tasks

**Add a task**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/cases/api.py:443` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `case_id` | path | string | yes |  |  |

**Request body** (`application/json`, required): `CaseTaskCreate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/cases/{case_id}/tasks/{task_id}

**Update a task**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cases/api.py:459` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `case_id` | path | string | yes |  |  |
| `task_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `CaseTaskPatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/cases/{case_id}/ticket

**Open an incident ticket for the case**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/cases/api.py:393` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `case_id` | path | string | yes |  |  |

**Request body** (`application/json`, required): `CaseTicketCreate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/cases/{case_id}/timeline

**Reconstructed timeline**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cases/api.py:335` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `case_id` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/cases/{case_id}/vulnerabilities

**Open findings on the involved assets**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `case:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cases/api.py:346` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `case_id` | path | string | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## Schemas

Request and response models used on this page.

#### `Body_case_evidence_upload_api_v1_cases__case_id__evidence_post`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `file` | string | yes |  |  |
| `description` | string | no | default `""` |  |

#### `CaseAssign`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `assignee_id` | string (uuid) (nullable) | no |  |  |
| `to_me` | boolean | no | default `false` |  |

#### `CaseCreate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `title` | string | yes | min length 1; max length 500 |  |
| `description` | string | no | max length 50000; default `""` |  |
| `severity` | string enum | no | one of `informational`, `low`, `medium`, `high`, `critical`; default `"medium"` |  |
| `priority` | string enum (nullable) | no | one of `P1`, `P2`, `P3`, `P4` |  |
| `tlp` | string enum (nullable) | no | one of `TLP:CLEAR`, `TLP:GREEN`, `TLP:AMBER`, `TLP:AMBER+STRICT`, `TLP:RED` |  |
| `pap` | string enum (nullable) | no | one of `PAP:CLEAR`, `PAP:GREEN`, `PAP:AMBER`, `PAP:RED` |  |
| `tags` | array of string | no | max items 30 |  |
| `team_id` | string (uuid) (nullable) | no |  |  |
| `assignee_id` | string (uuid) (nullable) | no |  |  |
| `entities` | array of object | no | max items 100 |  |
| `alert_ids` | array of string (uuid) | no | max items 200 |  |

#### `CaseEscalate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `reason` | string | yes | min length 3; max length 2000 |  |
| `team_id` | string (uuid) (nullable) | no |  |  |

#### `CaseEvidenceWithdraw`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `reason` | string | yes | min length 3; max length 5000 |  |

#### `CaseLinkCreate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `kind` | string enum | yes | one of `alert`, `finding`, `asset`, `ticket`, `sentinel_incident`, `indicator`, `hunt`, `playbook_run`, `attack_path`, `service`, `case` |  |
| `ref_id` | string | yes | min length 1; max length 200 |  |
| `note` | string | no | max length 5000; default `""` |  |
| `label` | string (nullable) | no | max length 500 |  |

#### `CaseMerge`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `case_ids` | array of string (uuid) | yes | min items 1; max items 50 |  |

#### `CaseNoteCreate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `body` | string | yes | min length 1; max length 100000 |  |
| `supersedes_id` | string (uuid) (nullable) | no |  |  |

#### `CaseObservableCreate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `type` | string enum | yes | one of `ip`, `domain`, `url`, `fqdn`, `hash_md5`, `hash_sha1`, `hash_sha256`, `email`, `user`, `host`, `file`, `registry`, `process`, `user_agent`, `other` |  |
| `value` | string | yes | min length 1; max length 2000 |  |
| `description` | string | no | max length 5000; default `""` |  |
| `ioc` | boolean | no | default `false` |  |
| `sighted` | boolean | no | default `false` |  |
| `tlp` | string enum (nullable) | no | one of `TLP:CLEAR`, `TLP:GREEN`, `TLP:AMBER`, `TLP:AMBER+STRICT`, `TLP:RED` |  |
| `tags` | array of string | no | max items 20 |  |

#### `CaseObservablePatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `description` | string (nullable) | no | max length 5000 |  |
| `ioc` | boolean (nullable) | no |  |  |
| `sighted` | boolean (nullable) | no |  |  |
| `tlp` | string enum (nullable) | no | one of `TLP:CLEAR`, `TLP:GREEN`, `TLP:AMBER`, `TLP:AMBER+STRICT`, `TLP:RED` |  |
| `tags` | array of string (nullable) | no | max items 20 |  |

#### `CasePatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `title` | string (nullable) | no | min length 1; max length 500 |  |
| `description` | string (nullable) | no | max length 50000 |  |
| `severity` | string enum (nullable) | no | one of `informational`, `low`, `medium`, `high`, `critical` |  |
| `priority` | string enum (nullable) | no | one of `P1`, `P2`, `P3`, `P4` |  |
| `tlp` | string enum (nullable) | no | one of `TLP:CLEAR`, `TLP:GREEN`, `TLP:AMBER`, `TLP:AMBER+STRICT`, `TLP:RED` |  |
| `pap` | string enum (nullable) | no | one of `PAP:CLEAR`, `PAP:GREEN`, `PAP:AMBER`, `PAP:RED` |  |
| `tags` | array of string (nullable) | no | max items 30 |  |
| `team_id` | string (uuid) (nullable) | no |  |  |
| `owner_id` | string (uuid) (nullable) | no |  |  |

#### `CaseReviewWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `summary` | string (nullable) | no | max length 50000 |  |
| `root_cause` | string (nullable) | no | max length 50000 |  |
| `lessons_learned` | string (nullable) | no | max length 50000 |  |
| `went_well` | string (nullable) | no | max length 50000 |  |
| `went_wrong` | string (nullable) | no | max length 50000 |  |
| `actions` | array of object (nullable) | no | max items 50 |  |
| `complete` | boolean | no | default `false` |  |

#### `CaseSettingsIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `grouping` | object | no |  |  |
| `sla` | object | no |  |  |
| `require_review_for` | object | no |  |  |
| `notify_assignee` | object | no |  |  |
| `notify_team_on_escalation` | object | no |  |  |
| `default_team_id` | object | no |  |  |

#### `CaseStatusChange`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `status` | string enum | yes | one of `new`, `in_progress`, `on_hold`, `resolved`, `closed` |  |
| `resolution` | string enum (nullable) | no | one of `true_positive`, `benign_positive`, `false_positive`, `duplicate`, `other` |  |
| `note` | string | no | max length 5000; default `""` |  |

#### `CaseTaskCreate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `title` | string | yes | min length 1; max length 300 |  |
| `description` | string | no | max length 20000; default `""` |  |
| `assignee_id` | string (uuid) (nullable) | no |  |  |
| `due_at` | string (date-time) (nullable) | no |  |  |

#### `CaseTaskPatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `title` | string (nullable) | no | min length 1; max length 300 |  |
| `description` | string (nullable) | no | max length 20000 |  |
| `status` | string enum (nullable) | no | one of `todo`, `in_progress`, `done`, `cancelled` |  |
| `assignee_id` | string (uuid) (nullable) | no |  |  |
| `due_at` | string (date-time) (nullable) | no |  |  |

#### `CaseTicketCreate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `title` | string (nullable) | no | max length 500 |  |
| `priority` | string enum (nullable) | no | one of `critical`, `high`, `medium`, `low` |  |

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
