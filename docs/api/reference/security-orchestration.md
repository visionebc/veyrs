---
title: API reference: Security orchestration
purpose: Every HTTP endpoint tagged `Security orchestration`, generated from the running application's routes.
scope: Method, path, authentication, permissions, parameters, request and response schemas. Behaviour is explained in the functional docs.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py, backend/veyrs/main.py, backend/veyrs/api/v1]
related: [api/reference/README.md, API.md]
---

# API reference: Security orchestration

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.


30 operations. Authentication classes are explained in the [reference index](README.md#authentication-classes).

| Method | Path | Summary | Auth | Permissions |
|---|---|---|---|---|
| `GET` | [`/api/v1/soar/approvals`](#get-apiv1soarapprovals) | Approvals (pending first) | Authenticated | - |
| `POST` | [`/api/v1/soar/approvals/{approval_id}/decide`](#post-apiv1soarapprovalsapproval_iddecide) | Approve or reject (approver role required) | Authenticated | - |
| `GET` | [`/api/v1/soar/catalogue`](#get-apiv1soarcatalogue) | Step types, classes, events and expression functions | Authenticated | `soar:read` |
| `POST` | [`/api/v1/soar/expression/test`](#post-apiv1soarexpressiontest) | Evaluate an expression against sample data (no side effects) | Authenticated | `soar:read` |
| `POST` | [`/api/v1/soar/inbound/{organization_slug}/{webhook_slug}`](#post-apiv1soarinboundorganization_slugwebhook_slug) | Signed inbound webhook: triggers playbooks listening to it | Signed webhook | - |
| `POST` | [`/api/v1/soar/kill-switch`](#post-apiv1soarkill-switch) | Stop (or allow again) every playbook run of this organization | Authenticated | `soar:admin` |
| `GET` | [`/api/v1/soar/playbooks`](#get-apiv1soarplaybooks) | Playbooks | Authenticated | `soar:read` |
| `POST` | [`/api/v1/soar/playbooks`](#post-apiv1soarplaybooks) | Create a playbook (draft) | Authenticated | `soar:write` |
| `DELETE` | [`/api/v1/soar/playbooks/{playbook_id}`](#delete-apiv1soarplaybooksplaybook_id) | Delete a playbook, its versions and its run history | Authenticated | `soar:delete` |
| `GET` | [`/api/v1/soar/playbooks/{playbook_id}`](#get-apiv1soarplaybooksplaybook_id) | A playbook with its draft and versions | Authenticated | `soar:read` |
| `PATCH` | [`/api/v1/soar/playbooks/{playbook_id}`](#patch-apiv1soarplaybooksplaybook_id) | Rename, describe, tag, switch on or off | Authenticated | `soar:write` |
| `GET` | [`/api/v1/soar/playbooks/{playbook_id}/diff`](#get-apiv1soarplaybooksplaybook_iddiff) | Diff two versions, or a version and the draft | Authenticated | `soar:read` |
| `PUT` | [`/api/v1/soar/playbooks/{playbook_id}/draft`](#put-apiv1soarplaybooksplaybook_iddraft) | Save the draft definition (validated, not published) | Authenticated | `soar:write` |
| `POST` | [`/api/v1/soar/playbooks/{playbook_id}/publish`](#post-apiv1soarplaybooksplaybook_idpublish) | Publish the draft as a new immutable version | Authenticated | `soar:write` |
| `POST` | [`/api/v1/soar/playbooks/{playbook_id}/revert`](#post-apiv1soarplaybooksplaybook_idrevert) | Copy a published version into the draft | Authenticated | `soar:write` |
| `POST` | [`/api/v1/soar/playbooks/{playbook_id}/run`](#post-apiv1soarplaybooksplaybook_idrun) | Start a run by hand (queued; the worker executes it) | Authenticated | `soar:write` |
| `POST` | [`/api/v1/soar/playbooks/{playbook_id}/validate`](#post-apiv1soarplaybooksplaybook_idvalidate) | Validate the draft (or a supplied definition) | Authenticated | `soar:read` |
| `GET` | [`/api/v1/soar/playbooks/{playbook_id}/versions`](#get-apiv1soarplaybooksplaybook_idversions) | Published versions | Authenticated | `soar:read` |
| `GET` | [`/api/v1/soar/playbooks/{playbook_id}/versions/{number}`](#get-apiv1soarplaybooksplaybook_idversionsnumber) | One published version | Authenticated | `soar:read` |
| `GET` | [`/api/v1/soar/runs`](#get-apiv1soarruns) | Run history | Authenticated | `soar:read` |
| `GET` | [`/api/v1/soar/runs/{run_id}`](#get-apiv1soarrunsrun_id) | One run with its step runs, approvals, compensations and evidence | Authenticated | `soar:read` |
| `POST` | [`/api/v1/soar/runs/{run_id}/cancel`](#post-apiv1soarrunsrun_idcancel) | Cancel an active run | Authenticated | `soar:write` |
| `POST` | [`/api/v1/soar/runs/{run_id}/compensate`](#post-apiv1soarrunsrun_idcompensate) | Undo the internal changes a finished run made | Authenticated | `soar:admin` |
| `GET` | [`/api/v1/soar/settings`](#get-apiv1soarsettings) | SOAR settings of this organization | Authenticated | `soar:read` |
| `PUT` | [`/api/v1/soar/settings`](#put-apiv1soarsettings) | Change limits and allow-lists | Authenticated | `soar:admin` |
| `POST` | [`/api/v1/soar/starters`](#post-apiv1soarstarters) | Create the starter playbooks this organization does not have (published, off) | Authenticated | `soar:admin` |
| `GET` | [`/api/v1/soar/webhooks`](#get-apiv1soarwebhooks) | Signed inbound webhooks | Authenticated | `soar:read` |
| `POST` | [`/api/v1/soar/webhooks`](#post-apiv1soarwebhooks) | Create a webhook (the secret is shown once) | Authenticated | `soar:admin` |
| `DELETE` | [`/api/v1/soar/webhooks/{webhook_id}`](#delete-apiv1soarwebhookswebhook_id) | Delete a webhook | Authenticated | `soar:admin` |
| `POST` | [`/api/v1/soar/webhooks/{webhook_id}/rotate`](#post-apiv1soarwebhookswebhook_idrotate) | Replace the webhook secret (shown once) | Authenticated | `soar:admin` |

## GET /api/v1/soar/approvals

**Approvals (pending first)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/features/soar/api.py:442` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `state` | query | string (nullable) | no | max length 20; default `"pending"` |  |
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `100` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## POST /api/v1/soar/approvals/{approval_id}/decide

**Approve or reject (approver role required)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/features/soar/api.py:459` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `approval_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `SoarDecision`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## GET /api/v1/soar/catalogue

**Step types, classes, events and expression functions**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `soar:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/soar/api.py:86` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/soar/expression/test

**Evaluate an expression against sample data (no side effects)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `soar:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/soar/api.py:99` |

**Request body** (`application/json`, required): `SoarExpressionTest`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/soar/inbound/{organization_slug}/{webhook_slug}

**Signed inbound webhook: triggers playbooks listening to it**

The tenant comes from the path, never from the body. Every refusal before the signature verifies is the same 401, so nobody can guess organization or webhook names; the real reason goes to the log. A replayed delivery proved its sender and is told so (401). The size limit is checked before the lookup, so its 413 says nothing about the name.

| | |
|---|---|
| Authentication | Signed webhook |
| Permissions | - |
| Success status | 202 |
| Handler | `backend/veyrs/features/soar/api.py:606` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `organization_slug` | path | string | yes |  |  |
| `webhook_slug` | path | string | yes |  |  |
| `X-VEYRS-Signature` | header | string (nullable) | no |  |  |
| `X-VEYRS-Timestamp` | header | string (nullable) | no |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `202` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## POST /api/v1/soar/kill-switch

**Stop (or allow again) every playbook run of this organization**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `soar:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/soar/api.py:526` |

**Request body** (`application/json`, required): `SoarKillSwitch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/soar/playbooks

**Playbooks**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `soar:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/soar/api.py:143` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `q` | query | string (nullable) | no | max length 100 |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/soar/playbooks

**Create a playbook (draft)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `soar:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/soar/api.py:153` |

**Request body** (`application/json`, required): `SoarPlaybookCreate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/soar/playbooks/{playbook_id}

**Delete a playbook, its versions and its run history**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `soar:delete` |
| Success status | 204 |
| Handler | `backend/veyrs/features/soar/api.py:195` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `playbook_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/soar/playbooks/{playbook_id}

**A playbook with its draft and versions**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `soar:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/soar/api.py:169` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `playbook_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/soar/playbooks/{playbook_id}

**Rename, describe, tag, switch on or off**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `soar:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/soar/api.py:178` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `playbook_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `SoarPlaybookPatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/soar/playbooks/{playbook_id}/diff

**Diff two versions, or a version and the draft**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `soar:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/soar/api.py:279` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `playbook_id` | path | string (uuid) | yes |  |  |
| `from` | query | string | yes | max length 10 |  |
| `to` | query | string | no | max length 10; default `"draft"` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/soar/playbooks/{playbook_id}/draft

**Save the draft definition (validated, not published)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `soar:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/soar/api.py:212` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `playbook_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `SoarDraft`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/soar/playbooks/{playbook_id}/publish

**Publish the draft as a new immutable version**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `soar:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/soar/api.py:237` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `playbook_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`): `SoarPublish` (nullable)

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/soar/playbooks/{playbook_id}/revert

**Copy a published version into the draft**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `soar:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/soar/api.py:295` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `playbook_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `SoarRevert`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/soar/playbooks/{playbook_id}/run

**Start a run by hand (queued; the worker executes it)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `soar:write` |
| Success status | 202 |
| Handler | `backend/veyrs/features/soar/api.py:308` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `playbook_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `SoarManualRun`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `202` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/soar/playbooks/{playbook_id}/validate

**Validate the draft (or a supplied definition)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `soar:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/soar/api.py:229` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `playbook_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`): `SoarDraft` (nullable)

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/soar/playbooks/{playbook_id}/versions

**Published versions**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `soar:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/soar/api.py:259` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `playbook_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/soar/playbooks/{playbook_id}/versions/{number}

**One published version**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `soar:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/soar/api.py:273` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `playbook_id` | path | string (uuid) | yes |  |  |
| `number` | path | integer | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/soar/runs

**Run history**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `soar:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/soar/api.py:347` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `playbook_id` | query | string (uuid) (nullable) | no |  |  |
| `state` | query | string (nullable) | no | max length 20 |  |
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `50` |  |
| `offset` | query | integer | no | ≥ 0; default `0` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/soar/runs/{run_id}

**One run with its step runs, approvals, compensations and evidence**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `soar:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/soar/api.py:366` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `run_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/soar/runs/{run_id}/cancel

**Cancel an active run**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `soar:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/soar/api.py:396` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `run_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/soar/runs/{run_id}/compensate

**Undo the internal changes a finished run made**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `soar:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/soar/api.py:412` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `run_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/soar/settings

**SOAR settings of this organization**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `soar:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/soar/api.py:504` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/soar/settings

**Change limits and allow-lists**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `soar:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/soar/api.py:509` |

**Request body** (`application/json`, required): `SoarSettingsWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/soar/starters

**Create the starter playbooks this organization does not have (published, off)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `soar:admin` |
| Success status | 201 |
| Handler | `backend/veyrs/features/soar/api.py:333` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/soar/webhooks

**Signed inbound webhooks**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `soar:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/soar/api.py:555` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/soar/webhooks

**Create a webhook (the secret is shown once)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `soar:admin` |
| Success status | 201 |
| Handler | `backend/veyrs/features/soar/api.py:564` |

**Request body** (`application/json`, required): `SoarWebhookCreate`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/soar/webhooks/{webhook_id}

**Delete a webhook**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `soar:admin` |
| Success status | 204 |
| Handler | `backend/veyrs/features/soar/api.py:595` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `webhook_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/soar/webhooks/{webhook_id}/rotate

**Replace the webhook secret (shown once)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `soar:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/soar/api.py:582` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `webhook_id` | path | string (uuid) | yes |  |  |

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

#### `SoarDecision`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `decision` | string enum | yes | one of `approved`, `rejected` |  |
| `comment` | string (nullable) | no | max length 2000 |  |

#### `SoarDraft`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `definition` | object | yes |  |  |

#### `SoarExpressionTest`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `expression` | string | yes | max length 2000 |  |
| `data` | object | no |  |  |

#### `SoarKillSwitch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `on` | boolean | yes |  |  |
| `reason` | string (nullable) | no | max length 1000 |  |

#### `SoarManualRun`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `inputs` | object | no |  |  |
| `payload` | object | no |  |  |
| `idempotency_key` | string (nullable) | no | max length 200 |  |

#### `SoarPlaybookCreate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string | yes | min length 1; max length 200 |  |
| `slug` | string (nullable) | no | max length 80 |  |
| `description` | string (nullable) | no | max length 4000 |  |
| `definition` | object (nullable) | no |  |  |
| `tags` | array of string | no | max items 20 |  |

#### `SoarPlaybookPatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string (nullable) | no | min length 1; max length 200 |  |
| `description` | string (nullable) | no | max length 4000 |  |
| `tags` | array of string (nullable) | no | max items 20 |  |
| `enabled` | boolean (nullable) | no |  |  |

#### `SoarPublish`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `notes` | string (nullable) | no | max length 2000 |  |

#### `SoarRevert`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `version` | integer | yes | ≥ 1.0 |  |

#### `SoarSettingsWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `max_concurrent_runs` | integer (nullable) | no | ≥ 1.0; ≤ 200.0 |  |
| `max_runs_per_hour` | integer (nullable) | no | ≥ 1.0; ≤ 100000.0 |  |
| `allowed_integration_ops` | array of string (nullable) | no | max items 20 |  |
| `approval_for_automated` | boolean (nullable) | no |  |  |
| `retention_days` | integer (nullable) | no | ≥ 7.0; ≤ 3650.0 |  |

#### `SoarWebhookCreate`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string | yes | min length 1; max length 200 |  |
| `slug` | string | yes | min length 1; max length 80; pattern ^[a-z0-9][a-z0-9-]*$ |  |

#### `ValidationError`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `loc` | array of string \| integer | yes |  |  |
| `msg` | string | yes |  |  |
| `type` | string | yes |  |  |
| `input` | object | no |  |  |
| `ctx` | object | no |  |  |
