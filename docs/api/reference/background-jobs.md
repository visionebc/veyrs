---
title: API reference: background jobs
purpose: Every HTTP endpoint tagged `background jobs`, generated from the running application's routes.
scope: Method, path, authentication, permissions, parameters, request and response schemas. Behaviour is explained in the functional docs.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py, backend/veyrs/main.py, backend/veyrs/api/v1]
related: [api/reference/README.md, API.md]
---

# API reference: background jobs

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.


4 operations. Authentication classes are explained in the [reference index](README.md#authentication-classes).

| Method | Path | Summary | Auth | Permissions |
|---|---|---|---|---|
| `GET` | [`/api/v1/background-jobs`](#get-apiv1background-jobs) | Background jobs: yours, or every job of the organization | Authenticated | - |
| `GET` | [`/api/v1/background-jobs/{job_id}`](#get-apiv1background-jobsjob_id) | One background job | Authenticated | - |
| `POST` | [`/api/v1/background-jobs/{job_id}/cancel`](#post-apiv1background-jobsjob_idcancel) | Stop a background job | Authenticated | - |
| `GET` | [`/api/v1/background-jobs/{job_id}/result`](#get-apiv1background-jobsjob_idresult) | The response of a finished job, replayed | Authenticated | - |

## GET /api/v1/background-jobs

**Background jobs: yours, or every job of the organization**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/background_jobs.py:56` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `scope` | query | string enum | no | one of `mine`, `all`; default `"mine"` |  |
| `state` | query | string (nullable) | no |  | queued, running, succeeded, failed, cancelled, interrupted, or active |
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `100` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## GET /api/v1/background-jobs/{job_id}

**One background job**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/background_jobs.py:81` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `job_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | `BackgroundJobOut` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## POST /api/v1/background-jobs/{job_id}/cancel

**Stop a background job**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/background_jobs.py:103` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `job_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | `BackgroundJobOut` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## GET /api/v1/background-jobs/{job_id}/result

**The response of a finished job, replayed**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/background_jobs.py:88` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `job_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## Schemas

Request and response models used on this page.

#### `BackgroundJobOut`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `id` | string (uuid) | yes |  |  |
| `title` | string | yes |  |  |
| `method` | string | yes |  |  |
| `path` | string | yes |  |  |
| `status` | string | yes |  |  |
| `progress` | string (nullable) | yes |  |  |
| `requested_by_id` | string (uuid) (nullable) | yes |  |  |
| `requested_by_label` | string (nullable) | yes |  |  |
| `created_at` | string (date-time) | yes |  |  |
| `started_at` | string (date-time) (nullable) | yes |  |  |
| `finished_at` | string (date-time) (nullable) | yes |  |  |
| `http_status` | integer (nullable) | yes |  |  |
| `error` | string (nullable) | yes |  |  |
| `cancel_requested` | boolean | yes |  |  |
| `node` | string (nullable) | yes |  |  |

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
