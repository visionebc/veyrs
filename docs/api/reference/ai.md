---
title: API reference: ai
purpose: Every HTTP endpoint tagged `ai`, generated from the running application's routes.
scope: Method, path, authentication, permissions, parameters, request and response schemas. Behaviour is explained in the functional docs.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py, backend/veyrs/main.py, backend/veyrs/api/v1]
related: [api/reference/README.md, API.md]
---

# API reference: ai

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.


22 operations. Authentication classes are explained in the [reference index](README.md#authentication-classes).

| Method | Path | Summary | Auth | Permissions |
|---|---|---|---|---|
| `POST` | [`/api/v1/ai/ask`](#post-apiv1aiask) | Ask | Authenticated | `ai:read` |
| `GET` | [`/api/v1/ai/audit`](#get-apiv1aiaudit) | Ai Audit | Authenticated | `audit:read` |
| `GET` | [`/api/v1/ai/capabilities`](#get-apiv1aicapabilities) | List Capabilities | Authenticated | `ai:read` |
| `GET` | [`/api/v1/ai/conversations`](#get-apiv1aiconversations) | List Conversations | Authenticated | `ai:read` |
| `GET` | [`/api/v1/ai/conversations/{conversation_id}`](#get-apiv1aiconversationsconversation_id) | Read Conversation | Authenticated | `ai:read` |
| `POST` | [`/api/v1/ai/cve/{cve_id}/analysis`](#post-apiv1aicvecve_idanalysis) | Analyze Cve | Authenticated | `cve:read` |
| `POST` | [`/api/v1/ai/findings/{finding_id}/explain`](#post-apiv1aifindingsfinding_idexplain) | Explain Finding Risk | Authenticated | `risk:read` |
| `POST` | [`/api/v1/ai/findings/{finding_id}/remediation`](#post-apiv1aifindingsfinding_idremediation) | Recommend Remediation | Authenticated | `finding:read` |
| `POST` | [`/api/v1/ai/findings/{finding_id}/suggest-team`](#post-apiv1aifindingsfinding_idsuggest-team) | Suggest Team | Authenticated | `finding:read` |
| `POST` | [`/api/v1/ai/findings/{finding_id}/ticket-draft`](#post-apiv1aifindingsfinding_idticket-draft) | Draft Ticket | Authenticated | `ticket:write` |
| `GET` | [`/api/v1/ai/policy`](#get-apiv1aipolicy) | Read Policy | Authenticated | `ai:read` |
| `PUT` | [`/api/v1/ai/policy`](#put-apiv1aipolicy) | Write Policy | Authenticated | `ai:admin` |
| `GET` | [`/api/v1/ai/providers`](#get-apiv1aiproviders) | List Providers | Authenticated | `ai:read` |
| `POST` | [`/api/v1/ai/providers`](#post-apiv1aiproviders) | Create Provider | Authenticated | `ai:admin` |
| `POST` | [`/api/v1/ai/providers/test`](#post-apiv1aiproviderstest) | Check Unsaved Provider | Authenticated | `ai:admin` |
| `DELETE` | [`/api/v1/ai/providers/{provider_id}`](#delete-apiv1aiprovidersprovider_id) | Delete Provider | Authenticated | `ai:admin` |
| `PUT` | [`/api/v1/ai/providers/{provider_id}`](#put-apiv1aiprovidersprovider_id) | Update Provider | Authenticated | `ai:admin` |
| `POST` | [`/api/v1/ai/providers/{provider_id}/test`](#post-apiv1aiprovidersprovider_idtest) | Check Provider Connection | Authenticated | `ai:admin` |
| `POST` | [`/api/v1/ai/scan`](#post-apiv1aiscan) | Scan Text | Authenticated | `ai:read` |
| `POST` | [`/api/v1/ai/search`](#post-apiv1aisearch) | Natural Language Search | Authenticated | `ai:read` |
| `GET` | [`/api/v1/ai/search/grammar`](#get-apiv1aisearchgrammar) | Search Grammar | Authenticated | `ai:read` |
| `POST` | [`/api/v1/ai/threat-summary`](#post-apiv1aithreat-summary) | Threat Summary | Authenticated | `intel:read` |

## POST /api/v1/ai/ask

**Ask**

Free-form assistant turn, grounded in reports, records and written texts the caller may read.

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ai:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/ai.py:659` |

**Request body** (`application/json`, required): `AskRequest`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | `AiAnswer` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/ai/audit

**Ai Audit**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `audit:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/ai.py:789` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `decision` | query | string (nullable) | no |  |  |
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `100` |  |
| `offset` | query | integer | no | ≥ 0; default `0` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | `Page_dict_` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/ai/capabilities

**List Capabilities**

What this caller can actually use right now, and why not otherwise.

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ai:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/ai.py:489` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/ai/conversations

**List Conversations**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ai:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/ai.py:738` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `limit` | query | integer | no | ≥ 1; ≤ 200; default `50` |  |
| `offset` | query | integer | no | ≥ 0; default `0` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | `Page_dict_` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/ai/conversations/{conversation_id}

**Read Conversation**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ai:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/ai.py:762` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `conversation_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/ai/cve/{cve_id}/analysis

**Analyze Cve**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `cve:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/ai.py:524` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `cve_id` | path | string | yes |  |  |
| `locale` | query | string | no | default `"en"` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | `AiAnswer` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/ai/findings/{finding_id}/explain

**Explain Finding Risk**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `risk:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/ai.py:540` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `finding_id` | path | string (uuid) | yes |  |  |
| `locale` | query | string | no | default `"en"` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | `AiAnswer` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/ai/findings/{finding_id}/remediation

**Recommend Remediation**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `finding:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/ai.py:557` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `finding_id` | path | string (uuid) | yes |  |  |
| `locale` | query | string | no | default `"en"` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | `AiAnswer` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/ai/findings/{finding_id}/suggest-team

**Suggest Team**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `finding:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/ai.py:592` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `finding_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/ai/findings/{finding_id}/ticket-draft

**Draft Ticket**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ticket:write` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/ai.py:574` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `finding_id` | path | string (uuid) | yes |  |  |
| `locale` | query | string | no | default `"en"` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/ai/policy

**Read Policy**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ai:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/ai.py:171` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | `PolicyOut` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/ai/policy

**Write Policy**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ai:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/ai.py:179` |

**Request body** (`application/json`, required): `PolicyWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | `PolicyOut` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/ai/providers

**List Providers**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ai:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/ai.py:225` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | array of `ProviderDetail` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/ai/providers

**Create Provider**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ai:admin` |
| Success status | 201 |
| Handler | `backend/veyrs/api/v1/ai.py:304` |

**Request body** (`application/json`, required): `ProviderWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | `ProviderOut` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/ai/providers/test

**Check Unsaved Provider**

Test settings before they are saved. Saves nothing; the answer is the one of ``POST /ai/providers/{provider_id}/test``.

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ai:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/ai.py:376` |

**Request body** (`application/json`, required): `ProviderTry`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/ai/providers/{provider_id}

**Delete Provider**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ai:admin` |
| Success status | 204 |
| Handler | `backend/veyrs/api/v1/ai.py:460` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `provider_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/ai/providers/{provider_id}

**Update Provider**

Replace the settings of a provider.

Leave ``api_key`` or ``auth_secret`` out to keep the stored one. It has to be sent again when the kind, the sign-in mode, or the host of the base URL or of the token URL changes (422). A provider shared by the main organization cannot be changed (409).

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ai:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/ai.py:335` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `provider_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `ProviderWrite`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | `ProviderOut` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/ai/providers/{provider_id}/test

**Check Provider Connection**

Sign in when the provider needs it, then ask the model one word (``reply``).

When the base URL of an OpenAI-compatible provider answers 404 and another address of the same host serves the model, that address is saved (``base_url_found``, ``base_url_saved``). When the outbound proxy does not reach the provider and a direct connection does, or the reverse, that is saved too (``direct_found``, ``direct_saved``, and the same with ``sign_in_`` for the address it signs in to). A provider shared by another organization is only reported. Answers 200 with ``ok: false`` and the reason when it fails: a failed test is a result, not a server error. Never returns the token, the password or the client secret.

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ai:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/ai.py:414` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `provider_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/ai/scan

**Scan Text**

Dry-run the guardrails on arbitrary text.

Operators use this to answer "would this document be allowed out?" before enabling an external provider. Returns the report only -- never the redacted text, so the endpoint cannot be used as a redaction oracle to confirm a guessed secret.

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ai:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/ai.py:818` |

**Request body** (`application/json`, required): `ScanTextIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/ai/search

**Natural Language Search**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ai:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/ai.py:624` |

**Request body** (`application/json`, required): `NlSearchRequest`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/ai/search/grammar

**Search Grammar**

The closed query grammar, so the UI can offer it and users can verify it.

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `ai:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/ai.py:639` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/ai/threat-summary

**Threat Summary**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `intel:read` |
| Success status | 200 |
| Handler | `backend/veyrs/api/v1/ai.py:608` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `days` | query | integer | no | ≥ 1; ≤ 90; default `7` |  |
| `locale` | query | string | no | default `"en"` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | `AiAnswer` |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## Schemas

Request and response models used on this page.

#### `AiAnswer`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `text` | string | yes |  |  |
| `decision` | string | yes |  |  |
| `provider` | string | yes |  |  |
| `model` | string | yes |  |  |
| `external` | boolean | yes |  |  |
| `degraded` | boolean | yes |  |  |
| `block_reason` | string (nullable) | no |  |  |
| `degraded_reason` | string (nullable) | no |  |  |
| `citations` | array of object | no |  |  |
| `redactions` | object | no |  |  |
| `facts` | object | no |  |  |

#### `AskRequest`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `question` | string | yes | min length 1; max length 4000 |  |
| `conversation_id` | string (uuid) (nullable) | no |  |  |
| `locale` | string | no | default `"en"` |  |

#### `HTTPValidationError`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `detail` | array of `ValidationError` | no |  |  |

#### `NlSearchRequest`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `question` | string | yes | min length 1; max length 1000 |  |

#### `Page_dict_`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `items` | array of object | yes |  |  |
| `total` | integer | yes |  |  |
| `limit` | integer | yes |  |  |
| `offset` | integer | yes |  |  |
| `page` | integer | no | default `1` |  |
| `size` | integer | no | default `50` |  |

#### `PolicyOut`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `allow_external` | boolean | yes |  |  |
| `allow_local` | boolean | yes |  |  |
| `allowed_providers` | array of string | yes |  |  |
| `allowed_models` | array of string | yes |  |  |
| `max_external_classification` | string | yes |  |  |
| `max_local_classification` | string | yes |  |  |
| `redact_secrets` | boolean | yes |  |  |
| `redact_pii` | boolean | yes |  |  |
| `block_on_injection` | boolean | yes |  |  |
| `disabled_capabilities` | array of string | yes |  |  |
| `max_prompt_chars` | integer | yes |  |  |
| `daily_call_limit` | integer | yes |  |  |

#### `PolicyWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `allow_external` | boolean (nullable) | no |  |  |
| `allow_local` | boolean (nullable) | no |  |  |
| `allowed_providers` | array of string (nullable) | no |  |  |
| `allowed_models` | array of string (nullable) | no |  |  |
| `max_external_classification` | string (nullable) | no |  |  |
| `max_local_classification` | string (nullable) | no |  |  |
| `redact_secrets` | boolean (nullable) | no |  |  |
| `redact_pii` | boolean (nullable) | no |  |  |
| `block_on_injection` | boolean (nullable) | no |  |  |
| `disabled_capabilities` | array of string (nullable) | no |  |  |
| `max_prompt_chars` | integer (nullable) | no | ≥ 500.0; ≤ 200000.0 |  |
| `daily_call_limit` | integer (nullable) | no | ≥ 0.0; ≤ 1000000.0 |  |

#### `ProviderDetail`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `id` | string (uuid) | yes |  |  |
| `slug` | string | yes |  |  |
| `name` | string | yes |  |  |
| `kind` | string | yes |  |  |
| `base_url` | string (nullable) | yes |  |  |
| `model` | string | yes |  |  |
| `is_external` | boolean | yes |  |  |
| `is_enabled` | boolean | yes |  |  |
| `is_default` | boolean | yes |  |  |
| `capabilities` | array of string | yes |  |  |
| `last_error` | string (nullable) | yes |  |  |
| `last_used_at` | string (date-time) (nullable) | yes |  |  |
| `auth_mode` | string (nullable) | no |  |  |
| `auth_config` | object (nullable) | no |  |  |
| `timeout_seconds` | integer | yes |  |  |
| `temperature` | number | yes |  |  |
| `max_output_tokens` | integer | yes |  |  |
| `direct` | boolean (nullable) | no |  |  |
| `api_key_masked` | string (nullable) | no | default `""` |  |
| `shared` | boolean | no | default `false` |  |
| `assistant` | object | no |  |  |

#### `ProviderOut`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `id` | string (uuid) | yes |  |  |
| `slug` | string | yes |  |  |
| `name` | string | yes |  |  |
| `kind` | string | yes |  |  |
| `base_url` | string (nullable) | yes |  |  |
| `model` | string | yes |  |  |
| `is_external` | boolean | yes |  |  |
| `is_enabled` | boolean | yes |  |  |
| `is_default` | boolean | yes |  |  |
| `capabilities` | array of string | yes |  |  |
| `last_error` | string (nullable) | yes |  |  |
| `last_used_at` | string (date-time) (nullable) | yes |  |  |
| `auth_mode` | string (nullable) | no |  |  |
| `auth_config` | object (nullable) | no |  |  |
| `timeout_seconds` | integer | yes |  |  |
| `temperature` | number | yes |  |  |
| `max_output_tokens` | integer | yes |  |  |
| `direct` | boolean (nullable) | no |  |  |

#### `ProviderTry`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `slug` | string | yes | min length 1; max length 60 |  |
| `name` | string | yes | min length 1; max length 160 |  |
| `kind` | string | yes |  |  |
| `model` | string | yes | min length 1; max length 160 |  |
| `base_url` | string (nullable) | no |  |  |
| `api_key` | string (nullable) | no |  |  |
| `is_external` | boolean | yes |  |  |
| `is_enabled` | boolean | no | default `true` |  |
| `is_default` | boolean | no | default `false` |  |
| `capabilities` | array of string | no |  |  |
| `timeout_seconds` | integer | no | ≥ 1.0; ≤ 240.0; default `180` |  |
| `temperature` | number | no | ≥ 0.0; ≤ 2.0; default `0.1` |  |
| `max_output_tokens` | integer | no | ≥ 64.0; ≤ 32000.0; default `1500` |  |
| `direct` | boolean | no | default `false` |  |
| `auth_mode` | string | no | default `"api_key"` |  |
| `auth_config` | object | no |  |  |
| `auth_secret` | string (nullable) | no | max length 4000 |  |
| `provider_id` | string (uuid) (nullable) | no |  |  |

#### `ProviderWrite`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `slug` | string | yes | min length 1; max length 60 |  |
| `name` | string | yes | min length 1; max length 160 |  |
| `kind` | string | yes |  |  |
| `model` | string | yes | min length 1; max length 160 |  |
| `base_url` | string (nullable) | no |  |  |
| `api_key` | string (nullable) | no |  |  |
| `is_external` | boolean | yes |  |  |
| `is_enabled` | boolean | no | default `true` |  |
| `is_default` | boolean | no | default `false` |  |
| `capabilities` | array of string | no |  |  |
| `timeout_seconds` | integer | no | ≥ 1.0; ≤ 240.0; default `180` |  |
| `temperature` | number | no | ≥ 0.0; ≤ 2.0; default `0.1` |  |
| `max_output_tokens` | integer | no | ≥ 64.0; ≤ 32000.0; default `1500` |  |
| `direct` | boolean | no | default `false` |  |
| `auth_mode` | string | no | default `"api_key"` |  |
| `auth_config` | object | no |  |  |
| `auth_secret` | string (nullable) | no | max length 4000 |  |

#### `ScanTextIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `text` | string (nullable) | no |  |  |

#### `ValidationError`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `loc` | array of string \| integer | yes |  |  |
| `msg` | string | yes |  |  |
| `type` | string | yes |  |  |
| `input` | object | no |  |  |
| `ctx` | object | no |  |  |
