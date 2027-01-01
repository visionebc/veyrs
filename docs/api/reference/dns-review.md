---
title: API reference: dns review
purpose: Every HTTP endpoint tagged `dns review`, generated from the running application's routes.
scope: Method, path, authentication, permissions, parameters, request and response schemas. Behaviour is explained in the functional docs.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py, backend/veyrs/main.py, backend/veyrs/api/v1]
related: [api/reference/README.md, API.md]
---

# API reference: dns review

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.


16 operations. Authentication classes are explained in the [reference index](README.md#authentication-classes).

| Method | Path | Summary | Auth | Permissions |
|---|---|---|---|---|
| `GET` | [`/api/v1/dns-review/findings`](#get-apiv1dns-reviewfindings) | What needs attention, grouped by device | Authenticated | `dnsreview:read` |
| `POST` | [`/api/v1/dns-review/findings/{finding_id}/alert`](#post-apiv1dns-reviewfindingsfinding_idalert) | Open an alert from a finding | Authenticated | `dnsreview:write` |
| `POST` | [`/api/v1/dns-review/findings/{finding_id}/allow`](#post-apiv1dns-reviewfindingsfinding_idallow) | It is fine: accept a finding, with a reason and an optional end | Authenticated | `dnsreview:write` |
| `POST` | [`/api/v1/dns-review/findings/{finding_id}/case`](#post-apiv1dns-reviewfindingsfinding_idcase) | Open a case from a finding | Authenticated | `dnsreview:write` |
| `POST` | [`/api/v1/dns-review/findings/{finding_id}/detection`](#post-apiv1dns-reviewfindingsfinding_iddetection) | Draft a detection rule that finds the same on every device | Authenticated | `dnsreview:write` |
| `GET` | [`/api/v1/dns-review/findings/{finding_id}/events`](#get-apiv1dns-reviewfindingsfinding_idevents) | The events behind a finding | Authenticated | `dnsreview:read` |
| `GET` | [`/api/v1/dns-review/lists`](#get-apiv1dns-reviewlists) | The public address lists: country, Tor, VPN, hosting | Authenticated | `dnsreview:read` |
| `PUT` | [`/api/v1/dns-review/lists/{key}`](#put-apiv1dns-reviewlistskey) | Use a list or not | Platform admin | - |
| `POST` | [`/api/v1/dns-review/lists/{key}/download`](#post-apiv1dns-reviewlistskeydownload) | Download a list now | Platform admin | - |
| `POST` | [`/api/v1/dns-review/lists/{key}/upload`](#post-apiv1dns-reviewlistskeyupload) | Load a list from a file (an installation without Internet) | Platform admin | - |
| `GET` | [`/api/v1/dns-review/new-domains`](#get-apiv1dns-reviewnew-domains) | Domains nobody in the organization had asked for before | Authenticated | `dnsreview:read` |
| `POST` | [`/api/v1/dns-review/review`](#post-apiv1dns-reviewreview) | Ask for a review now (done within five minutes) | Authenticated | `dnsreview:write` |
| `POST` | [`/api/v1/dns-review/review-file`](#post-apiv1dns-reviewreview-file) | Review one log file, once, without storing it | Authenticated | `dnsreview:write` |
| `GET` | [`/api/v1/dns-review/rules`](#get-apiv1dns-reviewrules) | The organization's own list: fine, never allowed, marked countries, own DNS servers | Authenticated | `dnsreview:read` |
| `POST` | [`/api/v1/dns-review/rules`](#post-apiv1dns-reviewrules) | Add to the own list, or change the entry | Authenticated | `dnsreview:write` |
| `DELETE` | [`/api/v1/dns-review/rules/{rule_id}`](#delete-apiv1dns-reviewrulesrule_id) | Remove from the own list | Authenticated | `dnsreview:write` |

## GET /api/v1/dns-review/findings

**What needs attention, grouped by device**

``severity`` is the lowest one shown. The same device and subject on several days is one line.

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `dnsreview:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/dns_review/api.py:88` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `days` | query | integer | no | ≥ 1; ≤ 90; default `1` |  |
| `severity` | query | string enum | no | one of `info`, `low`, `medium`, `high`; default `"low"` |  |
| `state` | query | string enum | no | one of `open`, `allowed`; default `"open"` |  |
| `q` | query | string (nullable) | no | max length 200 |  |
| `limit` | query | integer | no | ≥ 1; ≤ 200; default `25` |  |
| `offset` | query | integer | no | ≥ 0; default `0` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/dns-review/findings/{finding_id}/alert

**Open an alert from a finding**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `dnsreview:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/dns_review/api.py:151` |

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

## POST /api/v1/dns-review/findings/{finding_id}/allow

**It is fine: accept a finding, with a reason and an optional end**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `dnsreview:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/dns_review/api.py:298` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `finding_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `DnsAllowIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/dns-review/findings/{finding_id}/case

**Open a case from a finding**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `dnsreview:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/dns_review/api.py:165` |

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

## POST /api/v1/dns-review/findings/{finding_id}/detection

**Draft a detection rule that finds the same on every device**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `dnsreview:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/dns_review/api.py:177` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `finding_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/dns-review/findings/{finding_id}/events

**The events behind a finding**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `dnsreview:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/dns_review/api.py:140` |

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

## GET /api/v1/dns-review/lists

**The public address lists: country, Tor, VPN, hosting**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `dnsreview:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/dns_review/api.py:352` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PUT /api/v1/dns-review/lists/{key}

**Use a list or not**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/features/dns_review/api.py:359` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `key` | path | string enum | yes | one of `country`, `tor`, `vpn`, `hosting` |  |

**Request body** (`application/json`, required): `DnsListIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## POST /api/v1/dns-review/lists/{key}/download

**Download a list now**

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/features/dns_review/api.py:367` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `key` | path | string enum | yes | one of `country`, `tor`, `vpn`, `hosting` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## POST /api/v1/dns-review/lists/{key}/upload

**Load a list from a file (an installation without Internet)**

The body is the file itself: the published format, or for countries also `network,CC` and `first,last,CC`.

| | |
|---|---|
| Authentication | Platform admin |
| Permissions | none beyond authentication |
| Success status | 200 |
| Handler | `backend/veyrs/features/dns_review/api.py:376` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `key` | path | string enum | yes | one of `country`, `tor`, `vpn`, `hosting` |  |
| `name` | query | string | no | max length 200; default `"file"` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |

## GET /api/v1/dns-review/new-domains

**Domains nobody in the organization had asked for before**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `dnsreview:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/dns_review/api.py:224` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `days` | query | integer | no | ≥ 1; ≤ 90; default `7` |  |
| `q` | query | string (nullable) | no | max length 200 |  |
| `limit` | query | integer | no | ≥ 1; ≤ 200; default `50` |  |
| `offset` | query | integer | no | ≥ 0; default `0` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/dns-review/review

**Ask for a review now (done within five minutes)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `dnsreview:write` |
| Success status | 202 |
| Handler | `backend/veyrs/features/dns_review/api.py:195` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `202` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/dns-review/review-file

**Review one log file, once, without storing it**

The body is the file itself (up to 50 MB). Nothing of it is kept, the result neither.

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `dnsreview:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/dns_review/api.py:204` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/dns-review/rules

**The organization's own list: fine, never allowed, marked countries, own DNS servers**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `dnsreview:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/dns_review/api.py:308` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/dns-review/rules

**Add to the own list, or change the entry**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `dnsreview:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/dns_review/api.py:316` |

**Request body** (`application/json`, required): `DnsRuleIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/dns-review/rules/{rule_id}

**Remove from the own list**

What only this entry hid is shown again.

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `dnsreview:write` |
| Success status | 204 |
| Handler | `backend/veyrs/features/dns_review/api.py:324` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `rule_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## Schemas

Request and response models used on this page.

#### `DnsAllowIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `value` | string (nullable) | no | min length 2; max length 300 | Empty: what the finding is about |
| `all_devices` | boolean | no | default `false` |  |
| `reason` | string | yes | min length 3; max length 600 |  |
| `expires_at` | string (date-time) (nullable) | no |  | Empty: no end |

#### `DnsListIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `enabled` | boolean | yes |  |  |

#### `DnsRuleIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `kind` | string enum | yes | one of `allow`, `deny`, `country`, `resolver` | allow: it is fine. deny: never allowed. country: a country to mark. resolver: a DNS server of the company |
| `value` | string | yes | min length 2; max length 300 | A domain (it covers everything below), an address, a network, or a country code |
| `device` | string (nullable) | no | min length 1; max length 255 | Only for this device; empty: for all |
| `reason` | string | yes | min length 3; max length 600 |  |
| `expires_at` | string (date-time) (nullable) | no |  | Empty: no end |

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
