---
title: AI gateway and assistant
purpose: Document how VEYRS routes every AI request through one policy-enforcing gateway, which capabilities exist, and how the assistant, natural-language search and guardrails behave.
scope: Routes tagged `ai` and the services under services/ai; the threat model and data-handling rules are in AI_SECURITY.md.
version: 0.117.2
verified: 2026-12-23
status: Verified
sources: [backend/veyrs/api/v1/ai.py, backend/veyrs/api/v1/__init__.py, backend/veyrs/modules.py, backend/veyrs/services/audit.py, backend/veyrs/config.py, frontend/console/app.js, backend/veyrs/services/ai/gateway.py, backend/veyrs/services/ai/capabilities.py, backend/veyrs/services/ai/guardrails.py, backend/veyrs/services/ai/providers.py, backend/veyrs/services/ai/token_auth.py, backend/veyrs/services/ai/nlquery.py, backend/veyrs/models/ai.py]
related: [AI_SECURITY.md, api/reference/ai.md, functional/cvss.md, functional/knowledge-search.md, security/security-architecture.md]
---

# AI gateway and assistant

Reference per endpoint: [../api/reference/ai.md](../api/reference/ai.md). Threat model: [../AI_SECURITY.md](../AI_SECURITY.md).

The routes belong to the built-in module `ai` ("AI assistant", on by default, `modules.py:114-117`). Switched off, the router answers 404 (`api/v1/__init__.py:37`) and the gateway blocks every capability with "the AI module is switched off on this installation", including calls that reach it from outside the AI router such as the CVSS bulletin assistant (`services/ai/gateway.py:265-269`).

Console: *Intelligence → AI Assistant* (`#/ai`, tabs *Ask* and *Natural-language search*, `ai:read`, `frontend/console/app.js:9859`) and *Settings → Intelligence & AI → AI providers & policy* (`#/aiconfig`, tabs *Providers*, *Policy*, *AI audit*, `:9073`); a finding's page has the *Explain* and *Remediation* buttons and a CVE page the analysis (`:4752-4757`). Both pages carry the 0.91.0 ⓘ *About this section* help (`PAGE_HELP.ai`, `PAGE_HELP.aiconfig`). The console never calls `POST /ai/findings/{finding_id}/ticket-draft`, `POST /ai/findings/{finding_id}/suggest-team`, `POST /ai/threat-summary`, `GET /ai/conversations`, `GET /ai/conversations/{conversation_id}` or `POST /ai/scan`: those are API only.

## Access model

- The `ai` tag is in `REFUSED_TAGS` (`security/scope.py:104`): a **team-scoped** principal gets 403 on every `/ai/*` route (`enforce_route_policy`). Estate-wide grants are required.
- Each route has a decorator permission **and** `gateway.invoke` re-checks the capability's own permission (`api/v1/ai.py:1-8`). Policy refusals are returned as results (`decision: "blocked"`), not as HTTP errors, so a blocked call stays visible to caller and auditor.
- The model never widens authority: `CAPABILITY_PERMISSION` (`models/ai.py:66`) maps each capability to the permission a human needs.
- AI has no write path into VEYRS. Ticket drafting and team suggestions return **drafts**; the caller applies them through the normal endpoints.

## The gateway pipeline

`gateway.invoke` (`services/ai/gateway.py`) runs, in order:

```mermaid
flowchart TD
  A[invoke request] --> B{capability disabled by policy}
  B -->|yes| X[blocked and audited]
  B -->|no| C{caller holds mapped permission}
  C -->|no| X
  C -->|yes| D{prompt size and daily limit}
  D -->|exceeded| X
  D -->|ok| E[sanitize secrets PII then injection score]
  E -->|injection and block_on_injection| X
  E --> F{provider eligible}
  F -->|none| G[deterministic provider degraded]
  F -->|found| H[redact private IPs if external then call]
  H -->|ProviderError| G
  H --> I[scan output for secrets]
  G --> I
  I --> J[audit row and result]
```

**Legend.** Rectangles are steps, diamonds are decisions. "Blocked" returns `allowed=false` with a reason; "degraded" answers from VEYRS data without a model.

Details with sources:

0. **Module switch** (`:265-269`): with the `ai` module off every call is blocked.
1. **Capability and authorization** (`:271-278`): disabled capability or missing permission returns a blocked result.
2. **Budget** (`:280-288`): `max_prompt_chars` (default 24 000) and `daily_call_limit` (default 2 000, counted from `ai_audit_log` rows in the last 24 h that are not blocked, `_calls_today`, `:188-197`; `0` disables the limit).
3. **Sanitize** (`guardrails.sanitize`, `guardrails.py:279`): secrets first, then PII, then infra, then injection scoring on the redacted text; a score of at least `INJECTION_BLOCK_THRESHOLD` with `block_on_injection` blocks the call. The patterns, signal weights and the reasons behind them: [AI_SECURITY.md, Guardrails](../AI_SECURITY.md#guardrails).
4. **Provider selection** (`select_provider`, `:154`): enabled providers ordered default first, then local before external, then creation time; skips providers whose `capabilities` list excludes the capability; eligibility (`_provider_allowed`, `:127`) checks enabled, external/local switches, provider and model allow-lists, and the classification ceiling ([AI_SECURITY.md, Data classification ceilings](../AI_SECURITY.md#data-classification-ceilings)).
5. **Call**: private IPv4 ranges are redacted on the way to external providers. A `ProviderError` degrades to the deterministic provider and stores `last_error` on the provider row.
6. **Output guard** (`scan_output`): secrets in the reply are always redacted; there is no switch.
7. **Audit**: `record_ai` writes `ai_audit_log` for allowed, degraded and blocked calls. Only a SHA-256 `prompt_digest` is stored, not the prompt. When a provider fails, the row names that provider and its `external` flag, not the deterministic fallback that answered: the prompt may already have left. A failure to write the audit row is logged and swallowed (`services/audit.py:177`).

Untrusted third-party text (advisories, article bodies) is fenced between `<<<VEYRS_UNTRUSTED_CONTENT>>>` markers (`guardrails.py:125,321`; [Fencing](../AI_SECURITY.md#fencing)).

## Features

### Policy

| Item | Detail |
|---|---|
| What | `GET /ai/policy`, `PUT /ai/policy`. |
| Why | One row per organization decides whether external or local models may be used and for which data. |
| How it works | `get_policy` (`gateway.py:88`) returns the stored row or an unsaved row with restrictive defaults: `allow_external` from `settings.ai_allow_external` (default false), `allow_local` true, ceilings, redaction on, injection blocking on. `write_policy` (`api/v1/ai.py:165`) validates classifications in `public,internal,confidential,restricted` and `disabled_capabilities` against the capability list, applies only non-null fields, audits as `ai.policy.created` or `ai.policy.updated`. |
| Permissions | `ai:read` (GET), `ai:admin` (PUT) |
| Data | `ai_policies` |
| Errors | 422 invalid classification or unknown capability; 422 for `max_prompt_chars` outside 500-200 000 or `daily_call_limit` outside 0-1 000 000. |
| Status | Verified (`tests/test_phase6_ai.py`) |

### Providers

| Item | Detail |
|---|---|
| What | `GET /ai/providers`, `POST /ai/providers`, `PUT /ai/providers/{provider_id}`, `POST /ai/providers/test`, `POST /ai/providers/{provider_id}/test`, `DELETE /ai/providers/{provider_id}`. |
| How it works | Kinds: `deterministic`, `openai`, `openai_compatible`, `anthropic`, `gemini`, `ollama` (`api/v1/ai.py:261`, `providers.py:511`). `openai`, `anthropic`, `gemini` are always treated as external (`INHERENTLY_EXTERNAL`, `providers.py:523`); others follow `is_external`. API keys are encrypted with `security.secrets.encrypt` and listed only as a masked value. Setting `is_default` clears the previous default. `PUT` replaces the settings of a provider; one shared by another organization is refused. An empty `api_key` or `auth_secret` keeps the stored one, but only while the kind, the `auth_mode` and the hosts of the Base URL and of the token URL stay the same: otherwise it has to be typed again (422), so a stored secret cannot be sent to another server. Audited as `ai.provider.updated`, with `key_replaced`. **The call** to an `openai`/`openai_compatible` gateway has the model, the messages and `stream: true`, nothing else: `temperature` and `max_output_tokens` are for `anthropic`, `gemini` and `ollama`. The answer is read while it is written, because a gateway or a load balancer closes a connection that says nothing for about a minute (504). `timeout_seconds` (*Longest wait*, 180 by default, at most 240) is the longest silence, and the whole answer has 240 s; a provider from before 0.117.0 that still has the old default of 60 waits 180. `direct` (*Connect without the outbound proxy*) ignores a proxy of the environment too. `auth_config.direct` (*Sign in without the outbound proxy*) is the same for the token URL; when it is not set, the sign-in goes the way of the model. **Authentication** (`auth_mode`): `api_key` (default), `session` (POST user name + password to `auth_config.token_url`, token read from `access_token`/`token`/`id_token` or `auth_config.token_field`) or `oauth2` (client credentials, Basic client ID + secret, optional `scope`); token modes only for `openai`/`openai_compatible` (`services/ai/token_auth.py`). The password / client secret is write-only (`auth_secret`), sealed in `auth_secret_enc`. Lifetime Auto: `expires_in` → `expires_at`/`expiry`/`exp` → JWT `exp` → 240 s (session) / 300 s (oauth2); `auth_config.lifetime_minutes` is a ceiling. Tokens are cached per worker and renewed 10 % (≤ 60 s) before expiry; a 401 from the gateway drops the token, signs in again and retries once. **Base URL** of `openai`/`openai_compatible` (`chat_url`, `services/ai/providers.py`): the server address (`/v1/chat/completions` is added), an address ending in `/v1`, or the full endpoint URL ending in `/chat/completions`. `POST …/test` signs in when the provider uses a token (`lifetime_seconds`, `lifetime_source`, `renews_after_seconds`) and asks the model one word, returned as `reply` (`services/ai/connection_test.py`, 50 s at most); `POST /ai/providers/test` does it with settings that are not saved. The sign-in and the model are tried apart: when a proxy applies to the address and the way that is set gets no answer, or a 403, 407, 502, 503 or 504, the other way is tried; when that works, the answer has `direct_found` or `sign_in_direct_found` (true: without the proxy) and it is saved. When no connection can be opened and there is only one way, `error` names the addresses tried and says whether the outbound proxy would reach them (one `GET /` without credentials). After a 404 or 405 of an OpenAI-compatible gateway it asks the usual paths (none, `/v1`, `/openai/v1`, `/openai`, `/api/v1`) under that address and its parents, on the same host; the one that answers is returned as `base_url_found` and saved (`base_url_saved`), except on a provider shared by another organization. Otherwise `ok: false` and `error`, with the model IDs the gateway lists. Audited as `ai.provider.sign_in_tested`. A connection that works does not mean the policy lets the assistant use it: `GET /ai/providers` returns `assistant` (`used`, `reason`, and `policy`, the change to send to `PUT /ai/policy`, null when the policy is not what stops it), and the console offers it as *Allow for the assistant*. |
| Permissions | `ai:read`, `ai:admin` |
| Data | `ai_providers` |
| Errors | 422 unknown `kind` or capability, invalid `auth_mode`/`auth_config`, missing `auth_secret`, a token mode on a kind other than `openai`/`openai_compatible`, or a stored secret that would go to another server; 409 `provider '<slug>' already exists`, or a change to a shared provider; 404 `provider not found`. DELETE returns 204. |
| Status | Verified in code (`tests/test_phase6_ai.py`, `tests/test_ai_token_auth.py`, `tests/test_ai_connection_test.py`). The token modes were not exercised against a real identity gateway (**Needs manual verification**). |

### Capabilities

| Item | Detail |
|---|---|
| What | `GET /ai/capabilities`: for each of 13 capabilities (`cve_analysis`, `advisory_analysis`, `document_analysis`, `risk_explanation`, `remediation_advice`, `ticket_draft`, `article_draft`, `threat_summary`, `nl_search`, `classify_vulnerability`, `classify_product`, `suggest_team`, `assistant`) whether this caller can use it and why not; plus the provider that would be selected for `assistant` at its own classification, `confidential`. |
| Permissions | `ai:read` |
| Notes | `document_analysis` (`document:read`), `article_draft` (`knowledge:write`), `classify_vulnerability` (`vulnerability:read`) and `classify_product` (`product:read`) exist in `AiCapability` and `CAPABILITY_PERMISSION` (`models/ai.py:46-82`), are listed by this route and can be disabled by policy, but no route or service invokes them: nothing in `backend/veyrs` outside `models/ai.py` names them. Documents, articles, vulnerabilities and products are never sent to a model for these purposes. |
| Status | Verified |

### CVE analysis, risk explanation, remediation, ticket draft, team suggestion

| Route | Permission | Capability | Implementation |
|---|---|---|---|
| `POST /ai/cve/{cve_id}/analysis` | `cve:read` | `cve_analysis` | `capabilities.analyze_cve` (`capabilities.py:144`), prompt limited to 200 words; facts from `cve_facts` (`:49`) including tenant asset counts |
| `POST /ai/findings/{finding_id}/explain` | `risk:read` | `risk_explanation` | `explain_risk` (`:243`) |
| `POST /ai/findings/{finding_id}/remediation` | `finding:read` | `remediation_advice` | `recommend_remediation` (`:271`) |
| `POST /ai/findings/{finding_id}/ticket-draft` | `ticket:write` | `ticket_draft` | `draft_ticket` (`:542`), classification `confidential`, JSON `{summary, description, acceptance_criteria, suggested_priority}`, response `{draft, ai}` |
| `POST /ai/findings/{finding_id}/suggest-team` | `finding:read` | `suggest_team` | `suggest_team` (`:320`) lets the model pick only from the tenant's real team slugs; invented slugs are discarded by `_parse_team_suggestion` |

Common: optional `locale` query (`en,es,de,fr,it`, default `en`). Response `AiAnswer`: `text, decision, provider, model, external, degraded, degraded_reason, block_reason, citations, redactions, facts`. Errors: 404 `finding not found` (also for another tenant's finding). Without an eligible model the answer is the deterministic summary of the facts with `degraded: true`. Status: Verified in code (no automated test posts these routes; the gateway is covered by `tests/test_phase6_ai.py`). Ticket draft and team suggestion are API only (see the console note above).

### Threat summary

| Item | Detail |
|---|---|
| What | `POST /ai/threat-summary?days=7` (1-90), permission `intel:read`, capability `threat_summary`. |
| How it works | `summarize_threats` (`capabilities.py:383`) selects recent `threat_articles` and asks for a briefing of at most 250 words. |
| Defect (fixed in 0.41.0) | `summarize_threats` used to order by and format `ThreatArticle.relevance`, which the model does not have, so the route raised `AttributeError` before the gateway ran. It now ranks by `relevant_asset_count` then `confidence` (test `test_threat_summary_runs_without_a_relevance_column`). |
| Status | Verified in code; API only (the console does not call it) |

### Natural-language search

| Item | Detail |
|---|---|
| What | `POST /ai/search` body `{question}` (1-1000 chars) and `GET /ai/search/grammar`. |
| Why | Let analysts ask "critical internet-facing FortiWeb with EPSS above 0.5 and KEV" without a model ever writing SQL. |
| How it works | `natural_language_search` (`capabilities.py:434`): `nlquery.heuristic_parse` (`nlquery.py:352`) runs first with the tenant's installed product names; only when it finds nothing does the gateway run capability `nl_search` to translate to JSON; `nlquery.validate` (`:133`) accepts only the closed grammar and raises `QueryError` otherwise; `nlquery.compile_query`/`run` build a parameterised query scoped to the organization. The response returns the interpreted `query`, `explanation`, `source` (`heuristic` or `ai`) and results (findings), so the user can verify the interpretation. |
| Closed grammar | Entity: `finding` only. 12 filters max (`MAX_FILTERS`), `limit` max 200, `combine` `and`/`or`, `sort` among `risk_score, cvss_score, epss_score, detected_at, sla_due_at`, `order` `asc`/`desc`. Fields: finding (`severity, risk_level, risk_score, cvss_score, epss_score, kev, state, sla_breached, escalation_level, scanner, detected_at, title`), vulnerability (`cve_id, vulnerability_state`), asset (`asset_name, hostname, asset_type, exposure, criticality, environment, data_classification, operating_system, location`), `product`, `vendor`. Operator sets by kind: number `eq ne gt gte lt lte between`; string `eq ne contains startswith in`; bool `eq`; enum `eq ne in`; date `gt gte lt lte within_days older_than_days` (`nlquery.py:51-55`). `GET /ai/search/grammar` returns it live. |
| Permissions | `ai:read`; results additionally need `finding:read` (else `error: caller lacks finding:read`). |
| Exceptional | Not understood: 200 with `understood:false`, `error`, `hint`. A degraded or blocked AI leg yields the same shape. |
| Status | Verified (`tests/test_phase6_ai.py`) |

### Assistant (ask) and conversations

| Item | Detail |
|---|---|
| What | `POST /ai/ask` body `{question (1-4000), conversation_id?, locale}`; `GET /ai/conversations`; `GET /ai/conversations/{conversation_id}`. |
| How it works | `ask` (`api/v1/ai.py:654`) calls `_resolve_conversation`, which resolves or creates an `AiConversation` (stores a `permission_snapshot`), retrieves grounding with `capabilities.ground` **with the caller's permissions**, calls capability `assistant` at classification `confidential`, stores user and assistant `AiMessage` rows (blocked replies stored with `block_reason`). |
| Grounding | First the model picks up to 3 reports from the catalog of the report builder (`services/ai/lookup.py`, `choose`); `report_builder.validate` accepts or refuses each one, and a reply with no usable report is sent back once with the reason. VEYRS runs them with the caller's permissions, at most 25 rows each (a name matches by its text, whatever its capitals), and the rows are the facts of the answer. Identifiers in the question (a CVE, an address, a host name; six at most) are also looked up with `search.search(..., limit_per_type=5)`, the code path of the search page: every kind of record and ordinary words too when no report gave a row, and only the CVE or the asset itself when one did. When no model could pick, the filters that `nlquery.heuristic_parse` reads in the question, or an overview (`lookup.OVERVIEW`). What a TLP:AMBER or TLP:RED advisory brought is left out of rows and of counts. |
| What people wrote | With the reports the model gives up to ten words to look for, in English and in the language of the question. `recall.search` (`services/ai/recall.py`) looks for them, and for the identifiers of the question, in ticket comments and resolutions, the notes a person left on a finding (accepted risk, false positive, new score), triage notes, the risk register, published knowledge articles, and the text and notes of documents: at most 4 of each and 10 in total. It reads the tables themselves with PostgreSQL full-text search, so a new comment counts at once, a deleted one is gone at once, and nothing has to be indexed or installed. Each source needs its own read permission. Left out: TLP:AMBER and TLP:RED, documents classified `restricted`, a text that gives orders to a model, cases, and earlier answers of the assistant. It matches words and not meaning, and accents count. The texts go to the model fenced, as third-party content, and are used first for how and why; figures come from the reports. |
| Model calls | Two per question (picking, answering), three when the first pick is refused. Each one is in the audit and counts in the daily call limit. |
| Shown | `facts.records` of the answer is the text the model received, what people wrote under *WRITTEN IN VEYRS*; the console shows it under *VEYRS data behind this answer*. |
| No model | `degraded: true` with `degraded_reason`: the policy, no provider, or the error of the provider. The console shows it under the answer. |
| Privacy | Threads are private: another user's thread returns 403 `not your conversation` unless the caller is superuser; the list shows only the caller's own threads (all for superusers). |
| Permissions | `ai:read` |
| Data | `ai_conversations`, `ai_messages`, `ai_audit_log` |
| Errors | 404 `conversation not found`; 403 `not your conversation`. |
| Defect (fixed in 0.41.0) | `list_conversations` and `ai_audit` now return the real table count in `total`, and `Page` derives `page`/`size` from `limit`/`offset`. |
| Status | Verified (`tests/test_phase6_ai.py`) |

### AI audit trail

| Item | Detail |
|---|---|
| What | `GET /ai/audit?decision=&limit=&offset=` (limit 1-500, default 100). |
| How it works | Lists `ai_audit_log` newest first: capability, provider, model, `external`, `data_classification`, `decision` (`allowed`, `degraded`, `blocked`), `block_reason`, tokens, redaction report, `prompt_digest`. |
| Permissions | `audit:read` (not `ai:read`) |
| Status | Verified (`tests/test_phase10_hardening.py`); the console *AI audit* tab reads the latest 50 |

### Guardrail dry run

| Item | Detail |
|---|---|
| What | `POST /ai/scan` body `{"text": "..."}` (model `ScanTextIn`: `text` only, another key is refused with 422; text truncated at 100 000 chars). |
| How it works | `guardrails.sanitize` runs and only the **report** is returned (`report, has_secrets, has_pii, injection_score, injection_detected, would_block`); the redacted text is deliberately not returned so the endpoint cannot be used to confirm a guessed secret. |
| Permissions | `ai:read` |
| Exceptional | A non-object body, a non-string `text` or an unknown key yields 422; a missing or null `text` scans an empty string. |
| Status | Verified (`tests/test_phase6_ai.py`) |

## Configuration

| Setting | Default | Effect |
|---|---|---|
| `ai_allow_external` | false (`config.py:165`) | Default `allow_external` for tenants with no policy row |
| `ai_allow_local` | true | Default `allow_local` |
| `ai_max_data_classification` | `internal` (`config.py:167`) | Default local classification ceiling |

Full list: [../reference/configuration.md](../reference/configuration.md).

## Errors summary

| Code | Conditions |
|---|---|
| 401 | Missing or invalid credentials. |
| 403 | Missing route permission; team-scoped principal (any `/ai/*`); another user's conversation. |
| 404 | Finding, conversation or provider not found. |
| 409 | Provider slug exists. |
| 422 | Invalid policy/provider values; body validation. |
| 200 with `decision: blocked` | Capability disabled, missing capability permission, prompt too large, daily limit, injection, no eligible provider is **degraded**, not blocked. |
