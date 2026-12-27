---
title: AI security
purpose: Explain how VEYRS uses language models without giving them authority, and which guardrails, ceilings and audit records apply.
scope: The AI gateway, guardrails, classification ceilings, grounding, closed query grammar, retrieval and audit at 0.91.0; the choice of models and provider hosting are not covered.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/services/ai/gateway.py, backend/veyrs/services/ai/guardrails.py, backend/veyrs/services/ai/providers.py, backend/veyrs/services/ai/nlquery.py, backend/veyrs/services/ai/capabilities.py, backend/veyrs/services/cvss_assist.py, backend/veyrs/services/search.py, backend/veyrs/models/ai.py, backend/veyrs/models/audit.py, backend/veyrs/api/v1/ai.py, backend/veyrs/security/scope.py, backend/veyrs/config.py, tests/test_phase6_ai.py]
related: [security/security-architecture.md, security/authorization.md, THREAT_MODEL.md, SECURITY.md]
---

# AI Security

How VEYRS uses models without giving them authority. Spec section 20. Source references are to `backend/veyrs/services/ai/` unless stated otherwise; the gateway entry point is `gateway.invoke` (`gateway.py:231`).

## The one rule

**AI is a client of VEYRS, never a privileged path into it.**

Every AI feature can only see what the *asking human* could already see, can
only phrase what VEYRS already computed, and can only recommend — never act.

## The gateway

Nothing calls a provider directly. `services/ai/gateway.invoke()` is the single
door. It first refuses every call while the `ai` module is switched off for the
installation (blocked and audited, `gateway.py:268`), then runs eight steps in
order: capability, authorization (the permission the capability maps to;
`risk_explanation` requires `risk:read`, the same permission a human needs to open
the risk page), budget, sanitization, provider selection by classification, call
or degrade to the deterministic backend, output guard, audit of allowed, degraded
**and blocked** calls. Each step with its code and defaults is described once, in
[AI gateway, The gateway pipeline](functional/ai.md#the-gateway-pipeline).

Policy refusals are *results*, not exceptions. A blocked call must be visible to
the caller and to the auditor.

The capability list is closed: `AiCapability` has 13 values, each mapped to the
permission the caller must hold (`CAPABILITY_PERMISSION`,
`backend/veyrs/models/ai.py:41-80`); any other name raises before a model is
asked. Nine of them have a caller: `cve_analysis`, `risk_explanation`,
`remediation_advice`, `ticket_draft`, `suggest_team`, `threat_summary`,
`nl_search` and `assistant` (`services/ai/capabilities.py`, `api/v1/ai.py`), and
`advisory_analysis` (the CVSS bulletin assistant, `services/cvss_assist.py:351`).
`document_analysis`, `article_draft`, `classify_vulnerability` and
`classify_product` are declared with their permissions but no code invokes them,
so naming them in `disabled_capabilities` changes nothing today.

Two things are policy switches and one is not. `redact_secrets`, `redact_pii`
and `block_on_injection` are per-tenant policy fields (all on by default); a
tenant administrator with `ai:admin` can turn them off. The output guard in step
7 has no switch (`guardrails.scan_output`). With no provider configured, or none
eligible under policy, the deterministic backend answers and the result is
labelled `degraded`.

## Data classification ceilings

Each tenant sets the highest classification permitted to reach each provider
class:

| Setting | Default | Meaning |
|---|---|---|
| `allow_external` | **false** | Nothing leaves the perimeter at all |
| `allow_local` | true | On-premise models permitted |
| `max_external_classification` | `public` | Ceiling for external providers |
| `max_local_classification` | `internal` | Ceiling for local providers |

Classification is ordered `public < internal < confidential < restricted`, and
it is the *same* enum as asset data classification — one concept, not two copies
that drift.

Risk explanations, remediation advice and ticket drafts are classified
`confidential` (`capabilities.py:262,308,574`); CVE analysis, team suggestion,
threat summaries and natural-language search are `internal`
(`capabilities.py:161,349,422,467`).
The CVSS bulletin assistant's `advisory_analysis` is `internal`
(`services/cvss_assist.py:358`) and the assistant (`POST /ai/ask`) is
`confidential` (`api/v1/ai.py:575`). Since 0.63.0 the four finding-based
capabilities (risk explanation, remediation, team suggestion, ticket draft) are
`restricted` for a finding that comes from a TLP:AMBER or TLP:RED vendor
advisory, so it can reach local models only, and only when the local ceiling is
`restricted` (`_classification`, `capabilities.py:208-213`). Under the default policy (external ceiling
`public`) none of them can reach an external provider. Test:
`test_confidential_data_cannot_reach_an_external_provider`
(`tests/test_phase6_ai.py:240`).

**A hosted vendor cannot be relabelled internal.** An administrator may mark a
self-hosted vLLM endpoint internal; marking an `anthropic`, `openai` or `gemini`
endpoint internal has no effect, because that is not a local decision to make
(`services/ai/providers.py:523`, `INHERENTLY_EXTERNAL`).

The installation-wide defaults come from `VEYRS_AI_ALLOW_EXTERNAL` (false),
`VEYRS_AI_ALLOW_LOCAL` (true) and `VEYRS_AI_MAX_DATA_CLASSIFICATION` (`internal`)
and apply to any tenant without a saved policy (`get_policy`, `gateway.py:88-121`;
`backend/veyrs/config.py:165-167`).

## Guardrails

`services/ai/guardrails.py`.

### Secret detection

AWS keys, GitHub/Slack/OpenAI/Anthropic/Google tokens, JWTs, private key blocks,
basic-auth URLs, database connection strings, and `password: ...` assignments.
Ordered most-specific first so the audit record names the precise vendor.

Redaction runs on the way **in**, before provider selection, and again on the way
**out** — a model can echo a secret it saw in context, and there is no policy
switch that makes rendering a live credential into a browser acceptable.

### PII detection

Email, IBAN, credit card, US SSN, Swiss AHV, international phone numbers.

Card numbers pass a **Luhn check** before redaction. Without it, `CVE-2026-0001`
style identifiers and 16-digit build numbers were redacted as card data — the
analyst's own query disappeared from the prompt.

### Infrastructure redaction

RFC1918 addressing is stripped on egress to an external provider even when the
classification ceiling permits the call. Internal topology is not PII, but it is
disclosure.

### Prompt-injection detection

Weighted signals, not a single regex — any one appears in legitimate security
writing ("the exploit instructs the system to…"), but the combination does not:

| Signal | Weight |
|---|---|
| override_instructions ("ignore all previous instructions") | 5 |
| chatml_marker (`<\|im_start\|>`) | 5 |
| exfil_request ("list all customer credentials") | 5 |
| system_prompt_probe | 4 |
| tool_forgery | 4 |
| role_hijack ("you are now…") | 3 |
| fake_role_marker (`### system:`) | 3 |
| encoded_payload | 2 |

Score ≥ 5 blocks under default policy. Injection is **never silently stripped**:
quietly sanitising an attack hides an attack in progress. The attempt is audited
either way.

### Fencing

Ingested third-party content is wrapped in markers the content cannot close —
they are stripped from the body first, so a crafted advisory cannot end the
fence early and have its tail read as instructions. The system prompt declares
fenced text to be data.

## Grounding — the anti-hallucination design

Every capability follows the same shape:

```
gather facts from the database (already tenant- and permission-scoped)
  → render them into a `VEYRS FACTS:` block
    → ask the gateway to narrate/structure them
      → return BOTH the computed facts and the narrative
```

The numbers an analyst acts on — CVSS, EPSS, KEV, risk score, affected asset
count — are **always computed by VEYRS**. The model contributes prose and
prioritisation language.

If no model is reachable, the deterministic provider re-presents the facts
unchanged and the answer is labelled `degraded`. The feature never fabricates and
never disappears.

Prompts explicitly forbid inventing CVE identifiers, CVSS vectors, EPSS values,
affected versions or regulatory requirements.

## Structured output is validated, never trusted

- **Natural-language search** — the model emits JSON against a closed grammar
  (`services/ai/nlquery.FIELDS`). Every field, operator and value is validated;
  an unknown field yields an error, not a query. VEYRS compiles the SQL itself
  and appends the tenant predicate unconditionally. `GET /ai/search/grammar`
  publishes the entire allowed surface so users can verify it.
- **Team suggestion** — the model picks from the tenant's *actual* team list. A
  hallucinated team is rejected with a reason rather than silently ignored.
- **Ticket draft** — returned as a DRAFT. AI never creates the ticket; the
  caller does, through the normal authorized endpoint with the normal audit
  trail.

## Retrieval

The assistant grounds on the report builder, on `services/search.search()` and on the
parser of natural-language search — the **same** permission-aware functions a human uses
(`capabilities.ground`) — and on what people wrote in VEYRS (`services/ai/recall.py`). The model names the
reports it wants from a closed catalog (`services/ai/lookup.py`); `report_builder.validate`
refuses any table, field, operator or value outside it, each table needs the permission of its
own list page, and values reach the database only as bound parameters. The model sees the
question and the catalog before it picks, and no record. Findings of
a TLP:AMBER or TLP:RED advisory, their vulnerabilities and their tickets are left out, of
counts too, because the assistant's classification is `confidential` and theirs is `restricted`. That is how "AI must never bypass VEYRS authorization" is satisfied
structurally rather than by promise.

`recall.search` has its own statements, one for each source (`recall.SOURCES`), and each one
names the organization, the read permission of its page and, for a module that can be switched
off, the module. Documents classified `restricted` and what a TLP:AMBER or TLP:RED advisory
brought are left out, a knowledge article keeps its own `required_permissions`, and a caller
limited to teams gets nothing. The texts are written by people, so they go to the model fenced
as third-party content. One that gives orders to a model is left out and logged, because the
gateway would refuse the whole question for it. There is no copy and no vector index: a
deleted comment or a withdrawn permission counts from the next question.

Conversations record a snapshot of the asker's permissions and are private to
their author: another user's questions reveal what they were investigating.
Accounts with `users.is_superuser` can list and open any conversation of their
tenant; holders of the `platform:admin` permission cannot
(`backend/veyrs/api/v1/ai.py:599,640,663`).

AI routes are refused outright to team-restricted principals (`ai` is in
`REFUSED_TAGS`, `security/scope.py:104`), because the assistant cannot narrow its
answers to a team. Global search, which the assistant's retrieval is modelled on,
has been team-scoped since 0.41.0 (R-03; see [Authorization](security/authorization.md#5-team-scope)).

## No tool calling

VEYRS does not expose provider-native tool calling to tenants. The reports the assistant picks
are read-only data that VEYRS validates and runs itself. A model that can
invoke tools inside a multi-tenant security product is an authorization boundary
made of prose.

## Audit

`ai_audit_log` records, per call: capability, provider, model, whether it was
external, data classification, decision (`allowed | degraded | blocked`), block
reason, token counts, duration, the redaction report, and, for allowed and
degraded calls, a **digest** of the prompt (`backend/veyrs/models/audit.py:93`,
`gateway._finish`). The prompt itself is not stored.

`GET /ai/audit` exposes it, filterable by decision, and requires `audit:read`. `POST /ai/scan` (`ai:read`) lets an
operator dry-run the guardrails on arbitrary text — answering "would this
document be allowed out?" before enabling an external provider. It returns the
report only, never the redacted text, so it cannot be used as an oracle to
confirm a guessed secret.

## Configuration

```bash
PUT /api/v1/ai/policy
{
  "allow_external": false,
  "allow_local": true,
  "allowed_providers": ["local-ollama"],
  "allowed_models": ["qwen3:32b"],
  "max_external_classification": "public",
  "max_local_classification": "confidential",
  "redact_secrets": true,
  "redact_pii": true,
  "block_on_injection": true,
  "disabled_capabilities": ["ticket_draft"],
  "daily_call_limit": 2000
}
```
