---
title: Architecture
purpose: Single-document narrative of how VEYRS is structured, why, and how it is deployed; the entry point to the detailed architecture set.
scope: Product architecture, bounded contexts, engines, AI, compliance and both deployment shapes at 0.93.0; diagrams, import graph, data flows and sequences are in the architecture/ folder.
version: 0.93.0
verified: 2026-12-20
status: Implemented
sources: [backend/veyrs/main.py, backend/veyrs/modules.py, backend/veyrs/api/v1/notification_admin.py, infrastructure/nginx-veyrs-web.conf, infrastructure/nginx-veyrs-docs.conf, backend/veyrs/engines/cvss/__init__.py, backend/veyrs/engines/cvss/common.py, backend/veyrs/engines/risk.py, backend/veyrs/services/risk.py, backend/veyrs/services/intelligence.py, backend/veyrs/services/sla.py, backend/veyrs/models/sla.py, backend/veyrs/services/workflow.py, backend/veyrs/models/workflow.py, backend/veyrs/services/notifications.py, backend/veyrs/services/digest.py, backend/veyrs/services/search.py, backend/veyrs/services/threatintel.py, backend/veyrs/services/documents.py, backend/veyrs/models/knowledge.py, backend/veyrs/services/compliance.py, backend/veyrs/services/ai/providers.py, backend/veyrs/models/ai.py, backend/veyrs/services/tick.py, backend/veyrs/config.py, scripts/sync-intel.sh, docker/compose.yaml, docker/tick.sh, docker/veyrs-docker.sh, install.sh, tests/test_cvss_official.py]
related: [architecture/overview.md, architecture/c4.md, architecture/dependencies.md, architecture/data-flows.md, architecture/sequences.md, architecture/deployment.md, executive/overview.md, reference/glossary.md]
---

# Architecture

VEYRS — Unified Cybersecurity Risk Management. Checked against the code of 0.93.0.

> [!NOTE]
> This page is the narrative. The detailed set is in `architecture/`: [overview](architecture/overview.md) (layers, processes, patterns), [C4](architecture/c4.md), [dependencies](architecture/dependencies.md), [data flows](architecture/data-flows.md), [sequences](architecture/sequences.md) and [deployment](architecture/deployment.md). Terms: [glossary](reference/glossary.md).

## 1. Executive architecture

VEYRS answers one question that no single tool in a normal security stack
answers: **which of the thousands of things wrong with our estate actually
matter this week, who owns them, and can we prove we acted?**

A scanner tells you what is broken. A CMDB tells you what you own. A ticketing
system tells you what someone is working on. A GRC tool tells you what you
claimed at audit time. None of them share a spine, so the join is done by hand,
in spreadsheets, monthly. VEYRS *is* that spine:

```
CVE → Product → Version → Asset → Criticality → Exposure → EPSS → CVSS v4 →
KEV → Threat Intel → VEYRS Risk → Team → Ticket → SLA → Escalation → Change →
Remediation → Verification → Compliance Evidence → Audit
```

Everything else in this document exists to make that chain traversable in both
directions, in one query, per tenant.

**What VEYRS replaces:** the spreadsheet that reconciles scanner output against
the asset register; the manual triage meeting; the quarterly evidence hunt
before an audit.

**What VEYRS does not replace:** the scanner itself, the CMDB of record, or the
enterprise ITSM. It integrates with all three.

## 2. Product architecture — bounded contexts

| Context | Owns | Talks to |
|---|---|---|
| Identity & tenancy | organizations, users, teams, roles, API keys | everything |
| Global intelligence | CVE, CWE, CPE, EPSS, KEV, vendor/product catalogue | correlation |
| Asset management | assets, installed products, business services | correlation, risk |
| Vulnerability management | vulnerabilities, findings, lifecycle | risk, ITSM, compliance |
| Risk | scoring engine, profiles, score history | findings, reporting |
| ITSM | tickets, ITIL type graphs, external links | findings, SLA |
| SLA & escalation | policies, due dates, ladders | findings, notifications |
| Workflow | definitions, runs, allow-listed actions | everything (as triggers) |
| Threat & document intelligence | sources, articles, documents, chunks | correlation, AI |
| Knowledge | versioned articles, revisions | search, AI |
| AI | policy, providers, capabilities, conversations | search (retrieval only) |
| Compliance | frameworks, controls, implementations, evidence, assessments | findings, assets |
| Integrations | importers, ITSM connectors | findings, tickets |
| Reporting | report specs, renderers, section exports and report schedules (0.86.0) | all read paths |
| Optional modules | 23 feature packages under `backend/veyrs/features/` (events, detection, cases, sentinel, easm, attack_paths, bizservices, tip, hunting, ueba, sbom, cloud, identity, secrets_exposure, intel_plus, soar, remediation_plus, changes, grc, dashboards, xdr, ip_blocking, dns_review), discovered by `backend/veyrs/modules.py`; each brings its own models, routes, jobs and units and answers 404 while switched off (`modules.py:273-303`) | the core contexts above |

Global intelligence is **shared** across tenants — CVE-2021-44228 is the same
document for everyone. Every other context is tenant-owned.

## 3. Component architecture

```
                    nginx (:80, /api → :8000, static console)
                              │
                    ┌─────────▼──────────┐
                    │  veyrs-api         │  uvicorn × 4 workers
                    │  FastAPI           │  127.0.0.1:8000
                    └───┬────────────┬───┘
                        │            │
        ┌───────────────▼──┐    ┌────▼───────────┐
        │ PostgreSQL ≥ 15  │    │ Redis          │
        │ 245 tables +     │    │ rate-limit,    │
        │ security_events; │    │ MFA/SSO state, │
        │ 215 FORCE RLS    │    │ event streams  │
        └──────────────────┘    └────────────────┘
        ┌──────────────────────┐  ┌────────────────┐
        │ veyrs-intel-sync     │  │ AI providers   │
        │ veyrs-digest         │  │ Ollama (local) │
        │ veyrs-jobs           │  │ or external    │
        │ veyrs-modules-sync   │  └────────────────┘
        │ veyrs-diagnose       │
        │ veyrs-tls-sync       │
        │ systemd timer ticks  │
        ├──────────────────────┤
        │ module workers:      │
        │ ingest, soar,        │
        │ sentinel responder   │
        ├──────────────────────┤
        │ veyrs-agent          │
        │ scanner runner       │
        └──────────────────────┘
```

**There is no Celery and no message broker.** Earlier revisions of this
document drew a `veyrs-worker` running Celery for feed sync, SLA sweeps and
escalation; it never existed — `celery` is not in `requirements.txt`, nothing
in `backend/` imports it, and no such unit is installed
(`tests/test_docs_are_current.py` fails if this claim comes back). Background
work is a CLI invocation on a systemd timer tick (or a container loop), long
console writes are in-process background jobs, and the only Redis queue is the
`events` module's ingest stream. Which process does what:
[architecture overview §3](architecture/overview.md#3-process-model).

Layering rule, enforced by review and by import direction:

```
api/v1/*        HTTP, authorization decorators, schemas
  services/*    business logic, one module per context
    engines/*   scoring: CVSS calculators, risk formula
      models/*  SQLAlchemy declarative
```

`services/` never imports `api/`, and the CVSS calculators import only each
other, which is what lets them be validated against 4,379 official vectors with
no database in the loop. The measured import matrix and the deviations from the
picture (`engines/risk.py`, `security/` importing services, four module APIs
importing `api.v1`) are in
[architecture overview §1.1](architecture/overview.md#11-real-import-direction).

## 4. CVSS_ENGINE

`backend/veyrs/engines/cvss/` — `v2.py`, `v3.py`, `v4.py`, `v4_tables.py`, `common.py`.

Each version module provides `score(vector)`; the package (`engines/cvss/__init__.py`)
detects the version and offers `score`, `validate`, `generate`, `explain`,
`compare` and `metric_catalogue`, with vector parsing in `common.parse_vector`.
Not a lookup table, not an approximation — the published algorithms.

- **v2** — base, temporal, environmental per the FIRST v2.0 guide.
- **v3.0 / v3.1** — base, temporal, environmental; the two revisions differ in
  the scope-changed roundup, and both are implemented separately.
- **v4.0** — the MacroVector approach: the vector maps to one of 270
  equivalence classes, the class carries a published score, and the final score
  interpolates by severity distance. The macrovector tables (`v4_tables.py`) are
  a **verbatim copy of FIRST's reference calculator data** (`cvss_lookup.js`,
  `max_composed.js`, `max_severity.js`), not hand-derived. No regeneration
  script ships: the file header says to re-transcribe the three files and re-run
  the official vectors (`tests/test_cvss_official.py`).

**Rounding:** v4 uses half-up rounding to one decimal (`Decimal`), not Python's
default banker's rounding. This is not pedantry — it moved 43 of 1,058 official
vectors by exactly 0.1 (`engines/cvss/common.py:105-115`).

Validation: `tests/test_cvss_official.py` runs the full published vector corpus:
729 v2 + 2,592 v3 + 1,058 v4 = **4,379 vectors** (`tests/fixtures/cvss_official_v*.txt`),
all passing in the full test run of 2026-12-19 (`site/devref/data/results.json.gz`).

## 5. EPSS_ENGINE

`services/intelligence.py` ingests the daily EPSS CSV into `epss_scores`
(current) and `epss_history` (daily snapshots, so the trend the spec asks for is
real data rather than a redrawn line). Ingestion is idempotent and watermarked
through `feed_runs`.

EPSS enters risk as *likelihood*, never as severity. A 9.8 CVSS with EPSS 0.001
and a 6.5 with EPSS 0.94 are different problems, and the engine says so.

## 6. CISA KEV

`kev_entries` carries the catalogue including `date_added`, `due_date`,
`required_action` and `known_ransomware` (`models/intelligence.py:289-292`). KEV is not a scoring input that gets
averaged away — it applies a **floor** in the risk engine. Known exploitation is
a fact, not a probability. The `intel.kev_added` workflow trigger fires when a
re-score finds a finding newly in KEV (`services/risk.py:175-192`; see §9).

## 7. Risk engine

`engines/risk.py`. Four sub-scores (0–100), then a weighted overall, then policy
adjustments.

| Sub-score | Answers | Principal inputs |
|---|---|---|
| Technical | how bad is the flaw | CVSS (newest revision wins) |
| Exploitability | how likely is it to be used | EPSS, KEV, exploit maturity, exposure duration |
| Business | what does it threaten | asset criticality, data classification, business service, environment |
| Exposure | how reachable is it | internet exposure, attack vector, privileges/UI required, compensating controls |

Policy adjustments, all configurable without touching code (defaults in
`DEFAULT_OPTIONS`, `engines/risk.py:67-74`):

- `kev_floor` — a KEV vulnerability can never score below this (default 75).
- `internet_kev_floor` — internet-facing **and** KEV: a higher floor still (default 90).
- `active_exploitation_floor` — a floor for findings with evidence of active exploitation (default 80).
- `age_penalty` — an open finding accrues risk: `age_penalty_per_30d` points
  (default 3) per full 30 days since detection, doubled once its SLA has
  passed, capped at `age_penalty_cap` (default 15). Ignoring something does not
  make it safer.
- `control_credit` — documented compensating controls reduce **Exposure Risk
  only**, by at most `control_credit_cap` (default 0.5). A WAF does not unpatch a bug.

Every score carries an `explanation` listing each factor with its raw value,
weight and points, so "why is this critical?" is answered from stored data
rather than re-derived by the UI.

## 8. Risk profiles

Built-in (`BUILTIN_PROFILES`, `engines/risk.py:234`): `balanced` (the default),
`technical-security`, `executive-risk`, `internet-exposure`, `compliance`. Each is a
weight vector plus options, stored as rows. Organizations create their own; no
deployment is needed to change how risk is calculated.

## 9. Workflow engine

`services/workflow.py`. A definition is an ordered list of steps; a step is a
named action plus a JSON config. **Every action a workflow can take is an entry
in the `ACTIONS` registry** (six: `create_ticket`, `notify`,
`transition_finding`, `tag_asset`, `set_priority`, `comment`), reviewed like any
other code. There is no `eval`, no expression language, no tenant-supplied
code. A rules engine that can run arbitrary logic inside a multi-tenant
security product is an attack surface, not a feature.

Nine triggers are declared (`TriggerType`, `models/workflow.py:25-38`) and at
0.93.0 every one has a caller: `finding.created` and `finding.state_changed`
(`services/correlation.py`), `finding.risk_changed` and `intel.kev_added`
(on a re-score, `services/risk.py:175-192`), `sla.warned`, `sla.breached`,
`sla.escalated` (`services/sla.py`), `ticket.created` and
`ticket.state_changed` (`api/v1/tickets.py:279,716`). `schedule` and `manual` were
removed in 0.41.0 because nothing fired them; rows that already carry them are
left untouched and never run.

The `notify` action reaches people in-app and by e-mail, and, since 0.93.0,
the organization's outbound webhooks: `TRANSPORTS` has `in_app`, `email` and
`webhook` (`services/notifications.py:501-506`). A `notify` step whose channels
include `webhook` queues one row per enabled `webhook_endpoints` row subscribed
to the event (`queue_webhooks`, `services/notifications.py:418-446`;
`services/workflow.py:206-212`); the dispatcher POSTs it as JSON, signed with
`X-VEYRS-Signature` when the endpoint has a secret, re-checking the URL with
`net_guard` on every attempt and retrying a non-2xx on the next pass
(`_send_webhook`, `services/notifications.py:449-498`). Endpoints and the
per-organization template overrides are managed under
`/api/v1/notifications/webhooks` and `/notifications/templates`
(`api/v1/notification_admin.py:123-324`). There is no Slack or Teams channel;
the SOAR module's webhooks are inbound triggers, and ITSM connectors call their
own ticketing APIs. Behaviour: [notifications and digest](functional/notifications-digest.md).

## 10. SLA and escalation

Policies are data: severity/CVSS/EPSS/KEV/criticality/exposure conditions map to
a duration. Enabled policies are walked in `priority` order (then creation time);
the first one whose conditions match, or that is flagged default, wins; if none
qualifies, the last one in that order applies (`resolve_policy`,
`services/sla.py:240-259`). "Most specific first" is therefore something an
administrator expresses through `priority`, not something the engine infers.
Only `remediate_within_hours` sets the deadline (`sla_due_at`,
`services/sla.py:330`);
the fields `triage_within_hours` and `verify_within_hours` (`models/sla.py:45-46`) are
stored, seeded and writable through the policy API, but no deadline logic reads
them. Escalation ladders are separate `escalation_policies` rows: ordered levels
of `after_hours` (counted from the SLA deadline) and `notify` targets (`team`,
`team_manager`, `security_manager`, `ciso`, `role:<slug>`), which
`resolve_escalation_recipients` (`services/sla.py:519`) turns into users, with
an optional per-name override in `targets` (`models/sla.py:59-83`).
`sla.breached`, `sla.escalated` and `finding.kev_detected` notifications cannot
be muted by user preference — that is the point of them (`UNMUTABLE_EVENTS`,
`services/notifications.py:48`). SLA and workflow notifications carry the
console page of the finding or ticket (`console_link`,
`services/notifications.py:147-155`; `services/sla.py:559`,
`services/workflow.py:113,121`): absolute (`<base>/#/findings/<id>`) when
`VEYRS_PUBLIC_BASE_URL` (`public_base_url`) is set, which production refuses to
run without (`config.py:331-332`), otherwise the relative `/#/findings/<id>`;
before 0.93.0 the link was the bare `/findings/<id>`, which the
fragment-routed console did not open. The digest's triage link uses the same
setting (`services/digest.py:363`). The SLA sweep itself
(`veyrs run-sla`) runs in the hourly work of the intelligence tick, not on a
timer of its own.

## 11. AI architecture

See [AI Security](AI_SECURITY.md) for the guarantees. Structurally:

```
api/v1/ai.py          HTTP + authorization
  capabilities.py     grounded features (facts computed by VEYRS, prose by model)
    gateway.py        THE single door: policy, sanitize, select, degrade, audit
      providers.py    OpenAI-compatible | Anthropic | Gemini | Ollama | deterministic
      guardrails.py   secret / PII / prompt-injection detection
    nlquery.py        natural language → validated structured query
```

The deterministic provider is a first-class degraded mode, not a mock: with no
model reachable, capabilities still answer from VEYRS data and label themselves
degraded. The `AiCapability` enum declares 13 capabilities, each mapped to the
permission a caller must hold (`models/ai.py:47-80`); four of them,
`document_analysis`, `article_draft`, `classify_vulnerability` and
`classify_product`, have a permission mapping but no implementation calls them.

## 12. Threat and document intelligence

Sources → articles → extracted entities → correlation → findings. Articles are
ranked by relevance to *your* inventory, weighted by source trust, so a vendor
PSIRT and a random blog are not treated alike (`services/threatintel.py:54-141`).
Articles enter through `POST /api/v1/intel/articles`. The per-tenant source
registry (`threat_sources`: kinds such as `rss`, `atom`, `json`, `misp`,
`opencti`) stores a `poll_interval_minutes` that nothing reads: no poller fetches
those sources. Installation-wide polling of vendor advisories, including vendor
RSS feeds, is done by the optional `intel_plus` module
(`features/intel_plus/sources.py:635-646`).

Documents (PDF, DOCX, HTML, XML, CSV, JSON) are extracted, classified, mined for
entities and correlated. **Entity extraction is deterministic parser work, not a
model task** — "which CVEs does this advisory mention" must be reproducible and
complete, not probabilistic. Only the extracted text, hash and metadata are kept:
the uploaded bytes are discarded after extraction, and `documents.storage_key`
is never written (`models/knowledge.py:136`). A PDF with no text layer is marked
`needs_ocr`; there is no OCR step (`ocr_used` is always false,
`services/documents.py:362-373`).

Search is lexical (`ILIKE` over the searchable fields, tenant-, permission- and
team-scoped, `services/search.py:69`). `GET /api/v1/search/semantic` exists, but
no vector backend ships, so it always answers from the lexical search with
`mode: lexical` (§15).

## 13. Compliance

Built-in frameworks and controls are global reference data; an organization may
also add its own frameworks (`compliance_frameworks.organization_id`, nullable,
`models/compliance.py:96-98`). Implementations, evidence and assessments are
tenant-owned. Twelve automated signals compute evidence from live data and report
their own derivation (`AUTOMATED_SIGNALS`, `services/compliance.py:453-466`). Since 0.90.0 a
signal only records evidence, valid for 7 days (`FEED_WINDOW_DAYS`), and never
changes a control's state (`refresh_automated_evidence`, `services/compliance.py:544-553`);
with the optional `grc` module on, the posture counts only collectors whose
modules are switched on (`REQUIRES`, `features/grc/evidence.py:46`). See
[Admin Guide](ADMIN_GUIDE.md).

## 14. Deployment architecture

The API is stateless, all state is in Postgres and Redis (plus the update staging directory),
configuration is environment-driven, and probes are separated into liveness
(`/healthz`, answers 200 from a process that has lost its database) and
readiness (`/readyz`, answers 503 when Postgres or Redis is down). Those three
properties are what make both shapes below the same system.

There are two supported shapes, and they are not interchangeable.

### 14.1 Host install — `install.sh`

One script, three distribution families (Debian/Ubuntu, openSUSE/SLES,
RHEL/Rocky/Alma). systemd owns the processes: the API unit, the updater path
unit and the timer ticks (intel, digest, jobs, modules-sync, tls-sync,
diagnose); the module worker units are installed but started only by
`veyrs-modules-sync`, the database-host backup units only with
`--with-backup-timers`, and the scan agent by hand. nginx serves the console
and proxies `/api/`. Postgres and Redis may be local or remote — **in
production they are remote**: the application runs on one node and the
database on another so that the standby pair means something. Units, files,
ports and the HA split: [deployment architecture §2](architecture/deployment.md#2-native-deployment);
steps: `INSTALL.md` in the repository root.

### 14.2 Container stack — `docker/compose.yaml`

Single node, one compose project, intended for **evaluation and development**.
It is not a smaller production: collapsing the application and the database
into one project is exactly the coupling the production topology exists to
avoid. Its load-bearing decisions: the application role is created
`NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS` (a superuser would bypass
row level security, forced on 215 relations: 214 of the 245 ORM tables plus the
partitioned `security_events`); only `console` publishes a port; only `init`
holds the PostgreSQL superuser credentials; the background services run the
host's own scripts; and the `workers` and `agent` profiles are off by default.
Diagram, decision table and what is missing while a profile is off:
[deployment architecture §3](architecture/deployment.md#3-docker-compose-deployment);
operation: [Docker Compose manual](DOCKER_COMPOSE_MANUAL.md).

### 14.3 Kubernetes

Designed for it, not shipped for it: no Helm chart or manifest is in the
repository ([deployment architecture §4](architecture/deployment.md#4-choosing-a-shape)).

## 15. Technology choices

| Layer | Choice | Why |
|---|---|---|
| API | FastAPI + Pydantic v2 | Schema-first, OpenAPI for free, and validation at the boundary |
| ORM | SQLAlchemy 2.0 | Postgres RLS integration, explicit sessions |
| Database | PostgreSQL ≥ 15 | JSONB, UUID, and **Row Level Security** — the second tenant barrier |
| Cache | Redis | Rate-limit windows, MFA codes, SSO state. **Not a task queue**: the only stream is the optional `events` module's ingest buffer (Redis Streams) |
| Background work | systemd timers (host) / tick loops (containers) | Feed sync, SLA sweeps, escalation, digest. A CLI invocation on a tick, not a worker pool: the cadence is a tenant setting, so the thing that fires has no schedule of its own |
| Containers | Compose profiles | The scanner and the feed sync are opt-in, because one sends unsolicited traffic and the other starts a multi-hour NVD pull |
| Search | PostgreSQL `ILIKE` lexical search (`services/search.py`) | Lexical search must never depend on a second cluster being up |
| Event store (optional `events` module) | PostgreSQL partitioned `security_events`, or ClickHouse (`event_store`, `features/events/config.py:24`) | The event volume can leave the transactional database without a second code path |
| Vector | None shipped | `services/search.py` defines a `VectorBackend` interface with a `NullVectorBackend` default; no vector client exists in the code and only a test calls `set_vector_backend`, so `semantic_search` always falls back to lexical results (`services/search.py:259-318`) |
| Docs site | stdlib generator (`site/build.py`, about 1,150 lines), served under `/docs-center/` of the console host | A security product's docs host should not pull an npm dependency tree |

**Deviations from the requested stack, and why:** the console is a static
single-page bundle (`frontend/console/`, plain JavaScript, no build step)
served by nginx, not a framework application. There is no OpenSearch, and no
vector index ships, because an on-premise install must not lose search when a
second cluster is down.

## Related

- [Database](DATABASE.md) · [API](API.md) · [Security](SECURITY.md)
- [Threat Model](THREAT_MODEL.md) · [AI Security](AI_SECURITY.md)


## Public surfaces

A typical installation exposes these names, all resolving to the front reverse
proxy, which terminates TLS with a wildcard certificate (`*.example.com`) and
chooses a backend:

| Role | Serves | Backed by |
|---|---|---|
| Console and API (one name per application node) | Management console + API | the upstream containing both application nodes |
| Docs Center | The one documentation site, generated from `docs/`, with the product pages under `product/`: `/docs-center/` of the console name | the same upstream; `infrastructure/nginx-veyrs-console.conf` |
| Retired documentation name | A permanent redirect of every path to the same path under `/docs-center/` (the nodes' `default_server`, `infrastructure/nginx-veyrs-docs.conf`) | the application nodes |
| Retired alias | A permanent redirect to the current console name | proxy |

**Failover never touches DNS**, so no bookmark and no TTL is ever in the path of
a recovery. The console and the Docs Center are served from **both application nodes** rather
than a dedicated container: static HTML files do not justify a
machine to patch, a certificate to track and a new single point of failure.
Served from the existing upstream, the site inherits the nodes' failover for
free. (Verified on the reference installation in August 2026: 15 of 15
requests answered with one node stopped; concrete host names are in the
internal documentation, not here.)

`site/build.py` renders the Docs Center from `docs/*.md` with every absolute
URL under `/docs-center` (`--base`); `site/web/build_web.py` renders the
product site, links its documentation to the Docs Center, and imports the
former's Markdown renderer instead of copying it, so the two cannot drift into
rendering the same file differently. Builders, output and publication:
[product site and documentation site builders](frontend/sites.md).
