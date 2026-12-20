---
title: Architecture
purpose: Single-document narrative of how VEYRS is structured, why, and how it is deployed; the entry point to the detailed architecture set.
scope: Product architecture, bounded contexts, engines, AI, compliance and both deployment shapes at 0.91.0; diagrams, import graph, data flows and sequences are in the architecture/ folder.
version: 0.91.0
verified: 2026-12-20
status: Implemented
sources: [backend/veyrs/main.py, backend/veyrs/modules.py, backend/veyrs/engines/cvss/__init__.py, backend/veyrs/engines/cvss/common.py, backend/veyrs/engines/risk.py, backend/veyrs/services/risk.py, backend/veyrs/services/intelligence.py, backend/veyrs/services/sla.py, backend/veyrs/models/sla.py, backend/veyrs/services/workflow.py, backend/veyrs/models/workflow.py, backend/veyrs/services/notifications.py, backend/veyrs/services/digest.py, backend/veyrs/services/search.py, backend/veyrs/services/threatintel.py, backend/veyrs/services/documents.py, backend/veyrs/models/knowledge.py, backend/veyrs/services/compliance.py, backend/veyrs/services/ai/providers.py, backend/veyrs/models/ai.py, backend/veyrs/services/tick.py, backend/veyrs/config.py, scripts/sync-intel.sh, docker/compose.yaml, docker/tick.sh, docker/veyrs-docker.sh, install.sh, tests/test_cvss_official.py]
related: [architecture/overview.md, architecture/c4.md, architecture/dependencies.md, architecture/data-flows.md, architecture/sequences.md, architecture/deployment.md, executive/overview.md, reference/glossary.md]
---

# Architecture

VEYRS — Unified Cybersecurity Risk Management. Checked against the code of 0.91.0.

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
| Optional modules | 21 feature packages under `backend/veyrs/features/` (events, detection, cases, sentinel, easm, attack_paths, bizservices, tip, hunting, ueba, sbom, cloud, identity, secrets_exposure, intel_plus, soar, remediation_plus, changes, grc, dashboards, xdr), discovered by `backend/veyrs/modules.py`; each brings its own models, routes, jobs and units and answers 404 while switched off (`modules.py:267-297`) | the core contexts above |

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
        │ 236 tables +     │    │ rate-limit,    │
        │ security_events; │    │ MFA/SSO state, │
        │ 208 FORCE RLS    │    │ event streams  │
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
in `backend/` imports it, and no such unit is installed. Background work is
done by **systemd timer ticks** calling the CLI (`veyrs-intel-sync.timer`
every minute since 0.59.0 with the hourly work gated, `veyrs-digest.timer`
hourly, and since 0.47.0 `veyrs-jobs.timer`, which runs the due jobs of every
enabled module, and `veyrs-modules-sync.timer`, which starts the worker units
of enabled modules and stops the others), and the decision of *what is actually
due* is a database setting rather than a schedule in a unit file. Long console
writes run as **background jobs inside the API process** (0.68.0,
`services/background_jobs.py`: `Prefer: respond-async`, a `background_jobs`
row, 202 and polling), not on a broker. Redis carries rate-limit windows,
MFA codes and SSO state; the one queue in it is the `events` module's Redis
Stream between syslog/HTTP ingest and `veyrs-ingest-worker`.
`tests/test_docs_are_current.py` now fails if this claim comes back.

Layering rule, enforced by review and by import direction:

```
api/v1/*        HTTP, authorization decorators, schemas
  services/*    business logic, one module per context
    engines/*   scoring: CVSS calculators, risk formula
      models/*  SQLAlchemy declarative
```

`services/` never imports `api/`, and `models/` imports only the module
registry (`models/__init__.py:151`, to load the optional modules' tables). The
CVSS calculators (`engines/cvss/`) import only each other, which is what lets
them be validated against 4,379 official vectors with no database in the loop.
The deviations from the picture above are measured in
[architecture/overview.md](architecture/overview.md#11-real-import-direction):
`engines/risk.py` imports weight constants from `models/assets.py` and its
command-line wrapper `run_cli()` lazily imports `db`, `models` and
`services.risk` (the scoring function `evaluate()` itself is database-free);
`security/` imports four services (`services.teams`, `services.agents`, and,
inside functions, `services.trust_store` and `services.outbound_proxy`); and
four optional-module APIs import `api.v1.uploads` or `api.v1.updates`.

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
  `max_composed.js`, `max_severity.js`), not hand-derived; the regeneration
  script named in the file header, `scripts/fetch_cvss_v4_tables.py`, is not in
  the repository.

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

Built-in (`BUILTIN_PROFILES`, `engines/risk.py:170`): `balanced` (the default),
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
0.91.0 every one has a caller: `finding.created` and `finding.state_changed`
(`services/correlation.py`), `finding.risk_changed` and `intel.kev_added`
(on a re-score, `services/risk.py:175-192`), `sla.warned`, `sla.breached`,
`sla.escalated` (`services/sla.py`), `ticket.created` and
`ticket.state_changed` (`api/v1/tickets.py:239,647`). `schedule` and `manual` were
removed in 0.41.0 because nothing fired them; rows that already carry them are
left untouched and never run.

The `notify` action reaches people through the two notification transports
that exist, in-app and e-mail (`TRANSPORTS`, `services/notifications.py:387-390`);
there is no Slack, Teams or webhook channel. Outbound webhooks exist only as a
model and a helper: the `webhook_endpoints` table (`WebhookEndpoint`,
`models/workflow.py:155`)
and the helpers `sign_webhook` / `webhook_targets`
(`services/notifications.py:415-433`). No route writes that table and nothing
sends a webhook; the SOAR module's webhooks are inbound triggers, and ITSM
connectors call their own ticketing APIs.

## 10. SLA and escalation

Policies are data: severity/CVSS/EPSS/KEV/criticality/exposure conditions map to
a duration. Enabled policies are walked in `priority` order (then creation time);
the first one whose conditions match, or that is flagged default, wins; if none
qualifies, the last one in that order applies (`resolve_policy`,
`services/sla.py:240-259`). "Most specific first" is therefore something an
administrator expresses through `priority`, not something the engine infers.
Only `remediate_within_hours` sets the deadline (`sla_due_at`,
`services/sla.py:325`);
the fields `triage_within_hours` and `verify_within_hours` (`models/sla.py:45-46`) are
stored, seeded and writable through the policy API, but no deadline logic reads
them. Escalation ladders are separate `escalation_policies` rows: ordered levels
of `after_hours` (counted from the SLA deadline) and `notify` targets (`team`,
`team_manager`, `security_manager`, `ciso`, `role:<slug>`), which
`resolve_escalation_recipients` (`services/sla.py:507`) turns into users, with
an optional per-name override in `targets` (`models/sla.py:57-81`).
`sla.breached`, `sla.escalated` and `finding.kev_detected` notifications cannot
be muted by user preference — that is the point of them (`UNMUTABLE_EVENTS`,
`services/notifications.py:43`). SLA and workflow notifications carry relative
links (`/findings/<id>`, `/tickets/<id>`; `services/sla.py:547`,
`services/workflow.py:113,121`), not absolute console URLs.
`VEYRS_PUBLIC_BASE_URL` (`public_base_url`),
which production refuses to run without (`config.py:330-331`), is used only for
the digest's triage link (`services/digest.py:363`). The SLA sweep itself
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
(`features/intel_plus/sources.py:624-635`).

Documents (PDF, DOCX, HTML, XML, CSV, JSON) are extracted, classified, mined for
entities and correlated. **Entity extraction is deterministic parser work, not a
model task** — "which CVEs does this advisory mention" must be reproducible and
complete, not probabilistic. Only the extracted text, hash and metadata are kept:
the uploaded bytes are discarded after extraction, and `documents.storage_key`
is never written (`models/knowledge.py:136`). A PDF with no text layer is marked
`needs_ocr`; there is no OCR step (`ocr_used` is always false,
`services/documents.py:361-372`).

Search is lexical (`ILIKE` over the searchable fields, tenant-, permission- and
team-scoped, `services/search.py:54`). `GET /api/v1/search/semantic` exists, but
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
RHEL/Rocky/Alma), measured on five images. systemd owns the processes. The
installer sets up `veyrs-api.service`, the `veyrs-updater.path` /
`veyrs-updater.service` pair, `veyrs-intel-sync.timer` (every minute, hourly
work gated; `integrations/systemd/`) and `veyrs-digest.timer` (hourly;
`infrastructure/systemd/`), plus `veyrs-jobs.timer`,
`veyrs-modules-sync.timer`, `veyrs-tls-sync.timer` (web certificate chosen in
the console, 0.42.0) and `veyrs-diagnose.timer` (Diagnostics, 0.50.0). The
module worker units (`veyrs-ingest-syslog`, `veyrs-ingest-worker`,
`veyrs-soar-worker`) are installed but never enabled by the installer:
`veyrs-modules-sync` enables them when their module is switched on; the
Sentinel responder runs as its own user (`veyrs-responder.timer`, started by
`veyrs-modules-sync` while `sentinel` is on).
`--skip-timers` leaves out the intel, digest, jobs and modules-sync timers
(air-gapped installs). The database-host backup units (`veyrs-pgdump`,
`veyrs-pgverify`, `veyrs-replcheck`, `infrastructure/backup/`) are installed only
with `--with-backup-timers`. `veyrs-agent.service` (`integrations/veyrs-agent/`)
ships as a file and is installed by hand (`install.sh` does not install it). nginx
serves the console and proxies on port 80; TLS is added to that vhost or
terminated on a reverse proxy in front of it.
Postgres and Redis may be local or remote — **in production they are remote**:
the application runs on one node and the database on another so that the
standby pair means something. See `INSTALL.md` in the repository root.

### 14.2 Container stack — `docker/compose.yaml`

Single node, one compose project, intended for **evaluation and development**.
It is not a smaller production: collapsing the application and the database
into one project is exactly the coupling the production topology exists to
avoid.

```
                    ┌─────────────────────────────────────────────┐
  operator ────────▶│ console : nginx  (the ONLY published port,   │
  127.0.0.1:8080    │           default 127.0.0.1:8080)           │
                    │  /        the console SPA + /static tokens   │
                    │  /api/    same-origin reverse proxy ────┐    │
                    └────────────────────────────────────────│────┘
                        pinned address (VEYRS_CONSOLE_IP),   │
                        because uvicorn is told to believe   │
                        X-Forwarded-For from exactly it      │
                                                             ▼
   ┌──────────────┐  service_completed_successfully  ┌──────────────────┐
   │ init         │─────────────────────────────────▶│ api : uvicorn    │
   │ one-shot     │                                  │  4 workers, 8000 │
   │ init-db +    │                                  │  NO published    │
   │ bootstrap    │                                  │  port  ◀── the   │
   │ (idempotent) │                                  │  reason XFF is   │
   │              │                                  │  trustworthy     │
   │ ONLY holder  │                                  └────────┬─────────┘
   │ of the PG    │                                           │
   │ superuser    │                    ┌──────────────────────┤
   │ credentials  │                    │                      │
   └──────┬───────┘                    ▼                      ▼
          │                    ┌───────────────┐      ┌──────────────┐
          └───────────────────▶│ postgres : 15 │      │ redis : 7    │
                               │  superuser =  │      │  no volume — │
                               │  `postgres`   │      │  rate-limit  │
                               │  app role =   │      │  windows are │
                               │  NOSUPERUSER  │      │  derivable   │
                               │  NOBYPASSRLS  │      └──────────────┘
                               │  no published port   │
                               └───────────────┘
  ── profile `workers` ─────────────────────────────────────────────────
   ┌─────────────────────────┐   ┌──────────────────────────┐
   │ intel   tick 60s +0-5s  │   │ digest  tick 3600s+0-300s│
   │ runs scripts/           │   │ runs scripts/            │
   │   sync-intel.sh         │   │   send-digest.sh         │
   │ = veyrs-intel-sync.timer│   │ = veyrs-digest.timer     │
   └─────────────────────────┘   └──────────────────────────┘
   also in `workers`: jobs (= veyrs-jobs.timer), ingest-worker and
   soar-worker (the `events` and `soar` module workers)
  ── always on, beside api: tls (applies the console's web certificate
     into veyrs-tls, = veyrs-tls-sync.timer) ──────────────────────────
  ── profile `agent` ───────────────────────────────────────────────────
   ┌──────────────────────────────────────────────────────────────────┐
   │ agent   nuclei 3.11.1 (pinned + sha256) · corpus in a volume     │
   │ = veyrs-agent.service · deny-by-default allowlist · no NET_RAW   │
   └──────────────────────────────────────────────────────────────────┘

  volumes:  veyrs-pgdata (the installation) · veyrs-var (update staging; the
            backend writes no evidence, reports or documents to disk, although
            the compose.yaml comment says so) · veyrs-tls (the web
            certificate the console serves) ·
            veyrs-agent-home (nuclei config and template corpus)
```

Five decisions in that diagram are load-bearing:

1. **The application role is not a PostgreSQL superuser.** `POSTGRES_USER=veyrs`
   — the obvious thing — makes it one, and a superuser **bypasses row level
   security unconditionally**. `FORCE ROW LEVEL
   SECURITY` is set on 208 relations (live schema, `site/devref/data/schema.json`: 207 of the 236 ORM tables plus the
   partitioned `security_events`, whose 29 daily partitions are forced as well
   and not counted); under a superuser every policy silently stops applying. Nothing
   errors, nothing logs, `\d` still lists them. The superuser is `postgres` and
   `initdb.d/10-app-role.sh` creates the application role `NOSUPERUSER
   NOCREATEDB NOCREATEROLE NOBYPASSRLS`, owner of its own databases.
2. **Only `console` publishes a port.** That is what makes
   `VEYRS_FORWARDED_ALLOW_IPS` (the console's address, plus any `VEYRS_FRONT_PROXY_IPS`; `docker/compose.yaml:360`) meaningful: with the API
   port open, any caller could claim any source address and mint a fresh
   rate-limit identity per request, turning the credential-stuffing limit on
   `/auth/*` into decoration. The application reads only `request.client.host`,
   never `X-Forwarded-For`. HTTPS (0.57.0) does not change this: setting
   `VEYRS_HTTPS_BIND` makes `veyrs-docker.sh` add `docker/compose.https.yaml`,
   which publishes a second port on `console` only.
3. **The superuser credentials reach `init` and nothing else.** A long-lived,
   network-reachable process holding the credentials that bypass tenant
   isolation is the worst thing this stack could hand an attacker who finds an
   SSRF.
4. **The background services share the host's scripts, not a copy of them.**
   `intel` runs `scripts/sync-intel.sh` itself. The feed order (CWE names what
   NVD creates; EPSS skips CVEs it has never seen; KEV is the last word) has
   exactly one home.
5. **A tick is not a schedule.** The digest loop and timer ask hourly; the
   intel loop and timer ask every minute and run the hourly work once 55
   minutes have passed (`intel-refresh hourly-due`); the cadence lives in
   `organizations.settings.intel_schedule` and `.digest`, and the console edits
   it. An hour written into a unit file or a compose command would make a
   setting the console displays and the machine ignores.

### 14.3 What the container stack does not do

`workers` and `agent` are **off by default**, and the trade is explicit:

| Absent | Consequence |
|---|---|
| `intel` | CVE/EPSS/KEV data never refreshes and SLA deadlines stop elapsing; the hourly maintenance (notification dispatch, agent lease reaping, risk-acceptance expiry, retention) does not run. The platform keeps scoring, with full confidence, against intelligence frozen on install day; the console's intelligence health panel shows the tick as never run (`frontend/console/app.js:6248-6259`). |
| `digest` | No digest e-mail goes out; notification rows are still written (and e-mailed by the intel tick's dispatch step if `intel` runs). |
| `jobs`, `ingest-worker`, `soar-worker` | Module jobs never run; security events posted to the ingest queue wait in Redis and are not stored; SOAR playbook runs advance only on the jobs tick (every 60 s instead of 15 s), and not at all without `jobs`. |
| `agent` | No scans originate here. Jobs queue and their leases are reaped. |

`veyrs-docker.sh status` prints that table from the machine itself, filled in
from what is actually running — an operator should not have to recall which
flags they passed to `up` three weeks ago.

### 14.4 Kubernetes

Designed for it, not shipped for it: there is no Helm chart or manifest in the
repository, and secrets live in a 0600 `.env`. The API is stateless and
probe-separated; the update staging directory is node-local. See §"Kubernetes readiness" in
[Deployment](DEPLOYMENT.md).

See [Deployment](DEPLOYMENT.md), and `INSTALL.md` in the repository root.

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
| Event store (optional `events` module) | PostgreSQL partitioned `security_events`, or ClickHouse (`event_store`, `features/events/config.py:22`) | The event volume can leave the transactional database without a second code path |
| Vector | None shipped | `services/search.py` defines a `VectorBackend` interface with a `NullVectorBackend` default; no vector client exists in the code and only a test calls `set_vector_backend`, so `semantic_search` always falls back to lexical results (`services/search.py:243-302`) |
| Docs site | stdlib generator (`site/build.py`, about 1,150 lines) | A security product's docs host should not pull an npm dependency tree |

**Deviations from the requested stack, and why:** the console is a static
single-page bundle (`frontend/console/`, plain JavaScript, no build step)
served by nginx, not a framework application. There is no OpenSearch, and no
vector index ships, because an on-premise install must not lose search when a
second cluster is down.

## Related

- [Database](DATABASE.md) · [API](API.md) · [Security](SECURITY.md)
- [Threat Model](THREAT_MODEL.md) · [AI Security](AI_SECURITY.md)


## Public surfaces

A typical installation exposes four names, all resolving to the front reverse
proxy, which terminates TLS with a wildcard certificate (`*.example.com`) and
chooses a backend:

| Role | Serves | Backed by |
|---|---|---|
| Console and API (one name per application node) | Management console + API | the upstream containing both application nodes |
| Product site | Product site and user manual (static) | the same upstream |
| Docs Center | Technical documentation (static, generated from `docs/`) | application node, local files |
| Retired alias | A permanent redirect to the current console name | proxy |

**Failover never touches DNS**, so no bookmark and no TTL is ever in the path of
a recovery. The product site is served from **both application nodes** rather
than a dedicated container: a handful of static HTML files do not justify a
machine to patch, a certificate to track and a new single point of failure.
Served from the existing upstream, the site inherits the nodes' failover for
free. (Verified on the reference installation in August 2026: 15 of 15
requests answered with one node stopped; concrete host names are in the
internal documentation, not here.)

`site/build.py` renders the documentation site from `docs/*.md`;
`site/web/build_web.py` renders the product site and imports the former's
Markdown renderer instead of copying it, so the two cannot drift into
rendering the same file differently.
