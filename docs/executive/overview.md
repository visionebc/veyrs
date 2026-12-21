---
title: Executive overview
purpose: Give a decision-maker or new engineer an accurate one-page picture of what VEYRS is, what it does today, what it does not, and how it is built.
scope: Product purpose, capabilities with verification status, use cases, high-level architecture and honest limitations for version 0.93.0; detail lives in the architecture, security and operations sections.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [README.md, backend/veyrs/main.py, backend/veyrs/config.py, backend/veyrs/engines/risk.py, backend/veyrs/security/permissions.py, backend/veyrs/services/correlation.py, backend/veyrs/services/workflow.py, backend/veyrs/services/notifications.py, backend/veyrs/services/search.py, backend/veyrs/services/scanners.py, backend/veyrs/services/importers/parsers.py, backend/veyrs/models/ai.py, backend/veyrs/models/compliance.py, backend/veyrs/services/compliance.py, backend/veyrs/features/intel_plus/sources.py, backend/veyrs/features/grc/catalog/__init__.py, backend/veyrs/features/events/buffer.py, backend/veyrs/cli.py, install.sh, docker/compose.yaml, pyproject.toml, site/devref/data/schema.json, site/devref/data/routes.json]
related: [architecture/overview.md, architecture/c4.md, architecture/deployment.md, reference/glossary.md, ARCHITECTURE.md, THREAT_MODEL.md]
---

# Executive overview

## What VEYRS is

VEYRS (Unified Cybersecurity Risk Management) answers one question that scanners, asset registers and ticketing systems each answer only in part: *which of the weaknesses in our estate matter this week, who owns them, and can we prove we acted on them?*

It is a multi-tenant web application and API. It ingests vulnerability intelligence (NVD, EPSS, CISA KEV, MITRE CWE) and scanner results, matches them to the software installed on each asset, scores every finding with a transparent risk formula that includes business context, assigns ownership, enforces SLA deadlines, drives remediation through tickets, and keeps the evidence for audits. It does not replace the scanner, the configuration database of record or an enterprise ITSM; it connects to them.

The product spine, from the code's own description (`backend/veyrs/main.py`): CVE, product, version, asset, criticality, exposure, EPSS, CVSS, KEV, VEYRS risk, team, ticket, SLA, escalation, remediation, verification, compliance evidence, audit.

Licence: Elastic License 2.0 (`pyproject.toml`). Version documented: 0.93.0, re-verified against the code on 2026-12-20.

Since 0.47.0 VEYRS is a platform of switchable modules: a module that is off answers 404 `module_disabled`, runs no job and loads no console script, and keeps its data. Built-in sections (AI, compliance, risk register, reports, agents, CMDB, knowledge) are modules that are on by default; `intel_plus` and `dashboards` are on by default; the others (security events, detection, cases, Sentinel, TIP, hunting, UEBA, EASM, attack paths, business services, SBOM, cloud, identity, secrets exposure, SOAR, remediation intelligence, change management, GRC, XDR) are off by default. See [Modules](../functional/modules.md).

## Objectives

1. Replace manual reconciliation of scanner output against the asset register with a continuous, per-tenant join.
2. Rank work by risk (severity plus likelihood plus business impact plus exposure), with every score explained from stored data.
3. Make ownership, deadlines and closure auditable: every state change, import and AI call leaves a record.
4. Keep tenants strictly apart: two independent barriers, application filtering and PostgreSQL row level security.
5. Stay operable by a small team: one application, one database, no message broker in the core (only the optional security-events module queues, through Redis Streams), two install shapes.

## Scope

| In scope | Out of scope |
|---|---|
| Vulnerability intelligence, asset inventory, correlation, findings, risk scoring, SLA and escalation | Being the scanner (VEYRS imports results and can drive an agent running third-party scanners) |
| Remediation tickets and synchronisation with external ITSM | Being the enterprise ITSM or the CMDB of record |
| Compliance mapping and evidence for four catalogues (identifiers and titles only) | Reproducing licensed standards' text (ISO 27001/27002 are not redistributed) |
| Threat and document intelligence, knowledge base, search | A SIEM, EDR or patch deployment tool |
| Policy-gated AI assistance | Autonomous AI actions; a model never executes a query or a command |

## Capabilities

Status vocabulary: **Verified** (in code and covered by a test read or observed live), **Implemented** (in code, not verified at runtime in this review), **Partial**, **Planned**.

| Capability | What it does | Status | Evidence |
|---|---|---|---|
| Multi-tenancy | Organization on every customer row; RLS enabled and forced on 237 of 266 production tables (live schema collected on 2026-12-19) | Verified | `backend/veyrs/db.py`, `site/devref/data/schema.json`, `tests/test_audit_rls.py` |
| Authentication | Local Argon2id passwords, JWT access tokens, rotating refresh tokens, lockout; API keys that act for their creator (refused once the creator is gone, never more than the creator holds, 0.93.0) under a per-organization policy on keys without expiry (`/api/v1/api-key-policy`, 0.93.0) | Verified | `security/auth.py`, `tests/test_phase2_core.py` |
| Multi-factor and SSO | TOTP, e-mail or Telegram codes, RADIUS challenge, LDAP/AD, OpenID Connect; an SSO sign-in honours the organization's two-factor policy when the provider reports no second factor (0.93.0) | Implemented | `security/mfa.py`, `services/ldap_auth.py`, `radius_auth.py`, `oidc_auth.py` (`mfa_asserted`) |
| RBAC and team scope | 200 permissions (50 resources x 4 actions), 14 built-in roles including `platform-admin` (0.42.2), team-scoped visibility | Verified | `security/permissions.py`, `security/scope.py`, `tests/test_phase26_scope.py` |
| Intelligence feeds | NVD, EPSS, KEV, CWE; the worker wakes every minute and does the hourly work when due (0.59.0); the NVD history loads by itself and resumes; console *Refresh all feeds now*. `intel_plus` adds GitHub advisories, OSV, Exploit-DB, Metasploit, VulnCheck KEV, Fortinet PSIRT, Microsoft MSRC, Red Hat and CISA ICS sources | Implemented | `intel/feeds.py`, `services/nvd_backfill.py`, `api/v1/intel_refresh.py` |
| CVSS engine | v2, v3.0, v3.1, v4.0 from the published algorithms | Verified | `engines/cvss/`, `tests/test_cvss_official.py` (4,379 official vectors) |
| Risk scoring | Four sub-scores, five built-in profiles, KEV and exposure floors, age penalty, stored explanation | Implemented | `engines/risk.py`, `tests/test_phase3_risk.py` |
| Asset inventory and context | Assets, installations with versions, criticality, classification, exposure, business services, teams; named asset groups that scope an engagement (`/assets/groups`, 0.93.0) | Implemented | `models/assets.py` (`AssetGroup`), `api/v1/assets.py`, `services/inventory.py` |
| CMDB and inventory sources | File, generic JSON and NetBox drivers (NetBox by template or in-form explorer, auto-promoted, 0.66.0-0.68.0); the OS a CMDB reports is matched against CVEs (0.77.0); agent and fleet inventory sweeps; SATOM pairing (0.79.0) | Implemented | `services/cmdb.py`, `services/netbox_reader.py`, `integrations/fleet-import/` |
| Scanner imports | 7 network-scanner formats (with `nmap`), 14 SAST, SCA, DAST, IaC and cloud formats and 7 more appsec formats (0.47.0), with an import review before anything is written (0.53.0) | Implemented | `services/importers/parsers.py:571-590`, `parsers_modern.py:967` |
| Scanner connectors | Pull results from Nessus, Tenable.io, Tenable.sc APIs | Implemented | `services/scanners.py` |
| Findings lifecycle | 15 states with validated transitions, plus 4 extended states with the `intel_plus` module, regression reopen, configurable deduplication | Implemented | `models/vulnerability.py`, `services/dedupe.py` |
| Engagements and reimport | Scoped reconciliation, absence thresholds, risk acceptance with expiry (formal acceptances and, since 0.92.0, the `until=` date of a single-finding acceptance, both expired by the hourly tick); engagements and scan tests can be changed (`PATCH`) and an engagement deleted (0.93.0) | Implemented | `services/engagements.py`, `api/v1/engagements.py`, `services/tick.py` |
| SLA and escalation | Policy-driven deadlines, warnings, breaches, escalation ladders (needs the hourly tick) | Implemented | `services/sla.py`, `scripts/sync-intel.sh` |
| Ticketing and ITSM | Internal ITIL queue (board, tickets grouped by vulnerability and closed with their finding since 0.80.0, threaded comments with mentions since 0.87.0), ServiceNow, Jira Service Management, webhook, signed inbound events | Implemented | `services/ticketing.py`, `itsm.py`, `itsm_inbound.py` |
| Workflow engine | Closed registry of six actions on nine triggers, every one fired since 0.41.0 (the unfired manual and schedule triggers were removed) | Implemented | `services/workflow.py:281-288` (actions), `models/workflow.py:25-38` (triggers) |
| Notifications and digest | In-app and e-mail (team e-mails and members' extra addresses since 0.71.0, the report file attached since 0.86.0); daily digest; outbound webhooks, HMAC-signed and retried by the dispatcher, and per-organization overrides of the notification templates (0.93.0). There is no Slack channel; Telegram carries MFA codes only | Implemented | `services/notifications.py:486-491` (`TRANSPORTS`), `api/v1/notification_admin.py`, `services/digest.py`, `security/mfa_delivery.py` |
| Execution agent | Remote scanner runner with leases (lease token in the `X-Agent-Lease` header only since 0.93.0), allowlist, coverage attestation; agent 1.4.0 backs off its claims (doubling, at most every 900 s) while the organization has active scanning off | Verified | Agent unit observed running on the reference installation on 2026-11-17; `tests/test_phase16_agents.py` |
| Threat and document intelligence | Sources, articles, document extraction, entity mining; vendor advisories typed or pasted and read by fixed rules, with findings per affected asset (0.63.0) | Implemented | `services/threatintel.py`, `services/documents.py`, `api/v1/advisories.py` |
| Search | Lexical substring search (`ILIKE`) across entities, permission-aware and team-scoped (0.41.0) | Implemented | `search()` at `services/search.py:54` |
| Semantic search | Vector index over documents | Planned | Interface and null backend only; no vector backend ships, so semantic queries answer in lexical mode (`services/search.py:243-262`) |
| AI gateway | 13 capabilities behind one policy-enforcing gateway, deterministic fallback | Verified | `services/ai/gateway.py`, `tests/test_phase6_ai.py` |
| Compliance and GRC | Compliance: NIST CSF 2.0, CIS v8, ISO 27001 and 27002 identifiers, 12 automated signals that record evidence but never change a control's status (0.90.0), assessments. GRC module: 14 catalogues including the Swiss ISA, CSO, Si001 and FADP (0.89.0), posture computed from the modules switched on (0.90.0) | Implemented | `data/frameworks.py`, `services/compliance.py`, `features/grc/catalog/__init__.py` |
| Risk register | Organization-level risks with RACI and links; can be turned off per tenant | Implemented | `services/risk_register.py` |
| Reporting | Dashboards and posture dashboards; JSON, CSV, XLSX, PDF and Word export; an Export menu on every console section (0.86.0); scheduled reports to the user's own mailbox (0.86.0); the ad-hoc report builder stays API-only since the Reports page was removed in 0.86.0 | Implemented | `services/reporting.py`, `api/v1/exports.py`, `features/dashboards/` |
| Secrets at rest | Fernet envelope, optional HashiCorp Vault or OpenBao | Implemented | `security/secrets.py`, `secret_vault.py` |
| Operator console | Single-page console, plain JavaScript, no build step | Implemented | `frontend/console/` |
| Observability | JSON logs (the CLI, timers and workers too, on stderr, since 0.93.0), correlation ids, Prometheus metrics, liveness and readiness probes | Verified | `observability.py`; `/healthz` and `/readyz` answered on both live nodes on 2026-11-17 |
| Signed self-update | Update requested in the console (signed package or git tag; Docker from an uploaded package since 0.56.0), applied by a root helper after signature verification and a backup | Implemented | `scripts/veyrs-updater.sh`, `services/updates.py` |
| High availability | Two stateless app nodes, streaming database standby, manual promotion | Verified | Two app nodes observed on 2026-11-17; [deployment](../architecture/deployment.md) |
| Kubernetes deployment | Chart and secret management | Planned | Not shipped |

## Main use cases

1. **Weekly prioritisation.** Review the highest risk findings with the explanation for each; adjust the risk profile to the audience (technical, executive, internet exposure, compliance).
2. **Known-exploited vulnerability response.** When KEV adds a CVE that affects the estate, rescoring raises the floor, the SLA clock shortens by policy, and an optional auto-ticket and notification fire.
3. **Scanner onboarding.** Upload exports or connect a scanner or agent; records that cannot be tied to a known asset are rejected with a reason instead of guessed.
4. **Remediation and verification.** Findings flow through assignment, ticket, fix, verification and closure, with regressions reopened automatically.
5. **Audit and compliance evidence.** Controls map to live signals and stored evidence; assessments are frozen snapshots with a partial-coverage disclaimer that cannot be removed.
6. **Executive and team reporting.** Dashboards and exports with denominators and sample sizes shown.
7. **Safe AI assistance.** Explain a risk, draft a ticket, search in natural language, under a per-tenant policy that can forbid external providers entirely.
8. **Multi-tenant operation.** One installation serving several organizations (for example a service provider) with enforced separation.

## High-level architecture

```mermaid
flowchart LR
  users["Users, API clients, scan agents"]
  subgraph vey["VEYRS installation"]
    web["nginx and console"]
    api["API: FastAPI, 4 workers"]
    ticks["Hourly ticks: intelligence, SLA, digest"]
    pg[("PostgreSQL with RLS")]
    rd[("Redis")]
  end
  ext["External systems: NVD, EPSS, KEV, scanners, ITSM, directory, AI providers"]
  users --> web
  web --> api
  api --> pg
  api --> rd
  ticks --> pg
  ticks --> ext
  api --> ext
```

**Legend.** Boxes are processes, cylinders are data stores, arrows show who initiates a call. The "ticks" are systemd timers or container loops that run the command-line tool. Optional modules add long-running workers (event ingest through Redis Streams, SOAR, the Sentinel responder) that are not drawn. Detail is in [C4 diagrams](../architecture/c4.md).

## Main components

| Component | Role | Technology |
|---|---|---|
| API | All business logic and authorization | Python 3.11, FastAPI, SQLAlchemy 2, Pydantic 2 |
| Database | All state; tenant isolation by RLS | PostgreSQL 15 or newer |
| Cache and limiter | Rate-limit windows, MFA codes, SSO flow state, and the event streams of the security-events module | Redis |
| Console | Operator UI | Plain JavaScript, served by nginx |
| Engines | CVSS calculators and the risk formula | Pure Python modules |
| Intelligence collector | NVD, EPSS, KEV, CWE | `intel/feeds.py`, hourly tick |
| Agent | Runs scanners where the targets are | Standard-library Python |
| AI gateway | The only path to a language model | `services/ai/gateway.py` |
| Installers | Native and container deployment | `install.sh`, `veyrs-setup.sh`, `docker/` |

Sizes (measured at 0.91.0; the table count is unchanged at 0.93.0, which adds 21 route decorators): 447 Python files under `backend/veyrs` (about 141,000 lines), 266 tables in the production schema (`site/devref/data/schema.json`), 907 API routes (904 in the OpenAPI document, over 713 paths; `site/devref/data/routes.json`), 200 permissions, 84 settings ([configuration](../reference/configuration.md)), 244 test files (`tests/test_*.py`). At 0.39.1 the figures were 140 modules, 89 tables, 336 routes, 116 permissions, 60 settings and 94 test files.

## Limitations

These are stated plainly because they shape deployment and operations decisions.

| Limitation | Impact | Where to read more |
|---|---|---|
| The database is a single point of failure; promoting the standby is manual | An outage lasts until an operator acts; two primaries cannot be reconciled, so automation is deliberately absent | [deployment](../architecture/deployment.md#5-limits) |
| The standby and its backups may share a physical host with the primary | Loss of that host can lose production and every copy | [deployment](../architecture/deployment.md#5-limits), [high availability](../HIGH_AVAILABILITY.md) |
| No migration tool (no Alembic) | Schema changes beyond adding columns, indexes and foreign keys are manual | [overview](../architecture/overview.md#4-patterns) |
| Everything time-based depends on one tick per installation (the intelligence worker, every minute since 0.59.0) | If the tick stops, intelligence ages and SLA breaches are not raised; since 0.41.0 Threat Intel shows a tick-health banner and since 0.50.0 Diagnostics reports it | [data flows](../architecture/data-flows.md#2-intelligence-feeds-to-catalogue-to-exposure) |
| Container stack is not a production topology | Application and database share a project; background services are off by default | [deployment](../architecture/deployment.md#3-docker-compose-deployment) |
| Single-host agent and intelligence jobs | In the HA shape they run on one node; failover is manual | [deployment](../architecture/deployment.md#22-split-deployment-with-a-standby-ha) |
| No semantic search, no Kubernetes packaging | Lexical search only; container deployment is Compose | [dependencies](../architecture/dependencies.md#2-external-python-dependencies) |
| Compliance catalogues are partial by design | Identifiers and short titles only, because the standards' text is copyrighted; a built-in catalogue stays flagged partial, with a disclaimer on every coverage answer, until an import brings it to the official control count (`models/compliance.py`, `services/compliance.py`) | [compliance](../functional/compliance.md) |
| Fixed in 0.41.0 and 0.93.0: the API service (until 0.41.0) and the intelligence and digest ticks (until 0.93.0) ran as `root` on native installs | They run as the unprivileged `veyrs` account (`scripts/migrate-service-user.sh` moves existing nodes) | `infrastructure/systemd/veyrs-api.service`, `veyrs-digest.service`, `integrations/systemd/veyrs-intel-sync.service` |

## Where to go next

- Terms and acronyms: [glossary](../reference/glossary.md)
- How the system is built: [architecture overview](../architecture/overview.md), [C4 diagrams](../architecture/c4.md), [data flows](../architecture/data-flows.md), [sequences](../architecture/sequences.md)
- How to run it: [deployment architecture](../architecture/deployment.md), `INSTALL.md`
- What can go wrong: [threat model](../THREAT_MODEL.md)
