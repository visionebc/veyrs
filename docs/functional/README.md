---
title: Functional catalogue
purpose: Index the functional areas of VEYRS from the backend side and show which API route groups belong to which area.
scope: One entry per functional area with its document, API tags, service modules and verification status; per-feature detail lives in the area documents.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/api/v1/__init__.py, backend/veyrs/main.py, backend/veyrs/services/tick.py, backend/veyrs/services/notifications.py, frontend/console/app.js, backend/veyrs/features, backend/veyrs/services, backend/veyrs/engines, site/devref/data/routes.json]
related: [api/guide.md, reference/inventory.md, DATABASE_SCHEMA.md, integrations/README.md, security/security-architecture.md]
---

# Functional catalogue

VEYRS is a FastAPI application whose behaviour is split into 34 core routers (`backend/veyrs/api/v1/__init__.py:25-75`) plus the routers of the 22 optional-module feature packages under `backend/veyrs/features/` (mounted in the loop at `api/v1/__init__.py:79-84`, even while a module is off), business logic in `backend/veyrs/services/` and two pure engines (`engines/risk.py`, `engines/cvss/`). Every area document uses the same feature layout: what, why, how it works (with `path:line`), how to use (console area and endpoints), permissions, data, dependencies, errors, exceptional conditions and a Status.

Status values follow the portal vocabulary. `Verified` means every claim was read in the code of the version in the document's front matter; `Implemented` means the feature exists but not every claim was re-read. Live measurements quoted in a document carry their date. Cross-cutting behaviour (authentication, errors, pagination, rate limits) is in the [API guide](../api/guide.md).

Console help (0.91.0): every console page, the page of one record included (0.128.0), has an ⓘ button beside its title, *About this section*, with three lines (purpose, what you will find, what you can do) and a link to its page of the [User manual](../manual/README.md) (`PAGE_HELP`, `frontend/console/app.js:1011`, keyed by route, `<route>:item` or `admin:<tab>`; drawn by `decoratePageHelp`, `:1542`). A module page's entry exists even while the module is off; it is shown only when the page is. The area documents name the key of each page they describe.

## Areas

| Area | Document | API tags (route count) | Main services |
|---|---|---|---|
| Authentication, accounts, RBAC, API keys, audit, team import | [authentication-accounts](authentication-accounts.md) | authentication (24), part of administration, asset sources (5 team-import routes) | `ldap_auth`, `oidc_auth`, `radius_auth`, `mfa_admin`, `team_import`, `audit` |
| Administration and platform settings | [administration-platform](administration-platform.md) | administration (51 routes in `admin.py` at 0.93.0: organization, scanning, ticketing, risk-register, LDAP/OIDC/RADIUS, secret storage), background jobs (4) | `secret_storage`, `scanning`, `ticketing_mode` |
| Optional modules, jobs and units | [modules](modules.md) | administration (`/admin/modules`, `/system/modules`, `/system/jobs`) | `veyrs.modules`, `jobs`, `module_units` |
| Diagnostics: what runs, what should, what to do | [diagnostics](diagnostics.md) | administration (`/system/diagnostics`) | `diagnostics` |
| Languages (console and API) | [i18n](i18n.md) | authentication (`/auth/me/locale`) | `veyrs.i18n` |
| Software updates and system inventory | [updates](updates.md) | administration (`/admin/updates`, `/admin/system`) | `updates`, `software_inventory`, `network_requirements`, `versions` |
| TLS trust store | [trust-store](trust-store.md) | administration (`/admin/trust-store`) | `trust_store` |
| Served web certificate | [web-certificate](web-certificate.md) | administration (`/admin/web-certificate*`, 10) | `web_tls` |
| Outbound proxy | [outbound-proxy](outbound-proxy.md) | administration (`/admin/outbound-proxy`) | `outbound_proxy` |
| Agents | [agents](agents.md) | agents (22), satom (3, `/satom-link`, see [../integrations/agent.md](../integrations/agent.md#satom-connection-0790)) | `agents`, `satom_link` |
| Assets, inventory, business services | [assets-inventory](assets-inventory.md) | assets (18 of 19; the 19th is the asset fix-plan route) | `inventory`, `dedupe`, `correlation` |
| CMDB and asset sources | [cmdb-asset-sources](cmdb-asset-sources.md) | asset sources (25 of 30; the other 5 are team import) | `cmdb` |
| Engagements, scan import, risk acceptances | [engagements-scan-import](engagements-scan-import.md) | engagements (15) | `engagements`, `scanning`, `endpoints`, `dedupe`, `importers` |
| Vulnerability management (findings) | [vulnerability-management](vulnerability-management.md) | vulnerability management (findings 14, attribution 2, fix plan 1, intel_plus 2; vendor advisories 6 are in [threat-intelligence](threat-intelligence.md#vendor-advisories-0630)) | `correlation`, `attribution` |
| Risk engine | [risk-engine](risk-engine.md) | vulnerability management (`/risk/*`, rescore) | `engines/risk.py`, `risk` |
| Risk register | [risk-register](risk-register.md) | risk register (10) | `risk_register`, `risk_register_mode` |
| SLA, escalation, assignment | [sla-escalation](sla-escalation.md) | policies (12 of 20) | `sla` |
| Ticketing, ITSM mode, workflows | [ticketing-itsm](ticketing-itsm.md) | ticketing (31: tickets, automation, workflows) | `ticketing`, `ticketing_mode`, `autoticket`, `workflow`, `itsm` |
| Remediation, verification, fix plans | [remediation-fix-plans](remediation-fix-plans.md) | policies (`/upgrade-path-rules`, 4), fix-plan routes | `fix_plan`, `remediation` |
| Notifications and digest | [notifications-digest](notifications-digest.md) | ticketing tag (`/notifications*`) | `notifications`, `digest` |
| Compliance | [compliance](compliance.md) | compliance (16) | `compliance` |
| Integrations (imports, scanners, ITSM connectors, links) | [integrations](integrations.md) | integrations (25) | `scanners`, `itsm`, `itsm_inbound`, `importers` |
| Threat intelligence | [threat-intelligence](threat-intelligence.md) | threat intelligence (14 of 25), vulnerability management (6 `/advisories`), administration (3 `/admin/intel-refresh`) | `intelligence`, `intel_pipeline`, `intel_schedule`, `intel_refresh`, `nvd_backfill`, `advisories`, `threatintel`, `intel/feeds.py` |
| CVSS | [cvss](cvss.md) | cvss (9) | `engines/cvss`, `cvss_assist` |
| Knowledge and search | [knowledge-search](knowledge-search.md) | intelligence & knowledge (20) | `documents`, `docs`, `search` |
| AI | [ai](ai.md) | ai (20) | `services/ai/*` |
| Dashboards, reports, report builder, saved views | [dashboards-reports](dashboards-reports.md) | dashboards & reports (18, including `POST /exports/section`), saved views (4) | `analytics`, `reporting`, `report_builder`, `views` |
| Security events (optional module `events`) | [security-events](security-events.md) | Security events (25) | `features/events/*` (pipeline, worker, syslog receiver, parsers, vql, rba) |
| Sentinel (optional module `sentinel`) | [sentinel](sentinel.md) | Sentinel (38) | `features/sentinel/*` (pipeline, correlate, scoring, actions, responder, fortiweb, peer, feed) |
| SOAR (optional module `soar`) | [soar](soar.md) | Security orchestration (30) | `features/soar/*` (expr, dag, steps, engine, worker) |
| Remediation intelligence (optional module `remediation_plus`) | [remediation-intelligence](remediation-intelligence.md) | Remediation intelligence (17) | `features/remediation_plus/*` (templates, service) + `fix_plan` |
| Change management (optional module `changes`) | [change-management](change-management.md) | Change management (22) | `features/changes/*` + `events.maintenance` |
| Intelligence+ (optional module `intel_plus`, default on) | [intel-plus](intel-plus.md) | threat intelligence (11), vulnerability management (2) | `features/intel_plus/*` (sources, store, service, providers) |
| Application security (scanner formats, OWASP/ASVS/CWE, code ownership) | [application-security](application-security.md) | integrations (`/imports`), policies (`/policies/code-owners*`, 4) | `importers/parsers_appsec`, `appsec`, `secret_mask`, `dedupe` |
| SBOM (optional module `sbom`) | [sbom](sbom.md) | sbom (20) | `features/sbom/*` (CycloneDX/SPDX parsers, OSV/NVD matching, licenses, dependency confusion, export) |
| Cloud security (optional module `cloud`) | [cloud-security](cloud-security.md) | cloud security (18) | `features/cloud/*` (posture imports, Kubernetes RBAC, Docker, read-only collection, discovery) |
| Identity exposure (optional module `identity`) | [identity-exposure](identity-exposure.md) | identity exposure (13) | `features/identity/*` (AD/LDAP/Entra collectors, detections, exposure score) |
| IP blocking (optional module `ip_blocking`) | [ip-blocking](ip-blocking.md) | ip blocking (16) | `features/ip_blocking/*` (FortiGate, OPNsense and Cloudflare client, rules of a block, the job that applies it) |
| Secrets exposure (optional module `secrets_exposure`) | [secrets-exposure](secrets-exposure.md) | secrets exposure (19) | `features/secrets_exposure/*` (rules, scanner, repository fetch, masking at ingest) |
| Detection and alerts (optional module `detection`) | [detection](detection.md) | detection (43) | `features/detection/*` (sigma, engine, scheduler, rules, alerts, attack) |
| Case management (optional module `cases`) | [cases](cases.md) | cases (35) | `features/cases/*` (service, api) |
| External attack surface (optional module `easm`) | [easm](easm.md) | EASM (21) | `features/easm/*`, agent `veyrs_easm.py` |
| Attack paths (optional module `attack_paths`) | [attack-paths](attack-paths.md) | Attack paths (17) | `features/attack_paths/*` (builder, graph) |
| Business services (optional module `bizservices`) | [business-services](business-services.md) | Business services (20) | `features/bizservices/*` |
| Threat intelligence platform (optional module `tip`) | [threat-intelligence-platform](threat-intelligence-platform.md) | Threat intelligence platform (30) | `features/tip/*` (stix, taxii, misp, csvfeed, feeds, matcher, hooks) |
| Threat hunting (optional module `hunting`) | [threat-hunting](threat-hunting.md) | Threat hunting (22) | `features/hunting/*` (templates, attack) |
| User and entity behaviour analytics (optional module `ueba`) | [ueba](ueba.md) | UEBA (13) | `features/ueba/*` (stats, service, jobs) |
| DNS and connections review (optional module `dns_review`) | [dns-review](dns-review.md) | dns review (16) | `features/dns_review/*` (engine, catalogue, lists, service, jobs), `features/events/parsers/dns.py` |
| GRC (optional module `grc`) | [grc](grc.md) | GRC (41) | `features/grc/*` (catalog, service, evidence, governance, assessments, package) |
| Posture dashboards (optional module `dashboards`) | [dashboards](dashboards.md) | posture dashboards (8 of 17) | `features/dashboards/widgets.py`, `layouts.py` |
| Report catalogue and scheduled reports (module `dashboards`) | [reporting](reporting.md) | posture dashboards (9 of 17, `/dashboards-reports`) | `features/dashboards/reports.py`, `services/reporting.py` |
| XDR (optional module `xdr`) | [xdr](xdr.md) | XDR (16) | `features/xdr/*` (connectors, signals, hooks, correlate) |
| Operations probes | [API guide](../api/guide.md#probes-and-metrics) | operations (3: `/healthz`, `/readyz`, `/metrics`) | `observability.py` |

The route counts come from `site/devref/data/routes.json`, the live route table collected at 0.90.1 (907 API routes, every module router mounted; the OpenAPI and docs pages are not API routes and are not counted); 0.91.0 changed no route. Tags `policies`, `ticketing` and `vulnerability management` span more than one document; each route is named in exactly the document that owns its behaviour.

## How a request becomes behaviour

```mermaid
flowchart LR
    C[Console or client] --> M[Middleware: CORS, request context, rate limit, background job]
    M --> D[Dependencies: principal, require permission, tenant session]
    D --> R[Router in api/v1]
    R --> S[Service in services]
    S --> E[Engines: risk, cvss]
    S --> DB[(PostgreSQL with RLS)]
    S --> X[Redis and external connectors]
```

**Legend:** rectangles are processing layers named after `main.py`, `security/deps.py`, `api/v1/*.py` and `services/*.py`; the cylinder is the database; arrows are call direction. Middleware is listed in the order a request passes it (`main.py:91-112`); innermost, `BackgroundJobMiddleware` runs a write sent with `Prefer: respond-async` as a background job (0.68.0). Routers contain validation and authorization; business rules live in services.

## Cross-area findings worth knowing first

These are the defects found while documenting at 0.39.1 and their state at 0.93.0:

- `POST /risk/simulate` raised `TypeError`. Fixed in 0.41.0 (see [risk-engine](risk-engine.md)).
- `POST /ai/threat-summary` referenced a model attribute that does not exist. Fixed in 0.41.0 (see [ai](ai.md)).
- Any tenant admin with `intel:write` could write the global CVE/EPSS/KEV tables, and any tenant admin could import controls into shared built-in compliance frameworks. Both fixed in 0.41.0: platform administrators only (see [threat-intelligence](threat-intelligence.md), [compliance](compliance.md)). Compliance control routes also check the framework owner since 0.90.0.
- Several workflow triggers and webhook notifications had no emitter or transport. Workflow triggers: fixed, every `TriggerType` has an emitter (see [ticketing-itsm](ticketing-itsm.md)). Webhook notifications: fixed in 0.93.0, a workflow `notify` step with the `webhook` channel queues a signed POST to every enabled outbound webhook subscribed to its event (`queue_webhooks`, `services/notifications.py:418`; `TRANSPORTS` now `in_app`, `email`, `webhook`; see [notifications-digest](notifications-digest.md#outbound-webhooks)).
- Risk-acceptance expiry and agent lease reaping depended on something calling an API route. Fixed: the hourly tick's maintenance runs both, and since 0.93.0 it also ends a direct acceptance's `until` date (`services/tick.py:157-177`, `expire_finding_acceptances`; see [engagements-scan-import](engagements-scan-import.md), [agents](agents.md)).
