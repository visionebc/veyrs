---
title: Component inventory
purpose: Every file in the repository (outside docs/) and what it is, generated from the checkout.
scope: Files, directories, CLI commands, shipped units, route and table counts. Sizes, test counts and documentation links are in the traceability matrix.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py, git ls-files]
related: [reference/traceability.md, reference/coverage.md, ARCHITECTURE.md]
---

# Component inventory

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.
> Documentation files are not listed: the portal navigation is their index.


## Totals

| Item | Count |
|---|---|
| Files (outside docs/) | 1230 |
| Directories | 91 |
| HTTP operations (documented in OpenAPI) | 1009 |
| OpenAPI tags | 44 |
| Database tables | 245 |
| Shipped systemd units | 33 |

## CLI commands

`python -m veyrs <command>` (with the venv and `.env` loaded). Source: `backend/veyrs/cli.py`, `backend/veyrs/services/mfa_admin.py`.

| Command | Purpose |
|---|---|
| `api-role` | SEC-08: show or grant the API's non-owner database role |
| `asset-sources` | asset sources (NetBox, CMDB): the scheduled syncs |
| `bootstrap` | create the first organization + administrator |
| `check` | self-test configuration, storage and engines |
| `connectors` | scanner and ITSM connectors: the scheduled reads |
| `dedupe merge-duplicates` | resolve rows that block the NULLS NOT DISTINCT unique keys on vulnerabilities and risk_register_raci |
| `dedupe rehash` | re-key SCA findings stored before 0.41.0, whose key ignored the CVE |
| `dedupe relink-cves` | move findings imported before their CVE was known onto the CVE |
| `diagnose` | diagnostics: collect this node's report, or print the verdict |
| `digest` | queue and deliver the daily digest for every organization whose configured hour this is |
| `group-tickets` | put finding tickets under one parent per vulnerability+team (dry run by default) |
| `import-inventory` | load assets and their installed software from a JSON file |
| `ingest-syslog` | security events: syslog receiver (UDP+TCP) |
| `ingest-worker` | security events: drain the event streams into storage |
| `init-db` | create schema, RLS policies and built-in roles |
| `intel-due` | print which intelligence feeds are due to run right now |
| `intel-refresh` | refresh every intelligence feed now (the console button), or report on it |
| `intel-sources due` | which sources the next tick would run, and why |
| `intel-sources list` | health, freshness and reliability of every source |
| `intel-sources recompute` | record KEV history and re-score findings with new intel |
| `intel-sources sync` | run sources now |
| `jobs list` | every declared job with its module, interval and last run |
| `jobs run` | run one job now (if due, or always with --force) |
| `jobs run-due` | run every enabled module's due jobs (veyrs-jobs.timer) |
| `keygen` | print a fresh VEYRS_ENCRYPTION_KEY |
| `maintenance` | the tick's housekeeping: dispatch notifications, reap agent leases, expire risk acceptances, prune by retention |
| `mfa-reset` | turn two-factor OFF for an account that lost every factor |
| `mfa-setup` | turn on e-mail or Telegram two-factor FOR an account |
| `mfa-test` | send one test message by e-mail or Telegram (no account changes) |
| `modules is-enabled` | exit 0 if the module is effectively on, 1 if off (ExecCondition=) |
| `modules list` | every module with its switch and effective state |
| `modules set` | switch a module on or off (dependency checked, audited) |
| `modules sync-units` | start the units of enabled modules, stop the others (root) |
| `platform-admin` | grant or revoke platform administration (installation-wide pages) |
| `prune` | delete rows past their retention (the retention_*_days settings); dry run unless --apply |
| `prune-epss-history` | delete EPSS snapshots older than the retention (VEYRS_EPSS_HISTORY_DAYS) |
| `reassign-findings` | open findings follow their asset's current team/owner (dry run by default) |
| `recompute-escalation` | one-off after upgrading to 0.41.0: re-derive escalation levels from the SLA deadline (dry run unless --apply; silent unless --notify) |
| `recompute-risk` | re-run the risk engine |
| `run-sla` | evaluate SLA state and fire escalations |
| `sbom osv-import` | load an OSV export (JSON, JSON Lines or a zip of JSON files) |
| `secrets gc` | list (or with --apply delete) vault entries no row references |
| `secrets migrate` | re-store every credential as local, mirror or vault (dry run by default) |
| `secrets rekey` | re-seal every local copy under the current VEYRS_ENCRYPTION_KEY (key rotation; dry run by default) |
| `secrets status` | mode, vault health and counts per column, all tenants |
| `seed-defaults` | add the built-in SLA policies, escalation ladder and risk profiles a tenant is missing (never overwrites; dry run unless --apply) |
| `sentinel-responder` | sentinel: one responder tick (expire, verify devices, execute, judge) |
| `soar-worker` | SOAR: execute due playbook runs every 15 s |
| `sync-cwe` | refresh the MITRE CWE weakness dictionary |
| `sync-epss` | refresh EPSS scores |
| `sync-kev` | refresh the CISA KEV catalogue |
| `sync-nvd` | incrementally pull CVE records from NVD |
| `sync-schema` | add columns/indexes/FKs present in the models but missing from the DB |
| `tick` | record the start/finish of an hourly tick |
| `tls-sync` | install the active web certificate on THIS node (root; run by veyrs-tls-sync.timer) |
| `unlock` | lift the sign-in lockout of an account (account lock and every source's back-off) |
| `update-git-source` | print the git update repository in force as shell assignments (used by the root updater; prints the token) |

## Routes per tag

| Tag | Operations |
|---|---|
| [Attack paths](../api/reference/attack-paths.md) | 17 |
| [Business services](../api/reference/business-services.md) | 20 |
| [Change management](../api/reference/change-management.md) | 22 |
| [EASM](../api/reference/easm.md) | 21 |
| [GRC](../api/reference/grc.md) | 41 |
| [Remediation intelligence](../api/reference/remediation-intelligence.md) | 17 |
| [Security events](../api/reference/security-events.md) | 24 |
| [Security orchestration](../api/reference/security-orchestration.md) | 30 |
| [Sentinel](../api/reference/sentinel.md) | 37 |
| [Threat hunting](../api/reference/threat-hunting.md) | 22 |
| [Threat intelligence platform](../api/reference/threat-intelligence-platform.md) | 30 |
| [UEBA](../api/reference/ueba.md) | 13 |
| [XDR](../api/reference/xdr.md) | 16 |
| [administration](../api/reference/administration.md) | 110 |
| [agents](../api/reference/agents.md) | 39 |
| [ai](../api/reference/ai.md) | 22 |
| [asset sources](../api/reference/asset-sources.md) | 30 |
| [assets](../api/reference/assets.md) | 25 |
| [authentication](../api/reference/authentication.md) | 24 |
| [background jobs](../api/reference/background-jobs.md) | 4 |
| [cases](../api/reference/cases.md) | 35 |
| [cloud security](../api/reference/cloud-security.md) | 18 |
| [compliance](../api/reference/compliance.md) | 16 |
| [cvss](../api/reference/cvss.md) | 9 |
| [dashboards & reports](../api/reference/dashboards-reports.md) | 18 |
| [detection](../api/reference/detection.md) | 43 |
| [dns review](../api/reference/dns-review.md) | 16 |
| [engagements](../api/reference/engagements.md) | 18 |
| [forge](../api/reference/forge.md) | 5 |
| [identity exposure](../api/reference/identity-exposure.md) | 13 |
| [integrations](../api/reference/integrations.md) | 25 |
| [intelligence & knowledge](../api/reference/intelligence-knowledge.md) | 20 |
| [ip blocking](../api/reference/ip-blocking.md) | 20 |
| [operations](../api/reference/operations.md) | 2 |
| [policies](../api/reference/policies.md) | 20 |
| [posture dashboards](../api/reference/posture-dashboards.md) | 17 |
| [risk register](../api/reference/risk-register.md) | 10 |
| [satom](../api/reference/satom.md) | 5 |
| [saved views](../api/reference/saved-views.md) | 4 |
| [sbom](../api/reference/sbom.md) | 20 |
| [secrets exposure](../api/reference/secrets-exposure.md) | 19 |
| [threat intelligence](../api/reference/threat-intelligence.md) | 25 |
| [ticketing](../api/reference/ticketing.md) | 31 |
| [vulnerability management](../api/reference/vulnerability-management.md) | 36 |

## Shipped systemd units

| Unit file | Description |
|---|---|
| `infrastructure/backup/veyrs-alert@.service` | VEYRS alert: %i failed |
| `infrastructure/backup/veyrs-pgdump.service` | VEYRS logical database backup (pg_dump + off-host copy) |
| `infrastructure/backup/veyrs-pgdump.timer` | Nightly VEYRS logical database backup |
| `infrastructure/backup/veyrs-pgverify.service` | VEYRS backup restore verification (restores the latest dump and counts rows) |
| `infrastructure/backup/veyrs-pgverify.timer` | Weekly proof that the VEYRS backup actually restores |
| `infrastructure/backup/veyrs-replcheck.service` | VEYRS streaming replication health check |
| `infrastructure/backup/veyrs-replcheck.timer` | Check every 15 minutes that veyrs-db-2 is really replicating |
| `infrastructure/systemd/veyrs-api.service` | VEYRS API (FastAPI/uvicorn) |
| `infrastructure/systemd/veyrs-diagnose.service` | VEYRS diagnostics collector (records which units run on this node, for Administration > Diagnostics) |
| `infrastructure/systemd/veyrs-diagnose.timer` | VEYRS diagnostics collector, every minute |
| `infrastructure/systemd/veyrs-digest.service` | VEYRS daily digest tick |
| `infrastructure/systemd/veyrs-digest.timer` | VEYRS daily digest tick |
| `infrastructure/systemd/veyrs-docker-updater.path` | veyrs-docker-updater.path — Docker installs (0.56.0): start the updater when the |
| `infrastructure/systemd/veyrs-docker-updater.service` | veyrs-docker-updater.service — Docker installs (0.56.0): the privileged half of |
| `infrastructure/systemd/veyrs-ingest-syslog.service` | VEYRS security events: syslog receiver (UDP+TCP) |
| `infrastructure/systemd/veyrs-ingest-worker.service` | VEYRS security events: ingest worker (Redis Streams -> event store) |
| `infrastructure/systemd/veyrs-jobs.service` | VEYRS module jobs (runs the due jobs of every enabled module) |
| `infrastructure/systemd/veyrs-jobs.timer` | VEYRS module jobs, every 60 seconds |
| `infrastructure/systemd/veyrs-modules-sync.service` | VEYRS module units (start the workers of enabled modules, stop the others) |
| `infrastructure/systemd/veyrs-modules-sync.timer` | VEYRS module units reconciler, every 60 seconds |
| `infrastructure/systemd/veyrs-responder.service` | VEYRS Sentinel responder (the only process that writes to a WAF) |
| `infrastructure/systemd/veyrs-responder.timer` | VEYRS Sentinel responder, every 60 seconds |
| `infrastructure/systemd/veyrs-retention.service` | VEYRS audit retention (deletes audit records past their retention period) |
| `infrastructure/systemd/veyrs-retention.timer` | VEYRS audit retention, once a day |
| `infrastructure/systemd/veyrs-scanner.service` | VEYRS scanner on this server (idle until the console turns it on) |
| `infrastructure/systemd/veyrs-soar-worker.service` | VEYRS SOAR: playbook executor (runs due playbook steps every 15 s) |
| `infrastructure/systemd/veyrs-tls-sync.service` | VEYRS web certificate installer (applies the certificate chosen in the console to this node's nginx) |
| `infrastructure/systemd/veyrs-tls-sync.timer` | VEYRS web certificate installer, every 30 seconds |
| `infrastructure/systemd/veyrs-updater.path` | VEYRS update requests (starts the root updater when the console queues one) |
| `infrastructure/systemd/veyrs-updater.service` | VEYRS self-update (applies one queued request: verify, back up, install, health-check) |
| `integrations/systemd/veyrs-intel-sync.service` | VEYRS intelligence feed sync (NVD + EPSS + KEV + CWE) |
| `integrations/systemd/veyrs-intel-sync.timer` | VEYRS intelligence refresh tick |
| `integrations/veyrs-agent/veyrs-agent.service` | VEYRS execution agent (scanner runner) |

## Files by area

### API routers

44 files.

| File | Purpose |
|---|---|
| `backend/veyrs/api/__init__.py` | HTTP layer. Versioned; v1 is the only stable contract. |
| `backend/veyrs/api/v1/__init__.py` | v1 API router assembly. |
| `backend/veyrs/api/v1/admin.py` | Tenant administration: organizations, users, teams, departments, roles, API keys and the audit trail. |
| `backend/veyrs/api/v1/advisories.py` | Vendor advisories entered by hand or pasted from an e-mail (0.63.0). |
| `backend/veyrs/api/v1/agents.py` | Execution agents: control plane and agent data plane (spec section 33). |
| `backend/veyrs/api/v1/ai.py` | AI gateway, assistant and natural-language search endpoints (spec 19/20). |
| `backend/veyrs/api/v1/assets.py` | Asset inventory API (spec sections 7 and 8). |
| `backend/veyrs/api/v1/attribution.py` | Why did this finding change? (see services/attribution.py) |
| `backend/veyrs/api/v1/auth.py` | Authentication endpoints: login, refresh, logout, me, password change. |
| `backend/veyrs/api/v1/background_jobs.py` | Background jobs (0.68.0): list, follow, stop, and collect the result. |
| `backend/veyrs/api/v1/cmdb.py` | Asset sources: importing an external inventory and comparing two of them. |
| `backend/veyrs/api/v1/compliance.py` | Compliance endpoints (spec sections 16 and 27). |
| `backend/veyrs/api/v1/cvss.py` | Interactive CVSS calculator endpoints. |
| `backend/veyrs/api/v1/diagnostics.py` | Administration > Diagnostics: what runs, what should run, what to do. |
| `backend/veyrs/api/v1/engagements.py` | Engagements, scan tests, endpoints and risk acceptance (spec section 32). |
| `backend/veyrs/api/v1/exports.py` | Section exports: a console section as CSV, XLSX, JSON or Word (0.86.0). |
| `backend/veyrs/api/v1/finding_environmental.py` | Environmental CVSS re-score of a finding, and the compensating-controls report. |
| `backend/veyrs/api/v1/findings.py` | Vulnerability and finding API: the operator's daily work queue. |
| `backend/veyrs/api/v1/fix_plan.py` | Fix plan API, and the operator's vendor upgrade-path rules it applies. |
| `backend/veyrs/api/v1/forge_link.py` | Administration -> FORGE: the address and key of FORGE, the protection FORGE proved with its ARES tests, and the findings the IPS of a FortiGate stops. Logic in services/forge_client and services/ips_c |
| `backend/veyrs/api/v1/integrations.py` | Scanner imports and ITSM connectors (spec sections 14 and 31). |
| `backend/veyrs/api/v1/intel.py` | Threat-intelligence API: CVE, CWE, CPE, EPSS, CISA KEV and feed ingestion. |
| `backend/veyrs/api/v1/intel_refresh.py` | Refresh every intelligence feed now (0.59.0). |
| `backend/veyrs/api/v1/knowledge.py` | Documents, threat intelligence feeds, knowledge base and global search. |
| `backend/veyrs/api/v1/module_admin.py` | Optional modules: the switches, their jobs, and what the console loads. |
| `backend/veyrs/api/v1/notification_admin.py` | Outbound webhooks and tenant notification-template overrides (0.93.0). |
| `backend/veyrs/api/v1/nvd_api_key.py` | NVD API key: set, replace or remove it from the console (0.93.6). |
| `backend/veyrs/api/v1/organizations.py` | Settings › Organizations: the organizations of this installation (0.101.0). |
| `backend/veyrs/api/v1/outbound_proxy.py` | Outbound proxy: the HTTP(S) proxy VEYRS uses to reach the Internet (0.58.0). |
| `backend/veyrs/api/v1/policies.py` | Policy administration: SLA, escalation and assignment rules. |
| `backend/veyrs/api/v1/report_builder.py` | Report builder API: ad-hoc reports from a curated catalog, plus saved reports. |
| `backend/veyrs/api/v1/reports.py` | Dashboards and report exports (spec sections 27 and 29). |
| `backend/veyrs/api/v1/risk_register.py` | Risk register API: risks that are not findings, and who answers for them. |
| `backend/veyrs/api/v1/satom_link.py` | Administration -> SATOM: switch the SATOM connection on, list SATOM's addresses, hand out the pairing code (0.79.0). Logic in services/satom_link. |
| `backend/veyrs/api/v1/schemas.py` | Request/response models for the v1 API. |
| `backend/veyrs/api/v1/system.py` | Installed software and network requirements of this installation. |
| `backend/veyrs/api/v1/team_import.py` | Bringing teams in from NetBox or from the directory. |
| `backend/veyrs/api/v1/tickets.py` | Ticketing, workflow and notification API (spec sections 13, 14, 15, 30). |
| `backend/veyrs/api/v1/trust_store.py` | TLS trust store: the CAs this installation accepts when it connects out. |
| `backend/veyrs/api/v1/updates.py` | Software update: the installation's version, the latest release, and a request for the root updater to apply it. |
| `backend/veyrs/api/v1/uploads.py` | Bounded body reading shared by the routes that accept files or raw bodies. |
| `backend/veyrs/api/v1/views.py` | Saved views: an operator's own queues. |
| `backend/veyrs/api/v1/vuln_schemas.py` | Request/response models for assets, intelligence, vulnerabilities and SLA. |
| `backend/veyrs/api/v1/web_tls.py` | The certificate VEYRS serves: request (CSR), attach the signed certificate, install it on every app node, roll back. |

### Services (business logic)

107 files.

| File | Purpose |
|---|---|
| `backend/veyrs/services/__init__.py` | Business services - the layer routes call into. No HTTP objects here. |
| `backend/veyrs/services/advisories.py` | Vendor advisories entered by hand or pasted from an e-mail (0.63.0). |
| `backend/veyrs/services/agent_devices.py` | Devices an agent scans, and the package inventory of a Linux server (0.125.0). |
| `backend/veyrs/services/agents.py` | Execution-agent lifecycle, dispatch and result intake (spec section 33). |
| `backend/veyrs/services/ai/__init__.py` | VEYRS AI subsystem. |
| `backend/veyrs/services/ai/capabilities.py` | The AI features themselves (spec section 19), all grounded in VEYRS data. |
| `backend/veyrs/services/ai/connection_test.py` | *Test connection* of an AI provider. |
| `backend/veyrs/services/ai/gateway.py` | The AI gateway: the single door between VEYRS and any model (spec 19/20). |
| `backend/veyrs/services/ai/guardrails.py` | Input/output guardrails for every AI call (spec section 20). |
| `backend/veyrs/services/ai/lookup.py` | What the assistant reads before it answers: reports that the model picks. |
| `backend/veyrs/services/ai/nlquery.py` | Natural-language -> structured query translation (spec section 19). |
| `backend/veyrs/services/ai/providers.py` | Provider abstraction layer (spec section 19). |
| `backend/veyrs/services/ai/recall.py` | What people wrote in VEYRS, for the assistant: how it was solved, why it was decided. |
| `backend/veyrs/services/ai/token_auth.py` | Sign-in for model gateways whose bearer token expires. |
| `backend/veyrs/services/analytics.py` | Dashboard and analytics queries (spec section 27). |
| `backend/veyrs/services/appsec.py` | Application-security context for findings: taxonomy and ownership. |
| `backend/veyrs/services/artex_decision.py` | Turn an ARTEX finding into the two things a customer actually needs: a WAF-signature request for FORGE, and a plain "fix your backend" message. |
| `backend/veyrs/services/attribution.py` | Why did this finding change? Attribution of closes and reopens. |
| `backend/veyrs/services/audit.py` | Audit-trail writer. |
| `backend/veyrs/services/autoticket.py` | Open remediation tickets without a human clicking, and refuse to do it badly. |
| `backend/veyrs/services/background_jobs.py` | Background jobs (0.68.0): every write the console makes runs as a job. |
| `backend/veyrs/services/cmdb.py` | Reading somebody else's asset inventory, and telling two of them apart. |
| `backend/veyrs/services/compliance.py` | Compliance engine (spec sections 16 and 27). |
| `backend/veyrs/services/correlation.py` | CVE -> product -> asset correlation, and the finding lifecycle it produces. |
| `backend/veyrs/services/cvss_assist.py` | Turn a pasted security bulletin into a filled-in CVSS calculator. |
| `backend/veyrs/services/cvss_environmental.py` | Environmental CVSS re-score of one finding. |
| `backend/veyrs/services/db_roles.py` | The API's database role, separate from the table owner (SEC-08, 0.94.0). |
| `backend/veyrs/services/dedupe.py` | Configurable finding deduplication (the DefectDojo model, reimplemented). |
| `backend/veyrs/services/diagnostics.py` | Diagnostics: what runs, what should run, and what to do about the difference. |
| `backend/veyrs/services/digest.py` | The daily digest: VEYRS goes out and finds the operator. |
| `backend/veyrs/services/docs.py` | Confluence: publishing VEYRS runbooks into the wiki the organisation reads. |
| `backend/veyrs/services/documents.py` | Document intelligence (spec section 18). |
| `backend/veyrs/services/endpoints.py` | Endpoint parsing, canonicalisation and finding attachment. |
| `backend/veyrs/services/engagements.py` | Engagement/test lifecycle, scoped reimport and risk acceptance. |
| `backend/veyrs/services/fix_plan.py` | Fix plan: which version fixes everything open on a product, and how far away it is. |
| `backend/veyrs/services/forge_client.py` | Hand a decided WAF-signature request to FORGE, and read what FORGE proved. |
| `backend/veyrs/services/identity.py` | One person in several organizations (0.101.0). |
| `backend/veyrs/services/importers/__init__.py` | Scanner import framework (spec section 31). |
| `backend/veyrs/services/importers/base.py` | Canonical scanner record and the normalizer every importer feeds (spec 31). |
| `backend/veyrs/services/importers/parsers.py` | Vendor export parsers (spec section 31). |
| `backend/veyrs/services/importers/parsers_appsec.py` | Application-security, IaC and Kubernetes formats added with the application-security coverage. |
| `backend/veyrs/services/importers/parsers_modern.py` | Parsers for the modern toolchain: SAST, SCA, DAST, IaC and cloud posture. |
| `backend/veyrs/services/ingest_admin.py` | `veyrs dedupe ...` -- one-off data migrations of the ingest pipeline. |
| `backend/veyrs/services/intake.py` | Where data comes in, assigned to one organization (0.101.0). |
| `backend/veyrs/services/intel_pipeline.py` | Turns freshly ingested intelligence into tenant findings. |
| `backend/veyrs/services/intel_refresh.py` | Refresh every intelligence feed now, asked for in the console (0.59.0). |
| `backend/veyrs/services/intel_schedule.py` | How often each intelligence feed refreshes, and who gets to decide. |
| `backend/veyrs/services/intelligence.py` | Ingestion of global threat intelligence: NVD/CVE, EPSS, CISA KEV. |
| `backend/veyrs/services/inventory.py` | Software inventory: turning what an operator calls something into CPE identity. |
| `backend/veyrs/services/ips_coverage.py` | Is a finding already stopped by the IPS of a FortiGate? |
| `backend/veyrs/services/itsm.py` | ITSM connectors: ServiceNow, Jira Service Management, generic webhook. |
| `backend/veyrs/services/itsm_inbound.py` | Inbound ITSM events: the return leg of the sync (spec section 34). |
| `backend/veyrs/services/jobs.py` | The module jobs runner: `veyrs jobs run-due \| list \| run <name> [--force]`. |
| `backend/veyrs/services/ldap_auth.py` | Directory authentication: LDAP and Active Directory. |
| `backend/veyrs/services/local_scanner.py` | The scanner on this server, run from the console (0.111.0). |
| `backend/veyrs/services/mfa_admin.py` | Operator commands for two-factor sign-in, run on the host. |
| `backend/veyrs/services/mfa_policy.py` | Organization policy: a second factor is required to use VEYRS (R-07). |
| `backend/veyrs/services/module_units.py` | Long-running units of optional modules follow the module switch. |
| `backend/veyrs/services/net_guard.py` | Outbound-URL guard shared by every connector that calls a configured URL. |
| `backend/veyrs/services/netbox_reader.py` | Reading NetBox the way the standalone explorer does (0.67.0). |
| `backend/veyrs/services/netbox_template.py` | NetBox templates (0.66.0): what a NetBox source syncs, picked field by field. |
| `backend/veyrs/services/network_requirements.py` | Every network destination VEYRS needs -- Administration > Network access. |
| `backend/veyrs/services/notifications.py` | Notification dispatch: in-app, email, webhook (spec section 30). |
| `backend/veyrs/services/num_filter.py` | Numeric column filters typed as a short expression (0.78.0, SI-0043). |
| `backend/veyrs/services/nvd_api_key.py` | NVD API key set in the console (0.93.6). |
| `backend/veyrs/services/nvd_backfill.py` | Whether this installation holds the whole NVD history, and where a load stopped (0.59.0). |
| `backend/veyrs/services/oidc_auth.py` | Single sign-on through the organization's identity provider (OpenID Connect). |
| `backend/veyrs/services/org_slug.py` | The organization slug, and changing it (0.52.0). |
| `backend/veyrs/services/organizations.py` | Creating, suspending and populating organizations (0.101.0). |
| `backend/veyrs/services/outbound_proxy.py` | Outbound HTTP(S) proxy: how VEYRS reaches the Internet from a network that only lets traffic out through a proxy (0.58.0). |
| `backend/veyrs/services/password_policy.py` | Organization password policy (0.44.0, owner request). |
| `backend/veyrs/services/priority_factors.py` | Extra finding-priority factors contributed by optional modules. |
| `backend/veyrs/services/radius_auth.py` | RADIUS authentication (AAA) for one organization, with the server's own second factor. |
| `backend/veyrs/services/remediation.py` | One entry point for "somebody must fix this finding", whichever queue owns it. |
| `backend/veyrs/services/report_builder.py` | Report builder: ad-hoc tabular reports from a curated catalog, never from SQL. |
| `backend/veyrs/services/reporting.py` | Report generation and export (spec section 29). |
| `backend/veyrs/services/retention.py` | Data retention: `veyrs prune`. |
| `backend/veyrs/services/risk.py` | Persistence side of the risk engine: profile resolution and bulk re-scoring. |
| `backend/veyrs/services/risk_acceptance.py` | Accept the risk of a finding, or of every asset of one CVE (0.108.0). |
| `backend/veyrs/services/risk_register.py` | Domain service for the risk register. Every write goes through here. |
| `backend/veyrs/services/risk_register_mode.py` | The switch that decides whether this tenant keeps a risk register at all. |
| `backend/veyrs/services/satom_fleet.py` | SATOM's devices and its Linux servers in VEYRS (0.131.0, owner request). |
| `backend/veyrs/services/satom_link.py` | SATOM connection: one switch plus SATOM's addresses (0.79.0, owner request). |
| `backend/veyrs/services/scanners.py` | Pulling scan results from a scanner's own API (spec section 31, phase 33). |
| `backend/veyrs/services/scanning.py` | Active scanning: the switch that decides whether VEYRS probes anything. |
| `backend/veyrs/services/search.py` | Global and semantic search (spec section 28). |
| `backend/veyrs/services/secret_mask.py` | Masking of exposed secrets AT INGEST: what VEYRS may keep of a leaked credential. |
| `backend/veyrs/services/secret_storage.py` | Where stored credentials live, and moving them between local and an external vault. |
| `backend/veyrs/services/shared_settings.py` | Settings the main organization shares with others (0.101.0). |
| `backend/veyrs/services/sla.py` | SLA and escalation engines (spec sections 11 and 12). |
| `backend/veyrs/services/software_inventory.py` | Installed software on this node -- Administration > Installed software. |
| `backend/veyrs/services/sync_schedule.py` | Settings -> Schedule: everything VEYRS reads on its own, in one list. |
| `backend/veyrs/services/synced_fields.py` | What the asset sources said about each asset, as columns (0.75.0). |
| `backend/veyrs/services/team_import.py` | Teams that already exist somewhere else, brought in rather than retyped. |
| `backend/veyrs/services/teams.py` | Team ownership: name resolution, membership, and the ownership expression. |
| `backend/veyrs/services/tenant_defaults.py` | Built-in defaults every tenant needs on day one. |
| `backend/veyrs/services/threatintel.py` | Threat-intelligence feeds and the knowledge base (spec sections 17 and 21). |
| `backend/veyrs/services/tick.py` | The hourly tick: what it does besides the feeds, and proof that it ran. |
| `backend/veyrs/services/ticketing.py` | Ticket lifecycle and ITIL mapping (spec sections 14 and 15). |
| `backend/veyrs/services/ticketing_mode.py` | Which ticketing system is the authority: VEYRS' own queue, or an external one. |
| `backend/veyrs/services/trust_store.py` | TLS trust store: import CAs, build the verification context every outbound client uses, and diagnose a server's certificate in terms an operator can act on. |
| `backend/veyrs/services/updates.py` | Software update check, and the UNPRIVILEGED half of self-update. |
| `backend/veyrs/services/versions.py` | Version and name normalisation used by CPE/product correlation. |
| `backend/veyrs/services/views.py` | Saved views: store a query, replay it, never widen it. |
| `backend/veyrs/services/web_tls.py` | The certificate VEYRS serves: request it here, have it signed anywhere, install it on every app node. |
| `backend/veyrs/services/workflow.py` | The workflow engine (spec section 13). |
| `backend/veyrs/services/xmlsafe.py` | One implementation of "parse this XML without letting it own us". |

### Models (schema)

28 files.

| File | Purpose |
|---|---|
| `backend/veyrs/models/__init__.py` | SQLAlchemy models. Importing this package registers every table on Base.metadata. |
| `backend/veyrs/models/advisory.py` | Vendor advisories entered by hand or pasted from an e-mail (0.63.0). |
| `backend/veyrs/models/agent.py` | Execution agents: remote workers that RUN scanners (spec section 33). |
| `backend/veyrs/models/ai.py` | AI gateway configuration and conversation state (spec sections 19 and 20). |
| `backend/veyrs/models/appsec.py` | Application-security configuration tables. |
| `backend/veyrs/models/assets.py` | Tenant asset inventory, business services and asset<->product installation. |
| `backend/veyrs/models/audit.py` | Append-only audit trail. |
| `backend/veyrs/models/background_jobs.py` | Background jobs (0.68.0): every write the console makes runs as a job. |
| `backend/veyrs/models/base.py` | Declarative base plus the mixins every VEYRS table is built from. |
| `backend/veyrs/models/cmdb.py` | External asset sources: a CMDB export, an arbitrary JSON API, or NetBox. |
| `backend/veyrs/models/compliance.py` | Compliance framework, control, evidence and assessment model (spec 16/27). |
| `backend/veyrs/models/diagnostics.py` | What each app node last said about itself (Administration > Diagnostics). |
| `backend/veyrs/models/engagement.py` | Engagement / test scoping, endpoints and risk acceptance (spec section 32). |
| `backend/veyrs/models/integration.py` | Importer runs and external-system links (spec sections 14 and 31). |
| `backend/veyrs/models/intelligence.py` | Global security intelligence: CVE, CWE, CPE, EPSS, CISA KEV, vendor/product. |
| `backend/veyrs/models/jobs.py` | Module jobs: every run, and the last state of each job. |
| `backend/veyrs/models/knowledge.py` | Threat intelligence feeds, document intelligence and the knowledge base. |
| `backend/veyrs/models/report_queries.py` | Saved report-builder queries: a question an operator asks more than once. |
| `backend/veyrs/models/risk_register.py` | The risk register: risks that are not findings, and the RACI that owns them. |
| `backend/veyrs/models/sla.py` | SLA and escalation policies (spec sections 11 and 12). |
| `backend/veyrs/models/tenancy.py` | Organizations, users, teams, departments, roles and permissions. |
| `backend/veyrs/models/ticketing.py` | Ticketing and ITIL record types (spec sections 14 and 15). |
| `backend/veyrs/models/trust.py` | TLS trust store: the certificate authorities this installation ACCEPTS when it connects out (CMDB, scanners, ITSM, directory, single sign-on, SMTP, AI endpoints, vault, intelligence feeds). |
| `backend/veyrs/models/upgrade.py` | Operator-maintained vendor upgrade-path rules, read by the fix plan. |
| `backend/veyrs/models/views.py` | Saved views: the filter set an operator opens every morning. |
| `backend/veyrs/models/vulnerability.py` | Tenant-side vulnerability management: findings, their lifecycle, risk scores and the configurable risk profiles that produce them. |
| `backend/veyrs/models/web_tls.py` | The certificate VEYRS PRESENTS to browsers (the mirror image of the trust store, which holds the CAs it ACCEPTS when it connects out). |
| `backend/veyrs/models/workflow.py` | Workflow and notification models (spec sections 13 and 30). |

### Security

16 files.

| File | Purpose |
|---|---|
| `backend/veyrs/security/__init__.py` | Authentication, authorization and hardening primitives. |
| `backend/veyrs/security/account_codes.py` | One-time codes sent by e-mail for account recovery and e-mail changes (0.44.0). |
| `backend/veyrs/security/agent_auth.py` | Authentication for execution agents (spec section 33). |
| `backend/veyrs/security/auth.py` | Password hashing, token issuance and API-key handling. |
| `backend/veyrs/security/deps.py` | FastAPI authorization dependencies. |
| `backend/veyrs/security/lockout.py` | Failed-credential accounting: who may try a credential again, and when. |
| `backend/veyrs/security/mfa.py` | Time-based one-time passwords (RFC 6238) for local password logins. |
| `backend/veyrs/security/mfa_delivery.py` | Second factors delivered to the person: a code by e-mail or by Telegram. |
| `backend/veyrs/security/permissions.py` | The single source of truth for VEYRS permissions and built-in roles. |
| `backend/veyrs/security/platform.py` | Who may open the installation-wide pages (platform administration). |
| `backend/veyrs/security/ratelimit.py` | Rate limiting (spec section 24, threat model T-API-ABUSE). |
| `backend/veyrs/security/role_guide.py` | What a role lets somebody do, in the words of the console. |
| `backend/veyrs/security/scope.py` | Team-level visibility: the ABAC seam `tenancy.py` promised and never enforced. |
| `backend/veyrs/security/secret_vault.py` | Client for an external secret store: HashiCorp Vault or OpenBao, KV version 2. |
| `backend/veyrs/security/secrets.py` | Envelope encryption for secrets stored in the database (spec section 24). |
| `backend/veyrs/security/tenant_guard.py` | Tenant isolation guards that do not depend on remembering a filter (R-23). |

### Engines

8 files.

| File | Purpose |
|---|---|
| `backend/veyrs/engines/__init__.py` | VEYRS decision engines: CVSS, EPSS, KEV, risk, SLA, escalation, workflow. |
| `backend/veyrs/engines/cvss/__init__.py` | VEYRS CVSS_ENGINE - one façade over the versioned calculators. |
| `backend/veyrs/engines/cvss/common.py` | Shared helpers for the VEYRS CVSS engine. |
| `backend/veyrs/engines/cvss/v2.py` | CVSS v2.0 scoring, per the FIRST "A Complete Guide to the CVSS Version 2.0". |
| `backend/veyrs/engines/cvss/v3.py` | CVSS v3.0 and v3.1 scoring, per the FIRST specification documents. |
| `backend/veyrs/engines/cvss/v4.py` | CVSS v4.0 scoring - faithful port of the FIRST.org reference implementation. |
| `backend/veyrs/engines/cvss/v4_tables.py` | CVSS v4.0 official scoring tables. |
| `backend/veyrs/engines/risk.py` | VEYRS Risk Engine. |

### Intelligence feeds

2 files.

| File | Purpose |
|---|---|
| `backend/veyrs/intel/__init__.py` | Outbound collection for VEYRS's intelligence feeds. |
| `backend/veyrs/intel/feeds.py` | Fetch NVD 2.0, EPSS and CISA KEV, hand them to the ingest layer, correlate. |

### Backend core

290 files.

| File | Purpose |
|---|---|
| `backend/veyrs/__init__.py` | VEYRS - Unified Cybersecurity Risk Management. |
| `backend/veyrs/__main__.py` |  |
| `backend/veyrs/cli.py` | VEYRS operational CLI. |
| `backend/veyrs/config.py` | VEYRS runtime configuration. |
| `backend/veyrs/data/__init__.py` | Static reference data shipped with VEYRS (framework catalogues, lookup tables). |
| `backend/veyrs/data/attack.py` | MITRE ATT&CK (Enterprise) technique catalogue -- the one shared copy. |
| `backend/veyrs/data/attack_enterprise.json` |  |
| `backend/veyrs/data/frameworks.py` | Built-in compliance catalogues. |
| `backend/veyrs/db.py` | Database engine, session factory and the tenant-scoped session helper. |
| `backend/veyrs/features/__init__.py` | Feature packages: one sub-package per optional module. |
| `backend/veyrs/features/attack_paths/__init__.py` | Attack paths: a per-tenant attack graph and the analyses built on it. |
| `backend/veyrs/features/attack_paths/api.py` | Attack-paths API (`/attack-paths`). Mounted behind the module guard (404 while off). |
| `backend/veyrs/features/attack_paths/builder.py` | Build the attack graph of one tenant from what the platform knows. |
| `backend/veyrs/features/attack_paths/graph.py` | Graph algorithms of the attack-path engine. Pure Python, no I/O, no database. |
| `backend/veyrs/features/attack_paths/hooks.py` | Registrations of the attack-paths module: the `attack_path` priority factor. |
| `backend/veyrs/features/attack_paths/jobs.py` | Periodic job of the attack-paths module. |
| `backend/veyrs/features/attack_paths/models.py` | Tables of the attack-paths module (tenant tables, RLS forced by init-db). |
| `backend/veyrs/features/attack_paths/service.py` | Attack-path analyses: recompute, persist, read, participation, priority factor. |
| `backend/veyrs/features/bizservices/__init__.py` | Business service intelligence (ITSI-inspired). |
| `backend/veyrs/features/bizservices/api.py` | Business services API (`/business-services`). Mounted behind the module guard. |
| `backend/veyrs/features/bizservices/jobs.py` | Periodic jobs of the business-services module. |
| `backend/veyrs/features/bizservices/models.py` | Tables of the business-services module (tenant tables, RLS forced by init-db). |
| `backend/veyrs/features/bizservices/service.py` | Business service intelligence: composition, KPIs, health, correlation, exposure. |
| `backend/veyrs/features/cases/__init__.py` | Cases: security case management. |
| `backend/veyrs/features/cases/api.py` | Cases API (`/cases`). Mounted behind the module guard (404 while off). |
| `backend/veyrs/features/cases/config.py` | Per-tenant case settings (``case_settings``; absent = defaults). |
| `backend/veyrs/features/cases/hooks.py` | Registrations of the cases module (``ModuleSpec.hooks``). |
| `backend/veyrs/features/cases/models.py` | Tables of the cases module (all tenant tables, RLS forced by init-db). |
| `backend/veyrs/features/cases/schema.py` | Idempotent DDL of the cases module, applied by ``init-db``. |
| `backend/veyrs/features/cases/service.py` | Case management logic and the public contract of the cases module. |
| `backend/veyrs/features/changes/__init__.py` | Change management: CAB approval, windows, risk, backout, verification. |
| `backend/veyrs/features/changes/api.py` | Change management API (`/changes`). Mounted behind the module guard. |
| `backend/veyrs/features/changes/hooks.py` | Change management registrations (imported once per process by modules.load_hooks). |
| `backend/veyrs/features/changes/jobs.py` | Change management job (ModuleSpec.jobs; `veyrs jobs run-due`). |
| `backend/veyrs/features/changes/models.py` | Change management tables (tenant tables, RLS forced by init-db). |
| `backend/veyrs/features/changes/service.py` | Change management: CAB approval, scheduling in windows, verification. |
| `backend/veyrs/features/cloud/__init__.py` | Cloud security: read-only posture of clouds, Kubernetes clusters and Docker hosts. |
| `backend/veyrs/features/cloud/api.py` | Cloud security API (`/cloud`). Mounted behind the module guard (404 while off). |
| `backend/veyrs/features/cloud/collector.py` | Live, read-only collection from a Kubernetes API server. |
| `backend/veyrs/features/cloud/docker.py` | Docker configuration analysis (pure): `docker inspect` output and daemon.json. |
| `backend/veyrs/features/cloud/jobs.py` | Periodic job of the cloud module (run by `veyrs jobs run-due` while the module is on). |
| `backend/veyrs/features/cloud/k8s.py` | Kubernetes RBAC and workload analysis (pure: objects in, detections out). |
| `backend/veyrs/features/cloud/models.py` | Tables of the cloud-security module (all tenant tables, RLS forced by init-db). |
| `backend/veyrs/features/cloud/posture.py` | Posture-report summaries and the Prowler resource inventory (pure). |
| `backend/veyrs/features/cloud/service.py` | Cloud-security logic: analyses, findings through the unified ingest, clusters, posture imports and cloud asset discovery. |
| `backend/veyrs/features/dashboards/__init__.py` | Posture dashboards, customisable widgets and the extended report catalogue. |
| `backend/veyrs/features/dashboards/api.py` | Dashboards and reports API (`/dashboards`). Behind the module guard. |
| `backend/veyrs/features/dashboards/jobs.py` | Periodic jobs of the dashboards module. |
| `backend/veyrs/features/dashboards/layouts.py` | Built-in dashboards and customisable layouts (personal and shared). |
| `backend/veyrs/features/dashboards/models.py` | Tables of the dashboards module (tenant-owned, RLS through TenantMixin). |
| `backend/veyrs/features/dashboards/reports.py` | Report types, rendering, schedules and history. |
| `backend/veyrs/features/dashboards/widgets.py` | The widget registry: every widget is a server-side query plus a renderer type. |
| `backend/veyrs/features/detection/__init__.py` | Detection: the SIEM detection engine, risk-based alerting and alerts. |
| `backend/veyrs/features/detection/alerts.py` | Alerts: raising (with deduplication and storm aggregation), suppressions, exceptions, triage. |
| `backend/veyrs/features/detection/api.py` | Detection API (`/detection`). Mounted behind the module guard (404 while off). |
| `backend/veyrs/features/detection/attack.py` | ATT&CK coverage matrix of the detection rules. |
| `backend/veyrs/features/detection/config.py` | Per-tenant detection settings (``detection_settings``; absent = defaults). |
| `backend/veyrs/features/detection/engine.py` | Rule evaluation: one rule snapshot, one time window, one event source. |
| `backend/veyrs/features/detection/fieldmap.py` | Sigma logsources and field names -> the events module's normalized fields. |
| `backend/veyrs/features/detection/hooks.py` | Registrations of the detection module with other modules (``ModuleSpec.hooks``). |
| `backend/veyrs/features/detection/logic.py` | Detection logic trees: the compiled form of a Sigma detection. |
| `backend/veyrs/features/detection/models.py` | Tables of the detection module (all tenant tables, RLS forced by init-db). |
| `backend/veyrs/features/detection/regex_guard.py` | Refuse regular expressions that backtrack exponentially (audit B-M6). |
| `backend/veyrs/features/detection/rules.py` | Rules: validation, immutable versions, the engineering lifecycle, testing. |
| `backend/veyrs/features/detection/runner.py` | From engine hits to stored hits, risk observations and alerts. |
| `backend/veyrs/features/detection/scheduler.py` | The detection scheduler and the retention job (``ModuleSpec.jobs``). |
| `backend/veyrs/features/detection/schema.py` | Idempotent DDL of the detection module, applied by ``init-db``. |
| `backend/veyrs/features/detection/service.py` | Public functions of the detection module (cross-module contract). |
| `backend/veyrs/features/detection/sigma.py` | Sigma rule compiler (own implementation, written from the public Sigma specification; no pySigma code). |
| `backend/veyrs/features/detection/starter.py` | Built-in starter rules (VEYRS content, written for the normalized events). |
| `backend/veyrs/features/detection/yamlsafe.py` | A small, safe YAML subset reader for Sigma rules (stdlib only). |
| `backend/veyrs/features/dns_review/__init__.py` | DNS and connections review: names nobody should ask for, and strange addresses. |
| `backend/veyrs/features/dns_review/api.py` | DNS and connections review API (`/dns-review`). Mounted behind the module guard. |
| `backend/veyrs/features/dns_review/catalogue.py` | What the review knows about names and public DNS servers without asking anybody. |
| `backend/veyrs/features/dns_review/engine.py` | The judgement itself: DNS questions and connections in, findings with reasons out. |
| `backend/veyrs/features/dns_review/jobs.py` | Jobs of the DNS and connections review (run by `veyrs jobs run-due` while the module is on). |
| `backend/veyrs/features/dns_review/lists.py` | Public address lists: which country an address is registered in, and Tor, VPN and hosting ranges. |
| `backend/veyrs/features/dns_review/models.py` | Tables of the DNS and connections review. |
| `backend/veyrs/features/dns_review/service.py` | Reading the events, storing what the review finds and handing it on. |
| `backend/veyrs/features/easm/__init__.py` | External attack surface management (EASM). |
| `backend/veyrs/features/easm/api.py` | EASM API (`/easm`). Mounted behind the module guard (404 while off). |
| `backend/veyrs/features/easm/hooks.py` | Registrations of the EASM module (imported once per process by modules.load_hooks). |
| `backend/veyrs/features/easm/jobs.py` | Periodic jobs of the EASM module (run by `veyrs jobs run-due` while the module is on). |
| `backend/veyrs/features/easm/models.py` | Tables of the EASM module. Every table is a tenant table (RLS forced by init-db). |
| `backend/veyrs/features/easm/parser.py` | The `easm` importer: misconfiguration findings from an EASM run. |
| `backend/veyrs/features/easm/service.py` | EASM logic: authorized scopes, planning, result intake, correlation, changes. |
| `backend/veyrs/features/events/__init__.py` | Security events: the event platform the SOC modules build on. |
| `backend/veyrs/features/events/api.py` | Security events API (`/events`). Mounted behind the module guard (404 while off). |
| `backend/veyrs/features/events/buffer.py` | Redis Streams buffer between the receivers (HTTP, syslog) and the ingest worker. |
| `backend/veyrs/features/events/config.py` | Installation-level settings of the security-events module (VEYRS_* env). |
| `backend/veyrs/features/events/enrich.py` | Ingest-time enrichment of a normalized batch (one tenant, one session). |
| `backend/veyrs/features/events/fields.py` | The normalized security-event field catalogue (ECS-aligned subset). |
| `backend/veyrs/features/events/health.py` | Source health: events/min, parse error rate, drops, silence. |
| `backend/veyrs/features/events/hooks.py` | Extension points other modules register into (detection, TIP, UEBA, XDR...). |
| `backend/veyrs/features/events/jobs.py` | Periodic jobs of the events module (ModuleSpec.jobs; run by `veyrs jobs run-due`). |
| `backend/veyrs/features/events/maintenance.py` | Maintenance windows: the shared "this noise is planned" concept. |
| `backend/veyrs/features/events/models.py` | Tables of the security-events module. |
| `backend/veyrs/features/events/normalize.py` | Parser output -> one storable row of `security_events`. |
| `backend/veyrs/features/events/parsers/__init__.py` | Parser registry: kind -> parser, per-record detection, syslog unwrapping. |
| `backend/veyrs/features/events/parsers/base.py` | The parser contract shared by every log-format parser. |
| `backend/veyrs/features/events/parsers/cef.py` | ArcSight Common Event Format (CEF), from the public CEF specification. |
| `backend/veyrs/features/events/parsers/dns.py` | DNS server logs: BIND, Unbound, dnsmasq / Pi-hole, Windows DNS Server, AdGuard Home. |
| `backend/veyrs/features/events/parsers/fortinet.py` | Fortinet FortiWeb, FortiGate (FortiOS) and FortiADC key=value logs. |
| `backend/veyrs/features/events/parsers/jsonmap.py` | Generic JSON with an optional per-source field map. |
| `backend/veyrs/features/events/parsers/kv.py` | FortiOS-style ``key=value`` tokenizer (FortiGate, FortiWeb, FortiADC, ...). |
| `backend/veyrs/features/events/parsers/suricata.py` | Suricata EVE JSON (one JSON object per line, ``event_type`` selects the log). |
| `backend/veyrs/features/events/parsers/syslog.py` | Syslog: RFC 5424 and RFC 3164 (BSD) lines. |
| `backend/veyrs/features/events/parsers/wazuh.py` | Wazuh alerts (``alerts.json`` layout, one JSON alert per line). |
| `backend/veyrs/features/events/parsers/webhook.py` | Generic webhook JSON (alerts POSTed by monitoring / SaaS tools). |
| `backend/veyrs/features/events/parsers/windows.py` | Windows Event Log as JSON: Winlogbeat and NXLog ``im_msvistalog``. |
| `backend/veyrs/features/events/parsers/zeek.py` | Zeek JSON logs (``LogAscii::use_json=T``): conn, http, dns, ssl, notice. |
| `backend/veyrs/features/events/partitions.py` | Day partitions of `security_events` (PostgreSQL backend). |
| `backend/veyrs/features/events/pipeline.py` | parse -> normalize -> enrich -> dedupe -> store -> post-store hooks, for one tenant batch. |
| `backend/veyrs/features/events/rba.py` | Risk-based alerting core: risk observations and the decaying entity risk. |
| `backend/veyrs/features/events/schema.py` | Idempotent DDL for `security_events` (applied by `init-db`, see ModuleSpec.schema_steps). |
| `backend/veyrs/features/events/service.py` | Security events: tenant settings, sources, trusted networks (the logic behind api.py). |
| `backend/veyrs/features/events/store/__init__.py` | Event storage backends behind one interface. |
| `backend/veyrs/features/events/store/clickhouse.py` | ClickHouse backend over the HTTP interface (httpx through the trust store). |
| `backend/veyrs/features/events/store/postgres.py` | PostgreSQL backend: `security_events`, RANGE-partitioned by day. |
| `backend/veyrs/features/events/syslog_receiver.py` | `python -m veyrs ingest-syslog`: the syslog receiver (UDP + TCP, asyncio). |
| `backend/veyrs/features/events/vql/__init__.py` | VQL - the VEYRS event query language (a pipe language inspired by, but not compatible with, SPL / KQL / ES\|QL). Reference: docs/functional/security-events.md. |
| `backend/veyrs/features/events/vql/ast.py` | VQL abstract syntax tree (plain dataclasses; the compiler walks them). |
| `backend/veyrs/features/events/vql/compiler.py` | VQL AST -> one parameterized SQL statement (per dialect). |
| `backend/veyrs/features/events/vql/dialects.py` | SQL dialects for the VQL compiler: PostgreSQL and ClickHouse. |
| `backend/veyrs/features/events/vql/errors.py` | VQL errors carry the character position they refer to. |
| `backend/veyrs/features/events/vql/executor.py` | Run a VQL query for one tenant: parse, bound, compile, execute, shape. |
| `backend/veyrs/features/events/vql/lexer.py` | VQL tokenizer. |
| `backend/veyrs/features/events/vql/lookups.py` | VQL lookup tables (``\| lookup <table> on <field>``). |
| `backend/veyrs/features/events/vql/parser.py` | VQL parser: tokens -> :class:`ast.Query`. |
| `backend/veyrs/features/events/vql/timeparse.py` | Time-range values: ``now``, relative (``-15m``, ``-24h``, ``-7d``, ``-2w``, ``-1mon``, optionally snapped: ``-1d@d`` = midnight UTC yesterday, ``@h``), ISO-8601 (``2026-11-29T08:00:00Z``; naive = UTC) |
| `backend/veyrs/features/events/worker.py` | `python -m veyrs ingest-worker`: drain the tenant streams into the event store. |
| `backend/veyrs/features/grc/__init__.py` | Governance, Risk & Compliance: extends the built-in compliance section. |
| `backend/veyrs/features/grc/api.py` | GRC API (`/grc`). Mounted behind the module guard (404 `module_disabled` while off). |
| `backend/veyrs/features/grc/assessments.py` | Assessments: scope, per-control results (with history), snapshots, SoA. |
| `backend/veyrs/features/grc/catalog/__init__.py` | The GRC framework library: what the `grc` module adds to the compliance catalogue. |
| `backend/veyrs/features/grc/catalog/cis.py` | CIS Critical Security Controls v8 -- safeguard identifiers and IG levels only. |
| `backend/veyrs/features/grc/catalog/generated/nist-800-53.json` |  |
| `backend/veyrs/features/grc/catalog/generated/nist-csf.json` |  |
| `backend/veyrs/features/grc/catalog/generated/owasp-asvs.json` |  |
| `backend/veyrs/features/grc/catalog/iso.py` | ISO/IEC 27001:2022 Annex A and ISO/IEC 27002:2022 -- identifiers only. |
| `backend/veyrs/features/grc/catalog/mapping.py` | Cross-framework control mapping, curated by VEYRS. |
| `backend/veyrs/features/grc/catalog/regulatory.py` | PCI DSS 4.0.1, DORA, NIS2 and GDPR catalogues. |
| `backend/veyrs/features/grc/catalog/swiss.py` | Swiss federal catalogues: ISA (ISG), CSO (CSV), Si001 and the FADP/DPO security rules. |
| `backend/veyrs/features/grc/evidence.py` | Automatic evidence collectors: measurements from data VEYRS actually holds. |
| `backend/veyrs/features/grc/governance.py` | Policies, risk treatment plans and control exceptions. |
| `backend/veyrs/features/grc/jobs.py` | Periodic jobs of the GRC module (run by `veyrs jobs run-due` while grc is on). |
| `backend/veyrs/features/grc/models.py` | Tables of the GRC module. All tenant-owned (RLS through TenantMixin). |
| `backend/veyrs/features/grc/package.py` | Audit preparation package: control -> evidence -> findings, as one bundle. |
| `backend/veyrs/features/grc/service.py` | GRC service: the framework library, evidence, control links and posture. |
| `backend/veyrs/features/hunting/__init__.py` | Threat hunting workspace. |
| `backend/veyrs/features/hunting/api.py` | Threat hunting API (`/hunting`). Mounted behind the module guard (404 while off). |
| `backend/veyrs/features/hunting/attack.py` | ATT&CK tactics and techniques for hunting, read from the shared catalogue. |
| `backend/veyrs/features/hunting/models.py` | Tables of the threat-hunting module (tenant tables, RLS forced by init-db). |
| `backend/veyrs/features/hunting/service.py` | Threat hunting: hunts, queries, evidence, pivots, saved queries, templates, coverage. |
| `backend/veyrs/features/hunting/templates.py` | The built-in starter set of hunting templates, one or more per ATT&CK tactic. |
| `backend/veyrs/features/identity/__init__.py` | Identity exposure: read-only directory posture (AD, generic LDAP, Entra ID). |
| `backend/veyrs/features/identity/analysis.py` | Privilege, detections and exposure scores from a Snapshot (pure, no database). |
| `backend/veyrs/features/identity/api.py` | Identity exposure API (`/identity`). Mounted behind the module guard (404 while off). |
| `backend/veyrs/features/identity/attributes.py` | Directory vocabulary: attribute allow/deny lists, userAccountControl bits, time formats. |
| `backend/veyrs/features/identity/graph_collector.py` | Entra ID collector: Microsoft Graph v1.0 with client credentials, GET only. |
| `backend/veyrs/features/identity/jobs.py` | Periodic job of the identity module (ModuleSpec.jobs; run by `veyrs jobs run-due`). |
| `backend/veyrs/features/identity/ldap_collector.py` | Active Directory / generic LDAP collector (ldap3, read-only, paged, bounded). |
| `backend/veyrs/features/identity/models.py` | Tables of the identity-exposure module. All are tenant tables (RLS FORCEd by init-db). |
| `backend/veyrs/features/identity/service.py` | Identity exposure service: configuration, collection, persistence and the public API. |
| `backend/veyrs/features/identity/snapshot.py` | The normalized result of one directory collection (pure data, no database). |
| `backend/veyrs/features/intel_plus/__init__.py` | Intelligence+ : more sources, intel history, exploitability timelines, the extended finding lifecycle and explainable prioritization. |
| `backend/veyrs/features/intel_plus/api.py` | Intelligence+ API. Mounted behind the module guard (404 `module_disabled` while off). |
| `backend/veyrs/features/intel_plus/cli.py` | `veyrs intel-sources list\|due\|sync\|recompute` (import-light: argparse only). |
| `backend/veyrs/features/intel_plus/hooks.py` | Registrations of intel_plus with the core (imported once per process). |
| `backend/veyrs/features/intel_plus/http.py` | Outbound HTTP for the intel_plus sources: trust store, net guard, retries. |
| `backend/veyrs/features/intel_plus/jobs.py` | Module jobs (run by `veyrs jobs run-due` only while intel_plus is on). |
| `backend/veyrs/features/intel_plus/models.py` | Global intelligence collected by the intel_plus sources. |
| `backend/veyrs/features/intel_plus/parsers.py` | Pure parsers: one documented public format in, normalized dicts out. |
| `backend/veyrs/features/intel_plus/priority.py` | Live priority breakdown of one finding (read-only; nothing is written). |
| `backend/veyrs/features/intel_plus/providers.py` | Priority-factor providers registered by intel_plus (services.priority_factors). |
| `backend/veyrs/features/intel_plus/service.py` | Public functions of the intel_plus module (other modules call these). |
| `backend/veyrs/features/intel_plus/sources.py` | The intel_plus sources: registry, configuration, scheduling, runs, health. |
| `backend/veyrs/features/intel_plus/store.py` | Writes of the intel_plus sources: idempotent upserts + the CVE history. |
| `backend/veyrs/features/ip_blocking/__init__.py` | IP blocking: see, block and unblock addresses and sites on FortiGate, OPNsense and Cloudflare, and the WAF rules of a Cloudflare zone. |
| `backend/veyrs/features/ip_blocking/api.py` | IP blocking API (`/ip-blocking`). Mounted behind the module guard. |
| `backend/veyrs/features/ip_blocking/models.py` | Tables of the IP blocking module. Every one is a tenant table (RLS). |
| `backend/veyrs/features/ip_blocking/places.py` | The devices that enforce a block. Ported from SATOM's IP blocking. |
| `backend/veyrs/features/ip_blocking/service.py` | IP blocking: the rules of a block, and the job that carries it out. |
| `backend/veyrs/features/remediation_plus/__init__.py` | Remediation intelligence: what fixes a vulnerability, how, how long, and how to prove it. |
| `backend/veyrs/features/remediation_plus/api.py` | Remediation intelligence API (`/remediation`). Mounted behind the module guard. |
| `backend/veyrs/features/remediation_plus/models.py` | Remediation intelligence tables (tenant tables, RLS forced by init-db). |
| `backend/veyrs/features/remediation_plus/service.py` | Remediation intelligence: what fixes a vulnerability, how, and how to prove it. |
| `backend/veyrs/features/remediation_plus/templates.py` | Deterministic remediation procedure and script templates, per platform. |
| `backend/veyrs/features/sbom/__init__.py` | Software bills of materials: import, dependency graph, history, matching. |
| `backend/veyrs/features/sbom/api.py` | SBOM API (`/sbom`). Mounted behind the module guard (404 while off). |
| `backend/veyrs/features/sbom/jobs.py` | Periodic job of the SBOM module (run by `veyrs jobs run-due` while the module is on). |
| `backend/veyrs/features/sbom/licenses.py` | License risk classes from SPDX license expressions. |
| `backend/veyrs/features/sbom/models.py` | Tables of the SBOM module. |
| `backend/veyrs/features/sbom/osv.py` | OSV advisories: the local store, the intel seam, range evaluation, online fill. |
| `backend/veyrs/features/sbom/parsers.py` | SBOM document readers, written from the published specifications only. |
| `backend/veyrs/features/sbom/purl.py` | Package URLs (https://github.com/package-url/purl-spec), parsed from the spec. |
| `backend/veyrs/features/sbom/registry.py` | Public-registry presence check for dependency-confusion indicators. |
| `backend/veyrs/features/sbom/service.py` | SBOM import, graph, matching, findings, diff and export. |
| `backend/veyrs/features/secrets_exposure/__init__.py` | Secrets exposure: leaked credentials found in code, archives and scanner reports. |
| `backend/veyrs/features/secrets_exposure/api.py` | Secrets exposure API (`/secrets-exposure`). Mounted behind the module guard. |
| `backend/veyrs/features/secrets_exposure/fetch.py` | Reading a configured repository: HTTP archive download or a shallow git clone. |
| `backend/veyrs/features/secrets_exposure/guidance.py` | Remediation guidance per secret type: rotate, revoke, purge history. |
| `backend/veyrs/features/secrets_exposure/jobs.py` | Periodic jobs of the secrets-exposure module (run by `veyrs jobs run-due`). |
| `backend/veyrs/features/secrets_exposure/models.py` | Tables of the secrets-exposure module. Every one is a tenant table (RLS). |
| `backend/veyrs/features/secrets_exposure/rules.py` | The built-in secret detection rules and the text matcher. |
| `backend/veyrs/features/secrets_exposure/scanner.py` | The native scanner: files, archives and directory trees, bounded. |
| `backend/veyrs/features/secrets_exposure/service.py` | Secrets exposure: recording masked sightings, unifying sources, reading back. |
| `backend/veyrs/features/sentinel/__init__.py` | Sentinel: WAF correlation, deterministic scoring and a separated responder. |
| `backend/veyrs/features/sentinel/actions.py` | The closed action catalog and the 13 controls that gate it (SATOM port). |
| `backend/veyrs/features/sentinel/ai.py` | The slow path: an optional AI explanation of a FINISHED incident (SATOM port). |
| `backend/veyrs/features/sentinel/api.py` | Sentinel API (``/sentinel``). Mounted behind the module guard (404 while off). |
| `backend/veyrs/features/sentinel/baseline.py` | Behavioural baselines - median + MAD per series, per hour of week (SATOM port). |
| `backend/veyrs/features/sentinel/config.py` | Sentinel settings - every operator-tunable knob, in one catalog (ported from SATOM). |
| `backend/veyrs/features/sentinel/correlate.py` | The correlation engine - a trigger becomes a multi-layer picture (SATOM port). |
| `backend/veyrs/features/sentinel/credentials.py` | Device WRITE credentials - outside the database, unreadable by the API. |
| `backend/veyrs/features/sentinel/feed.py` | The FortiGate external block list - a list VEYRS publishes, never a write it performs. |
| `backend/veyrs/features/sentinel/fortiweb.py` | FortiWeb REST transports - the only code in VEYRS that writes to a WAF. |
| `backend/veyrs/features/sentinel/hooks.py` | Registrations with other modules (imported once per process by modules.load_hooks). |
| `backend/veyrs/features/sentinel/incident.py` | Incident lifecycle - open, absorb, evidence, timeline, close (SATOM port). |
| `backend/veyrs/features/sentinel/jobs.py` | Job bodies of the Sentinel module (``veyrs jobs run-due``; module on only). |
| `backend/veyrs/features/sentinel/metrics.py` | Read-only client of the tenant's VictoriaMetrics / Prometheus endpoint. |
| `backend/veyrs/features/sentinel/models.py` | Tables of the Sentinel module (ported from SATOM Sentinel). |
| `backend/veyrs/features/sentinel/modes.py` | Operating modes - named presets over the knobs that already exist (SATOM port). |
| `backend/veyrs/features/sentinel/normalize.py` | security_events row -> :class:`WafEvent`. One shape, whatever the WAF product. |
| `backend/veyrs/features/sentinel/peer.py` | SATOM coexistence: while VEYRS and SATOM share appliances, ONE responder acts. |
| `backend/veyrs/features/sentinel/pipeline.py` | The fast path, end to end - one sweep per tenant (SATOM port). |
| `backend/veyrs/features/sentinel/responder.py` | The response runner - the only component that changes an appliance (SATOM port). |
| `backend/veyrs/features/sentinel/scoring.py` | Deterministic risk scoring - the number a model may never touch (SATOM port). |
| `backend/veyrs/features/sentinel/service.py` | Sentinel public API for other modules, and the proposal / approval workflow. |
| `backend/veyrs/features/sentinel/sources.py` | Everything Sentinel reads from the events platform, through VQL only. |
| `backend/veyrs/features/sentinel/vuln.py` | CVE context from VEYRS itself - the native advantage over SATOM's mirror. |
| `backend/veyrs/features/soar/__init__.py` | SOAR: security orchestration with versioned playbooks (XSOAR-inspired, written for VEYRS). |
| `backend/veyrs/features/soar/api.py` | SOAR API (`/soar`). Mounted behind the module guard (404 while off). |
| `backend/veyrs/features/soar/cron.py` | Five-field cron expressions for scheduled playbook triggers (no dependency). |
| `backend/veyrs/features/soar/dag.py` | Playbook definitions: shape, DAG validation, class enforcement, digest, diff. |
| `backend/veyrs/features/soar/engine.py` | The playbook executor: durable, one step at a time, refusing what it must. |
| `backend/veyrs/features/soar/expr.py` | The playbook expression language: small, total, and unable to reach Python. |
| `backend/veyrs/features/soar/hooks.py` | SOAR registrations with the rest of VEYRS (imported once per process by modules.load_hooks). |
| `backend/veyrs/features/soar/jobs.py` | SOAR jobs (ModuleSpec.jobs; `veyrs jobs run-due`, every 60 s). |
| `backend/veyrs/features/soar/models.py` | SOAR tables. Every one is a tenant table (TenantMixin, RLS forced by init-db). |
| `backend/veyrs/features/soar/schema.py` | Idempotent DDL of the SOAR module (applied by `init-db`, ModuleSpec.schema_steps). |
| `backend/veyrs/features/soar/service.py` | SOAR service layer and the public contract other modules call. |
| `backend/veyrs/features/soar/starters.py` | Starter playbooks shipped with VEYRS (written for VEYRS; seeded disabled). |
| `backend/veyrs/features/soar/steps.py` | Playbook step types: what each one may do, declared next to what it does. |
| `backend/veyrs/features/soar/worker.py` | `veyrs soar-worker`: the playbook executor loop (veyrs-soar-worker.service). |
| `backend/veyrs/features/tip/__init__.py` | Threat intelligence platform: indicators, STIX objects, feeds, sightings. |
| `backend/veyrs/features/tip/api.py` | Threat intelligence platform API (`/tip`). Mounted behind the module guard (404 while off). |
| `backend/veyrs/features/tip/csvfeed.py` | CSV and plain-list feeds (abuse.ch-style block lists, vendor CSV exports). |
| `backend/veyrs/features/tip/feeds.py` | Feed configuration and synchronisation (TAXII 2.1, MISP, CSV, plain list, STIX URL). |
| `backend/veyrs/features/tip/hooks.py` | TIP registrations with other modules (imported once per process by `modules.load_hooks`). |
| `backend/veyrs/features/tip/http.py` | Outbound HTTP for TIP feeds: net_guard on every URL, trust_store for TLS. |
| `backend/veyrs/features/tip/jobs.py` | TIP periodic jobs (ModuleSpec.jobs; run by `veyrs jobs run-due` while the module is on). |
| `backend/veyrs/features/tip/matcher.py` | The events indicator matcher: an in-memory index per tenant, kept by deltas. |
| `backend/veyrs/features/tip/misp.py` | MISP connector: ``events/restSearch`` (or ``attributes/restSearch``), JSON format. |
| `backend/veyrs/features/tip/models.py` | Tables of the threat intelligence platform (all tenant tables, RLS forced by init-db). |
| `backend/veyrs/features/tip/normalize.py` | Indicator types, value normalization, type detection and STIX patterns. |
| `backend/veyrs/features/tip/service.py` | Threat intelligence platform: the logic behind the API, the feeds and the seams. |
| `backend/veyrs/features/tip/settings.py` | Per-tenant TIP settings (one `tip_settings` row; absent keys take the defaults). |
| `backend/veyrs/features/tip/stix.py` | STIX 2.1 bundles: validation, import (mapping onto the TIP tables) and export. |
| `backend/veyrs/features/tip/taxii.py` | TAXII 2.1 client (OASIS TAXII 2.1, sections 4 and 5), written from the specification. |
| `backend/veyrs/features/ueba/__init__.py` | User and entity behaviour analytics (UEBA). |
| `backend/veyrs/features/ueba/api.py` | UEBA API (`/ueba`). Mounted behind the module guard (404 while off). |
| `backend/veyrs/features/ueba/jobs.py` | UEBA jobs (ModuleSpec.jobs; run by `veyrs jobs run-due` while the module is on). |
| `backend/veyrs/features/ueba/models.py` | Tables of the UEBA module (tenant tables, RLS forced by init-db). |
| `backend/veyrs/features/ueba/service.py` | UEBA: feature collection from the event store, baselines, detectors, risk, suppression. |
| `backend/veyrs/features/ueba/stats.py` | Robust statistics for UEBA baselines (pure functions, no database). |
| `backend/veyrs/features/xdr/__init__.py` | XDR: cross-domain detection and correlation on top of the events platform. |
| `backend/veyrs/features/xdr/api.py` | XDR API (`/xdr`). Mounted behind the module guard (404 while off). |
| `backend/veyrs/features/xdr/connectors.py` | Vendor pull connectors: Microsoft Defender XDR, CrowdStrike Falcon, Wazuh indexer. |
| `backend/veyrs/features/xdr/correlate.py` | Cross-domain correlation over XDR signals. |
| `backend/veyrs/features/xdr/hooks.py` | Registrations with the events module (imported once per process by load_hooks). |
| `backend/veyrs/features/xdr/jobs.py` | Periodic jobs of the XDR module (run only while xdr is on). |
| `backend/veyrs/features/xdr/models.py` | Tables of the XDR module (tenant-owned, RLS through TenantMixin). |
| `backend/veyrs/features/xdr/service.py` | XDR service: chains, detections, unified timelines, settings, connectors. |
| `backend/veyrs/features/xdr/signals.py` | Signal extraction: which stored events matter for cross-domain correlation. |
| `backend/veyrs/i18n.py` | Server-side translation of user-facing text: ``gettext(source, locale, **vars)``. |
| `backend/veyrs/i18n/de.json` |  |
| `backend/veyrs/i18n/en.json` |  |
| `backend/veyrs/i18n/es.json` |  |
| `backend/veyrs/i18n/fr.json` |  |
| `backend/veyrs/i18n/it.json` |  |
| `backend/veyrs/i18n_catalogs.py` | The code-defined vocabularies the API serves for display, per catalog. |
| `backend/veyrs/main.py` | VEYRS ASGI application. |
| `backend/veyrs/modules.py` | Optional platform modules: what can be switched off, and the switch itself. |
| `backend/veyrs/observability.py` | Structured logging, correlation IDs, security headers and Prometheus metrics. |
| `backend/veyrs/schema_steps/__init__.py` | Idempotent DDL that `create_all` and `sync-schema` cannot express. |
| `backend/veyrs/schema_steps/step_api.py` | Schema steps owned by the API workstream. |
| `backend/veyrs/schema_steps/step_auth.py` | Audit trails append-only in the database; `auth_events` tenant policies (R-05). |
| `backend/veyrs/schema_steps/step_ingest.py` | Ingest workstream DDL: unique keys whose NULLs must not be distinct (TD-33). |
| `backend/veyrs/schema_steps/step_search.py` | Trigram indexes for the lexical search (TD-54, 0.41.0). |

### Backend other

1 files.

| File | Purpose |
|---|---|
| `backend/README.md` | backend |

### Console (web UI)

178 files.

| File | Purpose |
|---|---|
| `frontend/console/app.js` |  |
| `frontend/console/console.css` |  |
| `frontend/console/fonts/LICENSE-Apache-2.0.txt` |  |
| `frontend/console/fonts/LICENSE-Inter.txt` |  |
| `frontend/console/fonts/LICENSE-JetBrainsMono.txt` |  |
| `frontend/console/fonts/README.txt` |  |
| `frontend/console/fonts/inter-bold.woff2` |  |
| `frontend/console/fonts/inter-medium.woff2` |  |
| `frontend/console/fonts/inter-regular.woff2` |  |
| `frontend/console/fonts/inter-semibold.woff2` |  |
| `frontend/console/fonts/jetbrains-mono-medium.woff2` |  |
| `frontend/console/fonts/jetbrains-mono-regular.woff2` |  |
| `frontend/console/i18n/de/attack_paths.json` |  |
| `frontend/console/i18n/de/bizservices.json` |  |
| `frontend/console/i18n/de/cases.json` |  |
| `frontend/console/i18n/de/changes.json` |  |
| `frontend/console/i18n/de/cloud.json` |  |
| `frontend/console/i18n/de/core.json` |  |
| `frontend/console/i18n/de/dashboards.json` |  |
| `frontend/console/i18n/de/detection.json` |  |
| `frontend/console/i18n/de/dns_review.json` |  |
| `frontend/console/i18n/de/easm.json` |  |
| `frontend/console/i18n/de/events.json` |  |
| `frontend/console/i18n/de/grc.json` |  |
| `frontend/console/i18n/de/hunting.json` |  |
| `frontend/console/i18n/de/identity.json` |  |
| `frontend/console/i18n/de/intel_plus.json` |  |
| `frontend/console/i18n/de/ip_blocking.json` |  |
| `frontend/console/i18n/de/remediation_plus.json` |  |
| `frontend/console/i18n/de/sbom.json` |  |
| `frontend/console/i18n/de/secrets_exposure.json` |  |
| `frontend/console/i18n/de/sentinel.json` |  |
| `frontend/console/i18n/de/soar.json` |  |
| `frontend/console/i18n/de/tip.json` |  |
| `frontend/console/i18n/de/ueba.json` |  |
| `frontend/console/i18n/de/xdr.json` |  |
| `frontend/console/i18n/en/attack_paths.json` |  |
| `frontend/console/i18n/en/bizservices.json` |  |
| `frontend/console/i18n/en/cases.json` |  |
| `frontend/console/i18n/en/changes.json` |  |
| `frontend/console/i18n/en/cloud.json` |  |
| `frontend/console/i18n/en/core.json` |  |
| `frontend/console/i18n/en/dashboards.json` |  |
| `frontend/console/i18n/en/detection.json` |  |
| `frontend/console/i18n/en/dns_review.json` |  |
| `frontend/console/i18n/en/easm.json` |  |
| `frontend/console/i18n/en/events.json` |  |
| `frontend/console/i18n/en/grc.json` |  |
| `frontend/console/i18n/en/hunting.json` |  |
| `frontend/console/i18n/en/identity.json` |  |
| `frontend/console/i18n/en/intel_plus.json` |  |
| `frontend/console/i18n/en/ip_blocking.json` |  |
| `frontend/console/i18n/en/remediation_plus.json` |  |
| `frontend/console/i18n/en/sbom.json` |  |
| `frontend/console/i18n/en/secrets_exposure.json` |  |
| `frontend/console/i18n/en/sentinel.json` |  |
| `frontend/console/i18n/en/soar.json` |  |
| `frontend/console/i18n/en/tip.json` |  |
| `frontend/console/i18n/en/ueba.json` |  |
| `frontend/console/i18n/en/xdr.json` |  |
| `frontend/console/i18n/es/attack_paths.json` |  |
| `frontend/console/i18n/es/bizservices.json` |  |
| `frontend/console/i18n/es/cases.json` |  |
| `frontend/console/i18n/es/changes.json` |  |
| `frontend/console/i18n/es/cloud.json` |  |
| `frontend/console/i18n/es/core.json` |  |
| `frontend/console/i18n/es/dashboards.json` |  |
| `frontend/console/i18n/es/detection.json` |  |
| `frontend/console/i18n/es/dns_review.json` |  |
| `frontend/console/i18n/es/easm.json` |  |
| `frontend/console/i18n/es/events.json` |  |
| `frontend/console/i18n/es/grc.json` |  |
| `frontend/console/i18n/es/hunting.json` |  |
| `frontend/console/i18n/es/identity.json` |  |
| `frontend/console/i18n/es/intel_plus.json` |  |
| `frontend/console/i18n/es/ip_blocking.json` |  |
| `frontend/console/i18n/es/remediation_plus.json` |  |
| `frontend/console/i18n/es/sbom.json` |  |
| `frontend/console/i18n/es/secrets_exposure.json` |  |
| `frontend/console/i18n/es/sentinel.json` |  |
| `frontend/console/i18n/es/soar.json` |  |
| `frontend/console/i18n/es/tip.json` |  |
| `frontend/console/i18n/es/ueba.json` |  |
| `frontend/console/i18n/es/xdr.json` |  |
| `frontend/console/i18n/fr/attack_paths.json` |  |
| `frontend/console/i18n/fr/bizservices.json` |  |
| `frontend/console/i18n/fr/cases.json` |  |
| `frontend/console/i18n/fr/changes.json` |  |
| `frontend/console/i18n/fr/cloud.json` |  |
| `frontend/console/i18n/fr/core.json` |  |
| `frontend/console/i18n/fr/dashboards.json` |  |
| `frontend/console/i18n/fr/detection.json` |  |
| `frontend/console/i18n/fr/dns_review.json` |  |
| `frontend/console/i18n/fr/easm.json` |  |
| `frontend/console/i18n/fr/events.json` |  |
| `frontend/console/i18n/fr/grc.json` |  |
| `frontend/console/i18n/fr/hunting.json` |  |
| `frontend/console/i18n/fr/identity.json` |  |
| `frontend/console/i18n/fr/intel_plus.json` |  |
| `frontend/console/i18n/fr/ip_blocking.json` |  |
| `frontend/console/i18n/fr/remediation_plus.json` |  |
| `frontend/console/i18n/fr/sbom.json` |  |
| `frontend/console/i18n/fr/secrets_exposure.json` |  |
| `frontend/console/i18n/fr/sentinel.json` |  |
| `frontend/console/i18n/fr/soar.json` |  |
| `frontend/console/i18n/fr/tip.json` |  |
| `frontend/console/i18n/fr/ueba.json` |  |
| `frontend/console/i18n/fr/xdr.json` |  |
| `frontend/console/i18n/it/attack_paths.json` |  |
| `frontend/console/i18n/it/bizservices.json` |  |
| `frontend/console/i18n/it/cases.json` |  |
| `frontend/console/i18n/it/changes.json` |  |
| `frontend/console/i18n/it/cloud.json` |  |
| `frontend/console/i18n/it/core.json` |  |
| `frontend/console/i18n/it/dashboards.json` |  |
| `frontend/console/i18n/it/detection.json` |  |
| `frontend/console/i18n/it/dns_review.json` |  |
| `frontend/console/i18n/it/easm.json` |  |
| `frontend/console/i18n/it/events.json` |  |
| `frontend/console/i18n/it/grc.json` |  |
| `frontend/console/i18n/it/hunting.json` |  |
| `frontend/console/i18n/it/identity.json` |  |
| `frontend/console/i18n/it/intel_plus.json` |  |
| `frontend/console/i18n/it/ip_blocking.json` |  |
| `frontend/console/i18n/it/remediation_plus.json` |  |
| `frontend/console/i18n/it/sbom.json` |  |
| `frontend/console/i18n/it/secrets_exposure.json` |  |
| `frontend/console/i18n/it/sentinel.json` |  |
| `frontend/console/i18n/it/soar.json` |  |
| `frontend/console/i18n/it/tip.json` |  |
| `frontend/console/i18n/it/ueba.json` |  |
| `frontend/console/i18n/it/xdr.json` |  |
| `frontend/console/index.html` |  |
| `frontend/console/modules/.gitkeep` |  |
| `frontend/console/modules/attack_paths.css` |  |
| `frontend/console/modules/attack_paths.js` |  |
| `frontend/console/modules/bizservices.css` |  |
| `frontend/console/modules/bizservices.js` |  |
| `frontend/console/modules/cases.css` |  |
| `frontend/console/modules/cases.js` |  |
| `frontend/console/modules/changes.css` |  |
| `frontend/console/modules/changes.js` |  |
| `frontend/console/modules/cloud.js` |  |
| `frontend/console/modules/dashboards.css` |  |
| `frontend/console/modules/dashboards.js` |  |
| `frontend/console/modules/detection.css` |  |
| `frontend/console/modules/detection.js` |  |
| `frontend/console/modules/dns_review.css` |  |
| `frontend/console/modules/dns_review.js` |  |
| `frontend/console/modules/easm.css` |  |
| `frontend/console/modules/easm.js` |  |
| `frontend/console/modules/events.css` |  |
| `frontend/console/modules/events.js` |  |
| `frontend/console/modules/grc.css` |  |
| `frontend/console/modules/grc.js` |  |
| `frontend/console/modules/hunting.css` |  |
| `frontend/console/modules/hunting.js` |  |
| `frontend/console/modules/identity.js` |  |
| `frontend/console/modules/intel_plus.css` |  |
| `frontend/console/modules/intel_plus.js` |  |
| `frontend/console/modules/ip_blocking.css` |  |
| `frontend/console/modules/ip_blocking.js` |  |
| `frontend/console/modules/remediation_plus.css` |  |
| `frontend/console/modules/remediation_plus.js` |  |
| `frontend/console/modules/sbom.css` |  |
| `frontend/console/modules/sbom.js` |  |
| `frontend/console/modules/secrets_exposure.js` |  |
| `frontend/console/modules/sentinel.css` |  |
| `frontend/console/modules/sentinel.js` |  |
| `frontend/console/modules/soar.css` |  |
| `frontend/console/modules/soar.js` |  |
| `frontend/console/modules/tip.css` |  |
| `frontend/console/modules/tip.js` |  |
| `frontend/console/modules/ueba.css` |  |
| `frontend/console/modules/ueba.js` |  |
| `frontend/console/modules/xdr.css` |  |
| `frontend/console/modules/xdr.js` |  |
| `frontend/console/theme-boot.js` |  |

### Frontend other

20 files.

| File | Purpose |
|---|---|
| `frontend/README.md` | frontend |
| `frontend/brand/logo/README.md` | VEYRS brand assets |
| `frontend/brand/logo/veyrs-favicon.ico` |  |
| `frontend/brand/logo/veyrs-favicon.png` |  |
| `frontend/brand/logo/veyrs-favicon.svg` |  |
| `frontend/brand/logo/veyrs-logo-black.png` |  |
| `frontend/brand/logo/veyrs-logo-on-dark-gradient.png` |  |
| `frontend/brand/logo/veyrs-logo-on-dark-tight.png` |  |
| `frontend/brand/logo/veyrs-logo-on-dark.png` |  |
| `frontend/brand/logo/veyrs-logo-white.png` |  |
| `frontend/brand/logo/veyrs-logo.png` |  |
| `frontend/brand/logo/veyrs-mark-black.png` |  |
| `frontend/brand/logo/veyrs-mark-gradient.png` |  |
| `frontend/brand/logo/veyrs-mark-on-dark.png` |  |
| `frontend/brand/logo/veyrs-mark-white.png` |  |
| `frontend/brand/logo/veyrs-mark.png` |  |
| `frontend/brand/logo/veyrs-wordmark.png` |  |
| `frontend/brand/logo/veyrs-wordmark.svg` |  |
| `frontend/brand/logo/veyrs.png` |  |
| `frontend/brand/veyrs-tokens.css` |  |

### Integrations and agent

10 files.

| File | Purpose |
|---|---|
| `integrations/README.md` | integrations |
| `integrations/fleet-import/collect_fleet.py` | Build a VEYRS inventory payload from an existing fleet, over SSH. |
| `integrations/systemd/veyrs-intel-sync.service` | VEYRS intelligence feed sync (NVD + EPSS + KEV + CWE) |
| `integrations/systemd/veyrs-intel-sync.timer` | VEYRS intelligence refresh tick |
| `integrations/veyrs-agent/README.md` | VEYRS execution agent |
| `integrations/veyrs-agent/install-inventory.sh` | Reports the installed packages of this Linux server to VEYRS, every 6 hours. |
| `integrations/veyrs-agent/local_scanner.py` | Runs the scanner that the console turns on (Settings -> Scanning agents). |
| `integrations/veyrs-agent/veyrs-agent.service` | VEYRS execution agent (scanner runner) |
| `integrations/veyrs-agent/veyrs_agent.py` | VEYRS execution agent - the reference runner. |
| `integrations/veyrs-agent/veyrs_easm.py` | VEYRS external attack surface discovery engine (runs inside the scan agent). |

### Infrastructure (systemd, nginx, backup)

39 files.

| File | Purpose |
|---|---|
| `infrastructure/README.md` | infrastructure |
| `infrastructure/backup/veyrs-alert-telegram.py` | Telegram channel for veyrs-alert.sh: install as /etc/veyrs/alert-hook (0750 root). |
| `infrastructure/backup/veyrs-alert.sh` | Tell a human that a VEYRS backup unit failed. |
| `infrastructure/backup/veyrs-alert@.service` | VEYRS alert: %i failed |
| `infrastructure/backup/veyrs-pgdump.service` | VEYRS logical database backup (pg_dump + off-host copy) |
| `infrastructure/backup/veyrs-pgdump.sh` | Logical backup of the VEYRS database. |
| `infrastructure/backup/veyrs-pgdump.timer` | Nightly VEYRS logical database backup |
| `infrastructure/backup/veyrs-pgverify.service` | VEYRS backup restore verification (restores the latest dump and counts rows) |
| `infrastructure/backup/veyrs-pgverify.sh` | Prove the latest logical dump actually restores. |
| `infrastructure/backup/veyrs-pgverify.timer` | Weekly proof that the VEYRS backup actually restores |
| `infrastructure/backup/veyrs-replcheck.service` | VEYRS streaming replication health check |
| `infrastructure/backup/veyrs-replcheck.sh` | Is the hot standby actually replicating? |
| `infrastructure/backup/veyrs-replcheck.timer` | Check every 15 minutes that veyrs-db-2 is really replicating |
| `infrastructure/nginx-veyrs-console.conf` | VEYRS management console. |
| `infrastructure/nginx-veyrs-docs.conf` | The default server on the nodes: API probes and metrics by IP, and the |
| `infrastructure/nginx-veyrs-web.conf` | NOT INSTALLED in environment A since 0.121.0: the product site is public only |
| `infrastructure/systemd/veyrs-api.service` | VEYRS API (FastAPI/uvicorn) |
| `infrastructure/systemd/veyrs-diagnose.service` | VEYRS diagnostics collector (records which units run on this node, for Administration > Diagnostics) |
| `infrastructure/systemd/veyrs-diagnose.timer` | VEYRS diagnostics collector, every minute |
| `infrastructure/systemd/veyrs-digest.service` | VEYRS daily digest tick |
| `infrastructure/systemd/veyrs-digest.timer` | VEYRS daily digest tick |
| `infrastructure/systemd/veyrs-docker-updater.path` | veyrs-docker-updater.path — Docker installs (0.56.0): start the updater when the |
| `infrastructure/systemd/veyrs-docker-updater.service` | veyrs-docker-updater.service — Docker installs (0.56.0): the privileged half of |
| `infrastructure/systemd/veyrs-ingest-syslog.service` | VEYRS security events: syslog receiver (UDP+TCP) |
| `infrastructure/systemd/veyrs-ingest-worker.service` | VEYRS security events: ingest worker (Redis Streams -> event store) |
| `infrastructure/systemd/veyrs-jobs.service` | VEYRS module jobs (runs the due jobs of every enabled module) |
| `infrastructure/systemd/veyrs-jobs.timer` | VEYRS module jobs, every 60 seconds |
| `infrastructure/systemd/veyrs-modules-sync.service` | VEYRS module units (start the workers of enabled modules, stop the others) |
| `infrastructure/systemd/veyrs-modules-sync.timer` | VEYRS module units reconciler, every 60 seconds |
| `infrastructure/systemd/veyrs-responder.service` | VEYRS Sentinel responder (the only process that writes to a WAF) |
| `infrastructure/systemd/veyrs-responder.timer` | VEYRS Sentinel responder, every 60 seconds |
| `infrastructure/systemd/veyrs-retention.service` | VEYRS audit retention (deletes audit records past their retention period) |
| `infrastructure/systemd/veyrs-retention.timer` | VEYRS audit retention, once a day |
| `infrastructure/systemd/veyrs-scanner.service` | VEYRS scanner on this server (idle until the console turns it on) |
| `infrastructure/systemd/veyrs-soar-worker.service` | VEYRS SOAR: playbook executor (runs due playbook steps every 15 s) |
| `infrastructure/systemd/veyrs-tls-sync.service` | VEYRS web certificate installer (applies the certificate chosen in the console to this node's nginx) |
| `infrastructure/systemd/veyrs-tls-sync.timer` | VEYRS web certificate installer, every 30 seconds |
| `infrastructure/systemd/veyrs-updater.path` | VEYRS update requests (starts the root updater when the console queues one) |
| `infrastructure/systemd/veyrs-updater.service` | VEYRS self-update (applies one queued request: verify, back up, install, health-check) |

### Container deployment

17 files.

| File | Purpose |
|---|---|
| `docker/Dockerfile` | VEYRS container images. Build context is the REPOSITORY ROOT, not this |
| `docker/README.md` | VEYRS — container stack |
| `docker/agent-entrypoint.sh` | Scanner-agent entrypoint. |
| `docker/compose.external-db.yaml` | VEYRS — overlay: PostgreSQL OUTSIDE this stack. |
| `docker/compose.https.yaml` | compose.https.yaml — publish the console's HTTPS port on the host (0.57.0). |
| `docker/compose.updates.yaml` | compose.updates.yaml — console updates on a Docker install (0.56.0). |
| `docker/compose.yaml` | VEYRS — single-node evaluation stack. |
| `docker/console-tls-watch.sh` | console-tls-watch.sh -- the web certificate on a DOCKER install (0.57.0). |
| `docker/console.conf` | VEYRS console + same-origin API proxy. |
| `docker/docs-center.Dockerfile` | Adds the Docs Center of this release to a console image that has none. |
| `docker/entrypoint.sh` | API entrypoint. Mirrors the ExecStart of veyrs-api.service, with the two |
| `docker/env.example` |  |
| `docker/init.sh` | One-shot initialiser. Runs to completion before the API starts, every `up`. |
| `docker/initdb.d/10-app-role.sh` | Create the UNPRIVILEGED application role and its two databases. Runs ONCE, |
| `docker/module-worker.sh` | docker/module-worker.sh <module-key> <command...> |
| `docker/tick.sh` | The tick loop that replaces a systemd timer inside a container. |
| `docker/veyrs-docker.sh` | VEYRS container stack driver. |

### Scripts

36 files.

| File | Purpose |
|---|---|
| `scripts/README.md` | scripts |
| `scripts/backup.sh` | VEYRS backup: database + secrets (+ var/documents when that directory exists). |
| `scripts/check-docs-links.py` | Check every internal link of a built Docs Center. |
| `scripts/check-docs-refs.py` | Check the `path:line` references in the hand-written documentation (TD-58). |
| `scripts/ci.sh` | Release gate: the fast, targeted guard set. Run it before tagging a release |
| `scripts/devref-collect.py` | Collect the runtime facts of the Developer Documentation into site/devref/data/. |
| `scripts/freeze-deps.sh` | Regenerate requirements.txt from the venv this node actually runs. |
| `scripts/gen-reference-docs.py` | Generate the machine-derived reference documentation from the code. |
| `scripts/gen-schema-doc.py` | Generate docs/DATABASE_SCHEMA.md from the SQLAlchemy models. |
| `scripts/grc-build-catalogs.py` | Build the generated GRC catalogue files from public machine-readable sources. |
| `scripts/i18n-check.py` | Validate every console and API translation catalog; print coverage. |
| `scripts/i18n-extract-api.py` | Build the English API catalog backend/veyrs/i18n/en.json from the backend. |
| `scripts/i18n-extract.py` | Build the English console catalogs from the console sources. |
| `scripts/ip-guard.sh` | VEYRS — deny-by-default IPv4 sweep for anything that leaves the building |
| `scripts/manual-shots.py` | Pictures of the user manual (docs/manual/img/*.webp), from a VEYRS with example data, never from a real one: |
| `scripts/migrate-service-user.sh` | Move an existing native node's API service from root to the `veyrs` account (R-06). |
| `scripts/osv-check.py` | Check every pinned package against the public OSV database. |
| `scripts/public-export.sh` | VEYRS — build the sanitised tree for the PUBLIC repository. |
| `scripts/publish-console.sh` | scripts/publish-console.sh <docroot> [--owner USER:GROUP] [--dry-run] |
| `scripts/publish-github.sh` | Publishes the sanitised VEYRS tree to GitHub as a repository with ONE derived |
| `scripts/publish-images.sh` | Build, verify and publish the VEYRS container images, and write the offline |
| `scripts/publish-sites.sh` | Publish the console and the Docs Center (and, with --only web, the product site) on THIS node (TD-43, TD-44). |
| `scripts/render-diagrams.py` | Pre-render every Mermaid diagram in docs/ to SVG for the Docs Center. |
| `scripts/restore.sh` | VEYRS restore. Refuses to run without an explicit confirmation, because it |
| `scripts/sbom.sh` | Software bill of materials (CycloneDX 1.5, JSON) of the Python lock. |
| `scripts/send-digest.sh` | VEYRS daily digest — one tick. |
| `scripts/sync-intel.sh` | Refresh every intelligence feed, then let the tenants know. |
| `scripts/test-docker-stack.sh` | Assertions against a RUNNING VEYRS container stack. |
| `scripts/test-publish-github.sh` | Test harness for publish-github.sh: --update, --publish and the release, on |
| `scripts/test-setup-docker.sh` | End-to-end test of veyrs-setup.sh in Docker mode, run ON the target host. |
| `scripts/test.sh` | Canonical VEYRS test entrypoint. |
| `scripts/third-party-notices.py` | Licences of the Python packages in requirements.txt, for THIRD_PARTY_NOTICES.md. |
| `scripts/verify-release.sh` | verify-release.sh — prove that a directory of VEYRS release assets is what the |
| `scripts/veyrs-docker-updater.sh` | veyrs-docker-updater.sh — the PRIVILEGED half of the console update on a DOCKER install (0.56.0). |
| `scripts/veyrs-offline-update.sh` | VEYRS offline update (shipped as update.sh in veyrs-<version>-update.tar). |
| `scripts/veyrs-updater.sh` | veyrs-updater.sh — the PRIVILEGED half of the in-product update (native installs). |

### Site builders

50 files.

| File | Purpose |
|---|---|
| `site/atomic_swap.py` | Publish a freshly built site directory over the live one without a gap (TD-43). |
| `site/build.py` | VEYRS documentation portal generator (the "Docs Center"). |
| `site/design-system/veyrs-docs/MASTER.md` | Design System Master File |
| `site/design-system/veyrs-docs/pages/portal.md` | Docs Center portal — overrides to MASTER.md |
| `site/design-system/veyrs-web/MASTER.md` | Design System Master File — VEYRS product site |
| `site/devref/analyze.py` | Developer reference — static analysis of a VEYRS source checkout (port of the SATOM tool). |
| `site/devref/assets/devref-diagram.js` |  |
| `site/devref/assets/devref.css` |  |
| `site/devref/assets/devref.js` |  |
| `site/devref/assets/mermaid-11.17.2.min.js` |  |
| `site/devref/assets/mermaid-LICENSE.txt` |  |
| `site/devref/data/coverage.json.gz` |  |
| `site/devref/data/diagram.json` |  |
| `site/devref/data/explanations.json.gz` |  |
| `site/devref/data/results.json.gz` |  |
| `site/devref/data/routes.json` |  |
| `site/devref/data/schema.json` |  |
| `site/devref/diagram.py` | Architecture diagram (GitDiagram-style) for the developer reference. |
| `site/devref/explain.py` | Developer reference — per-function explanations written by a LOCAL model. |
| `site/devref/render.py` | Developer reference — renders the static analysis (analyze.py) and the collected runtime facts (data/) as Docs Center pages under /dev/. Port of the SATOM tool. |
| `site/static/theme.js` |  |
| `site/static/veyrs-favicon.ico` |  |
| `site/static/veyrs-favicon.png` |  |
| `site/static/veyrs-favicon.svg` |  |
| `site/static/veyrs-logo-black.png` |  |
| `site/static/veyrs-logo-on-dark-gradient.png` |  |
| `site/static/veyrs-logo-on-dark-tight.png` |  |
| `site/static/veyrs-logo-on-dark.png` |  |
| `site/static/veyrs-logo-white.png` |  |
| `site/static/veyrs-logo.png` |  |
| `site/static/veyrs-mark-black.png` |  |
| `site/static/veyrs-mark-gradient.png` |  |
| `site/static/veyrs-mark-on-dark.png` |  |
| `site/static/veyrs-mark-white.png` |  |
| `site/static/veyrs-mark.png` |  |
| `site/static/veyrs-tokens.css` |  |
| `site/static/veyrs-wordmark.png` |  |
| `site/static/veyrs.css` |  |
| `site/static/veyrs.js` |  |
| `site/static/veyrs.png` |  |
| `site/web/assets/fonts.css` |  |
| `site/web/assets/web.css` |  |
| `site/web/build_web.py` | VEYRS product site generator (public: veyrs.example.com). |
| `site/web/cloudflare/404.html` |  |
| `site/web/cloudflare/_headers` |  |
| `site/web/i18n/de.json` |  |
| `site/web/i18n/en.json` |  |
| `site/web/i18n/es.json` |  |
| `site/web/i18n/fr.json` |  |
| `site/web/i18n/it.json` |  |

### Tests

366 files.

| File | Purpose |
|---|---|
| `tests/README.md` | tests |
| `tests/_module_helpers.py` | Test helpers for optional modules (veyrs.modules). |
| `tests/conftest.py` | Shared test fixtures. |
| `tests/detection_support.py` | Shared helpers for the detection and cases module tests (tests/test_mod_detection_*.py, tests/test_mod_cases_*.py). |
| `tests/docs_refs_baseline.txt` |  |
| `tests/easm_support.py` | Local fake network services for the EASM tests. Nothing here touches the internet. |
| `tests/events_support.py` | Shared helpers for the security-events module tests (tests/test_mod_events_*.py). |
| `tests/extended_support.py` | Shared helpers for the extended-coverage module tests: tests/test_mod_{sbom,cloud,identity,secrets_exposure}_*.py and tests/test_appsec_*.py. |
| `tests/fixtures/appsec/cloud/checkov.json` |  |
| `tests/fixtures/appsec/cloud/daemon.json` |  |
| `tests/fixtures/appsec/cloud/docker_inspect.json` |  |
| `tests/fixtures/appsec/cloud/k8s_dump.json` |  |
| `tests/fixtures/appsec/cloud/kube_bench.json` |  |
| `tests/fixtures/appsec/cloud/prowler_native.json` |  |
| `tests/fixtures/appsec/cloud/prowler_ocsf.json` |  |
| `tests/fixtures/appsec/cloud/trivy_k8s.json` |  |
| `tests/fixtures/appsec/dependency_check.json` |  |
| `tests/fixtures/appsec/dependency_track_findings.json` |  |
| `tests/fixtures/appsec/dependency_track_fpf.json` |  |
| `tests/fixtures/appsec/identity/ad_directory.json` |  |
| `tests/fixtures/appsec/kube_bench.json` |  |
| `tests/fixtures/appsec/prowler_native.json` |  |
| `tests/fixtures/appsec/prowler_ocsf.json` |  |
| `tests/fixtures/appsec/sbom/cyclonedx-1.4.json` |  |
| `tests/fixtures/appsec/sbom/cyclonedx-1.5-v2.json` |  |
| `tests/fixtures/appsec/sbom/cyclonedx-1.5.json` |  |
| `tests/fixtures/appsec/sbom/cyclonedx-1.5.xml` |  |
| `tests/fixtures/appsec/sbom/cyclonedx-1.6.json` |  |
| `tests/fixtures/appsec/sbom/osv-advisories.jsonl` |  |
| `tests/fixtures/appsec/sbom/spdx-2.2.json` |  |
| `tests/fixtures/appsec/sbom/spdx-2.3.json` |  |
| `tests/fixtures/appsec/sbom/spdx-2.3.spdx` |  |
| `tests/fixtures/appsec/sonarqube_hotspots.json` |  |
| `tests/fixtures/appsec/sonarqube_issues.json` |  |
| `tests/fixtures/appsec/tfsec.json` |  |
| `tests/fixtures/appsec/trivy_k8s.json` |  |
| `tests/fixtures/appsec/trivy_k8s_legacy.json` |  |
| `tests/fixtures/appsec/trufflehog.jsonl` |  |
| `tests/fixtures/appsec/zap_report.json` |  |
| `tests/fixtures/appsec/zap_report.xml` |  |
| `tests/fixtures/cvss_official_v2.txt` |  |
| `tests/fixtures/cvss_official_v3.txt` |  |
| `tests/fixtures/cvss_official_v4.txt` |  |
| `tests/fixtures/events/suricata.ndjson` |  |
| `tests/fixtures/events/windows_nxlog.ndjson` |  |
| `tests/fixtures/events/windows_winlogbeat.ndjson` |  |
| `tests/fixtures/events/zeek.ndjson` |  |
| `tests/fixtures/intel_plus/cisa_ics.xml` |  |
| `tests/fixtures/intel_plus/files_exploits.csv` |  |
| `tests/fixtures/intel_plus/fortinet_psirt.xml` |  |
| `tests/fixtures/intel_plus/ghsa_page1.json` |  |
| `tests/fixtures/intel_plus/ghsa_page2.json` |  |
| `tests/fixtures/intel_plus/modules_metadata_base.json` |  |
| `tests/fixtures/intel_plus/msrc_cvrf_2099-Jan.json` |  |
| `tests/fixtures/intel_plus/msrc_updates.json` |  |
| `tests/fixtures/intel_plus/osv_records.json` |  |
| `tests/fixtures/intel_plus/redhat_cves.json` |  |
| `tests/fixtures/intel_plus/vulncheck_kev.json` |  |
| `tests/fixtures/tip/misp_events.json` |  |
| `tests/fixtures/tip/stix_bundle.json` |  |
| `tests/fixtures/tip/urlhaus_style.csv` |  |
| `tests/grc_support.py` | Shared helpers for the grc / dashboards / xdr module tests (tests/test_mod_*). |
| `tests/intel_plus_support.py` | Shared helpers for the intel_plus tests (tests/test_mod_intel_plus_*.py). |
| `tests/js/console_platform.mjs` |  |
| `tests/sentinel_support.py` | Shared helpers for the Sentinel module tests (tests/test_mod_sentinel_*.py). |
| `tests/soar_support.py` | Shared helpers for the SOAR, remediation intelligence and change management tests. |
| `tests/test_accepted_risk_01080.py` | 0.108.0: accepted risk, its controls, its ticket column, and the hourly ticket pass. |
| `tests/test_account_security_0440.py` | 0.44.0 (owner request) -- account security. |
| `tests/test_agent_devices_01250.py` | 0.125.0 - devices to scan and package inventories, from Scanning agents. |
| `tests/test_ai_connection_test.py` | *Test connection* of an AI provider, and gateways with a path of their own. |
| `tests/test_ai_token_auth.py` | AI providers that sign in and renew their token (session / OAuth 2.0). |
| `tests/test_alert_telegram_0941.py` | 0.94.1 -- the Telegram alert hook builds a bounded message and reads its config. |
| `tests/test_api_display_i18n.py` | API display text in the caller's language (docs/functional/i18n.md, "API display text"). |
| `tests/test_api_key_owner.py` | SEC-03 -- an API key acts for its creator, never beyond them. |
| `tests/test_api_unit.py` | The API unit must be able to start on a git-deployed node. |
| `tests/test_api_validation_0930.py` | 0.92: request bodies that reached the database unvalidated (500s, rows that never work) and decisions that left no audit trail. |
| `tests/test_appsec_ingest.py` | Application-security coverage through the unified ingest: OWASP/ASVS/CWE annotation, repository context, code-ownership routing, the code-owner API, and secret masking. |
| `tests/test_appsec_parsers.py` | Parsers for the application-security toolchain, and the promise that adding them moved no existing scanner's identity. |
| `tests/test_art_import_connector_01230.py` | 0.123.0: VEYRS reads the ARTEX findings from art-import's API, and the import runs list filters on each of its columns. |
| `tests/test_artex_decision.py` | The ARTEX decision rule, in isolation (no database, no network). |
| `tests/test_artex_import.py` | The ARTEX import pipeline end to end: parse the bundle, and on import decide a WAF-signature request + a customer message per finding and hand the signature to FORGE (stubbed; no live FORGE is contact |
| `tests/test_asset_aliases_01130.py` | 0.113.0 (owner request) -- a device has other names, and every search finds it by them. |
| `tests/test_asset_bulk_edit_0990.py` | 0.99.0 (owner request) -- edit the business context of many assets at once. |
| `tests/test_asset_catalog_0970.py` | 0.97.0 -- the asset catalog and the asset editor's inputs. |
| `tests/test_asset_device_sync_01090.py` | 0.109.0 (owner request) -- *Sync this device* on the page of an asset. |
| `tests/test_asset_records_0640.py` | 0.64.0 -- the staged records of an asset source can be read and promoted. |
| `tests/test_asset_refs_tenant.py` | An asset can only point at owners, teams, departments and business services of its own tenant. A foreign-key check ignores RLS, so tenant A could otherwise write tenant B's ids onto its assets (POST a |
| `tests/test_asset_source_clear_0620.py` | 0.62.0: clear the data of an asset source; no transaction open while a source is read. |
| `tests/test_asset_source_preview.py` | Asset sources: preview what a sync would stage, then import a chosen part. |
| `tests/test_asset_source_relink_01101.py` | 0.110.1 (owner report) -- a sync that said "matched" and showed nothing. |
| `tests/test_asset_source_schedule_01060.py` | 0.106.0 (owner request) -- each asset source syncs on its own schedule and has its own log. |
| `tests/test_audit_0122_a.py` | Audit of 2026-12, part A (accounts, sessions, authorization): one regression per finding. |
| `tests/test_audit_0122_b1.py` | Regression tests for the 0.122 audit fixes of the ingest / connector group (part B). |
| `tests/test_audit_0122_b2.py` | Regression tests for the 2026-12-27 audit, part B: H1-H3, M4, M6, L1-L4, L9. |
| `tests/test_audit_0122_c1.py` | 0.122 audit, part C1: the native installation (install.sh, scripts/, the units). |
| `tests/test_audit_0122_c2.py` | Audit of 2026-12-27, part C: Docker images, releases and the console. |
| `tests/test_audit_rls.py` | The audit trails are tenant-isolated, and nothing that writes them breaks. |
| `tests/test_backend_i18n.py` | Server-side i18n (veyrs/i18n.py): source-keyed catalogs, per-string fallback. |
| `tests/test_background_jobs_0680.py` | 0.68.0 -- every console write is a background job; the NetBox source form browses NetBox with the connection it is typing and syncs straight into the asset register. |
| `tests/test_bell_follows_teams_0921.py` | 0.92.1: the bell (in-app) follows teams; email does not change. |
| `tests/test_card_header_wraps_0891.py` | 0.89.1: a long card title grows its header strip instead of being clipped. |
| `tests/test_cli_logging_0930.py` | CLI, timers and workers log like the API (AUD-07, AUD-08); a broken feature's hooks do not disable the recovery commands (AUD-19). |
| `tests/test_client_address.py` | One rule for "what is the caller's IP address". |
| `tests/test_cmdb_os_cve_0770.py` | 0.77.0 -- the OS a CMDB (NetBox) reports is matched against CVEs, with no duplicates. |
| `tests/test_cmdb_os_fallbacks_0771.py` | 0.77.1 -- the OS reaches CVE matching without editing the NetBox template. |
| `tests/test_compliance_cards_aligned_0892.py` | 0.89.2: Compliance cards line up their title, description and publisher across a row. |
| `tests/test_compliance_global_builtin_0875.py` | Only a built-in catalogue may be a global framework (0.87.5). |
| `tests/test_console_api_drift_0930.py` | 0.92: places where the console read a field, a tab or a number the code does not have. |
| `tests/test_console_config_reorg_0430.py` | 0.43.0 (owner request) -- configuration lives in Configure, the rest reads. |
| `tests/test_console_configure_frame.py` | Configure has its own page with its own menu (0.39.0, owner request). |
| `tests/test_console_contrast.py` | TD-40: the console's two themes must keep WCAG AA contrast (4.5:1 for text). |
| `tests/test_console_design_system.py` | Guards for the 0.36.0 console redesign. |
| `tests/test_console_dialog_payloads.py` | 0.35.3: the console's create dialogs must send what the API accepts. |
| `tests/test_console_docs_link.py` | The console Documentation link must leave the console (0.38.1). |
| `tests/test_console_keyboard_a11y.py` | TD-13, TD-60 and the small gaps of docs/design/accessibility.md, pinned in the source. |
| `tests/test_console_layout_classes.py` | Every class the console asks for must exist in the stylesheet. |
| `tests/test_console_mfa_policy.py` | R-07 in the console (0.41.0): the organization two-factor policy and the policy-forced enrolment. Text guards, like the other console tests. |
| `tests/test_console_nav_pin_bottom.py` | Configure sits at the foot of the console sidebar (0.38.2, 0.38.3). |
| `tests/test_console_no_guide_0442.py` | 0.44.2 (owner request): the Getting Started page is removed completely. |
| `tests/test_console_platform.py` | The console's platform layer (0.46): module loader, window.VEYRS, i18n, themes. |
| `tests/test_console_readability_0391.py` | 0.39.1: readable values in Configure and inventory screens. |
| `tests/test_console_redesign_0370.py` | Guards for the 0.37.0 console round. |
| `tests/test_console_redesign_0380.py` | Guards for the 0.38.0 console redesign ("Midnight Ops"). |
| `tests/test_console_redesign_0450_charts.py` | Guards for the 0.45.0 console redesign: charts and data visualization. |
| `tests/test_console_redesign_0450_lists.py` | Guards for the 0.45.0 console redesign: lists, tables and dialogs. |
| `tests/test_console_redesign_0450_shell.py` | Guards for the 0.45.0 console redesign, shell area. |
| `tests/test_console_settings_0490.py` | 0.49.0 (owner request): Configure renamed Settings, its menu groups fold, the content adapts to the window, and the account menu's Style, Appearance and Language are submenus. |
| `tests/test_console_settings_search_0985.py` | 0.98.5 (owner request): a search box in the Settings menu. |
| `tests/test_console_vhost_names.py` | The console vhost must answer to every hostname that reaches the nodes. |
| `tests/test_container_images.py` | Guards for the PUBLISHED images and the privileges the stack runs with. |
| `tests/test_container_stack.py` | Guards for the container stack (docker/). |
| `tests/test_cvss_official.py` | Validate the VEYRS CVSS_ENGINE against official / reference expected scores. |
| `tests/test_dashboard_charts_0841.py` | 0.84.1: posture dashboard charts never emit SVG marks without a style. |
| `tests/test_dashboard_grid_0844.py` | 0.84.4: posture dashboard rows leave no holes and the SLA meter fills its card. |
| `tests/test_dashboard_sla_0852.py` | 0.85.2: the Remediation SLA widget is bars per severity, not a ring. |
| `tests/test_devref.py` | Developer documentation generator (site/devref): the parts that would silently lie if they broke. Pure static analysis over a tiny synthetic tree, no database. |
| `tests/test_diagnostics.py` | Administration > Diagnostics (0.50.0): what runs, what should, what to do. |
| `tests/test_digest_channels_0930.py` | A digest row has no endpoint, so the webhook transport cannot carry it (0.93.0). |
| `tests/test_distro_version_normalisation.py` | A distro package string must never be compared as an upstream version. |
| `tests/test_docker_backup_verify.py` | docker/veyrs-docker.sh backup: the dump is listed inside the postgres container (0.42.1). |
| `tests/test_docker_web_tls.py` | 0.57.0 -- the web certificate on a DOCKER install. |
| `tests/test_docker_web_update.py` | 0.56.0 — a Docker install is updated from the console. |
| `tests/test_docs_are_current.py` | The documentation guards. |
| `tests/test_docs_center.py` | The VEYRS Docs Center (`site/build.py`, served as the docs site). |
| `tests/test_docs_center_product_pages_0933.py` | 0.93.3: the Docs Center's header never leaves the Docs Center. |
| `tests/test_docs_diagrams.py` | Every Mermaid diagram in docs/ has its pre-rendered SVG. |
| `tests/test_docs_reference_is_current.py` | The generated reference must describe the code it was generated from. |
| `tests/test_docs_worked_example.py` | The worked example in DOCKER_COMPOSE_MANUAL.md §5.D stays true to the files. |
| `tests/test_engagement_admin_0930.py` | 0.92: asset groups get a writer, engagements an update and a delete, scan tests a dedupe override, and imports `dedupe_config`, `allow_empty` and a warning on an identical re-upload. |
| `tests/test_environmental_rescore_0980.py` | 0.98.0: Re-score opens the CVSS calculator of the finding (owner request). |
| `tests/test_epss_retention.py` | EPSS history retention (0.33.2). |
| `tests/test_executable_bits.py` | Scripts operators run as ./name keep their executable bit (0.39.1). |
| `tests/test_export_binary_guard.py` | public-export.sh binary guard on a host whose file(1) predates woff2 (0.42.1). |
| `tests/test_findings_column_filters_0780.py` | 0.78.0 (SI-0043) - a filter on every Findings column, numbers by comparison. |
| `tests/test_findings_follow_asset_team_0770.py` | 0.77.0: open findings follow their asset's team when the asset's team changes (owner request). Before, a finding took the asset's team only when it was imported, so SLA escalation, workflows and ITSM |
| `tests/test_findings_grouped_filters_0810.py` | 0.81.0 (owner request): the Findings column filters also live in the Grouped header (the default layout), the saved-view chips became a select in the filter bar, Exposure and KEV are bar selects, and |
| `tests/test_findings_groups_0480.py` | 0.48.0 - the grouped work queue and the per-person console look. |
| `tests/test_fix_api.py` | Regression tests for the api audit-fix round (TD-03/04/06/20/22/23/24/30/47/48/50/51/53/56/62/63, R-03/04/09/17). |
| `tests/test_fix_auth.py` | 0.41.0 audit fix round, workstream `auth`: one regression test per item. |
| `tests/test_fix_deploy.py` | Guards for the deployment fixes of the 0.41.0 audit round. |
| `tests/test_fix_deps.py` | R-01: python-jose was replaced by PyJWT; the verification rules must not have loosened. |
| `tests/test_fix_ingest.py` | 0.41.0 ingest fix round: regression tests, one block per audit item. |
| `tests/test_fix_sla.py` | Audit fix round 0.41.0, workstream `sla`: escalation, notifications, tick, retention. |
| `tests/test_forge_link_01270.py` | 0.127.0 - Administration -> FORGE, and the protection FORGE proved. |
| `tests/test_grc_modules_0900.py` | Compliance follows the modules that are switched on (0.90.0). |
| `tests/test_import_review_late_cve.py` | 0.53.0: a CVE that arrives after its import, title folding, import review. |
| `tests/test_inbox_si0018_0020.py` | 0.51.0 -- tester inbox SI-0018, SI-0019, SI-0020. |
| `tests/test_installer_dry_run_guard.py` | install.sh: --dry-run must survive a host where nothing is installed yet. |
| `tests/test_installer_module_units.py` | 0.47.0: install.sh installs the units of optional modules and enables none. |
| `tests/test_installer_offline_packages.py` | install.sh step 1 on a host with no reachable repositories (0.42.1). |
| `tests/test_installer_timers.py` | 0.35.3: a native install refreshes its intelligence. |
| `tests/test_installers_api_role_0960.py` | 0.96.0 -- the installers and updates create the API's non-owner role (SEC-08). |
| `tests/test_intake_assign_01010.py` | 0.101.0 -- an asset source, a scanner or an agent is assigned to one organization. |
| `tests/test_intel_refresh_0590.py` | 0.59.0: the NVD history loads by itself and resumes; the console refreshes every feed now. |
| `tests/test_intel_timeline_steps_0843.py` | 0.84.3: the exploitability timeline is ordered steps, every mark styled. |
| `tests/test_ip_guard_survives_export.py` | scripts/ip-guard.sh must keep working after public-export.sh (0.42.1). |
| `tests/test_ips_coverage_01290.py` | 0.129.0 - A finding the IPS of a FortiGate stops: what counts, and when it stops counting. |
| `tests/test_job_link_0740.py` | 0.74.0: an action still running links to its job; durations under a second (owner request). |
| `tests/test_list_defaults_0830.py` | 0.83.0 (owner request): what a person selects on a list (filters, layout, group by, order) can be saved to their profile, so the list always opens the same way for them. Stored in `users.preferences.l |
| `tests/test_local_scanner_01110.py` | 0.111.0 - the scanner on this server is turned on from the console. |
| `tests/test_login_error_message.py` | A failed sign-in stops presenting itself as an expired session. |
| `tests/test_mod_attack_paths_api.py` | Attack paths: graph construction from tenant data, analyses, contracts, API, isolation. |
| `tests/test_mod_attack_paths_graph.py` | Attack-graph algorithms (pure): Dijkstra, Yen's k-shortest, chokepoints, Brandes. |
| `tests/test_mod_bizservices_api.py` | Business services: composition, KPIs (fake Prometheus + VQL), health, correlation, contracts, secrets, isolation, permissions. Local fake services only. |
| `tests/test_mod_cases.py` | Cases: CRUD, status and SLA, review policy, links (alerts, findings, assets, tickets), automatic alert grouping, timeline, notes history, observables + TIP, evidence chain of custody, merge, vulnerabi |
| `tests/test_mod_changes.py` | Change management: windows (shared, events off), CAB approval, scheduling in a window, ticket lifecycle, verification hook moving findings to verified, calendar, isolation, module off. |
| `tests/test_mod_cloud_analyzers.py` | Cloud module: the pure analyzers (Kubernetes RBAC/workloads, Docker, posture summaries, Prowler inventory) and the live collector against a mock API server. |
| `tests/test_mod_cloud_api.py` | Cloud module API: switch, RBAC, audit, tenant isolation, findings only on a linked asset, cluster tokens write-only, discovery without ownership, posture imports. |
| `tests/test_mod_dashboards.py` | Dashboards module: widget registry and queries, layouts, scope, module gating. |
| `tests/test_mod_dashboards_reports.py` | Report types in every format, provenance, gating, cron, schedules, history, delivery. |
| `tests/test_mod_detection_alerts.py` | Alerts: deduplication and storm aggregation, suppressions, exceptions and their expiry, risk notables from the RBA threshold, the raise_alert contract while off. |
| `tests/test_mod_detection_api.py` | Detection API: lifecycle with role separation (author != approver), versions and diff, Sigma import, starter content, coverage, triage permissions, suppressions/exceptions validation, audit, tenant is |
| `tests/test_mod_detection_engine.py` | Detection engine end to end on real events in the test database: every rule type, the scheduler's watermarks, continuation of aggregating hits, sample and historical tests. |
| `tests/test_mod_detection_sigma.py` | Sigma compiler: YAML subset, modifiers, conditions, aggregations, field mapping, the VQL it emits (compiled by the real VQL compiler) and the constructs it refuses. |
| `tests/test_mod_dns_review.py` | DNS review end to end: events in, findings out, who may see them, and what each button does. |
| `tests/test_mod_dns_review_engine.py` | The judgement of the DNS review: each reason fires on what it is for, and ordinary traffic stays quiet. |
| `tests/test_mod_easm_api.py` | EASM server side: scopes, verification/attestation, planning, intake re-check, correlation, changes -> alerts/RBA, promote, priority factor, isolation, permissions. |
| `tests/test_mod_easm_engine.py` | EASM discovery engine and agent built-in tool, against LOCAL fake services only. |
| `tests/test_mod_events_config.py` | Sources, test-parse, trusted networks, maintenance windows, settings, health, permissions, audit. |
| `tests/test_mod_events_ingest.py` | Ingestion: HTTP endpoint, Redis Streams worker, syslog receiver, dedupe, enrichment, hooks. |
| `tests/test_mod_events_parsers.py` | Security-events parsers: every format parser and the registry. |
| `tests/test_mod_events_perf.py` | Performance: synthetic events through the real path (Redis stream -> worker -> PostgreSQL). |
| `tests/test_mod_events_rba.py` | Risk-based alerting: observations, decay, once-per-window, thresholds, API, isolation. |
| `tests/test_mod_events_storage.py` | security_events storage: partitioning, RLS on partitions, retention, ClickHouse backend. |
| `tests/test_mod_events_vql.py` | VQL: lexer/parser errors with positions, compiler safety, end-to-end queries on real rows. |
| `tests/test_mod_grc_evidence.py` | Automatic evidence never claims compliance; coverage before conclusions. |
| `tests/test_mod_grc_library.py` | GRC framework library: catalogues, licensing honesty, mapping, seeding, module switch. |
| `tests/test_mod_grc_workflow.py` | Policies, assessments, SoA exports, audit packages, treatment, exceptions, links, RBAC. |
| `tests/test_mod_hunting.py` | Threat hunting: templates, hunt lifecycle, evidence integrity, pivots, saved queries, export, coverage with (fake) detection, cases contract, permissions, isolation. |
| `tests/test_mod_identity_api.py` | Identity exposure API: module switch, directories (secret write-only), collection, principals, privileged inventory, detections, policies, RBAC, audit, tenant isolation. |
| `tests/test_mod_identity_collect.py` | Identity exposure: AD / LDAP / Entra collection, analysis, persistence, scoring. |
| `tests/test_mod_intel_plus_api.py` | Sources API: health for readers, configuration for platform administrators only, every write audited, credentials never returned. |
| `tests/test_mod_intel_plus_feeds.py` | intel_plus sources: parsers against recorded payloads, full syncs against a fake HTTP server, retries, failure recording, backoff, conditional GET, credentials, the outbound guard, health/freshness/re |
| `tests/test_mod_intel_plus_lifecycle.py` | Extended finding lifecycle: Detected/Confirmed/Exploitable/Mitigated/ Remediated/Verified/Accepted risk/False positive/Reopened over the existing state machine; module off = the classic lifecycle. |
| `tests/test_mod_intel_plus_scoring.py` | Explainable prioritization: slots counted once, factor weights, provider contributions (incl. a failing provider), the breakdown, determinism, the recompute job, CVSS history, timelines -- and module |
| `tests/test_mod_ip_blocking.py` | IP blocking: who may block what, and that a block counts only once read back. |
| `tests/test_mod_remediation_plus.py` | Remediation intelligence: derived fields with sources, overrides, script generation per platform, injection refusal, four-eyes approval, approved download, AI polish that never adds commands. |
| `tests/test_mod_sbom_api.py` | SBOM module through the API: import, graph, matching, findings, diff, export, RBAC, isolation. |
| `tests/test_mod_sbom_cli.py` | `veyrs sbom osv-import FILE` (cli.py, extended block). |
| `tests/test_mod_sbom_parsers.py` | SBOM module: document readers, validation, licenses, purls and OSV range evaluation (no API). |
| `tests/test_mod_secrets_exposure_api.py` | Secrets exposure: API, unification across sources, repositories, RBAC, isolation, module switch. |
| `tests/test_mod_secrets_exposure_masking.py` | Secrets exposure: the plaintext of a secret never reaches the DB, logs, API, AI context or exports. |
| `tests/test_mod_secrets_exposure_rules.py` | Secrets exposure: the built-in rule set and the bounded native scanner (pure, no API). |
| `tests/test_mod_sentinel_api.py` | Sentinel API: RBAC, tenant isolation, secrets never returned, SATOM peer, modes, feed. |
| `tests/test_mod_sentinel_controls.py` | The 13 controls: order, double evaluation, and deny on any failed OR unknown control. |
| `tests/test_mod_sentinel_pipeline.py` | Sentinel fast path: events -> incidents -> correlation -> score -> evidence -> proposal. |
| `tests/test_mod_sentinel_responder.py` | The responder against a mock FortiWeb HTTP server (never a real device). |
| `tests/test_mod_soar_api.py` | SOAR API: playbook lifecycle (draft, validate, publish, versions, diff, revert), refusal at publish, permissions, audit, approvals, kill switch, signed webhook with replay refusal, tenant isolation an |
| `tests/test_mod_soar_dag.py` | SOAR playbook definitions: DAG validation, step-class enforcement at publish, diff. |
| `tests/test_mod_soar_engine.py` | SOAR executor: trigger dispatch, idempotency, approvals, retries, compensation, run-time refusal, kill switch, concurrency, schedules and tenant isolation. |
| `tests/test_mod_soar_expr.py` | SOAR expression language and cron: semantics, budgets, and attempted injection. |
| `tests/test_mod_tip_api.py` | TIP API: module switch, CRUD, graph, sightings, import/export, permissions, audit, isolation. |
| `tests/test_mod_tip_feeds.py` | TIP feeds against local fake servers: TAXII 2.1, MISP, CSV, plain list, STIX URL. |
| `tests/test_mod_tip_matching.py` | TIP seams: the events indicator matcher, sightings + RBA + alerts, lookup(), VQL `lookup indicators`, the index deltas, the lifecycle job and the priority factor. |
| `tests/test_mod_tip_normalize.py` | TIP: value normalization, type detection, STIX patterns, CSV and MISP mapping (pure). |
| `tests/test_mod_tip_perf.py` | TIP matcher performance: 100 000 indicators, 10 000 events. |
| `tests/test_mod_tip_platform.py` | TIP / hunting / UEBA on the module platform: registry, switches, jobs, hooks, scope, secrets. |
| `tests/test_mod_tip_stix.py` | TIP: STIX 2.1 bundle validation, import mapping, export with the TLP sharing rule. |
| `tests/test_mod_ueba_pipeline.py` | UEBA end to end on a deterministic synthetic history ingested into the event store: features, baselines, detectors, corroboration, RBA, suppression, API, isolation, switch. |
| `tests/test_mod_ueba_stats.py` | UEBA statistics on deterministic synthetic histories (pure: no database). |
| `tests/test_mod_xdr.py` | XDR: signal extraction, detections, cross-domain chains, timeline, connectors (fake HTTP). |
| `tests/test_nav_reporting_order_0874.py` | 0.87.4: Audit Log is the first entry of the Reporting menu group. |
| `tests/test_net_guard_pinning.py` | SEC-16 -- outbound guard gaps. |
| `tests/test_netbox_password_auth.py` | NetBox asset source: a username and password instead of an API token. |
| `tests/test_netbox_reader_0670.py` | 0.67.0 -- NetBox is read the way netbox-explorer.py reads it, through the template. |
| `tests/test_netbox_sync_scope_0730.py` | 0.73.0: the explorer's filter narrows the search; it limits the sync only when asked (owner request). |
| `tests/test_netbox_template_0660.py` | 0.66.0 -- NetBox templates: pick fields anywhere in NetBox, sync exactly those. |
| `tests/test_netbox_test_preview_0600.py` | 0.60.0 -- a NetBox of 22,746 devices: Test, Preview and Sync must survive it. |
| `tests/test_netbox_tree_0650.py` | 0.65.0 -- what survives of it in 0.67.0. |
| `tests/test_nvd_api_key.py` | 0.93.6 -- NVD API key set in the console. |
| `tests/test_nvd_rejects.py` | One record the database refuses must not stop the NVD feed (0.32.5). |
| `tests/test_org_slug_mfa_methods_0520.py` | 0.52.0 -- change the organization slug; choose the two-factor methods. |
| `tests/test_organizations_01010.py` | 0.101.0 -- organizations from the console, and one person in several. |
| `tests/test_outbound_proxy.py` | 0.58.0 -- outbound HTTP(S) proxy set in the console. |
| `tests/test_page_help_0910.py` | 0.91.0: every menu and Settings page has an "About this section" help entry. |
| `tests/test_password_rotation_0450.py` | 0.45.0 (owner request) -- password rotation for local accounts. |
| `tests/test_phase10_hardening.py` | Phase 10: production hardening. |
| `tests/test_phase15_api.py` | Phase 15: the REST surface for engagements, endpoints and risk acceptance. |
| `tests/test_phase15_parsers.py` | Phase 15: the modern parser catalogue. |
| `tests/test_phase15_unified_ingest.py` | Phase 15: the unified ingestion core. |
| `tests/test_phase16_agents.py` | Phase 16: execution agents. |
| `tests/test_phase16_runner.py` | Phase 16: the reference agent runner's safety-critical logic. |
| `tests/test_phase17_itsm_inbound.py` | Phase 17: inbound ITSM events (the return leg of the sync). |
| `tests/test_phase18_hardening.py` | Phase 18: four defects found by running VEYRS against itself. |
| `tests/test_phase19_coverage.py` | Phase 19 - a scan that saw nothing is not a scan that found nothing. |
| `tests/test_phase20_artifact_identity.py` | Phase 20: a container image reference is not a host:port. |
| `tests/test_phase21_inventory_correlation.py` | Phase 21: intelligence that arrives on its own, and inventory it can match. |
| `tests/test_phase24_dependencies.py` | Phase 24 - the dependency set is declared, and the declaration is true. |
| `tests/test_phase24_mfa.py` | Phase 24 - MFA is a control, not a checkbox. |
| `tests/test_phase25_cwe_catalog.py` | Phase 25: the dashboard's Name column, and the XML guard that never ran. |
| `tests/test_phase26_scope.py` | Phase 26b - team segregation: a scoped identity sees its teams and no more. |
| `tests/test_phase26_team_ownership.py` | Phase 26 - assets and findings divide by team, and the division is usable. |
| `tests/test_phase27_team_dashboard.py` | Phase 27 - the dashboards can be read one team at a time. |
| `tests/test_phase28_sla_scope.py` | Phase 28 - the SLA endpoints stop answering with the estate. |
| `tests/test_phase2_core.py` | Phase 2 - core platform: auth, RBAC, tenancy, audit. |
| `tests/test_phase30_scanner_page.py` | Phase 30 - the scanner stops being invisible, and its version stops being line noise. |
| `tests/test_phase31_console_wiring.py` | Phase 31 - a missing element must not blank the console. |
| `tests/test_phase32_nav_collapsed.py` | Sidebar open state. REVISED in 0.50.4 (owner request): an accordion that follows the page, the same rule as the Settings menu (0.50.3). |
| `tests/test_phase33_scanner_connectors.py` | Phase 33 - pulling from a scanner instead of waiting to be uploaded to. |
| `tests/test_phase34_inventory_and_scanning.py` | Phase 34 - the estate's inventory arrives with the scan, and scanning can stop. |
| `tests/test_phase35_operability.py` | Phase 35 - the console stops being a data model, and three things stop lying. |
| `tests/test_phase36_disposition.py` | Phase 36 - the disposition half: triage, saved views, digest, palette. |
| `tests/test_phase37_estate_lens.py` | Phase 37: intelligence browsing scoped to the software this estate runs. |
| `tests/test_phase38_dashboard_preference.py` | Phase 38 - the dashboard scope stops being a per-tab accident. |
| `tests/test_phase39_scanning_nav.py` | Phase 39 - an ingest-only deployment stops advertising a scanner. |
| `tests/test_phase3_intel.py` | Phase 3 (part 2): version matching, intelligence ingestion, correlation, SLA. |
| `tests/test_phase3_risk.py` | Phase 3 - the risk engine. |
| `tests/test_phase40_asset_sources.py` | Phase 40 -- external asset sources: CMDB export, generic JSON API, NetBox. |
| `tests/test_phase41_directory_auth.py` | Phase 41 - a second login identifier, and a directory to check it against. |
| `tests/test_phase42_console_screens.py` | Source-level guardrails for the two new Administration screens. |
| `tests/test_phase42_netbox_and_team_import.py` | Phase 42 -- NetBox that a tenant can shape, and teams that come from somewhere. |
| `tests/test_phase43_jira.py` | Phase 43 -- the Jira connector nobody could configure, and its missing monitoring leg. |
| `tests/test_phase44_confluence.py` | Phase 44 -- publishing VEYRS runbooks into Confluence. |
| `tests/test_phase45_ticketing_mode.py` | Phase 45 -- internal queue or external ITSM, and the relation that replaces the Tickets section. |
| `tests/test_phase46_risk_register.py` | Phase 46 -- the risk register, its RACI, and the switch that removes it. |
| `tests/test_phase47_risk_matrix.py` | Phase 47 -- the dialog that explains the 5x5, and the ladder it must not copy. |
| `tests/test_phase48_secret_vault.py` | Phase 48 - stored credentials in an external vault (HashiCorp Vault / OpenBao KV v2). |
| `tests/test_phase49_fix_plan.py` | Phase 49 - the fix plan: which version fixes this, and how hard is getting there. |
| `tests/test_phase4_itsm.py` | Phase 4: ticketing, ITIL lifecycle, workflow engine, notifications. |
| `tests/test_phase50_report_builder.py` | Phase 50 - the report builder: ad-hoc reports that cannot escape authorization. |
| `tests/test_phase51_attribution.py` | Phase 51 - "why did this finding change?": attribution of closes and reopens. |
| `tests/test_phase52_release_signing.py` | Phase 52 -- signed releases. |
| `tests/test_phase52_updates.py` | Phase 52 -- the in-product update check and the privileged self-update. |
| `tests/test_phase53_system_inventory.py` | Phase 53 -- Installed software and Network access (Administration). |
| `tests/test_phase54_mfa_methods.py` | Phase 54 -- two-factor by e-mail, by Telegram, and recovery codes. |
| `tests/test_phase55_local_update.py` | Phase 55 -- software update from a LOCAL copy (upload or a mounted directory). |
| `tests/test_phase56_platform_admin.py` | Phase 56 (0.34.1) -- somebody can open the installation-wide pages. |
| `tests/test_phase57_radius.py` | Phase 57 -- RADIUS sign-in (AAA) with the server's own second factor. |
| `tests/test_phase58_oidc.py` | Phase 58 -- single sign-on (OpenID Connect), configurable and off by default. |
| `tests/test_phase59_cve_exposure.py` | 0.35.1: the "Affecting you" lens and the CVE page's affected-assets table. |
| `tests/test_phase5_intel_docs.py` | Phase 5: document intelligence, threat feeds, knowledge base, search. |
| `tests/test_phase6_ai.py` | Phase 6: AI gateway, guardrails, NL search. |
| `tests/test_phase7_compliance.py` | Phase 7: compliance engine. |
| `tests/test_phase8_integrations.py` | Phase 8: scanner importers and ITSM connectors. |
| `tests/test_phase9_reporting.py` | Phase 9: analytics, dashboards and report exports. |
| `tests/test_platform_admin_role.py` | 0.42.2 -- platform administration is a role, not a host-only flag. |
| `tests/test_platform_integration.py` | 0.47.0 integration: the seams between the optional modules, with the real modules on both sides (each workstream tested its side against a fake). |
| `tests/test_platform_jobs.py` | The module jobs runner (`veyrs jobs run-due \| list \| run`). |
| `tests/test_platform_modules.py` | Optional modules: the guard, the built-in sections, the admin API. |
| `tests/test_platform_units.py` | `veyrs modules sync-units` / `is-enabled` against a fake systemctl. |
| `tests/test_report_catalogue_rows_0873.py` | 0.87.3: Report catalogue cards share their rows, so each part lines up across a row of cards. |
| `tests/test_restore_as_superuser.py` | 0.35.3: scripts/restore.sh restores as a superuser, never as the app role. |
| `tests/test_role_ceiling.py` | SEC-06 -- `role:admin` has a ceiling: nobody grants more than they hold. |
| `tests/test_role_guide_01012.py` | 0.101.2 -- the (i) beside a role in the console says what that role can do. |
| `tests/test_role_help_01011.py` | 0.101.1 -- every built-in role is described in the docs, with an (i) beside it. |
| `tests/test_rows_per_page_01000.py` | 0.100.0 (owner request): every table says how many rows it shows. |
| `tests/test_satom_attacks_01240.py` | 0.124.0 - SATOM's WAF attacks and ML verdicts reach Sentinel through the pairing code. |
| `tests/test_satom_fleet_01310.py` | 0.131.0 - SATOM's devices as an asset source, and the VEYRS client on its Linux servers. |
| `tests/test_satom_link_0790.py` | 0.79.0 - Administration -> SATOM: switch + addresses + one-time pairing code. |
| `tests/test_satom_nuclei.py` | 0.92.0 - Nuclei scans of SATOM: VEYRS asks, SATOM allows, then VEYRS scans. |
| `tests/test_schema_reconcile.py` | The reconciler must be able to build every invariant the models declare. |
| `tests/test_schema_steps.py` | Every schema step is idempotent: init-db runs all of them on every call. |
| `tests/test_sec08_api_role_0940.py` | SEC-08 (0.94.0): the API's non-owner role cannot touch the audit trail. |
| `tests/test_secret_rekey.py` | Rotating VEYRS_ENCRYPTION_KEY without stranding a stored credential. |
| `tests/test_section_export_0860.py` | 0.86.0: export any console section as shown; schedule reports to your own mailbox. |
| `tests/test_setup_docker_env_upgrade.py` | veyrs-setup.sh: updating a Docker install whose veyrs.env predates a secret (0.42.1). |
| `tests/test_shared_settings_01010.py` | 0.101.0 -- settings shared by the main organization, or each one's own. |
| `tests/test_site_i18n.py` | The product site in five languages, and the links between its pages. |
| `tests/test_site_latest_release_0931.py` | 0.93.1: the download page lists the latest GitHub release (site/web/build_web.py). |
| `tests/test_site_render.py` | The site renderer and the product site's manual pages. |
| `tests/test_swiss_frameworks_0890.py` | 0.89.0: Swiss federal catalogues (ISA/ISG, CSO/CSV, Si001, FADP/DPO) in the GRC library. |
| `tests/test_sync_intel_script.py` | scripts/sync-intel.sh runs the feeds that `veyrs intel-due` says are due. |
| `tests/test_sync_schedule_01070.py` | 0.107.0 (owner request) -- one list of everything VEYRS reads on its own. |
| `tests/test_synced_columns_0750.py` | 0.75.0: synced fields as Assets columns and filters; assets matched to teams by a synced field, with a rule re-applied after every sync (owner request). |
| `tests/test_table_format_0505.py` | 0.50.5 (owner request): every table in the console has the Findings format. |
| `tests/test_team_contacts_0710.py` | 0.71.0: several emails per team, responsibles (lead) with extra addresses, and team notifications that reach them. |
| `tests/test_teams_explorer_0700.py` | 0.70.0: Import teams carries the NetBox explorer of the source form (owner request). |
| `tests/test_ticket_board_default_0820.py` | 0.82.0 (owner request): #/tickets opens the kanban board, Jira-style; the table is the List view (?view=list). Console-only: these are source guards. |
| `tests/test_ticket_comment_threads_0870.py` | 0.87.0 - ticket comments as conversations: replies in threads, @mentions. |
| `tests/test_ticket_cve_sync_01120.py` | 0.112.0 - every open finding gets its ticket, on its own and on demand. |
| `tests/test_ticket_detail_device_0850.py` | 0.85.0: the ticket Detail card spans the row in two columns (ticket \| device), shows what the sources synced about the device, and folds external links under Next states only when there are any. |
| `tests/test_ticket_device_filter_01140.py` | 0.114.0 (owner request) -- the board and the list of tickets filter by one device, together with the team, and the device box offers only that team's devices. |
| `tests/test_ticket_groups_0800.py` | 0.80.0 - grouped remediation tickets, automatic closure, no cap, editable comments. |
| `tests/test_ticket_picks_0840.py` | 0.84.0 (owner request): what a person picks anywhere in Tickets is saved on their account (preferences.list_defaults.tickets, the 0.83.0 store) and opens every Tickets page. Console-only: these are so |
| `tests/test_trust_store.py` | 0.40.0 -- TLS trust store: the CAs this installation accepts when it connects out. |
| `tests/test_typed_bodies_0930.py` | AUD-11: the six handlers that took a bare `dict` body declare a pydantic model. |
| `tests/test_update_dir_modes_0721.py` | 0.72.1 — a code-only Docker update built unreadable images under umask 077. |
| `tests/test_update_methods.py` | 0.43.0 -- updates by signed package, by git repository, or both. |
| `tests/test_user_teams_0720.py` | 0.72.0: a user's teams on the user list/detail, and the Users screen writes them. |
| `tests/test_vendor_advisories_0630.py` | 0.63.0: vendor advisories entered by hand or pasted from an e-mail. |
| `tests/test_web_tls.py` | 0.42.0 -- the certificate VEYRS serves: request, sign elsewhere, attach, install. |
| `tests/test_webhooks_templates_0930.py` | 0.92: outbound webhooks and tenant notification-template overrides. |
| `tests/test_widen_columns.py` | `sync_columns` may widen a VARCHAR and must not retype anything else. |
| `tests/test_write_paths.py` | Every audited write path, exercised over HTTP. |
| `tests/test_xdr_host_context_0901.py` | 0.90.1: XDR as context -- host activity panel, and the timeline keeps the newest signals. |
| `tests/tip_support.py` | Shared helpers for the TIP / hunting / UEBA module tests (tests/test_mod_{tip,hunting,ueba}_*.py). |

### Migrations placeholder

1 files.

| File | Purpose |
|---|---|
| `migrations/README.md` | migrations |

### Release signing

1 files.

| File | Purpose |
|---|---|
| `release/allowed_signers` |  |

### Runtime directory

1 files.

| File | Purpose |
|---|---|
| `var/.gitkeep` |  |

### Repository root

15 files.

| File | Purpose |
|---|---|
| `.coveragerc` |  |
| `.dockerignore` |  |
| `.env.example` |  |
| `.gitignore` |  |
| `INSTALL.md` | Installing VEYRS |
| `LICENSE` |  |
| `README.md` | VEYRS |
| `THIRD_PARTY_NOTICES.md` | Third-party notices |
| `install.sh` | VEYRS — full installation script. |
| `pyproject.toml` | Direct dependencies ONLY. Everything here is imported by VEYRS's own code, or |
| `pytest.ini` | The backend package lives in backend/, tests at the repo root. Declaring the |
| `requirements-dev.txt` |  |
| `requirements.txt` |  |
| `tools/netbox_explorer.py` | NetBox API Explorer: connect to a NetBox REST API, browse it and pick out field values. |
| `veyrs-setup.sh` | veyrs-setup.sh — guided installer for VEYRS (native or Docker). |
