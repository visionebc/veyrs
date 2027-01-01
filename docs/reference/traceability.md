---
title: Traceability matrix
purpose: Links every code component to the documents that describe it and the tests that exercise it.
scope: Backend modules, console files, scripts, infrastructure and site builders. Measured by text search, so it shows mentions, not quality.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py]
related: [reference/coverage.md, reference/inventory.md]
---

# Traceability matrix

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.
> Documentation-derived: rewritten by every run, not byte-checked by tests (it would fail on any doc edit).


**Method.** *Documentation* = hand-written docs (generated references excluded) that mention the module's repo path, its path under `backend/veyrs/`, or its dotted name. *Tested* = a test file mentions the dotted module name or imports it (`from veyrs.x import module`). A module exercised only indirectly (through the HTTP API) shows as not tested even when it is: treat *Neither* as "look here first", not as "untested".

## Backend modules

486 modules: 442 mentioned in documentation, 362 referenced by tests.

| Module | Lines | Responsibility | Depends on (veyrs.*) | Documentation | State |
|---|---|---|---|---|---|
| `__init__.py` | 5 | VEYRS - Unified Cybersecurity Risk Management. | config | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [AI_SECURITY.md](../AI_SECURITY.md), [API.md](../API.md), [APP_FLOW.md](../APP_FLOW.md) +132 | Tested + documented |
| `__main__.py` | 3 |  | cli | [overview.md](../architecture/overview.md), [guide.md](../dev/guide.md), [coverage-matrix.md](../testing/coverage-matrix.md) | Documented |
| `api/__init__.py` | 1 | HTTP layer. Versioned; v1 is the only stable contract. |  | - | Tested |
| `api/v1/__init__.py` | 95 | v1 API router assembly. |  | [API.md](../API.md), [DEVELOPMENT.md](../DEVELOPMENT.md), [guide.md](../api/guide.md), [c4.md](../architecture/c4.md) +13 | Tested + documented |
| `api/v1/admin.py` | 1669 | Tenant administration: organizations, users, teams, departments, roles, API keys and the audit trail. | api.v1.schemas, models.audit, models.tenancy, security, security.auth, security.deps, security.platform, services | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [SECURITY.md](../SECURITY.md), [risks-and-debt.md](../audit/risks-and-debt.md), [lifecycle.md](../database/lifecycle.md) +13 | Tested + documented |
| `api/v1/advisories.py` | 233 | Vendor advisories entered by hand or pasted from an e-mail (0.63.0). | api.v1.schemas, models, security, security.deps, services | [overview.md](../executive/overview.md), [threat-intelligence.md](../functional/threat-intelligence.md) | Documented |
| `api/v1/agents.py` | 1147 | Execution agents: control plane and agent data plane (spec section 33). | api.v1.schemas, api.v1.uploads, features.events, models, security, security.agent_auth, security.deps, services | [guide.md](../api/guide.md), [c4.md](../architecture/c4.md), [sequences.md](../architecture/sequences.md), [risks-and-debt.md](../audit/risks-and-debt.md) +8 | Tested + documented |
| `api/v1/ai.py` | 846 | AI gateway, assistant and natural-language search endpoints (spec 19/20). | api.v1.schemas, models, models.audit, security.deps, security.secrets, services, services.ai | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [AI_SECURITY.md](../AI_SECURITY.md), [ARCHITECTURE.md](../ARCHITECTURE.md), [USER_MANUAL.md](../USER_MANUAL.md) +8 | Tested + documented |
| `api/v1/assets.py` | 1034 | Asset inventory API (spec sections 7 and 8). | api.v1.schemas, api.v1.vuln_schemas, engines.risk, models, models.assets, models.cmdb, security, security.deps … | [API.md](../API.md), [DATABASE.md](../DATABASE.md), [risks-and-debt.md](../audit/risks-and-debt.md), [lifecycle.md](../database/lifecycle.md) +4 | Tested + documented |
| `api/v1/attribution.py` | 70 | Why did this finding change? (see services/attribution.py) | api.v1.findings, security.deps, services | [API.md](../API.md), [vulnerability-management.md](../functional/vulnerability-management.md) | Documented |
| `api/v1/auth.py` | 1815 | Authentication endpoints: login, refresh, logout, me, password change. | api.v1.schemas, config, db, models.tenancy, security, security.auth, security.deps, services | [APP_FLOW.md](../APP_FLOW.md), [SECURITY.md](../SECURITY.md), [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md), [THREAT_MODEL.md](../THREAT_MODEL.md) +22 | Tested + documented |
| `api/v1/background_jobs.py` | 127 | Background jobs (0.68.0): list, follow, stop, and collect the result. | models.background_jobs, security.deps, services | [API.md](../API.md), [api.md](../dev/api.md), [security.md](../dev/security.md), [administration-platform.md](../functional/administration-platform.md) +1 | Documented |
| `api/v1/cmdb.py` | 1048 | Asset sources: importing an external inventory and comparing two of them. | api.v1.uploads, models, models.cmdb, security.deps, security.secrets, services | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [deployment.md](../architecture/deployment.md), [risks-and-debt.md](../audit/risks-and-debt.md), [README.md](../database/README.md) +4 | Tested + documented |
| `api/v1/compliance.py` | 567 | Compliance endpoints (spec sections 16 and 27). | api.v1.schemas, api.v1.updates, api.v1.uploads, models, security.deps, services | [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md), [guide.md](../api/guide.md), [risks-and-debt.md](../audit/risks-and-debt.md), [README.md](../database/README.md) +4 | Tested + documented |
| `api/v1/cvss.py` | 132 | Interactive CVSS calculator endpoints. | api.v1.schemas, engines, security.deps, services | [code-reference.md](../dev/code-reference.md), [cvss.md](../functional/cvss.md) | Documented |
| `api/v1/diagnostics.py` | 53 | Administration > Diagnostics: what runs, what should run, what to do. | api.v1.updates, security.deps, services | [diagnostics.md](../functional/diagnostics.md) | Documented |
| `api/v1/engagements.py` | 735 | Engagements, scan tests, endpoints and risk acceptance (spec section 32). | api.v1.schemas, models, security.deps, services | [API.md](../API.md), [guide.md](../api/guide.md), [lifecycle.md](../database/lifecycle.md), [queries.md](../database/queries.md) +8 | Documented |
| `api/v1/exports.py` | 103 | Section exports: a console section as CSV, XLSX, JSON or Word (0.86.0). | security.deps, services | [API.md](../API.md), [USER_GUIDE.md](../USER_GUIDE.md), [data-flow.md](../dev/data-flow.md), [overview.md](../executive/overview.md) +2 | Documented |
| `api/v1/finding_environmental.py` | 172 | Environmental CVSS re-score of a finding, and the compensating-controls report. | api.v1.findings, engines, security.deps, services | [risk-engine.md](../functional/risk-engine.md) | Documented |
| `api/v1/findings.py` | 985 | Vulnerability and finding API: the operator's daily work queue. | api.v1.schemas, api.v1.vuln_schemas, engines, models, models.vulnerability, security, security.deps, services | [USER_GUIDE.md](../USER_GUIDE.md), [USER_MANUAL.md](../USER_MANUAL.md), [guide.md](../api/guide.md), [risks-and-debt.md](../audit/risks-and-debt.md) +5 | Tested + documented |
| `api/v1/fix_plan.py` | 284 | Fix plan API, and the operator's vendor upgrade-path rules it applies. | api.v1.assets, api.v1.findings, models.upgrade, security, security.deps, services, services.versions | [API.md](../API.md), [remediation-fix-plans.md](../functional/remediation-fix-plans.md) | Documented |
| `api/v1/forge_link.py` | 119 | Administration -> FORGE: the address and key of FORGE, the protection FORGE proved with its ARES tests, and the findings | models, security, security.deps, services | - | Neither |
| `api/v1/integrations.py` | 1312 | Scanner imports and ITSM connectors (spec sections 14 and 31). | api.v1.schemas, api.v1.uploads, db, models, models.integration, security.deps, security.secrets, services … | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [API.md](../API.md), [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md), [USER_MANUAL.md](../USER_MANUAL.md) +20 | Tested + documented |
| `api/v1/intel.py` | 604 | Threat-intelligence API: CVE, CWE, CPE, EPSS, CISA KEV and feed ingestion. | api.v1.schemas, api.v1.updates, api.v1.vuln_schemas, db, models, security, security.deps, services | [guide.md](../api/guide.md), [risks-and-debt.md](../audit/risks-and-debt.md), [queries.md](../database/queries.md), [threat-intelligence.md](../functional/threat-intelligence.md) +3 | Tested + documented |
| `api/v1/intel_refresh.py` | 62 | Refresh every intelligence feed now (0.59.0). | api.v1.updates, security.deps, services | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [code-reference.md](../dev/code-reference.md), [overview.md](../executive/overview.md), [threat-intelligence.md](../functional/threat-intelligence.md) +1 | Documented |
| `api/v1/knowledge.py` | 895 | Documents, threat intelligence feeds, knowledge base and global search. | api.v1.schemas, config, models, models.integration, security.deps, services | [API.md](../API.md), [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md), [guide.md](../api/guide.md), [risks-and-debt.md](../audit/risks-and-debt.md) +8 | Tested + documented |
| `api/v1/module_admin.py` | 147 | Optional modules: the switches, their jobs, and what the console loads. | api.v1.updates, config, models.tenancy, security.deps, security.scope, services | [guide.md](../dev/guide.md), [i18n.md](../functional/i18n.md), [modules.md](../functional/modules.md) | Documented |
| `api/v1/notification_admin.py` | 336 | Outbound webhooks and tenant notification-template overrides (0.93.0). | models, models.workflow, security.deps, security.secrets, services | [API.md](../API.md), [ARCHITECTURE.md](../ARCHITECTURE.md), [DATABASE.md](../DATABASE.md), [INTEGRATIONS.md](../INTEGRATIONS.md) +12 | Tested + documented |
| `api/v1/nvd_api_key.py` | 46 | NVD API key: set, replace or remove it from the console (0.93.6). | api.v1.updates, security.deps, services | - | Neither |
| `api/v1/organizations.py` | 331 | Settings › Organizations: the organizations of this installation (0.101.0). | api.v1.admin, api.v1.schemas, api.v1.updates, models.tenancy, security, security.auth, security.deps, services | [administration-platform.md](../functional/administration-platform.md) | Documented |
| `api/v1/outbound_proxy.py` | 84 | Outbound proxy: the HTTP(S) proxy VEYRS uses to reach the Internet (0.58.0). | api.v1.updates, security.deps, services | [outbound-proxy.md](../functional/outbound-proxy.md) | Documented |
| `api/v1/policies.py` | 571 | Policy administration: SLA, escalation and assignment rules. | api.v1.schemas, api.v1.vuln_schemas, models, models.appsec, security, security.deps, services | [USER_MANUAL.md](../USER_MANUAL.md), [audit.md](../dev/audit.md), [application-security.md](../functional/application-security.md), [authentication-accounts.md](../functional/authentication-accounts.md) +2 | Tested + documented |
| `api/v1/report_builder.py` | 256 | Report builder API: ad-hoc reports from a curated catalog, plus saved reports. | security.deps, services | [API.md](../API.md), [guide.md](../api/guide.md), [dashboards-reports.md](../functional/dashboards-reports.md) | Tested + documented |
| `api/v1/reports.py` | 209 | Dashboards and report exports (spec sections 27 and 29). | security, security.deps, services | [API.md](../API.md), [SECURITY.md](../SECURITY.md), [security.md](../dev/security.md), [dashboards-reports.md](../functional/dashboards-reports.md) +1 | Documented |
| `api/v1/risk_register.py` | 470 | Risk register API: risks that are not findings, and who answers for them. | api.v1.schemas, models.risk_register, models.tenancy, security, security.deps, services | [lifecycle.md](../database/lifecycle.md), [risk-register.md](../functional/risk-register.md) | Documented |
| `api/v1/satom_link.py` | 130 | Administration -> SATOM: switch the SATOM connection on, list SATOM's addresses, hand out the pairing code (0.79.0). Log | security, security.deps, services | [API.md](../API.md), [api.md](../dev/api.md), [failed-tests.md](../dev/failed-tests.md), [agents.md](../functional/agents.md) +1 | Documented |
| `api/v1/schemas.py` | 877 | Request/response models for the v1 API. | config, security | [API.md](../API.md), [README.md](../README.md), [guide.md](../api/guide.md), [dependencies.md](../architecture/dependencies.md) +7 | Tested + documented |
| `api/v1/system.py` | 43 | Installed software and network requirements of this installation. | api.v1.updates, security.deps, services | [updates.md](../functional/updates.md) | Documented |
| `api/v1/team_import.py` | 175 | Bringing teams in from NetBox or from the directory. | models.cmdb, security.deps, services | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [assets-inventory.md](../functional/assets-inventory.md), [authentication-accounts.md](../functional/authentication-accounts.md), [itsm-and-webhooks.md](../integrations/itsm-and-webhooks.md) | Documented |
| `api/v1/tickets.py` | 1189 | Ticketing, workflow and notification API (spec sections 13, 14, 15, 30). | api.v1.schemas, models, models.ticketing, models.workflow, security, security.deps, services | [ARCHITECTURE.md](../ARCHITECTURE.md), [USER_GUIDE.md](../USER_GUIDE.md), [USER_MANUAL.md](../USER_MANUAL.md), [guide.md](../api/guide.md) +10 | Tested + documented |
| `api/v1/trust_store.py` | 149 | TLS trust store: the CAs this installation accepts when it connects out. | api.v1.updates, models.trust, security.deps, services | [missing-tests.md](../dev/missing-tests.md), [trust-store.md](../functional/trust-store.md) | Documented |
| `api/v1/updates.py` | 262 | Software update: the installation's version, the latest release, and a request for the root updater to apply it. | api.v1.admin, api.v1.uploads, security, security.deps, services | [API.md](../API.md), [guide.md](../api/guide.md), [api.md](../dev/api.md), [security.md](../dev/security.md) +7 | Tested + documented |
| `api/v1/uploads.py` | 40 | Bounded body reading shared by the routes that accept files or raw bodies. |  | [guide.md](../api/guide.md), [api.md](../dev/api.md), [data-flow.md](../dev/data-flow.md), [security.md](../dev/security.md) +1 | Tested + documented |
| `api/v1/views.py` | 148 | Saved views: an operator's own queues. | models, security.deps, services | [README.md](../database/README.md), [dashboards-reports.md](../functional/dashboards-reports.md) | Tested + documented |
| `api/v1/vuln_schemas.py` | 704 | Request/response models for assets, intelligence, vulnerabilities and SLA. | models.assets, models.vulnerability | [api.md](../dev/api.md), [database.md](../dev/database.md), [assets-inventory.md](../functional/assets-inventory.md), [risk-engine.md](../functional/risk-engine.md) +3 | Tested + documented |
| `api/v1/web_tls.py` | 256 | The certificate VEYRS serves: request (CSR), attach the signed certificate, install it on every app node, roll back. | api.v1.updates, security.deps, services | [missing-tests.md](../dev/missing-tests.md), [web-certificate.md](../functional/web-certificate.md) | Documented |
| `cli.py` | 1292 | VEYRS operational CLI. | config, db, engines, features.events, features.intel_plus, features.sbom, features.sentinel, features.soar … | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [APP_FLOW.md](../APP_FLOW.md), [DATABASE.md](../DATABASE.md), [DEVELOPMENT.md](../DEVELOPMENT.md) +52 | Tested + documented |
| `config.py` | 376 | VEYRS runtime configuration. |  | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [AI_SECURITY.md](../AI_SECURITY.md), [API.md](../API.md), [ARCHITECTURE.md](../ARCHITECTURE.md) +52 | Tested + documented |
| `data/__init__.py` | 1 | Static reference data shipped with VEYRS (framework catalogues, lookup tables). |  | - | Tested |
| `data/attack.py` | 134 | MITRE ATT&CK (Enterprise) technique catalogue -- the one shared copy. |  | [testing.md](../dev/testing.md), [detection.md](../functional/detection.md), [threat-hunting.md](../functional/threat-hunting.md) | Tested + documented |
| `data/frameworks.py` | 322 | Built-in compliance catalogues. |  | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [CONTRIBUTING.md](../CONTRIBUTING.md), [c4.md](../architecture/c4.md), [overview.md](../executive/overview.md) +1 | Documented |
| `db.py` | 146 | Database engine, session factory and the tenant-scoped session helper. | config, models, services | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [DATABASE.md](../DATABASE.md), [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md), [THREAT_MODEL.md](../THREAT_MODEL.md) +40 | Tested + documented |
| `engines/__init__.py` | 4 | VEYRS decision engines: CVSS, EPSS, KEV, risk, SLA, escalation, workflow. |  | - | Tested |
| `engines/cvss/__init__.py` | 200 | VEYRS CVSS_ENGINE - one façade over the versioned calculators. | engines.cvss.common | [ARCHITECTURE.md](../ARCHITECTURE.md), [cvss.md](../functional/cvss.md) | Tested + documented |
| `engines/cvss/common.py` | 176 | Shared helpers for the VEYRS CVSS engine. |  | [ARCHITECTURE.md](../ARCHITECTURE.md), [README.md](../README.md), [cvss.md](../functional/cvss.md), [coverage-matrix.md](../testing/coverage-matrix.md) +1 | Documented |
| `engines/cvss/v2.py` | 159 | CVSS v2.0 scoring, per the FIRST "A Complete Guide to the CVSS Version 2.0". | engines.cvss.common | [cvss.md](../functional/cvss.md), [coverage-matrix.md](../testing/coverage-matrix.md) | Documented |
| `engines/cvss/v3.py` | 217 | CVSS v3.0 and v3.1 scoring, per the FIRST specification documents. | engines.cvss.common | [cvss.md](../functional/cvss.md), [coverage-matrix.md](../testing/coverage-matrix.md) | Documented |
| `engines/cvss/v4.py` | 372 | CVSS v4.0 scoring - faithful port of the FIRST.org reference implementation. | engines.cvss.common, engines.cvss.v4_tables | [cvss.md](../functional/cvss.md), [coverage-matrix.md](../testing/coverage-matrix.md) | Documented |
| `engines/cvss/v4_tables.py` | 397 | CVSS v4.0 official scoring tables. |  | [coverage-matrix.md](../testing/coverage-matrix.md) | Documented |
| `engines/risk.py` | 955 | VEYRS Risk Engine. | db, models, models.assets, services | [APP_FLOW.md](../APP_FLOW.md), [ARCHITECTURE.md](../ARCHITECTURE.md), [README.md](../README.md), [USER_MANUAL.md](../USER_MANUAL.md) +15 | Tested + documented |
| `features/__init__.py` | 6 | Feature packages: one sub-package per optional module. |  | - | Tested |
| `features/attack_paths/__init__.py` | 36 | Attack paths: a per-tenant attack graph and the analyses built on it. | modules | [er-diagrams.md](../database/er-diagrams.md), [attack-paths.md](../functional/attack-paths.md) | Tested + documented |
| `features/attack_paths/api.py` | 372 | Attack-paths API (`/attack-paths`). Mounted behind the module guard (404 while off). | features.attack_paths.models, models, security.deps, services | [attack-paths.md](../functional/attack-paths.md) | Documented |
| `features/attack_paths/builder.py` | 453 | Build the attack graph of one tenant from what the platform knows. | features.attack_paths.graph, features.attack_paths.models, features.bizservices, features.easm, features.identity, features.intel_plus, models, models.assets | [audit.md](../dev/audit.md), [guide.md](../dev/guide.md), [attack-paths.md](../functional/attack-paths.md) | Documented |
| `features/attack_paths/graph.py` | 239 | Graph algorithms of the attack-path engine. Pure Python, no I/O, no database. |  | [attack-paths.md](../functional/attack-paths.md) | Tested + documented |
| `features/attack_paths/hooks.py` | 16 | Registrations of the attack-paths module: the `attack_path` priority factor. | services | [attack-paths.md](../functional/attack-paths.md) | Documented |
| `features/attack_paths/jobs.py` | 33 | Periodic job of the attack-paths module. | db, models | - | Neither |
| `features/attack_paths/models.py` | 119 | Tables of the attack-paths module (tenant tables, RLS forced by init-db). | models.base | [er-diagrams.md](../database/er-diagrams.md), [attack-paths.md](../functional/attack-paths.md) | Tested + documented |
| `features/attack_paths/service.py` | 429 | Attack-path analyses: recompute, persist, read, participation, priority factor. | db, features.attack_paths.builder, features.attack_paths.graph, features.attack_paths.models, services.priority_factors | [lifecycle.md](../database/lifecycle.md), [attack-paths.md](../functional/attack-paths.md) | Tested + documented |
| `features/bizservices/__init__.py` | 36 | Business service intelligence (ITSI-inspired). | modules | [guide.md](../dev/guide.md), [business-services.md](../functional/business-services.md) | Tested + documented |
| `features/bizservices/api.py` | 482 | Business services API (`/business-services`). Mounted behind the module guard. | features.bizservices.models, models, security.deps, services | [guide.md](../dev/guide.md), [business-services.md](../functional/business-services.md) | Documented |
| `features/bizservices/jobs.py` | 49 | Periodic jobs of the business-services module. | db, features.bizservices.models, models | [lifecycle.md](../database/lifecycle.md), [missing-tests.md](../dev/missing-tests.md), [business-services.md](../functional/business-services.md) | Tested + documented |
| `features/bizservices/models.py` | 140 | Tables of the business-services module (tenant tables, RLS forced by init-db). | models.base | [er-diagrams.md](../database/er-diagrams.md), [business-services.md](../functional/business-services.md) | Tested + documented |
| `features/bizservices/service.py` | 647 | Business service intelligence: composition, KPIs, health, correlation, exposure. | db, features.attack_paths, features.bizservices.models, features.easm, features.events, features.sentinel, models, models.assets … | [failed-tests.md](../dev/failed-tests.md), [business-services.md](../functional/business-services.md) | Tested + documented |
| `features/cases/__init__.py` | 36 | Cases: security case management. | modules | [er-diagrams.md](../database/er-diagrams.md), [code-reference.md](../dev/code-reference.md), [failed-tests.md](../dev/failed-tests.md), [cases.md](../functional/cases.md) | Tested + documented |
| `features/cases/api.py` | 748 | Cases API (`/cases`). Mounted behind the module guard (404 while off). | features.cases.config, features.cases.models, security.deps, services | [api.md](../dev/api.md), [audit.md](../dev/audit.md), [guide.md](../dev/guide.md), [cases.md](../functional/cases.md) | Tested + documented |
| `features/cases/config.py` | 128 | Per-tenant case settings (``case_settings``; absent = defaults). | db, features.cases.models | [api.md](../dev/api.md), [audit.md](../dev/audit.md), [cases.md](../functional/cases.md) | Tested + documented |
| `features/cases/hooks.py` | 37 | Registrations of the cases module (``ModuleSpec.hooks``). | features.detection, services | [cases.md](../functional/cases.md) | Documented |
| `features/cases/models.py` | 232 | Tables of the cases module (all tenant tables, RLS forced by init-db). | models.base | [er-diagrams.md](../database/er-diagrams.md), [api.md](../dev/api.md), [cases.md](../functional/cases.md) | Tested + documented |
| `features/cases/schema.py` | 32 | Idempotent DDL of the cases module, applied by ``init-db``. |  | [cases.md](../functional/cases.md) | Documented |
| `features/cases/service.py` | 1154 | Case management logic and the public contract of the cases module. | db, features.cases.config, features.cases.models, features.detection, features.detection.alerts, features.detection.engine, features.detection.models, features.events.service … | [api.md](../dev/api.md), [database.md](../dev/database.md), [failed-tests.md](../dev/failed-tests.md), [cases.md](../functional/cases.md) | Tested + documented |
| `features/changes/__init__.py` | 35 | Change management: CAB approval, windows, risk, backout, verification. | modules | [change-management.md](../functional/change-management.md) | Tested + documented |
| `features/changes/api.py` | 514 | Change management API (`/changes`). Mounted behind the module guard. | features.changes.models, features.events, features.events.models, features.soar.steps, models, security, security.deps, services | [change-management.md](../functional/change-management.md) | Documented |
| `features/changes/hooks.py` | 17 | Change management registrations (imported once per process by modules.load_hooks). | services | [change-management.md](../functional/change-management.md) | Documented |
| `features/changes/jobs.py` | 30 | Change management job (ModuleSpec.jobs; `veyrs jobs run-due`). | db, features.soar.engine | [change-management.md](../functional/change-management.md) | Documented |
| `features/changes/models.py` | 122 | Change management tables (tenant tables, RLS forced by init-db). | models.base | [er-diagrams.md](../database/er-diagrams.md), [change-management.md](../functional/change-management.md) | Tested + documented |
| `features/changes/service.py` | 738 | Change management: CAB approval, scheduling in windows, verification. | db, features.changes.models, features.events, features.remediation_plus.models, features.remediation_plus.service, features.soar.steps, models, services | [change-management.md](../functional/change-management.md), [remediation-intelligence.md](../functional/remediation-intelligence.md) | Tested + documented |
| `features/cloud/__init__.py` | 33 | Cloud security: read-only posture of clouds, Kubernetes clusters and Docker hosts. | modules | [er-diagrams.md](../database/er-diagrams.md), [cloud-security.md](../functional/cloud-security.md) | Tested + documented |
| `features/cloud/api.py` | 410 | Cloud security API (`/cloud`). Mounted behind the module guard (404 while off). | api.v1.uploads, features.cloud.models, security.deps, services | [cloud-security.md](../functional/cloud-security.md) | Documented |
| `features/cloud/collector.py` | 128 | Live, read-only collection from a Kubernetes API server. | services | [dependencies.md](../architecture/dependencies.md), [audit.md](../dev/audit.md), [cloud-security.md](../functional/cloud-security.md) | Tested + documented |
| `features/cloud/docker.py` | 205 | Docker configuration analysis (pure): `docker inspect` output and daemon.json. | features.cloud.k8s | [cloud-security.md](../functional/cloud-security.md) | Tested + documented |
| `features/cloud/jobs.py` | 33 | Periodic job of the cloud module (run by `veyrs jobs run-due` while the module is on). | db | [cloud-security.md](../functional/cloud-security.md) | Tested + documented |
| `features/cloud/k8s.py` | 317 | Kubernetes RBAC and workload analysis (pure: objects in, detections out). |  | [cloud-security.md](../functional/cloud-security.md) | Tested + documented |
| `features/cloud/models.py` | 87 | Tables of the cloud-security module (all tenant tables, RLS forced by init-db). | models.base | [er-diagrams.md](../database/er-diagrams.md), [cloud-security.md](../functional/cloud-security.md) | Tested + documented |
| `features/cloud/posture.py` | 209 | Posture-report summaries and the Prowler resource inventory (pure). |  | [cloud-security.md](../functional/cloud-security.md) | Tested + documented |
| `features/cloud/service.py` | 357 | Cloud-security logic: analyses, findings through the unified ingest, clusters, posture imports and cloud asset discovery | db, features.cloud.models, models, security, services.importers, services.importers.base | [data-flow.md](../dev/data-flow.md), [failed-tests.md](../dev/failed-tests.md), [cloud-security.md](../functional/cloud-security.md) | Tested + documented |
| `features/dashboards/__init__.py` | 38 | Posture dashboards, customisable widgets and the extended report catalogue. | modules | [dashboards.md](../functional/dashboards.md), [reporting.md](../functional/reporting.md) | Tested + documented |
| `features/dashboards/api.py` | 475 | Dashboards and reports API (`/dashboards`). Behind the module guard. | features.dashboards.models, features.dashboards.widgets, i18n, models, security, security.deps, services | [dashboards.md](../functional/dashboards.md), [modules.md](../functional/modules.md), [reporting.md](../functional/reporting.md) | Documented |
| `features/dashboards/jobs.py` | 53 | Periodic jobs of the dashboards module. | db, features.dashboards.models, models.tenancy | [lifecycle.md](../database/lifecycle.md), [reporting.md](../functional/reporting.md) | Tested + documented |
| `features/dashboards/layouts.py` | 121 | Built-in dashboards and customisable layouts (personal and shared). | features.dashboards.models, features.dashboards.widgets, i18n | [dashboards.md](../functional/dashboards.md) | Tested + documented |
| `features/dashboards/models.py` | 82 | Tables of the dashboards module (tenant-owned, RLS through TenantMixin). | models.base | [er-diagrams.md](../database/er-diagrams.md), [dashboards.md](../functional/dashboards.md) | Tested + documented |
| `features/dashboards/reports.py` | 676 | Report types, rendering, schedules and history. | config, features.dashboards.models, features.grc, features.grc.models, i18n, models, models.engagement, models.risk_register … | [README.md](../functional/README.md), [reporting.md](../functional/reporting.md), [notifications.md](../integrations/notifications.md) | Tested + documented |
| `features/dashboards/widgets.py` | 652 | The widget registry: every widget is a server-side query plus a renderer type. | features.events, features.grc, features.xdr, i18n, models, models.risk_register, security, services | [README.md](../functional/README.md), [dashboards.md](../functional/dashboards.md) | Tested + documented |
| `features/detection/__init__.py` | 39 | Detection: the SIEM detection engine, risk-based alerting and alerts. | modules | [er-diagrams.md](../database/er-diagrams.md), [detection.md](../functional/detection.md) | Tested + documented |
| `features/detection/alerts.py` | 418 | Alerts: raising (with deduplication and storm aggregation), suppressions, exceptions, triage. | db, features.detection.config, features.detection.models, features.soar | [detection.md](../functional/detection.md) | Tested + documented |
| `features/detection/api.py` | 1036 | Detection API (`/detection`). Mounted behind the module guard (404 while off). | features.detection.config, features.detection.models, features.events.store, features.events.vql.errors, features.events.vql.timeparse, models.tenancy, security.deps, services | [audit.md](../dev/audit.md), [detection.md](../functional/detection.md) | Documented |
| `features/detection/attack.py` | 76 | ATT&CK coverage matrix of the detection rules. | data.attack, features.detection.models | [detection.md](../functional/detection.md) | Tested + documented |
| `features/detection/config.py` | 100 | Per-tenant detection settings (``detection_settings``; absent = defaults). | db, features.detection.models | [lifecycle.md](../database/lifecycle.md), [detection.md](../functional/detection.md) | Tested + documented |
| `features/detection/engine.py` | 901 | Rule evaluation: one rule snapshot, one time window, one event source. | features.detection.models, features.events, features.events.enrich, features.events.fields, features.events.models, features.events.pipeline, features.events.store, features.events.vql.errors … | [detection.md](../functional/detection.md) | Tested + documented |
| `features/detection/fieldmap.py` | 207 | Sigma logsources and field names -> the events module's normalized fields. | features.events.fields | [detection.md](../functional/detection.md) | Documented |
| `features/detection/hooks.py` | 48 | Registrations of the detection module with other modules (``ModuleSpec.hooks``). | features.detection.alerts, features.detection.config, features.events | [detection.md](../functional/detection.md) | Documented |
| `features/detection/logic.py` | 461 | Detection logic trees: the compiled form of a Sigma detection. |  | [detection.md](../functional/detection.md) | Tested + documented |
| `features/detection/models.py` | 335 | Tables of the detection module (all tenant tables, RLS forced by init-db). | models.base | [er-diagrams.md](../database/er-diagrams.md), [detection.md](../functional/detection.md) | Tested + documented |
| `features/detection/regex_guard.py` | 138 | Refuse regular expressions that backtrack exponentially (audit B-M6). |  | - | Neither |
| `features/detection/rules.py` | 648 | Rules: validation, immutable versions, the engineering lifecycle, testing. | db, features.detection.config, features.detection.models, features.events | [detection.md](../functional/detection.md) | Tested + documented |
| `features/detection/runner.py` | 194 | From engine hits to stored hits, risk observations and alerts. | features.detection.engine, features.detection.models, features.events | [detection.md](../functional/detection.md) | Documented |
| `features/detection/scheduler.py` | 251 | The detection scheduler and the retention job (``ModuleSpec.jobs``). | db, features.detection.alerts, features.detection.config, features.detection.models, features.events.service, services | [lifecycle.md](../database/lifecycle.md), [detection.md](../functional/detection.md) | Tested + documented |
| `features/detection/schema.py` | 33 | Idempotent DDL of the detection module, applied by ``init-db``. |  | - | Neither |
| `features/detection/service.py` | 122 | Public functions of the detection module (cross-module contract). | data.attack, db, features.detection.models | [detection.md](../functional/detection.md), [threat-hunting.md](../functional/threat-hunting.md) | Tested + documented |
| `features/detection/sigma.py` | 627 | Sigma rule compiler (own implementation, written from the public Sigma specification; no pySigma code). | features.detection.logic | [detection.md](../functional/detection.md) | Tested + documented |
| `features/detection/starter.py` | 224 | Built-in starter rules (VEYRS content, written for the normalized events). | db, features.detection.models | [detection.md](../functional/detection.md) | Tested + documented |
| `features/detection/yamlsafe.py` | 561 | A small, safe YAML subset reader for Sigma rules (stdlib only). |  | [detection.md](../functional/detection.md) | Tested + documented |
| `features/dns_review/__init__.py` | 39 | DNS and connections review: names nobody should ask for, and strange addresses. | modules | [dns-review.md](../functional/dns-review.md) | Tested + documented |
| `features/dns_review/api.py` | 391 | DNS and connections review API (`/dns-review`). Mounted behind the module guard. | api.v1.updates, api.v1.uploads, features.detection, features.dns_review.models, features.events, i18n, security.deps, security.platform … | [dns-review.md](../functional/dns-review.md) | Documented |
| `features/dns_review/catalogue.py` | 157 | What the review knows about names and public DNS servers without asking anybody. |  | [dns-review.md](../functional/dns-review.md) | Tested + documented |
| `features/dns_review/engine.py` | 622 | The judgement itself: DNS questions and connections in, findings with reasons out. | features.dns_review.catalogue, i18n | [dns-review.md](../functional/dns-review.md) | Tested + documented |
| `features/dns_review/jobs.py` | 36 | Jobs of the DNS and connections review (run by `veyrs jobs run-due` while the module is on). | db, features.events.service | [dns-review.md](../functional/dns-review.md) | Tested + documented |
| `features/dns_review/lists.py` | 218 | Public address lists: which country an address is registered in, and Tor, VPN and hosting ranges. | db, features.dns_review.models, features.tip.http, i18n | [dns-review.md](../functional/dns-review.md) | Tested + documented |
| `features/dns_review/models.py` | 124 | Tables of the DNS and connections review. | models.base | [dns-review.md](../functional/dns-review.md) | Tested + documented |
| `features/dns_review/service.py` | 521 | Reading the events, storing what the review finds and handing it on. | db, features.cases, features.detection, features.dns_review.models, features.events, features.events.enrich, features.events.normalize, features.events.pipeline … | [dns-review.md](../functional/dns-review.md) | Tested + documented |
| `features/easm/__init__.py` | 41 | External attack surface management (EASM). | modules | [er-diagrams.md](../database/er-diagrams.md), [easm.md](../functional/easm.md) | Tested + documented |
| `features/easm/api.py` | 450 | EASM API (`/easm`). Mounted behind the module guard (404 while off). | features.easm.models, models, security.deps, services | [easm.md](../functional/easm.md) | Documented |
| `features/easm/hooks.py` | 32 | Registrations of the EASM module (imported once per process by modules.load_hooks). | features.easm.parser, services, services.importers | [easm.md](../functional/easm.md), [agent.md](../integrations/agent.md) | Documented |
| `features/easm/jobs.py` | 62 | Periodic jobs of the EASM module (run by `veyrs jobs run-due` while the module is on). | db, features.easm.models, models | [lifecycle.md](../database/lifecycle.md), [code-reference.md](../dev/code-reference.md), [easm.md](../functional/easm.md) | Tested + documented |
| `features/easm/models.py` | 248 | Tables of the EASM module. Every table is a tenant table (RLS forced by init-db). | models.base | [er-diagrams.md](../database/er-diagrams.md), [easm.md](../functional/easm.md) | Tested + documented |
| `features/easm/parser.py` | 55 | The `easm` importer: misconfiguration findings from an EASM run. | services.importers.base | [easm.md](../functional/easm.md) | Tested + documented |
| `features/easm/service.py` | 1356 | EASM logic: authorized scopes, planning, result intake, correlation, changes. | db, features.detection, features.easm.models, features.events, models, services, services.priority_factors | [audit.md](../dev/audit.md), [easm.md](../functional/easm.md) | Tested + documented |
| `features/events/__init__.py` | 41 | Security events: the event platform the SOC modules build on. | modules | [architecture.md](../dev/architecture.md), [security-events.md](../functional/security-events.md) | Tested + documented |
| `features/events/api.py` | 696 | Security events API (`/events`). Mounted behind the module guard (404 while off). | features.events.config, features.events.fields, features.events.models, features.events.parsers, features.events.pipeline, features.events.store, features.events.vql, i18n … | [data-flow.md](../dev/data-flow.md), [security-events.md](../functional/security-events.md) | Documented |
| `features/events/buffer.py` | 273 | Redis Streams buffer between the receivers (HTTP, syslog) and the ingest worker. | config, features.events.config | [HIGH_AVAILABILITY.md](../HIGH_AVAILABILITY.md), [deployment.md](../architecture/deployment.md), [README.md](../database/README.md), [architecture.md](../dev/architecture.md) +6 | Tested + documented |
| `features/events/config.py` | 87 | Installation-level settings of the security-events module (VEYRS_* env). | config | [ARCHITECTURE.md](../ARCHITECTURE.md), [architecture.md](../dev/architecture.md), [processes.md](../dev/processes.md), [security-events.md](../functional/security-events.md) | Tested + documented |
| `features/events/enrich.py` | 90 | Ingest-time enrichment of a normalized batch (one tenant, one session). | features.events.normalize, features.events.service, models.assets | [security-events.md](../functional/security-events.md) | Documented |
| `features/events/fields.py` | 198 | The normalized security-event field catalogue (ECS-aligned subset). |  | [security-events.md](../functional/security-events.md) | Tested + documented |
| `features/events/health.py` | 124 | Source health: events/min, parse error rate, drops, silence. | db, features.events.models, features.events.service | [lifecycle.md](../database/lifecycle.md), [security-events.md](../functional/security-events.md) | Tested + documented |
| `features/events/hooks.py` | 149 | Extension points other modules register into (detection, TIP, UEBA, XDR...). |  | [audit.md](../dev/audit.md), [code-reference.md](../dev/code-reference.md), [guide.md](../dev/guide.md), [security-events.md](../functional/security-events.md) | Tested + documented |
| `features/events/jobs.py` | 79 | Periodic jobs of the events module (ModuleSpec.jobs; run by `veyrs jobs run-due`). | db, features.events.config, features.events.models, features.events.service, features.events.store | [lifecycle.md](../database/lifecycle.md), [security-events.md](../functional/security-events.md) | Tested + documented |
| `features/events/maintenance.py` | 236 | Maintenance windows: the shared "this noise is planned" concept. | db, features.events.models | [change-management.md](../functional/change-management.md), [security-events.md](../functional/security-events.md) | Tested + documented |
| `features/events/models.py` | 254 | Tables of the security-events module. | models.base | [er-diagrams.md](../database/er-diagrams.md), [security-events.md](../functional/security-events.md) | Tested + documented |
| `features/events/normalize.py` | 344 | Parser output -> one storable row of `security_events`. | features.events.fields, features.events.models, features.events.parsers.base | [security-events.md](../functional/security-events.md) | Tested + documented |
| `features/events/parsers/__init__.py` | 218 | Parser registry: kind -> parser, per-record detection, syslog unwrapping. | features.events.parsers.base, features.events.parsers.cef, features.events.parsers.dns, features.events.parsers.fortinet, features.events.parsers.jsonmap, features.events.parsers.kv, features.events.parsers.suricata, features.events.parsers.syslog … | [security-events.md](../functional/security-events.md) | Tested + documented |
| `features/events/parsers/base.py` | 337 | The parser contract shared by every log-format parser. |  | - | Tested |
| `features/events/parsers/cef.py` | 341 | ArcSight Common Event Format (CEF), from the public CEF specification. | features.events.parsers.base | - | Tested |
| `features/events/parsers/dns.py` | 322 | DNS server logs: BIND, Unbound, dnsmasq / Pi-hole, Windows DNS Server, AdGuard Home. | features.events.parsers.base, features.events.parsers.syslog | [README.md](../functional/README.md), [dns-review.md](../functional/dns-review.md) | Documented |
| `features/events/parsers/fortinet.py` | 519 | Fortinet FortiWeb, FortiGate (FortiOS) and FortiADC key=value logs. | features.events.parsers.base, features.events.parsers.cef, features.events.parsers.dns, features.events.parsers.kv | [agent.md](../integrations/agent.md) | Tested + documented |
| `features/events/parsers/jsonmap.py` | 344 | Generic JSON with an optional per-source field map. | features.events.fields, features.events.parsers.base | - | Tested |
| `features/events/parsers/kv.py` | 87 | FortiOS-style ``key=value`` tokenizer (FortiGate, FortiWeb, FortiADC, ...). | features.events.parsers.base | - | Tested |
| `features/events/parsers/suricata.py` | 202 | Suricata EVE JSON (one JSON object per line, ``event_type`` selects the log). | features.events.parsers.base, features.events.parsers.cef | - | Neither |
| `features/events/parsers/syslog.py` | 296 | Syslog: RFC 5424 and RFC 3164 (BSD) lines. | features.events.parsers.base | - | Tested |
| `features/events/parsers/wazuh.py` | 148 | Wazuh alerts (``alerts.json`` layout, one JSON alert per line). | features.events.parsers.base, features.events.parsers.cef | - | Neither |
| `features/events/parsers/webhook.py` | 171 | Generic webhook JSON (alerts POSTed by monitoring / SaaS tools). | features.events.parsers.base, features.events.parsers.jsonmap | - | Neither |
| `features/events/parsers/windows.py` | 288 | Windows Event Log as JSON: Winlogbeat and NXLog ``im_msvistalog``. | features.events.parsers.base, features.events.parsers.dns | - | Neither |
| `features/events/parsers/zeek.py` | 178 | Zeek JSON logs (``LogAscii::use_json=T``): conn, http, dns, ssl, notice. | features.events.parsers.base | - | Neither |
| `features/events/partitions.py` | 57 | Day partitions of `security_events` (PostgreSQL backend). |  | [lifecycle.md](../database/lifecycle.md), [security-events.md](../functional/security-events.md) | Tested + documented |
| `features/events/pipeline.py` | 215 | parse -> normalize -> enrich -> dedupe -> store -> post-store hooks, for one tenant batch. | db, features.events.config, features.events.enrich, features.events.models, features.events.normalize, features.events.parsers, features.events.service, features.events.store | [audit.md](../dev/audit.md), [code-reference.md](../dev/code-reference.md), [data-flow.md](../dev/data-flow.md), [security-events.md](../functional/security-events.md) | Documented |
| `features/events/rba.py` | 334 | Risk-based alerting core: risk observations and the decaying entity risk. | db, features.events.models, features.events.service | [security-events.md](../functional/security-events.md) | Tested + documented |
| `features/events/schema.py` | 265 | Idempotent DDL for `security_events` (applied by `init-db`, see ModuleSpec.schema_steps). | cli | [overview.md](../architecture/overview.md), [database.md](../dev/database.md), [security-events.md](../functional/security-events.md) | Tested + documented |
| `features/events/service.py` | 375 | Security events: tenant settings, sources, trusted networks (the logic behind api.py). | db, features.events.config, features.events.models, features.events.parsers, features.events.parsers.jsonmap, models.tenancy | [security-events.md](../functional/security-events.md) | Tested + documented |
| `features/events/store/__init__.py` | 116 | Event storage backends behind one interface. | features.events.config, features.events.store.clickhouse, features.events.store.postgres | - | Tested |
| `features/events/store/clickhouse.py` | 203 | ClickHouse backend over the HTTP interface (httpx through the trust store). | features.events.fields, features.events.schema, services | [security-events.md](../functional/security-events.md) | Tested + documented |
| `features/events/store/postgres.py` | 167 | PostgreSQL backend: `security_events`, RANGE-partitioned by day. | db, features.events.fields | [security-events.md](../functional/security-events.md) | Tested + documented |
| `features/events/syslog_receiver.py` | 298 | `python -m veyrs ingest-syslog`: the syslog receiver (UDP + TCP, asyncio). | db, features.events.config, features.events.service, observability | [audit.md](../dev/audit.md), [data-flow.md](../dev/data-flow.md), [processes.md](../dev/processes.md), [security-events.md](../functional/security-events.md) | Tested + documented |
| `features/events/vql/__init__.py` | 18 | VQL - the VEYRS event query language (a pipe language inspired by, but not compatible with, SPL / KQL / ES\|QL). Referenc | features.events.vql.errors, features.events.vql.executor, features.events.vql.parser | - | Tested |
| `features/events/vql/ast.py` | 212 | VQL abstract syntax tree (plain dataclasses; the compiler walks them). |  | - | Tested |
| `features/events/vql/compiler.py` | 827 | VQL AST -> one parameterized SQL statement (per dialect). | features.events.fields, features.events.vql.dialects, features.events.vql.errors, features.events.vql.lookups, features.events.vql.parser, features.events.vql.timeparse | [security-events.md](../functional/security-events.md) | Documented |
| `features/events/vql/dialects.py` | 328 | SQL dialects for the VQL compiler: PostgreSQL and ClickHouse. |  | [security.md](../dev/security.md) | Documented |
| `features/events/vql/errors.py` | 16 | VQL errors carry the character position they refer to. |  | - | Neither |
| `features/events/vql/executor.py` | 233 | Run a VQL query for one tenant: parse, bound, compile, execute, shape. | features.events.config, features.events.service, features.events.store, features.events.vql.compiler, features.events.vql.dialects, features.events.vql.errors, features.events.vql.lookups, features.events.vql.parser … | [security-events.md](../functional/security-events.md) | Documented |
| `features/events/vql/lexer.py` | 108 | VQL tokenizer. | features.events.vql.errors | - | Tested |
| `features/events/vql/lookups.py` | 85 | VQL lookup tables (``\| lookup <table> on <field>``). | db, models.assets | - | Neither |
| `features/events/vql/parser.py` | 629 | VQL parser: tokens -> :class:`ast.Query`. | features.events.fields, features.events.vql.errors, features.events.vql.lexer | [security-events.md](../functional/security-events.md) | Documented |
| `features/events/vql/timeparse.py` | 74 | Time-range values: ``now``, relative (``-15m``, ``-24h``, ``-7d``, ``-2w``, ``-1mon``, optionally snapped: ``-1d@d`` = m | features.events.parsers.base, features.events.vql.errors | - | Tested |
| `features/events/worker.py` | 222 | `python -m veyrs ingest-worker`: drain the tenant streams into the event store. | db, features.events.config, features.events.models, features.events.pipeline, features.events.store, observability | [audit.md](../dev/audit.md), [data-flow.md](../dev/data-flow.md), [execution-flow.md](../dev/execution-flow.md), [overview.md](../dev/overview.md) +2 | Tested + documented |
| `features/grc/__init__.py` | 42 | Governance, Risk & Compliance: extends the built-in compliance section. | modules | [grc.md](../functional/grc.md) | Tested + documented |
| `features/grc/api.py` | 924 | GRC API (`/grc`). Mounted behind the module guard (404 `module_disabled` while off). | api.v1.updates, features.grc.catalog, features.grc.models, i18n, models, security.deps, services | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [dependencies.md](../architecture/dependencies.md), [overview.md](../architecture/overview.md), [audit.md](../dev/audit.md) +1 | Documented |
| `features/grc/assessments.py` | 284 | Assessments: scope, per-control results (with history), snapshots, SoA. | features.grc.catalog, features.grc.models, features.grc.service, models, services | [grc.md](../functional/grc.md) | Documented |
| `features/grc/catalog/__init__.py` | 63 | The GRC framework library: what the `grc` module adds to the compliance catalogue. | features.grc.catalog.cis, features.grc.catalog.iso, features.grc.catalog.regulatory, features.grc.catalog.swiss | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [overview.md](../executive/overview.md), [grc.md](../functional/grc.md) | Tested + documented |
| `features/grc/catalog/cis.py` | 227 | CIS Critical Security Controls v8 -- safeguard identifiers and IG levels only. |  | [grc.md](../functional/grc.md) | Documented |
| `features/grc/catalog/iso.py` | 181 | ISO/IEC 27001:2022 Annex A and ISO/IEC 27002:2022 -- identifiers only. |  | [grc.md](../functional/grc.md) | Documented |
| `features/grc/catalog/mapping.py` | 359 | Cross-framework control mapping, curated by VEYRS. |  | [grc.md](../functional/grc.md) | Tested + documented |
| `features/grc/catalog/regulatory.py` | 342 | PCI DSS 4.0.1, DORA, NIS2 and GDPR catalogues. |  | [grc.md](../functional/grc.md) | Documented |
| `features/grc/catalog/swiss.py` | 487 | Swiss federal catalogues: ISA (ISG), CSO (CSV), Si001 and the FADP/DPO security rules. |  | [failed-tests.md](../dev/failed-tests.md), [grc.md](../functional/grc.md) | Documented |
| `features/grc/evidence.py` | 465 | Automatic evidence collectors: measurements from data VEYRS actually holds. | features.cases, features.events.models, features.grc.catalog, features.grc.models, models, models.audit, models.risk_register, services … | [ARCHITECTURE.md](../ARCHITECTURE.md), [failed-tests.md](../dev/failed-tests.md), [grc.md](../functional/grc.md) | Tested + documented |
| `features/grc/governance.py` | 355 | Policies, risk treatment plans and control exceptions. | features.grc.models, features.grc.service, models.engagement, models.risk_register | [grc.md](../functional/grc.md) | Documented |
| `features/grc/jobs.py` | 55 | Periodic jobs of the GRC module (run by `veyrs jobs run-due` while grc is on). | db, models.tenancy | - | Tested |
| `features/grc/models.py` | 209 | Tables of the GRC module. All tenant-owned (RLS through TenantMixin). | models.base | [er-diagrams.md](../database/er-diagrams.md) | Documented |
| `features/grc/package.py` | 177 | Audit preparation package: control -> evidence -> findings, as one bundle. | config, features.grc.models, features.grc.service, models, services | [grc.md](../functional/grc.md) | Documented |
| `features/grc/service.py` | 534 | GRC service: the framework library, evidence, control links and posture. | db, features.grc.catalog, features.grc.evidence, models, models.web_tls, services | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [grc.md](../functional/grc.md) | Tested + documented |
| `features/hunting/__init__.py` | 30 | Threat hunting workspace. | modules | [er-diagrams.md](../database/er-diagrams.md), [threat-hunting.md](../functional/threat-hunting.md) | Tested + documented |
| `features/hunting/api.py` | 512 | Threat hunting API (`/hunting`). Mounted behind the module guard (404 while off). | features.hunting.attack, features.hunting.models, security.deps, services | [threat-hunting.md](../functional/threat-hunting.md) | Tested + documented |
| `features/hunting/attack.py` | 31 | ATT&CK tactics and techniques for hunting, read from the shared catalogue. | data | [threat-hunting.md](../functional/threat-hunting.md) | Tested + documented |
| `features/hunting/models.py` | 141 | Tables of the threat-hunting module (tenant tables, RLS forced by init-db). | models.base | [er-diagrams.md](../database/er-diagrams.md), [threat-hunting.md](../functional/threat-hunting.md) | Tested + documented |
| `features/hunting/service.py` | 633 | Threat hunting: hunts, queries, evidence, pivots, saved queries, templates, coverage. | db, features.cases, features.detection, features.events.store, features.events.vql, features.hunting.models, features.tip | [threat-hunting.md](../functional/threat-hunting.md) | Documented |
| `features/hunting/templates.py` | 171 | The built-in starter set of hunting templates, one or more per ATT&CK tactic. |  | [threat-hunting.md](../functional/threat-hunting.md) | Tested + documented |
| `features/identity/__init__.py` | 34 | Identity exposure: read-only directory posture (AD, generic LDAP, Entra ID). | modules | [identity-exposure.md](../functional/identity-exposure.md) | Tested + documented |
| `features/identity/analysis.py` | 482 | Privilege, detections and exposure scores from a Snapshot (pure, no database). | features.identity.snapshot | [audit.md](../dev/audit.md), [identity-exposure.md](../functional/identity-exposure.md) | Tested + documented |
| `features/identity/api.py` | 303 | Identity exposure API (`/identity`). Mounted behind the module guard (404 while off). | features.identity.models, security.deps, services | [identity-exposure.md](../functional/identity-exposure.md) | Documented |
| `features/identity/attributes.py` | 268 | Directory vocabulary: attribute allow/deny lists, userAccountControl bits, time formats. |  | [identity-exposure.md](../functional/identity-exposure.md) | Tested + documented |
| `features/identity/graph_collector.py` | 278 | Entra ID collector: Microsoft Graph v1.0 with client credentials, GET only. | features.identity.snapshot, services | [identity-exposure.md](../functional/identity-exposure.md) | Tested + documented |
| `features/identity/jobs.py` | 34 | Periodic job of the identity module (ModuleSpec.jobs; run by `veyrs jobs run-due`). | db | [identity-exposure.md](../functional/identity-exposure.md) | Tested + documented |
| `features/identity/ldap_collector.py` | 302 | Active Directory / generic LDAP collector (ldap3, read-only, paged, bounded). | features.identity.snapshot, services | [identity-exposure.md](../functional/identity-exposure.md) | Tested + documented |
| `features/identity/models.py` | 167 | Tables of the identity-exposure module. All are tenant tables (RLS FORCEd by init-db). | models.base | [er-diagrams.md](../database/er-diagrams.md), [identity-exposure.md](../functional/identity-exposure.md) | Tested + documented |
| `features/identity/service.py` | 491 | Identity exposure service: configuration, collection, persistence and the public API. | db, features.identity.models, features.identity.snapshot, models, security, services | [failed-tests.md](../dev/failed-tests.md), [identity-exposure.md](../functional/identity-exposure.md) | Tested + documented |
| `features/identity/snapshot.py` | 65 | The normalized result of one directory collection (pure data, no database). |  | - | Tested |
| `features/intel_plus/__init__.py` | 40 | Intelligence+ : more sources, intel history, exploitability timelines, the extended finding lifecycle and explainable pr | modules | [intel-plus.md](../functional/intel-plus.md) | Tested + documented |
| `features/intel_plus/api.py` | 234 | Intelligence+ API. Mounted behind the module guard (404 `module_disabled` while off). | models, security, security.deps, services | [intel-plus.md](../functional/intel-plus.md), [threat-intel.md](../integrations/threat-intel.md) | Documented |
| `features/intel_plus/cli.py` | 77 | `veyrs intel-sources list\|due\|sync\|recompute` (import-light: argparse only). | db | [c4.md](../architecture/c4.md), [overview.md](../architecture/overview.md), [guide.md](../dev/guide.md), [intel-plus.md](../functional/intel-plus.md) | Tested + documented |
| `features/intel_plus/hooks.py` | 19 | Registrations of intel_plus with the core (imported once per process). | services | [intel-plus.md](../functional/intel-plus.md) | Tested + documented |
| `features/intel_plus/http.py` | 159 | Outbound HTTP for the intel_plus sources: trust store, net guard, retries. | config, services | [intel-plus.md](../functional/intel-plus.md), [risk-register.md](../security/risk-register.md) | Tested + documented |
| `features/intel_plus/jobs.py` | 24 | Module jobs (run by `veyrs jobs run-due` only while intel_plus is on). | db | [intel-plus.md](../functional/intel-plus.md) | Documented |
| `features/intel_plus/models.py` | 128 | Global intelligence collected by the intel_plus sources. | models.base | [er-diagrams.md](../database/er-diagrams.md) | Tested + documented |
| `features/intel_plus/parsers.py` | 533 | Pure parsers: one documented public format in, normalized dicts out. | services | [intel-plus.md](../functional/intel-plus.md) | Tested + documented |
| `features/intel_plus/priority.py` | 33 | Live priority breakdown of one finding (read-only; nothing is written). | engines, models, services | [intel-plus.md](../functional/intel-plus.md) | Documented |
| `features/intel_plus/providers.py` | 114 | Priority-factor providers registered by intel_plus (services.priority_factors). | models, services.priority_factors | [intel-plus.md](../functional/intel-plus.md) | Tested + documented |
| `features/intel_plus/service.py` | 578 | Public functions of the intel_plus module (other modules call these). | features.intel_plus.models, features.intel_plus.parsers, features.tip, models, models.vulnerability, services | [lifecycle.md](../database/lifecycle.md), [intel-plus.md](../functional/intel-plus.md), [sbom.md](../functional/sbom.md) | Tested + documented |
| `features/intel_plus/sources.py` | 765 | The intel_plus sources: registry, configuration, scheduling, runs, health. | config, db, features.intel_plus.models, models, models.web_tls, security, services | [ARCHITECTURE.md](../ARCHITECTURE.md), [THREAT_MODEL.md](../THREAT_MODEL.md), [data-flow.md](../dev/data-flow.md), [overview.md](../executive/overview.md) +4 | Tested + documented |
| `features/intel_plus/store.py` | 222 | Writes of the intel_plus sources: idempotent upserts + the CVE history. | features.intel_plus.models | [intel-plus.md](../functional/intel-plus.md) | Tested + documented |
| `features/ip_blocking/__init__.py` | 32 | IP blocking: see, block and unblock addresses and sites on FortiGate, OPNsense and Cloudflare, and the WAF rules of a Cl | modules | [ip-blocking.md](../functional/ip-blocking.md) | Tested + documented |
| `features/ip_blocking/api.py` | 536 | IP blocking API (`/ip-blocking`). Mounted behind the module guard. | features.ip_blocking.models, models, models.audit, security, security.deps, services | [ip-blocking.md](../functional/ip-blocking.md) | Documented |
| `features/ip_blocking/models.py` | 103 | Tables of the IP blocking module. Every one is a tenant table (RLS). | models.base | [ip-blocking.md](../functional/ip-blocking.md) | Tested + documented |
| `features/ip_blocking/places.py` | 596 | The devices that enforce a block. Ported from SATOM's IP blocking. | services | [ip-blocking.md](../functional/ip-blocking.md) | Tested + documented |
| `features/ip_blocking/service.py` | 645 | IP blocking: the rules of a block, and the job that carries it out. | config, db, features.ip_blocking.models, features.ip_blocking.places, models, security, services | [ip-blocking.md](../functional/ip-blocking.md) | Tested + documented |
| `features/remediation_plus/__init__.py` | 29 | Remediation intelligence: what fixes a vulnerability, how, how long, and how to prove it. | modules | [remediation-intelligence.md](../functional/remediation-intelligence.md) | Tested + documented |
| `features/remediation_plus/api.py` | 357 | Remediation intelligence API (`/remediation`). Mounted behind the module guard. | features.remediation_plus.models, i18n, models, security.deps, services | [remediation-intelligence.md](../functional/remediation-intelligence.md) | Documented |
| `features/remediation_plus/models.py` | 115 | Remediation intelligence tables (tenant tables, RLS forced by init-db). | models.base | [er-diagrams.md](../database/er-diagrams.md), [remediation-intelligence.md](../functional/remediation-intelligence.md) | Tested + documented |
| `features/remediation_plus/service.py` | 559 | Remediation intelligence: what fixes a vulnerability, how, and how to prove it. | db, features.intel_plus, features.remediation_plus.models, models, services, services.ai, services.ai.providers | [audit.md](../dev/audit.md), [remediation-intelligence.md](../functional/remediation-intelligence.md) | Tested + documented |
| `features/remediation_plus/templates.py` | 465 | Deterministic remediation procedure and script templates, per platform. |  | [remediation-intelligence.md](../functional/remediation-intelligence.md) | Tested + documented |
| `features/sbom/__init__.py` | 33 | Software bills of materials: import, dependency graph, history, matching. | modules | [sbom.md](../functional/sbom.md) | Tested + documented |
| `features/sbom/api.py` | 463 | SBOM API (`/sbom`). Mounted behind the module guard (404 while off). | api.v1.uploads, features.sbom.licenses, features.sbom.models, features.sbom.parsers, models, security.deps, services | [audit.md](../dev/audit.md), [sbom.md](../functional/sbom.md) | Documented |
| `features/sbom/jobs.py` | 43 | Periodic job of the SBOM module (run by `veyrs jobs run-due` while the module is on). | db, features.sbom.models, features.sbom.service, models | [sbom.md](../functional/sbom.md) | Tested + documented |
| `features/sbom/licenses.py` | 167 | License risk classes from SPDX license expressions. |  | [sbom.md](../functional/sbom.md) | Tested + documented |
| `features/sbom/models.py` | 204 | Tables of the SBOM module. | models.base | [er-diagrams.md](../database/er-diagrams.md), [sbom.md](../functional/sbom.md) | Tested + documented |
| `features/sbom/osv.py` | 377 | OSV advisories: the local store, the intel seam, range evaluation, online fill. | engines, features.intel_plus, features.sbom.models, features.sbom.purl, services, services.versions | [sbom.md](../functional/sbom.md) | Tested + documented |
| `features/sbom/parsers.py` | 552 | SBOM document readers, written from the published specifications only. | features.sbom.licenses, services | [sbom.md](../functional/sbom.md) | Tested + documented |
| `features/sbom/purl.py` | 107 | Package URLs (https://github.com/package-url/purl-spec), parsed from the spec. |  | [sbom.md](../functional/sbom.md) | Tested + documented |
| `features/sbom/registry.py` | 73 | Public-registry presence check for dependency-confusion indicators. | services | [sbom.md](../functional/sbom.md) | Tested + documented |
| `features/sbom/service.py` | 650 | SBOM import, graph, matching, findings, diff and export. | config, features.sbom.models, features.sbom.parsers, models, models.intelligence, services.correlation, services.importers.base, services.versions | [sbom.md](../functional/sbom.md) | Tested + documented |
| `features/secrets_exposure/__init__.py` | 36 | Secrets exposure: leaked credentials found in code, archives and scanner reports. | modules | [secrets-exposure.md](../functional/secrets-exposure.md) | Tested + documented |
| `features/secrets_exposure/api.py` | 418 | Secrets exposure API (`/secrets-exposure`). Mounted behind the module guard. | api.v1.uploads, db, features.secrets_exposure.models, features.secrets_exposure.scanner, models, security, security.deps, services | [failed-tests.md](../dev/failed-tests.md), [secrets-exposure.md](../functional/secrets-exposure.md) | Documented |
| `features/secrets_exposure/fetch.py` | 162 | Reading a configured repository: HTTP archive download or a shallow git clone. | features.secrets_exposure.scanner, services | [overview.md](../architecture/overview.md), [outbound-proxy.md](../functional/outbound-proxy.md), [secrets-exposure.md](../functional/secrets-exposure.md) | Tested + documented |
| `features/secrets_exposure/guidance.py` | 130 | Remediation guidance per secret type: rotate, revoke, purge history. |  | [secrets-exposure.md](../functional/secrets-exposure.md) | Tested + documented |
| `features/secrets_exposure/jobs.py` | 104 | Periodic jobs of the secrets-exposure module (run by `veyrs jobs run-due`). | db, features.secrets_exposure.models, features.secrets_exposure.scanner, models, security | [secrets-exposure.md](../functional/secrets-exposure.md) | Tested + documented |
| `features/secrets_exposure/models.py` | 145 | Tables of the secrets-exposure module. Every one is a tenant table (RLS). | models.base | [er-diagrams.md](../database/er-diagrams.md), [secrets-exposure.md](../functional/secrets-exposure.md) | Tested + documented |
| `features/secrets_exposure/rules.py` | 188 | The built-in secret detection rules and the text matcher. | services | [secrets-exposure.md](../functional/secrets-exposure.md) | Tested + documented |
| `features/secrets_exposure/scanner.py` | 230 | The native scanner: files, archives and directory trees, bounded. | features.secrets_exposure.rules | [secrets-exposure.md](../functional/secrets-exposure.md) | Tested + documented |
| `features/secrets_exposure/service.py` | 535 | Secrets exposure: recording masked sightings, unifying sources, reading back. | db, features.secrets_exposure.models, features.secrets_exposure.scanner, models, services, services.importers.base | [data-flow.md](../dev/data-flow.md), [secrets-exposure.md](../functional/secrets-exposure.md) | Documented |
| `features/sentinel/__init__.py` | 46 | Sentinel: WAF correlation, deterministic scoring and a separated responder. | modules | [sentinel.md](../functional/sentinel.md) | Tested + documented |
| `features/sentinel/actions.py` | 485 | The closed action catalog and the 13 controls that gate it (SATOM port). | features.events, features.sentinel.models | [THREAT_MODEL.md](../THREAT_MODEL.md), [sentinel.md](../functional/sentinel.md), [sentinel-isolation.md](../security/sentinel-isolation.md) | Tested + documented |
| `features/sentinel/ai.py` | 145 | The slow path: an optional AI explanation of a FINISHED incident (SATOM port). | features.sentinel.models, services.ai.gateway | - | Tested |
| `features/sentinel/api.py` | 942 | Sentinel API (``/sentinel``). Mounted behind the module guard (404 while off). | db, features.sentinel.correlate, features.sentinel.models, i18n, models, models.assets, models.audit, security … | [api.md](../dev/api.md), [architecture.md](../dev/architecture.md), [audit.md](../dev/audit.md), [failed-tests.md](../dev/failed-tests.md) +2 | Documented |
| `features/sentinel/baseline.py` | 158 | Behavioural baselines - median + MAD per series, per hour of week (SATOM port). | db, features.sentinel.models | - | Tested |
| `features/sentinel/config.py` | 285 | Sentinel settings - every operator-tunable knob, in one catalog (ported from SATOM). | db, features.sentinel.models, services | - | Tested |
| `features/sentinel/correlate.py` | 304 | The correlation engine - a trigger becomes a multi-layer picture (SATOM port). | features.sentinel.models, features.sentinel.normalize | [sentinel.md](../functional/sentinel.md) | Tested + documented |
| `features/sentinel/credentials.py` | 140 | Device WRITE credentials - outside the database, unreadable by the API. |  | [sentinel-isolation.md](../security/sentinel-isolation.md) | Tested + documented |
| `features/sentinel/feed.py` | 102 | The FortiGate external block list - a list VEYRS publishes, never a write it performs. | features.sentinel.models | [missing-tests.md](../dev/missing-tests.md), [security.md](../dev/security.md), [sentinel.md](../functional/sentinel.md) | Documented |
| `features/sentinel/fortiweb.py` | 354 | FortiWeb REST transports - the only code in VEYRS that writes to a WAF. | features.sentinel.config, services | [sentinel.md](../functional/sentinel.md) | Tested + documented |
| `features/sentinel/hooks.py` | 18 | Registrations with other modules (imported once per process by modules.load_hooks). | features.sentinel.service, services | - | Neither |
| `features/sentinel/incident.py` | 526 | Incident lifecycle - open, absorb, evidence, timeline, close (SATOM port). | features.events, features.sentinel.models, features.sentinel.normalize, features.soar, models.assets | [sentinel.md](../functional/sentinel.md) | Tested + documented |
| `features/sentinel/jobs.py` | 58 | Job bodies of the Sentinel module (``veyrs jobs run-due``; module on only). | db, features.sentinel.models | [lifecycle.md](../database/lifecycle.md), [missing-tests.md](../dev/missing-tests.md), [sentinel.md](../functional/sentinel.md) | Documented |
| `features/sentinel/metrics.py` | 118 | Read-only client of the tenant's VictoriaMetrics / Prometheus endpoint. | features.sentinel.config, security, services | - | Tested |
| `features/sentinel/models.py` | 417 | Tables of the Sentinel module (ported from SATOM Sentinel). | models.base | [er-diagrams.md](../database/er-diagrams.md), [sentinel.md](../functional/sentinel.md) | Tested + documented |
| `features/sentinel/modes.py` | 176 | Operating modes - named presets over the knobs that already exist (SATOM port). | features.sentinel.models | [sentinel.md](../functional/sentinel.md) | Tested + documented |
| `features/sentinel/normalize.py` | 211 | security_events row -> :class:`WafEvent`. One shape, whatever the WAF product. |  | - | Neither |
| `features/sentinel/peer.py` | 222 | SATOM coexistence: while VEYRS and SATOM share appliances, ONE responder acts. | db, features.sentinel.actions, features.sentinel.models, security, services | [sentinel.md](../functional/sentinel.md) | Tested + documented |
| `features/sentinel/pipeline.py` | 260 | The fast path, end to end - one sweep per tenant (SATOM port). | db, features.events, features.events.service, features.sentinel.models | [sentinel.md](../functional/sentinel.md) | Tested + documented |
| `features/sentinel/responder.py` | 523 | The response runner - the only component that changes an appliance (SATOM port). | config, db, features.detection, features.sentinel.incident, features.sentinel.models, features.sentinel.pipeline, features.sentinel.service, models … | [processes.md](../dev/processes.md), [sentinel.md](../functional/sentinel.md), [sentinel-isolation.md](../security/sentinel-isolation.md) | Tested + documented |
| `features/sentinel/scoring.py` | 219 | Deterministic risk scoring - the number a model may never touch (SATOM port). |  | [sentinel.md](../functional/sentinel.md) | Tested + documented |
| `features/sentinel/service.py` | 339 | Sentinel public API for other modules, and the proposal / approval workflow. | db, features.sentinel.incident, features.sentinel.models, models, security.deps, services, services.priority_factors | [cloud-security.md](../functional/cloud-security.md) | Tested + documented |
| `features/sentinel/sources.py` | 164 | Everything Sentinel reads from the events platform, through VQL only. | db, features.events | - | Neither |
| `features/sentinel/vuln.py` | 108 | CVE context from VEYRS itself - the native advantage over SATOM's mirror. | models.assets, models.intelligence, models.vulnerability | - | Neither |
| `features/soar/__init__.py` | 40 | SOAR: security orchestration with versioned playbooks (XSOAR-inspired, written for VEYRS). | modules | [soar.md](../functional/soar.md) | Tested + documented |
| `features/soar/api.py` | 659 | SOAR API (`/soar`). Mounted behind the module guard (404 while off). | api.v1.uploads, db, features.soar.models, features.soar.steps, i18n, models, security.deps, security.secrets … | [THREAT_MODEL.md](../THREAT_MODEL.md), [security.md](../dev/security.md), [soar.md](../functional/soar.md) | Documented |
| `features/soar/cron.py` | 142 | Five-field cron expressions for scheduled playbook triggers (no dependency). |  | [soar.md](../functional/soar.md) | Tested + documented |
| `features/soar/dag.py` | 386 | Playbook definitions: shape, DAG validation, class enforcement, digest, diff. | features.soar.steps | [soar.md](../functional/soar.md) | Tested + documented |
| `features/soar/engine.py` | 736 | The playbook executor: durable, one step at a time, refusing what it must. | db, features.soar.models, features.soar.steps, models, models.audit, services | [soar.md](../functional/soar.md) | Tested + documented |
| `features/soar/expr.py` | 788 | The playbook expression language: small, total, and unable to reach Python. |  | [soar.md](../functional/soar.md) | Tested + documented |
| `features/soar/hooks.py` | 65 | SOAR registrations with the rest of VEYRS (imported once per process by modules.load_hooks). | models, services | [soar.md](../functional/soar.md) | Tested + documented |
| `features/soar/jobs.py` | 61 | SOAR jobs (ModuleSpec.jobs; `veyrs jobs run-due`, every 60 s). | db, features.soar.engine, features.soar.models | [lifecycle.md](../database/lifecycle.md), [code-reference.md](../dev/code-reference.md), [missing-tests.md](../dev/missing-tests.md), [soar.md](../functional/soar.md) | Documented |
| `features/soar/models.py` | 266 | SOAR tables. Every one is a tenant table (TenantMixin, RLS forced by init-db). | models.base | [er-diagrams.md](../database/er-diagrams.md), [soar.md](../functional/soar.md) | Tested + documented |
| `features/soar/schema.py` | 22 | Idempotent DDL of the SOAR module (applied by `init-db`, ModuleSpec.schema_steps). |  | [soar.md](../functional/soar.md) | Documented |
| `features/soar/service.py` | 414 | SOAR service layer and the public contract other modules call. | db, features.soar.engine, features.soar.models, features.soar.starters, features.soar.steps | [soar.md](../functional/soar.md) | Tested + documented |
| `features/soar/starters.py` | 202 | Starter playbooks shipped with VEYRS (written for VEYRS; seeded disabled). |  | [soar.md](../functional/soar.md) | Tested + documented |
| `features/soar/steps.py` | 1269 | Playbook step types: what each one may do, declared next to what it does. | features.events, features.soar.models, models, services | [missing-tests.md](../dev/missing-tests.md), [soar.md](../functional/soar.md) | Tested + documented |
| `features/soar/worker.py` | 49 | `veyrs soar-worker`: the playbook executor loop (veyrs-soar-worker.service). | observability | [audit.md](../dev/audit.md), [processes.md](../dev/processes.md), [soar.md](../functional/soar.md) | Documented |
| `features/tip/__init__.py` | 43 | Threat intelligence platform: indicators, STIX objects, feeds, sightings. | modules | [threat-intelligence-platform.md](../functional/threat-intelligence-platform.md), [threat-intel.md](../integrations/threat-intel.md) | Tested + documented |
| `features/tip/api.py` | 713 | Threat intelligence platform API (`/tip`). Mounted behind the module guard (404 while off). | api.v1.uploads, features.tip.http, features.tip.models, features.tip.settings, models, security.deps, services | [audit.md](../dev/audit.md), [threat-intelligence-platform.md](../functional/threat-intelligence-platform.md) | Tested + documented |
| `features/tip/csvfeed.py` | 135 | CSV and plain-list feeds (abuse.ch-style block lists, vendor CSV exports). |  | [threat-intelligence-platform.md](../functional/threat-intelligence-platform.md) | Tested + documented |
| `features/tip/feeds.py` | 325 | Feed configuration and synchronisation (TAXII 2.1, MISP, CSV, plain list, STIX URL). | db, features.tip.http, features.tip.models, security | [threat-intelligence-platform.md](../functional/threat-intelligence-platform.md) | Tested + documented |
| `features/tip/hooks.py` | 162 | TIP registrations with other modules (imported once per process by `modules.load_hooks`). | db, features.events, features.events.vql, features.tip.models, features.tip.settings, services | [threat-intelligence-platform.md](../functional/threat-intelligence-platform.md) | Tested + documented |
| `features/tip/http.py` | 114 | Outbound HTTP for TIP feeds: net_guard on every URL, trust_store for TLS. | services | [threat-intelligence-platform.md](../functional/threat-intelligence-platform.md), [risk-register.md](../security/risk-register.md) | Documented |
| `features/tip/jobs.py` | 92 | TIP periodic jobs (ModuleSpec.jobs; run by `veyrs jobs run-due` while the module is on). | db, features.tip.models, features.tip.settings, models.tenancy | [lifecycle.md](../database/lifecycle.md), [threat-intelligence-platform.md](../functional/threat-intelligence-platform.md) | Tested + documented |
| `features/tip/matcher.py` | 267 | The events indicator matcher: an in-memory index per tenant, kept by deltas. | db, features.events.hooks, features.tip.models, features.tip.settings | [threat-intelligence-platform.md](../functional/threat-intelligence-platform.md) | Tested + documented |
| `features/tip/misp.py` | 200 | MISP connector: ``events/restSearch`` (or ``attributes/restSearch``), JSON format. | features.tip.http | [threat-intelligence-platform.md](../functional/threat-intelligence-platform.md) | Tested + documented |
| `features/tip/models.py` | 245 | Tables of the threat intelligence platform (all tenant tables, RLS forced by init-db). | models.base | [er-diagrams.md](../database/er-diagrams.md), [threat-intelligence-platform.md](../functional/threat-intelligence-platform.md) | Tested + documented |
| `features/tip/normalize.py` | 269 | Indicator types, value normalization, type detection and STIX patterns. |  | [threat-intelligence-platform.md](../functional/threat-intelligence-platform.md) | Tested + documented |
| `features/tip/service.py` | 996 | Threat intelligence platform: the logic behind the API, the feeds and the seams. | db, features.detection, features.events, features.tip.models, features.tip.settings, models, services.priority_factors | [threat-intelligence-platform.md](../functional/threat-intelligence-platform.md) | Tested + documented |
| `features/tip/settings.py` | 162 | Per-tenant TIP settings (one `tip_settings` row; absent keys take the defaults). | db, features.tip.models, features.tip.normalize | [lifecycle.md](../database/lifecycle.md), [threat-intelligence-platform.md](../functional/threat-intelligence-platform.md) | Documented |
| `features/tip/stix.py` | 455 | STIX 2.1 bundles: validation, import (mapping onto the TIP tables) and export. | db, features.tip.models | [threat-intelligence-platform.md](../functional/threat-intelligence-platform.md) | Tested + documented |
| `features/tip/taxii.py` | 115 | TAXII 2.1 client (OASIS TAXII 2.1, sections 4 and 5), written from the specification. | features.tip.http | [threat-intelligence-platform.md](../functional/threat-intelligence-platform.md) | Documented |
| `features/ueba/__init__.py` | 40 | User and entity behaviour analytics (UEBA). | modules | [er-diagrams.md](../database/er-diagrams.md), [ueba.md](../functional/ueba.md) | Tested + documented |
| `features/ueba/api.py` | 285 | UEBA API (`/ueba`). Mounted behind the module guard (404 while off). | db, features.ueba.models, security.deps, services | [audit.md](../dev/audit.md), [ueba.md](../functional/ueba.md) | Tested + documented |
| `features/ueba/jobs.py` | 64 | UEBA jobs (ModuleSpec.jobs; run by `veyrs jobs run-due` while the module is on). | db, models.tenancy | [ueba.md](../functional/ueba.md) | Tested + documented |
| `features/ueba/models.py` | 129 | Tables of the UEBA module (tenant tables, RLS forced by init-db). | models.base | [er-diagrams.md](../database/er-diagrams.md), [ueba.md](../functional/ueba.md) | Tested + documented |
| `features/ueba/service.py` | 852 | UEBA: feature collection from the event store, baselines, detectors, risk, suppression. | db, features.bizservices, features.detection, features.events, features.events.vql, features.tip, features.ueba.models, models | [lifecycle.md](../database/lifecycle.md), [ueba.md](../functional/ueba.md) | Tested + documented |
| `features/ueba/stats.py` | 126 | Robust statistics for UEBA baselines (pure functions, no database). |  | [ueba.md](../functional/ueba.md) | Tested + documented |
| `features/xdr/__init__.py` | 50 | XDR: cross-domain detection and correlation on top of the events platform. | modules | [architecture.md](../dev/architecture.md), [xdr.md](../functional/xdr.md) | Tested + documented |
| `features/xdr/api.py` | 312 | XDR API (`/xdr`). Mounted behind the module guard (404 while off). | features.xdr.models, security.deps, services | [xdr.md](../functional/xdr.md) | Documented |
| `features/xdr/connectors.py` | 430 | Vendor pull connectors: Microsoft Defender XDR, CrowdStrike Falcon, Wazuh indexer. | features.events.pipeline, features.xdr.models, security, services | [xdr.md](../functional/xdr.md), [risk-register.md](../security/risk-register.md) | Documented |
| `features/xdr/correlate.py` | 348 | Cross-domain correlation over XDR signals. | db, features.detection, features.events, features.xdr.models, models | [xdr.md](../functional/xdr.md) | Tested + documented |
| `features/xdr/hooks.py` | 41 | Registrations with the events module (imported once per process by load_hooks). | db, features.events, features.xdr.models | [xdr.md](../functional/xdr.md) | Documented |
| `features/xdr/jobs.py` | 68 | Periodic jobs of the XDR module (run only while xdr is on). | db, features.xdr.models, models.tenancy | [xdr.md](../functional/xdr.md) | Documented |
| `features/xdr/models.py` | 133 | Tables of the XDR module (tenant-owned, RLS through TenantMixin). | models.base | [er-diagrams.md](../database/er-diagrams.md), [xdr.md](../functional/xdr.md) | Tested + documented |
| `features/xdr/service.py` | 157 | XDR service: chains, detections, unified timelines, settings, connectors. | features.events, features.xdr.models, models.tenancy | [lifecycle.md](../database/lifecycle.md), [missing-tests.md](../dev/missing-tests.md), [xdr.md](../functional/xdr.md) | Tested + documented |
| `features/xdr/signals.py` | 283 | Signal extraction: which stored events matter for cross-domain correlation. |  | [xdr.md](../functional/xdr.md) | Tested + documented |
| `i18n.py` | 203 | Server-side translation of user-facing text: ``gettext(source, locale, **vars)``. | models.tenancy | [overview.md](../architecture/overview.md), [architecture.md](../dev/architecture.md), [code-reference.md](../dev/code-reference.md), [guide.md](../dev/guide.md) +8 | Tested + documented |
| `i18n_catalogs.py` | 145 | The code-defined vocabularies the API serves for display, per catalog. | features.dashboards, features.events, features.remediation_plus, features.sentinel, features.soar, services | [dependencies.md](../architecture/dependencies.md), [overview.md](../architecture/overview.md), [i18n.md](../functional/i18n.md), [coverage-matrix.md](../testing/coverage-matrix.md) | Tested + documented |
| `intel/__init__.py` | 11 | Outbound collection for VEYRS's intelligence feeds. |  | - | Tested |
| `intel/feeds.py` | 643 | Fetch NVD 2.0, EPSS and CISA KEV, hand them to the ingest layer, correlate. | config, db, services | [INTEGRATIONS.md](../INTEGRATIONS.md), [c4.md](../architecture/c4.md), [data-flows.md](../architecture/data-flows.md), [dependencies.md](../architecture/dependencies.md) +17 | Tested + documented |
| `main.py` | 249 | VEYRS ASGI application. | api.v1, config, db, observability, security.ratelimit, security.secrets, security.tenant_guard, services.background_jobs … | [API.md](../API.md), [ARCHITECTURE.md](../ARCHITECTURE.md), [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [README.md](../README.md) +39 | Tested + documented |
| `models/__init__.py` | 155 | SQLAlchemy models. Importing this package registers every table on Base.metadata. | models.advisory, models.agent, models.ai, models.appsec, models.assets, models.audit, models.background_jobs, models.base … | [DATABASE.md](../DATABASE.md), [README.md](../database/README.md), [execution-flow.md](../dev/execution-flow.md) | Tested + documented |
| `models/advisory.py` | 68 | Vendor advisories entered by hand or pasted from an e-mail (0.63.0). | models.base | [er-diagrams.md](../database/er-diagrams.md) | Documented |
| `models/agent.py` | 344 | Execution agents: remote workers that RUN scanners (spec section 33). | models.base | [data-flows.md](../architecture/data-flows.md), [er-diagrams.md](../database/er-diagrams.md), [processes.md](../dev/processes.md), [agents.md](../functional/agents.md) +1 | Tested + documented |
| `models/ai.py` | 226 | AI gateway configuration and conversation state (spec sections 19 and 20). | models.assets, models.base | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [AI_SECURITY.md](../AI_SECURITY.md), [ARCHITECTURE.md](../ARCHITECTURE.md), [DEVELOPMENT.md](../DEVELOPMENT.md) +8 | Tested + documented |
| `models/appsec.py` | 37 | Application-security configuration tables. | models.base | [er-diagrams.md](../database/er-diagrams.md), [application-security.md](../functional/application-security.md) | Documented |
| `models/assets.py` | 223 | Tenant asset inventory, business services and asset<->product installation. | models.base | [overview.md](../architecture/overview.md), [er-diagrams.md](../database/er-diagrams.md), [api.md](../dev/api.md), [overview.md](../executive/overview.md) +2 | Tested + documented |
| `models/audit.py` | 116 | Append-only audit trail. | models.base | [AI_SECURITY.md](../AI_SECURITY.md), [THREAT_MODEL.md](../THREAT_MODEL.md), [README.md](../database/README.md), [er-diagrams.md](../database/er-diagrams.md) +3 | Tested + documented |
| `models/background_jobs.py` | 52 | Background jobs (0.68.0): every write the console makes runs as a job. | models.base | [er-diagrams.md](../database/er-diagrams.md), [processes.md](../dev/processes.md) | Tested + documented |
| `models/base.py` | 104 | Declarative base plus the mixins every VEYRS table is built from. |  | [DATABASE.md](../DATABASE.md), [DEVELOPMENT.md](../DEVELOPMENT.md), [risks-and-debt.md](../audit/risks-and-debt.md), [README.md](../database/README.md) +4 | Tested + documented |
| `models/cmdb.py` | 391 | External asset sources: a CMDB export, an arbitrary JSON API, or NetBox. | models.base | [er-diagrams.md](../database/er-diagrams.md), [cmdb-asset-sources.md](../functional/cmdb-asset-sources.md) | Tested + documented |
| `models/compliance.py` | 348 | Compliance framework, control, evidence and assessment model (spec 16/27). | models.base | [ARCHITECTURE.md](../ARCHITECTURE.md), [THREAT_MODEL.md](../THREAT_MODEL.md), [README.md](../database/README.md), [er-diagrams.md](../database/er-diagrams.md) +2 | Documented |
| `models/diagnostics.py` | 37 | What each app node last said about itself (Administration > Diagnostics). | models.base | [er-diagrams.md](../database/er-diagrams.md), [diagnostics.md](../functional/diagnostics.md) | Documented |
| `models/engagement.py` | 414 | Engagement / test scoping, endpoints and risk acceptance (spec section 32). | models.base | [er-diagrams.md](../database/er-diagrams.md), [lifecycle.md](../database/lifecycle.md), [assets-inventory.md](../functional/assets-inventory.md), [engagements-scan-import.md](../functional/engagements-scan-import.md) | Tested + documented |
| `models/integration.py` | 279 | Importer runs and external-system links (spec sections 14 and 31). | models.base | [data-flows.md](../architecture/data-flows.md), [overview.md](../architecture/overview.md), [er-diagrams.md](../database/er-diagrams.md), [README.md](../dev/README.md) +1 | Tested + documented |
| `models/intelligence.py` | 323 | Global security intelligence: CVE, CWE, CPE, EPSS, CISA KEV, vendor/product. | models.base | [ARCHITECTURE.md](../ARCHITECTURE.md), [er-diagrams.md](../database/er-diagrams.md) | Tested + documented |
| `models/jobs.py` | 57 | Module jobs: every run, and the last state of each job. | models.base | [er-diagrams.md](../database/er-diagrams.md), [modules.md](../functional/modules.md) | Documented |
| `models/knowledge.py` | 265 | Threat intelligence feeds, document intelligence and the knowledge base. | models.base | [ARCHITECTURE.md](../ARCHITECTURE.md), [risks-and-debt.md](../audit/risks-and-debt.md), [README.md](../database/README.md), [er-diagrams.md](../database/er-diagrams.md) +3 | Tested + documented |
| `models/report_queries.py` | 48 | Saved report-builder queries: a question an operator asks more than once. | models.base | [er-diagrams.md](../database/er-diagrams.md), [queries.md](../database/queries.md) | Documented |
| `models/risk_register.py` | 318 | The risk register: risks that are not findings, and the RACI that owns them. | models.base | [er-diagrams.md](../database/er-diagrams.md), [risk-register.md](../functional/risk-register.md) | Tested + documented |
| `models/sla.py` | 107 | SLA and escalation policies (spec sections 11 and 12). | models.base | [ARCHITECTURE.md](../ARCHITECTURE.md), [er-diagrams.md](../database/er-diagrams.md), [sla-escalation.md](../functional/sla-escalation.md) | Documented |
| `models/tenancy.py` | 358 | Organizations, users, teams, departments, roles and permissions. | models.base | [er-diagrams.md](../database/er-diagrams.md), [administration-platform.md](../functional/administration-platform.md), [authentication-accounts.md](../functional/authentication-accounts.md) | Tested + documented |
| `models/ticketing.py` | 333 | Ticketing and ITIL record types (spec sections 14 and 15). | models.base | [er-diagrams.md](../database/er-diagrams.md), [lifecycle.md](../database/lifecycle.md), [failed-tests.md](../dev/failed-tests.md), [itsm-and-webhooks.md](../integrations/itsm-and-webhooks.md) | Tested + documented |
| `models/trust.py` | 68 | TLS trust store: the certificate authorities this installation ACCEPTS when it connects out (CMDB, scanners, ITSM, direc | models.base | [er-diagrams.md](../database/er-diagrams.md), [trust-store.md](../functional/trust-store.md) | Documented |
| `models/upgrade.py` | 62 | Operator-maintained vendor upgrade-path rules, read by the fix plan. | models.base | [er-diagrams.md](../database/er-diagrams.md), [remediation-fix-plans.md](../functional/remediation-fix-plans.md) | Tested + documented |
| `models/views.py` | 69 | Saved views: the filter set an operator opens every morning. | models.base | [er-diagrams.md](../database/er-diagrams.md), [queries.md](../database/queries.md) | Documented |
| `models/vulnerability.py` | 430 | Tenant-side vulnerability management: findings, their lifecycle, risk scores and the configurable risk profiles that pro | models.base | [APP_FLOW.md](../APP_FLOW.md), [USER_GUIDE.md](../USER_GUIDE.md), [USER_MANUAL.md](../USER_MANUAL.md), [data-flows.md](../architecture/data-flows.md) +7 | Tested + documented |
| `models/web_tls.py` | 114 | The certificate VEYRS PRESENTS to browsers (the mirror image of the trust store, which holds the CAs it ACCEPTS when it | models.base | [er-diagrams.md](../database/er-diagrams.md), [web-certificate.md](../functional/web-certificate.md) | Tested + documented |
| `models/workflow.py` | 186 | Workflow and notification models (spec sections 13 and 30). | models.base | [ARCHITECTURE.md](../ARCHITECTURE.md), [risks-and-debt.md](../audit/risks-and-debt.md), [er-diagrams.md](../database/er-diagrams.md), [overview.md](../executive/overview.md) +4 | Tested + documented |
| `modules.py` | 467 | Optional platform modules: what can be switched off, and the switch itself. | config, db, i18n, models.web_tls | [API.md](../API.md), [ARCHITECTURE.md](../ARCHITECTURE.md), [DEVELOPMENT.md](../DEVELOPMENT.md), [THREAT_MODEL.md](../THREAT_MODEL.md) +23 | Tested + documented |
| `observability.py` | 288 | Structured logging, correlation IDs, security headers and Prometheus metrics. | config | [API.md](../API.md), [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [SECURITY.md](../SECURITY.md), [SYSTEM_MANUAL.md](../SYSTEM_MANUAL.md) +25 | Tested + documented |
| `schema_steps/__init__.py` | 46 | Idempotent DDL that `create_all` and `sync-schema` cannot express. |  | [README.md](../database/README.md), [architecture.md](../dev/architecture.md), [code-reference.md](../dev/code-reference.md), [database.md](../dev/database.md) +2 | Tested + documented |
| `schema_steps/step_api.py` | 47 | Schema steps owned by the API workstream. |  | [README.md](../database/README.md), [er-diagrams.md](../database/er-diagrams.md), [database.md](../dev/database.md), [compliance.md](../functional/compliance.md) | Documented |
| `schema_steps/step_auth.py` | 140 | Audit trails append-only in the database; `auth_events` tenant policies (R-05). |  | [DATABASE.md](../DATABASE.md), [SECURITY.md](../SECURITY.md), [overview.md](../architecture/overview.md), [README.md](../database/README.md) +8 | Documented |
| `schema_steps/step_ingest.py` | 63 | Ingest workstream DDL: unique keys whose NULLs must not be distinct (TD-33). |  | [risks-and-debt.md](../audit/risks-and-debt.md), [lifecycle.md](../database/lifecycle.md), [database.md](../dev/database.md) | Tested + documented |
| `schema_steps/step_search.py` | 40 | Trigram indexes for the lexical search (TD-54, 0.41.0). |  | [DATABASE.md](../DATABASE.md), [risks-and-debt.md](../audit/risks-and-debt.md), [README.md](../database/README.md), [queries.md](../database/queries.md) +1 | Documented |
| `security/__init__.py` | 4 | Authentication, authorization and hardening primitives. |  | - | Tested |
| `security/account_codes.py` | 105 | One-time codes sent by e-mail for account recovery and e-mail changes (0.44.0). |  | [README.md](../database/README.md), [security.md](../dev/security.md), [authentication-accounts.md](../functional/authentication-accounts.md), [authentication.md](../security/authentication.md) +2 | Documented |
| `security/agent_auth.py` | 89 | Authentication for execution agents (spec section 33). | db, models, services | [guide.md](../api/guide.md), [data-flows.md](../architecture/data-flows.md), [dependencies.md](../architecture/dependencies.md), [overview.md](../architecture/overview.md) +14 | Tested + documented |
| `security/auth.py` | 212 | Password hashing, token issuance and API-key handling. | config, models.tenancy, services | [API.md](../API.md), [SECURITY.md](../SECURITY.md), [THREAT_MODEL.md](../THREAT_MODEL.md), [guide.md](../api/guide.md) +14 | Tested + documented |
| `security/deps.py` | 333 | FastAPI authorization dependencies. | config, db, models.tenancy, security.auth | [API.md](../API.md), [DEVELOPMENT.md](../DEVELOPMENT.md), [SECURITY.md](../SECURITY.md), [THREAT_MODEL.md](../THREAT_MODEL.md) +24 | Tested + documented |
| `security/lockout.py` | 187 | Failed-credential accounting: who may try a credential again, and when. | config, models.tenancy | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [API.md](../API.md), [APP_FLOW.md](../APP_FLOW.md), [SECURITY.md](../SECURITY.md) +19 | Tested + documented |
| `security/mfa.py` | 155 | Time-based one-time passwords (RFC 6238) for local password logins. |  | [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md), [dependencies.md](../architecture/dependencies.md), [security.md](../dev/security.md), [overview.md](../executive/overview.md) +4 | Tested + documented |
| `security/mfa_delivery.py` | 375 | Second factors delivered to the person: a code by e-mail or by Telegram. | config, services | [HIGH_AVAILABILITY.md](../HIGH_AVAILABILITY.md), [SYSTEM_MANUAL.md](../SYSTEM_MANUAL.md), [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md), [c4.md](../architecture/c4.md) +16 | Tested + documented |
| `security/permissions.py` | 255 | The single source of truth for VEYRS permissions and built-in roles. |  | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [API.md](../API.md), [APP_FLOW.md](../APP_FLOW.md), [DEVELOPMENT.md](../DEVELOPMENT.md) +14 | Tested + documented |
| `security/platform.py` | 73 | Who may open the installation-wide pages (platform administration). | db, models.tenancy | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [API.md](../API.md), [guide.md](../api/guide.md), [api.md](../dev/api.md) +9 | Tested + documented |
| `security/ratelimit.py` | 252 | Rate limiting (spec section 24, threat model T-API-ABUSE). | config, security.auth | [API.md](../API.md), [SECURITY.md](../SECURITY.md), [SYSTEM_MANUAL.md](../SYSTEM_MANUAL.md), [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md) +22 | Tested + documented |
| `security/role_guide.py` | 103 | What a role lets somebody do, in the words of the console. |  | - | Tested |
| `security/scope.py` | 410 | Team-level visibility: the ABAC seam `tenancy.py` promised and never enforced. | models, models.tenancy, services.teams | [AI_SECURITY.md](../AI_SECURITY.md), [SECURITY.md](../SECURITY.md), [THREAT_MODEL.md](../THREAT_MODEL.md), [guide.md](../api/guide.md) +37 | Tested + documented |
| `security/secret_vault.py` | 387 | Client for an external secret store: HashiCorp Vault or OpenBao, KV version 2. | config, security.secrets, services | [SECURITY.md](../SECURITY.md), [c4.md](../architecture/c4.md), [dependencies.md](../architecture/dependencies.md), [overview.md](../architecture/overview.md) +4 | Tested + documented |
| `security/secrets.py` | 307 | Envelope encryption for secrets stored in the database (spec section 24). | config, security.secret_vault | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [API.md](../API.md), [DATABASE.md](../DATABASE.md), [SECURITY.md](../SECURITY.md) +15 | Tested + documented |
| `security/tenant_guard.py` | 119 | Tenant isolation guards that do not depend on remembering a filter (R-23). | cli, config, db, models | [SECURITY.md](../SECURITY.md), [THREAT_MODEL.md](../THREAT_MODEL.md), [dependencies.md](../architecture/dependencies.md), [overview.md](../architecture/overview.md) +11 | Tested + documented |
| `services/__init__.py` | 1 | Business services - the layer routes call into. No HTTP objects here. |  | - | Tested |
| `services/advisories.py` | 754 | Vendor advisories entered by hand or pasted from an e-mail (0.63.0). | engines, models, models.advisory, models.vulnerability, services.versions | [threat-intelligence.md](../functional/threat-intelligence.md), [coverage-matrix.md](../testing/coverage-matrix.md) | Tested + documented |
| `services/agent_devices.py` | 221 | Devices an agent scans, and the package inventory of a Linux server (0.125.0). | models, services.agents | [agents.md](../functional/agents.md) | Documented |
| `services/agents.py` | 1378 | Execution-agent lifecycle, dispatch and result intake (spec section 33). | models, security.auth, services.engagements, services.importers, services.importers.base | [INTEGRATIONS.md](../INTEGRATIONS.md), [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md), [guide.md](../api/guide.md), [c4.md](../architecture/c4.md) +18 | Tested + documented |
| `services/ai/__init__.py` | 18 | VEYRS AI subsystem. | services.ai.gateway, services.ai.guardrails | - | Tested |
| `services/ai/capabilities.py` | 718 | The AI features themselves (spec section 19), all grounded in VEYRS data. | models, models.ai, services.advisories, services.ai.gateway, services.ai.providers, services.report_builder | [AI_SECURITY.md](../AI_SECURITY.md), [USER_MANUAL.md](../USER_MANUAL.md), [risks-and-debt.md](../audit/risks-and-debt.md), [ai.md](../functional/ai.md) +2 | Tested + documented |
| `services/ai/connection_test.py` | 188 | *Test connection* of an AI provider. | services.ai.providers | [ai.md](../functional/ai.md) | Tested + documented |
| `services/ai/gateway.py` | 459 | The AI gateway: the single door between VEYRS and any model (spec 19/20). | config, models.ai, models.audit, security.secrets, services.ai.providers, services.audit | [AI_SECURITY.md](../AI_SECURITY.md), [README.md](../README.md), [c4.md](../architecture/c4.md), [data-flows.md](../architecture/data-flows.md) +10 | Tested + documented |
| `services/ai/guardrails.py` | 331 | Input/output guardrails for every AI call (spec section 20). |  | [AI_SECURITY.md](../AI_SECURITY.md), [CONTRIBUTING.md](../CONTRIBUTING.md), [THREAT_MODEL.md](../THREAT_MODEL.md), [ai.md](../functional/ai.md) +1 | Tested + documented |
| `services/ai/lookup.py` | 175 | What the assistant reads before it answers: reports that the model picks. | models.ai, services.ai.gateway, services.ai.providers | [AI_SECURITY.md](../AI_SECURITY.md), [ai.md](../functional/ai.md) | Tested + documented |
| `services/ai/nlquery.py` | 448 | Natural-language -> structured query translation (spec section 19). | models | [AI_SECURITY.md](../AI_SECURITY.md), [data-flows.md](../architecture/data-flows.md), [overview.md](../architecture/overview.md), [ai.md](../functional/ai.md) +1 | Tested + documented |
| `services/ai/providers.py` | 552 | Provider abstraction layer (spec section 19). |  | [AI_SECURITY.md](../AI_SECURITY.md), [ARCHITECTURE.md](../ARCHITECTURE.md), [INTEGRATIONS.md](../INTEGRATIONS.md), [c4.md](../architecture/c4.md) +12 | Tested + documented |
| `services/ai/recall.py` | 182 | What people wrote in VEYRS, for the assistant: how it was solved, why it was decided. | models, models.risk_register, services.threatintel | [AI_SECURITY.md](../AI_SECURITY.md), [ai.md](../functional/ai.md) | Tested + documented |
| `services/ai/token_auth.py` | 337 | Sign-in for model gateways whose bearer token expires. | services.ai.providers | [ai.md](../functional/ai.md), [trust-store.md](../functional/trust-store.md), [notifications.md](../integrations/notifications.md), [coverage-matrix.md](../testing/coverage-matrix.md) | Tested + documented |
| `services/analytics.py` | 670 | Dashboard and analytics queries (spec section 27). | models, security | [DATABASE.md](../DATABASE.md), [USER_MANUAL.md](../USER_MANUAL.md), [queries.md](../database/queries.md), [dashboards-reports.md](../functional/dashboards-reports.md) +2 | Tested + documented |
| `services/appsec.py` | 341 | Application-security context for findings: taxonomy and ownership. | models.appsec | [application-security.md](../functional/application-security.md), [coverage-matrix.md](../testing/coverage-matrix.md) | Tested + documented |
| `services/artex_decision.py` | 185 | Turn an ARTEX finding into the two things a customer actually needs: a WAF-signature request for FORGE, and a plain "fix | models.tenancy, models.vulnerability | - | Tested |
| `services/attribution.py` | 727 | Why did this finding change? Attribution of closes and reopens. | models, security | [API.md](../API.md), [engagements-scan-import.md](../functional/engagements-scan-import.md), [vulnerability-management.md](../functional/vulnerability-management.md), [coverage-matrix.md](../testing/coverage-matrix.md) | Documented |
| `services/audit.py` | 182 | Audit-trail writer. | models.audit | [SECURITY.md](../SECURITY.md), [THREAT_MODEL.md](../THREAT_MODEL.md), [lifecycle.md](../database/lifecycle.md), [api.md](../dev/api.md) +12 | Tested + documented |
| `services/autoticket.py` | 576 | Open remediation tickets without a human clicking, and refuse to do it badly. | models, models.integration, models.tenancy, models.ticketing, models.vulnerability, services.background_jobs | [USER_MANUAL.md](../USER_MANUAL.md), [data-flows.md](../architecture/data-flows.md), [data-flow.md](../dev/data-flow.md), [ticketing-itsm.md](../functional/ticketing-itsm.md) +2 | Tested + documented |
| `services/background_jobs.py` | 433 | Background jobs (0.68.0): every write the console makes runs as a job. | config, db, models.background_jobs, models.tenancy, security.auth, security.deps | [API.md](../API.md), [c4.md](../architecture/c4.md), [dependencies.md](../architecture/dependencies.md), [overview.md](../architecture/overview.md) +12 | Tested + documented |
| `services/cmdb.py` | 2334 | Reading somebody else's asset inventory, and telling two of them apart. | db, models, models.assets, models.cmdb, models.ticketing, models.vulnerability, security.secrets, services.advisories … | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md), [USER_MANUAL.md](../USER_MANUAL.md), [guide.md](../api/guide.md) +16 | Tested + documented |
| `services/compliance.py` | 841 | Compliance engine (spec sections 16 and 27). | data.frameworks, models, models.agent, models.compliance, models.web_tls | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [ARCHITECTURE.md](../ARCHITECTURE.md), [DEVELOPMENT.md](../DEVELOPMENT.md), [README.md](../README.md) +7 | Tested + documented |
| `services/correlation.py` | 1044 | CVE -> product -> asset correlation, and the finding lifecycle it produces. | models, models.vulnerability, services.background_jobs, services.intelligence, services.versions | [ARCHITECTURE.md](../ARCHITECTURE.md), [DATABASE.md](../DATABASE.md), [USER_MANUAL.md](../USER_MANUAL.md), [c4.md](../architecture/c4.md) +21 | Tested + documented |
| `services/cvss_assist.py` | 457 | Turn a pasted security bulletin into a filled-in CVSS calculator. | engines, models, security, services.ai.gateway, services.versions | [AI_SECURITY.md](../AI_SECURITY.md), [cvss.md](../functional/cvss.md), [coverage-matrix.md](../testing/coverage-matrix.md) | Tested + documented |
| `services/cvss_environmental.py` | 365 | Environmental CVSS re-score of one finding. | engines, engines.risk, models, security, services.ai.gateway | [risk-engine.md](../functional/risk-engine.md) | Tested + documented |
| `services/db_roles.py` | 117 | The API's database role, separate from the table owner (SEC-08, 0.94.0). |  | [hardening.md](../security/hardening.md), [risk-register.md](../security/risk-register.md) | Tested + documented |
| `services/dedupe.py` | 583 | Configurable finding deduplication (the DefectDojo model, reimplemented). | models, models.integration | [DATABASE.md](../DATABASE.md), [c4.md](../architecture/c4.md), [data-flows.md](../architecture/data-flows.md), [overview.md](../architecture/overview.md) +12 | Tested + documented |
| `services/diagnostics.py` | 1084 | Diagnostics: what runs, what should run, and what to do about the difference. | config, db, i18n, models | [DEPLOYMENT.md](../DEPLOYMENT.md), [DEVELOPMENT.md](../DEVELOPMENT.md), [HIGH_AVAILABILITY.md](../HIGH_AVAILABILITY.md), [dependencies.md](../architecture/dependencies.md) +10 | Tested + documented |
| `services/digest.py` | 457 | The daily digest: VEYRS goes out and finds the operator. | config, db, models, security, security.deps | [ARCHITECTURE.md](../ARCHITECTURE.md), [DEPLOYMENT.md](../DEPLOYMENT.md), [HIGH_AVAILABILITY.md](../HIGH_AVAILABILITY.md), [SECURITY.md](../SECURITY.md) +10 | Tested + documented |
| `services/docs.py` | 498 | Confluence: publishing VEYRS runbooks into the wiki the organisation reads. | models.integration, models.knowledge, models.ticketing, services.itsm | [c4.md](../architecture/c4.md), [er-diagrams.md](../database/er-diagrams.md), [audit.md](../dev/audit.md), [integrations.md](../functional/integrations.md) +5 | Tested + documented |
| `services/documents.py` | 403 | Document intelligence (spec section 18). | models, services.versions | [ARCHITECTURE.md](../ARCHITECTURE.md), [USER_MANUAL.md](../USER_MANUAL.md), [dependencies.md](../architecture/dependencies.md), [lifecycle.md](../database/lifecycle.md) +5 | Tested + documented |
| `services/endpoints.py` | 420 | Endpoint parsing, canonicalisation and finding attachment. | models | [lifecycle.md](../database/lifecycle.md), [engagements-scan-import.md](../functional/engagements-scan-import.md), [coverage-matrix.md](../testing/coverage-matrix.md) | Tested + documented |
| `services/engagements.py` | 678 | Engagement/test lifecycle, scoped reimport and risk acceptance. | models, models.integration, models.vulnerability | [APP_FLOW.md](../APP_FLOW.md), [README.md](../README.md), [USER_GUIDE.md](../USER_GUIDE.md), [USER_MANUAL.md](../USER_MANUAL.md) +17 | Tested + documented |
| `services/fix_plan.py` | 628 | Fix plan: which version fixes everything open on a product, and how far away it is. | models, models.upgrade, security, services.correlation, services.versions | [API.md](../API.md), [remediation-fix-plans.md](../functional/remediation-fix-plans.md), [remediation-intelligence.md](../functional/remediation-intelligence.md), [coverage-matrix.md](../testing/coverage-matrix.md) | Tested + documented |
| `services/forge_client.py` | 152 | Hand a decided WAF-signature request to FORGE, and read what FORGE proved. | security.secrets | - | Tested |
| `services/identity.py` | 136 | One person in several organizations (0.101.0). | db, models.tenancy | [authentication-accounts.md](../functional/authentication-accounts.md) | Documented |
| `services/importers/__init__.py` | 184 | Scanner import framework (spec section 31). | models.integration, services.artex_decision, services.importers.base, services.importers.parsers | [data-flows.md](../architecture/data-flows.md), [sequences.md](../architecture/sequences.md), [README.md](../dev/README.md), [api.md](../dev/api.md) +6 | Tested + documented |
| `services/importers/base.py` | 1232 | Canonical scanner record and the normalizer every importer feeds (spec 31). | models, models.integration, services.background_jobs | [DATABASE.md](../DATABASE.md), [c4.md](../architecture/c4.md), [data-flows.md](../architecture/data-flows.md), [overview.md](../architecture/overview.md) +13 | Tested + documented |
| `services/importers/parsers.py` | 781 | Vendor export parsers (spec section 31). | services.importers.base, services.importers.parsers_appsec, services.importers.parsers_modern, services.versions | [DEVELOPMENT.md](../DEVELOPMENT.md), [USER_MANUAL.md](../USER_MANUAL.md), [data-flows.md](../architecture/data-flows.md), [data-flow.md](../dev/data-flow.md) +8 | Tested + documented |
| `services/importers/parsers_appsec.py` | 551 | Application-security, IaC and Kubernetes formats added with the application-security coverage. | services.importers.base, services.importers.parsers_modern | [application-security.md](../functional/application-security.md), [integrations.md](../functional/integrations.md), [secrets-exposure.md](../functional/secrets-exposure.md), [scanners.md](../integrations/scanners.md) +1 | Tested + documented |
| `services/importers/parsers_modern.py` | 1122 | Parsers for the modern toolchain: SAST, SCA, DAST, IaC and cloud posture. | services.importers.base, services.importers.parsers_appsec | [guide.md](../dev/guide.md), [application-security.md](../functional/application-security.md), [integrations.md](../functional/integrations.md), [secrets-exposure.md](../functional/secrets-exposure.md) +3 | Tested + documented |
| `services/ingest_admin.py` | 325 | `veyrs dedupe ...` -- one-off data migrations of the ingest pipeline. | db, models, models.integration, models.risk_register | [overview.md](../architecture/overview.md), [guide.md](../dev/guide.md), [engagements-scan-import.md](../functional/engagements-scan-import.md), [coverage-matrix.md](../testing/coverage-matrix.md) | Tested + documented |
| `services/intake.py` | 164 | Where data comes in, assigned to one organization (0.101.0). | features.events.models, features.xdr.models, models, models.agent, models.tenancy | [administration-platform.md](../functional/administration-platform.md) | Tested + documented |
| `services/intel_pipeline.py` | 176 | Turns freshly ingested intelligence into tenant findings. | db, models | [data-flows.md](../architecture/data-flows.md), [overview.md](../architecture/overview.md), [sequences.md](../architecture/sequences.md), [README.md](../database/README.md) +5 | Tested + documented |
| `services/intel_refresh.py` | 342 | Refresh every intelligence feed now, asked for in the console (0.59.0). | db, intel, models, models.intelligence, models.web_tls | [audit.md](../dev/audit.md), [processes.md](../dev/processes.md), [diagnostics.md](../functional/diagnostics.md), [threat-intel.md](../integrations/threat-intel.md) +1 | Tested + documented |
| `services/intel_schedule.py` | 292 | How often each intelligence feed refreshes, and who gets to decide. | models, models.tenancy | [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md), [data-flows.md](../architecture/data-flows.md), [overview.md](../architecture/overview.md), [outbound-proxy.md](../functional/outbound-proxy.md) +7 | Tested + documented |
| `services/intelligence.py` | 1120 | Ingestion of global threat intelligence: NVD/CVE, EPSS, CISA KEV. | models, services.versions | [ARCHITECTURE.md](../ARCHITECTURE.md), [c4.md](../architecture/c4.md), [data-flows.md](../architecture/data-flows.md), [overview.md](../architecture/overview.md) +7 | Tested + documented |
| `services/inventory.py` | 601 | Software inventory: turning what an operator calls something into CPE identity. | models, services.versions | [data-flows.md](../architecture/data-flows.md), [risks-and-debt.md](../audit/risks-and-debt.md), [lifecycle.md](../database/lifecycle.md), [overview.md](../executive/overview.md) +2 | Tested + documented |
| `services/ips_coverage.py` | 142 | Is a finding already stopped by the IPS of a FortiGate? | models | [vulnerability-management.md](../functional/vulnerability-management.md) | Tested + documented |
| `services/itsm.py` | 814 | ITSM connectors: ServiceNow, Jira Service Management, generic webhook. | models, models.assets, models.integration, models.tenancy, models.vulnerability, security.secrets, services.sync_schedule | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [INTEGRATIONS.md](../INTEGRATIONS.md), [guide.md](../api/guide.md), [c4.md](../architecture/c4.md) +11 | Tested + documented |
| `services/itsm_inbound.py` | 376 | Inbound ITSM events: the return leg of the sync (spec section 34). | config, models, security.secrets | [INTEGRATIONS.md](../INTEGRATIONS.md), [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md), [THREAT_MODEL.md](../THREAT_MODEL.md), [c4.md](../architecture/c4.md) +10 | Tested + documented |
| `services/jobs.py` | 369 | The module jobs runner: `veyrs jobs run-due \| list \| run <name> [--force]`. | db, models.jobs, security | [overview.md](../architecture/overview.md), [lifecycle.md](../database/lifecycle.md), [architecture.md](../dev/architecture.md), [execution-flow.md](../dev/execution-flow.md) +8 | Tested + documented |
| `services/ldap_auth.py` | 837 | Directory authentication: LDAP and Active Directory. | config, models.tenancy, security | [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md), [c4.md](../architecture/c4.md), [dependencies.md](../architecture/dependencies.md), [missing-tests.md](../dev/missing-tests.md) +10 | Tested + documented |
| `services/local_scanner.py` | 352 | The scanner on this server, run from the console (0.111.0). | config, intel.feeds, models.agent, services.background_jobs | [agents.md](../functional/agents.md) | Tested + documented |
| `services/mfa_admin.py` | 213 | Operator commands for two-factor sign-in, run on the host. | db, models, security, security.auth | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [SYSTEM_MANUAL.md](../SYSTEM_MANUAL.md), [guide.md](../api/guide.md), [overview.md](../architecture/overview.md) +9 | Tested + documented |
| `services/mfa_policy.py` | 150 | Organization policy: a second factor is required to use VEYRS (R-07). | models.tenancy, security | [SYSTEM_MANUAL.md](../SYSTEM_MANUAL.md), [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md), [authentication.md](../security/authentication.md), [security-architecture.md](../security/security-architecture.md) +1 | Tested + documented |
| `services/module_units.py` | 128 | Long-running units of optional modules follow the module switch. |  | [processes.md](../dev/processes.md), [modules.md](../functional/modules.md), [coverage-matrix.md](../testing/coverage-matrix.md) | Tested + documented |
| `services/net_guard.py` | 247 | Outbound-URL guard shared by every connector that calls a configured URL. | config | [SECURITY.md](../SECURITY.md), [THREAT_MODEL.md](../THREAT_MODEL.md), [architecture.md](../dev/architecture.md), [audit.md](../dev/audit.md) +8 | Tested + documented |
| `services/netbox_reader.py` | 104 | Reading NetBox the way the standalone explorer does (0.67.0). | services.background_jobs, services.cmdb | [overview.md](../executive/overview.md), [administration-platform.md](../functional/administration-platform.md), [cmdb-asset-sources.md](../functional/cmdb-asset-sources.md), [itsm-and-webhooks.md](../integrations/itsm-and-webhooks.md) +1 | Tested + documented |
| `services/netbox_template.py` | 290 | NetBox templates (0.66.0): what a NetBox source syncs, picked field by field. | models.cmdb, services.cmdb, services.netbox_reader | [failed-tests.md](../dev/failed-tests.md), [cmdb-asset-sources.md](../functional/cmdb-asset-sources.md), [coverage-matrix.md](../testing/coverage-matrix.md) | Tested + documented |
| `services/network_requirements.py` | 719 | Every network destination VEYRS needs -- Administration > Network access. | config, features.cloud.models, features.identity.models, features.ip_blocking.models, features.ip_blocking.places, features.secrets_exposure.models, features.sentinel, features.sentinel.models … | [SYSTEM_MANUAL.md](../SYSTEM_MANUAL.md), [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md), [dependencies.md](../architecture/dependencies.md), [overview.md](../architecture/overview.md) +4 | Tested + documented |
| `services/notifications.py` | 624 | Notification dispatch: in-app, email, webhook (spec section 30). | config, features.dashboards.models, models, security.secrets | [ARCHITECTURE.md](../ARCHITECTURE.md), [INTEGRATIONS.md](../INTEGRATIONS.md), [SECURITY.md](../SECURITY.md), [USER_MANUAL.md](../USER_MANUAL.md) +23 | Tested + documented |
| `services/num_filter.py` | 45 | Numeric column filters typed as a short expression (0.78.0, SI-0043). |  | [API.md](../API.md), [api.md](../dev/api.md), [vulnerability-management.md](../functional/vulnerability-management.md), [coverage-matrix.md](../testing/coverage-matrix.md) | Documented |
| `services/nvd_api_key.py` | 84 | NVD API key set in the console (0.93.6). | config, db, models.web_tls, security | - | Tested |
| `services/nvd_backfill.py` | 140 | Whether this installation holds the whole NVD history, and where a load stopped (0.59.0). | db, models.intelligence, models.web_tls | [SYSTEM_MANUAL.md](../SYSTEM_MANUAL.md), [data-flows.md](../architecture/data-flows.md), [overview.md](../executive/overview.md), [threat-intelligence.md](../functional/threat-intelligence.md) +3 | Tested + documented |
| `services/oidc_auth.py` | 456 | Single sign-on through the organization's identity provider (OpenID Connect). | models.tenancy, security | [HIGH_AVAILABILITY.md](../HIGH_AVAILABILITY.md), [SYSTEM_MANUAL.md](../SYSTEM_MANUAL.md), [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md), [guide.md](../api/guide.md) +12 | Tested + documented |
| `services/org_slug.py` | 85 | The organization slug, and changing it (0.52.0). | models.tenancy | [administration-platform.md](../functional/administration-platform.md), [coverage-matrix.md](../testing/coverage-matrix.md) | Tested + documented |
| `services/organizations.py` | 214 | Creating, suspending and populating organizations (0.101.0). | models.tenancy, security, security.auth | [administration-platform.md](../functional/administration-platform.md) | Documented |
| `services/outbound_proxy.py` | 456 | Outbound HTTP(S) proxy: how VEYRS reaches the Internet from a network that only lets traffic out through a proxy (0.58.0 | db, models.web_tls, security | [INTEGRATIONS.md](../INTEGRATIONS.md), [SECURITY.md](../SECURITY.md), [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md), [c4.md](../architecture/c4.md) +5 | Tested + documented |
| `services/password_policy.py` | 293 | Organization password policy (0.44.0, owner request). | config, models.tenancy, security.auth | [SECURITY.md](../SECURITY.md), [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md), [authentication-accounts.md](../functional/authentication-accounts.md), [authentication.md](../security/authentication.md) +2 | Tested + documented |
| `services/priority_factors.py` | 127 | Extra finding-priority factors contributed by optional modules. |  | [intel-plus.md](../functional/intel-plus.md), [coverage-matrix.md](../testing/coverage-matrix.md) | Tested + documented |
| `services/radius_auth.py` | 449 | RADIUS authentication (AAA) for one organization, with the server's own second factor. | models.tenancy, security | [APP_FLOW.md](../APP_FLOW.md), [HIGH_AVAILABILITY.md](../HIGH_AVAILABILITY.md), [SYSTEM_MANUAL.md](../SYSTEM_MANUAL.md), [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md) +8 | Tested + documented |
| `services/remediation.py` | 200 | One entry point for "somebody must fix this finding", whichever queue owns it. | models.integration, models.ticketing, models.vulnerability | [dependencies.md](../architecture/dependencies.md), [remediation-fix-plans.md](../functional/remediation-fix-plans.md), [coverage-matrix.md](../testing/coverage-matrix.md) | Tested + documented |
| `services/report_builder.py` | 1173 | Report builder: ad-hoc tabular reports from a curated catalog, never from SQL. | models, models.assets, models.risk_register, models.ticketing, models.vulnerability, security | [API.md](../API.md), [USER_GUIDE.md](../USER_GUIDE.md), [README.md](../database/README.md), [queries.md](../database/queries.md) +3 | Tested + documented |
| `services/reporting.py` | 594 | Report generation and export (spec section 29). | config, models | [API.md](../API.md), [BRAND.md](../BRAND.md), [DESIGN_SYSTEM.md](../DESIGN_SYSTEM.md), [DEVELOPMENT.md](../DEVELOPMENT.md) +11 | Tested + documented |
| `services/retention.py` | 215 | Data retention: `veyrs prune`. | config, db, models, services.db_roles | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [DATABASE.md](../DATABASE.md), [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md), [overview.md](../architecture/overview.md) +19 | Tested + documented |
| `services/risk.py` | 235 | Persistence side of the risk engine: profile resolution and bulk re-scoring. | engines, models | [ARCHITECTURE.md](../ARCHITECTURE.md), [c4.md](../architecture/c4.md), [dependencies.md](../architecture/dependencies.md), [risks-and-debt.md](../audit/risks-and-debt.md) +13 | Tested + documented |
| `services/risk_acceptance.py` | 146 | Accept the risk of a finding, or of every asset of one CVE (0.108.0). | engines, engines.risk, models, models.engagement, models.vulnerability | [vulnerability-management.md](../functional/vulnerability-management.md) | Tested + documented |
| `services/risk_register.py` | 662 | Domain service for the risk register. Every write goes through here. | models.assets, models.compliance, models.risk_register, models.tenancy, models.ticketing, models.vulnerability | [DATABASE.md](../DATABASE.md), [lifecycle.md](../database/lifecycle.md), [overview.md](../executive/overview.md), [risk-register.md](../functional/risk-register.md) +1 | Documented |
| `services/risk_register_mode.py` | 171 | The switch that decides whether this tenant keeps a risk register at all. | models.risk_register, models.tenancy | [administration-platform.md](../functional/administration-platform.md), [risk-register.md](../functional/risk-register.md), [coverage-matrix.md](../testing/coverage-matrix.md) | Documented |
| `services/satom_fleet.py` | 192 | SATOM's devices and its Linux servers in VEYRS (0.131.0, owner request). | models, models.cmdb, services.agents, services.satom_link | [agents.md](../functional/agents.md) | Documented |
| `services/satom_link.py` | 642 | SATOM connection: one switch plus SATOM's addresses (0.79.0, owner request). | config, db, features.events, features.events.models, features.sentinel, models, models.agent, models.tenancy | [THREAT_MODEL.md](../THREAT_MODEL.md), [USER_MANUAL.md](../USER_MANUAL.md), [c4.md](../architecture/c4.md), [agents.md](../functional/agents.md) +3 | Tested + documented |
| `services/scanners.py` | 675 | Pulling scan results from a scanner's own API (spec section 31, phase 33). | models, models.integration, security.secrets, services.importers, services.sync_schedule | [INTEGRATIONS.md](../INTEGRATIONS.md), [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md), [c4.md](../architecture/c4.md), [data-flows.md](../architecture/data-flows.md) +11 | Tested + documented |
| `services/scanning.py` | 186 | Active scanning: the switch that decides whether VEYRS probes anything. | models.agent, models.tenancy | [dependencies.md](../architecture/dependencies.md), [administration-platform.md](../functional/administration-platform.md), [agents.md](../functional/agents.md), [integrations.md](../functional/integrations.md) +2 | Tested + documented |
| `services/search.py` | 341 | Global and semantic search (spec section 28). | models, security | [AI_SECURITY.md](../AI_SECURITY.md), [API.md](../API.md), [ARCHITECTURE.md](../ARCHITECTURE.md), [CONTRIBUTING.md](../CONTRIBUTING.md) +13 | Tested + documented |
| `services/secret_mask.py` | 92 | Masking of exposed secrets AT INGEST: what VEYRS may keep of a leaked credential. | config | [dependencies.md](../architecture/dependencies.md), [failed-tests.md](../dev/failed-tests.md), [application-security.md](../functional/application-security.md), [secrets-exposure.md](../functional/secrets-exposure.md) +1 | Tested + documented |
| `services/secret_storage.py` | 700 | Where stored credentials live, and moving them between local and an external vault. | db, models, models.web_tls, security, security.platform | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [DATABASE.md](../DATABASE.md), [DISASTER_RECOVERY.md](../DISASTER_RECOVERY.md), [SECURITY.md](../SECURITY.md) +8 | Tested + documented |
| `services/shared_settings.py` | 484 | Settings the main organization shares with others (0.101.0). | db, features.attack_paths.models, features.cases.models, features.detection.models, features.easm.models, features.events.models, features.sbom.models, features.tip.models … | [administration-platform.md](../functional/administration-platform.md) | Tested + documented |
| `services/sla.py` | 903 | SLA and escalation engines (spec sections 11 and 12). | db, models, security, services.analytics | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [ARCHITECTURE.md](../ARCHITECTURE.md), [SECURITY.md](../SECURITY.md), [USER_GUIDE.md](../USER_GUIDE.md) +16 | Tested + documented |
| `services/software_inventory.py` | 469 | Installed software on this node -- Administration > Installed software. | config, db, models.agent | [SYSTEM_MANUAL.md](../SYSTEM_MANUAL.md), [dependencies.md](../architecture/dependencies.md), [updates.md](../functional/updates.md), [coverage-matrix.md](../testing/coverage-matrix.md) | Tested + documented |
| `services/sync_schedule.py` | 306 | Settings -> Schedule: everything VEYRS reads on its own, in one list. | db, features.cloud.models, features.identity.models, features.intel_plus, features.tip.models, features.xdr, features.xdr.models, models | [integrations.md](../functional/integrations.md), [automation.md](../integrations/automation.md) | Tested + documented |
| `services/synced_fields.py` | 247 | What the asset sources said about each asset, as columns (0.75.0). | db, models, models.cmdb, services.team_import | [assets-inventory.md](../functional/assets-inventory.md), [authentication-accounts.md](../functional/authentication-accounts.md), [coverage-matrix.md](../testing/coverage-matrix.md) | Tested + documented |
| `services/team_import.py` | 510 | Teams that already exist somewhere else, brought in rather than retyped. | models, models.cmdb, services.cmdb, services.netbox_reader, services.netbox_template | [failed-tests.md](../dev/failed-tests.md), [authentication-accounts.md](../functional/authentication-accounts.md), [extending.md](../integrations/extending.md), [itsm-and-webhooks.md](../integrations/itsm-and-webhooks.md) +1 | Tested + documented |
| `services/teams.py` | 159 | Team ownership: name resolution, membership, and the ownership expression. | models, models.tenancy | [assets-inventory.md](../functional/assets-inventory.md), [coverage-matrix.md](../testing/coverage-matrix.md) | Documented |
| `services/tenant_defaults.py` | 69 | Built-in defaults every tenant needs on day one. | db, models | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [APP_FLOW.md](../APP_FLOW.md), [USER_MANUAL.md](../USER_MANUAL.md), [README.md](../database/README.md) +3 | Tested + documented |
| `services/threatintel.py` | 280 | Threat-intelligence feeds and the knowledge base (spec sections 17 and 21). | models, services.documents, services.versions | [ARCHITECTURE.md](../ARCHITECTURE.md), [risks-and-debt.md](../audit/risks-and-debt.md), [lifecycle.md](../database/lifecycle.md), [data-flow.md](../dev/data-flow.md) +5 | Tested + documented |
| `services/tick.py` | 275 | The hourly tick: what it does besides the feeds, and proof that it ran. | config, db, models | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [API.md](../API.md), [APP_FLOW.md](../APP_FLOW.md), [ARCHITECTURE.md](../ARCHITECTURE.md) +26 | Tested + documented |
| `services/ticketing.py` | 822 | Ticket lifecycle and ITIL mapping (spec sections 14 and 15). | models, models.tenancy, models.ticketing | [DATABASE.md](../DATABASE.md), [data-flows.md](../architecture/data-flows.md), [risks-and-debt.md](../audit/risks-and-debt.md), [lifecycle.md](../database/lifecycle.md) +9 | Tested + documented |
| `services/ticketing_mode.py` | 268 | Which ticketing system is the authority: VEYRS' own queue, or an external one. | models.tenancy, models.ticketing | [administration-platform.md](../functional/administration-platform.md), [ticketing-itsm.md](../functional/ticketing-itsm.md), [automation.md](../integrations/automation.md), [itsm-and-webhooks.md](../integrations/itsm-and-webhooks.md) +1 | Tested + documented |
| `services/trust_store.py` | 571 | TLS trust store: import CAs, build the verification context every outbound client uses, and diagnose a server's certific | db, models.trust | [SECURITY.md](../SECURITY.md), [dependencies.md](../architecture/dependencies.md), [audit.md](../dev/audit.md), [missing-tests.md](../dev/missing-tests.md) +3 | Tested + documented |
| `services/updates.py` | 1101 | Software update check, and the UNPRIVILEGED half of self-update. | config, db, models.web_tls, security | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [SYSTEM_MANUAL.md](../SYSTEM_MANUAL.md), [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md), [guide.md](../api/guide.md) +14 | Tested + documented |
| `services/versions.py` | 315 | Version and name normalisation used by CPE/product correlation. |  | [audit.md](../dev/audit.md), [assets-inventory.md](../functional/assets-inventory.md), [updates.md](../functional/updates.md), [xdr.md](../functional/xdr.md) +1 | Tested + documented |
| `services/views.py` | 270 | Saved views: store a query, replay it, never widen it. | models | [queries.md](../database/queries.md), [dashboards-reports.md](../functional/dashboards-reports.md), [coverage-matrix.md](../testing/coverage-matrix.md) | Tested + documented |
| `services/web_tls.py` | 1248 | The certificate VEYRS serves: request it here, have it signed anywhere, install it on every app node. | config, db, models.trust, models.web_tls, security | [dependencies.md](../architecture/dependencies.md), [overview.md](../architecture/overview.md), [processes.md](../dev/processes.md), [security.md](../dev/security.md) +3 | Tested + documented |
| `services/workflow.py` | 679 | The workflow engine (spec section 13). | models, models.workflow, services.sla | [ARCHITECTURE.md](../ARCHITECTURE.md), [DEVELOPMENT.md](../DEVELOPMENT.md), [SECURITY.md](../SECURITY.md), [USER_MANUAL.md](../USER_MANUAL.md) +14 | Tested + documented |
| `services/xmlsafe.py` | 71 | One implementation of "parse this XML without letting it own us". |  | [USER_MANUAL.md](../USER_MANUAL.md), [data-flows.md](../architecture/data-flows.md), [dependencies.md](../architecture/dependencies.md), [data-flow.md](../dev/data-flow.md) +4 | Tested + documented |

## Console, scripts, infrastructure and builders

| Component | Documentation | State |
|---|---|---|
| `docker/Dockerfile` | [DESIGN_SYSTEM.md](../DESIGN_SYSTEM.md), [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md), [dependencies.md](../architecture/dependencies.md) +12 | Tested + documented |
| `docker/README.md` | [API.md](../API.md), [APP_FLOW.md](../APP_FLOW.md), [BRAND.md](../BRAND.md), [DATABASE.md](../DATABASE.md) +59 | Tested + documented |
| `docker/agent-entrypoint.sh` | [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [README.md](../troubleshooting/README.md) | Tested + documented |
| `docker/compose.external-db.yaml` | [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [deployment.md](../architecture/deployment.md), [updates.md](../functional/updates.md), [installation.md](../operations/installation.md) +2 | Tested + documented |
| `docker/compose.https.yaml` | [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md), [deployment.md](../architecture/deployment.md), [web-certificate.md](../functional/web-certificate.md) +1 | Tested + documented |
| `docker/compose.updates.yaml` | [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [deployment.md](../architecture/deployment.md), [updates.md](../functional/updates.md), [services.md](../operations/services.md) +1 | Tested + documented |
| `docker/compose.yaml` | [ARCHITECTURE.md](../ARCHITECTURE.md), [DEPLOYMENT.md](../DEPLOYMENT.md), [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [SECURITY.md](../SECURITY.md) +28 | Tested + documented |
| `docker/console-tls-watch.sh` | [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [README.md](../frontend/README.md), [web-certificate.md](../functional/web-certificate.md), [services.md](../operations/services.md) +1 | Tested + documented |
| `docker/console.conf` | [API.md](../API.md), [ARCHITECTURE.md](../ARCHITECTURE.md), [DEPLOYMENT.md](../DEPLOYMENT.md), [DESIGN_SYSTEM.md](../DESIGN_SYSTEM.md) +28 | Tested + documented |
| `docker/docs-center.Dockerfile` | [sites.md](../frontend/sites.md) | Tested + documented |
| `docker/entrypoint.sh` | [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [SECURITY.md](../SECURITY.md), [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md), [c4.md](../architecture/c4.md) +7 | Tested + documented |
| `docker/env.example` | [DEVELOPMENT.md](../DEVELOPMENT.md), [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [SYSTEM_MANUAL.md](../SYSTEM_MANUAL.md), [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md) +5 | Tested + documented |
| `docker/init.sh` | [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [dependencies.md](../architecture/dependencies.md), [deployment.md](../architecture/deployment.md), [web-certificate.md](../functional/web-certificate.md) +4 | Tested + documented |
| `docker/module-worker.sh` | [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [modules.md](../functional/modules.md), [services.md](../operations/services.md) | Tested + documented |
| `docker/tick.sh` | [ARCHITECTURE.md](../ARCHITECTURE.md), [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md), [c4.md](../architecture/c4.md) +9 | Tested + documented |
| `docker/veyrs-docker.sh` | [ARCHITECTURE.md](../ARCHITECTURE.md), [DEPLOYMENT.md](../DEPLOYMENT.md), [DEVELOPMENT.md](../DEVELOPMENT.md), [DISASTER_RECOVERY.md](../DISASTER_RECOVERY.md) +19 | Tested + documented |
| `frontend/console/app.js` | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [APP_FLOW.md](../APP_FLOW.md), [BRAND.md](../BRAND.md), [DESIGN_SYSTEM.md](../DESIGN_SYSTEM.md) +57 | Tested + documented |
| `frontend/console/console.css` | [BRAND.md](../BRAND.md), [DESIGN_SYSTEM.md](../DESIGN_SYSTEM.md), [DEVELOPMENT.md](../DEVELOPMENT.md), [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md) +12 | Tested + documented |
| `frontend/console/index.html` | [BRAND.md](../BRAND.md), [DESIGN_SYSTEM.md](../DESIGN_SYSTEM.md), [DEVELOPMENT.md](../DEVELOPMENT.md), [TESTING_GUIDE.md](../TESTING_GUIDE.md) +18 | Tested + documented |
| `frontend/console/theme-boot.js` | [DESIGN_SYSTEM.md](../DESIGN_SYSTEM.md), [DEVELOPMENT.md](../DEVELOPMENT.md), [overview.md](../architecture/overview.md), [console-ui.md](../design/console-ui.md) +5 | Tested + documented |
| `infrastructure/README.md` | [API.md](../API.md), [APP_FLOW.md](../APP_FLOW.md), [BRAND.md](../BRAND.md), [DATABASE.md](../DATABASE.md) +59 | Tested + documented |
| `infrastructure/backup/veyrs-alert-telegram.py` | [backup-dr.md](../operations/backup-dr.md), [services.md](../operations/services.md) | Tested + documented |
| `infrastructure/backup/veyrs-alert.sh` | [HIGH_AVAILABILITY.md](../HIGH_AVAILABILITY.md), [backup-recovery.md](../database/backup-recovery.md), [processes.md](../dev/processes.md), [backup-dr.md](../operations/backup-dr.md) +1 | Documented |
| `infrastructure/backup/veyrs-alert@.service` | [backup-recovery.md](../database/backup-recovery.md), [processes.md](../dev/processes.md), [backup-dr.md](../operations/backup-dr.md), [services.md](../operations/services.md) | Tested + documented |
| `infrastructure/backup/veyrs-pgdump.service` | [backup-recovery.md](../database/backup-recovery.md), [processes.md](../dev/processes.md), [automation.md](../integrations/automation.md), [backup-dr.md](../operations/backup-dr.md) | Tested + documented |
| `infrastructure/backup/veyrs-pgdump.sh` | [DISASTER_RECOVERY.md](../DISASTER_RECOVERY.md), [HIGH_AVAILABILITY.md](../HIGH_AVAILABILITY.md), [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md), [THREAT_MODEL.md](../THREAT_MODEL.md) +12 | Tested + documented |
| `infrastructure/backup/veyrs-pgdump.timer` | [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md), [overview.md](../architecture/overview.md), [backup-recovery.md](../database/backup-recovery.md), [processes.md](../dev/processes.md) +3 | Documented |
| `infrastructure/backup/veyrs-pgverify.service` | [processes.md](../dev/processes.md), [automation.md](../integrations/automation.md), [backup-dr.md](../operations/backup-dr.md) | Documented |
| `infrastructure/backup/veyrs-pgverify.sh` | [DISASTER_RECOVERY.md](../DISASTER_RECOVERY.md), [HIGH_AVAILABILITY.md](../HIGH_AVAILABILITY.md), [backup-recovery.md](../database/backup-recovery.md), [database.md](../dev/database.md) +4 | Tested + documented |
| `infrastructure/backup/veyrs-pgverify.timer` | [DISASTER_RECOVERY.md](../DISASTER_RECOVERY.md), [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md), [overview.md](../architecture/overview.md), [backup-recovery.md](../database/backup-recovery.md) +4 | Documented |
| `infrastructure/backup/veyrs-replcheck.service` | [processes.md](../dev/processes.md), [automation.md](../integrations/automation.md), [backup-dr.md](../operations/backup-dr.md) | Documented |
| `infrastructure/backup/veyrs-replcheck.sh` | [HIGH_AVAILABILITY.md](../HIGH_AVAILABILITY.md), [deployment.md](../architecture/deployment.md), [risks-and-debt.md](../audit/risks-and-debt.md), [backup-recovery.md](../database/backup-recovery.md) +5 | Documented |
| `infrastructure/backup/veyrs-replcheck.timer` | [HIGH_AVAILABILITY.md](../HIGH_AVAILABILITY.md), [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md), [overview.md](../architecture/overview.md), [backup-recovery.md](../database/backup-recovery.md) +4 | Documented |
| `infrastructure/nginx-veyrs-console.conf` | [ARCHITECTURE.md](../ARCHITECTURE.md), [DEPLOYMENT.md](../DEPLOYMENT.md), [DESIGN_SYSTEM.md](../DESIGN_SYSTEM.md), [HIGH_AVAILABILITY.md](../HIGH_AVAILABILITY.md) +23 | Tested + documented |
| `infrastructure/nginx-veyrs-docs.conf` | [ARCHITECTURE.md](../ARCHITECTURE.md), [SECURITY.md](../SECURITY.md), [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md), [deployment.md](../architecture/deployment.md) +12 | Tested + documented |
| `infrastructure/nginx-veyrs-web.conf` | [ARCHITECTURE.md](../ARCHITECTURE.md), [SECURITY.md](../SECURITY.md), [TESTING_GUIDE.md](../TESTING_GUIDE.md), [c4.md](../architecture/c4.md) +14 | Tested + documented |
| `infrastructure/systemd/veyrs-api.service` | [DATABASE.md](../DATABASE.md), [DEPLOYMENT.md](../DEPLOYMENT.md), [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [HIGH_AVAILABILITY.md](../HIGH_AVAILABILITY.md) +32 | Tested + documented |
| `infrastructure/systemd/veyrs-diagnose.service` | [processes.md](../dev/processes.md), [diagnostics.md](../functional/diagnostics.md), [automation.md](../integrations/automation.md) | Tested + documented |
| `infrastructure/systemd/veyrs-diagnose.timer` | [SYSTEM_MANUAL.md](../SYSTEM_MANUAL.md), [deployment.md](../architecture/deployment.md), [overview.md](../architecture/overview.md), [overview.md](../dev/overview.md) +6 | Documented |
| `infrastructure/systemd/veyrs-digest.service` | [overview.md](../dev/overview.md), [processes.md](../dev/processes.md), [security.md](../dev/security.md), [overview.md](../executive/overview.md) +4 | Tested + documented |
| `infrastructure/systemd/veyrs-digest.timer` | [DEPLOYMENT.md](../DEPLOYMENT.md), [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [HIGH_AVAILABILITY.md](../HIGH_AVAILABILITY.md), [SYSTEM_MANUAL.md](../SYSTEM_MANUAL.md) +14 | Tested + documented |
| `infrastructure/systemd/veyrs-docker-updater.path` | [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [deployment.md](../architecture/deployment.md), [overview.md](../architecture/overview.md), [failed-tests.md](../dev/failed-tests.md) +6 | Tested + documented |
| `infrastructure/systemd/veyrs-docker-updater.service` | [processes.md](../dev/processes.md), [automation.md](../integrations/automation.md), [services.md](../operations/services.md), [upgrade-rollback.md](../operations/upgrade-rollback.md) | Tested + documented |
| `infrastructure/systemd/veyrs-ingest-syslog.service` | [code-reference.md](../dev/code-reference.md), [processes.md](../dev/processes.md), [security-events.md](../functional/security-events.md), [services.md](../operations/services.md) | Documented |
| `infrastructure/systemd/veyrs-ingest-worker.service` | [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [architecture.md](../dev/architecture.md), [code-reference.md](../dev/code-reference.md), [processes.md](../dev/processes.md) +2 | Tested + documented |
| `infrastructure/systemd/veyrs-jobs.service` | [overview.md](../dev/overview.md), [processes.md](../dev/processes.md), [modules.md](../functional/modules.md), [automation.md](../integrations/automation.md) | Tested + documented |
| `infrastructure/systemd/veyrs-jobs.timer` | [DEPLOYMENT.md](../DEPLOYMENT.md), [DEVELOPMENT.md](../DEVELOPMENT.md), [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [HIGH_AVAILABILITY.md](../HIGH_AVAILABILITY.md) +12 | Tested + documented |
| `infrastructure/systemd/veyrs-modules-sync.service` | [architecture.md](../dev/architecture.md), [overview.md](../dev/overview.md), [processes.md](../dev/processes.md), [modules.md](../functional/modules.md) +2 | Tested + documented |
| `infrastructure/systemd/veyrs-modules-sync.timer` | [DEPLOYMENT.md](../DEPLOYMENT.md), [HIGH_AVAILABILITY.md](../HIGH_AVAILABILITY.md), [SYSTEM_MANUAL.md](../SYSTEM_MANUAL.md), [deployment.md](../architecture/deployment.md) +8 | Tested + documented |
| `infrastructure/systemd/veyrs-responder.service` | [processes.md](../dev/processes.md), [automation.md](../integrations/automation.md), [sentinel-isolation.md](../security/sentinel-isolation.md) | Documented |
| `infrastructure/systemd/veyrs-responder.timer` | [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md), [deployment.md](../architecture/deployment.md), [overview.md](../architecture/overview.md), [overview.md](../dev/overview.md) +5 | Documented |
| `infrastructure/systemd/veyrs-retention.service` | [hardening.md](../security/hardening.md) | Tested + documented |
| `infrastructure/systemd/veyrs-retention.timer` | [diagnostics.md](../functional/diagnostics.md), [services.md](../operations/services.md), [hardening.md](../security/hardening.md) | Tested + documented |
| `infrastructure/systemd/veyrs-scanner.service` | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [SYSTEM_MANUAL.md](../SYSTEM_MANUAL.md), [processes.md](../dev/processes.md), [agents.md](../functional/agents.md) +1 | Tested + documented |
| `infrastructure/systemd/veyrs-soar-worker.service` | [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [missing-tests.md](../dev/missing-tests.md), [overview.md](../dev/overview.md), [processes.md](../dev/processes.md) +2 | Documented |
| `infrastructure/systemd/veyrs-tls-sync.service` | [processes.md](../dev/processes.md), [web-certificate.md](../functional/web-certificate.md), [automation.md](../integrations/automation.md), [risk-register.md](../security/risk-register.md) | Tested + documented |
| `infrastructure/systemd/veyrs-tls-sync.timer` | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [SYSTEM_MANUAL.md](../SYSTEM_MANUAL.md), [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md) +11 | Tested + documented |
| `infrastructure/systemd/veyrs-updater.path` | [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [SECURITY.md](../SECURITY.md), [SYSTEM_MANUAL.md](../SYSTEM_MANUAL.md), [TECHNICAL_REQUIREMENTS.md](../TECHNICAL_REQUIREMENTS.md) +11 | Documented |
| `infrastructure/systemd/veyrs-updater.service` | [SECURITY.md](../SECURITY.md), [SYSTEM_MANUAL.md](../SYSTEM_MANUAL.md), [deployment.md](../architecture/deployment.md), [processes.md](../dev/processes.md) +6 | Tested + documented |
| `install.sh` | [ADMIN_GUIDE.md](../ADMIN_GUIDE.md), [API.md](../API.md), [ARCHITECTURE.md](../ARCHITECTURE.md), [DATABASE.md](../DATABASE.md) +54 | Tested + documented |
| `integrations/fleet-import/collect_fleet.py` | [data-flows.md](../architecture/data-flows.md), [itsm-and-webhooks.md](../integrations/itsm-and-webhooks.md) | Documented |
| `integrations/veyrs-agent/local_scanner.py` | [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [processes.md](../dev/processes.md), [agents.md](../functional/agents.md), [services.md](../operations/services.md) | Tested + documented |
| `integrations/veyrs-agent/veyrs_agent.py` | [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [USER_MANUAL.md](../USER_MANUAL.md), [c4.md](../architecture/c4.md), [data-flows.md](../architecture/data-flows.md) +17 | Tested + documented |
| `integrations/veyrs-agent/veyrs_easm.py` | [README.md](../functional/README.md), [easm.md](../functional/easm.md), [agent.md](../integrations/agent.md) | Documented |
| `scripts/README.md` | [API.md](../API.md), [APP_FLOW.md](../APP_FLOW.md), [BRAND.md](../BRAND.md), [DATABASE.md](../DATABASE.md) +59 | Tested + documented |
| `scripts/backup.sh` | [DATABASE.md](../DATABASE.md), [DEVELOPMENT.md](../DEVELOPMENT.md), [DISASTER_RECOVERY.md](../DISASTER_RECOVERY.md), [SYSTEM_MANUAL.md](../SYSTEM_MANUAL.md) +13 | Tested + documented |
| `scripts/check-docs-links.py` | [README.md](../audit/README.md), [risks-and-debt.md](../audit/risks-and-debt.md), [guide.md](../dev/guide.md), [maintenance.md](../dev/maintenance.md) +5 | Tested + documented |
| `scripts/check-docs-refs.py` | [README.md](../audit/README.md), [risks-and-debt.md](../audit/risks-and-debt.md), [console-ui.md](../design/console-ui.md), [guide.md](../dev/guide.md) +6 | Tested + documented |
| `scripts/ci.sh` | [CONTRIBUTING.md](../CONTRIBUTING.md), [TESTING_GUIDE.md](../TESTING_GUIDE.md), [risks-and-debt.md](../audit/risks-and-debt.md), [audit.md](../dev/audit.md) +8 | Tested + documented |
| `scripts/devref-collect.py` | [README.md](../dev/README.md), [audit.md](../dev/audit.md), [database.md](../dev/database.md), [guide.md](../dev/guide.md) +2 | Documented |
| `scripts/freeze-deps.sh` | [SECURITY.md](../SECURITY.md), [dependencies.md](../architecture/dependencies.md), [audit.md](../dev/audit.md), [guide.md](../dev/guide.md) +4 | Tested + documented |
| `scripts/gen-reference-docs.py` | [README.md](../audit/README.md), [failed-tests.md](../dev/failed-tests.md), [guide.md](../dev/guide.md), [maintenance.md](../dev/maintenance.md) +3 | Tested + documented |
| `scripts/gen-schema-doc.py` | [DATABASE.md](../DATABASE.md), [DEVELOPMENT.md](../DEVELOPMENT.md), [SYSTEM_MANUAL.md](../SYSTEM_MANUAL.md), [README.md](../audit/README.md) +8 | Tested + documented |
| `scripts/grc-build-catalogs.py` | [missing-tests.md](../dev/missing-tests.md), [grc.md](../functional/grc.md) | Documented |
| `scripts/i18n-check.py` | [guide.md](../dev/guide.md), [testing.md](../dev/testing.md), [i18n.md](../functional/i18n.md) | Tested + documented |
| `scripts/i18n-extract-api.py` | [guide.md](../dev/guide.md), [i18n.md](../functional/i18n.md) | Tested + documented |
| `scripts/i18n-extract.py` | [guide.md](../dev/guide.md), [testing.md](../dev/testing.md), [i18n.md](../functional/i18n.md), [modules.md](../functional/modules.md) | Tested + documented |
| `scripts/ip-guard.sh` | [README.md](../audit/README.md), [testing.md](../dev/testing.md), [release.md](../operations/release.md), [coverage-matrix.md](../testing/coverage-matrix.md) +1 | Tested + documented |
| `scripts/manual-shots.py` | [DESIGN_SYSTEM.md](../DESIGN_SYSTEM.md) | Documented |
| `scripts/migrate-service-user.sh` | [processes.md](../dev/processes.md), [security.md](../dev/security.md), [overview.md](../executive/overview.md), [services.md](../operations/services.md) +3 | Tested + documented |
| `scripts/osv-check.py` | [SECURITY.md](../SECURITY.md), [THREAT_MODEL.md](../THREAT_MODEL.md), [dependencies.md](../architecture/dependencies.md), [audit.md](../dev/audit.md) +6 | Tested + documented |
| `scripts/public-export.sh` | [README.md](../audit/README.md), [risks-and-debt.md](../audit/risks-and-debt.md), [audit.md](../dev/audit.md), [failed-tests.md](../dev/failed-tests.md) +8 | Tested + documented |
| `scripts/publish-console.sh` | [guide.md](../dev/guide.md), [modules.md](../functional/modules.md) | Tested + documented |
| `scripts/publish-github.sh` | [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [SECURITY.md](../SECURITY.md), [TESTING_GUIDE.md](../TESTING_GUIDE.md), [failed-tests.md](../dev/failed-tests.md) +6 | Tested + documented |
| `scripts/publish-images.sh` | [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [SECURITY.md](../SECURITY.md), [updates.md](../functional/updates.md), [release.md](../operations/release.md) +1 | Tested + documented |
| `scripts/publish-sites.sh` | [BRAND.md](../BRAND.md), [DESIGN_SYSTEM.md](../DESIGN_SYSTEM.md), [TESTING_GUIDE.md](../TESTING_GUIDE.md), [c4.md](../architecture/c4.md) +9 | Tested + documented |
| `scripts/render-diagrams.py` | [TESTING_GUIDE.md](../TESTING_GUIDE.md), [README.md](../audit/README.md), [guide.md](../dev/guide.md), [maintenance.md](../dev/maintenance.md) +1 | Tested + documented |
| `scripts/restore.sh` | [DATABASE.md](../DATABASE.md), [DEVELOPMENT.md](../DEVELOPMENT.md), [DISASTER_RECOVERY.md](../DISASTER_RECOVERY.md), [SYSTEM_MANUAL.md](../SYSTEM_MANUAL.md) +9 | Tested + documented |
| `scripts/sbom.sh` | [SECURITY.md](../SECURITY.md), [THREAT_MODEL.md](../THREAT_MODEL.md), [dependencies.md](../architecture/dependencies.md), [guide.md](../dev/guide.md) +3 | Tested + documented |
| `scripts/send-digest.sh` | [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [SYSTEM_MANUAL.md](../SYSTEM_MANUAL.md), [deployment.md](../architecture/deployment.md), [risks-and-debt.md](../audit/risks-and-debt.md) +4 | Tested + documented |
| `scripts/sync-intel.sh` | [ARCHITECTURE.md](../ARCHITECTURE.md), [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [SYSTEM_MANUAL.md](../SYSTEM_MANUAL.md), [c4.md](../architecture/c4.md) +27 | Tested + documented |
| `scripts/test-docker-stack.sh` | [DEVELOPMENT.md](../DEVELOPMENT.md), [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [testing.md](../dev/testing.md), [release.md](../operations/release.md) | Tested + documented |
| `scripts/test-publish-github.sh` | [TESTING_GUIDE.md](../TESTING_GUIDE.md), [failed-tests.md](../dev/failed-tests.md), [testing.md](../dev/testing.md), [release.md](../operations/release.md) +2 | Tested + documented |
| `scripts/test-setup-docker.sh` | [testing.md](../dev/testing.md), [release.md](../operations/release.md) | Documented |
| `scripts/test.sh` | [CONTRIBUTING.md](../CONTRIBUTING.md), [DEVELOPMENT.md](../DEVELOPMENT.md), [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [SECURITY.md](../SECURITY.md) +17 | Tested + documented |
| `scripts/third-party-notices.py` | [release.md](../operations/release.md) | Tested + documented |
| `scripts/verify-release.sh` | [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [SECURITY.md](../SECURITY.md), [SYSTEM_MANUAL.md](../SYSTEM_MANUAL.md), [failed-tests.md](../dev/failed-tests.md) +9 | Tested + documented |
| `scripts/veyrs-docker-updater.sh` | [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [SECURITY.md](../SECURITY.md), [c4.md](../architecture/c4.md), [processes.md](../dev/processes.md) +6 | Tested + documented |
| `scripts/veyrs-offline-update.sh` | [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [updates.md](../functional/updates.md), [release.md](../operations/release.md), [upgrade-rollback.md](../operations/upgrade-rollback.md) +1 | Tested + documented |
| `scripts/veyrs-updater.sh` | [SECURITY.md](../SECURITY.md), [SYSTEM_MANUAL.md](../SYSTEM_MANUAL.md), [c4.md](../architecture/c4.md), [missing-tests.md](../dev/missing-tests.md) +10 | Tested + documented |
| `site/atomic_swap.py` | [sites.md](../frontend/sites.md), [services.md](../operations/services.md) | Tested + documented |
| `site/build.py` | [ARCHITECTURE.md](../ARCHITECTURE.md), [BRAND.md](../BRAND.md), [DESIGN_SYSTEM.md](../DESIGN_SYSTEM.md), [DEVELOPMENT.md](../DEVELOPMENT.md) +20 | Tested + documented |
| `site/web/build_web.py` | [ARCHITECTURE.md](../ARCHITECTURE.md), [BRAND.md](../BRAND.md), [DESIGN_SYSTEM.md](../DESIGN_SYSTEM.md), [SECURITY.md](../SECURITY.md) +9 | Tested + documented |
| `veyrs-setup.sh` | [DEPLOYMENT.md](../DEPLOYMENT.md), [DOCKER_COMPOSE_MANUAL.md](../DOCKER_COMPOSE_MANUAL.md), [SECURITY.md](../SECURITY.md), [SYSTEM_MANUAL.md](../SYSTEM_MANUAL.md) +24 | Tested + documented |

## Test files

299 files, 3688 test functions (parametrised cases count once).

| Test file | Tests |
|---|---|
| `tests/test_accepted_risk_01080.py` | 10 |
| `tests/test_account_security_0440.py` | 13 |
| `tests/test_agent_devices_01250.py` | 10 |
| `tests/test_ai_connection_test.py` | 23 |
| `tests/test_ai_token_auth.py` | 24 |
| `tests/test_alert_telegram_0941.py` | 3 |
| `tests/test_api_display_i18n.py` | 10 |
| `tests/test_api_key_owner.py` | 4 |
| `tests/test_api_unit.py` | 2 |
| `tests/test_api_validation_0930.py` | 12 |
| `tests/test_appsec_ingest.py` | 8 |
| `tests/test_appsec_parsers.py` | 21 |
| `tests/test_art_import_connector_01230.py` | 4 |
| `tests/test_artex_decision.py` | 5 |
| `tests/test_artex_import.py` | 9 |
| `tests/test_asset_aliases_01130.py` | 4 |
| `tests/test_asset_bulk_edit_0990.py` | 5 |
| `tests/test_asset_catalog_0970.py` | 6 |
| `tests/test_asset_device_sync_01090.py` | 4 |
| `tests/test_asset_records_0640.py` | 6 |
| `tests/test_asset_refs_tenant.py` | 2 |
| `tests/test_asset_source_clear_0620.py` | 6 |
| `tests/test_asset_source_preview.py` | 12 |
| `tests/test_asset_source_relink_01101.py` | 2 |
| `tests/test_asset_source_schedule_01060.py` | 8 |
| `tests/test_audit_0122_a.py` | 21 |
| `tests/test_audit_0122_b1.py` | 17 |
| `tests/test_audit_0122_b2.py` | 21 |
| `tests/test_audit_0122_c1.py` | 20 |
| `tests/test_audit_0122_c2.py` | 15 |
| `tests/test_audit_rls.py` | 7 |
| `tests/test_backend_i18n.py` | 9 |
| `tests/test_background_jobs_0680.py` | 12 |
| `tests/test_bell_follows_teams_0921.py` | 2 |
| `tests/test_card_header_wraps_0891.py` | 2 |
| `tests/test_cli_logging_0930.py` | 6 |
| `tests/test_client_address.py` | 8 |
| `tests/test_cmdb_os_cve_0770.py` | 5 |
| `tests/test_cmdb_os_fallbacks_0771.py` | 5 |
| `tests/test_compliance_cards_aligned_0892.py` | 1 |
| `tests/test_compliance_global_builtin_0875.py` | 2 |
| `tests/test_console_api_drift_0930.py` | 5 |
| `tests/test_console_config_reorg_0430.py` | 11 |
| `tests/test_console_configure_frame.py` | 14 |
| `tests/test_console_contrast.py` | 6 |
| `tests/test_console_design_system.py` | 13 |
| `tests/test_console_dialog_payloads.py` | 10 |
| `tests/test_console_docs_link.py` | 7 |
| `tests/test_console_keyboard_a11y.py` | 7 |
| `tests/test_console_layout_classes.py` | 6 |
| `tests/test_console_mfa_policy.py` | 4 |
| `tests/test_console_nav_pin_bottom.py` | 6 |
| `tests/test_console_no_guide_0442.py` | 2 |
| `tests/test_console_platform.py` | 20 |
| `tests/test_console_readability_0391.py` | 4 |
| `tests/test_console_redesign_0370.py` | 9 |
| `tests/test_console_redesign_0380.py` | 6 |
| `tests/test_console_redesign_0450_charts.py` | 16 |
| `tests/test_console_redesign_0450_lists.py` | 22 |
| `tests/test_console_redesign_0450_shell.py` | 22 |
| `tests/test_console_settings_0490.py` | 5 |
| `tests/test_console_settings_search_0985.py` | 4 |
| `tests/test_console_vhost_names.py` | 5 |
| `tests/test_container_images.py` | 19 |
| `tests/test_container_stack.py` | 27 |
| `tests/test_cvss_official.py` | 6 |
| `tests/test_dashboard_charts_0841.py` | 3 |
| `tests/test_dashboard_grid_0844.py` | 3 |
| `tests/test_dashboard_sla_0852.py` | 2 |
| `tests/test_devref.py` | 4 |
| `tests/test_diagnostics.py` | 22 |
| `tests/test_digest_channels_0930.py` | 1 |
| `tests/test_distro_version_normalisation.py` | 12 |
| `tests/test_docker_backup_verify.py` | 3 |
| `tests/test_docker_web_tls.py` | 25 |
| `tests/test_docker_web_update.py` | 16 |
| `tests/test_docs_are_current.py` | 12 |
| `tests/test_docs_center.py` | 20 |
| `tests/test_docs_center_product_pages_0933.py` | 5 |
| `tests/test_docs_diagrams.py` | 2 |
| `tests/test_docs_reference_is_current.py` | 1 |
| `tests/test_docs_worked_example.py` | 4 |
| `tests/test_engagement_admin_0930.py` | 7 |
| `tests/test_environmental_rescore_0980.py` | 6 |
| `tests/test_epss_retention.py` | 8 |
| `tests/test_executable_bits.py` | 1 |
| `tests/test_export_binary_guard.py` | 6 |
| `tests/test_findings_column_filters_0780.py` | 5 |
| `tests/test_findings_follow_asset_team_0770.py` | 3 |
| `tests/test_findings_grouped_filters_0810.py` | 4 |
| `tests/test_findings_groups_0480.py` | 8 |
| `tests/test_fix_api.py` | 34 |
| `tests/test_fix_auth.py` | 43 |
| `tests/test_fix_deploy.py` | 39 |
| `tests/test_fix_deps.py` | 7 |
| `tests/test_fix_ingest.py` | 27 |
| `tests/test_fix_sla.py` | 45 |
| `tests/test_forge_link_01270.py` | 2 |
| `tests/test_grc_modules_0900.py` | 5 |
| `tests/test_import_review_late_cve.py` | 8 |
| `tests/test_inbox_si0018_0020.py` | 14 |
| `tests/test_installer_dry_run_guard.py` | 5 |
| `tests/test_installer_module_units.py` | 5 |
| `tests/test_installer_offline_packages.py` | 5 |
| `tests/test_installer_timers.py` | 6 |
| `tests/test_installers_api_role_0960.py` | 7 |
| `tests/test_intake_assign_01010.py` | 4 |
| `tests/test_intel_refresh_0590.py` | 17 |
| `tests/test_intel_timeline_steps_0843.py` | 2 |
| `tests/test_ip_guard_survives_export.py` | 3 |
| `tests/test_ips_coverage_01290.py` | 6 |
| `tests/test_job_link_0740.py` | 5 |
| `tests/test_list_defaults_0830.py` | 3 |
| `tests/test_local_scanner_01110.py` | 10 |
| `tests/test_login_error_message.py` | 7 |
| `tests/test_mod_attack_paths_api.py` | 8 |
| `tests/test_mod_attack_paths_graph.py` | 8 |
| `tests/test_mod_bizservices_api.py` | 9 |
| `tests/test_mod_cases.py` | 10 |
| `tests/test_mod_changes.py` | 7 |
| `tests/test_mod_cloud_analyzers.py` | 9 |
| `tests/test_mod_cloud_api.py` | 11 |
| `tests/test_mod_dashboards.py` | 8 |
| `tests/test_mod_dashboards_reports.py` | 11 |
| `tests/test_mod_detection_alerts.py` | 7 |
| `tests/test_mod_detection_api.py` | 7 |
| `tests/test_mod_detection_engine.py` | 10 |
| `tests/test_mod_detection_sigma.py` | 15 |
| `tests/test_mod_dns_review.py` | 12 |
| `tests/test_mod_dns_review_engine.py` | 19 |
| `tests/test_mod_easm_api.py` | 14 |
| `tests/test_mod_easm_engine.py` | 14 |
| `tests/test_mod_events_config.py` | 11 |
| `tests/test_mod_events_ingest.py` | 16 |
| `tests/test_mod_events_parsers.py` | 48 |
| `tests/test_mod_events_perf.py` | 1 |
| `tests/test_mod_events_rba.py` | 6 |
| `tests/test_mod_events_storage.py` | 17 |
| `tests/test_mod_events_vql.py` | 24 |
| `tests/test_mod_grc_evidence.py` | 9 |
| `tests/test_mod_grc_library.py` | 9 |
| `tests/test_mod_grc_workflow.py` | 9 |
| `tests/test_mod_hunting.py` | 9 |
| `tests/test_mod_identity_api.py` | 6 |
| `tests/test_mod_identity_collect.py` | 13 |
| `tests/test_mod_intel_plus_api.py` | 3 |
| `tests/test_mod_intel_plus_feeds.py` | 13 |
| `tests/test_mod_intel_plus_lifecycle.py` | 6 |
| `tests/test_mod_intel_plus_scoring.py` | 11 |
| `tests/test_mod_ip_blocking.py` | 56 |
| `tests/test_mod_remediation_plus.py` | 11 |
| `tests/test_mod_sbom_api.py` | 18 |
| `tests/test_mod_sbom_cli.py` | 2 |
| `tests/test_mod_sbom_parsers.py` | 11 |
| `tests/test_mod_secrets_exposure_api.py` | 16 |
| `tests/test_mod_secrets_exposure_masking.py` | 1 |
| `tests/test_mod_secrets_exposure_rules.py` | 9 |
| `tests/test_mod_sentinel_api.py` | 14 |
| `tests/test_mod_sentinel_controls.py` | 11 |
| `tests/test_mod_sentinel_pipeline.py` | 10 |
| `tests/test_mod_sentinel_responder.py` | 18 |
| `tests/test_mod_soar_api.py` | 6 |
| `tests/test_mod_soar_dag.py` | 9 |
| `tests/test_mod_soar_engine.py` | 14 |
| `tests/test_mod_soar_expr.py` | 9 |
| `tests/test_mod_tip_api.py` | 7 |
| `tests/test_mod_tip_feeds.py` | 8 |
| `tests/test_mod_tip_matching.py` | 8 |
| `tests/test_mod_tip_normalize.py` | 10 |
| `tests/test_mod_tip_perf.py` | 1 |
| `tests/test_mod_tip_platform.py` | 6 |
| `tests/test_mod_tip_stix.py` | 6 |
| `tests/test_mod_ueba_pipeline.py` | 6 |
| `tests/test_mod_ueba_stats.py` | 9 |
| `tests/test_mod_xdr.py` | 10 |
| `tests/test_nav_reporting_order_0874.py` | 1 |
| `tests/test_net_guard_pinning.py` | 6 |
| `tests/test_netbox_password_auth.py` | 9 |
| `tests/test_netbox_reader_0670.py` | 8 |
| `tests/test_netbox_sync_scope_0730.py` | 4 |
| `tests/test_netbox_template_0660.py` | 11 |
| `tests/test_netbox_test_preview_0600.py` | 9 |
| `tests/test_netbox_tree_0650.py` | 2 |
| `tests/test_nvd_api_key.py` | 5 |
| `tests/test_nvd_rejects.py` | 5 |
| `tests/test_org_slug_mfa_methods_0520.py` | 12 |
| `tests/test_organizations_01010.py` | 16 |
| `tests/test_outbound_proxy.py` | 16 |
| `tests/test_page_help_0910.py` | 4 |
| `tests/test_password_rotation_0450.py` | 10 |
| `tests/test_phase10_hardening.py` | 27 |
| `tests/test_phase15_api.py` | 19 |
| `tests/test_phase15_parsers.py` | 24 |
| `tests/test_phase15_unified_ingest.py` | 35 |
| `tests/test_phase16_agents.py` | 30 |
| `tests/test_phase16_runner.py` | 12 |
| `tests/test_phase17_itsm_inbound.py` | 22 |
| `tests/test_phase18_hardening.py` | 18 |
| `tests/test_phase19_coverage.py` | 12 |
| `tests/test_phase20_artifact_identity.py` | 12 |
| `tests/test_phase21_inventory_correlation.py` | 28 |
| `tests/test_phase24_dependencies.py` | 15 |
| `tests/test_phase24_mfa.py` | 19 |
| `tests/test_phase25_cwe_catalog.py` | 22 |
| `tests/test_phase26_scope.py` | 24 |
| `tests/test_phase26_team_ownership.py` | 14 |
| `tests/test_phase27_team_dashboard.py` | 11 |
| `tests/test_phase28_sla_scope.py` | 23 |
| `tests/test_phase2_core.py` | 28 |
| `tests/test_phase30_scanner_page.py` | 17 |
| `tests/test_phase31_console_wiring.py` | 5 |
| `tests/test_phase32_nav_collapsed.py` | 5 |
| `tests/test_phase33_scanner_connectors.py` | 23 |
| `tests/test_phase34_inventory_and_scanning.py` | 25 |
| `tests/test_phase35_operability.py` | 47 |
| `tests/test_phase36_disposition.py` | 45 |
| `tests/test_phase37_estate_lens.py` | 15 |
| `tests/test_phase38_dashboard_preference.py` | 19 |
| `tests/test_phase39_scanning_nav.py` | 17 |
| `tests/test_phase3_intel.py` | 27 |
| `tests/test_phase3_risk.py` | 24 |
| `tests/test_phase40_asset_sources.py` | 50 |
| `tests/test_phase41_directory_auth.py` | 54 |
| `tests/test_phase42_console_screens.py` | 7 |
| `tests/test_phase42_netbox_and_team_import.py` | 29 |
| `tests/test_phase43_jira.py` | 29 |
| `tests/test_phase44_confluence.py` | 25 |
| `tests/test_phase45_ticketing_mode.py` | 20 |
| `tests/test_phase46_risk_register.py` | 24 |
| `tests/test_phase47_risk_matrix.py` | 7 |
| `tests/test_phase48_secret_vault.py` | 48 |
| `tests/test_phase49_fix_plan.py` | 28 |
| `tests/test_phase4_itsm.py` | 22 |
| `tests/test_phase50_report_builder.py` | 37 |
| `tests/test_phase51_attribution.py` | 20 |
| `tests/test_phase52_release_signing.py` | 24 |
| `tests/test_phase52_updates.py` | 36 |
| `tests/test_phase53_system_inventory.py` | 17 |
| `tests/test_phase54_mfa_methods.py` | 17 |
| `tests/test_phase55_local_update.py` | 22 |
| `tests/test_phase56_platform_admin.py` | 4 |
| `tests/test_phase57_radius.py` | 15 |
| `tests/test_phase58_oidc.py` | 11 |
| `tests/test_phase59_cve_exposure.py` | 8 |
| `tests/test_phase5_intel_docs.py` | 27 |
| `tests/test_phase6_ai.py` | 61 |
| `tests/test_phase7_compliance.py` | 41 |
| `tests/test_phase8_integrations.py` | 43 |
| `tests/test_phase9_reporting.py` | 34 |
| `tests/test_platform_admin_role.py` | 8 |
| `tests/test_platform_integration.py` | 13 |
| `tests/test_platform_jobs.py` | 7 |
| `tests/test_platform_modules.py` | 18 |
| `tests/test_platform_units.py` | 6 |
| `tests/test_report_catalogue_rows_0873.py` | 1 |
| `tests/test_restore_as_superuser.py` | 8 |
| `tests/test_role_ceiling.py` | 3 |
| `tests/test_role_guide_01012.py` | 4 |
| `tests/test_role_help_01011.py` | 3 |
| `tests/test_rows_per_page_01000.py` | 5 |
| `tests/test_satom_attacks_01240.py` | 4 |
| `tests/test_satom_fleet_01310.py` | 6 |
| `tests/test_satom_link_0790.py` | 4 |
| `tests/test_satom_nuclei.py` | 6 |
| `tests/test_schema_reconcile.py` | 4 |
| `tests/test_schema_steps.py` | 4 |
| `tests/test_sec08_api_role_0940.py` | 2 |
| `tests/test_secret_rekey.py` | 10 |
| `tests/test_section_export_0860.py` | 8 |
| `tests/test_setup_docker_env_upgrade.py` | 7 |
| `tests/test_shared_settings_01010.py` | 10 |
| `tests/test_site_i18n.py` | 16 |
| `tests/test_site_latest_release_0931.py` | 3 |
| `tests/test_site_render.py` | 21 |
| `tests/test_swiss_frameworks_0890.py` | 4 |
| `tests/test_sync_intel_script.py` | 6 |
| `tests/test_sync_schedule_01070.py` | 10 |
| `tests/test_synced_columns_0750.py` | 5 |
| `tests/test_table_format_0505.py` | 8 |
| `tests/test_team_contacts_0710.py` | 6 |
| `tests/test_teams_explorer_0700.py` | 4 |
| `tests/test_ticket_board_default_0820.py` | 4 |
| `tests/test_ticket_comment_threads_0870.py` | 2 |
| `tests/test_ticket_cve_sync_01120.py` | 7 |
| `tests/test_ticket_detail_device_0850.py` | 4 |
| `tests/test_ticket_device_filter_01140.py` | 3 |
| `tests/test_ticket_groups_0800.py` | 4 |
| `tests/test_ticket_picks_0840.py` | 5 |
| `tests/test_trust_store.py` | 15 |
| `tests/test_typed_bodies_0930.py` | 2 |
| `tests/test_update_dir_modes_0721.py` | 2 |
| `tests/test_update_methods.py` | 27 |
| `tests/test_user_teams_0720.py` | 2 |
| `tests/test_vendor_advisories_0630.py` | 14 |
| `tests/test_web_tls.py` | 23 |
| `tests/test_webhooks_templates_0930.py` | 8 |
| `tests/test_widen_columns.py` | 2 |
| `tests/test_write_paths.py` | 6 |
| `tests/test_xdr_host_context_0901.py` | 2 |
