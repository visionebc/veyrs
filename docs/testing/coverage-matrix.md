---
title: Test coverage matrix
purpose: Show, per API tag and per backend module, which tests reference it and how many test functions the suite holds, with a measurable API test-reference ratio.
scope: Static, text-based reference coverage of routes, services and test files; it is not line or branch coverage and does not say a referenced route is well tested.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [tests/, site/devref/data/routes.json, backend/veyrs/services/, backend/veyrs/security/, backend/veyrs/engines/]
related: [testing/strategy.md, testing/critical-flows.md, testing/known-issues.md, api/reference/administration.md, reference/inventory.md]
---

# Test coverage matrix

> [!IMPORTANT]
> This is **reference coverage**, not execution coverage. No coverage tool runs by default (`pytest.ini`, `scripts/test.sh`; an on-demand `.coveragerc` exists since 0.41.0). A route counts as "referenced" when a test contains its path as a string; that shows a test *mentions* it, not that every branch is exercised. Measured line and branch coverage exists for the full run of 2026-12-19 (0.90.1): statements 85.0 %, branches 72.5 % ([Developer documentation: coverage](../dev/testing.md)).
>
> Re-checked at 0.91.0: the route table is unchanged since 0.90.1, and the test changes since then add `test_page_help_0910.py` (no API path), replace one Docs Center test and edit comments and docstrings only, so the route and module figures below, measured at 0.90.1, hold at 0.91.0. The test-function counts are recounted at 0.91.0.
>
> **Not re-measured at 0.93.0.** 0.92.x and 0.93.0 added routes (outbound webhooks, notification template overrides, asset groups, engagement edit and delete, among others) and twelve test files, so the figures below describe 0.91.0; the current totals of test modules and functions are in the [test strategy](strategy.md#shape-of-the-suite).

## Method

1. **Test functions.** `ast.parse` over every `tests/*.py`; every function (module level or inside a class) whose name starts with `test_` is counted. "Expanded" multiplies by the length of a literal list/tuple passed to `@pytest.mark.parametrize` (a variable argument counts once; see [strategy](strategy.md#dynamic-parametrization)). Result at 0.91.0: **244 modules, 3,134 functions, 3,699 expanded** (0.90.1: 242, 3,129, 3,694; 0.39.1: 94, 1,643, 1,831).
2. **Route reference.** All 907 operations from `site/devref/data/routes.json` (method + path + first tag; 336 at 0.39.1 from `extract/routes.json`). Every string literal and f-string in `tests/*.py` is extracted, each `{expression}` and each `{param}` is normalised to `{}`, and a route is *referenced* if its path (without the `/api/v1` prefix) occurs in some literal, ending at the end of the literal or before `?`/`#`. The match is **by path only, not by HTTP method**: a test that only `GET`s a collection also marks its `POST` as referenced.
3. **Weak reference.** For routes with no strict match, a literal containing `/<last static segment>` (for example `/rescore`). This catches paths built by concatenation (`QUERIES + "/x"`) but also false positives.
4. **No reference.** Neither strict nor weak.

Limits: a path assembled from variables is invisible to step 2, so the strict ratio is a *lower bound*; the weak pass is an *upper bound*. Service-level tests (calling `veyrs.services.*` directly, as the agent and AI-gateway tests do) are invisible to the route measure by construction.

## API test-reference ratio

Total **907 operations** at 0.90.1 and 0.91.0: **371 strictly referenced (40.9%)**, 503 weakly referenced (55.5%), **33 with no reference of any kind (3.6%)**. Bounds: 40.9% (lower) to 96.4% (upper). At 0.39.1 the figures were 336 routes, 259 strict (77.1%), 41 weak, 36 none.

The strict ratio fell because the optional modules added since 0.47.0 (GRC, XDR, detection, cases, SBOM, cloud security, ...) are tested with paths built from a prefix constant (`f"{BASE}/..."`), which this text method cannot match; their routes land in the weak bucket. Read the weak column for those tags as "probably exercised, not proven by path". Every route additionally passes through `test_phase10_hardening.py::test_every_route_is_protected` (authorization walk over the live route table) and `test_phase2_core.py::test_openapi_documents_every_route`, which are not path-literal references.

| Tag | Routes | Strictly referenced | Ratio | Weak only | No reference | Main test modules (by routes matched) |
|---|---|---|---|---|---|---|
| [Attack paths](../api/reference/attack-paths.md) | 17 | 0 | 0% | 17 | 0 |  |
| [Business services](../api/reference/business-services.md) | 20 | 2 | 10% | 18 | 0 | `mod_bizservices_api` |
| [Change management](../api/reference/change-management.md) | 22 | 0 | 0% | 20 | 2 |  |
| [EASM](../api/reference/easm.md) | 21 | 0 | 0% | 20 | 1 |  |
| [GRC](../api/reference/grc.md) | 41 | 0 | 0% | 40 | 1 |  |
| [Remediation intelligence](../api/reference/remediation-intelligence.md) | 17 | 1 | 5% | 15 | 1 | `api_display_i18n` |
| [Security events](../api/reference/security-events.md) | 25 | 3 | 12% | 22 | 0 | `mod_events_vql` |
| [Security orchestration](../api/reference/security-orchestration.md) | 30 | 2 | 6% | 28 | 0 | `api_display_i18n`, `phase10_hardening` |
| [Sentinel](../api/reference/sentinel.md) | 38 | 4 | 10% | 32 | 2 | `api_display_i18n`, `phase10_hardening` |
| [Threat hunting](../api/reference/threat-hunting.md) | 22 | 6 | 27% | 16 | 0 | `mod_tip_platform`, `platform_integration` |
| [Threat intelligence platform](../api/reference/threat-intelligence-platform.md) | 30 | 4 | 13% | 26 | 0 | `mod_tip_platform`, `mod_hunting` |
| [UEBA](../api/reference/ueba.md) | 13 | 1 | 7% | 12 | 0 | `mod_tip_platform` |
| [XDR](../api/reference/xdr.md) | 16 | 0 | 0% | 16 | 0 |  |
| [administration](../api/reference/administration.md) | 87 | 73 | 83% | 14 | 0 | `phase2_core`, `fix_api`, `phase10_hardening` |
| [agents](../api/reference/agents.md) | 22 | 16 | 72% | 3 | 3 | `phase16_agents`, `phase30_scanner_page`, `platform_modules` |
| [ai](../api/reference/ai.md) | 20 | 14 | 70% | 3 | 3 | `phase6_ai`, `phase10_hardening`, `ai_token_auth` |
| [asset sources](../api/reference/asset-sources.md) | 30 | 27 | 90% | 2 | 1 | `phase40_asset_sources`, `asset_source_clear_0620`, `netbox_template_0660` |
| [assets](../api/reference/assets.md) | 19 | 11 | 57% | 5 | 3 | `phase10_hardening`, `phase26_team_ownership`, `phase26_scope` |
| [authentication](../api/reference/authentication.md) | 24 | 23 | 95% | 0 | 1 | `fix_auth`, `phase10_hardening`, `account_security_0440` |
| [background jobs](../api/reference/background-jobs.md) | 4 | 4 | 100% | 0 | 0 | `background_jobs_0680` |
| [cases](../api/reference/cases.md) | 35 | 2 | 5% | 32 | 1 | `detection_support` |
| [cloud security](../api/reference/cloud-security.md) | 18 | 0 | 0% | 18 | 0 |  |
| [compliance](../api/reference/compliance.md) | 16 | 14 | 87% | 2 | 0 | `phase7_compliance`, `fix_api`, `phase10_hardening` |
| [cvss](../api/reference/cvss.md) | 9 | 6 | 66% | 1 | 2 | `phase2_core`, `phase35_operability` |
| [dashboards & reports](../api/reference/dashboards-reports.md) | 18 | 11 | 61% | 6 | 1 | `phase50_report_builder`, `phase26_scope`, `platform_modules` |
| [detection](../api/reference/detection.md) | 43 | 0 | 0% | 40 | 3 |  |
| [engagements](../api/reference/engagements.md) | 15 | 14 | 93% | 1 | 0 | `phase15_api` |
| [identity exposure](../api/reference/identity-exposure.md) | 13 | 0 | 0% | 13 | 0 |  |
| [integrations](../api/reference/integrations.md) | 25 | 17 | 68% | 7 | 1 | `phase33_scanner_connectors`, `phase8_integrations`, `phase10_hardening` |
| [intelligence & knowledge](../api/reference/intelligence-knowledge.md) | 20 | 16 | 80% | 0 | 4 | `write_paths`, `platform_modules`, `phase10_hardening` |
| [operations](../api/reference/operations.md) | 3 | 3 | 100% | 0 | 0 | `phase10_hardening`, `phase18_hardening`, `phase52_updates` |
| [policies](../api/reference/policies.md) | 20 | 17 | 85% | 3 | 0 | `phase28_sla_scope`, `phase10_hardening`, `write_paths` |
| [posture dashboards](../api/reference/posture-dashboards.md) | 17 | 3 | 17% | 14 | 0 | `mod_dashboards`, `api_display_i18n` |
| [risk register](../api/reference/risk-register.md) | 10 | 10 | 100% | 0 | 0 | `phase46_risk_register`, `phase47_risk_matrix`, `platform_modules` |
| [satom](../api/reference/satom.md) | 3 | 3 | 100% | 0 | 0 | `satom_link_0790` |
| [saved views](../api/reference/saved-views.md) | 4 | 4 | 100% | 0 | 0 | `phase36_disposition` |
| [sbom](../api/reference/sbom.md) | 20 | 0 | 0% | 20 | 0 |  |
| [secrets exposure](../api/reference/secrets-exposure.md) | 19 | 0 | 0% | 19 | 0 |  |
| [threat intelligence](../api/reference/threat-intelligence.md) | 25 | 10 | 40% | 12 | 3 | `phase59_cve_exposure`, `phase37_estate_lens`, `phase10_hardening` |
| [ticketing](../api/reference/ticketing.md) | 31 | 27 | 87% | 4 | 0 | `phase10_hardening`, `write_paths`, `ticket_groups_0800` |
| [vulnerability management](../api/reference/vulnerability-management.md) | 25 | 23 | 92% | 2 | 0 | `phase26_scope`, `vendor_advisories_0630`, `phase10_hardening` |

Rows sum to 907 (each operation is counted under its first tag). Tag names link to the generated API reference where a page of that name exists.

### Routes with no test reference of any kind (33)

No test names these paths, strictly or weakly. Some are exercised indirectly (for example through a service-level test or a path built from a variable that the method above cannot see); each needs a human check before being called untested.

- **Change management** (2): `GET /api/v1/changes/next-window`; `POST /api/v1/changes/requests/{change_id}/backout`
- **EASM** (1): `POST /api/v1/easm/changes/{change_id}/acknowledge`
- **GRC** (1): `GET /api/v1/grc/mappings`
- **Remediation intelligence** (1): `POST /api/v1/remediation/scripts/{script_id}/polish`
- **Sentinel** (2): `POST /api/v1/sentinel/actions/{action_id}/rollback`; `POST /api/v1/sentinel/peer/redelegate`
- **agents** (3): `POST /api/v1/agents/maintenance/reap`; `POST /api/v1/agents/self/jobs/{job_id}/fail`; `POST /api/v1/agents/{agent_id}/rotate-token`
- **ai** (3): `POST /api/v1/ai/cve/{cve_id}/analysis`; `POST /api/v1/ai/findings/{finding_id}/suggest-team`; `POST /api/v1/ai/findings/{finding_id}/ticket-draft`
- **asset sources** (1): `GET /api/v1/asset-sources/compare`
- **assets** (3): `DELETE /api/v1/assets/{asset_id}/products/{install_id}`; `GET /api/v1/assets/inventory/aliases`; `POST /api/v1/assets/{asset_id}/products`
- **authentication** (1): `POST /api/v1/auth/mfa/send-code`
- **cases** (1): `POST /api/v1/cases/{case_id}/escalate`
- **cvss** (2): `GET /api/v1/cvss/severity`; `POST /api/v1/cvss/compare`
- **dashboards & reports** (1): `GET /api/v1/dashboard/trends`
- **detection** (3): `GET /api/v1/detection/hits`; `GET /api/v1/detection/performance`; `GET /api/v1/detection/rules/{rule_id}/hits`
- **integrations** (1): `POST /api/v1/integrations/connectors/{connector_id}/push/{ticket_id}`
- **intelligence & knowledge** (4): `GET /api/v1/knowledge/{article_id}/publications`; `GET /api/v1/knowledge/{article_id}/revisions/{version}`; `GET /api/v1/search/semantic`; `POST /api/v1/intel/articles`
- **threat intelligence** (3): `GET /api/v1/intel/cve/{cve_id}/epss-history`; `GET /api/v1/intel/cves/{cve_id}/exploitability`; `GET /api/v1/intel/due`

### Routes with only a weak reference (503)

The last static path segment appears in a test, but not the full path. At 0.90.1 the list is too long to print usefully (503 operations); the per-tag counts are in the "Weak only" column above, and the generator logic is the method in steps 2-3. Likely exercised, not proven.

## Backend modules

Method: for each module under `backend/veyrs/{services,engines,security,intel}` and the top-level modules, the `ast` import map of each test file (`from veyrs.services import x as y`, `from veyrs.services.x import f`, `import veyrs.x as y`) gives **files importing the module**; **functions using it** counts `test_*` functions whose body uses the imported alias or a name imported from it. Imports made inside a test body are included; a module reached only through the HTTP API is **not** counted (so `0` does not mean untested: see the notes below the table). Recounted at 0.90.1 (124 modules). The optional feature packages under `backend/veyrs/features/` are outside this method's scope and are not listed; their tests are the `test_mod_*` files.

| Module | Test files importing | Test functions using |
|---|---|---|
| `veyrs` | 0 | 0 |
| `veyrs.__main__` | 0 | 0 |
| `veyrs.cli` | 17 | 25 |
| `veyrs.config` | 15 | 44 |
| `veyrs.db` | 154 | 720 |
| `veyrs.engines` | 0 | 0 |
| `veyrs.engines.cvss` | 2 | 5 |
| `veyrs.engines.cvss.common` | 0 | 0 |
| `veyrs.engines.cvss.v2` | 0 | 0 |
| `veyrs.engines.cvss.v3` | 0 | 0 |
| `veyrs.engines.cvss.v4` | 0 | 0 |
| `veyrs.engines.cvss.v4_tables` | 0 | 0 |
| `veyrs.engines.risk` | 3 | 31 |
| `veyrs.i18n` | 3 | 9 |
| `veyrs.i18n_catalogs` | 0 | 0 |
| `veyrs.intel` | 0 | 0 |
| `veyrs.intel.feeds` | 5 | 22 |
| `veyrs.main` | 10 | 8 |
| `veyrs.modules` | 25 | 32 |
| `veyrs.observability` | 3 | 8 |
| `veyrs.security` | 0 | 0 |
| `veyrs.security.account_codes` | 0 | 0 |
| `veyrs.security.agent_auth` | 1 | 1 |
| `veyrs.security.auth` | 15 | 10 |
| `veyrs.security.deps` | 3 | 3 |
| `veyrs.security.lockout` | 2 | 6 |
| `veyrs.security.mfa` | 3 | 15 |
| `veyrs.security.mfa_delivery` | 6 | 11 |
| `veyrs.security.permissions` | 4 | 4 |
| `veyrs.security.platform` | 1 | 2 |
| `veyrs.security.ratelimit` | 4 | 6 |
| `veyrs.security.scope` | 8 | 13 |
| `veyrs.security.secret_vault` | 1 | 3 |
| `veyrs.security.secrets` | 10 | 42 |
| `veyrs.security.tenant_guard` | 1 | 1 |
| `veyrs.services` | 0 | 0 |
| `veyrs.services.advisories` | 1 | 5 |
| `veyrs.services.agents` | 8 | 42 |
| `veyrs.services.ai` | 0 | 0 |
| `veyrs.services.ai.capabilities` | 2 | 9 |
| `veyrs.services.ai.gateway` | 4 | 16 |
| `veyrs.services.ai.guardrails` | 1 | 10 |
| `veyrs.services.ai.nlquery` | 1 | 7 |
| `veyrs.services.ai.providers` | 3 | 14 |
| `veyrs.services.ai.token_auth` | 1 | 13 |
| `veyrs.services.analytics` | 2 | 15 |
| `veyrs.services.appsec` | 1 | 2 |
| `veyrs.services.attribution` | 1 | 0 |
| `veyrs.services.audit` | 2 | 4 |
| `veyrs.services.autoticket` | 3 | 8 |
| `veyrs.services.background_jobs` | 1 | 1 |
| `veyrs.services.cmdb` | 15 | 87 |
| `veyrs.services.compliance` | 4 | 31 |
| `veyrs.services.correlation` | 15 | 26 |
| `veyrs.services.cvss_assist` | 1 | 6 |
| `veyrs.services.dedupe` | 5 | 17 |
| `veyrs.services.diagnostics` | 1 | 20 |
| `veyrs.services.digest` | 2 | 16 |
| `veyrs.services.docs` | 1 | 20 |
| `veyrs.services.documents` | 2 | 15 |
| `veyrs.services.endpoints` | 1 | 7 |
| `veyrs.services.engagements` | 7 | 23 |
| `veyrs.services.fix_plan` | 1 | 5 |
| `veyrs.services.importers` | 12 | 42 |
| `veyrs.services.importers.base` | 7 | 18 |
| `veyrs.services.importers.parsers` | 6 | 24 |
| `veyrs.services.importers.parsers_appsec` | 1 | 1 |
| `veyrs.services.importers.parsers_modern` | 2 | 4 |
| `veyrs.services.ingest_admin` | 3 | 4 |
| `veyrs.services.intel_pipeline` | 1 | 4 |
| `veyrs.services.intel_refresh` | 1 | 5 |
| `veyrs.services.intel_schedule` | 2 | 5 |
| `veyrs.services.intelligence` | 20 | 23 |
| `veyrs.services.inventory` | 6 | 21 |
| `veyrs.services.itsm` | 5 | 33 |
| `veyrs.services.itsm_inbound` | 3 | 6 |
| `veyrs.services.jobs` | 1 | 4 |
| `veyrs.services.ldap_auth` | 3 | 20 |
| `veyrs.services.mfa_admin` | 3 | 4 |
| `veyrs.services.mfa_policy` | 0 | 0 |
| `veyrs.services.module_units` | 1 | 1 |
| `veyrs.services.net_guard` | 6 | 9 |
| `veyrs.services.netbox_reader` | 3 | 1 |
| `veyrs.services.netbox_template` | 3 | 7 |
| `veyrs.services.network_requirements` | 3 | 9 |
| `veyrs.services.notifications` | 7 | 18 |
| `veyrs.services.num_filter` | 0 | 0 |
| `veyrs.services.nvd_backfill` | 1 | 5 |
| `veyrs.services.oidc_auth` | 2 | 1 |
| `veyrs.services.org_slug` | 1 | 2 |
| `veyrs.services.outbound_proxy` | 1 | 13 |
| `veyrs.services.password_policy` | 2 | 6 |
| `veyrs.services.priority_factors` | 6 | 11 |
| `veyrs.services.radius_auth` | 1 | 7 |
| `veyrs.services.remediation` | 1 | 0 |
| `veyrs.services.report_builder` | 1 | 8 |
| `veyrs.services.reporting` | 2 | 14 |
| `veyrs.services.retention` | 2 | 12 |
| `veyrs.services.risk` | 13 | 2 |
| `veyrs.services.risk_register` | 0 | 0 |
| `veyrs.services.risk_register_mode` | 0 | 0 |
| `veyrs.services.satom_link` | 0 | 0 |
| `veyrs.services.scanners` | 2 | 14 |
| `veyrs.services.scanning` | 2 | 6 |
| `veyrs.services.search` | 1 | 5 |
| `veyrs.services.secret_mask` | 2 | 3 |
| `veyrs.services.secret_storage` | 4 | 16 |
| `veyrs.services.sla` | 12 | 9 |
| `veyrs.services.software_inventory` | 1 | 10 |
| `veyrs.services.synced_fields` | 1 | 2 |
| `veyrs.services.team_import` | 4 | 14 |
| `veyrs.services.teams` | 0 | 0 |
| `veyrs.services.tenant_defaults` | 1 | 2 |
| `veyrs.services.threatintel` | 1 | 10 |
| `veyrs.services.tick` | 2 | 8 |
| `veyrs.services.ticketing` | 9 | 18 |
| `veyrs.services.ticketing_mode` | 1 | 0 |
| `veyrs.services.trust_store` | 2 | 10 |
| `veyrs.services.updates` | 5 | 45 |
| `veyrs.services.versions` | 6 | 22 |
| `veyrs.services.views` | 2 | 11 |
| `veyrs.services.web_tls` | 2 | 25 |
| `veyrs.services.workflow` | 6 | 11 |
| `veyrs.services.xmlsafe` | 1 | 2 |

Notes on the zeros and the surprises (checked by grepping the module name across `tests/`):

- `veyrs.security.agent_auth` — one test file imports it at 0.90.1; its behaviour (agent token is not a principal, tenant isolation of jobs) is exercised through `/agents/self/*` in `tests/test_phase16_agents.py::test_agent_token_is_not_a_principal` and `::test_enrol_queue_claim_and_submit_over_http`.
- `veyrs.services.risk_register` and `risk_register_mode` — covered over HTTP by `tests/test_phase46_risk_register.py` and `tests/test_phase47_risk_matrix.py` (no direct import).
- `veyrs.services.teams` — covered over HTTP (`test_phase26_team_ownership.py`, `test_phase26_scope.py`).
- `veyrs.services.risk` shows 13 files but only 2 functions: tests alias it as `risk_service` and call it mostly through helpers, not from the `test_*` body.
- `veyrs.db` appears in 154 files because it supplies `SessionLocal` and `set_tenant`; it is a dependency, not a coverage signal.
- The pure scoring engine `veyrs.engines.risk` is used by 31 functions in 3 files (mainly `tests/test_phase3_risk.py`); the `veyrs.engines.cvss.*` submodules show 0 because tests import the package; `veyrs.engines.cvss` is validated against 4,379 official vectors in `tests/test_cvss_official.py`.

## Test files

All 244 modules (0.91.0). "Fn" is the AST function count, "Exp." the count with literal parametrize expanded; the last column is the first sentence of the module docstring.

| File | Fn | Exp. | Module docstring |
|---|---|---|---|
| `test_account_security_0440.py` | 12 | 12 | 0.44.0 (owner request) -- account security. |
| `test_ai_token_auth.py` | 24 | 30 | AI providers that sign in and renew their token (session / OAuth 2.0). |
| `test_api_display_i18n.py` | 10 | 13 | API display text in the caller's language (docs/functional/i18n.md, "API display text"). |
| `test_api_unit.py` | 2 | 2 | The API unit must be able to start on a git-deployed node. |
| `test_appsec_ingest.py` | 8 | 8 | Application-security coverage through the unified ingest: OWASP/ASVS/CWE annotation, repository context, code-ownership routing, the code-owner API, and secret masking. |
| `test_appsec_parsers.py` | 21 | 36 | Parsers for the application-security toolchain, and the promise that adding them moved no existing scanner's identity. |
| `test_asset_records_0640.py` | 6 | 6 | 0.64.0 -- the staged records of an asset source can be read and promoted. |
| `test_asset_source_clear_0620.py` | 6 | 6 | 0.62.0: clear the data of an asset source; no transaction open while a source is read. |
| `test_asset_source_preview.py` | 12 | 12 | Asset sources: preview what a sync would stage, then import a chosen part. |
| `test_audit_rls.py` | 6 | 6 | The audit trails are tenant-isolated, and nothing that writes them breaks. |
| `test_backend_i18n.py` | 9 | 15 | Server-side i18n (veyrs/i18n.py): source-keyed catalogs, per-string fallback. |
| `test_background_jobs_0680.py` | 11 | 11 | 0.68.0 -- every console write is a background job; the NetBox source form browses NetBox with the connection it is typing and syncs straight into the asset register. |
| `test_card_header_wraps_0891.py` | 2 | 2 | 0.89.1: a long card title grows its header strip instead of being clipped. |
| `test_client_address.py` | 8 | 8 | One rule for "what is the caller's IP address". |
| `test_cmdb_os_cve_0770.py` | 5 | 5 | 0.77.0 -- the OS a CMDB (NetBox) reports is matched against CVEs, with no duplicates. |
| `test_cmdb_os_fallbacks_0771.py` | 5 | 5 | 0.77.1 -- the OS reaches CVE matching without editing the NetBox template. |
| `test_compliance_cards_aligned_0892.py` | 1 | 1 | 0.89.2: Compliance cards line up their title, description and publisher across a row. |
| `test_compliance_global_builtin_0875.py` | 2 | 2 | Only a built-in catalogue may be a global framework (0.87.5). |
| `test_console_config_reorg_0430.py` | 11 | 11 | 0.43.0 (owner request) -- configuration lives in Configure, the rest reads. |
| `test_console_configure_frame.py` | 14 | 14 | Configure has its own page with its own menu (0.39.0, owner request). |
| `test_console_contrast.py` | 6 | 23 | TD-40: the console's two themes must keep WCAG AA contrast (4.5:1 for text). |
| `test_console_design_system.py` | 10 | 10 | Guards for the 0.36.0 console redesign. |
| `test_console_dialog_payloads.py` | 7 | 7 | 0.35.3: the console's create dialogs must send what the API accepts. |
| `test_console_docs_link.py` | 5 | 5 | The console Documentation link must leave the console (0.38.1). |
| `test_console_keyboard_a11y.py` | 7 | 7 | TD-13, TD-60 and the small accessibility items of docs/design/accessibility.md, pinned in the source. |
| `test_console_layout_classes.py` | 6 | 6 | Every class the console asks for must exist in the stylesheet. |
| `test_console_mfa_policy.py` | 4 | 4 | R-07 in the console (0.41.0): the organization two-factor policy and the policy-forced enrolment. |
| `test_console_nav_pin_bottom.py` | 6 | 6 | Configure sits at the foot of the console sidebar (0.38.2, 0.38.3). |
| `test_console_no_guide_0442.py` | 2 | 2 | 0.44.2 (owner request): the Getting Started page is removed completely. |
| `test_console_platform.py` | 20 | 22 | The console's platform layer (0.46): module loader, window.VEYRS, i18n, themes. |
| `test_console_readability_0391.py` | 4 | 4 | 0.39.1: readable values in Configure and inventory screens. |
| `test_console_redesign_0370.py` | 9 | 9 | Guards for the 0.37.0 console round. |
| `test_console_redesign_0380.py` | 6 | 8 | Guards for the 0.38.0 console redesign ("Midnight Ops"). |
| `test_console_redesign_0450_charts.py` | 16 | 17 | Guards for the 0.45.0 console redesign: charts and data visualization. |
| `test_console_redesign_0450_lists.py` | 22 | 22 | Guards for the 0.45.0 console redesign: lists, tables and dialogs. |
| `test_console_redesign_0450_shell.py` | 22 | 22 | Guards for the 0.45.0 console redesign, shell area. |
| `test_console_settings_0490.py` | 5 | 5 | 0.49.0 (owner request): Configure renamed Settings, its menu groups fold, the content adapts to the window, and the account menu's Style, Appearance and Language are submenus. |
| `test_console_vhost_names.py` | 5 | 5 | The console vhost must answer to every hostname that reaches the nodes. |
| `test_container_images.py` | 19 | 19 | Guards for the PUBLISHED images and the privileges the stack runs with. |
| `test_container_stack.py` | 27 | 27 | Guards for the container stack (docker/). |
| `test_cvss_official.py` | 6 | 6 | Validate the VEYRS CVSS_ENGINE against official / reference expected scores. |
| `test_dashboard_charts_0841.py` | 3 | 3 | 0.84.1: posture dashboard charts never emit SVG marks without a style. |
| `test_dashboard_grid_0844.py` | 3 | 3 | 0.84.4: posture dashboard rows leave no holes and the SLA meter fills its card. |
| `test_dashboard_sla_0852.py` | 2 | 2 | 0.85.2: the Remediation SLA widget is bars per severity, not a ring. |
| `test_devref.py` | 2 | 2 | Developer documentation generator (site/devref): the parts that would silently lie if they broke. |
| `test_diagnostics.py` | 22 | 22 | Administration > Diagnostics (0.50.0): what runs, what should, what to do. |
| `test_distro_version_normalisation.py` | 12 | 23 | A distro package string must never be compared as an upstream version. |
| `test_docker_backup_verify.py` | 3 | 3 | docker/veyrs-docker.sh backup: the dump is listed inside the postgres container (0.42.1). |
| `test_docker_web_tls.py` | 25 | 38 | 0.57.0 -- the web certificate on a DOCKER install. |
| `test_docker_web_update.py` | 15 | 22 | 0.56.0 — a Docker install is updated from the console. |
| `test_docs_are_current.py` | 12 | 26 | The documentation guards. |
| `test_docs_center.py` | 17 | 17 | The VEYRS Docs Center (`site/build.py`, served as the docs site). |
| `test_docs_diagrams.py` | 2 | 2 | Every Mermaid diagram in docs/ has its pre-rendered SVG. |
| `test_docs_reference_is_current.py` | 1 | 1 | The generated reference must describe the code it was generated from. |
| `test_docs_worked_example.py` | 4 | 4 | The worked example in DOCKER_COMPOSE_MANUAL.md §5.D stays true to the files. |
| `test_epss_retention.py` | 8 | 8 | EPSS history retention (0.33.2). |
| `test_executable_bits.py` | 1 | 1 | Scripts operators run as ./name keep their executable bit (0.39.1). |
| `test_export_binary_guard.py` | 6 | 6 | public-export.sh binary guard on a host whose file(1) predates woff2 (0.42.1). |
| `test_findings_column_filters_0780.py` | 5 | 15 | 0.78.0 (SI-0043) - a filter on every Findings column, numbers by comparison. |
| `test_findings_follow_asset_team_0770.py` | 3 | 3 | 0.77.0: open findings follow their asset's team when the asset's team changes (owner request). |
| `test_findings_grouped_filters_0810.py` | 4 | 4 | 0.81.0 (owner request): the Findings column filters also live in the Grouped header (the default layout), the saved-view chips became a select in the filter bar, Exposure and KEV are bar selects, and every grouping can be expanded or collapsed at once. |
| `test_findings_groups_0480.py` | 8 | 13 | 0.48.0 - the grouped work queue and the per-person console look. |
| `test_fix_api.py` | 34 | 44 | Regression tests for the api audit-fix round (TD-03/04/06/20/22/23/24/30/47/48/50/51/53/56/62/63, R-03/04/09/17). |
| `test_fix_auth.py` | 42 | 47 | 0.41.0 audit fix round, workstream `auth`: one regression test per item. |
| `test_fix_deploy.py` | 29 | 31 | Guards for the deployment fixes of the 0.41.0 audit round. |
| `test_fix_deps.py` | 7 | 9 | R-01: python-jose was replaced by PyJWT; the verification rules must not have loosened. |
| `test_fix_ingest.py` | 27 | 27 | 0.41.0 ingest fix round: regression tests, one block per audit item. |
| `test_fix_sla.py` | 43 | 43 | Audit fix round 0.41.0, workstream `sla`: escalation, notifications, tick, retention. |
| `test_grc_modules_0900.py` | 5 | 5 | Compliance follows the modules that are switched on (0.90.0). |
| `test_import_review_late_cve.py` | 8 | 8 | 0.53.0: a CVE that arrives after its import, title folding, import review. |
| `test_inbox_si0018_0020.py` | 14 | 14 | 0.51.0 -- tester inbox SI-0018, SI-0019, SI-0020. |
| `test_installer_dry_run_guard.py` | 5 | 5 | install.sh: --dry-run must survive a host where nothing is installed yet. |
| `test_installer_module_units.py` | 5 | 5 | 0.47.0: install.sh installs the units of optional modules and enables none. |
| `test_installer_offline_packages.py` | 5 | 8 | install.sh step 1 on a host with no reachable repositories (0.42.1). |
| `test_installer_timers.py` | 6 | 6 | 0.35.3: a native install refreshes its intelligence. |
| `test_intel_refresh_0590.py` | 17 | 17 | 0.59.0: the NVD history loads by itself and resumes; the console refreshes every feed now. |
| `test_intel_timeline_steps_0843.py` | 2 | 2 | 0.84.3: the exploitability timeline is ordered steps, every mark styled. |
| `test_ip_guard_survives_export.py` | 3 | 11 | scripts/ip-guard.sh must keep working after public-export.sh (0.42.1). |
| `test_job_link_0740.py` | 5 | 5 | 0.74.0: an action still running links to its job; durations under a second (owner request). |
| `test_list_defaults_0830.py` | 3 | 6 | 0.83.0 (owner request): what a person selects on a list (filters, layout, group by, order) can be saved to their profile, so the list always opens the same way for them. |
| `test_login_error_message.py` | 7 | 7 | A failed sign-in stops presenting itself as an expired session. |
| `test_mod_attack_paths_api.py` | 8 | 8 | Attack paths: graph construction from tenant data, analyses, contracts, API, isolation. |
| `test_mod_attack_paths_graph.py` | 8 | 8 | Attack-graph algorithms (pure): Dijkstra, Yen's k-shortest, chokepoints, Brandes. |
| `test_mod_bizservices_api.py` | 9 | 9 | Business services: composition, KPIs (fake Prometheus + VQL), health, correlation, contracts, secrets, isolation, permissions. |
| `test_mod_cases.py` | 10 | 10 | Cases: CRUD, status and SLA, review policy, links (alerts, findings, assets, tickets), automatic alert grouping, timeline, notes history, observables + TIP, evidence chain of custody, merge, vulnerability correlation, notifications, tenant isolation and the module switch. |
| `test_mod_changes.py` | 7 | 7 | Change management: windows (shared, events off), CAB approval, scheduling in a window, ticket lifecycle, verification hook moving findings to verified, calendar, isolation, module off. |
| `test_mod_cloud_analyzers.py` | 9 | 9 | Cloud module: the pure analyzers (Kubernetes RBAC/workloads, Docker, posture summaries, Prowler inventory) and the live collector against a mock API server. |
| `test_mod_cloud_api.py` | 11 | 12 | Cloud module API: switch, RBAC, audit, tenant isolation, findings only on a linked asset, cluster tokens write-only, discovery without ownership, posture imports. |
| `test_mod_dashboards.py` | 8 | 8 | Dashboards module: widget registry and queries, layouts, scope, module gating. |
| `test_mod_dashboards_reports.py` | 11 | 21 | Report types in every format, provenance, gating, cron, schedules, history, delivery. |
| `test_mod_detection_alerts.py` | 7 | 7 | Alerts: deduplication and storm aggregation, suppressions, exceptions and their expiry, risk notables from the RBA threshold, the raise_alert contract while off. |
| `test_mod_detection_api.py` | 7 | 7 | Detection API: lifecycle with role separation (author != approver), versions and diff, Sigma import, starter content, coverage, triage permissions, suppressions/exceptions validation, audit, tenant isolation, the module switch. |
| `test_mod_detection_engine.py` | 10 | 10 | Detection engine end to end on real events in the test database: every rule type, the scheduler's watermarks, continuation of aggregating hits, sample and historical tests. |
| `test_mod_detection_sigma.py` | 15 | 42 | Sigma compiler: YAML subset, modifiers, conditions, aggregations, field mapping, the VQL it emits (compiled by the real VQL compiler) and the constructs it refuses. |
| `test_mod_easm_api.py` | 14 | 14 | EASM server side: scopes, verification/attestation, planning, intake re-check, correlation, changes -> alerts/RBA, promote, priority factor, isolation, permissions. |
| `test_mod_easm_engine.py` | 14 | 14 | EASM discovery engine and agent built-in tool, against LOCAL fake services only. |
| `test_mod_events_config.py` | 10 | 10 | Sources, test-parse, trusted networks, maintenance windows, settings, health, permissions, audit. |
| `test_mod_events_ingest.py` | 15 | 15 | Ingestion: HTTP endpoint, Redis Streams worker, syslog receiver, dedupe, enrichment, hooks. |
| `test_mod_events_parsers.py` | 46 | 93 | Security-events parsers: every format parser and the registry. |
| `test_mod_events_perf.py` | 1 | 1 | Performance: synthetic events through the real path (Redis stream -> worker -> PostgreSQL). |
| `test_mod_events_rba.py` | 6 | 6 | Risk-based alerting: observations, decay, once-per-window, thresholds, API, isolation. |
| `test_mod_events_storage.py` | 17 | 17 | security_events storage: partitioning, RLS on partitions, retention, ClickHouse backend. |
| `test_mod_events_vql.py` | 24 | 39 | VQL: lexer/parser errors with positions, compiler safety, end-to-end queries on real rows. |
| `test_mod_grc_evidence.py` | 9 | 9 | Automatic evidence never claims compliance; coverage before conclusions. |
| `test_mod_grc_library.py` | 9 | 9 | GRC framework library: catalogues, licensing honesty, mapping, seeding, module switch. |
| `test_mod_grc_workflow.py` | 8 | 10 | Policies, assessments, SoA exports, audit packages, treatment, exceptions, links, RBAC. |
| `test_mod_hunting.py` | 9 | 9 | Threat hunting: templates, hunt lifecycle, evidence integrity, pivots, saved queries, export, coverage with (fake) detection, cases contract, permissions, isolation. |
| `test_mod_identity_api.py` | 6 | 6 | Identity exposure API: module switch, directories (secret write-only), collection, principals, privileged inventory, detections, policies, RBAC, audit, tenant isolation. |
| `test_mod_identity_collect.py` | 13 | 13 | Identity exposure: AD / LDAP / Entra collection, analysis, persistence, scoring. |
| `test_mod_intel_plus_api.py` | 3 | 3 | Sources API: health for readers, configuration for platform administrators only, every write audited, credentials never returned. |
| `test_mod_intel_plus_feeds.py` | 13 | 13 | intel_plus sources: parsers against recorded payloads, full syncs against a fake HTTP server, retries, failure recording, backoff, conditional GET, credentials, the outbound guard, health/freshness/reliability and history. |
| `test_mod_intel_plus_lifecycle.py` | 6 | 6 | Extended finding lifecycle: Detected/Confirmed/Exploitable/Mitigated/ Remediated/Verified/Accepted risk/False positive/Reopened over the existing state machine; module off = the classic lifecycle. |
| `test_mod_intel_plus_scoring.py` | 11 | 11 | Explainable prioritization: slots counted once, factor weights, provider contributions (incl. |
| `test_mod_remediation_plus.py` | 11 | 20 | Remediation intelligence: derived fields with sources, overrides, script generation per platform, injection refusal, four-eyes approval, approved download, AI polish that never adds commands. |
| `test_mod_sbom_api.py` | 17 | 17 | SBOM module through the API: import, graph, matching, findings, diff, export, RBAC, isolation. |
| `test_mod_sbom_cli.py` | 2 | 2 | `veyrs sbom osv-import FILE` (cli.py, extended block). |
| `test_mod_sbom_parsers.py` | 11 | 25 | SBOM module: document readers, validation, licenses, purls and OSV range evaluation (no API). |
| `test_mod_secrets_exposure_api.py` | 16 | 16 | Secrets exposure: API, unification across sources, repositories, RBAC, isolation, module switch. |
| `test_mod_secrets_exposure_masking.py` | 1 | 1 | Secrets exposure: the plaintext of a secret never reaches the DB, logs, API, AI context or exports. |
| `test_mod_secrets_exposure_rules.py` | 9 | 17 | Secrets exposure: the built-in rule set and the bounded native scanner (pure, no API). |
| `test_mod_sentinel_api.py` | 11 | 11 | Sentinel API: RBAC, tenant isolation, secrets never returned, SATOM peer, modes, feed. |
| `test_mod_sentinel_controls.py` | 11 | 11 | The 13 controls: order, double evaluation, and deny on any failed OR unknown control. |
| `test_mod_sentinel_pipeline.py` | 10 | 10 | Sentinel fast path: events -> incidents -> correlation -> score -> evidence -> proposal. |
| `test_mod_sentinel_responder.py` | 18 | 18 | The responder against a mock FortiWeb HTTP server (never a real device). |
| `test_mod_soar_api.py` | 6 | 6 | SOAR API: playbook lifecycle (draft, validate, publish, versions, diff, revert), refusal at publish, permissions, audit, approvals, kill switch, signed webhook with replay refusal, tenant isolation and the module switch. |
| `test_mod_soar_dag.py` | 9 | 16 | SOAR playbook definitions: DAG validation, step-class enforcement at publish, diff. |
| `test_mod_soar_engine.py` | 14 | 14 | SOAR executor: trigger dispatch, idempotency, approvals, retries, compensation, run-time refusal, kill switch, concurrency, schedules and tenant isolation. |
| `test_mod_soar_expr.py` | 9 | 53 | SOAR expression language and cron: semantics, budgets, and attempted injection. |
| `test_mod_tip_api.py` | 7 | 7 | TIP API: module switch, CRUD, graph, sightings, import/export, permissions, audit, isolation. |
| `test_mod_tip_feeds.py` | 8 | 8 | TIP feeds against local fake servers: TAXII 2.1, MISP, CSV, plain list, STIX URL. |
| `test_mod_tip_matching.py` | 8 | 8 | TIP seams: the events indicator matcher, sightings + RBA + alerts, lookup(), VQL `lookup indicators`, the index deltas, the lifecycle job and the priority factor. |
| `test_mod_tip_normalize.py` | 10 | 31 | TIP: value normalization, type detection, STIX patterns, CSV and MISP mapping (pure). |
| `test_mod_tip_perf.py` | 1 | 1 | TIP matcher performance: 100 000 indicators, 10 000 events. |
| `test_mod_tip_platform.py` | 6 | 6 | TIP / hunting / UEBA on the module platform: registry, switches, jobs, hooks, scope, secrets. |
| `test_mod_tip_stix.py` | 6 | 12 | TIP: STIX 2.1 bundle validation, import mapping, export with the TLP sharing rule. |
| `test_mod_ueba_pipeline.py` | 6 | 6 | UEBA end to end on a deterministic synthetic history ingested into the event store: features, baselines, detectors, corroboration, RBA, suppression, API, isolation, switch. |
| `test_mod_ueba_stats.py` | 9 | 9 | UEBA statistics on deterministic synthetic histories (pure: no database). |
| `test_mod_xdr.py` | 10 | 10 | XDR: signal extraction, detections, cross-domain chains, timeline, connectors (fake HTTP). |
| `test_nav_reporting_order_0874.py` | 1 | 1 | 0.87.4: Audit Log is the first entry of the Reporting menu group. |
| `test_netbox_password_auth.py` | 9 | 11 | NetBox asset source: a username and password instead of an API token. |
| `test_netbox_reader_0670.py` | 8 | 10 | 0.67.0 -- NetBox is read the way netbox-explorer.py reads it, through the template. |
| `test_netbox_sync_scope_0730.py` | 3 | 3 | 0.73.0: the explorer's filter narrows the search; it limits the sync only when asked (owner request). |
| `test_netbox_template_0660.py` | 11 | 11 | 0.66.0 -- NetBox templates: pick fields anywhere in NetBox, sync exactly those. |
| `test_netbox_test_preview_0600.py` | 9 | 9 | 0.60.0 -- a NetBox of 22,746 devices: Test, Preview and Sync must survive it. |
| `test_netbox_tree_0650.py` | 2 | 2 | 0.65.0 -- what survives of it in 0.67.0. |
| `test_nvd_rejects.py` | 5 | 5 | One record the database refuses must not stop the NVD feed (0.32.5). |
| `test_org_slug_mfa_methods_0520.py` | 12 | 12 | 0.52.0 -- change the organization slug; choose the two-factor methods. |
| `test_outbound_proxy.py` | 15 | 21 | 0.58.0 -- outbound HTTP(S) proxy set in the console. |
| `test_page_help_0910.py` | 3 | 3 | 0.91.0: every menu and Settings page has an "About this section" help entry. |
| `test_password_rotation_0450.py` | 10 | 10 | 0.45.0 (owner request) -- password rotation for local accounts. |
| `test_phase10_hardening.py` | 26 | 31 | Phase 10: production hardening. |
| `test_phase15_api.py` | 19 | 19 | Phase 15: the REST surface for engagements, endpoints and risk acceptance. |
| `test_phase15_parsers.py` | 24 | 36 | Phase 15: the modern parser catalogue. |
| `test_phase15_unified_ingest.py` | 35 | 41 | Phase 15: the unified ingestion core. |
| `test_phase16_agents.py` | 30 | 33 | Phase 16: execution agents. |
| `test_phase16_runner.py` | 7 | 15 | Phase 16: the reference agent runner's safety-critical logic. |
| `test_phase17_itsm_inbound.py` | 20 | 22 | Phase 17: inbound ITSM events (the return leg of the sync). |
| `test_phase18_hardening.py` | 18 | 18 | Phase 18: four defects found by running VEYRS against itself. |
| `test_phase19_coverage.py` | 12 | 16 | Phase 19 - a scan that saw nothing is not a scan that found nothing. |
| `test_phase20_artifact_identity.py` | 12 | 12 | Phase 20: a container image reference is not a host:port. |
| `test_phase21_inventory_correlation.py` | 28 | 34 | Phase 21: intelligence that arrives on its own, and inventory it can match. |
| `test_phase24_dependencies.py` | 12 | 12 | Phase 24 - the dependency set is declared, and the declaration is true. |
| `test_phase24_mfa.py` | 19 | 19 | Phase 24 - MFA is a control, not a checkbox. |
| `test_phase25_cwe_catalog.py` | 22 | 22 | Phase 25: the dashboard's Name column, and the XML guard that never ran. |
| `test_phase26_scope.py` | 23 | 23 | Phase 26b - team segregation: a scoped identity sees its teams and no more. |
| `test_phase26_team_ownership.py` | 14 | 14 | Phase 26 - assets and findings divide by team, and the division is usable. |
| `test_phase27_team_dashboard.py` | 11 | 11 | Phase 27 - the dashboards can be read one team at a time. |
| `test_phase28_sla_scope.py` | 23 | 23 | Phase 28 - the SLA endpoints stop answering with the estate. |
| `test_phase2_core.py` | 28 | 28 | Phase 2 - core platform: auth, RBAC, tenancy, audit. |
| `test_phase30_scanner_page.py` | 17 | 17 | Phase 30 - the scanner stops being invisible, and its version stops being line noise. |
| `test_phase31_console_wiring.py` | 5 | 5 | Phase 31 - a missing element must not blank the console. |
| `test_phase32_nav_collapsed.py` | 5 | 5 | Sidebar open state. |
| `test_phase33_scanner_connectors.py` | 23 | 23 | Phase 33 - pulling from a scanner instead of waiting to be uploaded to. |
| `test_phase34_inventory_and_scanning.py` | 24 | 26 | Phase 34 - the estate's inventory arrives with the scan, and scanning can stop. |
| `test_phase35_operability.py` | 47 | 47 | Phase 35 - the console stops being a data model, and three things stop lying. |
| `test_phase36_disposition.py` | 45 | 49 | Phase 36 - the disposition half: triage, saved views, digest, palette. |
| `test_phase37_estate_lens.py` | 15 | 15 | Phase 37: intelligence browsing scoped to the software this estate runs. |
| `test_phase38_dashboard_preference.py` | 19 | 19 | Phase 38 - the dashboard scope stops being a per-tab accident. |
| `test_phase39_scanning_nav.py` | 17 | 17 | Phase 39 - an ingest-only deployment stops advertising a scanner. |
| `test_phase3_intel.py` | 26 | 35 | Phase 3 (part 2): version matching, intelligence ingestion, correlation, SLA. |
| `test_phase3_risk.py` | 24 | 24 | Phase 3 - the risk engine. |
| `test_phase40_asset_sources.py` | 50 | 50 | Phase 40 -- external asset sources: CMDB export, generic JSON API, NetBox. |
| `test_phase41_directory_auth.py` | 54 | 64 | Phase 41 - a second login identifier, and a directory to check it against. |
| `test_phase42_console_screens.py` | 7 | 7 | Source-level guardrails for the two new Administration screens. |
| `test_phase42_netbox_and_team_import.py` | 29 | 29 | Phase 42 -- NetBox that a tenant can shape, and teams that come from somewhere. |
| `test_phase43_jira.py` | 29 | 29 | Phase 43 -- the Jira connector nobody could configure, and its missing monitoring leg. |
| `test_phase44_confluence.py` | 25 | 25 | Phase 44 -- publishing VEYRS runbooks into Confluence. |
| `test_phase45_ticketing_mode.py` | 20 | 20 | Phase 45 -- internal queue or external ITSM, and the relation that replaces the Tickets section. |
| `test_phase46_risk_register.py` | 24 | 30 | Phase 46 -- the risk register, its RACI, and the switch that removes it. |
| `test_phase47_risk_matrix.py` | 7 | 7 | Phase 47 -- the dialog that explains the 5x5, and the ladder it must not copy. |
| `test_phase48_secret_vault.py` | 45 | 46 | Phase 48 - stored credentials in an external vault (HashiCorp Vault / OpenBao KV v2). |
| `test_phase49_fix_plan.py` | 28 | 43 | Phase 49 - the fix plan: which version fixes this, and how hard is getting there. |
| `test_phase4_itsm.py` | 22 | 22 | Phase 4: ticketing, ITIL lifecycle, workflow engine, notifications. |
| `test_phase50_report_builder.py` | 37 | 57 | Phase 50 - the report builder: ad-hoc reports that cannot escape authorization. |
| `test_phase51_attribution.py` | 20 | 20 | Phase 51 - "why did this finding change?": attribution of closes and reopens. |
| `test_phase52_release_signing.py` | 24 | 24 | Phase 52 -- signed releases. |
| `test_phase52_updates.py` | 36 | 47 | Phase 52 -- the in-product update check and the privileged self-update. |
| `test_phase53_system_inventory.py` | 17 | 17 | Phase 53 -- Installed software and Network access (Administration). |
| `test_phase54_mfa_methods.py` | 17 | 17 | Phase 54 -- two-factor by e-mail, by Telegram, and recovery codes. |
| `test_phase55_local_update.py` | 20 | 22 | Phase 55 -- software update from a LOCAL copy (upload or a mounted directory). |
| `test_phase56_platform_admin.py` | 4 | 4 | Phase 56 (0.34.1) -- somebody can open the installation-wide pages. |
| `test_phase57_radius.py` | 15 | 15 | Phase 57 -- RADIUS sign-in (AAA) with the server's own second factor. |
| `test_phase58_oidc.py` | 7 | 12 | Phase 58 -- single sign-on (OpenID Connect), configurable and off by default. |
| `test_phase59_cve_exposure.py` | 8 | 8 | 0.35.1: the "Affecting you" lens and the CVE page's affected-assets table. |
| `test_phase5_intel_docs.py` | 25 | 29 | Phase 5: document intelligence, threat feeds, knowledge base, search. |
| `test_phase6_ai.py` | 52 | 67 | Phase 6: AI gateway, guardrails, NL search. |
| `test_phase7_compliance.py` | 40 | 40 | Phase 7: compliance engine. |
| `test_phase8_integrations.py` | 43 | 47 | Phase 8: scanner importers and ITSM connectors. |
| `test_phase9_reporting.py` | 34 | 37 | Phase 9: analytics, dashboards and report exports. |
| `test_platform_admin_role.py` | 8 | 8 | 0.42.2 -- platform administration is a role, not a host-only flag. |
| `test_platform_integration.py` | 13 | 13 | 0.47.0 integration: the seams between the optional modules, with the real modules on both sides (each workstream tested its side against a fake). |
| `test_platform_jobs.py` | 7 | 7 | The module jobs runner (`veyrs jobs run-due \| list \| run`). |
| `test_platform_modules.py` | 18 | 26 | Optional modules: the guard, the built-in sections, the admin API. |
| `test_platform_units.py` | 6 | 6 | `veyrs modules sync-units` / `is-enabled` against a fake systemctl. |
| `test_report_catalogue_rows_0873.py` | 1 | 1 | 0.87.3: Report catalogue cards share their rows, so each part lines up across a row of cards. |
| `test_restore_as_superuser.py` | 6 | 6 | 0.35.3: scripts/restore.sh restores as a superuser, never as the app role. |
| `test_satom_link_0790.py` | 4 | 4 | 0.79.0 - Administration -> SATOM: switch + addresses + one-time pairing code. |
| `test_schema_reconcile.py` | 4 | 4 | The reconciler must be able to build every invariant the models declare. |
| `test_schema_steps.py` | 4 | 4 | Every schema step is idempotent: init-db runs all of them on every call. |
| `test_secret_rekey.py` | 10 | 10 | Rotating VEYRS_ENCRYPTION_KEY without stranding a stored credential. |
| `test_section_export_0860.py` | 8 | 15 | 0.86.0: export any console section as shown; schedule reports to your own mailbox. |
| `test_setup_docker_env_upgrade.py` | 4 | 4 | veyrs-setup.sh: updating a Docker install whose veyrs.env predates a secret (0.42.1). |
| `test_site_i18n.py` | 16 | 17 | The product site in five languages, and the links between its pages. |
| `test_site_render.py` | 17 | 17 | The site renderer and the product site's manual pages. |
| `test_swiss_frameworks_0890.py` | 4 | 4 | 0.89.0: Swiss federal catalogues (ISA/ISG, CSO/CSV, Si001, FADP/DPO) in the GRC library. |
| `test_sync_intel_script.py` | 6 | 9 | scripts/sync-intel.sh runs the feeds that `veyrs intel-due` says are due. |
| `test_synced_columns_0750.py` | 5 | 5 | 0.75.0: synced fields as Assets columns and filters; assets matched to teams by a synced field, with a rule re-applied after every sync (owner request). |
| `test_table_format_0505.py` | 8 | 14 | 0.50.5 (owner request): every table in the console has the Findings format. |
| `test_team_contacts_0710.py` | 6 | 6 | 0.71.0: several emails per team, responsibles (lead) with extra addresses, and team notifications that reach them. |
| `test_teams_explorer_0700.py` | 4 | 4 | 0.70.0: Import teams carries the NetBox explorer of the source form (owner request). |
| `test_ticket_board_default_0820.py` | 4 | 4 | 0.82.0 (owner request): #/tickets opens the kanban board, Jira-style; the table is the List view (?view=list). |
| `test_ticket_comment_threads_0870.py` | 2 | 2 | 0.87.0 - ticket comments as conversations: replies in threads, @mentions. |
| `test_ticket_detail_device_0850.py` | 4 | 4 | 0.85.0: the ticket Detail card spans the row in two columns (ticket \| device), shows what the sources synced about the device, and folds external links under Next states only when there are any. |
| `test_ticket_groups_0800.py` | 4 | 4 | 0.80.0 - grouped remediation tickets, automatic closure, no cap, editable comments. |
| `test_ticket_picks_0840.py` | 5 | 5 | 0.84.0 (owner request): what a person picks anywhere in Tickets is saved on their account (preferences.list_defaults.tickets, the 0.83.0 store) and opens every Tickets page. |
| `test_trust_store.py` | 15 | 15 | 0.40.0 -- TLS trust store: the CAs this installation accepts when it connects out. |
| `test_update_dir_modes_0721.py` | 2 | 2 | 0.72.1 — a code-only Docker update built unreadable images under umask 077. |
| `test_update_methods.py` | 23 | 28 | 0.43.0 -- updates by signed package, by git repository, or both. |
| `test_user_teams_0720.py` | 2 | 2 | 0.72.0: a user's teams on the user list/detail, and the Users screen writes them. |
| `test_vendor_advisories_0630.py` | 10 | 10 | 0.63.0: vendor advisories entered by hand or pasted from an e-mail. |
| `test_web_tls.py` | 23 | 25 | 0.42.0 -- the certificate VEYRS serves: request, sign elsewhere, attach, install. |
| `test_widen_columns.py` | 2 | 12 | `sync_columns` may widen a VARCHAR and must not retype anything else. |
| `test_write_paths.py` | 6 | 6 | Every audited write path, exercised over HTTP. |
| `test_xdr_host_context_0901.py` | 2 | 2 | 0.90.1: XDR as context -- host activity panel, and the timeline keeps the newest signals. |

## Reading the matrix

- **Strong** (0.90.1): Authentication (23/24), Asset sources (27/30), Engagements (14/15), Vulnerability management (23/25), Compliance (14/16), Ticketing (27/31), Policies (17/20), Administration (73/87), and every route of Risk register, Saved views, Background jobs, SATOM and Operations.
- **Thin by path**: the optional module tags (Attack paths, Cloud security, Detection, EASM, GRC, Identity exposure, SBOM, Secrets exposure, XDR at 0% strict; Cases, Sentinel, Security orchestration, Posture dashboards, UEBA under 20%). Almost all of their routes are weakly referenced, because the `test_mod_*` files build paths from a prefix constant; only the routes in the no-reference list above are true candidates for missing tests.
- **Thin in the core**: AI (14/20: `cve/{cve_id}/analysis`, `ticket-draft`, `suggest-team` are tested at gateway level but not over HTTP), Threat intelligence (10/25), Assets (11/19: product installs and inventory aliases), CVSS (6/9: `compare`, `severity`).
- The three CVSS version corpora make `veyrs.engines.cvss` the best-verified code in the repository; the HTTP layer over it is the thinnest.
