---
title: Missing tests and gap analysis
purpose: Find, from measured evidence, which functions, endpoints, jobs, database operations and security controls no test exercises, and pick the next tests to write in risk order.
scope: The pytest suite at 07c93fe measured by the full line+branch coverage run of 2026-12-19, the static reachability graph of the Docs Center, and the SEC-xx findings of dev/security.md. Not covered - code outside the coverage source list (integrations/, shell scripts, the console JavaScript), test quality beyond what a missing line proves, and fixing anything.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [site/devref/data/coverage.json.gz, site/devref/data/routes.json, .coveragerc, scripts/test.sh, tests/conftest.py, tests/test_phase10_hardening.py, tests/test_fix_auth.py, tests/test_update_methods.py, tests/test_phase17_itsm_inbound.py, tests/test_audit_rls.py, tests/test_phase58_oidc.py, tests/test_fix_deploy.py, tests/test_trust_store.py, tests/test_web_tls.py, tests/test_background_jobs_0680.py, tests/test_api_key_owner.py, tests/test_role_ceiling.py, tests/test_net_guard_pinning.py, tests/test_asset_refs_tenant.py, tests/test_mod_sentinel_api.py, tests/test_typed_bodies_0930.py, tests/test_api_validation_0930.py, tests/detection_support.py, tests/grc_support.py, backend/veyrs/security/deps.py, backend/veyrs/security/scope.py, backend/veyrs/security/tenant_guard.py, backend/veyrs/security/agent_auth.py, backend/veyrs/api/v1/auth.py, backend/veyrs/api/v1/agents.py, backend/veyrs/api/v1/trust_store.py, backend/veyrs/api/v1/web_tls.py, backend/veyrs/services/ldap_auth.py, backend/veyrs/services/net_guard.py, backend/veyrs/services/trust_store.py, backend/veyrs/services/updates.py, backend/veyrs/services/agents.py, backend/veyrs/services/itsm_inbound.py, backend/veyrs/services/background_jobs.py, backend/veyrs/features/sentinel/feed.py, backend/veyrs/features/sentinel/jobs.py, backend/veyrs/features/soar/jobs.py, backend/veyrs/features/soar/steps.py, backend/veyrs/features/bizservices/jobs.py, backend/veyrs/features/xdr/service.py, backend/veyrs/cli.py, backend/veyrs/main.py, docs/dev/security.md]
related: [dev/testing.md, dev/failed-tests.md, dev/security.md, dev/api.md, dev/processes.md, testing/coverage-matrix.md, testing/known-issues.md]
---

# Missing tests and gap analysis

> Analysed at commit `61ba3b8` (VEYRS 0.92.2, 2026-12-20), the base of release 0.93.0; the release's own changes on top of it were checked in the 0.93.0 tree: every citation into a file they touch was re-read and re-numbered. First written at `07c93fe` (0.90.1). Method: the 567 never-executed functions, the 293 "critical" functions and the 380 "endpoints with no test" of dev-coverage.html were cross-joined with the measured coverage data (`coverage.json.gz`, 455 files), and the missing line numbers of every security-relevant function were read in the source. Every gap below names the missing lines; every recommendation is labelled as such. Nothing was executed.

> [!NOTE]
> **0.93.0.** Every measured figure on this page (coverage, never-executed functions, missing line numbers) is the record of the full run of 2026-12-19 on 07c93fe code; line numbers in sections 1-8 are the lines of that run. The coordinator's new full run of the release replaces the figures in the generated pages (dev-coverage.html, dev-test-results.html). What changed in 0.93.0 is the test inventory: 6 TREC items now have a test and 4 more are partly covered ([status table](#status-of-the-recommendations-in-0930)), and every SEC-xx row below names the test added with its fix. Test counts: [Testing](testing.md#counts).

## How to read the evidence

Two measures exist and they disagree often enough to matter.

| Measure | What it says | Where | Reliability for "untested" |
|---|---|---|---|
| Static reachability | A test *could* reach the function through the call graph | dev-coverage.html#static | Over-reports: 209 of the 293 "critical" functions and 274 of the 380 "untested" endpoints **did** run in the measured suite (Verified, cross-join below) |
| Measured line + branch coverage | A line ran during some test | dev-coverage.html#measured | Under-reports nothing it measures, but a line that ran is not a line an assertion checked |

Why static over-reports (Verified): feature tests build paths from a prefix in a support module (`API = "/api/v1/detection"` in `tests/detection_support.py:19`, `GRC = "/api/v1/grc"` in `tests/grc_support.py:15`), which the static analyser does not resolve. That is why `/api/v1/detection`, `/api/v1/grc`, `/api/v1/cases`, `/api/v1/sbom`, `/api/v1/secrets-exposure`, `/api/v1/cloud` and `/api/v1/identity` show 100 % of their endpoints as "no test" while their handlers ran.

Why measured under-reports in places (Verified):

- `backend/veyrs/schema_steps/*` is omitted by `.coveragerc`, although `init_db` runs every step for the suite and `tests/test_schema_steps.py` checks them.
- `integrations/` (the scan agent, 130 functions) is not in the `--cov` list; `tests/test_phase16_runner.py` imports the agent, but its lines are not measured.
- `scripts/gen-reference-docs.py`, `scripts/gen-schema-doc.py`, `scripts/check-docs-links.py`, `scripts/check-docs-refs.py` and `scripts/grc-build-catalogs.py` show 0 % because the tests run them as subprocesses (`subprocess.run([sys.executable, ...])` in test_docs_are_current.py) and subprocess coverage was not enabled.
- Shell scripts (`scripts/*.sh`, 22 files) and `frontend/console/*.js` are outside coverage.py by nature; 5 node-based console tests were **skipped** in this run ("node not installed on this host"), so the console JavaScript had no executed test at all.

The strongest evidence of a gap is therefore **both**: statically unreached and never executed. That set has 84 functions.

## Headline numbers

| Figure | Value | Evidence |
|---|---|---|
| Functions fully / partly / never executed | 2,857 / 2,045 / 567 | dev-coverage.html#measured, #never |
| Statements covered | 63,919 / 75,168 (85.0 %) | `coverage.json.gz` totals |
| Branches covered | 17,311 / 23,870 (72.5 %); 4,157 partial | `coverage.json.gz` totals |
| coverage.py combined total | 82.0 % | `percent_covered` |
| "Critical" (static) functions | 293, of which **84 never executed** | #critical x #never |
| Endpoints with no test (static) | 380 / 907, of which **106 handlers never executed** (73 of them POST/PUT/PATCH/DELETE) | #endpoints x #never |
| Unauthenticated probe of every route | 907 routes minus `PUBLIC_PATHS`, every module switched on | test_every_route_is_protected |

The last row matters for reading the endpoint list: every non-public route **is** tested for "no credentials -> 401/403/405" (Verified, `tests/test_phase10_hardening.py:268-319`). "No test" below means no authorised call reached the handler body.

## 1. Critical functions that never ran

The 84 functions that are statically unreached **and** never executed, grouped. "Critical" is the generator's rule: serves a write endpoint, modifies a table, runs a subprocess, or is permission-gated.

| Area | Count | Functions (all never executed) |
|---|---|---|
| Agents (machine API) | 4 | `agent_extend_lease`, `agent_fail`, `reap`, `rotate_agent_token` |
| Authentication | 1 | `mfa_send_code` |
| Platform-admin TLS | 2 | `trust_store.probe` (route), `web_tls.import_pair` |
| AI | 6 | `delete_provider`, `analyze_cve`, `explain_finding_risk`, `recommend_remediation`, `draft_ticket`, `suggest_team` |
| ITSM / scanner connectors | 8 | `update_connector`, `test_connector`, `pull_connector`, `delete_connector`, `push_ticket`, `test_scanner_connector`, `refresh_link`, `unlink_link` |
| Assets / findings / risk | 10 | `inventory_resolve`, `inventory_import`, `add_products`, `remove_product`, `add_products_bulk`, `rescan_asset`, `rescore_finding`, `revoke_acceptance`, `open_remediation`, `test_rules` |
| Sentinel (automated response) | 12 | `rescore`, `explain`, `reject`, `rollback`, `put_policy`, `update_device`, `delete_device`, `update_metric_query`, `delete_metric_query`, `delete_peer`, `redelegate_peer`, `sentinel.jobs.retention` |
| Detection | 7 | `comment_alert`, `alerts.comment`, `bulk_alerts`, `disable_rule`, `test_adhoc`, `patch_exception`, `delete_exception` |
| Cases / GRC / changes | 9 | `put_case_settings`, `case_escalate`, `case_task_patch`, `case_observable_patch`, `case_observable_delete`, `patch_policy`, `retire_policy`, `put_scope`, `cancel_change` |
| SOAR | 4 | `validate_playbook`, `delete_webhook`, `soar.jobs.housekeeping`, `_run_collect_evidence` |
| Retention / pruning jobs | 4 | `bizservices.jobs.retention`, `easm.jobs.retention`, `xdr.service.prune_signals`, `background_jobs._heartbeat` |
| Other | 17 | intel/knowledge writes (`create_source`, `ingest_articles`, `get_revision`), notifications/workflows (`create_workflow`, `mark_read`, `digest_preview`), `advisories.parse`, `cvss.compare`, xdr `put_settings`, tip `sync_feed` / `delete_relationship`, ueba `delete_suppression`, hunting `remove_query`, easm `acknowledge_change`, remediation `polish_script`, two scripts |

The remaining 209 "critical" rows ran (e.g. `oidc_callback`, `rescore_all`, `create_department`); they are reached through paths the static graph does not see.

## 2. Never-executed functions by area

567 functions, grouped by file or feature (Verified, parsed from #never).

| Area | Never executed | Note |
|---|---|---|
| `features/soar` | 47 | `steps.py` 59 % lines: `_run_call_integration` 0/28, `_run_vql` 0/16, `_allowed_ops` 0/4, `_run_schedule` 0/17; `jobs.py` and `worker.py` 0 % |
| `site/web/build_web.py` | 47 | product-site builder, 35 % |
| `features/events` | 37 | |
| `scripts/gen-reference-docs.py` | 36 | subprocess, not measured (see above) |
| `features/sentinel` | 33 | `pipeline.py` 51 %: `recompute_tenant` 0/47, `sweep_all` 0/10; `jobs.py` 0 % |
| `features/detection` | 24 | |
| `features/dashboards` | 16 | |
| `features/cases` | 13 | `config.py` 52 %; `api.py` branch coverage 40 % |
| `services/scanners.py` | 13 | every Nessus / Tenable.sc HTTP driver method, e.g. `TenableScDriver._login` |
| `features/xdr` | 12 | `jobs.py` 0 % |
| `api/v1/integrations.py` | 10 | file 69 % lines, 54 % branches |
| `services/ldap_auth.py` | 10 | 53 %: the real bind/search path never ran (section 6) |
| `api/v1/ai.py` | 8 | |
| `services/itsm.py` | 8 | |
| `backend/veyrs/cli.py` | 7 | 56 %: `check`, `import_inventory`, `group_tickets`, `intel_refresh_cli`, `intel_due`, `keygen`, `_literal_default` |
| `intel/feeds.py` | 7 | 75 % |
| everything else | 238 | spread over 90+ files, most with 1-5 functions |

## 3. Endpoints without an authorised test

106 endpoints whose handler body never ran, by router (static total / static "no test" / handler never executed). Only rows with at least one never-executed handler are listed.

| Router prefix | Endpoints | No test (static) | Handler never ran |
|---|---|---|---|
| `/api/v1/detection` | 43 | 43 | 18 |
| `/api/v1/sentinel` | 38 | 33 | 14 |
| `/api/v1/cases` | 35 | 35 | 10 |
| `/api/v1/integrations` | 25 | 12 | 8 |
| `/api/v1/assets` | 19 | 8 | 6 |
| `/api/v1/ai` | 20 | 7 | 6 |
| `/api/v1/grc` | 41 | 41 | 5 |
| `/api/v1/xdr` | 16 | 5 | 5 |
| `/api/v1/agents` | 22 | 6 | 4 |
| `/api/v1/changes`, `/api/v1/tip` | 22, 30 | 3, 3 | 3, 3 |
| `/api/v1/admin`, `/api/v1/intel`, `/api/v1/findings`, `/api/v1/notifications`, `/api/v1/cvss`, `/api/v1/soar` | 34, 29, 14, 9, 9, 30 | 17, 20, 4, 4, 2, 2 | 2 each |
| `/api/v1/auth`, `/api/v1/policies`, `/api/v1/easm`, `/api/v1/sbom`, `/api/v1/workflows`, `/api/v1/knowledge`, `/api/v1/search`, `/api/v1/engagements`, `/api/v1/advisories`, `/api/v1/hunting`, `/api/v1/remediation`, `/api/v1/ueba` | - | - | 1 each |

Security-relevant endpoints whose handler never ran (permissions from `routes.json`):

| Endpoint | Handler | Guard | Why it matters |
|---|---|---|---|
| `POST /api/v1/auth/mfa/send-code` | `mfa_send_code` | signed-in user (enrolment token allowed) | sends a second-factor code by e-mail/Telegram |
| `POST /api/v1/agents/{agent_id}/rotate-token` | `rotate_agent_token` | `agent:admin` | credential rotation; the service function `rotate_token` is tested, the route (404 for another tenant's agent) is not |
| `POST /api/v1/agents/self/jobs/{job_id}/lease` | `agent_extend_lease` | agent token + lease | `services.agents.extend_lease` also 0/3 |
| `POST /api/v1/agents/self/jobs/{job_id}/fail` | `agent_fail` | agent token + lease | job state transition from the machine side |
| `POST /api/v1/admin/trust-store/probe` | `probe` | `platform_admin` | opens a TLS connection to a caller-chosen host:port; only the 403 refusal is tested (`tests/test_trust_store.py:299`) |
| `POST /api/v1/admin/web-certificate/import` | `import_pair` | `platform_admin` | installs a private key for the web front end |
| `DELETE /api/v1/sentinel/peer`, `POST /api/v1/sentinel/peer/redelegate` | `delete_peer`, `redelegate_peer` | `sentinel:admin` | peer trust between installations |
| `POST /api/v1/sentinel/actions/{action_id}/rollback`, `.../reject` | `rollback`, `reject` | `sentinel:write` | undo / refuse an automated block on a firewall |
| `PUT /api/v1/sentinel/policies/{action_type}` | `put_policy` | `sentinel:admin` | decides which responses run without approval |
| `DELETE /api/v1/ai/providers/{provider_id}` | `delete_provider` | `ai:admin` | deletes a sealed credential; `_clear_default` never ran |
| `PATCH` / `DELETE /api/v1/integrations/connectors/{connector_id}`, `.../test` | `update_connector`, `delete_connector`, `test_connector` | `ticket:admin` | secret update (must not echo), outbound call to an admin-chosen URL |
| `POST /api/v1/engagements/risk-acceptances/{acceptance_id}/revoke` | `revoke_acceptance` | `risk:write` | governance state change |
| `POST /api/v1/assets/inventory/import` | `inventory_import` | `asset:write` | bulk write from an uploaded file |

## 4. Modules without integration tests

Per feature: measured line/branch coverage of the group (dev-coverage.html#measured-module), handlers never executed (section 3) and the scheduled-job file.

| Feature | Lines / branches | Handlers never ran | Job file (lines) | Assessment |
|---|---|---|---|---|
| `features.soar` | 76 % / 64 % | 2 | `jobs.py` 0/36, `worker.py` 0/30 | Engine tested; scheduled housekeeping, the worker unit, and four step types (branch, schedule, VQL, call-integration) have no test |
| `features.sentinel` | 81 % / 66 % | 14 | `jobs.py` 0/41 | Baseline recomputation (`recompute_tenant`), peer sync and retention never ran |
| `features.xdr` | 84 % / 71 % | 5 | `jobs.py` 0/50 | Connector pull, correlation sweep and retention never ran; settings and detection list routes untested |
| `features.cases` | 78 % / 55 % | 10 | - | Lowest branch coverage of any feature; settings, escalation, task/observable edits untested |
| `features.detection` | 85 % / 73 % | 18 | `scheduler.py` 88 % | Most untested handlers of any router: exceptions, bulk triage, rule disable, ad-hoc test |
| `features.attack_paths` | 88 % / 77 % | 0 | `jobs.py` 0/25 | Scheduled `recompute` never ran |
| `features.changes` | 83 % / 70 % | 3 | `jobs.py` 0/18 | Post-change `verification` job never ran |
| `features.grc` | 90 % / 75 % | 5 | `jobs.py` 20/40 | Policy edit/retire and assessment scope untested |
| `features.ueba` | 84 % / 70 % | 1 | `jobs.py` 28/51 | |
| `veyrs.intel` | 75 % / 66 % | - | `intel/feeds.py` 75 % | Feed parsers partly covered |
| `integrations/veyrs-agent` | not measured | - | - | Imported by `test_phase16_runner.py`, outside `--cov` |
| `scripts` (Python) | 24 % / 24 % | - | - | Mostly a measurement artefact (subprocess), see above |

SOAR, Sentinel and XDR ship `default_enabled=False` (Verified, each `features/<name>/__init__.py`), which is the likely reason (**Hypothesis**) why `test_run_due_runs_enabled_jobs_isolates_errors_and_skips_disabled_modules` runs `veyrs jobs run-due` without reaching their job functions.

## 5. Background processes and scheduler operations without tests

| Process | Entry point | Measured | Missing behaviour |
|---|---|---|---|
| SOAR housekeeping (every 60 s via `veyrs jobs run-due`) | `housekeeping`, `executor` | 0 % | scheduled triggers, approval timeout, deletion of finished runs older than `max(7, retention_days)` and of webhook digests older than 1 day; per-tenant exception isolation |
| SOAR worker unit (`veyrs-soar-worker.service`) | `soar.worker.run_cli` | 0 % | signal handling, loop exit |
| Sentinel sweep / baselines / peer sync / retention | `sweep`, `baselines`, `peer_sync`, `retention` | 0 % | |
| XDR pull / correlate / retention | `pull_connectors`, `correlate_all`, `retention` | 0 % | |
| Attack-path recompute, change verification | `recompute`, `verification` | 0 % | |
| Business-service and EASM retention | `bizservices.jobs.retention`, `easm.jobs.retention` | never executed | the bizservices loop has **no per-tenant try/except** (Verified, `features/bizservices/jobs.py:36-49`), unlike SOAR housekeeping: one tenant's failure stops retention for every later tenant |
| Background-job heartbeat | `_heartbeat`, `_tick_forever` | 0/14, 2/10 | the "interrupted" detection depends on it; `BackgroundJobMiddleware.__call__` 18/28 |
| Audit/data retention CLI | `retention.run_cli` | 0/13 | the pruning core `prune` is tested; the CLI wrapper (exit codes, output) is not |
| Intelligence refresh CLI (`veyrs-intel-sync` timer) | `intel_refresh_cli`, `intel_due` | 0 % | decides when hourly feed work runs |
| Self-check (`veyrs check`) | `check` | 0/33 | |

## 6. Security controls: negative paths that never ran

Each row lists missing line numbers measured in this run (Verified against `coverage.json.gz`, lines read in the source).

| Control | Function | Never-executed lines | Meaning |
|---|---|---|---|
| JWT resolver | `_principal_from_jwt` | 128-129, 133, 140-141, 146, 149, 156 | no test sends a signed token with a malformed `sub`/`org` (128), for an inactive/deleted/locked user whose `tv` still matches (133), with a non-integer `tv` (140), for another tenant's `org` (146, the SEC-17 branch; tested since 0.93.0, TREC-01), for a disabled/deleted organization (149), or with an unknown `scp` (156). Deactivation is tested only through the `tv` bump (`test_operator_mfa_reset_and_deactivation_void_access_tokens`) |
| API key resolver | `_principal_from_api_key` | 182 | a known prefix with a wrong secret was never presented; only an unknown key is (`test_unknown_api_key_is_rejected`) |
| Login, same identifier in several tenants | `login` | 457-476 | the anti-enumeration path (charge every eligible account, 409 with slugs only after the password is proven) never ran |
| Refresh | `refresh` | 681-683, 700-704, 711 | unknown refresh token, expired refresh token and inactive user never presented; reuse detection is tested |
| Credential check | `_check_credential` | 329-351 | directory-unavailable and RADIUS outcomes |
| LDAP sign-in | `ldap_auth.authenticate`, `find`, `groups`, `_escape`, `_build_filter` | all | every test monkeypatches `ldap_auth.authenticate` (e.g. `tests/test_audit_rls.py:145`). The empty-password refusal (RFC 4513 unauthenticated bind) and RFC 4515 filter escaping have **no executed test** |
| Team scope | `ticket_visible` | 356-363 | restricted-scope visibility of a ticket (inherit from finding, unowned) never evaluated |
| Tenant guard | `tenant_guard._check` | 94, 98 | `MODE` is `"off"` unless `settings.debug` (`tenant_guard.py:41`); `scripts/test.sh` does not set debug, so only the two tests that set `MODE="record"` detect unbound queries, and the route walk covers **GET only** with random UUIDs (`test_every_get_route_queries_tenant_tables_bound`) |
| Cross-tenant read | - | - | one detail route is tested cross-tenant with a real object (`test_a_token_from_one_tenant_cannot_read_another`, assets); 50 test files use the `org_b` fixture, feature by feature, with no systematic sweep |
| Agent authentication | `services.agents.authenticate` | 228-229, 236 | malformed agent token and wrong secret never presented |
| Outbound URL guard | `net_guard.check_url` | 102-103, 108-111 | unresolvable host and a resolver answer with no usable address never tested |
| TLS probe | `services.trust_store.probe` | 526-530, 542-550 | expired and hostname-mismatch diagnoses. In the measured code `trust_store.py` never called `net_guard` and the probe reached link-local/metadata addresses. **Fixed in 0.93.0** (SEC-16): the probe connects to the address `net_guard.pinned_address` judged (trust_store.py:529), tested by `test_the_trust_store_probe_goes_through_the_guard` and `test_the_trust_store_probe_connects_to_the_judged_address`; the expired/mismatch diagnoses are still untested |
| Release verification | `updates.verify_dir` | 785-786, 804-805, 808 | verification that cannot run (no `ssh-keygen`, subprocess error) never exercised; it must end in `error`, never `verified` |
| Update upload | `updates.upload_chunk`, `upload_finish` | 940-957, 1011-1033 | size out of range, chunk too large, unknown upload, wrong offset, over-announced bytes, changed size, incomplete file, mixed versions, replacing an existing version |
| Git update source | `_ls_remote` | 0/17 | |
| ITSM webhook signature | `verify_signature` | 107, 112-113 | oversized body and non-numeric timestamp header |
| Sentinel feed | `token_ok` | 58 | empty token / organization without a feed token |
| Secret masking | `secret_mask.scrub` | 0/3 | |
| Secret vault | `secret_vault.probe`, `_verify` | 374-386, 181-184 | external vault error paths |
| SOAR integration calls | `_allowed_ops` | 0/4 | the intersection with `READ_OPERATIONS` that keeps playbooks read-only never ran |
| DB error handler | `create_app.<locals>._db_handler` | 219-221 | a SQLAlchemy error must answer 500 with only a correlation id |

### SEC-xx findings versus tests

Cross-check of every finding in [Security](security.md) against `tests/` (grep plus reading the matching tests).

| Finding | Test (2026-12-19 run, then 0.93.0) | Coverage of the finding |
|---|---|---|
| SEC-01 console git source -> root | `test_the_console_stores_a_repository_with_a_sealed_token`, `test_an_env_repository_pins_and_locks_the_console`; 0.93.0: `test_the_console_may_not_choose_who_signs_the_tags`, `test_updater_never_takes_signers_from_the_console`, `test_updater_lets_a_console_repository_through_with_host_signers` | **Covered in 0.93.0**: the console may still name a repository, but never the signers; the updater takes signers only from the host |
| SEC-02 client address behind the proxy | `test_forwarded_for_is_never_read_by_the_limiter`, `test_the_unit_passes_the_trusted_proxy_list_from_the_environment` | Application side tested; the deployment value is outside the suite (Needs manual verification) |
| SEC-03 API keys survive their creator | 0.93.0: `test_a_key_dies_with_its_creator`, `test_a_key_never_holds_more_than_its_creator_now` and two expiry-policy tests | **Covered in 0.93.0** (none in the measured run) |
| SEC-04 SSO bypasses required MFA | `test_required_mfa_claim`; 0.93.0: `test_org_mfa_without_a_factor_opens_enrolment_only`, `test_org_mfa_accepts_a_second_factor_reported_by_the_provider`, `test_org_mfa_asks_for_the_local_factor_when_the_provider_reports_none` | **Covered in 0.93.0**: organization-required MFA with the default `require_mfa_amr` |
| SEC-05 intel-sync / digest run as root | 0.93.0: `test_the_intel_and_digest_ticks_run_as_the_service_account_sandboxed` | **Covered in 0.93.0**: both units `User=veyrs` and sandboxed |
| SEC-06 `role:admin` has no ceiling | `tests/test_phase2_core.py:233` (built-in roles immutable); 0.93.0: `test_a_role_editor_cannot_create_a_role_above_itself`, `test_a_role_editor_cannot_widen_a_role_it_holds`, `test_a_role_editor_cannot_mint_an_org_admin` | **Covered in 0.93.0** |
| SEC-07 jobs queued on signature alone | `test_a_refused_write_is_a_failed_job_that_replays_the_refusal`; 0.93.0: `test_a_logged_out_token_queues_nothing` | **Covered in 0.93.0**: a logged-out token gets 401 and no `background_jobs` row |
| SEC-08 API connects as table owner, GUC-gated policies | `test_the_test_role_does_not_bypass_rls`, `test_the_retention_prune_may_delete` | Superuser/BYPASSRLS checked; owner role and "any session may set the GUC" untested (finding not fixed in 0.93.0) |
| SEC-09 ITSM webhook replay, 404/401 oracle | `test_a_wrong_secret_is_refused` and the signature tests around it now assert **404 `unknown webhook endpoint`** for every bad credential; 0.93.0: `test_a_captured_request_is_accepted_once`, `test_without_redis_the_delivery_is_refused_not_accepted_twice` | **Covered in 0.93.0**: no oracle, same signed delivery refused (409) inside the window, fail-closed without Redis (503) |
| SEC-10 lease token in query string | 0.93.0: `test_lease_token_is_read_from_the_header_only` (replaces `test_lease_token_header_and_deprecated_query`, which pinned the query form) | **Covered in 0.93.0**: `?lease_token=` is ignored |
| SEC-11 feed token in URL path | `tests/test_mod_sentinel_api.py`, `tests/test_phase10_hardening.py`; 0.93.0: `test_feed_token_can_travel_in_a_header_not_the_url`, `test_the_vhosts_keep_a_token_in_the_path_out_of_their_access_logs` | **Covered in 0.93.0** (header form, access-log exclusion); line 58 of `token_ok` (empty token) still not |
| SEC-12 console `innerHTML` sinks | 4 console test files mention `innerHTML` | No sink-by-sink lint (Hypothesis from grep); node tests skipped in the measured run; no defect found (see [Security](security.md)) |
| SEC-13 docs vhost without CSP/HSTS | `test_no_location_drops_the_security_headers`; 0.93.0: `test_the_product_site_serves_the_docs_center_with_its_own_policy`, `test_the_old_docs_host_redirects_every_page_and_keeps_the_api` | **Covered in 0.93.0**: the Docs Center location under `/docs-center/` must carry CSP and HSTS; the old vhost only redirects |
| SEC-14 unencrypted off-host dumps | `tests/test_fix_deploy.py`, `tests/test_restore_as_superuser.py`; 0.93.0: `test_pgdump_pins_the_off_host_key_when_a_known_hosts_file_is_set`, `test_pgdump_keeps_trust_on_first_use_without_a_pin`, `test_pgdump_refuses_a_pin_it_cannot_read` | **Covered in 0.93.0**: host-key pinning (`REMOTE_KNOWN_HOSTS`); encryption at rest is not tested |
| SEC-15 audit failures swallowed | `test_a_rejected_audit_write_does_not_break_the_request`; 0.93.0: `test_a_security_relevant_change_fails_with_its_audit_row` | **Covered in 0.93.0**: a security-relevant change whose audit row fails is rolled back (500); other events keep the best-effort path the older test asserts |
| SEC-16 outbound SSRF residuals | 7 files call `check_url`; 0.93.0: `test_a_rebinding_name_is_refused_at_connect_time`, `test_the_trust_store_probe_goes_through_the_guard`, `test_the_token_endpoint_from_discovery_passes_the_outbound_guard` | **Partly covered in 0.93.0**: rebinding and the probe tested; DNS-failure branches of `check_url` still never ran (TREC-23) |
| SEC-17 cross-tenant superuser token branch | 0.93.0: `test_a_token_for_another_tenant_is_refused` (superuser and non-superuser) | **Covered in 0.93.0** (none in the measured run) |
| SEC-18 OIDC routes in the general rate tier | `test_auth_endpoints_have_a_stricter_budget`; 0.93.0: `test_sso_routes_share_the_strict_auth_budget` | **Covered in 0.93.0**: `/auth/oidc/*` and `/auth/sso` share the strict tier |

> [!WARNING]
> In the measured run three tests pinned a reported weakness as expected behaviour (SEC-09, SEC-10, SEC-15) and three pinned SEC-01's console-chosen repository. 0.93.0 changed them with the fixes: the SEC-10 test was replaced, the SEC-09 signature tests now expect 404, the SEC-01 tests keep the console repository but refuse console signers, and the SEC-15 test still holds for events outside the fail-closed set (`fail_closed`). A reviewer must not "repair" the code to make an old assertion pass.

## 7. Database operations without tests

20 of the 84 critical never-executed functions modify a table (Verified, "modifies" column of #critical): `ai_providers` (`delete_provider`), `asset_products` (`remove_product`), `threat_sources` (`create_source`), `workflow_definitions` (`create_workflow`), `case_observables`, `detection_alert_events`, `detection_exceptions`, `hunt_queries`, `sentinel_devices`, `sentinel_metric_queries`, `sentinel_coordination` + `sentinel_incidents`, `soar_webhooks`, `soar_runs` + `soar_webhook_deliveries`, `soar_evidence`, `tip_relationships`, `ueba_suppressions`, `xdr_signals`, `bizservice_health` + `bizservice_kpi_samples`, `easm_changes` + `easm_observations`, `background_jobs`. Ten are `DELETE` endpoints; five are retention deletes that run unattended.

Schema evolution: VEYRS has no migration tool; `sync_columns` adds model columns to existing tables on upgrade. Its add-column path (lines 146-176: `ADD COLUMN IF NOT EXISTS`, default, `NOT NULL`, foreign key) and the NOT-NULL-without-default refusal never ran; `_literal_default` is 0/27. The suite creates a fresh schema through `init_db`, so the upgrade path of an existing database has **no executed test** (Verified).

## 8. Missing negative scenarios and edge cases

Evidence = never-executed branch lines (sections 5-7). Summary of the patterns:

- **Wrong-but-well-formed credentials**: valid API key prefix + wrong secret, valid agent prefix + wrong secret, valid JWT for a disabled organization.
- **Expired/unknown tokens on refresh**: only the reuse path is tested.
- **Multi-tenant identity**: the same e-mail in two tenants at login.
- **Unresolvable or address-less hosts** in every outbound path (`check_url`).
- **Size/offset limits** on the update upload (`upload_chunk`).
- **Infrastructure faults** that must fail closed: release verification not runnable (`verify_dir`), database errors (`_db_handler`), `readyz` failure lines 124-134 of `readyz`.
- **One tenant failing inside a multi-tenant job** (bizservices retention has no isolation; SOAR housekeeping has it but never ran).
- **External systems**: Nessus/Tenable.sc drivers (`services/scanners.py` 60 %), LDAP bind/search, SMTP delivery (`mfa_delivery.send_email` 2/17).

## 9. Regression risks

| Risk | Evidence |
|---|---|
| Guard tests that already drifted from the code | 16 failing cases, most of them static guards (registry of encrypted columns, trust-store use, host inventory, unit diagnostics); see [Failed tests](failed-tests.md) |
| Static guards depend on string matching | e.g. `test_installers_require_hashes` matched a continuation line ([Failed tests](failed-tests.md)) |
| Disabled-by-default modules | SOAR/Sentinel/XDR jobs never run in the suite; a breaking change there stays green |
| Console behaviour | No browser E2E suite; the 5 node-based console tests were skipped in this run |
| Unmeasured code | `integrations/veyrs-agent`, shell scripts (including the root updater `scripts/veyrs-updater.sh`, exercised only through the `bench` fixture of `tests/test_update_methods.py`) |
| Tenant guard off by default in tests | `tenant_guard.MODE` is `"off"` without `settings.debug`; a new unbound write query is not caught unless a test sets `record` |
| Tests that pinned findings | SEC-01, SEC-09, SEC-10, SEC-15 in the measured run; changed with the 0.93.0 fixes (section 6) |

## 10. Recommended tests

> [!IMPORTANT]
> Everything in this section is a **recommendation** written against the measured run, when none of these tests existed. The table is kept as written; what 0.93.0 added is in the [status table](#status-of-the-recommendations-in-0930) after it. Where a finding is still open (SEC-xx), the "expected result" is the behaviour after the recommended fix; written today, such a test fails by design and documents the defect (mark it `xfail(strict=True)` until the fix lands).

Priorities: **P1** authentication, tenant isolation, agent credentials, secrets, update/release integrity, SSRF, unattended deletion. **P2** state-changing endpoints and background jobs. **P3** external drivers and measurement gaps.

| ID | Target | Objective | Scenario | Expected result | Priority | Reason |
|---|---|---|---|---|---|---|
| TREC-01 | `_principal_from_jwt` | Refuse a token for another tenant | Mint a token with the signing key for a non-superuser of org A carrying `org` = org B; call `GET /api/v1/assets` | 401; org B data never read | P1 | line 146 never executed; SEC-17 |
| TREC-02 | `_principal_from_jwt` | Refuse inactive principals without relying on `tv` | Valid token, then set `users.is_active=False` (or `is_locked`, `deleted_at`) **without** bumping `token_version`; separately disable the organization | 401 in each case | P1 | lines 133, 149 never executed |
| TREC-03 | `_principal_from_jwt` | Malformed claims fail closed | Signed tokens with `sub="x"`, missing `org`, `tv="abc"`, `scp="admin"` | 401 each; never a widened principal | P1 | lines 128, 140, 156 never executed |
| TREC-04 | `_principal_from_api_key` | Wrong secret on a known prefix | Create a key, present `veyrs_<prefix>_<wrong>` | 401; `last_used_at` unchanged | P1 | line 182 never executed |
| TREC-05 | `_principal_from_api_key`, `delete_user` | Keys die with their creator | Admin creates a `*:*`-scoped key, is deactivated then deleted; key used after each step | 401 after deactivation (after fix) | P1 | SEC-03, no test |
| TREC-06 | `ldap_auth.authenticate` | Empty password never binds | Directory configured (ldap3 mock server); password `""` | `None`, no bind attempted | P1 | never executed; RFC 4513 unauthenticated bind |
| TREC-07 | `_build_filter`, `_escape` | Filter injection is escaped | Identifiers `*`, `admin)(uid=*`, `a\\b`, NUL | Filter contains `\2a`, `\29`, `\28`, `\5c`, `\00`; `*` matches no account | P1 | never executed; attacker-controlled field |
| TREC-08 | `ldap_auth.find`, `groups` | Real search/bind path | ldap3 `MOCK_SYNC` directory with a user in nested groups; right and wrong password | identity + groups returned; wrong password -> `None` | P1 | 0 % on both; all tests monkeypatch `authenticate` |
| TREC-09 | `login` | Multi-tenant identifier does not enumerate | Same e-mail in orgs A and B, no slug: wrong password; right password valid in both; right in one | generic 401 and lockout charged to both; 409 with slugs; sign-in to the one | P1 | lines 457-476 never executed |
| TREC-10 | `refresh` | Every refusal path | Unknown token; expired token; token of a deactivated user | 401 each; `auth_events` reason `unknown_token` / `expired` / `inactive`; expired row revoked | P1 | lines 681, 700-704, 711 never executed |
| TREC-11 | `update_role` | Role admins cannot exceed themselves | Holder of a custom role with `role:admin` adds `platform:admin` / `*:*` to it | 403 (after fix) | P1 | SEC-06, no test |
| TREC-12 | `tenant_guard._check` | Write routes bind the tenant | Extend the GET walk to POST/PUT/PATCH/DELETE with minimal valid bodies, `MODE="record"` | no violation recorded | P1 | GET-only sweep; `MODE` off by default |
| TREC-13 | detail routes (sweep) | Cross-tenant reads by real ID | For each `GET .../{id}` route, create the object in org B and request it as org A admin | 404 everywhere | P1 | one route tested with a real object |
| TREC-14 | `ticket_visible` | Team scope on tickets | Restricted scope; unassigned ticket whose finding belongs to another team; unowned ticket with and without `include_unowned` | False / per `include_unowned` | P1 | lines 356-363 never executed |
| TREC-15 | `agent_extend_lease` | Lease extension is bound to agent and lease | Claimed job: correct lease; wrong lease; other agent's job; other tenant's job | new expiry; refused; refused; 404 | P1 | never executed; `extend_lease` 0/3 |
| TREC-16 | `agent_fail` | Machine-side failure transition | Agent fails its leased job; fails with a wrong lease | job `failed`, events kept; refused | P1 | never executed |
| TREC-17 | `services.agents.authenticate` | Malformed and wrong agent tokens | Token without separator; correct prefix, wrong secret | `None` both (route 401) | P1 | lines 228-229, 236 never executed |
| TREC-18 | `rotate_agent_token` | Rotation through the route | `agent:admin` rotates; old token used; new token used; org B admin rotates org A agent | old 401, new 200; 404 cross-tenant | P1 | route never executed |
| TREC-19 | `lease_token` | Query-string lease removed | `?lease_token=` without header | refused (after fix); the old assertion that pinned the query form is gone (see the status table) | P1 | SEC-10 pinned by a test |
| TREC-20 | `set_git_source`, `apply_update` | No unsigned console-chosen code as root | Console sets URL and empty signers; `POST /admin/updates/apply` `source=git` | refused unless a host-side signers file exists (after fix) | P1 | SEC-01 |
| TREC-21 | `updates.verify_dir` | Verification failure fails closed | `ssh-keygen` absent / `subprocess` raises `OSError` | state `error`, never `verified`; nothing applicable | P1 | lines 804-805 never executed |
| TREC-22 | `updates.upload_chunk`, `upload_finish` | Upload limits | total 0 / > `FILE_MAX_BYTES`; chunk > `CHUNK_MAX_BYTES`; wrong offset; extra bytes; changed size; incomplete file; two versions | `UploadError` each, partial data not promoted | P1 | lines 940-957, 1011-1033 never executed |
| TREC-23 | `net_guard.check_url` | DNS edge cases | `getaddrinfo` raises; returns only unparsable addresses; returns a public and a link-local address | `OutboundBlocked` for all three | P1 | lines 102-111 never executed; SEC-16 |
| TREC-24 | `trust_store.probe` | Probe target policy and audit | Platform admin probes a test TLS server; then a link-local metadata address on port 80 | audit row `trust_store.probe`; metadata/link-local refused (after a fix routing through `net_guard`) | P1 | route never executed; guard bypass (section 6) |
| TREC-25 | `web_tls.import_pair` | Certificate + key import | Invalid base64 PKCS#12; key not matching cert; valid pair | 422; refused with rollback; 201 + `web_certificate.import` audit, key never in response | P1 | never executed |
| TREC-26 | `mfa_send_code` | Delivered-code MFA | TOTP user; e-mail-method user (patched delivery); request burst | 409 `mfa_method_not_delivered`; code sent once; strict auth tier 429 | P1 | never executed |
| TREC-27 | `_claims` | No job from a dead token | Log out, then `POST` with `Prefer: respond-async` and the old access token | 401, no `background_jobs` row (after fix) | P1 | SEC-07 |
| TREC-28 | `verify_signature` | Inbound size and header validation | Body > `MAX_INBOUND_BYTES`; timestamp `"abc"`; same signed request twice with different event ids inside 300 s | `InboundError`; `SignatureError`; second refused (after nonce fix) | P1 | lines 107, 112-113; SEC-09 |
| TREC-29 | `soar.jobs.housekeeping` | Unattended deletion is bounded | Runs finished 6 and 8 days ago with `retention_days=1`; one tenant whose settings raise | only the 8-day run deleted; other tenants still pruned | P1 | never executed; deletes `soar_runs` |
| TREC-30 | `bizservices.jobs.retention` | Retention per tenant and isolation | Two tenants with different `retention_days`; first tenant's settings raise | each tenant cut at its own cutoff; second tenant still pruned (needs a fix: no try/except today) | P1 | never executed |
| TREC-31 | `sentinel.jobs.retention`, `easm.jobs.retention`, `prune_signals` | Retention boundaries | Rows just inside and just outside the cutoff, two tenants | only outside rows of the right tenant deleted | P1 | never executed |
| TREC-32 | `_allowed_ops`, `_run_call_integration` | Playbooks stay read-only | Settings list a write operation; playbook step calls it | step refused; only `READ_OPERATIONS` callable | P1 | 0/4 and 0/28 |
| TREC-33 | `sync_columns`, `_literal_default` | Upgrade of an existing schema | Drop a nullable column with a scalar default, a NOT NULL column without default, and an FK column; run `sync_columns` | first re-added with default; second reported `manual`; FK recreated with its `ON DELETE` | P2 | lines 146-176 never executed |
| TREC-34 | `sentinel.api.rollback`, `reject` | Response action state machine | Proposed -> reject; executed -> rollback; rollback twice; `sentinel:read` caller; other tenant | allowed transitions only; 403; 404 | P2 | never executed |
| TREC-35 | `delete_peer`, `redelegate_peer` | Peer trust removal | Configured peer deleted; redelegated | `sentinel_peers` row and its sealed token gone / replaced; audit row | P2 | never executed |
| TREC-36 | `put_policy` | Auto-response policy | Set an action type to automatic; unknown action type; non-admin | stored; 422; 403 | P2 | never executed |
| TREC-37 | `update_connector`, `delete_connector`, `test_connector` | Connector lifecycle | PATCH a secret; GET it back; test against a link-local URL; delete | secret never echoed; test blocked by `net_guard`; delete removes links | P2 | never executed |
| TREC-38 | `delete_provider` | AI provider removal | Delete the default provider | row gone, default cleared (`_clear_default`), audit row | P2 | never executed |
| TREC-39 | `revoke_acceptance` | Risk acceptance revocation | Revoke an active acceptance; revoke twice; `risk:read` caller | revoked + audited; idempotent or 409; 403 | P2 | never executed |
| TREC-40 | `inventory_import`, `inventory_resolve` | Bulk inventory write | Import a file with duplicates and unknown products; resolve aliases | one asset per identity; unknowns reported, not created | P2 | never executed |
| TREC-41 | `background_jobs._heartbeat` | Liveness of async jobs | Run a job with a short heartbeat; stop the ticker | heartbeat advances; stale job reads `interrupted` | P2 | 0/14 |
| TREC-42 | `soar.worker.run_cli` | Worker loop control | Start with a patched engine; send SIGTERM | exit 0 after the current tick | P2 | 0 % |
| TREC-43 | `recompute_tenant` | Baseline recomputation | Seed metric samples; recompute; frozen baseline | baselines updated; frozen untouched | P2 | 0/47 |
| TREC-44 | `xdr.jobs.correlate_all`, `pull_connectors` | Scheduled XDR work | Module enabled, two tenants, one failing connector | other tenant correlated; failure logged | P2 | 0 % |
| TREC-45 | `recompute`, `verification` | Scheduled recompute and change verification | Run each job with seeded data | result summary matches rows written | P2 | 0 % |
| TREC-46 | `case_observable_delete`, `put_case_settings` | Case edits and settings | Delete an observable of another case id; change settings as `case:write` | 404; 403 | P2 | never executed; cases branch 55 % |
| TREC-47 | `delete_exception`, `bulk_alerts` | Detection triage writes | Bulk-close alerts across two tenants' ids; delete an exception | only own-tenant alerts changed; exception gone, rule re-evaluates | P2 | never executed |
| TREC-48 | `_db_handler`, `readyz` | Fault responses | Route raising `OperationalError`; database or Redis down for `/readyz` | 500 with correlation id, no SQL text; readyz 503 `degraded` | P2 | lines 219-221, 124-134 never executed |
| TREC-49 | `retention.run_cli`, `check` | CLI wrappers | Invoke with and without a database | exit codes 0 / non-zero, readable output | P3 | 0/13, 0/33 |
| TREC-50 | `TenableScDriver._login`, `_NessusApiDriver.fetch_report` | Scanner drivers | Mocked HTTP: login, list, report, 401, timeout | parsed scans; `ScannerError` on 401/timeout; session logged out | P3 | 13 functions never executed |
| TREC-51 | `mfa_delivery.send_email` | SMTP delivery | Local fake SMTP server; relay refusing | message with masked code; delivery error surfaced | P3 | 2/17 |
| TREC-52 | `frontend/console/*.js` (harness) | Run the console JS tests | Install node on the CI host; set `VEYRS_NODE` | the 5 skipped tests execute | P3 | skipped in this run |
| TREC-53 | `integrations/veyrs-agent`, subprocess scripts (measurement) | Measure what is already tested | Add `--cov=integrations` and coverage `subprocess` patching (`COVERAGE_PROCESS_START`) | agent and docs-generator lines appear in the report | P3 | unmeasured (section "How to read") |

### Status of the recommendations in 0.93.0

Found by reading every test added or changed between the 0.92.2 base and the 0.93.0 tree (`git diff --stat` over `tests/`). Items not listed are still open.

| ID | State | Test(s) | What is still missing |
|---|---|---|---|
| TREC-01 | Covered | `test_a_token_for_another_tenant_is_refused` (parametrised: superuser and not) | - |
| TREC-05 | Covered | `test_a_key_dies_with_its_creator`, `test_a_key_never_holds_more_than_its_creator_now` | - |
| TREC-11 | Covered | `test_a_role_editor_cannot_create_a_role_above_itself`, `test_a_role_editor_cannot_widen_a_role_it_holds`, `test_a_role_editor_cannot_mint_an_org_admin` | - |
| TREC-19 | Covered | `test_lease_token_is_read_from_the_header_only` | - |
| TREC-20 | Covered | `test_the_console_may_not_choose_who_signs_the_tags`, `test_updater_never_takes_signers_from_the_console`, `test_updater_lets_a_console_repository_through_with_host_signers` | the `POST /admin/updates/apply` route itself is not called |
| TREC-27 | Covered | `test_a_logged_out_token_queues_nothing` | - |
| TREC-12 | Partly | `test_another_tenants_id_is_refused` (POST/PATCH `/assets` refuse another tenant's owner, team, department and business-service ids) | the write-route sweep with `tenant_guard.MODE="record"` |
| TREC-23 | Partly | `test_a_rebinding_name_is_refused_at_connect_time` (public answer, then link-local) | `getaddrinfo` raising; only unparsable answers |
| TREC-24 | Partly | `test_the_trust_store_probe_goes_through_the_guard`, `test_the_trust_store_probe_connects_to_the_judged_address` (service function) | the route and its `trust_store.probe` audit row |
| TREC-28 | Partly | `test_a_captured_request_is_accepted_once`, `test_without_redis_the_delivery_is_refused_not_accepted_twice` | body over `MAX_INBOUND_BYTES`; non-numeric timestamp header |

Near misses that do **not** close an item: `test_rejecting_a_risk_acceptance_is_audited` calls `reject`, not `revoke` (TREC-39 open); `test_the_body_is_a_named_model` checks the OpenAPI schema of `PUT /cases/settings` without calling it (TREC-46 open); the four new tests in `tests/test_phase16_runner.py` import the agent, whose lines are still not measured (TREC-53 open); `bizservices.jobs.retention` still has no per-tenant `try/except` (TREC-30 open, `features/bizservices/jobs.py:36-49`).

### Top 10 by risk

TREC-01, TREC-02, TREC-06, TREC-07, TREC-09, TREC-12, TREC-15, TREC-20, TREC-22, TREC-29: they cover token forgery and stale principals, the LDAP sign-in path that no test executes, tenant isolation on writes, agent lease binding, code that runs as root, and unattended deletion. In 0.93.0 TREC-01 and TREC-20 have tests and TREC-12 is partly covered; the other seven are open.
