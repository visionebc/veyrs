---
title: Code audit and technical debt
purpose: Know which mechanically detected code findings are real, how severe they are, which ones release 0.93.0 fixed and what remains, before refactoring or deleting anything.
scope: Reviewed interpretation of the generated findings page (TODO markers, import cycles, duplicate bodies, dead-code candidates, complexity, module size, swallowed exceptions, missing docstrings) plus dependencies, logging consistency, validation and evidenced performance patterns. First audited at 07c93fe; every AUD item re-checked in the 0.93.0 tree, where most were fixed. Nothing was run against a database. Security vulnerabilities are in the security article.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [site/devref/render.py, site/devref/analyze.py, site/devref/explain.py, site/build.py, scripts/public-export.sh, scripts/freeze-deps.sh, pyproject.toml, requirements.txt, requirements-dev.txt, backend/veyrs/main.py, backend/veyrs/observability.py, backend/veyrs/cli.py, backend/veyrs/modules.py, backend/veyrs/intel/feeds.py, backend/veyrs/services/intel_refresh.py, backend/veyrs/api/v1/auth.py, backend/veyrs/api/v1/compliance.py, backend/veyrs/api/v1/ai.py, backend/veyrs/api/v1/policies.py, backend/veyrs/api/v1/engagements.py, backend/veyrs/features/grc/api.py, backend/veyrs/features/sentinel/api.py, backend/veyrs/features/sbom/api.py, backend/veyrs/features/cases/api.py, backend/veyrs/features/cases/config.py, backend/veyrs/features/detection/api.py, backend/veyrs/features/tip/api.py, backend/veyrs/features/ueba/api.py, backend/veyrs/features/events/buffer.py, backend/veyrs/features/events/pipeline.py, backend/veyrs/features/events/hooks.py, backend/veyrs/features/events/syslog_receiver.py, backend/veyrs/features/events/worker.py, backend/veyrs/features/soar/worker.py, backend/veyrs/features/cloud/collector.py, backend/veyrs/services/trust_store.py, backend/veyrs/services/versions.py, backend/veyrs/services/notifications.py, backend/veyrs/security/tenant_guard.py, integrations/veyrs-agent/veyrs_agent.py, frontend/console/app.js, INSTALL.md, tests/test_cli_logging_0930.py, tests/test_typed_bodies_0930.py, tests/test_phase16_runner.py, tests/test_phase24_dependencies.py, tests/test_devref.py, docs/testing/known-issues.md, docs/audit/risks-and-debt.md]
related: [dev/guide.md, dev/maintenance.md, dev/security.md, dev/testing.md, audit/risks-and-debt.md, testing/known-issues.md]
---

# Code audit and technical debt

> Analysed at commit `61ba3b8` (VEYRS 0.92.2, 2026-12-20), the base of release 0.93.0; the release's own changes on top of it were checked in the 0.93.0 tree: every citation into a file they touch was re-read and re-numbered. First written at `07c93fe` (0.90.1). Raw evidence: the generated findings page (static AST analysis by `site/devref/analyze.py`, regenerated from the 0.93.0 tree); each item was re-checked with `grep` and by reading the cited lines. Runtime impact is not measured unless stated; the tests named as evidence were read, not run for this article.

**Confirmed** = the defect is visible in the code as described. **Hypothesis** = the code makes it plausible; impact or intent needs a run or the owner's decision. **Fixed in 0.93.0** = the change is in the 0.93.0 tree and a test that targets it exists.

## 1. Generated finding categories, reviewed

Figures are those of the 0.93.0 tree; the 07c93fe figure follows in brackets where it changed.

| Category | Generated count | After review | Notes |
|---|---|---|---|
| TODO / FIXME / XXX / HACK | 0 | 0 | `grep -rnE "#\s*(TODO\|FIXME\|XXX\|HACK)"` over `backend scripts site tests integrations tools`: 0 outside the vendored, minified `site/devref/assets/mermaid-11.17.2.min.js`; console JS: 0. Deferred work is written as `shortcut:` comments instead (3: two in `site/devref/`, one in `services/net_guard.py`) |
| Circular imports | 7 strongly connected groups (41, 22, 5, 3, and three of 2 modules) [9 groups] | 7, real | function-level imports included; most cycles are broken at runtime by importing inside the function (AUD-12) |
| Duplicate function bodies | 1 group | 1, deliberate copy, now tested | `services/versions.py:192` and `integrations/veyrs-agent/veyrs_agent.py:483` (AUD-10) |
| Potentially dead code | 12 functions [26] | 0 unreferenced; 8 job entry points, 4 public/extension surface | see section 2 (AUD-05) |
| Complexity ≥ 40 | 59 functions [66] | 46 in `backend/veyrs`, 13 in `site/`, `scripts/`, `tools/` | the metric now counts a nested function's branches for the nested function only (AUD-21); the drop from 66 is mostly that correction (AUD-13) |
| Largest modules | top 40 listed | `services/cmdb.py` 2,100 lines; `frontend/console/app.js` 15,958 lines (not in the Python list) | AUD-14 |
| Swallowed exceptions | 20 [26] | the AUD-06 notice and the AUD-18 event-buffer and pipeline sites now log; the remaining 20 are the commented best-effort sites (teardown, optional enrichment, route matching), not re-reviewed one by one in 0.93.0 | AUD-06, AUD-18 |
| Public functions without docstring | 2,561 [2,556] | not reviewed one by one | per file on documentation coverage (AUD-15) |
| Security scanners | none in the gate | confirmed | `scripts/ci.sh` runs no SAST or secret scanner; dependency advisories only through `scripts/osv-check.py` |

## 2. Dead-code candidates, checked with grep

Search: `grep -rnw <name>` over `backend tests scripts frontend integrations infrastructure docs`, excluding the `def` line. The analyzer misses dotted strings `"module:function"` and names exported through `__all__`.

| Verdict at 07c93fe | Functions | 0.93.0 |
|---|---|---|
| **Reachable** (registered by dotted string in a `JobSpec`) — false positive | `cases.service.sla_job`, `dashboards.jobs.history_retention`, `easm.jobs.cert_expiry`, `grc.jobs.collect_evidence`, `sentinel.jobs.peer_sync`, `soar.jobs.housekeeping`, `xdr.jobs.pull_connectors`, `xdr.jobs.correlate_all` (8) | unchanged; still listed by the generator |
| **Exported, no caller** (listed in `__all__`) | `services.docs.publication_for`, `services.intelligence.kev_due_soon`, `services.notifications.webhook_targets` (3) | kept; `webhook_targets` now has a caller, the outbound webhook queue of the notification dispatcher (`services/notifications.py:417`) |
| **Extension API with no registrant** | `features.events.hooks.enricher` (documented decorator), `features.remediation_plus.service.register_advisory_source` (documented seam) (2) | kept |
| **Mentioned only in a docstring** | `features.detection.service.get_alert` (the API defines its own `get_alert`), `features.events.maintenance.active_windows` (2) | **deleted** |
| **No reference anywhere** | `data.attack.tactic_shortnames`, `features.attack_paths.service.relationship_kinds`, `features.attack_paths.service.compromise_kinds`, `features.bizservices.service.iter_ids`, `features.events.buffer.reset_client`, `features.grc.service.control_label`, `features.hunting.service.counts_for`, `services.agents.unregister_result_handler`, `services.mfa_policy.set_required`, `services.secret_mask.forget_key`, `services.ticketing.refresh_group` (11) | **deleted** |

`grep -rnw "def <name>"` over `backend integrations` finds none of the 13 deleted names in the 0.93.0 tree; the five public/extension functions remain (`services/docs.py:379`, `services/intelligence.py:937`, `services/notifications.py:581`, `features/events/hooks.py:77`, `features/remediation_plus/service.py:66`).

## 3. Findings

### Confirmed

| ID | Severity | Component | File:line | Description | Evidence | Impact | Recommended action |
|---|---|---|---|---|---|---|---|
| AUD-01 | Medium | Release tooling | `scripts/public-export.sh:99` | **Fixed (0.91.0).** The public export excludes `site/devref/data/` (the live route table, the production schema with row estimates and RLS policies, test output, generated explanations), as the builder docstring says (`site/build.py:1010`) | the deny list ends with `'site/devref/data/*'` (`scripts/public-export.sh:97-99`), and the guard "excluded files really are absent" checks every entry of that list in the export (`scripts/public-export.sh:505-515`) | none now | none |
| AUD-02 | Low | Developer reference | `site/devref/explain.py:38`, `:147`, `:164-165` | **Fixed (0.91.0).** The defaults no longer name one deployment: the Ollama endpoint defaults to loopback `http://127.0.0.1:11434` unless `DEVREF_OLLAMA` is set, `--src` defaults to the checkout that contains the script, and the comment names no internal service | read | none now | none |
| AUD-03 | Medium | API, performance | `api/v1/compliance.py:133-144`, `features/grc/api.py:818-835`, `features/sentinel/api.py:251-257` | **Fixed in 0.93.0.** N+1 queries removed: `list_frameworks` reads every control count in one `GROUP BY framework_id`; `list_exceptions` joins controls and frameworks in the page query and is now paged (`offset`, `limit` ≤ 500, `total`); `get_incident` reads all action results with one `IN (...)` query | test_frameworks_endpoint_counts_controls_in_one_query, test_exceptions_list_is_paged_and_joins_its_controls, test_incident_detail_reads_action_results_in_one_query | none now | none |
| AUD-04 | Low | API, performance | `features/sbom/api.py:351-369` | **Fixed in 0.93.0.** `list_vulnerabilities` orders in SQL (malicious, severity via `CASE`, CVSS with no score as 0, component name, id) and pages (`limit` ≤ 5000, default 500, `offset`, `total`) | test_vulnerabilities_are_ordered_and_paged_by_the_database | none now | none |
| AUD-05 | Low | Several services | section 2 | **Fixed in 0.93.0.** The 13 module-level functions with no reference (11 unreferenced, 2 named only in a docstring) were deleted; the 5 public/extension functions stay | grep, section 2 | none now | none |
| AUD-06 | Low | Authentication | `api/v1/auth.py:1296-1301` | **Fixed in 0.93.0.** A failed notice to the old mailbox after an e-mail change is logged at WARNING with the traceback; the change itself still stands | `log.warning("e-mail change notice to the old address failed …", exc_info=True)` at `api/v1/auth.py:1301`; test_a_failed_notice_to_the_old_address_is_logged_and_the_change_kept | none now | none |
| AUD-07 | Low | Observability | `backend/veyrs/observability.py:86-94`, `cli.py:875`, `features/events/syslog_receiver.py:237`, `features/events/worker.py:204`, `features/soar/worker.py:35` | **Fixed in 0.93.0.** `setup_cli_logging` gives every CLI command, timer and worker the API's JSON log lines on **stderr** (stdout stays the command's answer); `cli.main` calls it first and the three workers call it instead of `basicConfig` (no `basicConfig` is left in `backend/veyrs`). A no-op when the root logger already has a handler | test_a_cli_command_logs_info_as_json_on_stderr_and_keeps_stdout_clean, test_workers_use_the_shared_logging_not_basicconfig | none now | none |
| AUD-08 | Low | Intelligence | `intel/feeds.py:366`, `:377` | **Fixed in 0.93.0.** The NVD sync library function reports its progress through the log, `sync_nvd` calling `log.info`; `print` remains only in `run_cli` (9 calls, the command's answer) | test_nvd_progress_goes_to_the_log_not_stdout | none now | none |
| AUD-09 | Low | Dependencies | `requirements.txt` header, `requirements-dev.txt`, `pyproject.toml:18-75` | **Fixed in 0.93.0.** Test tooling (`pytest`, `iniconfig`, `pluggy`, `Pygments`, `packaging`) moved from the production lock to `requirements-dev.txt` (`-r requirements.txt` plus the hashed test pins; `scripts/freeze-deps.sh` writes both); `certifi==2026.10.18` and `starlette==1.3.1` are declared in `pyproject.toml` (lines 60 and 24) | test_every_third_party_package_the_backend_imports_is_declared, test_the_production_lock_carries_no_test_tooling, test_freeze_deps_splits_the_lock_the_way_it_is_committed | none now | none |
| AUD-10 | Low | Scan agent | `services/versions.py:192`, `integrations/veyrs-agent/veyrs_agent.py:483` | **Fixed in 0.93.0.** The copy stays (the agent is standard-library only by design), and a parametrised test now runs both `upstream_version` implementations on 17 version strings (Debian epochs and revisions, RPM releases, `~rc`, `+dfsg`, empty and malformed input) and requires equal results | test_the_runner_and_the_server_reduce_versions_alike | drift is caught by the suite | none |
| AUD-11 | Low | API, validation | `api/v1/ai.py:714`, `api/v1/policies.py:270`, `features/cases/api.py:208`, `features/detection/api.py:1010`, `features/tip/api.py:691`, `features/ueba/api.py:247` | **Fixed in 0.93.0.** The six handlers take named pydantic bodies: `ScanTextIn` (`extra="forbid"`), `AssignmentContext` (a `RootModel` of field → scalar or list of scalars: rules may test any field name, so keys stay open, values are typed), and `CaseSettingsIn` / `DetectionSettingsIn` / `TipSettingsIn` / `UebaSettingsIn` built with `create_model` from each service's setting names with `extra="forbid"` (value types are still checked by the service) | test_the_body_is_a_named_model, test_unknown_keys_are_refused_and_known_ones_still_work | none now | none |
| AUD-12 | Medium | Architecture | generated cycles | **Open, not refactored in 0.93.0.** 7 import cycles; the largest now has 41 modules (30 at 07c93fe) including `veyrs.cli`, `security.deps` and `security.tenant_guard`; the lifecycle cycle still has 22 | `security/tenant_guard.py:53` still imports from `cli` inside a function "to avoid a cycle". Why not fixed: the 0.93.0 work order allowed the smallest correct change per finding and no refactor beyond it; moving `RLS_TABLES_*` and re-seaming 22 lifecycle modules touches import order in every process (API, CLI, workers) with no behaviour to test against | import-order bugs, untestable units, slow refactors | Move `RLS_TABLES_*` from `cli.py` into `models/base.py`; break the lifecycle group with an event or registry seam; do it in a release of its own |
| AUD-13 | Medium | Several | generated complexity | **Open, not refactored in 0.93.0.** 46 application functions at complexity ≥ 40 with the corrected metric (51 with the old one) | top: `features/easm/service.py` `ingest_document` 187 (285 lines), `features/identity/analysis.py` `analyze` 134, `features/remediation_plus/service.py` `intelligence` 101, `features/attack_paths/builder.py` `build` 85 (117 before the AUD-21 correction), `api/v1/auth.py` `login` 58. Why not fixed: splitting these is a refactor with no defect attached, outside the release's smallest-change rule; `login` is security-critical and a split needs its own review | defects concentrate where branches are | Split by input type or phase, one function per branch family; refactor `login` only with its tests (`test_fix_auth.py`, `test_account_security_0440.py`) |
| AUD-14 | Low | Several | generated largest modules | **Open, not refactored in 0.93.0.** `services/cmdb.py` 2,100 lines / 67 functions; `api/v1/auth.py` 1,616; `api/v1/admin.py` 1,583; `frontend/console/app.js` 15,958 lines | generated page and `wc -l`. Why not fixed: same rule as AUD-12/13; 0.93.0 added code to `admin.py`, `auth.py` and `app.js` for its fixes rather than moving code around them | merge conflicts, regex-only console guards | `cmdb.py`: one module per driver; `admin.py`: per resource; `app.js`: continue moving sections into `modules/` |
| AUD-15 | Low | Documentation | doc coverage | **Open.** 2,561 public functions without a docstring | generated | slower onboarding | Docstrings first on `services/` and `security/` public functions |
| AUD-16 | Low | Comments | `frontend/console/app.js:16935`, `backend/veyrs/cli.py:3-50` | **Fixed in 0.93.0.** The console comment names `tests/js/console_platform.mjs`; the CLI docstring (the text `python -m veyrs --help` prints first) lists every command | test_the_cli_docstring_names_every_command | none now | none |
| AUD-17 | Low | Documentation | `INSTALL.md:192` | **Fixed (0.91.0).** The section is now "The service runs as `veyrs`", matching `User=veyrs` in `infrastructure/systemd/veyrs-api.service:13` | read | none now | none |
| AUD-19 | Low | CLI | `backend/veyrs/cli.py:867-870`, `:1106`, `modules.py:403` | **Fixed in 0.93.0.** Feature hooks load after argument parsing; for the recovery commands in `RECOVERY_COMMANDS` (`init-db`, `sync-schema`, `check`, `keygen`, `bootstrap`, `platform-admin`, `update-git-source`, `modules`, `secrets`, `diagnose`) `load_hooks``(strict=False)` logs and skips a module whose hooks fail to import; every other command still stops on it. `init-db` still creates every table (tables come from the models, not the hooks) | test_a_broken_feature_hook_is_skipped_by_recovery_commands_only, test_init_db_still_creates_every_table_with_a_broken_hook | none now | none |

### Hypotheses (07c93fe), resolved in 0.93.0

| ID | Severity | Component | File:line | Description | Evidence | Impact | Recommended action |
|---|---|---|---|---|---|---|---|
| AUD-18 | Low | Events module | `features/events/buffer.py:53-67`, `:163`, `:173`, `:250`, `features/events/pipeline.py:92` | **Fixed in 0.93.0.** Every best-effort `except` in the event buffer (counters, counter reads, fingerprint claim and release) and the format-detection fallback in the pipeline calls `best_effort_failed`: one WARNING with traceback per call site per 60 s, DEBUG for repeats; the caller still carries on | test_best_effort_counter_failures_are_logged_rate_limited | a Redis failure is now visible without flooding the log | none |
| AUD-20 | Low | API, performance | 52 `router.get` handlers at 07c93fe | **Fixed in 0.93.0 for the lists that grow per import or upload.** Paged now (`limit`/`offset`, `total` where the shape is an object): engagement tests (`list_tests`, one per import), finding endpoints (`finding_endpoints`), SBOM versions (`list_versions`, one per upload), SBOM vulnerabilities (AUD-04), GRC exceptions (AUD-03). The configuration collections (roles, SLA policies, sources) and `GROUP BY` aggregates stay unpaged; `admin.list_members` was not changed | test_an_import_reports_the_scope_and_algorithm_it_used and test_endpoint_search_and_per_endpoint_status (the `AUD-20` assertions), test_vulnerabilities_are_ordered_and_paged_by_the_database (version list) | a console caller that expects every row must page (the defaults are 200-500) | Review the remaining tenant-data lists when one grows |
| AUD-21 | Low | Developer reference | `site/devref/analyze.py:148-171` | **Fixed in 0.93.0.** `complexity` walks `own_nodes`, which now also skips a `def`/`class` statement directly in the body, so a nested function's branches count only for it (`tip.stix.import_bundle` no longer carries its nested `run`) | test_complexity_counts_only_the_functions_own_branches | rankings on the findings page are per function | none |

## 4. Dependencies: declared versus imported

| Package (lock) | Imported by VEYRS code | Verdict (0.93.0) |
|---|---|---|
| fastapi, starlette, pydantic, pydantic-settings, SQLAlchemy, redis, argon2-cffi, cryptography, PyJWT, email-validator, ldap3, httpx, certifi, reportlab, openpyxl, python-docx, pypdf, segno | yes (`backend/veyrs`) | declared and used (`starlette`, `certifi` declared in 0.93.0, AUD-09) |
| psycopg | `scripts/devref-collect.py`; the SQLAlchemy driver at runtime | used |
| uvicorn, python-multipart, pillow | not imported; server binary, FastAPI form parsing, reportlab images | declared on purpose (`pyproject.toml` comments) |
| pytest, iniconfig, pluggy, Pygments, packaging | tests only | `requirements-dev.txt` only, not in the production lock (AUD-09) |
| lxml, python-dotenv, uvloop, httptools, watchfiles, websockets, anyio, h11, httpcore, idna, … | transitive | expected in a full lock |

Imports per file are on each generated file page; `test_every_third_party_package_the_backend_imports_is_declared` keeps every third-party import of `backend/veyrs` declared. `pytest-cov` is used by the full documented run (`scripts/devref-collect.py`) but is in neither lock (`.coveragerc` says so).

## 5. Logging consistency

- 110 of 448 Python files under `backend/veyrs` create a logger; `print()` is called in 18 files (177 calls, AST count), all inside `run_cli`-style handlers whose output is the command's answer (`cli.py` 60, `services/secret_storage.py` 32, `services/mfa_admin.py` 15).
- API: JSON lines on stdout (`observability.py:75-83`). CLI commands, timers and workers: the same JSON lines on stderr through `setup_cli_logging` (AUD-07). How operators read them: [monitoring](../operations/monitoring.md).

## 6. Risk assessment summary (0.93.0)

| Area | Risk | Driving findings |
|---|---|---|
| Information exposure at release | Low (AUD-01 and AUD-02 fixed) | deployment-specific names in shipped files (risks-and-debt TD-31) |
| Performance at scale | Low (not measured) | AUD-03, AUD-04, AUD-20 fixed for the lists that grow per import |
| Maintainability | Medium | AUD-12, AUD-13, AUD-14 open; AUD-05 fixed |
| Operability (logs, recovery tooling) | Low | AUD-07, AUD-08, AUD-18, AUD-19 fixed |
| Supply chain hygiene | Low | AUD-09, AUD-10 fixed |
| API contract and validation | Low | AUD-11 fixed |
| Documentation accuracy | Low | AUD-15 open; AUD-16 fixed |

## 7. Relation to the risk and debt register

The AUD items are code findings of this audit and are tracked here only. The [risk and technical-debt register](../audit/risks-and-debt.md) owns the items of the 0.39.1 documentation audit; its TD-39 (lifecycle import cycle) is the 22-module cycle AUD-12 measures, and its TD-31 lists the deployment-specific names still shipped.
