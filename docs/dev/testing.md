---
title: Testing and QA
purpose: Run the VEYRS test suite exactly as the code expects, read the results and coverage of the recorded full run at 07c93fe, know what the 0.93.0 test inventory adds, and which quality gates exist and which are only recommended.
scope: The pytest suite, its configuration, fixtures and safety guards, the shell test harnesses, the release gate and release-pipeline guards, the measured results and coverage of the full run of 2026-12-19. Not covered - the analysis of each failure (failed-tests.md) and the gap analysis with recommended tests (missing-tests.md).
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [pytest.ini, .coveragerc, scripts/test.sh, tests/conftest.py, tests/README.md, scripts/ci.sh, scripts/verify-release.sh, scripts/publish-github.sh, scripts/public-export.sh, scripts/ip-guard.sh, scripts/test-publish-github.sh, scripts/test-docker-stack.sh, scripts/test-setup-docker.sh, scripts/i18n-check.py, scripts/osv-check.py, scripts/check-docs-refs.py, scripts/check-docs-links.py, backend/veyrs/cli.py, backend/veyrs/security/tenant_guard.py, backend/veyrs/services/updates.py, tests/test_phase10_hardening.py, tests/test_fix_auth.py, tests/test_console_platform.py, tests/test_mod_tip_perf.py, tests/test_mod_events_perf.py, tests/test_phase52_release_signing.py, docs/testing/strategy.md, docs/testing/known-issues.md, docs/testing/critical-flows.md, docs/testing/coverage-matrix.md, docs/TESTING_GUIDE.md, docs/DEVELOPMENT.md, INSTALL.md, requirements.txt, requirements-dev.txt, pyproject.toml, scripts/freeze-deps.sh]
related: [dev/failed-tests.md, dev/missing-tests.md, dev/security.md, dev/processes.md, testing/strategy.md, testing/coverage-matrix.md, testing/critical-flows.md, testing/known-issues.md, TESTING_GUIDE.md]
---

# Testing and QA

> Analysed at commit `61ba3b8` (VEYRS 0.92.2, 2026-12-20), the base of release 0.93.0; the release's own changes on top of it were checked in the 0.93.0 tree: every citation into a file they touch was re-read and re-numbered. First written at `07c93fe` (0.90.1). Method: every mechanism below was read in the code; counts come from an AST walk of `tests/`, from the JUnit XML, `pytest.log` and `coverage.json` of the full run of 2026-12-19 on that commit, and from the generated pages Test inventory, Test results and Test coverage. The suite was not re-run for this article.

## Summary

| Item | Value | Evidence |
|---|---|---|
| Framework | pytest 9.0.3 (pinned in `requirements-dev.txt` since 0.93.0, no longer in the production lock `requirements.txt`; also the `dev` extra of `pyproject.toml`), FastAPI `TestClient` (httpx 0.28.1, production lock) | `pytest.ini`, `client` |
| Database | Real PostgreSQL, a database whose name ends in `_test`; schema built by `init_db` once per session, RLS forced | `_schema` |
| Redis | A non-zero database index, never the one `.env` names | `_assert_is_test_redis` |
| Size | At 07c93fe (the run): 242 test files, 3,129 test functions, 8,280 executed cases, 190 fixtures, 11 support modules. 0.91.0: 244 files, 3,134 functions. **0.93.0 tree: 256 files, 3,255 functions, 193 fixtures** (see [Counts](#counts)) | AST walk of `tests/`, dev-tests.html, `junit.xml` |
| Last full run (recorded) | 2026-12-19, commit `07c93fe`, exit 1: 8,258 passed, 16 failed, 0 errors, 6 skipped in 1,599 s. All 16 failures are fixed in 0.93.0 ([Failed tests](failed-tests.md)); the coordinator's full run of the release replaces these figures in the generated pages | Test results |
| Coverage | Statements 85.0 %, branches 72.5 %, coverage.py combined total 82.0 % | `coverage.json` totals |
| CI | None. No `.github/` or `.gitea/` directory; the release gate `scripts/ci.sh` is run by hand and covers 10 test files | Verified |
| Browser E2E, load tests, mutation tooling | None | Verified, see [Inventory](#inventory-by-type) |

## Counts

AST walk of `tests/test_*.py` (module-level `test*` functions plus `test*` methods of `Test*` classes; `grep -c "def test_"` gives one more: a `def test_get` inside a sample source string in `test_devref.py`). The 0.91.0 column is the same walk on that tree.

| | 0.91.0 | 0.93.0 tree | Change |
|---|---:|---:|---:|
| Test files | 244 | 256 | +12 |
| Test functions | 3,134 | 3,255 | +121 |
| Fixtures (`@pytest.fixture`) | - | 193 | |
| Support modules (not `test_*.py`) | 11 | 11 | 0 |

New files. Two came with the upstream 0.92 releases, ten with 0.93.0 (the `_0930` suffix names the release; four of them were written as `_0920`/`_0911` and renamed before the release, so no file with those names exists):

| File | Tests | What it pins |
|---|---:|---|
| `test_api_key_owner.py` | 4 | SEC-03: a key dies with its creator, never exceeds the creator's current permissions, expiry policy |
| `test_role_ceiling.py` | 3 | SEC-06: a role editor cannot grant more than it holds |
| `test_net_guard_pinning.py` | 6 | SEC-16: DNS rebinding refused at connect time, the trust-store probe goes through the guard, LDAP certificate verification in production |
| `test_asset_refs_tenant.py` | 2 | asset owner/team/department/business-service ids of another tenant refused |
| `test_api_validation_0930.py` | 12 | request validation, risk-acceptance expiry in the tick, notification links |
| `test_typed_bodies_0930.py` | 2 | AUD-11: the six formerly bare `dict` bodies are named models |
| `test_cli_logging_0930.py` | 6 | AUD-07/08/16/19: CLI logs JSON on stderr, workers use the shared logging, NVD progress in the log, broken feature hooks |
| `test_console_api_drift_0930.py` | 5 | the console reads the fields the API sends |
| `test_engagement_admin_0930.py` | 7 | asset groups, engagement PATCH/DELETE, import options |
| `test_webhooks_templates_0930.py` | 8 | outbound webhooks (secret shown once, signed delivery and retry, metadata address refused) and notification template overrides |
| `test_bell_follows_teams_0921.py` | 2 | upstream 0.92: team notices reach their team |
| `test_satom_nuclei.py` | 6 | upstream 0.92: the SATOM link and its scans |

Existing files that gained tests in 0.93.0 (count before -> after): `test_fix_deploy.py` 29 -> 37, `test_site_render.py` 17 -> 21, `test_phase58_oidc.py` 7 -> 11, `test_phase16_runner.py` 7 -> 11, `test_docs_center.py` 17 -> 20, `test_mod_sentinel_api.py` 11 -> 14, `test_phase24_dependencies.py` 12 -> 15, `test_phase48_secret_vault.py` 45 -> 48, `test_update_methods.py` 23 -> 26, `test_console_dialog_payloads.py` 7 -> 9, `test_phase17_itsm_inbound.py` 20 -> 22, `test_phase55_local_update.py` 20 -> 22, `test_restore_as_superuser.py` 6 -> 8, and +1 each in `test_account_security_0440.py`, `test_audit_rls.py`, `test_background_jobs_0680.py`, `test_devref.py`, `test_docker_web_update.py`, `test_fix_auth.py` (one replaced, one added), `test_mod_events_config.py`, `test_mod_events_ingest.py`, `test_mod_grc_workflow.py`, `test_mod_sbom_api.py`, `test_phase10_hardening.py`, `test_phase26_scope.py`, `test_phase34_inventory_and_scanning.py`, `test_phase5_intel_docs.py`, `test_phase7_compliance.py`. Which SEC-xx findings and TREC-xx recommendations they close: [Missing tests](missing-tests.md#status-of-the-recommendations-in-0930).

Every other figure on this page (inventory by type, results, coverage) is the record of the 2026-12-19 run on 07c93fe.

## Testing mechanisms that exist

```mermaid
flowchart LR
  dev["operator / developer"] --> ts["scripts/test.sh<br/>loads .env, .env.test<br/>exports test env"]
  ts --> py["venv/bin/python -m pytest<br/>pytest.ini"]
  py --> cf["tests/conftest.py<br/>refuse non-_test DB<br/>refuse Redis db 0"]
  cf --> sch["_schema: init_db()<br/>create_all, RLS, seed roles"]
  sch --> tc["tests<br/>TestClient(app) / SessionLocal / static file reads"]
  tc --> pg[("PostgreSQL *_test<br/>RLS forced")]
  tc --> rd[("Redis db != 0")]
  ci["scripts/ci.sh<br/>release gate"] --> syn["bash -n every script"]
  ci --> refs["check-docs-refs.py"]
  ci --> site["site/build.py + check-docs-links.py"]
  ci --> ts
  ci --> exp["public-export.sh --check-only"]
  pub["scripts/publish-github.sh"] --> vt["verify_tree"]
  pub --> va["verify_release_assets"]
  pub --> vr["verify-release.sh"]
  upd["updater: services/updates.py verify_dir"] --> vr
  click cf "dev-f-tests-conftest-py.html#fn-_assert_is_test_database"
  click sch "dev-f-backend-veyrs-cli-py.html#fn-init_db"
  click upd "dev-f-backend-veyrs-services-updates-py.html#fn-verify_dir"
  click refs "dev-f-scripts-check-docs-refs-py.html"
  click site "dev-f-site-build-py.html"
```

### pytest suite

- **Configuration** (`pytest.ini`): `pythonpath = backend`, `testpaths = tests`, `addopts = -q --strict-markers`, one declared marker `integration` (carried by one test only, `tests/test_mod_events_perf.py:56`), and `filterwarnings = error::DeprecationWarning:veyrs.*` — a deprecation raised from VEYRS code fails the test. **Verified.**
- **No unittest-style suite, no `tests/__init__.py`.** 28 `Test*` classes hold 128 test methods; everything else is module-level functions. **Verified (AST).**
- **Real database, not SQLite.** 165 of 242 test files reference the app or database fixtures (`client`, `org_a`/`org_b`, `admin_a`/`admin_b`, `SessionLocal`, `TestClient`, `engine`); 77 never touch them (pure functions and static reads of console, docs, units and installers). **Verified (grep; a file count, not a per-test count).**
- **API tests** call the in-process app through `TestClient(app)` (`client`); authentication is a real `POST /api/v1/auth/login` (`login`), so the token, permission and RLS paths are the production ones.
- **Route protection guard**: `test_every_route_is_protected` walks the live route table and probes every route without credentials, flushing the limiter before each probe so a 429 cannot hide an unauthenticated 200 (`tests/test_phase10_hardening.py:268`).
- **RLS bypass guard**: `test_the_test_role_does_not_bypass_rls` (`tests/test_fix_auth.py:740`) checks the connected role against `rls_bypass_problem` (superuser or `BYPASSRLS` fails). It passed in the run, so the run's database role did not bypass RLS. **Verified (run result).**

### conftest guards and session setup

`tests/conftest.py` does its checks at import time, before any fixture writes a row:

| Step | Code | Effect |
|---|---|---|
| Derive the DB URL | `_test_database_url` | `VEYRS_TEST_DATABASE_URL`, else `VEYRS_DATABASE_URL` with the trailing `/veyrs` replaced by `/veyrs_test` |
| Refuse a non-test DB | `_assert_is_test_database` | `RuntimeError` if the URL is empty or the database name does not end in `_test` |
| Refuse a production Redis | `_assert_is_test_redis` | `RuntimeError` if `VEYRS_TEST_REDIS_URL` is unset, names database 0, or differs from `VEYRS_REDIS_URL` |
| Pin the app env | lines 94-97 | `VEYRS_DATABASE_URL` and `VEYRS_REDIS_URL` overwritten with the test values; `VEYRS_ENVIRONMENT=development` and a fixed `VEYRS_SECRET_KEY` only if unset |
| Build the schema | `_schema` (session, autouse) | `init_db(None)`, then seeds "Test Installation Home" so fixture tenants are never the platform-home organisation |
| Flush limiter keys | `_flush_rate_limits`, `_clear_rate_limits` | Deletes `veyrs:rl:*` in the test Redis at session start/end and on every `login()`; a missing Redis is swallowed |

`init_db` (`backend/veyrs/cli.py:337`) runs `Base.metadata.create_all`, `sync_columns()`, `ENABLE` + `FORCE ROW LEVEL SECURITY` with policy `veyrs_tenant_isolation` on every table with a non-nullable `organization_id` (plus the pre-auth and strict-nullable lists), the idempotent `schema_steps`, `seed_roles()` and `seed_compliance()`. It never drops anything: the test database persists between runs.

### Fixtures, mocks and test data

| Kind | What exists | Evidence |
|---|---|---|
| Shared fixtures | `client`, `org_a`, `org_b` (a fresh organisation with an `org-admin` user, slug `tenant-a-<8 hex>`), `admin_a`, `admin_b` (Bearer headers), helpers `login`, `auth_headers`, password `ADMIN_PASSWORD` | `_make_org`, `org_a`, `admin_a` |
| All fixtures | 190 `@pytest.fixture` definitions; 43 module- or session-scoped; none uses `params=` | AST/grep |
| Support modules | `_module_helpers.py` (module switch/restore), `detection_support.py`, `easm_support.py`, `events_support.py`, `extended_support.py`, `grc_support.py`, `intel_plus_support.py`, `sentinel_support.py`, `soar_support.py`, `tip_support.py` | dev-tests.html |
| Test data | `tests/fixtures/` (532 KB): official CVSS corpora `cvss_official_v2.txt`, `_v3.txt`, `_v4.txt` (4,379 vectors), and module samples under `appsec/`, `events/`, `intel_plus/`, `tip/`; `tests/docs_refs_baseline.txt` for `check-docs-refs.py`; `tests/js/console_platform.mjs` (Node harness) | directory listing |
| Mocking | No `unittest.mock` anywhere (0 files). Isolation uses `monkeypatch` in 83 files: 309 `setattr`, 39 `setitem` (e.g. faking a module in `sys.modules`), 9 `setenv`, 4 `delenv`; plus hand-written fakes and stub apps. External calls are blanked by env (`VEYRS_SMTP_HOST=`, `VEYRS_TELEGRAM_BOT_TOKEN=`). `MemoryStore` in `security/mfa_delivery.py` is the in-process stand-in for the Redis code store, used by five auth test files and CLI dry runs | grep |
| Temp files | `tmp_path` in 499 places (count at 07c93fe); since 0.93.0 `test-publish-github.sh` works in a private `mktemp -d` root removed on exit (it used fixed `/tmp/pubtest*` paths that two runs could share) | `scripts/test-publish-github.sh:26` |

### Shell harnesses (not pytest)

| Script | Tests | Runs where | In the suite? |
|---|---|---|---|
| `scripts/test-publish-github.sh` | `publish-github.sh` `--update`/`--publish`/release on both the `gh` and REST paths, against a stubbed `gh`, a stateful `curl` stub and a local bare repo; a throwaway signing key; `SCRIPT=<mutated copy>` re-runs the scenarios against a mutated script | any git checkout with `ssh-keygen` | Yes: `test_the_offline_publish_harness_passes` (timeout 900 s). **Failed** in the recorded run (21 passed, 60 failed checks); fixed in 0.93.0, see [failed tests](failed-tests.md) |
| `scripts/test-docker-stack.sh` | assertions against a running container stack, each "the app cannot read X" paired with a superuser read proving X exists | a host with Docker and the stack up | No; static Docker guards live in `tests/test_container_stack.py` |
| `scripts/test-setup-docker.sh` | `veyrs-setup.sh` in Docker mode: `dryrun`, `registry`, `build`, `offline` | a disposable host restored from a snapshot, as root | No |

### Static guards (console, docs, deployment, i18n)

Many tests read files instead of running code; they are fast and catch drift:

- **Docs**: `test_docs_are_current.py` (runs `scripts/gen-schema-doc.py --check`, CLI commands in the manual), `test_docs_reference_is_current.py` (`scripts/gen-reference-docs.py --check`, 31 s), `test_docs_worked_example.py` (embedded `docker/compose.yaml` byte-identical), `test_docs_center.py` (domains, home, sidebar, search; since 0.93.0 that every absolute URL carries the `/docs-center` prefix of `site/build.py --base`; and, since the decision records were retired, `test_decision_records_are_retired`: no decision-record folder under `docs/`, no `adr` domain in `site/build.py`, no decision-record page or search entry in the build), `test_docs_diagrams.py`, `test_phase5_intel_docs.py`. `test_site_render.py` also refuses any built page whose text contains a path to the retired decision-record pages (`tests/test_site_render.py:181-182`).
- **Console** (`frontend/console/`): 20 `test_console_*.py` files (design tokens, contrast AA, keyboard a11y, dialog payloads vs API schemas, vhost names) and `test_phase31_console_wiring.py`, `test_phase42_console_screens.py`. Five console tests need Node (`VEYRS_NODE` or `node` on `PATH`) and were skipped.
- **Deployment**: `test_executable_bits.py` (`MUST_BE_EXECUTABLE` scripts stay `100755`), `test_installer_*.py`, `test_container_stack.py`, `test_container_images.py`, `test_api_unit.py`, `test_schema_steps.py`.
- **Code-wide invariants**: `test_trust_store.py` (outbound TLS goes through the trust store), `test_phase48_secret_vault.py` (every `*_enc` column registered, no direct `Fernet(`), `test_phase53_system_inventory.py` (every host in the code is in `network_requirements.REGISTRY`), `test_client_address.py`, `test_diagnostics.py`, `test_phase24_dependencies.py` (installers require hashes). Seven of the 15 functions that failed in the recorded run are guards of this kind, all fixed in 0.93.0; see [failed tests](failed-tests.md). Since 0.93.0 `test_phase24_dependencies.py` also requires every imported third-party package to be declared and the production lock to carry no test tooling.
- **i18n**: `scripts/i18n-check.py` validates every console and API catalog (no unknown keys, placeholders and numbers kept); it is run by `test_console_platform.py::test_every_catalog_is_valid_and_coverage_is_reported`, which also runs `scripts/i18n-extract.py --check` (`tests/test_console_platform.py:46`). `test_backend_i18n.py`, `test_api_display_i18n.py`, `test_site_i18n.py` cover server-side and site translations.
- **Mutation testing**: no tool (no mutmut, cosmic-ray or equivalent in the tree). "Mutation" is a manual procedure in [Testing guide](../TESTING_GUIDE.md) (revert the fix, watch the test fail) plus the `SCRIPT=` switch of `test-publish-github.sh`. **Verified (grep).**
- **Manual procedures**: `docs/testing/` ([strategy](../testing/strategy.md), [coverage matrix](../testing/coverage-matrix.md), [critical flows](../testing/critical-flows.md), [known issues](../testing/known-issues.md)) and the post-deploy checks of [Testing guide](../TESTING_GUIDE.md) (`/healthz`, `/readyz`). These are documents, not executable checks.

## Inventory by type

Heuristic classification from dev-tests.html: keywords of file name, test name and fixtures. "Primary" = one type per test (sums to 3,129); "Tagged" = tests carrying the type at all.

| Type | Primary | Tagged | What it really is |
|---|---:|---:|---|
| Unit | 1,205 | 1,205 | pure functions, parsers, engines, static file guards |
| API | 581 | 1,122 | `TestClient` against the app and the real test database (these are integration tests) |
| Authentication | 311 | 320 | login, MFA, tokens, sessions; the label also catches unrelated tests by keyword |
| UI | 227 | 275 | static reads of `frontend/console/` and `site/`; no browser |
| Database | 214 | 249 | RLS, schema reconcile, DDL steps, persistence |
| Scheduler & background | 218 | 231 | jobs, timers, workers, background jobs |
| Security | 192 | 192 | hardening, input handling, secrets |
| Performance | 62 | 88 | keyword-based; see below |
| Certificate | 55 | 63 | trust store, web TLS |
| Plugin | 47 | 62 | module switch, extensions |
| Regression | 15 | 25 | named regression tests (`test_fix_*`, inbox items) |
| Smoke | 2 | 2 | `test_healthz`, `test_healthz_reports_version` |

Categories with **zero** tests or no separate label:

- **Browser end-to-end / UI automation: 0.** No Selenium, Playwright or similar in `tests/` or `frontend/`. The only JavaScript execution is `tests/js/console_platform.mjs` under Node, skipped in the run.
- **Load / stress tests: 0.** Of the 62 "Performance" tests only two measure speed: `test_100k_indicators_10k_events` (index < 30 s, match < 3 s) and `test_ingest_throughput_and_query_latency` (50,000 events, ≥ 1,000 events/s, queries < 5 s). Both are single-process benchmarks inside the suite, not concurrent load. The other 60 match keywords such as "large", "many pages" or "timeout" and assert functional behaviour (sampled: `test_console_dialog_payloads.py`, `test_phase40_asset_sources.py`, `test_phase52_updates.py`).
- **Authorization: no label**, but tested: 149 `status_code == 403` assertions in 56 files, tenant-isolation tests with `org_a`/`org_b`, and the route-protection walk.
- **Integration / functional: no label.** In practice every API test is an integration test; the `integration` marker is on one test, so `-m "not integration"` deselects almost nothing.
- **Mock: no label.** Mocking is `monkeypatch` (above).

## Functions vs executed cases

| Count | Value | Source |
|---|---:|---|
| Test functions (AST) | 3,129 | 242 files; 128 of them are methods of 28 `Test*` classes |
| Cases with literal `parametrize` lists expanded | 3,694 | dev-tests.html |
| Executed cases (JUnit `<testcase>`) | 8,280 | `junit.xml`, `tests="8280"` |
| Distinct functions in JUnit | 3,129 | every discovered function ran |
| Parametrised functions | 136 | 5,287 cases (every id with `[…]`) |
| Unparametrised functions | 2,993 | 2,993 cases |

8,280 = 2,993 + 5,287. 140 `@pytest.mark.parametrize` decorators exist; 31 take a non-literal argument list that the static count can only count once. Three of them drive the official CVSS corpora: `test_v3_official` 2,592 cases, `test_v4_official` 1,058, `test_v2_official` 729 (4,379 together, `tests/test_cvss_official.py`). Next largest: `test_list_endpoints_return_a_valid_page` 35, `test_text_tokens_meet_AA` 32, `test_detect` 30. No fixture uses `params=` and no parametrisation is `indirect`, so classes and fixtures add no cases. A parametrised function counts as failed in the function view if any case fails, which is why 16 failed cases are 15 failed functions (`test_console_sort_keys_are_ones_the_api_accepts` failed for `/assets` and `/tickets`). **Verified.**

## Test results dashboard

Full run, commit `07c93fe9419d86cd770a7e444e0f9ff313e2ac19`, started 2026-12-19T21:21:09Z, finished 21:48:26Z, pytest exit code 1. Run on the primary app node from a pristine worktree of that commit, against database `veyrs_devref_test` and Redis database 14, with the environment `scripts/test.sh` sets.

| Metric | Cases (JUnit) | Functions (dev-test-results) |
|---|---:|---:|
| Discovered | 8,280 | 3,129 |
| Passed | 8,258 | 3,108 |
| Failed | 16 | 15 |
| Errors | 0 | 0 |
| Skipped | 6 | 6 |
| Not executed / blocked | 0 | 0 |
| Duration | 1,599.2 s summed test time (JUnit); 1,619.9 s pytest wall time ("0:26:59"); 27 min 17 s start to finish | |
| Warnings | 167 (mostly `StarletteDeprecationWarning`: `HTTP_422_UNPROCESSABLE_ENTITY`, `httpx` with `starlette.testclient`; one `PytestRemovedIn10Warning` from anyio) | `pytest.log` |

This is the recorded run; the coordinator's full run of 0.93.0 replaces these figures in the generated pages (dev-test-results.html). The 16 failures, with root causes and how 0.93.0 fixed each: [Failed tests and analysis](failed-tests.md). Two of the failing files are in the release gate's `GUARDS` list (`test_docs_are_current.py`, `test_docs_worked_example.py`), so `scripts/ci.sh` would have failed at that commit.

### Results by type

From dev-test-results.html#by-type (functions, primary type).

| Type | Passed | Failed | Skipped |
|---|---:|---:|---:|
| Unit | 1,194 | 9 | 2 |
| API | 579 | 1 | 1 |
| Authentication | 310 | 1 | 0 |
| UI | 226 | 0 | 1 |
| Scheduler & background | 218 | 0 | 0 |
| Database | 210 | 2 | 2 |
| Security | 192 | 0 | 0 |
| Performance | 62 | 0 | 0 |
| Certificate | 54 | 1 | 0 |
| Plugin | 47 | 0 | 0 |
| Regression | 14 | 1 | 0 |
| Smoke | 2 | 0 | 0 |

### Results by module under test

From dev-test-results.html#by-module: the module of the first application function a test calls. Only 1,391 of 3,129 functions resolve to one (static file guards and tests that go through `TestClient` URLs call no application function directly), so this table covers 44 % of the suite.

| Module group | Passed | Failed |
|---|---:|---:|
| veyrs (core) | 592 | 1 |
| veyrs.services | 441 | 1 |
| veyrs.security | 76 | 0 |
| veyrs.features.events | 53 | 0 |
| veyrs.engines | 34 | 0 |
| veyrs.features.tip | 23 | 0 |
| veyrs.intel, veyrs.features.soar | 21 each | 0 |
| veyrs.features.intel_plus | 14 | 0 |
| veyrs.features.sbom | 12 | 0 |
| veyrs.features.detection, .sentinel | 11 each | 0 |
| veyrs.features.cloud, .ueba | 10 each | 0 |
| 15 other groups | 1-9 each, 60 in total | 0 |

### Skipped tests (6)

| Test | Reason (from `pytest.log -rA`) |
|---|---|
| `tests/test_console_platform.py:148` | no node binary (set `VEYRS_NODE`); `tests/js/console_platform.mjs` not run |
| `tests/test_console_platform.py:157` | no node binary |
| `tests/test_console_redesign_0380.py:78` | node not installed on this host |
| `tests/test_console_redesign_0450_charts.py:195` | node not installed on this host |
| `tests/test_console_redesign_0450_shell.py:73` | node not installed on this host |
| `tests/test_phase52_release_signing.py:346` | the real release key is embedded; the placeholder case no longer applies (by design) |

Five skips are an environment gap (no Node on the test host), one is permanent.

### Slowest tests

From `--durations=0` (call phase). The top three take 1,000 s, 62.5 % of the summed test time.

| s | Test |
|---:|---|
| 568.90 | `test_phase52_release_signing.py::test_the_offline_publish_harness_passes` (failed) |
| 228.03 | `test_platform_jobs.py::test_run_due_runs_enabled_jobs_isolates_errors_and_skips_disabled_modules` |
| 203.18 | `test_mod_tip_perf.py::test_100k_indicators_10k_events` |
| 31.91 | `test_mod_events_perf.py::test_ingest_throughput_and_query_latency` |
| 31.20 | `test_docs_reference_is_current.py::test_the_generated_reference_matches_the_code` (failed) |
| 15.74 | `test_mod_ueba_pipeline.py::test_permissions_isolation_and_switch` |
| 12.15 | `test_netbox_reader_0670.py::test_a_sync_of_many_pages_stages_every_record_once` |
| 8.54 | `test_fix_api.py::test_openapi_is_off_in_production_unless_exposed` |
| 7.65 | `test_phase48_secret_vault.py::test_gc_lists_only_unreferenced_keys` |
| 7.62 | `test_phase48_secret_vault.py::test_the_cli_is_wired` |

### History

No scheduled full run exists. The previous full run noted in the release history is 0.26.0 (5,474 collected, 1 failure); see dev-test-results.html#trend.

## Coverage

coverage.py 7.18 with pytest-cov 7, line and branch, sources `backend/veyrs`, `scripts`, `site`. Totals from `coverage.json`:

| Measure | Covered / total | % |
|---|---:|---:|
| Statements (lines) | 63,919 / 75,168 | **85.0** |
| Branches | 17,311 / 23,870 | **72.5** (4,157 partial) |
| coverage.py total (statements + branches) | 81,230 / 99,038 | **82.0** |

The "82.0 %" headline is coverage.py's combined figure, not line coverage; line coverage alone is 85.0 %. 455 files were measured (442 `backend`, 10 Python files of `scripts/`, 3 of `site/`); shell scripts are not measurable. The repository's `.coveragerc` was picked up: `backend/veyrs/schema_steps/*` is omitted (no file of it in the report) and 126 lines are excluded by `pragma: no cover` and similar patterns. **Verified.**

### By module group

From dev-coverage.html#measured ("Lines" = statements).

| Group | Statements | Line % | Branch % |
|---|---:|---:|---:|
| veyrs.services | 16,277 / 18,866 | 86 | 75 |
| veyrs.api | 6,857 / 7,837 | 87 | 68 |
| veyrs.features.events | 5,925 / 6,626 | 89 | 80 |
| veyrs.features.detection | 3,502 / 4,081 | 85 | 73 |
| veyrs.features.sentinel | 2,869 / 3,513 | 81 | 66 |
| veyrs.features.soar | 2,421 / 3,150 | 76 | 64 |
| veyrs.features.tip | 2,446 / 2,811 | 87 | 74 |
| veyrs.models | 2,239 / 2,257 | 99 | 79 |
| veyrs.features.grc | 1,637 / 1,816 | 90 | 75 |
| scripts | 409 / 1,702 | 24 | 24 |
| veyrs.features.sbom | 1,504 / 1,688 | 89 | 77 |
| veyrs.features.intel_plus | 1,436 / 1,593 | 90 | 80 |
| veyrs.features.cases | 1,175 / 1,496 | 78 | 55 |
| veyrs.security | 1,312 / 1,460 | 89 | 78 |
| veyrs.features.identity | 1,283 / 1,411 | 90 | 83 |
| veyrs.features.easm | 1,156 / 1,372 | 84 | 67 |
| veyrs (core) | 1,013 / 1,322 | 76 | 61 |
| site | 703 / 966 | 72 | 68 |
| veyrs.intel | 243 / 322 | 75 | 66 |
| veyrs.data | 47 / 82 | 57 | 15 |
| 12 other groups | 83-96 % lines | | |

Weakest spots: `scripts` (24 %; only the Python scripts the tests import or run), `veyrs.data` (57 %, `data/attack.py` 52 %), `backend/veyrs/cli.py` 55 % / 41 % branches, `features/cases` branches 55 %, several `features/*/jobs.py` at 0 % (e.g. `attack_paths/jobs.py` 0 / 25). Details per file: dev-coverage.html#measured-files.

### By function

Mapped onto functions for the 455 measured files (a function's lines are its body without nested functions):

| State | Functions |
|---|---:|
| Fully covered | 2,857 |
| Partly covered | 2,045 |
| Never executed | 567 (list) |

Separately, the static call graph finds 293 critical functions (write endpoints, table writes, subprocesses, permission-gated) that no test reaches (dev-coverage.html#critical) and 380 of 907 endpoints with no test reference (dev-coverage.html#endpoints); both are static measures, not coverage. Test-to-code and requirement links: dev-traceability.html. Gap analysis and recommended tests: [Missing tests](missing-tests.md).

### Line coverage is not behavioural coverage

- A covered line ran during some test; nothing says an assertion checked its result. `veyrs.models` is at 99 % largely because class bodies execute at import.
- Failing tests still add coverage: the 16 failed cases count as executed lines.
- Static guard tests (docs, console, units) read files and add no line coverage, yet they are a large share of the regression protection.
- 13 test functions contain no `assert` statement in their own body (e.g. `test_every_route_is_protected`, `test_every_unit_veyrs_ships_is_known_to_diagnostics`); they raise `AssertionError` or `pytest.fail` explicitly or delegate to helpers. **Hypothesis** that all 13 check something: not verified one by one.
- Branch coverage (72.5 %) is the better signal for error paths: 6,559 branches never taken, concentrated in API error handling (`api/v1/tickets.py` 51 %, `policies.py` 51 %, `agents.py` 53 %, `ai.py` 53 %).

## Execution guide

All commands run from the repository root. Every command below was checked against `scripts/test.sh`, `tests/conftest.py` and `pytest.ini`; none was executed for this article.

### 1. Dependencies

- The application venv `venv/` with `requirements.txt` installed (production lock, contains `httpx==0.28.1`) **and**, since 0.93.0, `requirements-dev.txt` (installed with `--require-hashes` like the production lock): the test tooling lock (`pytest==9.0.3`, `pluggy`, `iniconfig`, `packaging`, `Pygments`), which pulls in `requirements.txt` with `-r` (requirements-dev.txt:10); both files are written by `scripts/freeze-deps.sh`. `scripts/test.sh` hard-codes `venv/bin/python` (line 65).
- PostgreSQL reachable with a database whose name ends in `_test`, owned by a role that is **not** superuser and has no `BYPASSRLS` (else `test_the_test_role_does_not_bypass_rls` fails and RLS tests prove nothing).
- Redis with a free non-zero database index.
- Optional: Node (on `PATH` or `VEYRS_NODE`) for the 5 console tests; `git` and `ssh-keygen` (OpenSSH ≥ 8.1) for the publish harness; `pytest-cov` for coverage (in neither lock).

### 2. Environment (.env, .env.test)

`scripts/test.sh` loads `.env`, then `.env.test` (gitignored, never read by the application), then exports (lines 28-63):

| Variable | Value set by test.sh | Purpose |
|---|---|---|
| `VEYRS_ENVIRONMENT` | `development` | dev defaults (e.g. derived encryption key allowed) |
| `VEYRS_RATE_LIMIT_PER_MINUTE`, `VEYRS_AUTH_RATE_LIMIT_PER_MINUTE` | `100000` | one client identity makes thousands of calls; the limiter itself is tested in `test_phase10_hardening.py` with small limits |
| `VEYRS_SMTP_HOST`, `VEYRS_TELEGRAM_BOT_TOKEN` | empty | no real mail relay or bot is ever reached |
| `VEYRS_NOTIFY_EMAIL_ENABLED` | `true` | the "no relay configured" path is asserted |
| `VEYRS_TEST_DATABASE_URL` | from `.env.test`, else `VEYRS_DATABASE_URL` with `/veyrs` → `/veyrs_test`, else passed through so conftest refuses it | test database |
| `VEYRS_TEST_REDIS_URL` | from `.env.test`, else `redis://127.0.0.1:6379/15` | test Redis |
| `VEYRS_REDIS_URL` | `= VEYRS_TEST_REDIS_URL` | the app uses the test Redis |

Put in `.env.test` only the two test variables, e.g. `VEYRS_TEST_DATABASE_URL=postgresql+psycopg://veyrs:CHANGE-ME@127.0.0.1:5432/veyrs_test` and `VEYRS_TEST_REDIS_URL=redis://127.0.0.1:6379/15`. From `.env` the suite also uses `VEYRS_DATABASE_URL` (for derivation) and, if set, `VEYRS_SECRET_KEY`/`VEYRS_ENCRYPTION_KEY`; with none set, conftest supplies a fixed test secret key and the encryption key is derived from it (allowed only outside production, `backend/veyrs/config.py:37`). The URL driver prefix must match the one in `.env`; the line above is a placeholder.

### 3. Test database and Redis preparation

Creating the `_test` database and choosing its role: [Testing guide](../TESTING_GUIDE.md). Nothing else is needed: the first session runs `init_db` through the autouse fixture `_schema` and seeds the home organisation; Redis needs only a free non-zero database index.

### 4. Running

Everyday invocations (file, test, `-k`, `-x`): [Testing guide](../TESTING_GUIDE.md). The forms specific to this tree:

| Scope | Command |
|---|---|
| One parametrised case | `./scripts/test.sh 'tests/test_table_format_0505.py::test_console_sort_keys_are_ones_the_api_accepts[/assets-assets.py-keys1]'` |
| Release-gate guards only | `./scripts/test.sh -q tests/test_docs_are_current.py tests/test_docs_center.py tests/test_docs_worked_example.py tests/test_executable_bits.py tests/test_fix_deploy.py tests/test_console_vhost_names.py tests/test_container_stack.py tests/test_installer_timers.py tests/test_api_unit.py tests/test_schema_steps.py` |
| Release gate | `scripts/ci.sh` (`--fast` skips the site build and the export check) |

Never run bare `pytest`: without `VEYRS_TEST_DATABASE_URL`/`VEYRS_TEST_REDIS_URL` conftest raises `RuntimeError` at import. Two pytest processes against the same test database interfere (shared rows, limiter keys); run one at a time per database. Tune the events benchmark with `VEYRS_EVENTS_PERF_N` (default 50,000).

### 5. Coverage

On demand, as documented in `.coveragerc`: `venv/bin/pip install pytest-cov`, then

```bash
./scripts/test.sh --cov --cov-config=.coveragerc --cov-report=term-missing tests/test_x.py
```

The full run of 2026-12-19 did not modify the app venv: it used a side virtualenv holding coverage.py 7.18 and pytest-cov 7, layered on the app venv's packages, with the environment `scripts/test.sh` exports plus `VEYRS_TEST_DATABASE_URL` naming `veyrs_devref_test` and `VEYRS_TEST_REDIS_URL` naming database 14, and this command:

```bash
pytest -p no:cacheprovider -rA --durations=0 --junitxml=junit.xml \
  --cov=backend/veyrs --cov=scripts --cov=site --cov-branch --cov-report=json
```

`-p no:cacheprovider` keeps `.pytest_cache` out of the pristine worktree; `-rA` prints the short summary of every outcome (the source of the skip reasons above); `--durations=0` lists every phase's time. How the side venv was layered (e.g. a `.pth` file or `--system-site-packages`) was not recorded: **Needs manual verification**. The JSON report and JUnit XML were collected as `site/devref/data/coverage.json.gz` and `results.json.gz`, from which `site/build.py` renders the result and coverage pages.

### 6. Cleanup

- The suite never drops its data: every `org_a`/`org_b` creates a new organisation with a random slug, and rows accumulate across runs. A few tests clean up after themselves or use scratch schemas (`test_nvd_rejects.py`, `test_mod_events_storage.py`, `test_platform_jobs.py`, `test_fix_auth.py`, `test_docker_backup_verify.py`, `test_container_stack.py` contain `TRUNCATE`/`DROP`/`CREATE SCHEMA`).
- To reset: `sudo -u postgres psql -c "DROP DATABASE veyrs_test;"`, recreate it as in step 3; the next session rebuilds the schema.
- Redis: only `veyrs:rl:*` keys of the test database are deleted (session start/end and every `login()`); nothing else is touched.
- Files: `tmp_path` directories are managed by pytest; since 0.93.0 the publish harness removes its `mktemp -d` root on exit.

## Quality gates that exist

| Gate | What it checks | When it runs | Evidence |
|---|---|---|---|
| `scripts/ci.sh` | (1) `bash -n` on `install.sh`, `veyrs-setup.sh`, `scripts/*.sh`, `docker/*.sh`, `infrastructure/backup/*.sh`; (2) `check-docs-refs.py --baseline tests/docs_refs_baseline.txt`; (3) Docs Center build + `check-docs-links.py`; (4) the 10 `GUARDS` test files through `scripts/test.sh`; (5) `public-export.sh --check-only`. Collects failures and exits 1 if any | by hand before tagging; no runner is registered, so no workflow file exists (header) | GUARDS, lines 40-45 |
| `GUARDS` | `test_docs_are_current.py`, `test_docs_center.py`, `test_docs_worked_example.py`, `test_executable_bits.py`, `test_fix_deploy.py`, `test_console_vhost_names.py`, `test_container_stack.py`, `test_installer_timers.py`, `test_api_unit.py`, `test_schema_steps.py` | inside ci.sh | 2 of the 10 failed at `07c93fe` |
| `scripts/public-export.sh` | derived public tree: denylist, substitutions, then guards; deny-by-default IPv4 sweep by `ip-guard.sh` (rc 2 = guard could not run = failure) | ci.sh step 5 and `publish-github.sh` | line 465 |
| `publish-github.sh` `verify_tree` | forbidden files, secrets with real values, every IPv4 literal (Python `ipaddress`, a second implementation) | every publish | line 296 |
| `verify_release_assets` | every asset present and non-empty, `.sha256` matches, tarball entries only under `veyrs-<version>/` and identical to the exported tree | `--release-build` / release | line 578 |
| `scripts/verify-release.sh` | `SHA256SUMS.sig` against the trusted key (namespace `veyrs-release`) first, then every SHA-256; exit 0 ok, 1 usage, 3 unsigned, 4 bad signature, 5 hash mismatch, 6 cannot verify (never success) | before upload (`verify_release_signature`, line 504), and by the updater on install (`verify_dir`, `scripts/veyrs-updater.sh` refuses without it) | tested by `test_phase52_release_signing.py` (24 tests) |
| `filterwarnings` | `DeprecationWarning` from `veyrs.*` fails a test | every run | `pytest.ini` |
| `--strict-markers` | an undeclared marker is an error | every run | `pytest.ini` |
| `scripts/osv-check.py` | pinned packages against the OSV database | by hand only; not called by ci.sh or the publish scripts | grep |

No gate runs the full suite, enforces a coverage floor, or fails on skips.

## Recommended gates

> [!IMPORTANT]
> Recommendations, not implemented, except G9 (done in 0.93.0). The others do not exist in the 0.93.0 tree (`GUARDS` in `scripts/ci.sh` is unchanged, no coverage floor, `osv-check.py` is not called by ci.sh).

| # | Recommendation | Reason (evidence) |
|---|---|---|
| G1 | Run the full suite on a schedule (nightly) on a host with a test database, publish JUnit + coverage, fail on any failure | The only full runs are ad hoc (0.26.0, then 2026-12-19); 16 failures accumulated unseen, 2 in the release gate itself |
| G2 | Add the fast code-wide invariant guards to `GUARDS`: `test_trust_store.py`, `test_phase48_secret_vault.py`, `test_phase53_system_inventory.py`, `test_client_address.py`, `test_diagnostics.py`, `test_phase24_dependencies.py`, `test_console_design_system.py`, `test_docs_reference_is_current.py` | All failed at `07c93fe` and are seconds each (31 s for the reference check); two concern secrets and TLS trust |
| G3 | Coverage ratchet: fail if statements < 85.0 % or branches < 72.5 % overall, or a module group drops; diff coverage ≥ 80 % on changed lines | Baseline measured here; no floor exists |
| G4 | Install Node on the test host (or set `VEYRS_NODE`) and fail on unexpected skips (`-rs` parsed; allowlist the placeholder-key skip) | 5 console tests were skipped for "no node" |
| G5 | Register a runner for the repository and make `scripts/ci.sh` its single step | ci.sh header: no verified runner, hence no workflow file |
| G6 | Run `scripts/osv-check.py` in ci.sh (network permitting), with `--ignore` for accepted advisories | Dependency audit is manual today |
| G7 | Add a `slow` marker for the publish harness (569 s), the platform-jobs test (228 s) and the TIP benchmark (203 s); run them nightly, the rest per change | Three tests are 62.5 % of the run time |
| G8 | Mutation testing on `backend/veyrs/security/` and `services/secret_vault.py` (e.g. mutmut), release-gated on a surviving-mutant budget | No tool exists; branch coverage of `veyrs.security` is 78 % |
| G9 | Make the publish harness use `mktemp -d` instead of fixed `/tmp` paths | **Done in 0.93.0** (`scripts/test-publish-github.sh:26`) |
