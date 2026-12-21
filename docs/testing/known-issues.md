---
title: Test suite known issues
purpose: Record the defects, environment dependencies, skips and order-dependencies found in the VEYRS test code so nobody mistakes them for product bugs, or the reverse.
scope: Issues verified by reading tests and the code they exercise, plus the outcome of the full run of 2026-12-19; the analysis of each failure of that run is in dev/failed-tests.md.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [tests/conftest.py, scripts/test.sh, requirements-dev.txt, tests/test_docker_web_tls.py, tests/test_console_platform.py, tests/test_phase18_hardening.py, tests/test_phase52_release_signing.py, tests/test_phase52_updates.py, tests/test_console_redesign_0380.py, tests/test_console_layout_classes.py, tests/test_phase37_estate_lens.py, tests/test_nvd_rejects.py, backend/veyrs/main.py, site/devref/data/results.json.gz]
related: [testing/strategy.md, testing/coverage-matrix.md, testing/critical-flows.md, TESTING_GUIDE.md, dev/testing.md, dev/failed-tests.md]
---

# Test suite known issues

Severity is for the test suite's reliability, not the product. "Predicted" means derived from the code. The last full run (2026-12-19, commit `07c93fe`, 0.90.1) is summarised in [Failures and skips of the run of 2026-12-19](#failures-and-skips-of-the-run-of-2026-12-19).

| # | Issue | Severity | Status |
|---|---|---|---|
| 1 | [Tests bound to `/opt/veyrs`](#tests-bound-to-optveyrs) | High | Fixed in 0.41.0 (TD-10) |
| 2 | [`/metrics` exposition test depends on the environment name](#metrics-exposition-test-and-the-environment) | Medium | Verified in code |
| 3 | [The suite flushes rate-limit keys in whatever Redis `.env` names](#redis-is-shared-with-the-configured-instance) | Medium | Fixed in 0.41.0 (TD-41) |
| 4 | [Full `.env` leaks into the run](#the-whole-env-reaches-the-suite) | Medium | Verified in code |
| 5 | [Test database accumulates tenants](#test-database-accumulates-tenants) | Low | Verified in code |
| 6 | [Skips and conditional tests](#skips-and-conditional-tests) | Medium | Verified in code |
| 7 | [Order-dependence and shared global state](#order-dependence-and-shared-global-state) | Medium | Verified in code |
| 8 | [No CI, coverage on demand, a marker used once](#structural-limits) | Medium | Partially fixed in 0.41.0 (TD-42) |
| 9 | [Documentation-guard coupling](#documentation-guard-coupling) | Low | Verified in code |
| 10 | [Offline publish harness](#offline-publish-harness) | Low | Failed in the run of 2026-12-19 |
| 11 | [Failures and skips of the run of 2026-12-19](#failures-and-skips-of-the-run-of-2026-12-19) | Medium | Measured |

## Tests bound to `/opt/veyrs`

> [!NOTE]
> **Fixed in 0.41.0 (TD-10).** Re-checked at 0.91.0: none of the six files below contains `/opt/veyrs` any more; for example `tests/test_console_layout_classes.py:21` now reads `CONSOLE = pathlib.Path(__file__).resolve().parents[1] / "frontend" / "console"`. The remaining `/opt/veyrs` literals in `tests/` are assertions about shipped unit files and `compose.yaml` content (`tests/test_api_unit.py:23`, `tests/test_installer_module_units.py:102-103`, `tests/test_intel_refresh_0590.py:365`), not paths the tests read. The text below records the 0.39.1 finding.

Several tests read the application source through an **absolute path** `/opt/veyrs/...` instead of resolving it from `__file__` like the rest of the suite (`ROOT = Path(__file__).resolve().parents[1]`).

| File | Line | Path |
|---|---|---|
| `tests/test_console_layout_classes.py` | 21 | `/opt/veyrs/frontend/console` |
| `tests/test_phase42_console_screens.py` | 15 | `/opt/veyrs/frontend/console/app.js` |
| `tests/test_phase37_estate_lens.py` | 43, 326 | `.../app.js`, `/opt/veyrs/backend/veyrs/api` |
| `tests/test_phase59_cve_exposure.py` | 25 | `/opt/veyrs/frontend/console/app.js` |
| `tests/test_phase26_scope.py` | 283 | `/opt/veyrs/backend/veyrs/services/analytics.py` |
| `tests/test_phase19_coverage.py` | 186 | `/opt/veyrs/integrations/veyrs-agent/veyrs_agent.py` |

Effects, predicted from the code:

- On a host **without** `/opt/veyrs` (a developer laptop, the Docker image, any other install directory): `test_console_layout_classes.py` and `test_phase42_console_screens.py` **skip** (they call `pytest.skip` when the file is absent), so a console regression passes silently; the others have no existence check and fail with `FileNotFoundError`.
- On a host where `/opt/veyrs` **is** the deployed tree but the checkout under test lives elsewhere, these tests validate the *deployed* tree, not the change being tested. A fix in a feature branch is invisible to them.
- `/opt/veyrs` on an application node is a shared checkout, so the verdict depends on whoever last edited it.

Not affected: tests that use `ROOT` (`test_phase47_risk_matrix.py:29`, `test_docs_*`, `test_container_*`, …). The fix is mechanical (`ROOT / "frontend/console/app.js"`); it was not applied because test code is out of scope for this documentation work.

A related, benign literal: `tests/test_api_unit.py:23` asserts that the unit file's `ReadWritePaths` equals `/opt/veyrs/var` — that is the unit file's own content, read from `ROOT`, and correct for the shipped unit.

## `/metrics` exposition test and the environment

`tests/test_phase18_hardening.py::test_the_exposition_names_the_worker_that_answered` (line 186) sets `settings.metrics_token` to `""` and expects `GET /metrics` to contain `worker=`.

The route (`backend/veyrs/main.py:138-162`, the `metrics` handler) returns **404 when no token is configured and `settings.is_production` is true**, and serves the exposition when the environment is anything else. `TestClient` itself does not change this. So the test passes under `scripts/test.sh` (which exports `VEYRS_ENVIRONMENT=development`) and fails with a 404 body if the process runs with `VEYRS_ENVIRONMENT=production` — for example by exporting `VEYRS_TEST_DATABASE_URL` yourself and invoking `pytest` directly with a production `.env` sourced. `conftest.py` only does `os.environ.setdefault("VEYRS_ENVIRONMENT", "development")` (line 96), which does not override an existing value.

The sibling `test_metrics_are_prometheus_formatted` (`tests/test_phase10_hardening.py:461`) is token-aware (it sends `Bearer <settings.metrics_token>` when one is set) and does not share the problem. Treat a 404 in the former as an environment error, not a product defect. This corrects the wording "404 under TestClient": the trigger is the environment name, not the client.

## Redis is shared with the configured instance

> [!NOTE]
> **Fixed in 0.41.0 (TD-41).** `scripts/test.sh` now exports `VEYRS_TEST_REDIS_URL` (default `redis://127.0.0.1:6379/15`) and points the app at it (`scripts/test.sh:62-63`); `conftest.py::_assert_is_test_redis` refuses Redis database 0, an unset test Redis, and a `VEYRS_REDIS_URL` that differs from the test URL (`tests/conftest.py:62-93`). The flush itself is `_flush_rate_limits` (`tests/conftest.py:126`). The paragraph below describes 0.39.1.

`conftest.py::_flush_rate_limits` (lines 86-103 at 0.39.1) deletes every key matching `veyrs:rl:*` from `ratelimit._redis()`, which connects to `settings.redis_url` (default `redis://127.0.0.1:6379/0`, `backend/veyrs/config.py:90`). `scripts/test.sh` redirects the **database** to `*_test` but does not redirect Redis. Running the suite on a node whose `.env` points at the production Redis therefore resets the live rate-limit windows of real callers at the start, end and on every `login()` call. The effect is a brief loss of throttling state, not data loss, but it is a side effect on production state from a test run. If Redis is unreachable the limiter falls back to in-process windows and the flush is a no-op (exceptions are swallowed).

Mitigation: run the suite against a Redis of its own (set `VEYRS_REDIS_URL` — see [configuration](../reference/configuration.md) — to a separate database index before invoking the script).

## The whole `.env` reaches the suite

`scripts/test.sh` sources `.env` with `set -a`, then the gitignored `.env.test` (test database and Redis URLs, since 0.41.0), and overrides only: `VEYRS_ENVIRONMENT`, the two rate limits, `VEYRS_SMTP_HOST`, `VEYRS_NOTIFY_EMAIL_ENABLED`, `VEYRS_TELEGRAM_BOT_TOKEN`, the test database URL and the Redis URL (`scripts/test.sh:10-63`). The settings class additionally declares `env_file=".env"` (`backend/veyrs/config.py:24`), so even a run of pytest invoked directly from the repository root reads `.env` for every setting not present in the process environment. Every other setting (metrics token, update URL, secret-vault mode, LDAP/OIDC/RADIUS, AI provider defaults, …) comes from the node's real configuration. Tests that depend on such a setting monkeypatch it explicitly where the authors noticed the dependency (for example `monkeypatch.setattr(settings, "metrics_token", ...)`); a setting nobody noticed is an environment-sensitive test. Which tests those are was **not determined** (Unknown); the safe procedure is a dedicated `.env` for test runs.

## Test database accumulates tenants

`_make_org()` creates an organisation with a random suffix and never deletes it; there is no teardown in `org_a`/`org_b` or in the module-scoped helpers. The `veyrs_test` database therefore grows by roughly two organisations per test that requests both fixtures, run after run. This is by design (unique names remove the need for cleanup) but means: counts of "all organisations" are meaningless in tests; the database must be dropped and recreated occasionally; and `_schema` runs `init_db` against an ever-larger database. The recovery of 1,198 orphan production tenants in the `conftest.py` docstring is the same effect on the wrong database.

## Skips and conditional tests

Verified with `grep -rn "skip\|xfail" tests/`. There is **no `xfail`** and no retry plugin. This table is the one inventory of conditional tests (the Testing guide and the strategy link here). Re-checked at 0.93.0: two rows of the 0.39.1 table are fixed (marked), the line numbers are current. Two more conditional sites skip the same way as the updater rows: seven update-method tests carry `needs_git` (`tests/test_update_methods.py:32`) and skip without git, and the nginx tests of the web certificate skip without nginx or root (`tests/test_web_tls.py:425`, and the Docker variant `tests/test_docker_web_tls.py:182`).

| Site | Condition | What is lost when it skips |
|---|---|---|
| `tests/test_phase52_release_signing.py:39,106` | `ssh-keygen` missing. The module fixture `keys` skips, and 16 test functions request `keys`; 2 more carry `@needs_ssh_keygen` | Almost the whole release-signature verification suite |
| `tests/test_phase52_release_signing.py:400-401` | not a git checkout (`ROOT/.git` absent) or no `git`: `test_the_offline_publish_harness_passes` | The end-to-end publish flow against a stubbed GitHub (`scripts/test-publish-github.sh`, timeout 900 s). In the run of 2026-12-19 it ran and failed (see [Offline publish harness](#offline-publish-harness)) |
| ~~`tests/test_executable_bits.py:22-25`~~ | ~~not a git checkout~~ **Fixed in 0.41.0 (TD-64):** outside git it falls back to `os.stat` mode bits and no longer skips (`tests/test_executable_bits.py:26-35`); the list now has 12 scripts (`MUST_BE_EXECUTABLE`, `tests/test_executable_bits.py:19-23`) | Nothing |
| `tests/test_phase52_release_signing.py:346` | the real release key is embedded in `veyrs-setup.sh` | By design, the placeholder-key refusal path stops being tested once the real key ships |
| `tests/test_phase52_updates.py:306` `needs_tools` | any of `ssh-keygen`, `curl`, `bash`, `tar`, `sha256sum` missing (15 tests here, 12 more in `test_phase55_local_update.py`, which imports it) | The root updater scenarios |
| `tests/test_phase52_updates.py:480,500,565` | not running as root (`os.geteuid() != 0`) | Three updater tests, starting with `test_updater_runs_a_safe_pre_hook_and_refuses_an_unsafe_one`: hook-ownership check and the 0.42.4 local-database backup |
| `tests/test_console_redesign_0380.py:75-78`, `test_console_redesign_0450_charts.py`, `test_console_redesign_0450_shell.py`, `test_console_platform.py:148,157` | `node` not on `PATH` (`test_console_platform.py` also reads `VEYRS_NODE`) and the hard-coded fallback `/root/.nvm/versions/node/v20.20.2/bin/node` absent | The tests that **execute** console JavaScript: `test_the_smoothed_curve_never_overshoots_a_measured_value`, the chart and theme-boot tests, and `tests/js/console_platform.mjs` with `node --check` of `app.js`. The fallback is a hard-coded per-user path |
| `tests/test_console_layout_classes.py:50`, `test_phase42_console_screens.py:21`, `test_phase47_risk_matrix.py:36` | console files absent | Console guards (all three resolve the repository root since 0.41.0, so they skip only on a tree without `frontend/console/`) |
| ~~`tests/test_write_paths.py:93`~~ | ~~`POST /api/v1/tickets` returns 4xx~~ | **Fixed in 0.41.0 (TD-42):** the probe now asserts 200/201 and fails on a 4xx (`tests/test_write_paths.py:91-94`) |

A skip is not a pass: before calling a release or updater change verified, check the skip count of the run.

## Order-dependence and shared global state

Most tests are isolated by random tenant names. The exceptions, verified in code:

- **Global tables.** `cve`, `cve_*`, `products`, `vendors`, `feed_runs`, `cwe` have no tenant. `tests/test_phase35_operability.py:77` (`_only_feed_runs`) deletes every feed-run row for a feed before asserting; the EPSS retention test deletes the CVEs it created (`tests/test_epss_retention.py:47`). `test_phase37_estate_lens.py` and `test_phase59_cve_exposure.py` namespace their rows with a UUID; the first documents why: a fixture that reuses "nginx" makes the file's results depend on which other test ran first.
- **Schema mutation inside a test.** ~~`test_nvd_rejects.py` narrowed `cve_references.url` on the shared test database.~~ **Fixed in 0.41.0 (TD-42):** `test_init_db_widens_the_url_column_on_an_existing_install` now runs against a scratch schema (`scratch_engine` fixture) and asserts that the shared `public.cve_references` was never touched (`tests/test_nvd_rejects.py:153-168`). `test_schema_reconcile.py` and `test_widen_columns.py` still exercise DDL.
- **Rate limiter windows.** The Redis-backed limiter shares a fixed window across the session; `tests/test_phase10_hardening.py:70-81` uses a unique signed bearer token per test and `_clear_backend("auth:testclient")` (line 110) for the IP-keyed auth bucket. Running two pytest processes concurrently, or against a Redis used by anything else, makes these tests flaky.
- **One run at a time.** Two processes against the same `veyrs_test` database contend for rows, slow each other down and make both results worthless.
- **Wall-clock.** Tests that build deadlines use `datetime.now()` (for example the feed-run helper above). One report-builder test uses a real `pg_sleep(0.2)` to provoke a timeout (`test_phase50_report_builder.py:491`). No clock is frozen anywhere (re-checked at 0.91.0: no `freezegun`/`time_machine` import in `tests/`), so tests close to a day boundary can in principle disagree with themselves; no instance of this was found.

## Structural limits

- **No CI.** The repository holds no CI configuration (no `.github/`, `.gitea/`, `.gitlab-ci.yml`, `Jenkinsfile`; re-checked at 0.93.0). Since 0.41.0 `scripts/ci.sh` runs a targeted release-gate set (shell syntax, `check-docs-refs.py`, Docs Center build and links, ten guard test files, the public-export check) by hand; its header explains why there is no workflow file (no registered runner). Nothing runs the suite on a push; the operator rule "targeted by default, full suite on request" makes regressions outside the touched files easy to miss.
- **No coverage measurement by default.** Neither `pytest.ini` nor `scripts/test.sh` enables coverage and `pytest-cov` is in neither `requirements.txt` nor the test-tooling lock `requirements-dev.txt` (0.93.0); since 0.41.0 an on-demand `.coveragerc` (branch coverage of `backend/veyrs`) documents how to install `pytest-cov` and pass `--cov --cov-config=.coveragerc` through `scripts/test.sh`. The run of 2026-12-19 measured coverage that way (statements 85.0 %, branches 72.5 %, [dev/testing](../dev/testing.md)); the [coverage matrix](coverage-matrix.md) keeps the static per-route substitute.
- **A marker used once.** `integration` is declared (`pytest.ini`) and carried by one test only, the event-ingest throughput test (`tests/test_mod_events_perf.py:56`), so it cannot be used to separate database tests from pure ones.
- **No browser tests.** Console behaviour is checked mostly by reading `app.js` as text; a few tests execute console JavaScript under Node (`test_console_redesign_0380.py`, `test_console_redesign_0450_charts.py`, `test_console_redesign_0450_shell.py`, and `test_console_platform.py`, which runs `tests/js/console_platform.mjs` and `node --check`) and skip when Node is absent. Rendering, layout and event wiring are verified by hand (the Testing guide describes the manual headless-browser method; no script for it is in the repository).
- **Dynamic parametrization hides sizes** from static counting (see [strategy](strategy.md#dynamic-parametrization)).
- **`.env` name guard only.** The conftest guard checks that the database name ends in `_test`, not where it lives.

## Documentation-guard coupling

`tests/test_docs_are_current.py`, `test_docs_center.py` and `test_site_render.py` read the documentation. `test_site_render.py::test_every_doc_renders_without_stray_markup` globs only the top-level `docs/*.md` (`tests/test_site_render.py:77-78`). The emphasis test, `test_no_doc_leaves_markdown_emphasis_on_the_page`, uses `rglob` and covers sub-folders (`tests/test_site_render.py:199-200`). The current `site/build.py` (1,158 lines at 0.93.0) strips the YAML front matter (`parse_front_matter`, `site/build.py:137`) and walks every sub-folder (`discover`, `site/build.py:464`), so front matter no longer renders as a stray rule; this replaces the 0.39.0 baseline builder (498 lines) that did neither. Two newer guards couple the docs to generators: `test_docs_diagrams.py` fails when an edited ```` ```mermaid ```` block has no re-rendered SVG, and `test_docs_reference_is_current.py` fails when a route, setting, permission or file changes without regenerating the reference (see [strategy](strategy.md#documentation-tooling)).

The settings, CLI and table-count guards require specific facts to stay in the manuals (every `VEYRS_*` setting, every CLI command, the real table count, the RLS backup-trap warning, the byte-identical `compose.yaml` in `DOCKER_COMPOSE_MANUAL.md` §5.D). Editing those manuals needs the matching guard run: `./scripts/test.sh tests/test_docs_are_current.py tests/test_docs_worked_example.py`.

## Offline publish harness

`tests/test_phase52_release_signing.py::test_the_offline_publish_harness_passes` was recorded in the changelog as a known failure from 0.37.0 to 0.39.0. Two causes: the public-export binary guard refused the console's six self-hosted `.woff2` fonts, and `install.sh` had lost its executable bit, so `publish-github.sh` refused the tree. 0.39.1 allows `font/woff2` only for `frontend/console/fonts/*.woff2` (`scripts/public-export.sh:530-538` at 0.90.1), restores `install.sh` to mode `100755`, and pins both with `tests/test_console_readability_0391.py::test_export_allows_console_fonts_only_in_their_directory` and `tests/test_executable_bits.py` (`docs/CHANGELOG.md`, 0.39.1). In the full run of 2026-12-19 (0.90.1) the test **failed** again, for a different reason; the analysis is in [failed tests, item 12](../dev/failed-tests.md). Re-run alone with the whole output, the cause was twofold. (1) The exporter refused the tree, so every `publish-github.sh` call stopped at step 2 and the release cases then had no assets: an IPv4-shaped version number in a comment of `site/devref/render.py`, the `<password>` placeholder of a documented test URL read as a credential, and about 2,500 links of the developer documentation to pages the documentation site generates (`X.html` rendered from `X.md`, a folder's `index.html`, the `dev-*.html` reference pages) or written in the console's `user:<uuid>` mention syntax, which the link guard took for missing files. The guards now accept those three forms and nothing else. (2) The harness used fixed paths (`/tmp/pubtest`, `/tmp/veyrs-pubtest-*`): two runs on one host, or a killed run still finishing, deleted each other's export mid-run. It now works in a private `mktemp -d` directory removed on exit. The harness itself skips outside a git checkout (`tests/test_phase52_release_signing.py:400-401`). `test_executable_bits.py` no longer skips there: since 0.41.0 it falls back to the filesystem mode bits (TD-64).

## Failures and skips of the run of 2026-12-19

The full run of 2026-12-19 at commit `07c93fe` (0.90.1; pytest exit code 1, 1,599 s) executed 8,280 cases: 8,258 passed, 16 failed, 6 skipped, 0 errors (`site/devref/data/results.json.gz`). It does not describe 0.93.0: since that run the code changed and 13 test files were added (`tests/test_page_help_0910.py` in 0.91.0, twelve more in 0.92.x and 0.93.0), and no full run has been made since; the release notes in the [CHANGELOG](../CHANGELOG.md) name the targeted runs. Each failure of the 2026-12-19 run is analysed in [Failed tests](../dev/failed-tests.md).

| Failed test | Area |
|---|---|
| `test_client_address.py::test_the_routers_share_the_one_helper` | client address helper |
| `test_console_design_system.py::test_colour_literals_live_only_in_the_token_blocks` | console colour tokens |
| `test_diagnostics.py::test_every_unit_veyrs_ships_is_known_to_diagnostics` | Diagnostics unit rules |
| `test_docs_are_current.py::test_the_generated_schema_reference_matches_the_models` | generated schema reference |
| `test_docs_reference_is_current.py::test_the_generated_reference_matches_the_code` | generated API and reference pages |
| `test_docs_worked_example.py::test_embedded_compose_yaml_is_byte_identical` | Docker manual worked example |
| `test_inbox_si0018_0020.py::test_findings_carries_the_import_button` | Findings import button |
| `test_mod_grc_evidence.py::test_incident_metrics_use_the_cases_contract_when_present` | GRC evidence collector |
| `test_phase24_dependencies.py::test_installers_require_hashes` | installer hash pinning |
| `test_phase48_secret_vault.py::test_every_encrypted_column_is_registered` | secret-storage registry |
| `test_phase48_secret_vault.py::test_every_writer_goes_through_the_envelope` | secret envelope writers |
| `test_phase52_release_signing.py::test_the_offline_publish_harness_passes` | offline publish harness |
| `test_phase53_system_inventory.py::test_every_host_in_the_code_is_accounted_for` | network requirements inventory |
| `test_table_format_0505.py::test_console_sort_keys_are_ones_the_api_accepts[/assets-...]` and `[/tickets-...]` | console sort keys |
| `test_trust_store.py::test_every_module_that_opens_outbound_tls_goes_through_the_trust_store` | outbound TLS trust store |

Skipped (6): `test_console_platform.py::test_the_platform_layer_in_node`, `::test_app_js_parses_in_node`, `test_console_redesign_0380.py::test_the_smoothed_curve_never_overshoots_a_measured_value`, `test_console_redesign_0450_charts.py::test_histogram_order_axis_steps_and_labels` and `test_console_redesign_0450_shell.py::test_theme_boot_resolves_every_case` (no `node` on the host that ran the suite), and `test_phase52_release_signing.py::test_setup_with_the_shipped_placeholder_cannot_verify_and_refuses` (the real release key is embedded).
