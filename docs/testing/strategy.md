---
title: Test strategy
purpose: Explain how the VEYRS test suite is built, why it must be run through scripts/test.sh, and what each kind of test protects.
scope: Runner, test tooling, database, fixtures, markers, test kinds, the guard tests, the documentation tooling and how to run a targeted subset (the one home of these topics; the Testing guide links here); counts per file are in the coverage matrix and open defects and skips in the known-issues page, and neither is repeated here.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [scripts/test.sh, requirements-dev.txt, pyproject.toml, pytest.ini, tests/conftest.py, tests/README.md, tests/test_audit_rls.py, tests/test_write_paths.py, tests/test_phase10_hardening.py, tests/test_docs_are_current.py, scripts/gen-reference-docs.py, scripts/render-diagrams.py, scripts/check-docs-links.py, scripts/ci.sh, tests/test_cvss_official.py, tests/test_executable_bits.py, site/devref/data/results.json.gz]
related: [testing/coverage-matrix.md, testing/critical-flows.md, testing/known-issues.md, TESTING_GUIDE.md, DEVELOPMENT.md, CONTRIBUTING.md]
---

# Test strategy

VEYRS is tested with `pytest` against a **real PostgreSQL database**, never SQLite: the schema depends on JSONB, UUID columns and Row Level Security, so an in-memory stand-in would test something VEYRS does not deploy (`tests/conftest.py:3-6`).

> [!NOTE]
> The structure below was read from the test code at 0.93.0. The last full run is that of 2026-12-19 at commit `07c93fe` (0.90.1): 8,280 cases executed, 8,258 passed, 16 failed, 6 skipped, in 1,599 s, with statements 85.0 % and branches 72.5 % covered; its results and coverage are in [Developer documentation: testing](../dev/testing.md).

## Shape of the suite

| Item | Value | How counted |
|---|---|---|
| Test modules | 256 `tests/test_*.py` files plus `tests/conftest.py` at 0.93.0 (244 at 0.91.0, 242 at 0.90.1, 94 at 0.39.1) | `ls tests/test_*.py \| wc -l` |
| `test_*` functions | 3,255 at 0.93.0 (3,134 at 0.91.0, 3,129 at 0.90.1, 1,643 at 0.39.1); `grep -c "def test_" tests/*.py` summed gives 3,256, one more, because `tests/test_devref.py` holds a `def test_` inside the synthetic source it analyses | Python `ast` walk of `tests/*.py`, including methods inside classes |
| Items with literal parametrize expanded | 3,864 at 0.93.0 (3,699 at 0.91.0, 3,694 at 0.90.1) | Same walk, multiplying by the length of a literal list/tuple given to `@pytest.mark.parametrize` |
| Executed cases | 8,280 in the run of 2026-12-19 (0.90.1), every parametrization expanded | JUnit `<testcase>` count of that run ([dev/testing](../dev/testing.md)) |
| Parametrized from a variable | not expanded above | See [Dynamic parametrization](#dynamic-parametrization) |
| Fixture data | `tests/fixtures/cvss_official_v{2,3,4}.txt` — 729 + 2,592 + 1,058 = 4,379 vectors, plus module fixtures under `tests/fixtures/appsec/`, `events/`, `intel_plus/` and `tip/` | `wc -l` |
| Support files | `tests/conftest.py`; ten support modules imported by module tests (`_module_helpers.py` and the `*_support.py` files of `detection`, `easm`, `events`, `extended`, `grc`, `intel_plus`, `sentinel`, `soar` and `tip`); `docs_refs_baseline.txt` (the reference checker's baseline); `tests/README.md`; `tests/js/console_platform.mjs` (a Node harness for the console). There is no `tests/__init__.py` | `ls tests/` |

There is no CI configuration in the repository (no `.github/`, `.gitea/` or similar directory in the source tree), so nothing in the tree runs the suite automatically. Running it is a manual, operator-controlled act. Since 0.41.0 `scripts/ci.sh` bundles the release-gate subset (shell syntax, `check-docs-refs.py`, Docs Center build and link check, ten guard test files run through `scripts/test.sh`, and `public-export.sh --check-only`; `--fast` skips the site build and the export check) for a human or a future runner to call.

## Always `./scripts/test.sh`, never bare `pytest`

**Test tooling.** Since 0.93.0 pytest and its dependencies are not in the production lock: `requirements.txt` says so in its header, and `requirements-dev.txt` is `-r requirements.txt` plus the hashed test pins (`requirements-dev.txt:1-10`; `pyproject.toml` lists them as the `dev` extra, `pyproject.toml:77-80`). A node or workstation that runs the suite installs it once: `venv/bin/pip install --require-hashes -r requirements-dev.txt`. `scripts/freeze-deps.sh` writes both files, and `tests/test_phase24_dependencies.py::test_the_production_lock_carries_no_test_tooling` keeps the split.

`scripts/test.sh` is the canonical entry point; every argument is passed to pytest (`exec venv/bin/python -m pytest "$@"`, `scripts/test.sh:65`). In order it:

1. changes to the repository root and sources `.env` if present (`set -a`), so `VEYRS_DATABASE_URL` is exported, then the gitignored `.env.test` if present (test-only `VEYRS_TEST_DATABASE_URL` / `VEYRS_TEST_REDIS_URL`; moved out of `.env` in 0.41.0, R-22) (`scripts/test.sh:10-26`);
2. forces `VEYRS_ENVIRONMENT=development`, overriding `.env`;
3. raises `VEYRS_RATE_LIMIT_PER_MINUTE` and `VEYRS_AUTH_RATE_LIMIT_PER_MINUTE` to 100000 — the suite calls the API from one client identity; the limiter itself is tested separately in `tests/test_phase10_hardening.py` with isolated apps;
4. **blanks outbound channels**: `VEYRS_SMTP_HOST=` (empty), `VEYRS_NOTIFY_EMAIL_ENABLED=true`, `VEYRS_TELEGRAM_BOT_TOKEN=` (empty). The node's `.env` may point at a real mail relay or chat bot; fixture addresses must never reach them, and the notification tests assert the "no relay configured" path. A test that needs a channel configures it itself (`scripts/test.sh:35-41`);
5. derives `VEYRS_TEST_DATABASE_URL` unless it is already set. A URL ending in `/veyrs` becomes `…/veyrs_test`; one already ending in `_test` is kept; anything else is passed through unchanged so that `conftest.py` refuses it. Only the trailing database name is swapped, because a naive `s|/veyrs|/veyrs_test|` would rewrite the `//veyrs:` user name first (`scripts/test.sh:42-55`);
6. points the application at a **test Redis**: `VEYRS_TEST_REDIS_URL` (default `redis://127.0.0.1:6379/15`) is exported as `VEYRS_REDIS_URL`, because the suite deletes the limiter's `veyrs:rl:*` keys (`scripts/test.sh:57-63`). `conftest.py` refuses Redis database 0 and a `VEYRS_REDIS_URL` that differs from the test URL (`_assert_is_test_redis`, `tests/conftest.py:62-93`).

The script assumes a virtual environment at `venv/` in the repository root. `python -m pytest` also puts the repository root on `sys.path`, which is what lets modules that write `from tests.conftest import ...` or `from tests.test_phase52_release_signing import ...` resolve those imports.

### Why bare `pytest` is refused

`tests/conftest.py` resolves the database URL **before** importing anything from `veyrs`:

- `_test_database_url()` takes `VEYRS_TEST_DATABASE_URL`, otherwise derives it from `VEYRS_DATABASE_URL` (`conftest.py:19-33`);
- `_assert_is_test_database()` raises `RuntimeError` if the URL is empty (`no test database configured`) or if the database name does not end in `_test` (`refusing to run tests against database …`) (`conftest.py:35-59`);
- only then is the URL exported as `VEYRS_DATABASE_URL` for the application.

The guard exists because with no `.env` loaded the application falls back to its built-in default URL, which is the **production** database; the docstring records 1,198 orphan `tenant-*` organisations left there on 2026-08-10. `test_phase18_hardening.py::test_the_suite_refuses_a_database_that_is_not_a_test_database` pins the guard (`tests/test_phase18_hardening.py:443`).

`conftest.py` reads the process environment only (not `.env`) when it derives the database URL; that is why the script sources `.env` first. The application's own `Settings` class separately declares `env_file=".env"` (`backend/veyrs/config.py:24`), so other settings are still read from `.env` in the current directory.

> [!WARNING]
> `scripts/test.sh` and `conftest.py` check the **name** of the database, not its host. A database called `something_test` on a production server passes the guard. Point `VEYRS_TEST_DATABASE_URL` only at a disposable cluster.

## Test database and fixtures

Create the database next to the real one, owned by the application role, in UTF8:

```bash
sudo -u postgres psql -c "CREATE DATABASE veyrs_test OWNER veyrs ENCODING 'UTF8' TEMPLATE template0;"
sudo -u postgres psql -c "SELECT datname, pg_encoding_to_char(encoding) FROM pg_database WHERE datname LIKE 'veyrs%';"
```

- **UTF8 is mandatory.** A `SQL_ASCII` cluster returns `bytes` instead of `str`, and the failures surface weeks later as decoding errors on advisories. `TEMPLATE template0` is what makes `ENCODING 'UTF8'` legal on a cluster whose default is something else. `install.sh` creates both databases this way and verifies the encoding. A workstation without a system PostgreSQL uses the `createdb` lines of [Development](../DEVELOPMENT.md#setup).
- **The role must not bypass RLS.** Connect as a role that is `NOSUPERUSER NOBYPASSRLS`: a superuser skips every RLS policy and every isolation test would pass for the wrong reason. `test_audit_rls.py::test_the_suite_is_not_running_as_a_role_that_bypasses_rls` fails the run if that is wrong (`tests/test_audit_rls.py:39`). The container stack (`docker/veyrs-docker.sh init`) gives a correctly configured cluster: UTF8, RLS applied, the application role `NOSUPERUSER NOBYPASSRLS`.
- **Remote production database, local test database.** `VEYRS_TEST_DATABASE_URL` is a separate setting, so the suite can point at a local `veyrs_test` while `VEYRS_DATABASE_URL` points elsewhere; a test run then cannot reach the production cluster at all.
- **Access.** If `pg_hba.conf` has rules per database, list `veyrs_test` beside `veyrs` (`INSTALL.md` shows `host veyrs,veyrs_test veyrs 127.0.0.1/32 scram-sha-256`).

| Fixture / helper | Scope | Behaviour (`tests/conftest.py`) |
|---|---|---|
| `_schema` | session, autouse | `veyrs.cli.init_db(None)` once per run: creates tables, reconciles columns, applies RLS policies, seeds roles and catalogues. Idempotent, so rows persist between runs |
| `_clear_rate_limits` | session, autouse | Flushes limiter counters (in-process and `veyrs:rl:*` Redis keys) before and after the run; a missing Redis is ignored |
| `client` | function | `TestClient(app)` over the real FastAPI app |
| `org_a`, `org_b` | function | A new organisation `tenant-a-<8 hex>` / `tenant-b-<8 hex>` with an `org-admin`; returns `(org_id, slug, email)` |
| `admin_a`, `admin_b` | function | `Authorization: Bearer …` headers for that admin |
| `login()`, `auth_headers()` | helper | Flush the limiter, POST `/api/v1/auth/login`, assert 200; `auth_headers` returns the bearer header |
| `_make_org(prefix)` | helper | Behind `org_a`/`org_b`; used directly for module-scoped organisations (e.g. `test_write_paths.py`) |
| `_flush_rate_limits()` | helper | Clears the in-process limiter and every `veyrs:rl:*` key in Redis; a missing Redis is ignored (`tests/conftest.py:126`) |
| `ADMIN_PASSWORD` | constant | The password of every fixture admin (`tests/conftest.py:108`) |
| `mfa_delivery.MemoryStore` | test double | An in-process replacement for the Redis store of MFA codes, throttles and challenges, with the same contract (`backend/veyrs/security/mfa_delivery.py:108`). Swapped in with `monkeypatch.setattr(mfa_delivery, "_store", mfa_delivery.MemoryStore())` (for example `tests/test_phase54_mfa_methods.py:31`); five test files use it. Its docstring also names "the CLI's dry runs", but only tests use it |

`conftest.py` also sets `VEYRS_ENVIRONMENT=development` and a 47-character `VEYRS_SECRET_KEY` when they are not already set (`tests/conftest.py:96-97`).

Consequences of the design:

- Every test creates its own tenant, so tests do not collide and need no cleanup to pass — **and the fixtures never delete what they create** (no teardown in `_make_org`). The test database grows with every run. See [known issues](known-issues.md#test-database-accumulates-tenants).
- Global tables (`cve`, `feed_runs`, …) have no `organization_id`; they are the one place where a previous test can influence a later one (`tests/test_phase35_operability.py:77` `_only_feed_runs` makes such tests hermetic).
- Email/Telegram MFA tests use an `outbox` fixture defined inside the test module, not in `conftest.py` (`tests/test_phase54_mfa_methods.py`).
- **Many logins.** The production auth limit is 10 per minute per IP and every test login comes from the same identity, so `login()` flushes the counters before every call. A module that makes many requests can still trip the general limit; `test_write_paths.py` shows the pattern: one module-scoped organisation (`_make_org("write-path")`), one module-scoped `TestClient`, one login reused by every test.

## `pytest.ini`

| Setting | Value | Effect |
|---|---|---|
| `pythonpath` | `backend` | `import veyrs` works without an ambient `PYTHONPATH` |
| `testpaths` | `tests` | |
| `addopts` | `-q --strict-markers` | an undeclared marker is an error |
| `markers` | `integration: requires PostgreSQL/Redis` | declared, and carried by **one** test only (`tests/test_mod_events_perf.py:56`), so `-m "not integration"` deselects almost nothing |
| `filterwarnings` | `error::DeprecationWarning:veyrs.*` | a deprecation warning raised from VEYRS code fails the test |

Markers actually in use are `parametrize`, `skipif` and the single `integration` mark; `pytest.skip()` is also called imperatively. The inventory is in [known issues](known-issues.md#skips-and-conditional-tests). There is no `xfail` anywhere in `tests/`.

## Kinds of test

The groups below are assigned by file-name pattern; counts are `test_*` functions (AST), recounted at 0.93.0. Rule used: documentation = `test_docs_*`, `test_site_render`; console = `test_console_*`, `test_phase31_*`, `test_phase32_*`, `test_phase42_*`, `test_phase47_*`; packaging = `test_container_*`, `test_installer_*`, `test_docker_*`, `test_setup_*`, `test_api_unit`, `test_sync_intel_script`, `test_phase24_dependencies`, `test_executable_bits`; release/updater = names containing `release_signing` or `update`; engine = `test_cvss_*`, `test_phase3_risk`, `test_widen_columns`; everything else is API/service. The 0.39.1 split (53 / 7 / 15 / 6 / 9 / 4 files) used a looser rule and is not comparable row by row.

| Kind | Files | Functions | What it proves | Examples |
|---|---|---|---|---|
| API through `TestClient` and service-level | 202 `test_phase*`, `test_mod_*`, `test_fix_*` and topic modules (the remainder) | 2,667 | Routes authorize, stay inside a tenant, validate input; services behave as specified on the real database | `test_phase2_core.py`, `test_phase6_ai.py`, `test_phase15_unified_ingest.py` |
| Engine and pure-function | 3 (other pure-function tests live inside API-group files) | 32 | No-database functions give the specified answer | `test_cvss_official.py`, `test_phase3_risk.py`, `test_widen_columns.py` |
| Console source guards | 26 | 247 | The console's `app.js`/`console.css`/`modules/*.js`/nginx vhost agree with each other and with the API; mostly read as text (a few tests execute JS under Node, see [known issues](known-issues.md#structural-limits)) | `test_console_layout_classes.py`, `test_phase42_console_screens.py` |
| Documentation guards | 6 | 60 | Manuals, generated references, rendered diagrams and the rendered sites still match the code | `test_docs_are_current.py`, `test_docs_center.py`, `test_site_render.py`, `test_docs_diagrams.py`, `test_docs_reference_is_current.py` |
| Packaging, installer, container guards | 14 | 139 | Unit files, installer, Dockerfile and compose stay consistent; scripts run against local fakes | `test_container_stack.py`, `test_installer_timers.py`, `test_phase24_dependencies.py` |
| Release signing and updater | 5 | 110 | Signed-release verification and the self-updater refuse unsafe input | `test_phase52_release_signing.py`, `test_phase52_updates.py` |

Not present: browser-driven end-to-end tests, load tests (one `integration`-marked throughput test exists, `tests/test_mod_events_perf.py:56`), fuzzing, property-based tests, coverage measurement by default (no `pytest-cov` in `requirements.txt` or `requirements-dev.txt`; `--cov` is never invoked by the runner, though the on-demand `.coveragerc` added in 0.41.0 configures it when passed explicitly, as the run of 2026-12-19 did), or a mutation-testing tool. Mutation testing and headless-browser console verification are manual procedures with no script in the repository. "Mutation" in the repository means a **manual procedure** — revert the fix and watch the new test go red — described in [Testing guide](../TESTING_GUIDE.md#bug-fixes-regression-test-and-mutation-proof), plus `scripts/test-publish-github.sh`, which accepts `SCRIPT=/path/to/mutated-copy.sh` and runs its scenarios against it (`scripts/test-publish-github.sh:11,21`).

### Dynamic parametrization

`@pytest.mark.parametrize` over a variable is not expanded by the static count. Known cases: `LIST_ENDPOINTS` (38 paths at 0.93.0, `tests/test_phase10_hardening.py:495`), `WRITE_PROBES` (13, `tests/test_write_paths.py:139`), `RLS_TABLES_STRICT_NULLABLE` (2, `backend/veyrs/cli.py:88`), the three CVSS corpora (4,379 vectors; the three `test_v*_official` functions each parametrize over a file read at import) and the vhost/risk-profile lists in `test_console_docs_link.py`, `test_console_redesign_0370.py`, `test_console_vhost_names.py` and `test_phase3_risk.py` (sizes not evaluated), and `MUST_BE_EXECUTABLE` (12 scripts, `tests/test_executable_bits.py:19-23`). The real collected count is therefore higher than 3,864: the run of 2026-12-19 executed 8,280 cases.

## The guard tests and what they protect

A *guard* is a test that reads the repository rather than exercising a feature. They keep a class of drift from coming back.

| Guard family | Reads | Protects |
|---|---|---|
| `test_docs_are_current.py` (12 functions) | `docs/*.md`, models, CLI, systemd units, `backend/veyrs/config.py` | `DATABASE_SCHEMA.md` matches the models (`gen-schema-doc.py --check`); `DATABASE.md`/`ARCHITECTURE.md` state the real table count and the database manual promises no migration tool; every `VEYRS_*` setting and every CLI command is documented and no setting is invented; every shipped unit's `ExecStart` exists; no doc presents a task queue as a component; the architecture describes both deployment shapes and the deployment manual the container stack; the recovery manual warns about the RLS backup trap |
| `test_docs_center.py`, `test_site_render.py` | `site/build.py`, `site/web/build_web.py`, `scripts/check-docs-links.py`, rendered pages | every document is filed in a domain, searchable and linked; the retired document folder, its domain, pages and search entries stay absent (`test_decision_records_are_retired`, `tests/test_docs_center.py:92`); since 0.93.0 every absolute URL of the Docs Center carries its `/docs-center` prefix, the prefix can be empty, and the link checker refuses a link outside it (`tests/test_docs_center.py:216-236`); no stray Markdown on the page; the LAN product site links the Docs Center instead of carrying copies of the manuals, its header has no console button and documentation opens in a new tab, the `--public` build keeps its manuals on the mirror and never links to the LAN docs site (`tests/test_site_render.py:95-175`) |
| `test_devref.py` | `site/devref/analyze.py`, `site/devref/render.py` | the code-reference generator extracts calls, permissions, errors and test URLs from a small synthetic tree, and FastAPI path templates match concrete URLs (static analysis, no database) |
| `test_page_help_0910.py` | `frontend/console/app.js`, `frontend/console/modules/*.js` | (0.91.0) every menu and Settings path has an *About this section* entry in `PAGE_HELP` |
| `test_docs_reference_is_current.py` | `scripts/gen-reference-docs.py --check` | the code-derived references (`docs/api/openapi.json`, `docs/api/reference/*`, `docs/reference/configuration.md`, `permissions.md`, `inventory.md`) are byte-identical to a fresh generation |
| `test_docs_diagrams.py` | `scripts/render-diagrams.py --check`, `docs/diagrams/rendered/` | every ```` ```mermaid ```` block has its pre-rendered SVG and no SVG is an orphan |
| `test_executable_bits.py` | the git index, else file mode bits | the 12 operator-run scripts in `MUST_BE_EXECUTABLE` (`install.sh`, `scripts/test.sh`, `ci.sh`, `backup.sh`, `restore.sh`, `veyrs-updater.sh`, `veyrs-offline-update.sh`, the publish scripts, …) stay `100755`; outside a git checkout it falls back to `os.stat` (0.41.0, TD-64) |
| `test_docs_worked_example.py` | `docs/DOCKER_COMPOSE_MANUAL.md` §5.D, `docker/compose.yaml`, `docker/env.example` | the section exists and is linked, the manual's copy of `compose.yaml` is byte-identical, and its `.env` listing has every variable of the template with placeholders instead of secrets |
| `test_console_*`, `test_phase31/32/42/47` | `frontend/console/*`, nginx vhosts | every CSS class the JS uses exists; no glyph/emoji icons; menu/tab structure; create dialogs send what the API accepts; the vhost answers every hostname |
| `test_container_stack.py`, `test_container_images.py` | `docker/*`, `.dockerignore` | text-level contract of the container stack, no Docker daemon needed |
| `test_installer_*`, `test_api_unit.py`, `test_sync_intel_script.py` | `install.sh`, `veyrs-setup.sh`, systemd units | installer timers and dry-run behaviour; the API unit's only writable path is the tracked `var/` |
| `test_phase24_dependencies.py` | `pyproject.toml`, `requirements.txt`, `requirements-dev.txt`, `Settings.version` | dependencies pinned, locked, hashed, installed and importable; the production lock carries no test tooling (0.93.0, `tests/test_phase24_dependencies.py:251`); **`pyproject.toml` and `Settings.version` carry the same version**, because `/healthz` reports the second one and 0.27.0 shipped with only the first bumped (`test_the_running_version_matches_the_declared_one`, `tests/test_phase24_dependencies.py:197`) |
| `test_write_paths.py` | the live app | every audited write route may reject (4xx) but never raises (5xx), and the ticket probe must succeed (2xx); exists because a changed `audit.record()` signature broke five modules and "New asset" in the console returned 500 unnoticed |
| `test_phase10_hardening.py::test_list_endpoints_return_a_valid_page` | the paths in `LIST_ENDPOINTS` | every collection route answers the pagination contract over HTTP; ten endpoints once shipped broken because nothing called them |
| `test_phase10_hardening.py::test_every_route_is_protected` | the live route table | every route authorizes server-side; it flushes the limiter before every probe so a 429 cannot hide an unauthenticated 200 |
| `test_phase10_hardening.py::test_a_token_from_one_tenant_cannot_read_another`, `test_phase2_core.py` (tenant isolation block) | the live app | a valid token of tenant A cannot read tenant B; users, objects by UUID, teams and the audit trail never cross tenants, and another tenant's object is a 404, not a 403 |
| `test_phase2_core.py::test_tenant_binding_survives_commit` | the live app | the RLS tenant binding survives `commit()`; it used to be transaction-local, and every later query silently returned zero rows |
| `test_phase26_scope.py`, `test_phase28_sla_scope.py` | the live app | a team-scoped identity sees its teams and no more, SLA endpoints included |
| `test_phase10_hardening.py` (rate-limiting block) | isolated apps with small limits | 429 with `Retry-After`, a stricter auth budget, probes never limited, credentials separated, fail-open when the backend errors |
| `test_audit_rls.py` | `pg_catalog` | `audit_log` and `ai_audit_log` carry a forced tenant policy, rows are invisible across tenants, a rejected audit write does not poison the request, directory logins bind their tenant before writing, and the suite does not run as a bypass-RLS role |
| `test_cvss_official.py` | `tests/fixtures/cvss_official_v{2,3,4}.txt` | all 4,379 official vectors score exactly; the v4 corpus guards half-up rounding (43 of 1,058 vectors were 0.1 off until `round_half_up_1()` in `backend/veyrs/engines/cvss/common.py` used `Decimal` with `ROUND_HALF_UP`) |
| `test_schema_reconcile.py`, `test_widen_columns.py` | the reconciler | no two UNIQUE constraints of a table render to the same name and UNIQUE constraints are read at all; the column reconciler may widen a `VARCHAR` and never narrows or retypes |
| `test_phase52_release_signing.py`, `test_phase52_updates.py`, `test_phase55_local_update.py` | `scripts/verify-release.sh`, the updater, throwaway keys made at run time | a correctly signed release verifies and a tampered asset or sums file, another key, a missing signature and the placeholder key are refused; the installer's embedded key equals `release/allowed_signers`; publishing refuses without a signing key; the updater refuses unsigned, badly hashed or signed, placeholder-keyed, git-checkout and not-newer targets before touching anything; a local release copy must be signed, complete, newer and free of symlinks, and the request carries a keyword, never a path |
| `test_phase48_secret_vault.py::test_every_encrypted_column_is_registered` / `test_every_writer_goes_through_the_envelope` | models and service source | no encrypted column escapes the secret envelope |

Rule from the codebase: **never loosen a guard to get green.** Either the default is wrong and is changed deliberately, or the test is wrong ([Contributing](../CONTRIBUTING.md#security-sensitive-changes)).

## Documentation tooling

Three scripts maintain the documentation portal; two of them are guarded by tests. They were added with the documentation reengineering and are not part of the application.

| Script | What it does | How to run (repository root) | Guarded by |
|---|---|---|---|
| `scripts/gen-reference-docs.py` | Writes the generated references: `docs/api/openapi.json`, `docs/api/reference/*.md`, `docs/reference/{configuration,permissions,inventory}.md` (code-derived) and `docs/reference/{traceability,coverage}.md` (measured from the hand-written docs). Imports `veyrs`; needs the project venv and a git checkout for the inventory; no database connection (`scripts/gen-reference-docs.py:1-34`) | `venv/bin/python scripts/gen-reference-docs.py` to regenerate; `--check` exits 1 if a code-derived file is stale | `tests/test_docs_reference_is_current.py` (runs `--check`; traceability and coverage are checked for presence only) |
| `scripts/render-diagrams.py` | Renders every ```` ```mermaid ```` block in `docs/` to `docs/diagrams/rendered/<sha256[:16]>.svg` and prunes orphans. Needs Node.js, `mmdc` and a Chromium (`MMDC`, `MMDC_PUPPETEER` environment variables); run on a development machine, the SVGs are committed (`scripts/render-diagrams.py:1-26`) | `python3 scripts/render-diagrams.py`; `--check` exits 1 if a block lacks its SVG; `--no-prune` keeps orphans | `tests/test_docs_diagrams.py` (`--check`, plus no orphan SVG) |
| `scripts/check-docs-links.py` | Checks every internal `href`/`src` and `#fragment` of a **built** Docs Center; the tree is served under `--base` (default `/docs-center`, as `site/build.py`), so a root-absolute link outside that prefix is reported too; external links are counted, not fetched; exit 1 on a broken link (`scripts/check-docs-links.py:1-13`) | `python3 site/build.py --out /tmp/veyrs-portal` then `python3 scripts/check-docs-links.py /tmp/veyrs-portal` (both take `--base`; pass the same value to both) | `tests/test_docs_center.py::test_the_link_checker_refuses_a_link_outside_the_prefix` for the prefix rule; the run itself is a manual step before publishing (and part of `scripts/ci.sh`) |

After editing a diagram, re-run `render-diagrams.py`; after adding a route, setting, permission or file, re-run `gen-reference-docs.py`; both tests fail otherwise.

## Running a targeted subset

The default is targeted: run the files for the code you changed (one to three), plus the guards that touch the same surface. Run the full suite only when someone explicitly asks for it. These commands assume the repository root as working directory, a `venv/` there, and a configured `.env`:

```bash
./scripts/test.sh tests/test_phase6_ai.py                                          # one file
./scripts/test.sh tests/test_phase2_core.py::test_tenant_binding_survives_commit   # one test
./scripts/test.sh tests/test_cvss_official.py -k v4                                # by name fragment
./scripts/test.sh tests/test_write_paths.py -x -v                                  # stop at first failure, show ids
ls tests | grep -iE 'mfa|radius|oidc'                                              # find files by topic
grep -l 'services.reporting' tests/*.py                                            # find files by imported module
```

Parametrized tests have readable ids: a single CVSS vector is `test_v4_official[CVSS:4.0/AV:N/...]`; use `-k` with a fragment of the vector instead of the whole id.

Pairings worth remembering: a new route → `test_phase10_hardening.py` (route protection, `LIST_ENDPOINTS`) and, if it writes, `test_write_paths.py`; a docs change → `test_docs_are_current.py`, `test_docs_center.py`, `test_site_render.py`, `test_docs_diagrams.py`, `test_docs_reference_is_current.py`; a version bump → `test_phase24_dependencies.py`.

Never run two pytest processes against the same `veyrs_test` database: they contend for the same rows. Do not edit the tree under a running suite either. The full run of 2026-12-19 (8,280 cases, with coverage) took 1,599 s.

Judge a run by pytest's exit code, not by grepping the output: `0` all passed (skips allowed), `1` a test failed, `2` interrupted or a test module failed to import during collection, `4` usage error (an unknown option, an undeclared marker, or `conftest.py` failing to load: the database guard ends the run here), `5` nothing collected (usually a wrong path or `-k` pattern).
