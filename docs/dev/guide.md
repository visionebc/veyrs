---
title: Developer guide
purpose: Set up a VEYRS development environment, run and test the code safely, and add an endpoint, a module, a parser or a schema change the way the codebase already does it.
scope: Local environment, commands, configuration a developer must set, testing, debugging, extension points and conventions, verified against the 0.93.0 tree; production installation and operations are in INSTALL.md and the operations manuals.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [INSTALL.md, docs/DEVELOPMENT.md, docs/CONTRIBUTING.md, docs/TESTING_GUIDE.md, scripts/README.md, scripts/test.sh, scripts/ci.sh, scripts/publish-console.sh, scripts/i18n-extract.py, scripts/i18n-extract-api.py, scripts/i18n-check.py, tests/conftest.py, tests/_module_helpers.py, pytest.ini, pyproject.toml, requirements.txt, requirements-dev.txt, .env.example, .coveragerc, backend/veyrs/__main__.py, backend/veyrs/cli.py, backend/veyrs/config.py, backend/veyrs/main.py, backend/veyrs/db.py, backend/veyrs/observability.py, backend/veyrs/modules.py, backend/veyrs/i18n.py, backend/veyrs/schema_steps/__init__.py, backend/veyrs/api/v1/__init__.py, backend/veyrs/api/v1/module_admin.py, backend/veyrs/security/deps.py, backend/veyrs/security/permissions.py, backend/veyrs/features/bizservices/__init__.py, backend/veyrs/features/bizservices/api.py, backend/veyrs/features/events/hooks.py, backend/veyrs/services/dedupe.py, backend/veyrs/services/importers/parsers.py, backend/veyrs/services/importers/parsers_modern.py, backend/veyrs/services/jobs.py, backend/veyrs/services/mfa_admin.py, backend/veyrs/services/ingest_admin.py, backend/veyrs/services/diagnostics.py, backend/veyrs/features/intel_plus/cli.py, frontend/console/app.js, frontend/console/index.html, infrastructure/systemd/veyrs-api.service, site/build.py, scripts/render-diagrams.py]
related: [dev/overview.md, dev/architecture.md, dev/testing.md, dev/audit.md, dev/maintenance.md, reference/configuration.md, DEVELOPMENT.md, CONTRIBUTING.md, TESTING_GUIDE.md, integrations/extending.md]
---

# Developer guide

> Analysed at commit `61ba3b8` (VEYRS 0.92.2, 2026-12-20), the base of release 0.93.0; the release's own changes on top of it were checked in the 0.93.0 tree: every citation into a file they touch was re-read and re-numbered. First written at `07c93fe` (0.90.1). Every command, path and name below was read in the source tree; commands that need the application's Python packages, PostgreSQL or Redis could not be executed in the analysis workspace and are marked **Needs manual verification** where the claim depends on running them.

Labels used: **Verified** = read in the code or run here; **Hypothesis** = inferred, not proven; **Needs manual verification** = depends on a running node.

## 1. Development environment and system requirements

| Requirement | Value | Evidence |
|---|---|---|
| Python | 3.11 or newer | `requires-python = ">=3.11"` (`pyproject.toml:5`); the lock was produced on Python 3.11.2 (`requirements.txt` header) |
| PostgreSQL | 15 or newer, **UTF8**, application role `NOSUPERUSER NOBYPASSRLS` | [INSTALL.md](../../INSTALL.md) §0; RLS is the tenant boundary, production refuses a role that bypasses it (`backend/veyrs/main.py:55-63`) |
| Redis | 7 or newer; tests need a database index other than 0 | `tests/conftest.py:62-87` |
| OS | systemd Linux for the shipped units; any OS with the above for the API and tests | `infrastructure/systemd/veyrs-api.service` |
| Node.js | optional: `tests/js/console_platform.mjs` (run by `tests/test_console_platform.py`) and Mermaid pre-rendering (`scripts/render-diagrams.py`) | `scripts/render-diagrams.py:18-21` |
| nginx | only to serve the console the way production does | `infrastructure/nginx-veyrs-console.conf` |

A container stack without a local PostgreSQL: [Docker Compose manual](../DOCKER_COMPOSE_MANUAL.md) (it builds an image, so code edits still need the venv below).

> [!WARNING]
> A database created by your own superuser account bypasses row-level security: every tenant sees every row, and tenant-isolation tests pass for the wrong reason. Use an application role created `NOSUPERUSER NOBYPASSRLS`.

## 2. Installation (checkout to first test)

```bash
git clone <repository> veyrs && cd veyrs
python3 -m venv venv
venv/bin/pip install --require-hashes -r requirements.txt   # the production lock, with sha256 per file
venv/bin/pip install --require-hashes -r requirements-dev.txt  # test tooling (pytest ...), since 0.93.0
cp .env.example .env                                          # then edit, see section 5
createdb -E UTF8 -T template0 -O veyrs veyrs                  # as a superuser; owner = app role
createdb -E UTF8 -T template0 -O veyrs veyrs_test
PYTHONPATH=backend venv/bin/python -m veyrs init-db          # schema + RLS + schema steps + seeds
PYTHONPATH=backend venv/bin/python -m veyrs check            # database, Redis, CVSS self-test
./scripts/test.sh tests/test_phase2_core.py                   # one targeted file
```

- `--require-hashes -r requirements.txt` is the install line the lock itself documents (`requirements.txt:4`). Since 0.93.0 the production lock no longer carries the test tooling: `requirements-dev.txt` (`-r requirements.txt` plus `pytest`, `pluggy`, `iniconfig`, `packaging`, `Pygments`, hashed the same way, `requirements-dev.txt:1-10`) is what a node that runs `scripts/test.sh` installs; `install.sh` prints the same line in its summary (`install.sh:1768-1770`). **Verified** (read).
- `python -m veyrs` works because `backend/veyrs/__main__.py` calls `cli.main()`; `python -m veyrs.cli` also works (`cli.py` has a `__main__` block). `pyproject.toml:83` declares a `veyrs` console script, available only after `pip install -e .` (not part of the lock procedure).
- Run CLI commands from the repository root: `Settings` reads `.env` relative to the working directory (`env_file=".env"`, `backend/veyrs/config.py:24`).
- `check` (`cli.py:561`) connects to the database and Redis and scores three CVSS vectors; it needs no running API.
- A first administrator: `python -m veyrs bootstrap --org <slug> --email <address>` (password from `VEYRS_BOOTSTRAP_PASSWORD` or a prompt, `cli.py:921-931`).

**Needs manual verification:** the sequence was not executed here (no venv, PostgreSQL or Redis in the analysis workspace).

## 3. Project structure

The full map, with every package and its role, is in the [overview](overview.md) and the generated module inventory. The parts a developer touches most:

| Path | What | Registration |
|---|---|---|
| `backend/veyrs/main.py` | composition root: middleware, `/healthz`, `/readyz`, `/metrics`, exception handlers | `create_app` |
| `backend/veyrs/api/v1/` | core HTTP routers | included by hand in `api/v1/__init__.py:24-73` |
| `backend/veyrs/features/<key>/` | optional modules (22 packages) | discovered: `MODULE = ModuleSpec(...)` in the package `__init__` (`_discover`) |
| `backend/veyrs/services/`, `engines/`, `intel/` | business logic; pure engines (CVSS, risk); feed clients | imported by routers and CLI |
| `backend/veyrs/models/` | SQLAlchemy models (core) | importing `veyrs.models` registers them; feature models via `ModuleSpec.models` (`models/__init__.py`, end of file) |
| `backend/veyrs/schema_steps/` | idempotent DDL `create_all`/`sync-schema` cannot express | `step_<name>.py` exporting `STEPS` |
| `backend/veyrs/security/` | authentication, `require()`, permissions, RLS guard, secrets | `security/permissions.py` is the permission source of truth |
| `frontend/console/` | static console: `app.js`, `console.css`, `modules/<key>.js`, `i18n/<lang>/<part>.json` | modules call `VEYRS.registerModule` |
| `tests/` | 256 `test_*.py` files (244 at 0.91.0), `conftest.py`, module support helpers | `pytest.ini` |
| `scripts/`, `infrastructure/`, `site/` | tooling, systemd units and vhosts, the two site builders | `scripts/README.md` |

## 4. Dependencies

| File | Role |
|---|---|
| `pyproject.toml` | direct dependencies only, pinned with `==` and a comment per non-obvious pin (`pyproject.toml:18-75`); `dev` extra = `pytest==9.0.3` (`:79`) |
| `requirements.txt` | the full resolved production lock with sha256 per published file; regenerate with `scripts/freeze-deps.sh` (needs network; writes both lock files) |
| `requirements-dev.txt` | the test-tooling lock on top of `requirements.txt` (0.93.0, AUD-09); not installed on production nodes |
| `scripts/osv-check.py` | queries OSV for every pin; exit 1 on an advisory, 2 if OSV is unreachable |
| `scripts/sbom.sh` | CycloneDX 1.5 SBOM from the lock, offline |

Rules from `pyproject.toml:8-17`: bump deliberately, run the tests, commit `pyproject.toml` and the lock together. `starlette` and `certifi`, imported directly, are declared in `pyproject.toml` since 0.93.0. In neither lock: `pytest-cov` (install it to use `.coveragerc`, see its header) and Node.js. The [audit](audit.md#4-dependencies-declared-versus-imported) lists the lock entries no code imports.

## 5. Configuration and environment variables

All settings are fields of `Settings`: environment variable = `VEYRS_` + upper-cased field name, `.env` is read too, unknown names are ignored (`config.py:22-25`). The generated, complete list is [configuration reference](../reference/configuration.md).

What a developer must set (in `.env`, or `.env.test` for the suite):

| Variable | Why | Default and failure mode |
|---|---|---|
| `VEYRS_DATABASE_URL` | the development database | default `postgresql+psycopg://veyrs:veyrs@127.0.0.1:5432/veyrs` (`config.py:89`); production refuses the bootstrap password (`config.py:329`) |
| `VEYRS_REDIS_URL` | rate limiter, coordination | default database 0 (`config.py:90`); `scripts/test.sh` overrides it for tests |
| `VEYRS_SECRET_KEY` | JWT signing | empty = random per process (`config.py:254-261`): every restart invalidates sessions, and each uvicorn worker signs with its own key; a non-empty value under 32 characters is refused (`config.py:249-251`) |
| `VEYRS_ENCRYPTION_KEY` | Fernet key for stored credentials | empty = derived from the secret key (dev only; production refuses, `config.py:336-338`); generate with `python -m veyrs keygen` |
| `VEYRS_ENVIRONMENT` | `development` / `staging` / `production` | `development` serves `/docs`, `/redoc` and the OpenAPI schema (`main.py:74`) and leaves `/metrics` open without a token (`main.py:150-158`) |
| `VEYRS_TEST_DATABASE_URL` | test database (`*_test`) | derived by `scripts/test.sh` from `VEYRS_DATABASE_URL` ending in `/veyrs` |
| `VEYRS_TEST_REDIS_URL` | test Redis (index ≠ 0) | default `redis://127.0.0.1:6379/15` (`scripts/test.sh:62`) |

Put test-only values in `.env.test` (gitignored; read only by `scripts/test.sh`, `scripts/test.sh:17-26`). With `VEYRS_ENVIRONMENT=production`, `assert_production_safe` refuses to boot on: debug on, ephemeral secret key, bootstrap database password, non-https `VEYRS_PUBLIC_BASE_URL`, SMTP host without sender, missing encryption key, vault problems (`config.py:321-344`).

A new setting: add a field to `Settings`, then document it in `docs/SYSTEM_MANUAL.md` (`tests/test_docs_are_current.py:72-82` fails otherwise), regenerate `docs/reference/configuration.md` with `scripts/gen-reference-docs.py` (`--check` is guarded by `tests/test_docs_reference_is_current.py`), and add it to `.env.example`.

## 6. Startup and shutdown

**Production command** (`infrastructure/systemd/veyrs-api.service:27-30`), user `veyrs`, working directory `/opt/veyrs`, `PYTHONPATH=/opt/veyrs/backend`:

```bash
/opt/veyrs/venv/bin/uvicorn veyrs.main:app --host 127.0.0.1 --port 8000 --workers 4 \
    --proxy-headers --forwarded-allow-ips=${VEYRS_FORWARDED_ALLOW_IPS} \
    --timeout-keep-alive 30 --no-server-header
```

**Development equivalent** (single worker, from the checkout root):

```bash
PYTHONPATH=backend venv/bin/uvicorn veyrs.main:app --host 127.0.0.1 --port 8000
```

`--reload` is a standard uvicorn option and `uvicorn[standard]` pulls `watchfiles` into the lock; **Needs manual verification** (not exercised here).

Startup order (**Verified**): importing `veyrs.main` calls `setup_logging()` (`main.py:34`), then `create_app` loads every module's hooks, runs `assert_production_safe()` in production, adds four middlewares, mounts the API under `/api/v1`. The `lifespan` logs `veyrs starting` and, in production, refuses a database role that bypasses RLS. Shutdown: SIGTERM (`KillSignal=SIGTERM`, `TimeoutStopSec=30`), the lifespan logs `veyrs shutting down`; `ExecReload` sends HUP.

### CLI: `python -m veyrs <command>`

`main()` (`cli.py:898`) first calls `setup_cli_logging()` (JSON log lines on stderr, see section 9), parses the arguments, and only then loads the feature hooks: strictly for ordinary commands, leniently for the `RECOVERY_COMMANDS` (`init-db`, `sync-schema`, `check`, `keygen`, `bootstrap`, `platform-admin`, `update-git-source`, `modules`, `secrets`, `diagnose`), so a broken feature package no longer disables the recovery tooling (`cli.py:851-854`, `:1096`; AUD-19, fixed in 0.93.0). The 41 top-level commands (no command was added in 0.93.0):

| Area | Commands |
|---|---|
| Schema and setup | `init-db`, `sync-schema`, `check`, `keygen`, `bootstrap`, `platform-admin`, `seed-defaults` |
| Intelligence | `sync-kev`, `sync-epss`, `sync-nvd`, `sync-cwe` (each `--full`, `--no-correlate`), `prune-epss-history`, `intel-refresh {run-requested,hourly-due,request,status}`, `intel-due`, `intel-sources {list,due,sync,recompute}` |
| Findings and SLA | `recompute-risk`, `reassign-findings`, `group-tickets`, `run-sla`, `recompute-escalation`, `import-inventory`, `dedupe {rehash,merge-duplicates,relink-cves}` |
| Scheduled work | `maintenance`, `tick {start,finish}`, `prune`, `digest`, `jobs {run-due,list,run}`, `modules {list,is-enabled,set,sync-units}`, `diagnose [collect\|report]` |
| Accounts | `mfa-test`, `mfa-setup`, `mfa-reset`, `unlock` |
| Secrets and TLS | `secrets {status,migrate,rekey,gc}`, `tls-sync`, `update-git-source` |
| Module processes | `ingest-syslog`, `ingest-worker`, `sbom osv-import`, `sentinel-responder`, `soar-worker` |

Sources: `cli.py:866-1091`, `services/mfa_admin.py:191-213`, `services/ingest_admin.py:254-270`, `services/jobs.py:265-284`, `services/diagnostics.py:1032`, `features/intel_plus/cli.py:12-25`. Every write-capable maintenance command is a dry run unless `--apply`. Since 0.93.0 the module docstring at the top of `cli.py` lists the top-level commands it used to omit (`intel-sources`, the account commands, `tls-sync` and others, AUD-16); sub-commands such as `dedupe relink-cves` are still only in the parser, which stays authoritative. A new command needs `sub.add_parser(...)` plus a dispatch branch in `main()` and a mention in `docs/SYSTEM_MANUAL.md` (`test_every_cli_command_appears_in_the_manual`, `tests/test_docs_are_current.py:140-144`).

## 7. Development commands

| Task | Command | Status |
|---|---|---|
| Release gate (shell syntax, doc refs, site build + links, guard tests, export check) | `scripts/ci.sh` (`--fast` skips the site build and export) | read |
| Translations: console catalogs | `python3 scripts/i18n-extract.py [--check]` | run here: `--check` exit 0 |
| Translations: API catalog | `PYTHONPATH=backend venv/bin/python scripts/i18n-extract-api.py [--check]` | needs the venv |
| Catalog validity and coverage | `python3 scripts/i18n-check.py [--quiet]` | run here: exit 0 |
| Schema reference | `python3 scripts/gen-schema-doc.py [--check]` | needs SQLAlchemy (venv) |
| Generated reference docs | `python3 scripts/gen-reference-docs.py [--check]` | needs the application packages |
| Publish the console to a docroot | `scripts/publish-console.sh <docroot> [--owner U:G] [--dry-run]` | read |
| Dependency advisories | `python3 scripts/osv-check.py` | needs network |

## 8. Testing

The test policy and suite layout are owned by [TESTING_GUIDE.md](../TESTING_GUIDE.md) and [testing](testing.md); this section keeps the commands and the guards in the code.

```bash
./scripts/test.sh tests/test_phase6_ai.py            # one file (the default way of working)
./scripts/test.sh tests/test_cvss_official.py -k v4  # by name
./scripts/test.sh                                    # full suite: only when asked for
```

> [!CAUTION]
> Never run bare `pytest`. `tests/conftest.py` raises before importing the application when no test database is configured (`conftest.py:47-52`), when the database name does not end in `_test` (`:53-59`), when the Redis index is 0 (`:76-81`), or when `VEYRS_REDIS_URL` differs from `VEYRS_TEST_REDIS_URL` (`:82-87`). The guard exists because a bare run once wrote 1,198 tenants into the production database (`conftest.py:35-46`).

What `scripts/test.sh` does, in order (**Verified**): sources `.env`, then `.env.test`; exports `VEYRS_ENVIRONMENT=development`; raises both rate limits to 100000; blanks `VEYRS_SMTP_HOST` and `VEYRS_TELEGRAM_BOT_TOKEN`; derives `VEYRS_TEST_DATABASE_URL` by swapping only a trailing `/veyrs`; points `VEYRS_REDIS_URL` at `VEYRS_TEST_REDIS_URL` (default database 15); `exec venv/bin/python -m pytest "$@"`.

`pytest.ini`: `pythonpath = backend`, `testpaths = tests`, `-q --strict-markers`, and `error::DeprecationWarning:veyrs.*` (a deprecation raised from VEYRS code fails the test). The session fixture `_schema` runs `init_db(None)` against the test database once per run and seeds a "home" organization (`_schema`, `tests/conftest.py:111-123`); `org_a`/`org_b` create isolated tenants that are never deleted, `admin_a`/`admin_b` return bearer headers. Module tests switch modules with `tests/_module_helpers.py` (`restore_module_state`, `fake_registry`). Coverage on demand: `pip install pytest-cov`, then `./scripts/test.sh --cov --cov-config=.coveragerc tests/test_x.py` (`.coveragerc` header).

### Which tests must I run after a change

Start from the code: each function section of the generated reference lists **Tests (direct)**, each endpoint row of the endpoint inventory lists its tests, and the traceability matrices aggregate them per module group and per table. Then add the guards of the area:

| You changed | Run at least |
|---|---|
| A route, a permission, a role | the router's own test file, `tests/test_phase10_hardening.py` (`LIST_ENDPOINTS`, line 476), `tests/test_write_paths.py` (`WRITE_PROBES`, line 139), `tests/test_platform_admin_role.py`, `tests/test_phase26_scope.py` |
| Tenancy, RLS, `db.py`, `security/deps.py` | `tests/test_audit_rls.py`, `tests/test_phase2_core.py`, `tests/test_phase18_hardening.py` |
| Login, MFA, directory, SSO | `tests/test_fix_auth.py`, `tests/test_phase24_mfa.py`, `tests/test_phase54_mfa_methods.py`, `tests/test_account_security_0440.py`, `tests/test_phase41_directory_auth.py`, `tests/test_phase57_radius.py`, `tests/test_phase58_oidc.py` |
| A model, `cli.py` schema code, `schema_steps/` | `tests/test_schema_reconcile.py`, `tests/test_schema_steps.py`, `tests/test_widen_columns.py`, `tests/test_docs_are_current.py` (schema reference, table counts) |
| A setting, a CLI command, a systemd unit | `tests/test_docs_are_current.py`, `tests/test_docs_reference_is_current.py`, `tests/test_api_unit.py`, `tests/test_installer_timers.py`, `tests/test_installer_module_units.py` |
| The module framework (`modules.py`, `services/jobs.py`, unit reconciler) | `tests/test_platform_modules.py`, `tests/test_platform_jobs.py`, `tests/test_platform_units.py`, `tests/test_console_platform.py` |
| A feature package `features/<key>/` | every `tests/test_mod_<key>_*.py` (or `tests/test_mod_<key>.py`) |
| Importers, parsers, deduplication | `tests/test_phase15_parsers.py`, `tests/test_phase15_unified_ingest.py`, `tests/test_appsec_parsers.py`, `tests/test_appsec_ingest.py`, `tests/test_fix_ingest.py`, `tests/test_import_review_late_cve.py` |
| Intelligence feeds | `tests/test_phase3_intel.py`, `tests/test_nvd_rejects.py`, `tests/test_epss_retention.py`, `tests/test_phase25_cwe_catalog.py`, `tests/test_intel_refresh_0590.py`, `tests/test_sync_intel_script.py` |
| SLA, escalation, tickets | `tests/test_fix_sla.py`, `tests/test_phase28_sla_scope.py`, `tests/test_ticket_groups_0800.py`, `tests/test_phase45_ticketing_mode.py`, `tests/test_phase4_itsm.py` |
| CVSS or risk engines | `tests/test_cvss_official.py`, `tests/test_phase3_risk.py` |
| Logging, metrics, health | `tests/test_phase10_hardening.py`, `tests/test_phase18_hardening.py`, `tests/test_phase35_operability.py`, `tests/test_diagnostics.py` |
| Console (`app.js`, `console.css`, modules) | `tests/test_console_*.py`, `tests/test_phase31_console_wiring.py`, `tests/test_phase42_console_screens.py`, then a real browser |
| Translations | `tests/test_backend_i18n.py`, `tests/test_api_display_i18n.py`, `tests/test_site_i18n.py` |
| Version, dependencies, release, updater | `tests/test_phase24_dependencies.py`, `tests/test_phase52_release_signing.py`, `tests/test_phase52_updates.py`, `tests/test_phase55_local_update.py` |
| Documentation, site builders, export | `tests/test_docs_center.py`, `tests/test_site_render.py`, `tests/test_docs_diagrams.py`, `tests/test_docs_worked_example.py`, `tests/test_ip_guard_survives_export.py`, `tests/test_export_binary_guard.py` |

Skips are not passes: the signing and updater tests skip without `ssh-keygen`, `curl`, `tar`, `sha256sum` or `git` ([known issues](../testing/known-issues.md#skips-and-conditional-tests)).

## 9. Debugging

| Tool | Behaviour | Evidence |
|---|---|---|
| JSON logs (API process) | `setup_logging` installs one stdout handler with `JsonFormatter` at INFO; `uvicorn.access` and `sqlalchemy.engine` are lowered to WARNING. No setting changes the level. Fields: `ts`, `level`, `logger`, `msg`, plus `correlation_id`, `org_id`, `actor`, `path`, `method`, `status`, `duration_ms`, `exc` when present | `observability.py:56-83` |
| Logs of CLI, timers and workers | since 0.93.0 `cli.main` calls `setup_cli_logging`: the same JSON lines at INFO, on **stderr**, because stdout is a command's answer (scripts read `intel-due --quiet`, `keygen`, `update-git-source`); a no-op when the root logger already has a handler (pytest). The three workers use it instead of `logging.basicConfig` | `observability.py:86-94`; [audit AUD-07](audit.md#3-findings) |
| Request id | `RequestContextMiddleware` takes `X-Correlation-ID` when it is 1-64 characters of `[A-Za-z0-9._:-]`, else mints a UUID; returns it as `X-Correlation-ID` with `X-Response-Time-ms`; every error envelope carries `correlation_id`; one `request` log line per request | `observability.py:216-288` |
| SQL echo | none built in; `sqlalchemy.engine` is held at WARNING | `observability.py:82-83` |
| `GET /healthz` | liveness: `{"status","app","version"}`, no dependency checked | `healthz` |
| `GET /readyz` | `SELECT 1` and a Redis `PING`; 503 with `"status":"degraded"` and the exception class per check | `readyz` |
| `GET /metrics` | Prometheus text from an in-process registry, per worker; open in development without a token, 404 in production without `VEYRS_METRICS_TOKEN` or with a wrong one | `metrics` |
| `/docs`, `/redoc`, `/api/v1/openapi.json` | always in development; production only with `VEYRS_EXPOSE_OPENAPI=true` | `main.py:74-85` |
| `python -m veyrs check` / `diagnose` | offline self-test; node report and verdict | `check` at `backend/veyrs/cli.py:561`, `services/diagnostics.py:1032-1071` |

## 10. Database changes

There is no migration framework. The model is the schema.

```mermaid
flowchart LR
  M[Model change<br/>models/ or features/x/models.py] --> I[python -m veyrs init-db]
  I --> C[create_all: missing tables]
  C --> S[sync_columns: add columns, indexes, FKs; widen VARCHAR]
  S --> R[RLS: ENABLE + FORCE + policy per tenant table]
  R --> P[schema_steps.apply_all: idempotent DDL]
  P --> D[seed roles + compliance catalogues]
  click I "dev-f-backend-veyrs-cli-py.html#fn-init_db"
  click S "dev-f-backend-veyrs-cli-py.html#fn-sync_columns"
  click P "dev-f-backend-veyrs-schema-steps-init-py.html#fn-apply_all"
```

`init_db` (`cli.py:337-373`) runs the whole chain and is idempotent. `sync_columns` is what `sync-schema` runs **alone**. What `sync-schema` does **not** do (`cli.py:99-147`, **Verified**):

- create a missing table (it skips tables not in the database; only `init-db` creates them);
- enable RLS or (re)create policies, run `schema_steps`, or seed roles;
- drop, rename, narrow or retype (only VARCHAR widening);
- add a `NOT NULL` column without default to a non-empty table: it prints the DDL for a human instead.

Rules for a change:

1. Tenant-owned table: `TenantMixin` (an `organization_id` column). `init-db` then applies the strict policy `organization_id::text = NULLIF(current_setting('veyrs.current_org', true), '')` (`cli.py:90-92`). Credential-keyed tables get the permissive-while-unbound policy (`RLS_TABLES_PREAUTH`, `cli.py:80`).
2. Global table: add it to `GLOBAL_TABLES` (`models/base.py:89`); a feature declares `global_tables` on its `ModuleSpec`. `RLS_TABLES_SKIP` (`cli.py:65`) is needed only when a global table carries an `organization_id` column, because `init_db` skips tables without one.
3. Anything `create_all`/`sync-schema` cannot express (constraint options, triggers, partial indexes, renames): one `(identifier, SQL)` in `backend/veyrs/schema_steps/step_<name>.py` `STEPS`, or a feature's `schema_steps` path. Each statement must be idempotent; a failure stops `init-db` with the step id (`schema_steps/__init__.py:1-13`, `:37-46`).
4. Regenerate `docs/DATABASE_SCHEMA.md`: `python3 scripts/gen-schema-doc.py` (`--check` is a test).

## 11. Adding a new module

Follow an existing package; `features/bizservices/` is the smallest complete one (5 files, 1,355 lines).

1. **Package and spec.** `backend/veyrs/features/<key>/__init__.py` exports `MODULE = ModuleSpec(key=..., name=..., domain=..., description=..., routers=("veyrs.features.<key>.api:router",), models=("veyrs.features.<key>.models",), jobs=(JobSpec(...),), console=("<key>.js", "<key>.css"))` (`features/bizservices/__init__.py:14-36`). Keep the `__init__` import-light: every code reference is a dotted string (`ModuleSpec` docstring, `backend/veyrs/modules.py:10-14`). Discovery is automatic (`_discover`); a duplicate key or an unknown `depends` raises at import. Fields: `ModuleSpec`.
2. **Router.** `router = APIRouter(prefix="/<path>", tags=[...])` in `api.py`; `api/v1/__init__.py:80-85` mounts every spec's routers with `module_guard`, so a disabled module answers `404 module_disabled` without a restart.
3. **Permissions.** Add the resource to `RESOURCES` and the relevant built-in roles in `security/permissions.py` (`bizservice` appears at lines 22, 101, 133, 198). `validate_builtins()` and `require()` fail at import on an unknown string.
4. **Jobs.** `JobSpec(name, "veyrs.features.<key>.jobs:<fn>", interval_seconds, description)`; run by `python -m veyrs jobs run-due` under an advisory lock per job (`modules.py:44-59`).
5. **Long-running units** (optional): list them in `units`; `python -m veyrs modules sync-units` starts and stops them with the switch.
6. **Hooks into other modules**: dotted paths in `hooks`, imported once per process by `load_hooks()`; the hook must check `modules.is_enabled(key)` when it runs.
7. **Console.** `frontend/console/modules/<key>.js` calls `VEYRS.registerModule({key, nav, configure, sections, icons, routes})` (contract in `app.js:15589-15604`; example `modules/easm.js:426`). The loader fetches `/system/modules`, then each enabled module's `/modules/<asset>?v=<version>` (`app.js:15504-15545`); the version is `settings.version` (`api/v1/module_admin.py:127`).
8. **Translations.** Wrap console strings in `t('...')`; run `python3 scripts/i18n-extract.py` to write `frontend/console/i18n/en/<key>.json`; backend display strings use `N_()`/`gettext()` (`backend/veyrs/i18n.py`) and `scripts/i18n-extract-api.py`; validate with `scripts/i18n-check.py`.
9. **Tests.** `tests/test_mod_<key>_*.py`; switch the module on inside `restore_module_state()` (`tests/_module_helpers.py`).

The seven built-in sections (`ai`, `compliance`, `risk_register`, `reports`, `agents`, `cmdb`, `knowledge`) are not packages: they are declared in `BUILTIN_MODULES` (`modules.py:113-144`) and gated where their routers are included (`api/v1/__init__.py:31-46`).

## 12. Adding a function

- Business logic goes in `services/<area>.py` or `features/<key>/service.py`, takes a `Session` and an `org_id`, and raises a domain error (`LookupError`, `ValueError`, a module-specific exception); the router maps it to an HTTP status (`features/bizservices/api.py:44-48`).
- `engines/` stays pure: no database, no I/O ([DEVELOPMENT.md](../DEVELOPMENT.md) "Layout").
- A function another module calls while optional: import it inside the function and check `modules.is_enabled(...)` first (pattern in `features/attack_paths/builder.py:112-114`).
- A public helper with no caller is reported by the generated dead-code list; give it a caller or a test.

## 13. Creating an endpoint

```python
# features/<key>/api.py, or a core api/v1/<name>.py included in api/v1/__init__.py
from typing import Annotated
import uuid
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from ...security.deps import Principal, TenantSession, audit_actor, require
from ...services import audit

router = APIRouter(prefix="/business-services", tags=["Business services"])
Read = Annotated[Principal, Depends(require("bizservice:read"))]
Write = Annotated[Principal, Depends(require("bizservice:write"))]

class Rename(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)

@router.patch("/{service_id}/name")
def rename(service_id: uuid.UUID, payload: Rename, request: Request,
           session: TenantSession, principal: Write) -> dict:
    row = svc.get_service(session, principal.organization_id, service_id)  # LookupError -> 404 below
    ...
    audit.record(session, action="bizservice.rename", object_type="business_service",
                 object_id=row.id, **audit_actor(request, principal))
    session.commit()
    return {"id": str(row.id), "name": row.name}
```

Illustrative: the imports, `Read`/`Write` aliases, `audit.record(..., **audit_actor(...))` and the `LookupError`→404 mapping are copied from `features/bizservices/api.py:14-48`; the route itself does not exist.

- `require` validates the permission strings at import and checks them per request; `get_principal` binds the tenant. `TenantSession` is a session guaranteed bound to the caller's tenant. Still compare `row.organization_id` with the principal's when loading by id (`features/bizservices/api.py:49-53`): RLS is the boundary, the explicit check gives a clean 404.
- Request bodies are pydantic models with bounds; the 6 handlers that took a bare `dict` got typed models in 0.93.0 ([audit AUD-11](audit.md#3-findings)); do not add a new one.
- A write sent with `Prefer: respond-async` runs as a background job (`BackgroundJobMiddleware`, `main.py:90-96`); nothing to add per route.
- Tests: a `TestClient` test with `admin_a` and a cross-tenant `admin_b` probe; add collection paths to `LIST_ENDPOINTS` and writes to `WRITE_PROBES`.

```mermaid
sequenceDiagram
  participant C as Client
  participant M as Middleware (CORS, RequestContext, RateLimit, BackgroundJob)
  participant D as Depends(require) / get_principal
  participant H as Handler (TenantSession)
  participant P as PostgreSQL (RLS)
  C->>M: request + Bearer / X-API-Key
  M->>D: route matched
  D->>P: resolve credential, set_config('veyrs.current_org')
  D-->>H: Principal (permission checked)
  H->>P: queries filtered by policy
  H-->>C: JSON, X-Correlation-ID
```

## 14. Plugins, extensions and external integrations

| Extension point | Contract | Where |
|---|---|---|
| Connectors (ITSM, CMDB, directory, secret backend, AI provider) | follow [Extending VEYRS](../integrations/extending.md); store credentials through `secret_storage` | `services/` per connector |
| Scanner parser | pure `bytes -> Iterator[ScanRecord]`, no database or network, malformed input raises `ParserError` (`parsers_modern.py:29-31`); register in `PARSERS` (`parsers.py:571`), `MODERN_PARSERS` (`parsers_modern.py:967`) or `APPSEC_PARSERS` (`parsers_appsec.py:516`); add a format marker for detection | `services/importers/` |
| Deduplication rule | an entry in `SCANNER_REGISTRY` (`services/dedupe.py:155`) with one of four algorithms and the fields the tool fills reliably; an unregistered scanner silently gets `legacy` (`config_for`); `tests/test_appsec_parsers.py:313-318` asserts the pre-existing scanners kept their identity and the application-security scanners are registered | `services/dedupe.py` |
| Event pipeline hooks | `@post_store`, `@enricher`, `register_indicator_matcher`, `register_lookup` | `features/events/hooks.py:1-25` |
| Workflow actions, compliance signals, reports | registries `ACTIONS`, `AUTOMATED_SIGNALS`, `REPORTS` | [DEVELOPMENT.md](../DEVELOPMENT.md) "Adding things" |
| Scan agent tools | the server never sends a command line; argv is built by the agent's builder | `integrations/veyrs-agent/veyrs_agent.py` header |

> [!IMPORTANT]
> Parsers and rules are written from each tool's published output schema. No code is copied from GPL or BSD projects (DefectDojo, Faraday or others): `parsers_modern.py:22-28` records the reason (GPL-3.0 would force VEYRS to become GPL). Changing an existing scanner's registry entry re-keys its findings and duplicates the estate (`services/dedupe.py:19-23`); add new scanner names instead. No tool moves a scanner from one algorithm to another: `veyrs dedupe rehash` performs only the key-revision migration described in the same docstring.

## 15. Error handling conventions

| Situation | Response | Evidence |
|---|---|---|
| Request validation | 422 `{"error":"validation_error","detail":[{loc,msg,type}],"correlation_id"}`; submitted values never echoed | `main.py:164-178` |
| Stored credential unreadable (`SecretError`) | 503 `secret_storage_unavailable`, generic detail | `main.py:180-194` |
| Unique violation (SQLSTATE 23505) | 409 `conflict`; other integrity errors 500 | `main.py:196-215` |
| Other `SQLAlchemyError` | 500 `internal_error` + `correlation_id`, logged with traceback | `main.py:217-224` |
| Any unhandled exception | 500 envelope with security headers, logged by `veyrs.request` | `observability.py:238-259` |
| Domain error in a service | `HTTPException(404/409/422, "...")`, `raise ... from None` | `features/bizservices/api.py:44-55`, `features/cases/api.py:213-219` |
| Disabled module | 404 `module_disabled` (not 403) | `modules.py:270-289` |
| External dependency down | degrade, label the data degraded, do not 500 | [CONTRIBUTING.md](../CONTRIBUTING.md) checklist |

Best-effort `except Exception: pass` exists in 26 places; each needs a comment saying why (findings).

## 16. Code conventions

- **English** for code, identifiers, comments and source strings; translations live only in catalogs keyed by the English text (`backend/veyrs/i18n.py:1-20`).
- **Version in two places**: `version` in `pyproject.toml:3` and `Settings.version` in `backend/veyrs/config.py:29` (both still `0.92.2` in this tree: the release commit bumps them to 0.93.0); `tests/test_phase24_dependencies.py:197` fails when they differ; `/healthz` reports the second. Add the `docs/CHANGELOG.md` entry.
- **Comments say why**, tests are named after the guarantee, every guardrail has a test that proves it bites ([CONTRIBUTING.md](../CONTRIBUTING.md)).
- **Permissions** only from `security/permissions.py`; every route has `Depends(require(...))`.
- **Tenant scope** comes from the principal, never from input.
- **No new dependency** without a pin in `pyproject.toml` and a regenerated lock.

## 17. Console development

- `frontend/console/` is static: `index.html`, `app.js` (15,958 lines), `console.css`, `theme-boot.js`, `fonts/`, `modules/`, `i18n/`. No build step.
- **Cache-busting**: `index.html` loads `/console.css?v=61`, `/app.js?v=128`, `/theme-boot.js?v=3` (`index.html:16-20,183`; the release commit bumps them, not the change commits). Bump the number of every file you change in the same commit, or browsers keep the old copy. Module assets and catalogs carry `?v=<settings.version>` automatically (`app.js:15411`, `:15516`).
- Core screens: an entry in `NAV` and a view in `app.js`; module screens: `VEYRS.registerModule` (section 11).
- Publish to a docroot: `scripts/publish-console.sh <docroot>` (replaces `modules/` and `i18n/` whole, verifies byte equality, no nginx reload needed).
- Guards are source-text checks (`tests/test_console_*.py`); verify rendering in a real browser.

## 18. Documentation development

| Task | Command |
|---|---|
| Build the Docs Center (includes this developer reference) | `VEYRS_DOCS_COMMIT=<sha> python3 site/build.py --out /tmp/veyrs-portal [--base /docs-center]`; every absolute URL a page emits starts with `--base` (default `/docs-center`, the prefix the product-site vhost serves it under; `--base ''` for a site root, `site/build.py:15-21`, `:1142-1145`) |
| Check every internal link and anchor | `python3 scripts/check-docs-links.py /tmp/veyrs-portal` |
| Check `path:line` citations | `python3 scripts/check-docs-refs.py --baseline tests/docs_refs_baseline.txt` |
| Pre-render Mermaid outside `docs/dev/` | `python3 scripts/render-diagrams.py` (needs Node + `mmdc`); `--check` for the test |
| Developer-reference facts (routes, schema, test run) | `scripts/devref-collect.py` on an app node; see [maintenance](maintenance.md) |

Articles carry YAML front matter (`title`, `purpose`, `scope`, `version`, `verified`, `status`, `sources`, `related`). Diagrams in `docs/dev/` render in the browser: `blocks` skips them for SVG pre-rendering (`scripts/render-diagrams.py:53-54`) and the builder sets its `live` flag (`site/build.py:299`); a `click Node "dev-f-....html#fn-..."` line makes a node open the code page.

## 19. Troubleshooting

| Symptom | Cause | Fix | Evidence |
|---|---|---|---|
| `RuntimeError: no test database configured` before any test | bare `pytest`, no `.env` loaded | `./scripts/test.sh` | `tests/conftest.py:47-52` |
| `refusing to run tests against database 'veyrs'` | test URL does not end in `_test` | set `VEYRS_TEST_DATABASE_URL` in `.env.test` | `tests/conftest.py:53-59` |
| `refusing to run tests against Redis database '0'` / `VEYRS_REDIS_URL differs` | production Redis reachable from the run | `VEYRS_TEST_REDIS_URL` with index ≠ 0; use the script | `tests/conftest.py:76-87` |
| A query returns 0 rows in a script, job or new session | RLS bound to no tenant: the strict policy matches nothing | `set_tenant(session, org_id)` on every new `SessionLocal()` (the `after_begin` hook re-applies it after commits) | `db.py:66-93`, `cli.py:90-92` |
| Tenants see each other's rows locally; isolation tests pass anyway | role is superuser or `BYPASSRLS` | recreate the role `NOSUPERUSER NOBYPASSRLS`; production refuses to start | `main.py:55-63` |
| `ValueError: unknown permission '...'` at import | typo, or resource missing from `RESOURCES` | add it to `security/permissions.py` | `require`, `backend/veyrs/security/deps.py:280-290` |
| `UndefinedColumn` at request time after a model change | schema not reconciled | `python -m veyrs init-db` (or `sync-schema` for columns only) | `cli.py:101-108` |
| `sync-schema` prints DDL instead of adding a column | `NOT NULL` without default on a non-empty table | add a default, or a hand-written schema step | `cli.py:121-123` |
| `schema step <id> failed` | a non-idempotent statement | make it `IF NOT EXISTS` / `DO $$` checked | `schema_steps/__init__.py:37-46` |
| Module endpoint returns `404 module_disabled` | module switched off | `python -m veyrs modules set <key> on` | `modules.py:284-289`, `services/jobs.py:280` |
| `duplicate module key` / `depends on unknown module` at import | two packages share a key, or a typo in `depends` | fix the `ModuleSpec` | `modules.py:166-173` |
| `unsafe production configuration: ...` | `VEYRS_ENVIRONMENT=production` with dev values | set the listed values or use `development` | `assert_production_safe`, `backend/veyrs/config.py:321-344` |
| Random 401s, sessions lost on restart | empty `VEYRS_SECRET_KEY`: one random key per worker | set a 32+ character key | `config.py:254-261` |
| `/metrics` or `/docs` returns 404 | production without `VEYRS_METRICS_TOKEN` / `VEYRS_EXPOSE_OPENAPI` | set them, or use development | `main.py:74-85`, `:150-162` |
| Console change invisible after deploy | unchanged `?v=` cache-buster | bump it in `index.html` | `index.html:20,183` |
| Test fails with a `DeprecationWarning` | `filterwarnings = error::DeprecationWarning:veyrs.*` | fix the deprecated call | `pytest.ini:10` |
| `ModuleNotFoundError: No module named 'pydantic'` from `python -m veyrs` | system Python instead of the venv | `venv/bin/python` | observed in the analysis workspace |
| Doc guard fails after adding a setting or command | manual not updated | document it in `docs/SYSTEM_MANUAL.md`; regenerate references | `tests/test_docs_are_current.py:72-144` |
| Strings come back as `bytes` | database not UTF8 (`SQL_ASCII`) | recreate with `-E UTF8 -T template0` | [DEVELOPMENT.md](../DEVELOPMENT.md) trap 7 |
