---
title: Development
purpose: Get a new engineer from a clean checkout to running tests and making a safe change to VEYRS.
scope: Local setup, repository layout, conventions, how to add the common extension points, schema changes and the traps already hit; deployment, operations and integration internals are in their own documents.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [scripts/test.sh, scripts/ci.sh, backend/veyrs/modules.py, backend/veyrs/api/v1/__init__.py, backend/veyrs/models/base.py, backend/veyrs/cli.py, backend/veyrs/config.py, backend/veyrs/security/permissions.py, backend/veyrs/services/reporting.py, backend/veyrs/services/workflow.py, backend/veyrs/services/compliance.py, backend/veyrs/services/importers/parsers.py, backend/veyrs/services/diagnostics.py, backend/veyrs/models/ai.py, backend/veyrs/security/deps.py, frontend/console/app.js, pyproject.toml]
related: [TESTING_GUIDE.md, CONTRIBUTING.md, DATABASE.md, ARCHITECTURE.md, integrations/extending.md, testing/strategy.md]
---

# Development

## Setup

```bash
git clone https://github.com/visionebc/veyrs.git && cd veyrs
# Python >= 3.11 (pyproject.toml requires-python)
python3 -m venv venv && venv/bin/pip install -r requirements.txt
cp .env.example .env
# needs a real PostgreSQL 15+: the schema depends on JSONB, UUID and Row Level
# Security, so an in-memory stand-in would test something VEYRS does not deploy
createdb -E UTF8 -T template0 veyrs && createdb -E UTF8 -T template0 veyrs_test
PYTHONPATH=backend venv/bin/python -m veyrs.cli init-db
```

### A PostgreSQL you do not have to install

The container stack will give you one, and the rest of the platform with it:

```bash
docker/veyrs-docker.sh init && docker/veyrs-docker.sh up
```

For editing code you still want the venv above — the stack builds an image
rather than mounting the source, so a change needs a rebuild. What it is good
for is a **correctly configured database**: the cluster is UTF8, the schema and
its RLS policies are applied by `init`, and the application role is created
`NOSUPERUSER NOBYPASSRLS`, which is the only way row-level security behaves in
development as it will in production. A local `createdb` run as your own
superuser account will happily let every tenant read every other tenant's rows
and you will not find out until an integration test on someone else's machine
disagrees with yours.

The container stack's tests are `tests/test_container_stack.py` (static, no
Docker daemon required, runs in the ordinary suite) and
`scripts/test-docker-stack.sh` (assertions against a running stack).

## Running the tests

```bash
./scripts/test.sh tests/test_phase6_ai.py  # one file
./scripts/test.sh -k cvss                  # by name
./scripts/test.sh                          # the full suite, on request only
```

**Always use `scripts/test.sh`, never bare `pytest`.** It loads `.env` and the
gitignored `.env.test` (test-only `VEYRS_TEST_DATABASE_URL` and
`VEYRS_TEST_REDIS_URL` since 0.41.0), derives `VEYRS_TEST_DATABASE_URL` from
`VEYRS_DATABASE_URL` when unset (the trailing `/veyrs` becomes `/veyrs_test`),
points the app at a test Redis (database 15 by default) and raises the rate limits. Bare `pytest` with neither
variable exported aborts in `tests/conftest.py` before any test runs, and so
does any database name that does not end in `_test`.

**Targeted by default.** Run the test files for the code you changed. Run the
full suite only when someone explicitly asks for it. [Testing guide](TESTING_GUIDE.md)
has the details, and the [test strategy](testing/strategy.md) explains how the suite is built
(244 modules, 3,134 test functions at 0.91.0) and which tests are environment-dependent
([known issues](testing/known-issues.md)).

The last full run, on 2026-12-19 (0.90.1), executed 8,280 cases, including the 4,379-vector CVSS corpus, in 1,599 s with line and branch coverage switched on ([Developer documentation: testing](dev/testing.md)). `scripts/ci.sh` runs the release-gate subset (docs references and links, ten guard files, the export check).
Two pytest processes competing for the same database make a run far slower and
both results worthless: run one at a time.

## Layout

```
backend/veyrs/
  api/v1/       HTTP surface: routers, schemas, authorization decorators
  services/     business logic, one module per bounded context
  engines/      pure functions - CVSS, risk. No database, no I/O.
  features/     optional modules, one package each (grc, xdr, detection, ...), MODULE = ModuleSpec(...)
  modules.py    the module registry and switch (installation_settings['modules'])
  schema_steps/ versioned idempotent DDL steps applied by init-db (0.41.0)
  models/       SQLAlchemy declarative
  security/     auth, permissions, deps, secrets, rate limiting
  intel/        feed clients - NVD, EPSS, CISA KEV
  data/         static reference data (compliance catalogues)
frontend/console/ the static console: index.html, app.js, console.css, theme-boot.js, modules/*.js (one per optional module), i18n/, fonts/
tests/          test_phaseN_*.py, test_mod_*.py, test_<topic>_<release>.py, fixtures/ (CVSS corpora, module fixtures)
docs/           this documentation; rendered by site/build.py
infrastructure/ systemd units, nginx vhost, backup timers
scripts/        test.sh, backup.sh, restore.sh, release and maintenance tools
```

`scripts/README.md` lists every script with one line each.

Import direction is the architecture: `engines/` never imports `services/`;
`services/` never imports `api/`. That is what lets the CVSS engine be validated
with no database in the loop.

## Conventions

**Comments explain why, never what.** `# increment counter` is noise. `# anthropic
BEFORE openai: sk-ant-... also satisfies the generic sk- rule, and the audit
record must name the precise vendor` is the comment that saves the next person
an hour.

**Tests assert behaviour, not implementation.** A test named
`test_absent_findings_are_stale_candidates_not_closures` states a product
guarantee. `test_import_works` states nothing.

**Every guardrail gets a test that proves it bites.** A rate limiter with no
429 test is a rate limiter you hope works.

**Degrade, do not fail.** External dependency unavailable? Return computed data
and label it degraded. This applies to AI providers, Redis, the intelligence
feeds and the semantic-search backend (an interface only today; a vector store
such as Qdrant is Planned, `services/search.py`).

## Adding things

**A route.** Add to the relevant `api/v1/*.py` with
`Depends(require("resource:action"))`. Unknown permission strings raise
`ValueError` when the route module is imported (`backend/veyrs/security/deps.py:274`). Add the path to `LIST_ENDPOINTS` in `tests/test_phase10_hardening.py` if it
is a collection - ten endpoints once shipped broken because nothing called them
over HTTP.

**A permission.** Add the resource to `security/permissions.RESOURCES`.
`validate_builtins()` runs at import and fails the build if a built-in role
references something that does not exist.

**An AI capability.** Add to `models/ai.AiCapability` and map it in
`CAPABILITY_PERMISSION`. The gateway refuses unknown capabilities with a
`ValueError` - a programming error, not a runtime 500.

**A workflow action.** Add to the `ACTIONS` registry in `services/workflow.py`.
There is no dynamic dispatch, deliberately.

**A compliance signal.** Add a function to `AUTOMATED_SIGNALS` in
`services/compliance.py` returning `{measure, value, total, ratio, detail}`. A
test asserts every control's `automation_signal` names a real entry.

**A report.** One `ReportSpec` in `services/reporting.REPORTS`: slug,
permission, builder, tabulator. It inherits authorization, every export
format in `services/reporting.FORMATS` (json, csv, xlsx, pdf, docx) and the
provenance header.

**A scanner format.** One function in `services/importers/parsers.py` plus a
`PARSERS` entry.

### Adding a module, feature, component or integration

Check the existing extension point before inventing one.

| You are adding | Touch | Then |
|---|---|---|
| A feature with HTTP endpoints | a new `api/v1/<name>.py` with `router = APIRouter(...)`, logic in `services/<name>.py`; import the router and call `api_router.include_router(...)` in `api/v1/__init__.py` (order matters when paths overlap: `attribution` is included before `findings` for `/findings/changes`) | give every route `Depends(require(...))`; add collection paths to `LIST_ENDPOINTS` and write probes to `WRITE_PROBES`; add a `test_phaseN_<topic>.py` |
| A table | a class in `models/<area>.py`, with `TenantMixin` for tenant-owned data, exported from `models/__init__.py` (importing the package registers it on `Base.metadata`) | run `init-db`; regenerate `docs/DATABASE_SCHEMA.md` with `python3 scripts/gen-schema-doc.py`; see "Database changes" below |
| A setting | a field on `Settings` in `config.py`; the variable is `VEYRS_` plus the upper-cased field name, and `.env` is read as well | document it in `docs/SYSTEM_MANUAL.md`, or `tests/test_docs_are_current.py` fails; add it to `.env.example` (and `docker/env.example` for containers) |
| A CLI command | `sub.add_parser(...)` in `cli.py::main` plus a dispatch branch | mention the command in the manuals, or the same guard fails |
| An optional module | a package `backend/veyrs/features/<key>/` whose `__init__.py` exports `MODULE = ModuleSpec(...)` (router, models, jobs and units as dotted strings; discovered, never listed by hand) and a console script `frontend/console/modules/<key>.js` calling `VEYRS.registerModule` | off = API 404 `module_disabled`, no jobs, units stopped by `veyrs modules sync-units`; add a `tests/test_mod_<key>*.py` ([modules](functional/modules.md)) |
| A periodic job of a module | a `JobSpec(name, func, interval_seconds)` in that module's `ModuleSpec` | run by `veyrs jobs run-due` (`veyrs-jobs.timer`, primary node) under a per-job advisory lock; no new unit needed |
| A scheduled job of the core | a `.service`/`.timer` pair under `infrastructure/systemd/` plus the installer wiring | `test_every_shipped_unit_can_actually_start` checks every `ExecStart` exists; `tests/test_installer_timers.py` checks the installer; `tests/test_diagnostics.py` fails until the unit has a Diagnostics rule (`UNIT_RULES`) |
| A console screen | an entry in `NAV` and its view function in `frontend/console/app.js`, styles in `console.css` | the console guards (`test_console_*`, `test_phase31_console_wiring.py`) check that every class, icon and menu entry exists; verify in a real browser ([Testing guide](TESTING_GUIDE.md)) |
| An external integration (ITSM, scanner connector, directory, secret backend, AI provider) | follow [Extending VEYRS](integrations/extending.md), which owns the contracts and registration points | store credentials through `secret_storage` so the new column passes `test_every_encrypted_column_is_registered` |
| A separate process or component | add the unit or container, and describe the component and why it is separate in `ARCHITECTURE.md` | a guard fails if a document presents an absent component (for example a task queue) as real (`tests/test_docs_are_current.py`) |

## Database changes

There is no Alembic and no migration files. Change the model, then:

```bash
PYTHONPATH=backend venv/bin/python -m veyrs.cli init-db
```

`init-db` creates missing tables, runs the column reconciler (`sync-schema`:
adds columns, single-column indexes and foreign keys, widens a `VARCHAR`),
applies the RLS policies and seeds roles and catalogues. It is idempotent. It
never drops, renames, narrows or retypes anything: a destructive change is
hand-written SQL. [Database](DATABASE.md) §5 has the details.

Constraint names come from `models/base.NAMING`, so generated DDL is stable.
New tenant-owned tables must carry `TenantMixin`; `init-db` then applies
RLS automatically. New global tables must be added to `GLOBAL_TABLES` in
`models/base.py` **and** to `RLS_TABLES_SKIP` in `cli.py`.

## Traps this codebase has already hit

Each of these cost real debugging time and is now guarded by a test:

1. **CVSS v4 rounding.** Python rounds half-to-even; FIRST specifies half-up.
   43 of 1,058 official vectors were wrong by exactly 0.1. Use `Decimal`.
2. **`IN (uuid, NULL)` never matches NULL rows in SQL.** Built-in roles have
   `organization_id IS NULL` and were invisible, so every login produced zero
   permissions.
3. **RLS context is transaction-local.** `set_config(..., true)` is lost after
   `commit()`, and an unbound policy matches *nothing* - queries return zero rows
   in silence. Fixed with `Session.info` + an `after_begin` hook.
4. **Middleware runs before routing.** `request.state.principal` is always empty
   in middleware, so the rate limiter keyed on it silently degraded every
   authenticated caller to one shared per-IP bucket.
5. **SQLAlchemy `default=` fires at INSERT, not construction.** A transient row
   returns `None` for every defaulted column, so a guard comparing against it
   raised `TypeError` instead of enforcing a limit.
6. **`Page(page=, size=)` when the schema declares `limit`/`offset`.** The extras
   were dropped and the response failed validation - on ten endpoints, every
   call, and no test noticed because none called them over HTTP.
7. **SQL_ASCII clusters return `bytes`.** Create databases with
   `ENCODING 'UTF8' TEMPLATE template0`.

## Phase workflow

Each phase was: explain objective -> architecture -> data model -> security ->
API -> tests -> implement -> run tests -> review -> document. Tests are written
alongside the code, not after. A change runs the test files around it; the
**full** suite runs when someone explicitly asks for it (see
[Testing guide](TESTING_GUIDE.md)).
