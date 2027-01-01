---
title: Application execution flow
purpose: Follow what runs, in which order, from process start to shutdown, and through one authenticated request, so you know where to hook a change and which checks a request has already passed.
scope: API startup, schema creation (init-db, sync-schema, schema steps), the request pipeline (middleware, routing, dependencies, handler, services, database with RLS), authentication and authorization points, background execution (in-process jobs, timers, workers, agent) and shutdown. Data semantics are in data-flow; the security assessment is in security.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/main.py, backend/veyrs/config.py, backend/veyrs/db.py, backend/veyrs/modules.py, backend/veyrs/models/__init__.py, backend/veyrs/observability.py, backend/veyrs/security/ratelimit.py, backend/veyrs/security/deps.py, backend/veyrs/security/scope.py, backend/veyrs/security/tenant_guard.py, backend/veyrs/services/background_jobs.py, backend/veyrs/api/v1/__init__.py, backend/veyrs/api/v1/tickets.py, backend/veyrs/services/ticketing.py, backend/veyrs/services/audit.py, backend/veyrs/services/workflow.py, backend/veyrs/cli.py, backend/veyrs/schema_steps/__init__.py, backend/veyrs/services/jobs.py, backend/veyrs/services/tick.py, backend/veyrs/features/events/worker.py, infrastructure/systemd/veyrs-api.service, scripts/sync-intel.sh, site/devref/data/routes.json, integrations/veyrs-agent/veyrs_agent.py, integrations/systemd/veyrs-intel-sync.service]
related: [dev/architecture.md, dev/data-flow.md, dev/security.md, architecture/sequences.md, security/authorization.md, functional/modules.md]
---

# Application execution flow

> Analysed at commit `61ba3b8` (VEYRS 0.92.2, 2026-12-20), the base of release 0.93.0; the release's own changes on top of it were checked in the 0.93.0 tree: every citation into a file they touch was re-read and re-numbered. First written at `07c93fe` (0.90.1). Read from the code; the middleware order and the per-route dependency trees are taken from the live route table in `site/devref/data/routes.json`. Nothing was executed.

## 1. API process startup

systemd runs `uvicorn veyrs.main:app --workers 4` (unit); each worker process imports `veyrs.main` and goes through the steps below independently.

| # | Step | Where | Effect |
|---|---|---|---|
| 1 | Settings | `get_settings` → `settings` at import (config.py:361) | `VEYRS_*` environment variables and `.env`, validated by pydantic-settings (`Settings`) |
| 2 | Engine and session factory | db.py:26, db.py:35 | `create_engine(pool_pre_ping, pool_size=8, max_overflow=12)`; no connection yet. Session hooks registered: `_harden_connection`, `_rebind_tenant`, `_note_asset_owner_change`, `_reassign_findings_of_changed_assets` |
| 3 | Logging | `setup_logging` (main.py:36) | JSON log lines |
| 4 | Router import | `from .api.v1 import api_router` (main.py:22) | imports every core router; `security/deps.py` runs `tenant_guard.install()` at import (deps.py:35); `modules.registry` discovers the feature packages and their routers are mounted behind `module_guard` (`api/v1/__init__.py:82`) |
| 5 | Module hooks | `load_hooks`, first line of `create_app` | each module's `hooks` paths imported once per process |
| 6 | Production guard | `Settings.assert_production_safe` | refuses debug, an unset (per-process random) secret key, the bootstrap DB password, a non-https `public_base_url`, an unset encryption key, vault misconfiguration |
| 7 | App object | main.py:78 | `/docs`, `/redoc`, OpenAPI only outside production unless `VEYRS_EXPOSE_OPENAPI` |
| 8 | Middleware | main.py:97-110 | see section 3 |
| 9 | Routes and handlers | main.py:112-237 | `/api/v1` router, `healthz`, `readyz` (DB `SELECT 1` + Redis `PING`), `metrics`; exception handlers for validation (422), `SecretError` (503), `IntegrityError` (409 on SQLSTATE 23505, else 500), `SQLAlchemyError` (500) |
| 10 | Lifespan start | `lifespan` | records `started_at`; in production opens the first connection and aborts if the role is superuser or `BYPASSRLS` (`rls_bypass_problem`) |

Redis is not contacted at startup; the rate limiter, MFA delivery and `readyz` connect on first use (ratelimit `_redis`). Feature models are imported by `models/__init__.py:153` so `Base.metadata` always holds every table.

## 2. Schema creation: init-db, sync-schema, schema steps

There is no Alembic. `python -m veyrs init-db` runs `init_db`: `create_all` (missing tables) → `sync_columns` (also the whole of `veyrs sync-schema`) → RLS enable/force/policy per eligible table → `schema_steps.apply_all` (core steps, then `modules.feature_schema_steps`; the first failure stops init-db) → `seed_roles`, `seed_compliance`. What each step may and may not change, and the policy classes: [Database architecture](database.md#schema-management-no-alembic).

## 3. Request pipeline

Middleware, outermost first (live table: `CORSMiddleware`, `RequestContextMiddleware`, `RateLimitMiddleware`, `BackgroundJobMiddleware`; endpoint inventory, gates):

| Layer | Code | Does |
|---|---|---|
| CORS | Starlette `CORSMiddleware` (main.py:101) | origins from `VEYRS_CORS_ORIGINS`; exposes `Preference-Applied`, `Location` |
| Request context | `RequestContextMiddleware.dispatch` | sanitises or creates `X-Correlation-ID`, times the request, counts `veyrs_requests_total` by route template, sets security headers, turns an unhandled exception into a 500 envelope with the correlation id |
| Rate limit | `RateLimitMiddleware.dispatch` | per-IP budget on auth paths (`VEYRS_AUTH_RATE_LIMIT_PER_MINUTE`, 10), per-credential budget elsewhere (240); 429 with `Retry-After`; Redis-backed via `check` |
| Background jobs | `BackgroundJobMiddleware.__call__` | a POST/PUT/PATCH/DELETE under `/api/v1` with `Prefer: respond-async`, a valid unscoped bearer JWT (`_claims`; since 0.93.0 also the `get_principal` checks of `_principal_ok`: user active, token version current, organization active) and a body ≤ 64 MiB is recorded in `background_jobs`, answered 202, and replayed in the same process by `_run`; `/auth/*`, `/background-jobs` and the routes in `SECRET_ROUTES` (answers with a secret shown once) never become jobs |

Then FastAPI routing and the route's dependency tree. For an ordinary tenant route the tree is (from `routes.json`, e.g. `create_ticket`):

| Dependency | Code | Authentication / authorization point |
|---|---|---|
| `module_guard(<key>)` (feature and gated routers) | `module_guard` | 404 `module_disabled` when the module is off, before authentication matters |
| `get_session` | `get_session` | one session per request, always closed |
| `HTTPBearer` + `X-API-Key` header | `get_principal` | **authentication**: API key (`_principal_from_api_key`) or JWT (`_principal_from_jwt`: signature, user active, `token_version`, tenant match with no superuser exception since 0.93.0, organization active); an API key is refused when its creator is inactive or gone and holds at most the creator's current permissions (0.93.0); permissions re-read from roles (`effective_permissions`); `set_tenant`; restricted tokens confined to enrolment or password-change routes; team-scope route policy (`enforce_route_policy`) |
| `require("ticket:write")` | `require` → `Principal.require` | **authorization**: 403 `missing permission`; unknown permission strings fail at import |
| `tenant_session` | `tenant_session` | re-binds the tenant on the request session (`TenantSession`) |

Inside the handler, object-level checks remain the handler's job (e.g. `finding_visible` in `create_ticket`). Every query runs with `veyrs.current_org` set; `_rebind_tenant` re-applies it after each `commit()`, which is what lets `create_ticket` commit and then fire workflows in the same session.

### 3.1 Sequence: authenticated write from the console (`POST /api/v1/tickets`)

```mermaid
sequenceDiagram
  autonumber
  participant B as Console (browser)
  participant N as nginx
  participant MW as Middleware (CORS, context, rate limit)
  participant BJ as BackgroundJobMiddleware
  participant R as Router + dependencies
  participant H as create_ticket handler
  participant S as services (ticketing, audit, workflow)
  participant DB as PostgreSQL (RLS)
  B->>N: POST /api/v1/tickets, Bearer JWT, Prefer: respond-async
  N->>MW: proxy to 127.0.0.1:8000
  MW->>MW: correlation id, rate-limit check (Redis)
  MW->>BJ: request
  BJ->>DB: INSERT background_jobs (queued)
  BJ-->>B: 202 {job_id}, Location: /api/v1/background-jobs/{id}
  BJ->>R: replay same request in-process (task)
  R->>DB: get_principal: load user, org, roles
  R->>DB: set_config('veyrs.current_org', org, true)
  R->>R: require("ticket:write"), tenant_session
  R->>H: payload, session, principal
  H->>S: ticketing_mode.require_internal
  H->>S: ticketing.create_ticket(...)
  S->>DB: INSERT tickets (policy WITH CHECK org)
  H->>S: audit.record("ticket.create")
  H->>DB: COMMIT
  Note over DB: after_begin re-binds the tenant
  H->>S: workflow.trigger("ticket.created")
  H->>DB: COMMIT
  H-->>BJ: 201 TicketOut
  BJ->>DB: UPDATE background_jobs (succeeded, result_body)
  B->>N: GET /api/v1/background-jobs/{id}/result
  N-->>B: original 201 response replayed
```

Without `Prefer: respond-async` (API keys, scripts, the agent) steps 5-7 do not happen and the 201 is returned directly. **Verified**: `create_ticket` handler, service, `audit.record`, `workflow.trigger`.

### 3.2 Diagram C: call graph of the critical path

Every node opens its function. The path is the same for every tenant route; the right-hand part is the scanner-import write, the busiest write path (`run_import` has 42 callers).

```mermaid
flowchart LR
  A["create_app"] --> MW1["RequestContextMiddleware.dispatch"]
  MW1 --> MW2["RateLimitMiddleware.dispatch"]
  MW2 --> RL["ratelimit.check"]
  MW2 --> MW3["BackgroundJobMiddleware.__call__"]
  MW3 --> GP["get_principal"]
  GP --> JWT["_principal_from_jwt"]
  GP --> KEY["_principal_from_api_key"]
  JWT --> EP["effective_permissions"]
  GP --> ST["db.set_tenant"]
  GP --> RP["scope.enforce_route_policy"]
  GP --> RQ["require._dependency"]
  RQ --> TS["tenant_session"]
  TS --> CI["create_import"]
  CI --> RC["read_capped"]
  CI --> RI["importers.run_import"]
  RI --> DF["detect_format / get_parser"]
  RI --> IN["base.ingest"]
  IN --> EF["correlation.ensure_finding"]
  IN --> PF["correlation.process_finding"]
  PF --> SF["risk.score_finding"]
  SF --> EV["engines.risk.evaluate"]
  PF --> AS["apply_sla"]
  PF --> AT["autoticket.consider"]
  IN --> RT["engagements.reconcile_test"]
  CI --> AR["audit.record"]
  click A "dev-f-backend-veyrs-main-py.html#fn-create_app"
  click MW1 "dev-f-backend-veyrs-observability-py.html#fn-RequestContextMiddleware.dispatch"
  click MW2 "dev-f-backend-veyrs-security-ratelimit-py.html#fn-RateLimitMiddleware.dispatch"
  click RL "dev-f-backend-veyrs-security-ratelimit-py.html#fn-check"
  click MW3 "dev-f-backend-veyrs-services-background-jobs-py.html#fn-BackgroundJobMiddleware.__call__"
  click GP "dev-f-backend-veyrs-security-deps-py.html#fn-get_principal"
  click JWT "dev-f-backend-veyrs-security-deps-py.html#fn-_principal_from_jwt"
  click KEY "dev-f-backend-veyrs-security-deps-py.html#fn-_principal_from_api_key"
  click EP "dev-f-backend-veyrs-security-deps-py.html#fn-effective_permissions"
  click ST "dev-f-backend-veyrs-db-py.html#fn-set_tenant"
  click RP "dev-f-backend-veyrs-security-scope-py.html#fn-enforce_route_policy"
  click RQ "dev-f-backend-veyrs-security-deps-py.html#fn-require"
  click TS "dev-f-backend-veyrs-security-deps-py.html#fn-tenant_session"
  click CI "dev-f-backend-veyrs-api-v1-integrations-py.html#fn-create_import"
  click RC "dev-f-backend-veyrs-api-v1-uploads-py.html#fn-read_capped"
  click RI "dev-f-backend-veyrs-services-importers-init-py.html#fn-run_import"
  click DF "dev-f-backend-veyrs-services-importers-parsers-py.html#fn-detect_format"
  click IN "dev-f-backend-veyrs-services-importers-base-py.html#fn-ingest"
  click EF "dev-f-backend-veyrs-services-correlation-py.html#fn-ensure_finding"
  click PF "dev-f-backend-veyrs-services-correlation-py.html#fn-process_finding"
  click SF "dev-f-backend-veyrs-services-risk-py.html#fn-score_finding"
  click EV "dev-f-backend-veyrs-engines-risk-py.html#fn-evaluate"
  click AS "dev-f-backend-veyrs-services-sla-py.html#fn-apply_sla"
  click AT "dev-f-backend-veyrs-services-autoticket-py.html#fn-consider"
  click RT "dev-f-backend-veyrs-services-engagements-py.html#fn-reconcile_test"
  click AR "dev-f-backend-veyrs-services-audit-py.html#fn-record"
```

## 4. Background execution

| Mechanism | Trigger | Entry point | Concurrency control | Failure behaviour |
|---|---|---|---|---|
| In-process background job | `Prefer: respond-async` on a console write | `BackgroundJobMiddleware._run` | heartbeat every 3 s; cooperative cancel at `checkpoint` | request session rolled back; a dead process leaves the job `interrupted` after 60 s (`expire_stale`) |
| Module jobs | `veyrs-jobs.timer`, 60 s | `run_due` → `run_job` | `pg_try_advisory_lock(hashtext(name))`; second node records `skipped` | error recorded in `job_runs`, next job still runs, exit 1 |
| Hourly tick | `veyrs-intel-sync.timer` (minutely) → `sync-intel.sh` | `intel-refresh`, `intel-due`, `sync-<feed>`, `intel-sources sync`, `run-sla`, `maintenance`, bracketed by `tick start/finish`; runs as `veyrs` since 0.93.0 (was root, SEC-05) | feed lock per feed (`feed_lock`) | each step logged, script status recorded by `tick finish` (script) |
| Module workers | long-running units started by `modules sync-units` | `ingest-syslog`, `ingest-worker` (`Worker`), `soar-worker`, `sentinel-responder` | Redis consumer group `ingest`; entries acked after commit | pending entries reclaimed; poison entries to `veyrs:ev:dead:<org>` |
| Execution agent | `veyrs-agent.service`, poll 5 s; agent 1.4.0 spaces claims out (doubling, at most 900 s) while the organization has active scanning off, heartbeats keep their pace | claims a job, runs the scanner, posts the result to `submit_result` | job lease; expired leases reaped by `maintenance` | `jobs/{id}/fail`; result imported through `run_import` |

CLI commands share the API's settings, engine and models; they open sessions with `SessionLocal()` and bind tenants with `set_tenant` themselves (`cli.main`). Since 0.93.0 `cli.main` first calls `setup_cli_logging` (the API's JSON log lines, on stderr so stdout stays the command's answer; the three module workers use it too), and loads module hooks after argument parsing: strictly for ordinary commands, leniently for the recovery commands in `RECOVERY_COMMANDS` (`init-db`, `sync-schema`, `check`, ...), so a broken feature package no longer disables them (cli.py:865).

## 5. Shutdown

| Process | Signal path | What happens |
|---|---|---|
| API | systemd `KillSignal=SIGTERM`, `TimeoutStopSec=30` (unit) | uvicorn stops accepting, lifespan logs `veyrs shutting down` (main.py:67); running background jobs die with the process and read `interrupted` once their heartbeat is 60 s old |
| Ingest worker | SIGTERM / SIGINT handled by `_stop` (worker.py:210) | sets `stop`; the loop ends after the current pass; un-acked entries stay pending for another worker; the loop also exits when the module is found off (checked every 30 s) |
| Timer oneshots | end of command | advisory locks are released with their connection |
