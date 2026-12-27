---
title: Architecture overview
purpose: Explain how VEYRS is layered, which processes run, and which architectural patterns hold the design together, so an engineer can predict where a change belongs.
scope: The backend, the console, the background processes and the static sites as of 0.93.0; deployment topology is in deployment.md and diagrams are in c4.md.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/main.py, backend/veyrs/db.py, backend/veyrs/config.py, backend/veyrs/modules.py, backend/veyrs/api/v1/__init__.py, backend/veyrs/security/deps.py, backend/veyrs/security/scope.py, backend/veyrs/security/ratelimit.py, backend/veyrs/security/permissions.py, backend/veyrs/services/background_jobs.py, backend/veyrs/services/tick.py, backend/veyrs/services/engagements.py, backend/veyrs/services/ai/gateway.py, backend/veyrs/services/web_tls.py, backend/veyrs/services/updates.py, backend/veyrs/observability.py, backend/veyrs/cli.py, infrastructure/systemd, integrations/systemd/veyrs-intel-sync.timer, scripts/sync-intel.sh, docker/compose.yaml, site/devref/analyze.py, site/devref/data/routes.json, site/devref/data/schema.json]
related: [architecture/c4.md, architecture/dependencies.md, architecture/data-flows.md, architecture/sequences.md, architecture/deployment.md, ARCHITECTURE.md, reference/glossary.md]
---

# Architecture overview

VEYRS is a single Python application (FastAPI, SQLAlchemy 2, PostgreSQL 15 with row level security, Redis) plus a static JavaScript console, a handful of systemd timers or container loops that call its command line, an optional scan agent, and two static-site generators. There is no message broker and no task queue: background work is a command-line invocation on a timer tick, long console writes run as in-process background jobs (`services/background_jobs.py`, 0.68.0), the scan-job queue is a database table, and the only Redis stream is the optional `events` module's ingest buffer. Since 0.47.0, 21 optional feature modules under `backend/veyrs/features/` plug into the same process through the registry in `backend/veyrs/modules.py`; a switched-off module keeps its tables and data but its routes answer 404 `module_disabled` and its jobs and worker units do not run (`modules.py:1-10,270-300`).

Terms are defined in the [glossary](../reference/glossary.md). Counts measured at 0.91.0 (the table count is unchanged at 0.93.0; 0.92.0 to 0.93.0 add 21 route decorators and remove none, `git diff` of `backend/`, so the live route table has 928 operations, 924 in the OpenAPI schema): 237 tables (99 core, 138 in feature modules; the live schema in `site/devref/data/schema.json` adds 29 daily partitions of `security_events`), 907 operations on 716 routes (904 in the OpenAPI schema over 713 paths; 417 core, 490 from feature modules; `site/devref/data/routes.json`), 200 permissions (50 resources × 4 actions, `security/permissions.py:9-29`)
plus `*:*`, 15 built-in roles (`BUILTIN_ROLES`, `security/permissions.py:67`), 84 settings (`config.py` `Settings`). The import matrix in §1.1 was measured at 0.91.0 with the Docs Center analyzer.

## 1. Layers

The backend package is `backend/veyrs/`. Requests flow top to bottom.

| Layer | Path | Responsibility | Size |
|---|---|---|---|
| Composition root | `main.py` | Builds the ASGI app: middleware, error handlers, `/healthz`, `/readyz`, `/metrics`, mounts the v1 router. No business logic. | 229 lines |
| HTTP | `api/v1/*.py` | Routers: path, validation (Pydantic), authorization (`require("perm")`), call into services, shape the response. 35 `include_router` calls in `api/v1/__init__.py`; feature modules add their own routers. | 38 files |
| Security | `security/*.py` | Principal resolution (JWT or API key), permission expansion, team scope, rate limiting, MFA, secrets, agent authentication. | 15 files |
| Services | `services/*.py`, `services/ai/`, `services/importers/` | Business logic, one module per context. Own the transaction semantics of their callers. | 76 top-level modules plus 2 packages |
| Engines | `engines/risk.py`, `engines/cvss/` | The risk formula and the CVSS v2/v3/v4 calculators. | 2 + 6 files |
| Intel | `intel/feeds.py` | Outbound collection of NVD, EPSS, CISA KEV and MITRE CWE. Hands results to `services/intelligence.py`. | 1 file |
| Models | `models/*.py` | SQLAlchemy declarative classes: 99 core tables in 26 table modules; feature packages declare the other 138 in their own `models.py`. | 28 files |
| Feature modules | `features/<key>/` | 22 optional modules (manifest, models, routes, jobs, units), discovered by `modules.py` and switched per installation; a switched-off module answers 404. | 21 packages |
| Core | `config.py`, `db.py`, `observability.py`, `modules.py`, `i18n.py`, `i18n_catalogs.py` | Settings, engine and tenant binding, logging and metrics, the optional-module registry, translation. | 6 files |
| Entry points | `cli.py`, `__main__.py` | `python -m veyrs <command>` (41 top-level commands) used by installers and timers. | 1,176 lines |

### 1.1 Real import direction

The legacy diagram says `engines/` never imports `services/`. The code is slightly different. The matrix below counts (importing file, imported module) pairs between layers, module-level and function-local imports together, from the Docs Center analyzer's `import_targets` at 0.91.0 (method and script in [dependencies](dependencies.md#11-method); `core` = `config`, `db`, `modules`, `i18n`, `i18n_catalogs`, `observability`).

| From \ To | api | services | security | engines | intel | models | features | core |
|---|---|---|---|---|---|---|---|---|
| `api` | - | 130 | 59 | 2 | 0 | 33 | 0 | 15 |
| `services` | 0 | (internal) | 32 | 3 | 1 | 131 | 9 | 46 |
| `security` | 0 | 6 | (internal) | 0 | 0 | 8 | 0 | 12 |
| `engines` | 0 | 1 | 0 | (internal) | 0 | 2 | 0 | 1 |
| `intel` | 0 | 6 | 0 | 0 | - | 0 | 0 | 2 |
| `models` | 0 | 0 | 0 | 0 | 0 | (internal) | 0 | 1 |
| `features` | 4 | 137 | 39 | 2 | 0 | 103 | (internal) | 148 |

Not in the table: `security/tenant_guard.py:53` imports `cli` inside a function and `features/events/schema.py:21` imports `cli.STRICT_POLICY` at module level;
`services` (1) and `features` (3) import `data`.

What holds, and is worth keeping:

- Only `main.py` and four feature APIs import `api`: `api.v1.uploads` (cloud, SBOM and secrets-exposure uploads) and `api.v1.updates.platform_admin` (`features/grc/api.py:23`). Services never depend on HTTP objects.
- `models` imports nothing from the other layers except `modules`, which `models/__init__.py:151` uses to load the feature models so that every module's tables exist whether or not it is switched on.
- The CVSS calculators (`engines/cvss/`) import only each other. That is why they can be validated against the official vector corpus without a database (`tests/test_cvss_official.py`).

What the legacy rule gets wrong:

- `engines/risk.py` imports weight constants from `models/assets.py` at module level, and its `run_cli()` imports `db`, `models` and `services.risk` inside the function (`engines/risk.py:927-929`). The scoring functions (`evaluate`, `technical_risk`, and so on) take a plain `RiskInput` dataclass and touch no database; the CLI wrapper in the same file does. Treat "engine = pure" as true of `evaluate()`, not of the file.
- `security/scope.py` imports `services.teams`, and `security/agent_auth.py` imports `services.agents`; `security/mfa_delivery.py` and `security/secret_vault.py` import `services.trust_store` and `services.outbound_proxy` inside functions. Security is therefore not strictly below services.
- `intel/feeds.py` imports six services (`intel_pipeline`, `intelligence`, `nvd_backfill`, `outbound_proxy`, `trust_store`, `xmlsafe`). It is a collection layer above the ingest services, not an engine.
- `services/network_requirements.py` and `services/notifications.py` import feature models inside functions, so the core reads optional-module tables.

`services` modules also import each other, and several use function-local imports to break cycles (for example `correlation` imports `autoticket`, `ticketing` and `workflow` late because `workflow` → `ticketing` → `correlation` would be circular, `services/correlation.py:320,432,584,853-859`). The full cycle list is in [dependencies](dependencies.md#13-service-cluster) and on the generated circular-imports list.

### 1.2 Router assembly

`api/v1/__init__.py` includes routers in a deliberate order: `attribution` before `findings` so `/findings/changes` is not captured by `/findings/{id}`. Each router declares its OpenAPI tag, and the tag drives two cross-cutting policies: [team scope](#46-server-side-authorization-and-team-scope) and the API reference grouping (`../api/reference/<tag-slug>.md`).

## 2. Request lifecycle

Outermost first (Starlette runs middleware in reverse order of registration, `main.py:90-109`):

1. **CORS** (`CORSMiddleware`) with origins from `VEYRS_CORS_ORIGINS`.
2. **RequestContextMiddleware** (`observability.py`): takes or generates `X-Correlation-ID`, times the request, increments `veyrs_requests_total` labelled by the matched route template, adds the security headers, writes one JSON log line.
3. **RateLimitMiddleware** (`security/ratelimit.py`): a strict per-IP budget for paths containing `/auth/login`, `/auth/refresh`, `/auth/mfa`, `/auth/password`, `/auth/me/email`, `/auth/oidc/` or `/auth/sso` (default 10 per minute) and a budget elsewhere keyed by the verified JWT subject or API key, else the client address (default 240 per minute). Probes, `/metrics` and `OPTIONS` are exempt. Redis-backed; if Redis is unreachable or errors, the request is counted in a per-process window instead (about N × the limit with N workers) and Redis is retried every 30 s (`security/ratelimit.py:90-140`); a Redis failure never refuses a request.
4. **BackgroundJobMiddleware** (`services/background_jobs.py`, 0.68.0): a POST, PUT, PATCH or DELETE sent with `Prefer: respond-async` (the console sends it on every write) is recorded as a `background_jobs` row, answered 202 with the job id, and replayed in the background of the same process; `/auth/*` and the jobs API never become jobs (`SYNC_PREFIXES`, `services/background_jobs.py:50`). The console adds the header to every non-GET call outside its own `JOB_SYNC` list (`frontend/console/app.js:181`).
5. **Routing and dependencies**: a feature module's routes first pass `module_guard` (404 while the module is off, `modules.py:273`); `get_principal` resolves `Authorization: Bearer` or `X-API-Key`, binds the tenant with `set_tenant`, applies the team-scope route policy; `require(...)` checks permissions; handlers receive a tenant-bound `Session`.
6. **Service call**, commit, audit row, response.

Handlers are mostly synchronous `def` functions (run in Starlette's thread pool); a few are `async` because they stream a request body (scanner upload, agent result). Throughput comes from processes: `--workers 4` in the systemd unit and `VEYRS_WORKERS` (default 4) in the container. Each worker has its own SQLAlchemy pool (`VEYRS_DB_POOL_SIZE` default 8, `VEYRS_DB_MAX_OVERFLOW` default 12, so 4 × 20 = 80 connections at most, `config.py:91-95`) and per-connection `statement_timeout = 30s` and `idle_in_transaction_session_timeout = 60s` (`db.py`).

Errors: validation errors return field paths without submitted values; a unique-constraint violation returns 409 `conflict`; other database errors return a correlation id and a generic body; an unreadable stored secret returns 503 `secret_storage_unavailable` (`main.py:165-233`).

Probes: `/healthz` is liveness and answers 200 even if the database is gone; `/readyz` runs `SELECT 1` and a Redis `PING` and answers 503 if either fails. `/metrics` is Prometheus text, returns 404 unless the bearer matches `VEYRS_METRICS_TOKEN` (or, outside production with no token, is open). Metrics are per worker process.

## 3. Process model

| Process | Started by | Count | Role |
|---|---|---|---|
| `veyrs-api` (uvicorn, `veyrs.main:app`) | systemd `veyrs-api.service`, or container `api` | 4 workers per node | The HTTP API. Binds 127.0.0.1:8000 (native) or the container network (8000, not published). |
| nginx | system package, or container `console` | 1 per node | Serves the console and static files, proxies `/api/`, `/healthz`, `/readyz` to uvicorn (`infrastructure/nginx-veyrs-console.conf`); `/metrics` is not proxied, so a scraper must reach uvicorn itself (127.0.0.1:8000 on a host install). TLS is terminated upstream of it, or by nginx itself once a web certificate is installed from the console (`veyrs-tls-sync.timer`, 0.42.0; container `tls`, 0.57.0). |
| `veyrs-intel-sync` | `veyrs-intel-sync.timer` (every minute since 0.59.0; the hourly work is gated by `intel-refresh hourly-due`), or container `intel` loop | 1 per installation | Runs `scripts/sync-intel.sh`: first any refresh queued from the console; then, once the hourly gate opens, `veyrs tick start`, the feeds `veyrs intel-due` reports due in fixed order CWE, NVD, EPSS, KEV, `intel-sources sync --due`, `veyrs run-sla` (even when no feed was due), `veyrs maintenance` and `veyrs tick finish`. |
| `veyrs-digest` | `veyrs-digest.timer` (hourly, 300 s jitter), or container `digest` loop | 1 per installation | Runs `veyrs digest`; each organization is processed only if its configured hour has arrived. |
| `veyrs-agent` | `integrations/veyrs-agent/veyrs-agent.service` (installed by hand; `install.sh` does not install it), or container `agent` (profile `agent`) | 1 per scan location | Polls `/api/v1/agents/self/*`, runs a scanner, returns output. Standard library only. |
| `veyrs-updater` | `veyrs-updater.path` when the API drops a request file in the spool | on demand | Root-privileged half of the in-product update: verifies the signed release, backs up, installs, health-checks. |
| `veyrs-jobs` | `veyrs-jobs.timer` (60 s), or container `jobs` | 1 per installation | `veyrs jobs run-due`: the due jobs of every enabled module (`job_runs`, `job_state`). |
| `veyrs-modules-sync` | `veyrs-modules-sync.timer` (60 s, root) | 1 per node | `veyrs modules sync-units`: starts the worker units of enabled modules (`veyrs-ingest-syslog`, `veyrs-ingest-worker`, `veyrs-soar-worker`, `veyrs-responder.timer`) and stops the others. |
| `veyrs-tls-sync`, `veyrs-diagnose` | `veyrs-tls-sync.timer` (30 s, root), `veyrs-diagnose.timer` (60 s) | 1 per node | Install the web certificate chosen in the console on this node's nginx; record which units run on this node for Diagnostics (0.50.0). |
| `veyrs-docker-updater` | `veyrs-docker-updater.path` on a Docker host | on demand | Applies an update or HTTPS publication queued by the console (0.56.0). |
| Backup timers | `veyrs-pgdump.timer` (02:15 daily), `veyrs-pgverify.timer` (Sunday 04:30), `veyrs-replcheck.timer` (15 min) | database node | Logical dump, weekly restore proof, replication check. See [deployment](deployment.md). |
| CLI | operator, installer, timers | ad hoc | `python -m veyrs <command>`; see [CLI](#5-command-line-surface). |
| Static builders | `scripts/publish-sites.sh`, on each node | ad hoc | `site/build.py` (Docs Center, served under `/docs-center/` of the console host) and `site/web/build_web.py` (product site). Output is plain HTML. |

The intel and digest processes are **ticks, not schedules**: the digest unit fires hourly, the intel unit every minute with the hourly work gated by `intel-refresh hourly-due`, and the application decides whether anything is due from settings stored per organization (`organizations.settings.intel_schedule`, `.digest`). Changing a cadence is a console edit, not a unit-file edit (`integrations/systemd/veyrs-intel-sync.timer` comments; `services/intel_schedule.py`).

Where background work is **not** done: there is no `veyrs-worker`, no Celery (not in `requirements.txt`; guarded by `tests/test_docs_are_current.py`). SLA evaluation runs inside the intel tick, so without that tick (for example the container `workers` profile off) deadlines stop elapsing and no warning or breach events are produced. The hourly `veyrs maintenance` run inside the same tick (`services/tick.py:188-259`) dispatches queued notifications, requeues expired agent leases and marks silent agents offline (skipped while the agents module is off), expires due risk acceptances (formal ones and, since 0.92.0, the `until=` date of a single-finding acceptance), relinks findings to late-arriving CVEs and applies the retention policy (`services/retention.py`); leases can also be reaped on demand by `POST /api/v1/agents/maintenance/reap` (see [data flows](data-flows.md#4-agent-job-lifecycle)).

## 4. Patterns

Each pattern lists where it lives, why it is there, and what it costs.

| Pattern | Implementation | Why (evidence) | What it gives up |
|---|---|---|---|
| Two-layer multi-tenancy | `TenantSession`/`set_tenant` in the app, `FORCE ROW LEVEL SECURITY` on 208 tables (live schema) | A query that forgets its tenant filter is still confined by PostgreSQL to the bound tenant (`security/deps.py:238,317`, policies in `cli.py:90-96`) | A forgotten WHERE clause returns zero rows, not leakage; but the application role must be neither superuser nor `BYPASSRLS`, and `pg_dump` as that role writes a truncated archive. |
| Stateless application nodes | Uploads held in memory then persisted, sessions are `refresh_tokens` rows, JWT secret shared, rate limits in shared Redis | Any node can answer any request, so nodes are interchangeable behind one proxy (§4.2) | One PostgreSQL primary holds all state; the code has no failover logic, so promotion of a standby is an operator step. |
| One AI gateway | `services/ai/gateway.invoke()` is the only caller of a provider (`gateway.py:341`) | Every model call passes the same permission, budget, redaction, classification and audit checks (§4.3) | The caller gets the whole answer at once: only the leg to an OpenAI-compatible gateway is streamed (`services/ai/providers.py`, `_post_stream`); refusals are results the caller must handle. |
| Closed query grammar | Model emits JSON, `nlquery.validate()` checks fields/operators/values, VEYRS compiles and appends the tenant predicate | A model never writes SQL, so it cannot widen a query beyond the grammar or the tenant (`services/ai/nlquery.py:133`) | Cannot express anything outside the grammar. |
| Algorithms from the specification | `engines/cvss/` implemented from FIRST's published algorithms | Scores can be checked against FIRST's own test vectors (`tests/test_cvss_official.py`) | Maintenance burden when FIRST publishes a new version. |
| Partial catalogues, stated | `is_partial` stays true until the imported control count reaches the official count (`services/compliance.py:186-192`) | A framework shipped without its licensed full text is never shown as complete | Full catalogues need a licensed import. |
| Absence is evidence, not proof | Reconciliation counts consecutive absences per scan test, only on the assets the run covered, and closes at a threshold by engagement type: CI/CD 1, scheduled 2, interactive never; connectors default to 0 (off) (`services/engagements.py:48-52,240-300`, `models/integration.py:248`) | A host that was powered off during a scan looks identical to a patched one (`services/engagements.py:14-21`). The built-in "Continuous scanning" engagement is of the scheduled type (`services/engagements.py:128-129`), so imports into it close after two absences | Larger queues; closure lags a fix by one or two runs. |
| Per-scanner deduplication | Four algorithms selected per scanner; `legacy` stays the default so existing findings are not re-keyed | `services/dedupe.py:84-89,150` | Switching algorithm requires a deliberate re-hash. |
| Closed workflow vocabulary | `ACTIONS` registry of six functions; `ACTION_SCHEMA` must have the same keys (asserted at import) | `services/workflow.py:281,333,436` | No tenant-defined logic. |
| Two credential types | `Principal` (user, API key) versus `ExecAgent`; different headers, different dependencies, different token schemes | `security/agent_auth.py` | Two code paths to maintain. |
| Database as the queue | Agent jobs claimed with `FOR UPDATE SKIP LOCKED`, lease token, expiry sweep | `services/agents.py:711` | Throughput bounded by the database; lease reaping rides on the hourly tick. |
| Tick, not schedule | A timer asks the application what is due | `scripts/sync-intel.sh`, `services/intel_schedule.py` | One scheduling concept in the database instead of in systemd; a stopped tick is visible only as a stale or never-run tick in the intelligence health panel (`GET /intel/health`, `services/tick.py:114-142`). |
| Additive schema reconciliation | `Base.metadata.create_all`, then `sync_columns()`, then the idempotent `schema_steps`; no Alembic | `cli.py:99-272,368-369`, `migrations/README.md` | Destructive changes (drop, rename, narrow) are manual. |
| Envelope secrets with optional vault | Fernet under `VEYRS_ENCRYPTION_KEY`; `local`, `mirror` or `vault` backend | `security/secrets.py`, `security/secret_vault.py` | Losing the key loses every stored third-party credential. |
| Dependency-light observability | JSON logs, in-process counters, bounded label space; no prometheus_client or OpenTelemetry | `observability.py` | Metrics are per worker; a scrape samples whichever worker answers. |

### 4.1 Multi-tenant RLS in the application

Every request binds `veyrs.current_org` through `get_principal` and again through `tenant_session` (`security/deps.py:225-321`). `set_config(..., true)` is transaction-local, so a pooled connection cannot carry one request's tenant into the next. A commit ends the transaction, so `db._rebind_tenant` re-applies the remembered tenant on every `after_begin`. Background jobs that walk all tenants (`services/intel_pipeline.py`) rebind per tenant and restore the previous binding on exit. Sequence: [sequences](sequences.md#3-tenant-session-binding-rls).

Policy shapes (`cli.py:90-96`): strict `organization_id::text = NULLIF(current_setting('veyrs.current_org', true), '')`, and for the four credential-keyed tables a permissive-when-unbound variant so login can find a user by e-mail before any tenant is bound. In the live schema, 29 tables carry no `veyrs_tenant_isolation` policy: the 27 without `organization_id` (19 entries of `GLOBAL_TABLES`, `organizations`, `feed_runs`, six global tables of feature modules), plus `roles` and `compliance_frameworks`, whose `organization_id` is nullable; `auth_events` has its own policies (`schema_steps/step_auth.py`).

### 4.2 Stateless nodes

The API process writes files in two places only: the self-update staging area (`<install>/var/update-uploads`, `services/updates.py:754,924-1005`) and the update spool under `/var/lib/veyrs/update-requests`, where it drops update and HTTPS-publication requests for the root units (`services/updates.py:737-742`, `services/web_tls.py:1083-1097`; `config.py:211-220`). The root `veyrs tls-sync` command writes the chosen web certificate under `/etc/veyrs/tls` (`services/web_tls.py:91,791-816`), `veyrs mfa-setup` writes the recovery-code file it is given, and the secrets-exposure scanner writes a CA bundle into the temporary directory of a repository clone (`features/secrets_exposure/fetch.py:122-126`). Uploaded documents are parsed in memory and only their extracted text, hash and metadata are stored in PostgreSQL (`Document.text_content`; the `Document.storage_key` column for an object store is never written by any code), and reports are rendered into memory per request (`services/reporting.py`). Everything else a node holds is its `.env` and its installed tree. That is what lets two application nodes run behind one proxy with no sticky sessions and no shared file system. The in-product update is node-local by nature, so it must be run on each node.

### 4.3 AI gateway

Steps in `invoke()` (`services/ai/gateway.py:231-357`): the `ai` module switched on for the installation; capability enabled for the tenant; caller holds the capability's permission; prompt size and daily budget; sanitise (secrets, PII, injection check); select provider by data classification ceiling; redact infrastructure addresses if the provider is external; call or degrade to the deterministic provider; scan the output; write `ai_audit_log`. Only `gateway.py` imports `get_provider`; `capabilities.py` imports `providers` solely for `ProviderError` and `parse_json_object`.

### 4.4 Imports and deduplication

`bytes → parser → ScanRecord[] → base.ingest() → Finding[]`, wrapped in an `ImportRun`. A record whose asset cannot be identified inside the tenant is rejected with a reason, unless the import's `create_assets` option (off by default) creates a new asset for it (`services/importers/base.py:286,584-585`); VEYRS never attaches it to a neighbour. Identity is resolved by `services/dedupe.py` (`resolve_identity`, `find_existing`). Details in [data flows](data-flows.md#1-scan-import-to-verified-closure).

### 4.5 Time and watermarks

Feeds are incremental. NVD is walked by `lastModified` in windows of at most 120 days; the watermark is the boundary requested, not the run time. A feed that fetches nothing is not recorded as a successful run, because freshness in `/intel/health` derives from successful runs (`intel/feeds.py` header).

### 4.6 Server-side authorization and team scope

`require(*perms)` validates permission strings at import time, so a typo cannot silently authorize everyone. `get_principal` then calls `team_scope.enforce_route_policy`: routers tagged `agents`, `ai`, `compliance`, `engagements`, `integrations`, `asset sources` and the tags of most feature modules (for example `detection`, `cases`, `GRC`, `XDR`, `security orchestration`) refuse a team-restricted principal (`REFUSED_TAGS`); `assets`, `vulnerability management`, `ticketing`, `dashboards & reports`, `policies`, `cvss`, `does this bulletin apply to me`, `risk register`, `posture dashboards` serve it filtered (`SCOPED_TAGS`); `authentication`, `intelligence & knowledge`, `threat intelligence`, `operations`, `administration`, `saved views` are exempt (`EXEMPT_TAGS`, `security/scope.py:52-136`). A new router tag that is in none of the three sets is therefore an architectural decision to make explicitly.

## 5. Command-line surface

`python -m veyrs <command>` is how installers, timers and operators reach the application without HTTP. At 0.93.0 there are 41 top-level commands (`cli.py:878-1106`, plus `add_parsers` in `services/mfa_admin.py`, `services/ingest_admin.py`, `services/jobs.py`, `services/diagnostics.py` and `features/intel_plus/cli.py`): `init-db`, `sync-schema`, `check`, `update-git-source`, `keygen`, `bootstrap`, `platform-admin`, `sync-kev`, `sync-epss`, `sync-nvd`, `sync-cwe`, `recompute-risk`, `reassign-findings`, `group-tickets`, `run-sla`, `recompute-escalation`, `maintenance`, `tick`, `prune`, `seed-defaults`, `digest`, `prune-epss-history`, `intel-refresh`, `intel-due`, `import-inventory`, `secrets` (`status`, `migrate`, `rekey`, `gc`), `tls-sync`, `mfa-test`, `mfa-setup`, `mfa-reset`, `unlock`, `dedupe`, `jobs`, `modules`, `diagnose`, `ingest-syslog`, `ingest-worker`, `sbom`, `intel-sources`, `sentinel-responder`, `soar-worker`. Operator usage is in the system manual; this document only places the CLI in the architecture: it is a second entry point into the services layer, with no HTTP and no principal.

## 6. Frontend and static sites

- **Console** (`frontend/console/`): `index.html`, `theme-boot.js`, `console.css`, one 15,958-line `app.js`, plus `modules/` (console code of the optional modules), `i18n/` and self-hosted `fonts/`. Plain JavaScript, hash routing (`#/path`), no bundler, no package manager. Served by nginx with a strict CSP (`script-src 'self'`). It calls the same `/api/v1` as any other client; authorization is always server-side.
- **Docs Center** (`site/build.py`) and **product site** (`site/web/build_web.py`): Python standard-library generators sharing one Markdown renderer; the Docs Center is served under `/docs-center/` of the console host. Builders, vhost and publication: [sites](../frontend/sites.md).

## Sources

- `backend/veyrs/main.py`, `db.py`, `config.py`, `modules.py`, `observability.py`, `cli.py`
- `backend/veyrs/security/deps.py`, `ratelimit.py`, `scope.py`, `agent_auth.py`
- `backend/veyrs/services/ai/gateway.py`, `services/agents.py`, `services/correlation.py`, `services/workflow.py`, `services/tick.py`, `services/engagements.py`, `services/background_jobs.py`
- `site/devref/analyze.py` (import graph), `site/devref/data/routes.json`, `site/devref/data/schema.json`
- `scripts/sync-intel.sh`, `integrations/systemd/*`, `infrastructure/systemd/*`
