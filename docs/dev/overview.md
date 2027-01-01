---
title: System overview, technical stack and project structure
purpose: Know what VEYRS does, which processes make up an installation, which libraries and versions it runs on, and where each part of the code lives.
scope: Product purpose, components and how they communicate, the native (systemd) deployment and its Compose equivalent, pinned dependencies, the repository tree with the role of every top-level directory and backend package. Request internals are in execution-flow, diagrams in architecture.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/main.py, backend/veyrs/config.py, requirements-dev.txt, infrastructure/nginx-veyrs-web.conf, infrastructure/nginx-veyrs-docs.conf, infrastructure/systemd/veyrs-digest.service, backend/veyrs/db.py, backend/veyrs/modules.py, backend/veyrs/cli.py, backend/veyrs/api/v1/__init__.py, backend/veyrs/services/jobs.py, backend/veyrs/services/tick.py, backend/veyrs/services/background_jobs.py, backend/veyrs/features/events/buffer.py, backend/veyrs/features/events/worker.py, pyproject.toml, requirements.txt, infrastructure/systemd/veyrs-api.service, infrastructure/systemd/veyrs-jobs.service, infrastructure/systemd/veyrs-modules-sync.service, infrastructure/nginx-veyrs-console.conf, integrations/systemd/veyrs-intel-sync.service, integrations/systemd/veyrs-intel-sync.timer, integrations/veyrs-agent/veyrs-agent.service, scripts/sync-intel.sh, docker/compose.yaml]
related: [dev/architecture.md, dev/execution-flow.md, dev/data-flow.md, architecture/overview.md, architecture/deployment.md, HIGH_AVAILABILITY.md]
---

# System overview, technical stack and project structure

> Analysed at commit `61ba3b8` (VEYRS 0.92.2, 2026-12-20), the base of release 0.93.0; the release's own changes on top of it were checked in the 0.93.0 tree: every citation into a file they touch was re-read and re-numbered. First written at `07c93fe` (0.90.1). Method: read the composition root, configuration, unit files and dependency pins; counts come from the generated reference built from the same commit. Live node state was not inspected.

## 1. What VEYRS does

VEYRS is a multi-tenant vulnerability and cyber-risk management platform. It ingests scanner results, inventories and threat intelligence, turns them into deduplicated findings on assets, scores each finding (CVSS, EPSS, KEV, asset context), assigns it to a team, starts an SLA clock, raises tickets, and tracks remediation until a later scan proves the fix. Compliance, risk register, reports, AI assistance and 21 optional feature modules (events, detection, SOAR, Sentinel, SBOM, EASM, ...) sit on the same data. **Verified**: `main.py` description, module registry.

Every request authorizes on the server (`require`) and every tenant-owned row is isolated by PostgreSQL row-level security bound per request (`set_tenant`): 236 of the 266 production tables have RLS enabled and forced (table reference).

## 2. Main components

| Component | What it is | Code / unit | Evidence |
|---|---|---|---|
| Console | Static single-page app (`app.js`, 15 958 lines, plus `modules/*.js` loaded per enabled module) served by nginx; talks only to `/api/v1` | `frontend/console/` | Frontend mapping |
| nginx (per app node) | Serves the console, proxies `/api/`, `/healthz`, `/readyz` to `127.0.0.1:8000`, sets CSP and security headers, `client_max_body_size 128m`; also the product site, which serves the Docs Center under `/docs-center/` (0.93.0), and the `default_server` that redirects the retired documentation host name there | `infrastructure/nginx-veyrs-console.conf`, `nginx-veyrs-web.conf`, `nginx-veyrs-docs.conf` | proxy_pass |
| API | FastAPI app `veyrs.main:app` under uvicorn, 4 worker processes, loopback only | `veyrs-api.service` | ExecStart, `create_app` |
| CLI | `python -m veyrs <command>`: schema, feed syncs, jobs, tick housekeeping, module workers | `backend/veyrs/cli.py` | `main` |
| Module jobs | `veyrs jobs run-due` every 60 s; one PostgreSQL advisory lock per job | `veyrs-jobs.timer` | `run_due`, `run_job` |
| Intelligence tick | `scripts/sync-intel.sh` every minute; the database decides which of NVD/EPSS/KEV/CWE is due, then `run-sla` and `maintenance` | `veyrs-intel-sync.timer` | script, timer |
| Module unit reconciler | Root oneshot every 60 s: starts the long-running units of enabled modules, stops the others | `veyrs-modules-sync.timer` | unit |
| Module workers | `ingest-syslog`, `ingest-worker` (events), `soar-worker` (SOAR), `sentinel-responder` (Sentinel, own user) | `veyrs-ingest-*.service`, `veyrs-soar-worker.service`, `veyrs-responder.timer` | `cli.main` dispatch |
| In-process background jobs | A console write sent with `Prefer: respond-async` returns 202 and runs in the same API process | `services/background_jobs.py` | `BackgroundJobMiddleware` |
| Execution agent | Standard-library Python runner on a remote segment; polls `/api/v1/agents/self/*`, runs an allow-listed scanner, submits output | `integrations/veyrs-agent/` | `veyrs_agent.py` |
| PostgreSQL 15 | Single source of truth; RLS per tenant; hot standby on a standby database node | `VEYRS_DATABASE_URL` | engine |
| Redis | Rate-limit windows, MFA codes, event streams | `VEYRS_REDIS_URL` | ratelimit, events buffer |
| Other timers | `veyrs-digest` (hourly), `veyrs-diagnose` (60 s), `veyrs-tls-sync` (30 s, root), `veyrs-updater.path` (root, on a queued request), backup timers | `infrastructure/systemd/`, `infrastructure/backup/` | unit inventory |

## 3. How the components communicate

| From → to | Channel | Notes |
|---|---|---|
| Browser → nginx → uvicorn | HTTPS to the fleet reverse proxy, HTTP to the node's nginx, HTTP to `127.0.0.1:8000` | `--proxy-headers --forwarded-allow-ips` decide which `X-Forwarded-For` uvicorn trusts (unit); the audit IP is `request.client.host` only (`audit_actor`) |
| Console → API | JSON over `/api/v1`; `Authorization: Bearer <JWT>`; writes carry `Prefer: respond-async` | Status polled at `GET /api/v1/background-jobs/{id}` (endpoint) |
| Scripts, integrations → API | `X-API-Key: veyrs_...`, synchronous | `_principal_from_api_key` |
| Agent → API | HTTPS polling with an agent token (`/agents/self/heartbeat`, `jobs/claim`, `jobs/{id}/result`) | client call, server `submit_result` |
| API, CLI, workers → PostgreSQL | SQLAlchemy 2 + psycopg 3, pool 8 + overflow 12 per process, `statement_timeout 30s`, `idle_in_transaction_session_timeout 60s` | `config.py:94`, `_harden_connection` |
| API, syslog receiver → ingest worker | Redis Streams `veyrs:ev:<org>`, consumer group `ingest`, dead-letter stream | `enqueue`, `Worker` |
| API processes on two nodes | No direct channel: module switches are read from `installation_settings` and cached 30 s per process | `CACHE_SECONDS` |
| API → root units | Spool files (`/var/lib/veyrs/update-requests/*.json`) picked up by `veyrs-updater.path` | `update_spool` |
| VEYRS → outside | httpx to NVD, EPSS, KEV, CWE, scanners, CMDB, ITSM, AI providers, SMTP, Telegram, vault | `feeds._get`, `itsm` |

There is no message broker other than the Redis streams of the events module and no Celery; scheduled work is a CLI invocation from a systemd timer.

## 4. Deployment and runtime

**Verified** from the unit files; the live topology of the reference installation was not re-inspected (**Needs manual verification**). Operating the units (start, stop, logs): [services](../operations/services.md); node placement: [deployment](../architecture/deployment.md).

| Process | Unit | User | Schedule / mode | Node |
|---|---|---|---|---|
| uvicorn `veyrs.main:app`, `--workers 4`, `127.0.0.1:8000` | `veyrs-api.service` | `veyrs` | long-running | every app node |
| nginx | system package | — | long-running | every app node |
| `sync-intel.sh` (feeds, intel sources, `run-sla`, `maintenance`) | `veyrs-intel-sync.timer` → `.service` | `veyrs` since 0.93.0, was root (unit) | `OnCalendar=minutely`, the script exits unless the hourly tick is due | primary app node |
| `veyrs jobs run-due` | `veyrs-jobs.timer` | `veyrs` | every 60 s | any node; advisory lock makes it single-run (unit comment) |
| `veyrs modules sync-units` | `veyrs-modules-sync.timer` | root | every 60 s | every app node |
| `veyrs ingest-syslog`, `veyrs ingest-worker` | `veyrs-ingest-syslog/-worker.service` | `veyrs` | long-running, `ExecCondition=... modules is-enabled events` | primary app node per `config.py:153`; the worker docstring allows workers on both nodes (`worker.py:3`) |
| `veyrs soar-worker` | `veyrs-soar-worker.service` | `veyrs` | long-running, gated on `soar` | primary app node |
| `veyrs sentinel-responder` | `veyrs-responder.timer` | `veyrs-responder` | every 60 s, gated on `sentinel` | primary app node |
| `veyrs digest` | `veyrs-digest.timer` | `veyrs` since 0.93.0, was root (unit) | hourly | primary app node |
| `veyrs diagnose collect` | `veyrs-diagnose.timer` | `veyrs` | every 60 s | every app node |
| `veyrs tls-sync` | `veyrs-tls-sync.timer` | root | every 30 s | every app node |
| `scripts/veyrs-updater.sh` | `veyrs-updater.path` → `.service` | root | when a request file appears | every app node |
| Execution agent | `veyrs-agent.service` | root | long-running, `--poll 5` | wherever scanners run |
| `pg_dump`, restore proof, replication check | `veyrs-pgdump/pgverify/replcheck.timer` | per unit | nightly / weekly / 15 min | database node |
| PostgreSQL 15, Redis | system packages | — | long-running | database node (+ standby database node) |

`VEYRS_NODE_ROLE` (`primary` or `secondary`) tells Diagnostics which singletons a node should run; a secondary runs only the API and the certificate installer until promoted (`config.py:153`). Production boot refuses unsafe settings (`Settings.assert_production_safe`) and a database role that bypasses RLS (`rls_bypass_problem`).

The Docker Compose stack (`docker/compose.yaml`) runs the same image: `postgres`, `redis`, `init`, `api`, `console`, `tls`; profile `workers` adds `intel`, `digest`, `jobs`, `ingest-worker`, `soar-worker`; profile `agent` adds the runner (compose header).

## 5. Technical stack

Direct dependencies are exact pins in `pyproject.toml` (since 0.93.0 including `starlette` and `certifi`, which the code imports directly); `requirements.txt` is the hash-locked production graph resolved on Python 3.11.2, and test tooling moved to `requirements-dev.txt` in 0.93.0. **Verified** (pyproject, lock).

| Layer | Package | Version | Used by |
|---|---|---|---|
| Runtime | Python | ≥ 3.11 (lock: 3.11.2) | `requires-python` |
| Web | fastapi | 0.134.0 | `main.py`, `api/v1/*`, `features/*/api.py` |
| Web | starlette (declared since 0.93.0) | 1.3.1 | middleware base classes, `run_in_threadpool` |
| Web | uvicorn[standard] | 0.34.0 (uvloop 0.22.1, httptools 0.8.0) | `veyrs-api.service` |
| Web | python-multipart | 0.0.31 | upload parsing (never imported) |
| Validation | pydantic / pydantic-settings | 2.10.4 / 2.7.0 | request models, `Settings` |
| Persistence | SQLAlchemy | 2.0.36 | `db.py`, `models/` |
| Persistence | psycopg[binary] | 3.2.3 | driver |
| Persistence | redis | 5.2.1 | rate limit, MFA codes, events |
| Security | argon2-cffi | 23.1.0 | password hashing |
| Security | cryptography | 50.0.0 | Fernet secrets at rest |
| Security | PyJWT[crypto] | 2.15.1 | access tokens, OIDC |
| Security | ldap3 | 2.9.1 | directory sign-in (lazy import) |
| Security | segno | 1.6.6 | TOTP QR code |
| Security | email-validator | 2.3.0 | e-mail fields |
| Outbound | httpx | 0.28.1 | feeds, connectors, AI, vault |
| Documents | reportlab 5.0.0, openpyxl 3.1.5, python-docx 1.2.0, pypdf 7.4.2, pillow 13.0.0 | — | reports and exports |
| Tests | pytest | 9.0.3 (`requirements-dev.txt`) | `tests/` |
| Database server | PostgreSQL | 15.19 (live) | schema |
| Frontend | none (vanilla JavaScript, no build step) | — | `frontend/console/` |
| Diagrams | Mermaid (vendored) | — | Docs Center only |

## 6. Project structure

Figures from the package inventory and file inventory: 854 maintained files (737 Python), 5 906 functions and methods outside `tests/` (function reference), 1 043 classes (class reference), 907 operations in the route table plus 21 added since (endpoints), 3 255 test functions in 256 files (tests).

```
.
├── backend/veyrs/        the application package (import name `veyrs`)
├── frontend/             console SPA (console/) and brand tokens (brand/)
├── infrastructure/       systemd units, nginx sites, backup scripts and timers
├── integrations/         execution agent, intel-sync units, fleet inventory collector
├── docker/               Dockerfile, compose files, container entrypoints and loops
├── scripts/              install/update/backup/publish tooling, CI, docs generators
├── site/                 Docs Center builder (build.py, devref/) and product site (web/)
├── tests/                pytest suite (267 Python files incl. support modules)
├── docs/                 documentation (Markdown) rendered by site/build.py
├── migrations/           README only: no Alembic, the models are the schema
├── release/              allowed_signers for signed update verification
├── tools/                netbox_explorer.py (operator utility)
├── install.sh, veyrs-setup.sh   native installer and interactive setup
└── pyproject.toml, requirements.txt, requirements-dev.txt, pytest.ini
```

### 6.1 `backend/veyrs/` packages

| Package | Files | Lines | Functions | Classes | Role |
|---|---|---|---|---|---|
| `backend/veyrs` | 10 | 3 041 | 104 | 6 | `main.py` (ASGI app), `config.py` (settings), `db.py` (engine, RLS binding, session hooks), `modules.py` (optional modules), `cli.py`, `observability.py`, `i18n.py` |
| `api/v1` | 39 | 18 429 | 597 | 234 | core REST routers, Pydantic schemas, upload helper; assembled in `api/v1/__init__.py` |
| `services` | 77 | 37 149 | 1 336 | 111 | business logic: correlation, dedupe, risk, SLA, ticketing, workflow, connectors, audit, jobs, tick, reporting |
| `services/importers` | 5 | 3 771 | 100 | 7 | scanner parsers and the normaliser `ingest()` |
| `services/ai` | 7 | 2 607 | 90 | 18 | AI gateway, providers, guardrails, natural-language query |
| `security` | 15 | 3 220 | 176 | 16 | authentication, principal and permission checks, team scope, rate limit, MFA, secrets, tenant guard, agent auth |
| `models` | 28 | 5 475 | 42 | 128 | SQLAlchemy models of the core |
| `engines`, `engines/cvss` | 2 + 6 | 838 + 1 527 | 19 + 33 | 2 + 4 | risk engine; CVSS v2/v3/v4 calculators |
| `intel` | 2 | 656 | 23 | 1 | NVD, EPSS, KEV, CWE feed sync |
| `schema_steps` | 5 | 320 | 5 | 0 | idempotent DDL that `create_all` cannot express |
| `data` | 3 | 460 | 10 | 0 | ATT&CK and framework catalogues |
| `features` | 1 + 21 packages | — | — | — | optional modules; largest: `sentinel` (24 files), `events` (19 + parsers 12 + store 3 + vql 10), `detection` (18), `tip` (15), `soar` (14) |
| `i18n/` | — | — | — | — | JSON catalogues (de, en, es, fr, it); not a Python package |

The 23 feature packages: `attack_paths`, `bizservices`, `cases`, `changes`, `cloud`, `dashboards`, `detection`, `dns_review`, `easm`, `events`, `grc`, `hunting`, `identity`, `intel_plus`, `ip_blocking`, `remediation_plus`, `sbom`, `secrets_exposure`, `sentinel`, `soar`, `tip`, `ueba`, `xdr`. How they plug in: [architecture, section 4](architecture.md#4-optional-module-system).

### 6.2 Other analysed packages

| Package | Files | Lines | Role |
|---|---|---|---|
| `integrations/veyrs-agent` | 2 | 2 841 | execution agent (1.5.1) and its EASM helper |
| `integrations/fleet-import` | 1 | 190 | inventory collector |
| `scripts` | 11 | 3 030 | Python tooling (link checks, collectors, generators, OSV check) |
| `site`, `site/devref`, `site/web` | 2 + 4 + 1 | 1 253 + 2 699 + 1 143 | Docs Center, developer reference, product site |
| `tests` | 267 | 65 030 | test suite and support modules |
| `tools` | 1 | 904 | NetBox explorer |
