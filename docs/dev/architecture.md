---
title: System architecture
purpose: See how the VEYRS processes, packages and external systems fit together, where the authentication boundaries are, which packages everything depends on, how optional modules plug in, and how an installation is laid out at runtime.
scope: Component architecture (diagram A), package dependencies and import cycles (diagram B), the optional-module system, deployment architecture (diagram G). Request-level behaviour is in execution-flow, data movement in data-flow.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/main.py, backend/veyrs/api/v1/__init__.py, backend/veyrs/modules.py, backend/veyrs/security/deps.py, backend/veyrs/security/agent_auth.py, backend/veyrs/features/sentinel/api.py, infrastructure/nginx-veyrs-web.conf, infrastructure/nginx-veyrs-docs.conf, docker/compose.yaml, backend/veyrs/services/jobs.py, backend/veyrs/services/background_jobs.py, backend/veyrs/schema_steps/__init__.py, backend/veyrs/features/events/__init__.py, backend/veyrs/features/events/buffer.py, backend/veyrs/features/events/config.py, backend/veyrs/features/xdr/__init__.py, backend/veyrs/config.py, backend/veyrs/cli.py, infrastructure/nginx-veyrs-console.conf, infrastructure/systemd/veyrs-api.service, infrastructure/systemd/veyrs-modules-sync.service, infrastructure/systemd/veyrs-ingest-worker.service, integrations/systemd/veyrs-intel-sync.service, integrations/veyrs-agent/veyrs_agent.py, site/devref/data/diagram.json]
related: [dev/overview.md, dev/execution-flow.md, dev/data-flow.md, dev/security.md, architecture/c4.md, architecture/dependencies.md, architecture/deployment.md, functional/modules.md]
---

# System architecture

> Analysed at commit `61ba3b8` (VEYRS 0.92.2, 2026-12-20), the base of release 0.93.0; the release's own changes on top of it were checked in the 0.93.0 tree: every citation into a file they touch was re-read and re-numbered. First written at `07c93fe` (0.90.1). Diagrams are drawn from the code; the import counts and cycles come from the generated reference of the same commit. The interactive component diagram, whose every arrow is checked against the import graph at build time, is dev-diagram.html.

## 1. Shape of the system

One Python package (`veyrs`) is deployed as several processes: the uvicorn API, CLI commands started by systemd timers, and long-running module workers. All of them share the same models, services and configuration and meet only in PostgreSQL and Redis. A static console and a remote execution agent are the two clients that ship with the product. **Verified**: `create_app`, `cli.main`, unit inventory.

## 2. Diagram A: component architecture

Dashed boxes are trust boundaries. Click a node to open its code page.

```mermaid
flowchart LR
  subgraph EXT["Outside the installation"]
    U(("Operator browser"))
    S(("Script / integration"))
    AG["Execution agent<br/>integrations/veyrs-agent"]
    FEEDS["NVD, EPSS, KEV, CWE"]
    TP["Scanners, CMDB, ITSM,<br/>AI providers, SMTP, vault"]
    SL["Syslog senders"]
  end
  subgraph NODE["App node"]
    NG["nginx :80/:443<br/>console + /api/ proxy"]
    subgraph API["uvicorn 127.0.0.1:8000, 4 workers"]
      MW["Middleware<br/>CORS, context, rate limit, background jobs"]
      AUTHN{"get_principal<br/>JWT or API key"}
      AGAUTH{"agent token<br/>security/agent_auth"}
      RT["api/v1 routers<br/>+ feature routers"]
      GUARD{"require() + module_guard"}
      SVC["services/*<br/>correlation, risk, SLA, ticketing"]
      IMP["services/importers"]
    end
    subgraph BG["systemd timers and workers (CLI)"]
      JOBS["jobs run-due (60 s)"]
      TICK["sync-intel.sh tick"]
      WRK["ingest-syslog, ingest-worker,<br/>soar-worker, sentinel-responder"]
      RECON["modules sync-units (root)"]
    end
  end
  subgraph DATA["Database node"]
    PG[("PostgreSQL 15<br/>RLS: veyrs.current_org")]
    RD[("Redis")]
  end
  U -->|HTTPS| NG
  S -->|"X-API-Key"| NG
  AG -->|"HTTPS poll"| NG
  NG --> MW --> RT
  RT --> AUTHN
  RT --> AGAUTH
  AUTHN --> GUARD --> SVC
  RT --> IMP --> SVC
  AGAUTH --> IMP
  SVC -->|"set_tenant + ORM"| PG
  MW -->|"rate-limit windows"| RD
  TICK -->|httpx| FEEDS
  SVC -->|httpx| TP
  SL -->|"UDP/TCP 5514"| WRK
  WRK -->|"XADD / XREADGROUP"| RD
  WRK --> PG
  JOBS --> PG
  TICK --> SVC
  RECON -->|"start/stop units"| WRK
  click MW "dev-f-backend-veyrs-main-py.html#fn-create_app"
  click AUTHN "dev-f-backend-veyrs-security-deps-py.html#fn-get_principal"
  click AGAUTH "dev-f-backend-veyrs-security-agent-auth-py.html#fn-get_agent"
  click RT "dev-f-backend-veyrs-api-v1-init-py.html"
  click GUARD "dev-f-backend-veyrs-security-deps-py.html#fn-require"
  click SVC "dev-f-backend-veyrs-services-correlation-py.html#fn-process_finding"
  click IMP "dev-f-backend-veyrs-services-importers-init-py.html#fn-run_import"
  click JOBS "dev-f-backend-veyrs-services-jobs-py.html#fn-run_due"
  click TICK "dev-f-backend-veyrs-services-tick-py.html#fn-run_maintenance"
  click WRK "dev-f-backend-veyrs-features-events-worker-py.html#cls-Worker"
  click RECON "dev-f-backend-veyrs-services-jobs-py.html"
  click AG "dev-f-integrations-veyrs-agent-veyrs-agent-py.html"
```

| Element | Responsibility | Evidence |
|---|---|---|
| Frontend | Static console; every call goes through `/api/v1` | frontend mapping |
| Reverse proxies | Fleet reverse proxy (TLS) → node nginx `listen 80` (+ `listen 443 ssl` written by `veyrs tls-sync`) → `127.0.0.1:8000` | nginx |
| Backend | FastAPI app, 907 operations in the route table collected at 07c93fe plus 21 added by 0.92.x and 0.93.0 ([list](api.md#operations-added-after-the-route-table)) | endpoints |
| Authentication boundary 1 | Users and API keys: `get_principal` (bearer JWT or `X-API-Key`), then `require` per route | deps.py:211 |
| Authentication boundary 2 | Agents: agent token and lease token (header `X-Agent-Lease` only since 0.93.0), `security/agent_auth.py` | `get_agent` |
| Authentication boundary 3 | `/metrics`: separate bearer token, 404 when absent in production | `main.py:139` |
| Unauthenticated surface | 14 operations without a principal in `routes.json`: login, refresh, password reset, SSO/OIDC, ITSM and SOAR inbound webhooks, Sentinel blocklist feed, `/healthz`, `/readyz`, `/metrics`; 0.93.0 adds a 15th, the Sentinel feed with its token in `Authorization` (`feed_public_header`); the endpoint inventory classes the webhooks and the feed as authenticated inside the handler (**Needs manual verification**, reviewed in [Security](security.md)) | endpoints, public |
| Tenant boundary | RLS policy `veyrs_tenant_isolation` on 236 tables; the API refuses to start in production under a role with `rolsuper` or `rolbypassrls` | `rls_bypass_problem`, tables |
| Scheduler | systemd timers, no in-process scheduler; jobs serialised by `pg_try_advisory_lock` | `run_job` |
| Workers | Event ingest (Redis Streams), SOAR, Sentinel responder | `Worker` |
| Modules/plugins | 7 built-in sections + 21 feature packages behind `module_guard` | [section 4](#4-optional-module-system) |
| External systems | Feeds, scanners, CMDB, ITSM, AI, SMTP, Telegram, vault | [data-flow](data-flow.md) |

## 3. Diagram B: package dependencies

Edge label = number of modules in the source package that import the target package, imports inside functions included, edges below 3 hidden (taken from the module dependency graph). The 21 feature packages are aggregated into one node; their sums count only visible edges.

```mermaid
flowchart LR
  API["veyrs.api (39 files)"]
  FEAT["veyrs.features.* (21 packages)"]
  EVT["veyrs.features.events"]
  CORE["veyrs core<br/>config, db, modules, cli, i18n"]
  SVC["veyrs.services"]
  SEC["veyrs.security"]
  MOD[("veyrs.models")]
  ENG["veyrs.engines"]
  INT["veyrs.intel"]
  I18N["veyrs.i18n"]
  API -->|130| SVC
  API -->|59| SEC
  API -->|33| MOD
  API -->|10| CORE
  API -->|5| I18N
  FEAT -->|140| CORE
  FEAT -->|133| SVC
  FEAT -->|98| MOD
  FEAT -->|14| SEC
  FEAT -->|36| EVT
  SVC -->|131| MOD
  SVC -->|44| CORE
  SVC -->|32| SEC
  SVC -->|3| ENG
  SEC -->|13| CORE
  SEC -->|8| MOD
  SEC -->|6| SVC
  CORE -->|26| SVC
  CORE -->|6| SEC
  CORE -->|3| MOD
  INT -->|6| SVC
  click API "dev-p-backend-veyrs-api-v1.html"
  click FEAT "dev-p-backend-veyrs-features.html"
  click EVT "dev-p-backend-veyrs-features-events.html"
  click CORE "dev-p-backend-veyrs.html"
  click SVC "dev-p-backend-veyrs-services.html"
  click SEC "dev-p-backend-veyrs-security.html"
  click MOD "dev-p-backend-veyrs-models.html"
  click ENG "dev-p-backend-veyrs-engines.html"
  click INT "dev-p-backend-veyrs-intel.html"
```

Reading: `api` and `features` are the top layer; `services` is the shared business layer; `models` is the most-imported package; `core` ↔ `services` and `security` ↔ `services` point both ways, which is where the cycles below come from.

### 3.1 Critical dependencies (highest fan-in)

From Most-called functions. A change to one of these reaches every caller listed on its page.

| Function | Callers | Why it matters |
|---|---|---|
| `veyrs.db.set_tenant` | 974 | binds `veyrs.current_org`; an error here empties or leaks every RLS read |
| `veyrs.services.audit.record` | 218 | the audit trail of every administrative write; fail-closed for security-relevant actions since 0.93.0 |
| `veyrs.security.deps.audit_actor` | 129 | who/where/correlation id for audit rows |
| `veyrs.modules.is_enabled` | 90 | effective state of every optional module |
| `veyrs.security.secrets.encrypt` / `decrypt` | 62 / 53 | every stored credential |
| `veyrs.services.importers.run_import` | 42 | the single ingestion pipeline for scanner data |
| `veyrs.modules.registry` | 34 | module discovery |
| `veyrs.security.scope.refuse_if_restricted` | 38 | team-scope enforcement on estate-wide endpoints |
| `veyrs.engines.risk.evaluate` | 32 | every risk score |
| `veyrs.services.net_guard.check_url` | 28 | outbound URL policy (SSRF guard); clients built with `guard=True` also pin the judged address at connect time (`guarded_transport`, 0.93.0) |

### 3.2 Circular dependencies

The analyser finds **7 strongly connected components** in the module import graph of the 0.93.0 build (9 at 0.91.0; findings, cycles). Most are broken at runtime by function-level imports, which still couple the modules.

| Size | Modules (abridged) | Where the loop closes (examples read in the code) |
|---|---|---|
| 41 | `cli`, `security.deps`, `security.tenant_guard`, `services.agents`, feature modules of detection, events, intel_plus, sbom, sentinel, soar, tip | `cli` imports every worker; the workers import back into the core |
| 22 | `db`, `models`, `modules`, `engines.risk`, `security.scope/secrets/secret_vault`, `services.correlation/dedupe/risk/sla/ticketing/autoticket/workflow/...` | `db` imports `services.correlation` inside `before_commit` (db.py:120); `correlation` imports `autoticket` and `workflow` late to avoid `workflow → ticketing → correlation` (correlation.py:790) |
| 5 | `services.cmdb`, `netbox_reader`, `netbox_template`, `synced_fields`, `team_import` | CMDB sync and team import share helpers |
| 3 | `features.attack_paths.builder/service`, `features.bizservices.service` | — |
| 2 × 3 | `sentinel.actions`↔`sentinel.peer`; `ai.providers`↔`ai.token_auth`; `grc.evidence`↔`grc.service` | — |

## 4. Optional-module system

Defined in `backend/veyrs/modules.py`. **Verified**. Operator view (switching, dependencies, what stays when off): [Optional modules](../functional/modules.md).

| Concept | Implementation |
|---|---|
| Declaration | A feature package `features/<key>/__init__.py` exports `MODULE = ModuleSpec(...)` (`ModuleSpec`); 7 older sections (`ai`, `compliance`, `risk_register`, `reports`, `agents`, `cmdb`, `knowledge`) are `BUILTIN_MODULES`, default on (modules.py:113) |
| Discovery | `_discover` iterates `features.__path__`, rejects duplicate keys and unknown `depends`; cached by `registry` |
| Spec fields | `routers`, `models`, `global_tables`, `jobs` (`JobSpec`), `units`, `console`, `schema_steps`, `hooks`, `depends`, `default_enabled` — all dotted strings, resolved on demand by `resolve` |
| State | `installation_settings['modules'] = {"enabled": {key: bool}}`; read by `load_state_strict`, cached 30 s per process; written by `set_state` |
| Effective state | `is_enabled` = own switch AND every dependency enabled; an unreadable state means defaults, never "all on" |
| API gating | Every feature router is mounted even while off, behind `module_guard`, which answers 404 `module_disabled` (`modules.py:289`); the mount loop is `api/v1/__init__.py:80`; built-ins use `_gate` with optional path prefixes |
| Jobs | `services.jobs.run_due` runs only enabled modules' jobs |
| Units | `veyrs modules sync-units` (root, 60 s) starts/stops `units`; each unit also has `ExecCondition=... modules is-enabled <key>` (ingest worker) |
| Schema | `models` are imported before `create_all` so a disabled module keeps its tables; `schema_steps` are appended by `feature_schema_steps` |
| Hooks | `load_hooks`, called first in `create_app`; the CLI loads them after argument parsing, leniently for recovery commands (0.93.0, cli.py:851); hook functions must check `is_enabled` at call time |

Feature packages (key, default, depends): `dashboards` and `intel_plus` default on; all others default off. Dependencies: `cases → detection`, `detection → events`, `easm → agents`, `grc → compliance`, `hunting → events`, `sentinel → events`, `ueba → events`, `xdr → events, detection` (conditional on the packages being present, `xdr/__init__.py:22`). Units: `events` (2 ingest services), `sentinel` (responder timer), `soar` (worker service).

## 5. Diagram G: deployment architecture

Names are roles, not hosts. Ports are the shipped defaults.

```mermaid
flowchart TB
  C(("Clients")) -->|"HTTPS 443"| RP["Fleet reverse proxy"]
  subgraph A1["Primary app node"]
    N1["nginx :80 / :443"] -->|"HTTP 127.0.0.1:8000"| U1["veyrs-api<br/>uvicorn x4"]
    T1["timers: intel-sync, jobs, digest,<br/>modules-sync, diagnose, tls-sync"]
    W1["module workers<br/>ingest-syslog :5514, ingest-worker,<br/>soar-worker, responder"]
    AG1["veyrs-agent (optional)"]
  end
  subgraph A2["Secondary app node"]
    N2["nginx"] --> U2["veyrs-api uvicorn x4"]
    T2["tls-sync (certificate installer)<br/>singletons installed, disabled"]
  end
  subgraph DB["Database node"]
    PG[("PostgreSQL 15 :5432")]
    RD[("Redis :6379")]
    BK["pgdump / pgverify / replcheck timers"]
  end
  SB[("Standby database node<br/>streaming replica")]
  RP --> N1
  RP --> N2
  U1 --> PG
  U2 --> PG
  U1 --> RD
  U2 --> RD
  T1 --> PG
  W1 --> RD
  W1 --> PG
  AG1 -->|"HTTPS /api/v1/agents/self"| RP
  PG -->|"WAL streaming"| SB
```

| Process | Port / socket | Proxy in front | Evidence |
|---|---|---|---|
| nginx | 80, 443 once a certificate is installed; three vhosts: the console (`/` + `/api/` proxy), the product site (which also serves the Docs Center under `/docs-center/` with its own CSP and HSTS since 0.93.0), and the `default_server` (API probes and `/metrics` by IP; every other path answers 301 to the Docs Center, the retired documentation host name included) | fleet reverse proxy | console, product site, default server |
| uvicorn (4 workers) | `127.0.0.1:8000` | node nginx; trusted via `--forwarded-allow-ips` | unit |
| syslog receiver | UDP+TCP 5514 (`syslog_port`) | none | events config |
| PostgreSQL | 5432 (default URL) | none | config.py:89 |
| Redis | 6379 (default URL) | none | config.py:90 |
| Compose console | 8080 (published), 8443 with a certificate | — | docker console.conf |

`/metrics` is served by uvicorn only. The shipped console vhost and the vhost `install.sh` generates proxy `/api/`, `/healthz` and `/readyz` but no `/metrics`, and the Compose console answers `location = /metrics { return 404; }` (console.conf:174); a scraper calls the API port directly with `VEYRS_METRICS_TOKEN`. On disk, apart from temporary files, the API writes only update material: request files in the update spool (`update_spool`, default `/var/lib/veyrs/update-requests`, config.py:211) and staged uploads under `<install>/var/update-uploads` (updates.py:754); in Compose the latter is the `veyrs-var` volume, whose comment says so since 0.93.0 (evidence, documents and generated reports are database rows, compose.yaml:712-714).

Which units each node runs is judged by Diagnostics against the `node_role` setting, `VEYRS_NODE_ROLE` (`config.py:159`). The live placement (two app nodes, one database node, one standby) is **Needs manual verification**; failover steps are in [HIGH_AVAILABILITY.md](../HIGH_AVAILABILITY.md).
