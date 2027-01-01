---
title: Deployment architecture
purpose: Describe the two supported deployment shapes (native with systemd and nginx, and Docker Compose), the HA option for the native shape, and the limits an operator must know before choosing one.
scope: Topology, processes, files, ports and the decisions behind them; step-by-step installation lives in INSTALL.md and the Docker Compose manual, and recovery procedures in DISASTER_RECOVERY.md and HIGH_AVAILABILITY.md.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [install.sh, veyrs-setup.sh, infrastructure/systemd/veyrs-api.service, infrastructure/systemd/veyrs-digest.timer, infrastructure/systemd/veyrs-jobs.timer, infrastructure/systemd/veyrs-modules-sync.timer, infrastructure/systemd/veyrs-tls-sync.timer, infrastructure/systemd/veyrs-diagnose.timer, infrastructure/systemd/veyrs-updater.service, infrastructure/systemd/veyrs-updater.path, infrastructure/systemd/veyrs-docker-updater.path, integrations/systemd/veyrs-intel-sync.timer, integrations/veyrs-agent/veyrs-agent.service, infrastructure/nginx-veyrs-console.conf, infrastructure/nginx-veyrs-docs.conf, infrastructure/nginx-veyrs-web.conf, scripts/publish-sites.sh, infrastructure/backup/veyrs-pgdump.sh, infrastructure/backup/veyrs-replcheck.sh, scripts/sync-intel.sh, backend/veyrs/services/tick.py, backend/veyrs/services/diagnostics.py, backend/veyrs/services/updates.py, backend/veyrs/observability.py, backend/veyrs/main.py, docker/compose.yaml, docker/compose.external-db.yaml, docker/compose.https.yaml, docker/compose.updates.yaml, docker/Dockerfile, docker/console.conf, docker/init.sh, docker/entrypoint.sh, docker/tick.sh, docker/veyrs-docker.sh]
related: [architecture/overview.md, architecture/c4.md, DEPLOYMENT.md, HIGH_AVAILABILITY.md, DISASTER_RECOVERY.md, DOCKER_COMPOSE_MANUAL.md]
---

# Deployment architecture

VEYRS is the same application in every deployment: stateless API processes, one PostgreSQL database, Redis, nginx in front. The shapes differ in who supervises the processes and how many machines are involved. Hostnames and addresses below are examples (`veyrs.example.com`, `192.0.2.0/24`).

## 1. Shapes at a glance

| | Native, single node | Native, split with standby | Docker Compose |
|---|---|---|---|
| Intended for | Small production, labs | Production that must survive a process or host loss | Evaluation, development, a small single node |
| Supervisor | systemd | systemd | Docker (restart policy), `docker/veyrs-docker.sh` |
| Installer | `install.sh` or `veyrs-setup.sh` | `install.sh --skip-postgres --skip-redis` on each app node plus a separately built database node | `docker/veyrs-docker.sh init` then `up`, or `veyrs-setup.sh` |
| Application and database | Same host | Different hosts | One Compose project (or an external PostgreSQL via an overlay) |
| Background work | `veyrs-intel-sync.timer`, `veyrs-digest.timer`, `veyrs-jobs.timer`, `veyrs-modules-sync.timer`, `veyrs-tls-sync.timer`, `veyrs-diagnose.timer` | Intel, digest, jobs and modules-sync timers enabled on the primary node only (`VEYRS_NODE_ROLE`); tls-sync and diagnose on every node | `intel`, `digest`, `jobs`, `ingest-worker`, `soar-worker` in profile `workers` (off by default); `tls` always on |
| Scan agent | `veyrs-agent.service`, copied and enabled by hand (no installer installs it) | Same, on the primary node only | `agent` service in profile `agent` (off by default) |
| TLS | Upstream of nginx, or nginx itself once a web certificate is chosen in the console and written by `veyrs-tls-sync.timer` | Terminated on the front proxy (the node vhosts can also serve the console's certificate) | Upstream of `console`, or `console:8443` with the console's certificate when `VEYRS_HTTPS_BIND` is set (0.57.0) |
| Status | Verified | Verified | Verified |

Status basis: every row was read in the installers, unit files and Compose files of this release. The database tier of the split shape (standby, replication slot, Redis password) is configured by the operator outside the installers; what VEYRS ships for it is `install.sh --skip-postgres --skip-redis`, the backup units and the runbooks in [HIGH_AVAILABILITY](../HIGH_AVAILABILITY.md).

The three properties that make all shapes the same system: the API holds no local state, configuration comes only from environment variables (`VEYRS_*`, listed in [configuration](../reference/configuration.md)), and probes are split into liveness `/healthz` (200 even if the database is gone) and readiness `/readyz` (503 if PostgreSQL or Redis fails).

## 2. Native deployment

### 2.1 Single node

```mermaid
flowchart TB
  proxy["Upstream TLS proxy or load balancer"]
  subgraph host["One Linux host"]
    subgraph web["nginx :80"]
      static["Console files: /var/www/veyrs-console"]
      docsite["Product site /var/www/veyrs-web, Docs Center /var/www/veyrs at /docs-center/: optional, scripts/publish-sites.sh"]
    end
    api["veyrs-api.service: uvicorn 127.0.0.1:8000, 4 workers"]
    t1["veyrs-intel-sync.timer: every minute, hourly work gated"]
    t2["veyrs-digest.timer: hourly"]
    t3["veyrs-jobs, veyrs-modules-sync, veyrs-tls-sync, veyrs-diagnose timers"]
    upd["veyrs-updater.path and service"]
    agent["veyrs-agent.service: optional, installed by hand"]
    pg[("PostgreSQL 15 or newer :5432")]
    rd[("Redis :6379")]
    env[".env: 0600, VEYRS_* settings"]
  end
  proxy -->|"HTTP :80"| web
  web -->|"/api/ /healthz /readyz"| api
  api --> pg
  api --> rd
  t1 -->|"scripts/sync-intel.sh"| pg
  t2 -->|"scripts/send-digest.sh"| pg
  t3 -->|"python -m veyrs"| pg
  env -.-> api
  api -->|"request file in spool"| upd
  agent -->|"HTTPS API"| api
```

**Legend.** Boxes are processes or unit files, cylinders are data stores, the dotted arrow is configuration. The agent normally runs on a host inside the network it scans and reaches the API through the proxy; it is drawn on the node only for the single-node case.

What `install.sh` does (idempotent, never overwrites `.env`): preflight; system packages; Python interpreter choice; PostgreSQL role and UTF8 databases (the distribution's PostgreSQL, major 16 by default where selectable, 15 at minimum); Redis; pinned Python dependencies into `/opt/veyrs/venv`; configuration and secrets in `/opt/veyrs/.env` and the `veyrs` service account; `veyrs init-db`, `veyrs check` and `veyrs bootstrap`; the systemd units; the nginx vhost and console copy; verification against `/healthz`, `/readyz`, an unauthenticated `/api/v1/assets` that must answer 401 or 403, and `/healthz` through nginx on port 80. The units it installs:

| Units | When |
|---|---|
| `veyrs-api.service`, `veyrs-updater.path` (which starts `veyrs-updater.service`), `veyrs-tls-sync.timer`, `veyrs-diagnose.timer` | Always; the API, the path unit and both timers enabled |
| `veyrs-intel-sync.timer`, `veyrs-digest.timer`, `veyrs-jobs.timer`, `veyrs-modules-sync.timer` | Unless `--skip-timers`; a re-run leaves a timer the operator disabled disabled |
| `veyrs-ingest-syslog`, `veyrs-ingest-worker`, `veyrs-soar-worker` services, `veyrs-responder.timer` (with its own `veyrs-responder` user and `/etc/veyrs-responder/credentials.json`) | Always, installed but not enabled: `veyrs-modules-sync` starts the units of the modules that are switched on |
| `veyrs-pgdump`, `veyrs-pgverify`, `veyrs-replcheck` timers and the `veyrs-alert@` hook | Only with `--with-backup-timers`, meant for the database node |

It never installs `veyrs-agent.service` (`integrations/veyrs-agent/`); the agent is copied and enabled by hand. Supported families: Debian/Ubuntu, openSUSE/SLES, RHEL/Rocky/Alma (five images measured, see the `install.sh` header).

```bash
# On the target host, as root, from a checkout or an extracted release at /opt/veyrs.
sudo ./install.sh --dry-run    # print the plan, change nothing
sudo ./install.sh              # interactive; add --unattended and flags for automation
```

| Item | Location | Notes |
|---|---|---|
| Application tree | `/opt/veyrs` | `backend/`, `scripts/`, `docs/` |
| Virtualenv | `/opt/veyrs/venv` | Built from `requirements.txt` |
| Configuration | `/opt/veyrs/.env` | Mode 0600, owner `root:root` (systemd reads it and hands the settings to the services); holds `VEYRS_SECRET_KEY`, `VEYRS_ENCRYPTION_KEY`, `VEYRS_DATABASE_URL`, `VEYRS_REDIS_URL`. Losing the encryption key makes stored third-party credentials unreadable |
| API unit | `/etc/systemd/system/veyrs-api.service` | `uvicorn veyrs.main:app --host 127.0.0.1 --port 8000 --workers 4 --proxy-headers --forwarded-allow-ips=${VEYRS_FORWARDED_ALLOW_IPS}` |
| Timers | `veyrs-intel-sync.timer`, `veyrs-digest.timer`, `veyrs-jobs.timer`, `veyrs-modules-sync.timer`, `veyrs-tls-sync.timer`, `veyrs-diagnose.timer` | Intel `OnCalendar=minutely` (hourly work gated by `veyrs intel-refresh hourly-due` in `scripts/sync-intel.sh`); digest `OnCalendar=hourly`, `RandomizedDelaySec=300`; the others `OnUnitActiveSec` 60 s (30 s for tls-sync). Modules-sync and tls-sync run as `root`; intel-sync, digest, jobs and diagnose as `veyrs` |
| Updater | `veyrs-updater.path` watching `/var/lib/veyrs/update-requests/*.json` | Root half of the in-product update; the API may only drop a request file there |
| nginx vhost | Generated by `install.sh` into the conf directory read out of `nginx.conf` | `server_name` from `SERVER_NAME`; serves the console, proxies `/api/`, `/healthz` and `/readyz` (300 s read timeout, 128 MB body limit), serves the Docs Center that `install.sh` builds under `/docs-center/` and redirects `/documentation` to `DOCS_URL` (default: `/docs-center/`, `install.sh:69`); `/metrics` is not proxied |
| Ports | 80 (nginx), 8000 (loopback only), 5432 and 6379 if local | Firewall is changed only with `--open-firewall` |

The API unit runs as the unprivileged `veyrs` account with no capabilities and is hardened (`NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `MemoryDenyWriteExecute`; only `/opt/veyrs/var` and the update spool `/var/lib/veyrs/update-requests` writable). The root half of an update is the separate `veyrs-updater.service`.

The files under `infrastructure/` (`nginx-veyrs-console.conf`, `nginx-veyrs-docs.conf`, `nginx-veyrs-web.conf`, the units' `Documentation=` lines, the default `REMOTE_HOST` of `veyrs-pgdump.sh`) are the reference installation's own copies and carry its names. On that installation the product-site vhost (`nginx-veyrs-web.conf`) serves the product site from `/var/www/veyrs-web` and the Docs Center under `/docs-center/` (`alias /var/www/veyrs/`), both built and swapped in by `scripts/publish-sites.sh`; the console vhost serves the same tree under its own `/docs-center/` and its `/documentation` answers a same-host 302 there, so operators stay on the console host name. `nginx-veyrs-docs.conf` is the node's `default_server`: it no longer serves files, answers every documentation path of the retired documentation host with a 301 to the same path under `/docs-center/`, proxies `/api/` and the probes, and is the only shipped vhost that proxies `/metrics` (with an address allowlist). Edit them before using them elsewhere; `install.sh` does not install these vhosts, it writes its own console vhost. Builders and publication: [sites](../frontend/sites.md).

The proxy trust chain matters: uvicorn believes `X-Forwarded-For` only from the addresses in `VEYRS_FORWARDED_ALLOW_IPS` (default `127.0.0.1`, the local nginx). Behind a second proxy, add its address in `.env`, otherwise every user is recorded and rate-limited as that proxy.

Guided alternative: `sudo bash veyrs-setup.sh` asks every question up front, verifies the release signature (`SHA256SUMS.sig` against the copy of `release/allowed_signers` embedded in the script), refuses an external database role that is a superuser or has `BYPASSRLS`, and then drives `install.sh` (native) or `docker/veyrs-docker.sh` (Docker). It passes answers by environment, never by argument.

### 2.2 Split deployment with a standby (HA)

This is the production shape of the reference installation, operated per [HIGH_AVAILABILITY](../HIGH_AVAILABILITY.md). It works because an application node keeps no state of its own (see the table below), and because the database and its backups live on other machines than the application.

```mermaid
flowchart TB
  users["Users and agents"]
  fp["Front proxy: TLS, upstream with passive health checks"]
  users --> fp
  subgraph appA["App node A: VEYRS_NODE_ROLE=primary, takes traffic"]
    nA["nginx"]
    apiA["veyrs-api"]
    agA["veyrs-agent"]
    itA["intel-sync, digest, jobs and modules-sync timers"]
  end
  subgraph appB["App node B: VEYRS_NODE_ROLE=secondary, used when A is down"]
    nB["nginx"]
    apiB["veyrs-api"]
    agB["veyrs-agent: disabled or absent"]
    itB["intel-sync, digest, jobs, modules-sync: disabled"]
  end
  subgraph dbn["Database node"]
    pgP[("PostgreSQL primary")]
    rdP[("Redis with requirepass")]
  end
  subgraph sb["Standby node"]
    pgS[("PostgreSQL streaming standby")]
  end
  fp -->|"preferred"| nA
  fp -.->|"on failure"| nB
  nA --> apiA
  nB --> apiB
  apiA --> pgP
  apiB --> pgP
  apiA --> rdP
  apiB --> rdP
  pgP -->|"physical replication slot"| pgS
```

**Legend.** Solid arrows are normal traffic; the dotted arrow is the failover path in the proxy. Subgraphs are machines (containers or VMs). Node A is also the **singleton host**: the agent, the intelligence tick, the digest, the module jobs tick and the module reconciler run on exactly one node, because two agents claim the same jobs and two feed syncs compete for one NVD rate limit. Settings > Platform > Diagnostics compares each node's units with its `VEYRS_NODE_ROLE` and reports a singleton running on both nodes (`UNIT_RULES`, `backend/veyrs/services/diagnostics.py:90-122`). `veyrs-tls-sync.timer` and `veyrs-diagnose.timer` run on both.

| Property | State |
|---|---|
| App node loss | Automatic: the proxy retries the surviving node; no DNS change |
| Why no sticky sessions | Sessions are `refresh_tokens` rows, access tokens are JWTs signed with a shared secret, rate limits are in shared Redis, uploads are processed in memory |
| Routing mode | Primary plus `backup` in the front proxy's upstream (per `HIGH_AVAILABILITY.md`, since 2026-08-18): traffic goes to A unless it is down. Both node vhosts list every console name, so either node answers for any of them (`tests/test_console_vhost_names.py`) |
| Database loss | Outage until an operator promotes the standby (manual, four steps) or restores a dump. Automatic promotion is deliberately absent: two primaries cannot be reconciled |
| Redis | Single instance on the database node; **not replicated**. Holds rate-limit windows, the per-source lockout counters, delivered MFA codes, OIDC flow and hand-off state, RADIUS challenges and, with the `events` module, the ingest streams (`security/ratelimit.py`, `security/lockout.py`, `security/mfa_delivery.py:87`, `services/oidc_auth.py:244`, `services/radius_auth.py:374`, `features/events/buffer.py:94`). Losing it fails e-mail and Telegram MFA and SSO sign-in until it returns |
| Singleton failover | Manual: set `VEYRS_NODE_ROLE=primary` on node B and enable the agent and the four singleton timers there if A is lost for long (the commands are in `HIGH_AVAILABILITY.md` and printed by Diagnostics) |
| Backups | With `install.sh --with-backup-timers` on the database node: nightly logical `pg_dump` as the PostgreSQL superuser (02:15), copied off-host with SHA-256 verification; weekly restore proof (Sunday 04:30); replication-slot check every 15 minutes. Each unit names `OnFailure=veyrs-alert@%n.service` |
| Local test database | Each node keeps its own, never pointed at the production database (`VEYRS_TEST_DATABASE_URL`) |

> [!WARNING]
> Never take a backup with `pg_dump` as the application role. Row level security is forced on every tenant table, so the dump stops at the first of them ("query would be affected by row-level security policy") and leaves a truncated file with a normal name (`infrastructure/backup/veyrs-pgdump.sh` header). Use the shipped scripts (`infrastructure/backup/veyrs-pgdump.sh`, `scripts/backup.sh`, `docker/veyrs-docker.sh backup`), which dump as the superuser and verify.

On 2026-11-17 a read-only inspection of the reference installation's two application nodes found node A running `veyrs-api`, `veyrs-agent`, `veyrs-intel-sync.timer` and `veyrs-digest.timer`, and node B running only `veyrs-api`; both answered `/readyz` with database and Redis `ok`. `HIGH_AVAILABILITY.md` records that its standby and all application and database containers shared one physical host.

Build steps for an app node in this shape:

```bash
# On each application node, as root, from the release tree in /opt/veyrs.
# Supply DB_PASSWORD and REDIS_PASSWORD as environment variables (see
# ./install.sh --help), not as arguments, which are visible in ps(1).
sudo ./install.sh --skip-postgres --skip-redis \
  --db-host db.example.com --db-name veyrs --db-user veyrs \
  --redis-host db.example.com
```

The database node needs PostgreSQL 15 or newer with an application role that is neither a superuser nor `BYPASSRLS` (a plain `CREATE ROLE ... LOGIN` is `NOSUPERUSER NOBYPASSRLS`; `install.sh` creates it that way and does not inspect an existing role), `pg_hba.conf` entries per app node (one `/32` each), Redis with a password, and the same `VEYRS_SECRET_KEY` and `VEYRS_ENCRYPTION_KEY` in every node's `.env`. See `INSTALL.md` section 2 for the database-side commands.

## 3. Docker Compose deployment

```mermaid
flowchart TB
  op["Operator: docker/veyrs-docker.sh"]
  subgraph net["Compose network veyrs: bridge, subnet from VEYRS_SUBNET"]
    console["console: nginx 8080, the only published port, 127.0.0.1 by default"]
    api["api: uvicorn, 4 workers, port 8000 not published"]
    init["init: one-shot init-db and bootstrap"]
    pg["postgres 15: superuser postgres, app role NOBYPASSRLS"]
    rd["redis 7: no volume"]
    tls["tls: renders the web certificate every 30 s"]
    subgraph wk["profile workers"]
      intel["intel: tick every 60 s, hourly work gated"]
      digest["digest: tick every 3600 s with 300 s jitter"]
      jobs["jobs, ingest-worker, soar-worker"]
    end
    subgraph ag["profile agent"]
      agent["agent: nuclei 3.11.1, empty allowlist means no targets"]
    end
  end
  vol1[("veyrs-pgdata")]
  vol2[("veyrs-var")]
  vol3[("veyrs-agent-home")]
  vol4[("veyrs-tls")]
  op --> console
  console -->|"/api/"| api
  init -->|"service_completed_successfully"| api
  init --> pg
  api --> pg
  api --> rd
  intel -->|"scripts/sync-intel.sh"| pg
  digest -->|"scripts/send-digest.sh"| pg
  agent -->|"http://api:8000"| api
  pg --- vol1
  api --- vol2
  agent --- vol3
  tls --- vol4
  console --- vol4
```

**Legend.** Subgraphs `workers` and `agent` start only when their Compose profile is selected. Cylinders are named volumes; `veyrs-var` is also mounted by the worker containers. `init` is the only container that holds the PostgreSQL superuser credentials. Every VEYRS container except `init` (`api`, `console`, `tls`, the workers and `agent`) uses the `x-hardening` block: `read_only`, `cap_drop: ALL`, `no-new-privileges` and a tmpfs `/tmp`; `init` runs as root with `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETUID` and `SETGID` only, chowns `/opt/veyrs/var` and re-executes itself as uid 10001.

```bash
# On a Docker host with the compose plugin, as a user allowed to run docker,
# from the repository root.
docker/veyrs-docker.sh init              # writes docker/.env (0600) with generated secrets
docker/veyrs-docker.sh up                # builds or pulls, starts, waits for /readyz
docker/veyrs-docker.sh up --with-workers # also intel, digest, jobs and the module workers (needed for real use)
docker/veyrs-docker.sh status            # health plus which background work is NOT running
```

| Decision | Why | Source |
|---|---|---|
| Application role is not a superuser | `POSTGRES_USER=veyrs` would make it one, and a superuser bypasses RLS silently. The superuser is `postgres`; `docker/initdb.d/10-app-role.sh` creates the role `NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS` | `docker/compose.yaml`, `docker/initdb.d/10-app-role.sh` |
| Only `console` publishes a port | Makes the console's pinned address a trustworthy value for `VEYRS_FORWARDED_ALLOW_IPS`; with the API port open, any caller could forge a source address and defeat the auth rate limit | `docker/compose.yaml` (`api.expose`) |
| Superuser credentials reach `init` only | A long-lived network-facing process must not hold credentials that bypass tenant isolation | `docker/compose.yaml` (`init.environment`) |
| Workers reuse the host scripts | The feed order has one home: `scripts/sync-intel.sh` | `docker/compose.yaml`, `docker/tick.sh` |
| `workers` and `agent` are off by default | A first `up` would start a multi-hour NVD pull; the agent sends traffic to third parties | `docker/compose.yaml` header |
| External database overlay | `VEYRS_COMPOSE_OVERLAYS=compose.external-db.yaml` points the stack at a PostgreSQL outside Compose; the role is checked and refused if it is a superuser or has `BYPASSRLS` | `docker/compose.external-db.yaml`, `veyrs-setup.sh` |
| Images | `veyrs` (API, init, workers), `veyrs-console` (nginx plus static console), `veyrs-agent`; `python:3.11-slim-trixie` and `nginx:1.28-alpine` bases pinned by digest; the agent image adds nuclei 3.11.1, checked by SHA-256 | `docker/Dockerfile` |

More of the same decisions, as built: the console's address is pinned (`VEYRS_CONSOLE_IP`, default `172.29.0.10`) because uvicorn believes `X-Forwarded-For` from exactly that address plus any `VEYRS_FRONT_PROXY_IPS` (`docker/compose.yaml:368,444`); the application itself reads only `request.client.host`, never the header. HTTPS does not change this: `VEYRS_HTTPS_BIND` adds a second published port on `console` only. Redis has no volume because rate-limit windows are derivable. The `intel` and `digest` loops are ticks, not schedules (`docker/tick.sh`, `intel` every 60 s plus up to 5 s, `digest` every 3600 s plus up to 300 s, `docker/compose.yaml:542,575`): the intel loop runs the hourly work once 55 minutes have passed since the last tick (`intel-refresh hourly-due`, `scripts/sync-intel.sh:76-82`), and the cadence lives in `organizations.settings.intel_schedule` and `.digest`, which the console edits.

What is missing while a profile is off (`veyrs-docker.sh status` prints this from what is actually running):

| Absent | Consequence |
|---|---|
| `intel` | CVE/EPSS/KEV data never refreshes and SLA deadlines stop elapsing; the hourly maintenance (notification dispatch, agent lease reaping, risk-acceptance expiry, retention) does not run. The platform keeps scoring against intelligence frozen on install day; the console's intelligence health panel shows the tick as never run (`GET /intel/health`, `frontend/console/app.js:7236-7242`). |
| `digest` | No digest e-mail goes out; notification rows are still written (and e-mailed by the intel tick's dispatch step if `intel` runs). |
| `jobs`, `ingest-worker`, `soar-worker` | Module jobs never run; security events posted to the ingest queue wait in Redis and are not stored; SOAR playbook runs advance only on the jobs tick (every 60 s instead of 15 s), and not at all without `jobs`. |
| `agent` | Not needed to scan from this server since 0.111.0 (the `scanner` service, turned on in the console, does it). Without either, no scans originate here. Jobs queue and their leases are reaped. |

Container-specific limits: an empty `VEYRS_SECRET_KEY` makes `entrypoint.sh` refuse to start (with several workers each would sign tokens with a different random key). The only file the application writes in `veyrs-var` is the staging area of an update uploaded from the console (`var/update-uploads`, `services/updates.py:760`); uploaded documents are stored as extracted text in the database and the original bytes are discarded (`documents.storage_key` is never written), and reports are rendered in memory, as the volume comment in `docker/compose.yaml` says since 0.93.0. The in-product update (`veyrs-updater`) is the native-install mechanism; on Docker, `veyrs-setup.sh` adds the overlay `docker/compose.updates.yaml` and installs the host's root `veyrs-docker-updater.path`: the console queues the uploaded package into `/opt/veyrs-docker/updates/` (then the upload area is there, not in `veyrs-var`) and the host unit applies it. Pulling new images by hand still works. `VEYRS_HTTPS_BIND` adds `docker/compose.https.yaml`, which publishes the console's port 8443.

## 4. Choosing a shape

| Requirement | Choose |
|---|---|
| Try the product in ten minutes | Compose, with `--with-workers` if you want data to age forward |
| One server, accept a short outage on failure | Native single node, backups scheduled |
| Survive loss of a process or one application host | Native split with a standby |
| Air-gapped host | Compose with the offline image bundle (`docker/veyrs-docker.sh load FILE`), or native with `--skip-timers` and a way to load intelligence |
| Kubernetes | Not shipped. The API is stateless and probe-separated, but there is no chart and no secret-management story beyond an `.env` file |

## 5. Limits

| Limit | Detail | Severity |
|---|---|---|
| Database is a single point of failure | One PostgreSQL primary; promotion of the standby is manual; Redis is not replicated | High |
| Standby independence is not guaranteed | Per `HIGH_AVAILABILITY.md` the standby, the off-host dump copy and the backup datastore may share one physical host; check where each actually lives before relying on it | High |
| No migration tool | `init-db` and `sync-schema` add tables, columns, indexes and foreign keys and widen text columns. Drops, renames, narrowing and NOT NULL columns without defaults on non-empty tables are manual (`cli.sync_columns` prints the DDL). `migrations/` holds only a README | Medium |
| Background work depends on the hourly tick | `scripts/sync-intel.sh` (the intel timer, or the Compose `intel` service) runs the due feeds, the SLA sweep and `veyrs maintenance`: notification dispatch, agent lease reaping and silent-agent marking (skipped while the `agents` module is off), risk-acceptance expiry, late-CVE relinking and retention pruning (`services/tick.py:188-259`). Without it none of these happen, and the Compose `workers` profile is off by default. The console shows the tick's state on the Threat Intel page (`GET /intel/health`, `tick`, stale after `VEYRS_TICK_STALE_MINUTES`, default 180) and Diagnostics reports a timer that stopped firing | Medium |
| Some syncs run only on request | Scanner-connector sync, asset-source (CMDB) sync and the ITSM status pull have no timer or tick step: they run when a route is called (`api/v1/integrations.py`, `api/v1/cmdb.py`). Module jobs (`veyrs-jobs.timer`) cover only the optional modules' own connectors | Low |
| Singleton jobs are bound to one node | If node A is lost for long, an operator must promote node B (see the HA table) | Medium |
| No push alerting for application units | Only the opt-in backup units name an `OnFailure=` hook (`veyrs-alert@`). A failed API, tick or agent unit is visible in `systemctl --failed`, the Threat Intel page and Diagnostics, but nothing sends a message; `scripts/sync-intel.sh` records that the intel sync once failed three nights in a row unseen | Medium |
| Self-update is per node | Native: `veyrs-updater` on each node. Docker: `veyrs-docker-updater.path` on the host, installed by `veyrs-setup.sh` | Low |
| Metrics are per worker | `/metrics` reflects whichever of the 4 workers answered; `veyrs_build_info` carries the worker's pid (`observability.py`). It answers 404 in production unless `VEYRS_METRICS_TOKEN` (`metrics_token`) is set and sent as a bearer token (`main.py:140-164`). Neither the console vhost written by `install.sh` nor the container `console` proxies it; scrape the API directly or through the `default_server` vhost's allowlisted `/metrics` location (`infrastructure/nginx-veyrs-docs.conf`) | Low |

## 6. Verifying a deployment

```bash
# On an application node, as root. Native install.
systemctl is-active veyrs-api
systemctl list-timers 'veyrs*' --no-pager
curl -fsS http://127.0.0.1:8000/healthz
curl -fsS http://127.0.0.1:8000/readyz        # 503 here means PostgreSQL or Redis is unreachable
cd /opt/veyrs && set -a && . ./.env && set +a && venv/bin/python -m veyrs check
venv/bin/python -m veyrs intel-due            # which feeds are due now and why
```

```bash
# On the Docker host, from the repository root.
docker/veyrs-docker.sh status
docker/veyrs-docker.sh cli check
```

An unauthenticated API call must return 401, not data: `curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8000/api/v1/auth/me`.

## Sources

- `install.sh`, `veyrs-setup.sh`, `INSTALL.md`
- `infrastructure/systemd/*`, `integrations/systemd/*`, `integrations/veyrs-agent/veyrs-agent.service`, `infrastructure/nginx-veyrs-*.conf`, `infrastructure/backup/*`
- `docker/compose.yaml`, `docker/compose.external-db.yaml`, `docker/compose.https.yaml`, `docker/compose.updates.yaml`, `docker/Dockerfile`, `docker/console.conf`, `docker/init.sh`, `docker/entrypoint.sh`, `docker/tick.sh`, `docker/veyrs-docker.sh`
- `scripts/sync-intel.sh`, `backend/veyrs/services/tick.py`, `backend/veyrs/services/diagnostics.py`, `backend/veyrs/observability.py`, `backend/veyrs/main.py`
- `docs/HIGH_AVAILABILITY.md` (operator-side configuration of the front proxy, database node and standby)
- Read-only inspection of both application nodes of the reference installation, 2026-11-17 (the dated observation in section 2.2)
