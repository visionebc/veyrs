---
title: Technical requirements
purpose: State what a VEYRS installation needs to run and which limits and guarantees it enforces once running.
scope: Platform, sizing, network, TLS, configuration gates, authentication methods and non-functional limits; installation steps and operations live in INSTALL.md and the system manual.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [pyproject.toml, requirements.txt, install.sh, veyrs-setup.sh, backend/veyrs/config.py, backend/veyrs/db.py, backend/veyrs/cli.py, backend/veyrs/security/ratelimit.py, backend/veyrs/security/lockout.py, backend/veyrs/security/mfa_delivery.py, backend/veyrs/services/radius_auth.py, backend/veyrs/services/updates.py, backend/veyrs/services/tick.py, backend/veyrs/services/intel_schedule.py, backend/veyrs/api/v1/auth.py, backend/veyrs/main.py, infrastructure/systemd/veyrs-api.service, infrastructure/nginx-veyrs-docs.conf, infrastructure/backup/veyrs-pgdump.sh, docker/compose.yaml, docker/env.example, docker/veyrs-docker.sh, scripts/backup.sh]
related: [operations/installation.md, SYSTEM_MANUAL.md, DEPLOYMENT.md, api/guide.md, reference/configuration.md]
---

# Technical Requirements

This page lists what a VEYRS installation needs in order to run: operating system, runtime, database, cache, hardware, network, TLS and configuration. It also lists what the product guarantees once it runs: rate limits, lockout, audit, retention and availability. It describes release **0.91.0** (`pyproject.toml`, `backend/veyrs/config.py`). Every figure comes from the code or from an existing manual checked against the code, and the source file is named where it helps. For the step-by-step install, read `INSTALL.md` in the repository root. For day-to-day operation, read the [System manual](SYSTEM_MANUAL.md).

## Purpose and scope

VEYRS (Unified Cybersecurity Risk Management) is a FastAPI application on SQLAlchemy 2 and PostgreSQL. It links assets, vulnerabilities, threat intelligence, risk, tickets, SLA, remediation, compliance and audit in one multi-tenant database. Redis holds rate-limit counters, two-factor codes and short-lived state, and, with the optional `events` module, the ingest stream of security events. A static console written in plain JavaScript talks to the API on the same origin.

**VEYRS is:**

- a multi-tenant platform. Tenant isolation is enforced twice: once in the application and once by PostgreSQL row-level security (RLS), which is FORCEd on the tenant tables by `veyrs init-db` and bound per request by `set_tenant` (`backend/veyrs/cli.py`, `backend/veyrs/db.py`);
- usable without Internet access at run time. Outbound calls refresh public intelligence feeds, check for updates and reach integrations you configure. When a feed cannot be reached, VEYRS keeps scoring on the data it already has ([Network requirements](#network-requirements));
- run by systemd units on a host, or by a Docker Compose stack.

**VEYRS is not:**

- a TLS terminator by default. Neither shipped shape listens on HTTPS until a platform administrator installs a web certificate (Settings → Web certificate, since 0.42.0 native and 0.57.0 Docker); otherwise TLS comes from your nginx configuration or from a proxy in front ([TLS and reverse proxy](#tls-and-reverse-proxy));
- a scanner by default. The scan agent (`veyrs-agent`) is a separate, opt-in process; its unit ships in `integrations/veyrs-agent/veyrs-agent.service` and `install.sh` does not install it (the Docker stack runs it with the `agent` profile);
- self-failing-over. Database promotion is manual ([High availability](#high-availability)).

## Deployment shapes

| Shape | How it is installed | Intended use | Processes |
|---|---|---|---|
| Single node, native | `veyrs-setup.sh` (native) or `install.sh` | An installation you operate | `veyrs-api.service` (uvicorn, 4 workers), nginx, PostgreSQL, Redis on one host, plus the timers `veyrs-intel-sync`, `veyrs-digest`, `veyrs-jobs`, `veyrs-modules-sync`, `veyrs-tls-sync`, `veyrs-diagnose` and the root `veyrs-updater.path`; module workers (`veyrs-ingest-syslog`, `veyrs-ingest-worker`, `veyrs-soar-worker`, `veyrs-responder.timer`) are started by `veyrs-modules-sync` only while their module is on |
| HA pair, native | `install.sh` on each application node, with `--skip-postgres` and `--skip-redis` pointing at a database node | Production | Two stateless application nodes, one database node (PostgreSQL and Redis), one streaming standby |
| Docker Compose | `veyrs-setup.sh` (Docker) or `docker/veyrs-docker.sh` | Evaluation, development, a small single node | `postgres`, `redis`, `init`, `api`, `console`, `tls`; optional `intel`, `digest`, `jobs`, `ingest-worker` and `soar-worker` (profile `workers`) and `agent` (profile `agent`) |

The Docker stack keeps the application and its database in one Compose project. For a production installation with a standby, put them on separate hosts (`docker/README.md`, [Docker Compose manual](DOCKER_COMPOSE_MANUAL.md)).

## Platform requirements

### Operating system

Two installers detect the distribution in two different ways.

**`install.sh`** (the native installer) reads `ID` and `ID_LIKE` from `/etc/os-release` and maps them to a family. It does not check the version:

| `ID` or `ID_LIKE` contains | Family | Package manager | Redis unit |
|---|---|---|---|
| `debian`, `ubuntu` | `debian` | `apt-get` | `redis-server` |
| `suse`, `sles`, `opensuse` | `suse` | `zypper` | `redis@default` |
| `rhel`, `fedora`, `centos` | `rhel` | `dnf` (else `yum`) | `redis` |

Any other distribution is refused. To override detection, pass `--distro-family debian|suse|rhel`. If you install the packages yourself, pass `--skip-system-packages`. The installer must run as root.

**`veyrs-setup.sh`** (the guided installer) also reads `VERSION_ID`. It grades the host as follows:

| Grade | Distributions | Behaviour |
|---|---|---|
| Tested | Debian 12, Ubuntu 24.04, Rocky Linux 9, AlmaLinux 9, openSUSE Leap 15 | proceeds |
| Same family, not tested | Debian 13, Ubuntu 22.04, RHEL 9, CentOS 9, SLES 15, SLED 15 | proceeds with a warning |
| Anything else | for example Debian 14, an EL 10 release, Fedora | refused unless `--force` |

Both installers require **systemd as the init system**. `veyrs-setup.sh` checks for `/run/systemd/system`. The pristine images on which `install.sh` was measured end to end are Debian 12, Ubuntu 24.04, openSUSE Leap 15.6, Rocky Linux 9 and AlmaLinux 9 (`install.sh` header). SLES 15 SP6 shares its code base with Leap 15.6 and was not run, because its repositories need a subscription.

### CPU architecture

Only **x86-64 (amd64)** is supported:

- The release wheelhouse `veyrs-<version>-wheels-x86_64.tar.gz` holds wheels for CPython 3.11, 3.12 and 3.13 on x86-64 Linux only (`install.sh`, step 4).
- Container images are published for `linux/amd64` only.
- The installer installs no compiler. On ARM, on musl (Alpine), or on a Python newer than the pinned wheels, pip tries to compile and the installer stops. It then prints the build packages you need for your family.

### Runtime stack

| Component | Native install | Docker stack | Source |
|---|---|---|---|
| Python | 3.11 or newer, in a virtualenv. The interpreter must pass a stdlib probe (`xml.parsers.expat`, `ssl`, `ctypes`, `sqlite3`, `venv`, `ensurepip`, `zlib`, `hashlib`, `lzma`) | 3.11 (`python:3.11-slim-trixie`, pinned by digest) | `pyproject.toml` `requires-python`, `install.sh` |
| Interpreter candidates | Debian family: `python3.13`, `python3.12`, `python3.11`, `python3`. SUSE: `python3.13`, `python3.12`, `python3.11` (package `python311`, plus `libexpat1`). RHEL family: `python3.12`, `python3.11`, `python3` (package `python3.11`) | n/a | `install.sh` |
| Python packages | pinned with hashes in `requirements.txt` (FastAPI 0.134.0, uvicorn 0.34.0, SQLAlchemy 2.0.36, psycopg 3.2.3, redis 5.2.1, cryptography 50.0.0); the test tooling only in `requirements-dev.txt` (0.93.0), which a production node does not install | the same file, in the image | `pyproject.toml` |
| Application server | uvicorn, 4 workers, `127.0.0.1:8000` | uvicorn, `VEYRS_WORKERS` (default 4), port 8000 on the stack network only | `infrastructure/systemd/veyrs-api.service`, `docker/entrypoint.sh` |
| PostgreSQL | 15 or newer ([PostgreSQL](#postgresql)) | `postgres:15-bookworm`, or an external server of version 15 or newer | `install.sh`, `docker/compose.yaml` |
| Redis | the distribution's package. The manuals state 7 or newer; no installer checks the version | `redis:7-alpine`, with persistence off | `INSTALL.md`, `docker/compose.yaml` |
| Web server | the distribution's nginx | `nginx:1.28-alpine`, port 8080 inside the container | `install.sh`, `docker/Dockerfile` |
| Release verification | `ssh-keygen` from OpenSSH 8.1 or later, for `SHA256SUMS.sig` | same | `veyrs-setup.sh`, `docs/DEPLOYMENT.md` |
| Docker | n/a | Docker Engine, plus the Compose v2 plugin at version **2.20 or newer**. `veyrs-setup.sh` refuses older Compose, and `docker-compose` v1 is not supported | `veyrs-setup.sh` |

The installer also needs `curl`, `git` and `ca-certificates`. On SELinux hosts in Enforcing mode, it sets `httpd_can_network_connect`; without that boolean, nginx answers 502 on `/api/`. The firewall is changed only if you pass `--open-firewall`.

No search cluster and no vector store are required. No setting in `config.py` configures one.

### PostgreSQL

| Requirement | Detail | Enforced by |
|---|---|---|
| Version 15 or newer | Older servers are refused. RHEL 9 base repositories carry 13, so the installer enables the `postgresql:16` module stream (`PG_MAJOR`, default 16). SUSE installs `postgresql16-server`. Debian and Ubuntu install the distribution's single major (15 on Debian 12, 16 on Ubuntu 24.04) | `install.sh` (`MIN_PG_MAJOR=15`), `veyrs-setup.sh` (`server_version_num >= 150000`) |
| Database encoding **UTF8** | Create the database with `ENCODING 'UTF8' TEMPLATE template0`. The installer re-reads the encoding and refuses anything else. A `SQL_ASCII` database accepts every write and corrupts advisories stored in five languages | `install.sh` step 2, `veyrs-setup.sh` |
| Application role owns the database | `init-db` runs `ALTER TABLE ... FORCE ROW LEVEL SECURITY` and `CREATE POLICY`, which only the owner may do | `veyrs-setup.sh`, [Docker Compose manual §7.1](DOCKER_COMPOSE_MANUAL.md) |
| Application role is **not** a superuser and does **not** have `BYPASSRLS` | Either attribute silently turns off every RLS policy. Create the role with `NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS` | `veyrs-setup.sh` (external database), `docker/initdb.d/10-app-role.sh` |
| Password authentication | `pg_hba.conf` must admit the role with a password method (`scram-sha-256`), one `/32` line per application node | `install.sh` (`pg_ensure_password_auth`), `INSTALL.md` |
| Connection headroom | Each API worker process opens a pool of `VEYRS_DB_POOL_SIZE` (8) plus `VEYRS_DB_MAX_OVERFLOW` (12), so one node with 4 workers can open up to 80 connections, plus CLI runs and timers (`backend/veyrs/config.py:97-101`). The PostgreSQL default `max_connections` is 100, so a second application node needs a higher `max_connections` (count every node), a smaller pool or fewer workers | `backend/veyrs/db.py`, [Database](DATABASE.md) |
| No extensions | None is required | [Database](DATABASE.md) |

Every connection sets `statement_timeout = 30s` and `idle_in_transaction_session_timeout = 60s` (`backend/veyrs/db.py`).

### Redis

| Use | If Redis is unreachable | Source |
|---|---|---|
| Readiness | `/readyz` answers 503 with `"status": "degraded"` | `backend/veyrs/main.py` |
| Rate limiting | **Degrades, never blocks.** If Redis cannot be reached, a worker uses an in-process window and asks Redis again every 30 seconds (also after a failed call mid-request). That window is per worker, so 4 workers allow roughly 4 times the configured rate while it lasts | `backend/veyrs/security/ratelimit.py` |
| Sign-in back-off | The per-source counters are skipped; every failure counts toward the account lock instead | `backend/veyrs/security/lockout.py` |
| E-mail and Telegram two-factor codes, RADIUS challenges | **Fails closed.** Sign-in is refused; it never falls back to the password alone | `backend/veyrs/security/mfa_delivery.py`, [System manual §2.12](SYSTEM_MANUAL.md) |

Redis is not a system of record and is not replicated. The native installer sets `requirepass` on a local Redis, or reuses an existing one. The Docker stack runs Redis without persistence, reachable only on the stack network, and with the password `VEYRS_REDIS_PASSWORD` that `veyrs-docker.sh init` generates (`docker/compose.yaml:244-249`).

## Sizing

### Installer gates

`veyrs-setup.sh --check` measures the host. Its gates let an installation start; they do not size it.

| Resource | Refused below | Warning below | Source |
|---|---|---|---|
| CPU cores | never refused | 2 | `veyrs-setup.sh` `check_requirements` |
| RAM | 1,900 MB ("minimum 2 GB") | 3,800 MB ("4 GB recommended") | same |
| Free disk on `/` | 5,000 MB | 12,000 MB | same |

`install.sh` performs no hardware check.

### Native single node

This is the canonical sizing table; `INSTALL.md` [Sizing](../INSTALL.md#sizing) repeats it for readers of the repository front door:

| Findings | vCPU | RAM | Notes |
|---|---|---|---|
| fewer than 50k | 2 | 4 GB | single node |
| 50k to 500k | 4 | 8 GB | separate database host recommended |
| 500k to 5M | 8 | 16 GB | separate the database host |
| more than 5M | not sized | not sized | separate workers; partition `findings` by `organization_id` |

Plan **60 GB of disk** for a single node with the default EPSS retention ([Disk](#disk)).

### HA pair

The figures for the reference topology ([Deployment](DEPLOYMENT.md#reference-topology)):

| Role | vCPU | RAM | Disk |
|---|---|---|---|
| Application node (each of two) | 4 | 4 GB | 20 GB (the node holds no state) |
| Database node (PostgreSQL and Redis) | 4 to 6 | 6 to 8 GB | 100 GB: the feed data, WAL kept for the standby, and the local dumps |
| Standby database node | same as the database node | same | same |

Give the standby the same PostgreSQL tuning (`shared_buffers`, `work_mem`, `max_connections`) as the primary. A smaller standby becomes a capacity problem the moment you promote it ([High availability](HIGH_AVAILABILITY.md)).

### Docker

The [Docker Compose manual §3.2](DOCKER_COMPOSE_MANUAL.md) uses the `veyrs-setup.sh` gates above:

| Resource | Minimum | Recommended | Note |
|---|---|---|---|
| CPU | 1 core | 2 or more | `api` runs 4 processes by default |
| RAM | 2 GB | 4 GB | only building the images needs 4 GB |
| Disk for Docker's data root | 5 GB | about 12 GB to install | 60 GB once the `workers` profile runs with the default retention, 30 GB with 90 days of EPSS history |

The `api` container mounts a 256 MB `tmpfs` on `/tmp`, because uploads larger than 1 MB are spooled there (`docker/compose.yaml`).

### Disk

Disk use follows the intelligence feeds, not the number of findings:

- After the first sync, the NVD corpus, the CPE dictionary and EPSS take about 5 to 6 GB (`INSTALL.md` Sizing, [Docker Compose manual §3.2](DOCKER_COMPOSE_MANUAL.md)).
- EPSS history grows by one snapshot per scored day: about 370,000 rows, roughly 80 MB per day. It is kept for `VEYRS_EPSS_HISTORY_DAYS` (default **365**, about 30 GB at steady state; 90 days is about 7 GB; `0` keeps everything). The window counts back from the newest scored day, so a stalled feed does not erase its own history (`backend/veyrs/config.py`).
- Pruning frees space inside PostgreSQL, not on the filesystem. Returning it to the filesystem needs `VACUUM FULL`, which locks the table.

## Network requirements

The authoritative list of destinations is `backend/veyrs/services/network_requirements.py`. A test fails if a host appears in the code without a row there. Platform administrators can see the same list, resolved against the live settings, under **Administration → Network access** (`GET /api/v1/admin/system/network`).

### Inbound and internal ports

| Port | Direction | Purpose | Shape |
|---|---|---|---|
| 80/tcp | clients → node | Console and same-origin `/api/` proxy, from the vhost that `install.sh` generates | native |
| 443/tcp | clients → TLS endpoint | HTTPS. You add it, either as a `listen 443 ssl` block or on a proxy in front | native, recommended for Docker |
| `VEYRS_HTTP_BIND` (default `127.0.0.1:8080`) | proxy → console container | Console and `/api/` proxy. The only published port by default | Docker |
| `VEYRS_HTTPS_BIND` (empty by default) | clients → console container (8443 inside) | HTTPS with the web certificate installed from the console; published only when set (`docker/compose.https.yaml`, since 0.57.0) | Docker |
| 8000/tcp | nginx → API | uvicorn on `127.0.0.1` (native) or on the stack network only (Docker). Never publish it | both |
| 5432/tcp | application nodes → database node | PostgreSQL | HA, external database |
| 6379/tcp | application nodes → database node | Redis, with `requirepass` | HA |
| 5432/tcp | standby → primary | streaming replication | HA |
| 443/tcp | scan agent → VEYRS | The agent polls for jobs and uploads results. It accepts no inbound connections | when an agent runs |
| 443/tcp | ITSM system → VEYRS | Optional signed status webhooks. The body limit is 1 MB and the timestamp must fall within a five-minute window | when configured |

### Outbound at run time

| Destination | Port | Purpose | Need | Setting |
|---|---|---|---|---|
| `services.nvd.nist.gov` | 443 | CVE records, CVSS, CPE applicability (NVD API 2.0) | recommended | `VEYRS_NVD_API_URL`, `VEYRS_NVD_API_KEY` |
| `epss.empiricalsecurity.com` | 443 | Daily EPSS scores | recommended | `VEYRS_EPSS_CSV_URL` |
| `www.cisa.gov` | 443 | CISA Known Exploited Vulnerabilities | recommended | `VEYRS_KEV_JSON_URL` |
| `cwe.mitre.org` | 443 | MITRE CWE catalogue | optional | `VEYRS_CWE_CATALOG_URL` |
| `api.github.com` | 443 | "Is there a newer release?" check, at most once an hour | optional | `VEYRS_UPDATE_URL` (empty turns it off) |
| `github.com`, `release-assets.githubusercontent.com` | 443 | Release downloads by the root updater (native only) | optional | `VEYRS_UPDATE_DOWNLOAD_BASE` |
| `api.telegram.org` | 443 | Telegram two-factor codes | only if `VEYRS_TELEGRAM_BOT_TOKEN` is set | `VEYRS_TELEGRAM_API_URL` |
| `api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com` | 443 | External AI providers | only if `VEYRS_AI_ALLOW_EXTERNAL=true` **and** the organization's AI policy allows external providers | per provider |
| Mail relay | `VEYRS_SMTP_PORT` (default 25) | Two-factor codes by e-mail, notifications, digests | optional | `VEYRS_SMTP_HOST` |
| Secret vault | as in `VEYRS_VAULT_ADDR` (8200 if no port is given) | Connector credentials when `VEYRS_SECRET_BACKEND` is `mirror` or `vault` | required in those modes | `VEYRS_VAULT_*` |
| LDAP / Active Directory | 636 by default | Directory sign-in and team import | when enabled | per organization |
| RADIUS servers | 1812/udp by default | Sign-in and its Access-Challenge | when enabled | per organization |
| OpenID Connect issuer | 443 (the issuer must be `https://`) | Discovery, signing keys, code exchange | when enabled | per organization |
| Ticketing, scanner and asset-source connectors | as configured | Integrations | when enabled | per organization |

Each feed has an offline path. You can POST the NVD, EPSS and KEV files to `/api/v1/intel/feeds/<feed>`, or point the URL settings at an internal mirror. Without an NVD API key, NVD allows 5 requests per 30 seconds. The sync then runs slower but still completes, which is why the unit sets `TimeoutStartSec=infinity`.

**Outbound proxy.** Since 0.58.0 a platform administrator can set an HTTP proxy under Settings → Administration → Platform → Outbound proxy (`/api/v1/admin/outbound-proxy`, stored in `installation_settings`). Every outbound HTTP client goes through `backend/veyrs/services/outbound_proxy.py`, decided per host with a bypass list that accepts CIDR ranges; workers pick a change up within 30 s. With it off, the environment proxy variables still apply.

### Outbound at install and update time

| Destination | Used by | Avoid it with |
|---|---|---|
| Your distribution's package mirrors | `install.sh`, `veyrs-setup.sh` | a local mirror |
| `pypi.org`, `files.pythonhosted.org` | `install.sh` (native), every native update | the release wheelhouse (`--source`, `--wheels`), or `PIP_INDEX_URL` |
| `download.postgresql.org` | `install.sh`, RHEL family only, as the PGDG fallback | PostgreSQL 15 or newer installed from a mirror |
| `github.com`, `release-assets.githubusercontent.com`, `api.github.com` | `veyrs-setup.sh` (`api.github.com` only when `--version` is not given); `veyrs-docker.sh up` with `VEYRS_IMAGE_SOURCE=registry`, for the signed image digests (without it: a warning, and the images are pulled by tag) | `--source` with the release tarball |
| `download.docker.com` | `veyrs-setup.sh` (Docker mode on Debian, Ubuntu and RHEL family) | Docker Engine installed beforehand |
| `ghcr.io`, `pkg-containers.githubusercontent.com` | Docker mode with `VEYRS_IMAGE_SOURCE=registry` | `--images` with the offline image bundle |
| `registry-1.docker.io`, `auth.docker.io`, `production.cloudflare.docker.com` | Docker mode: base images | the offline image bundle |

**Fully offline install.** A Docker host needs only `veyrs-<v>-src.tar.gz` and `veyrs-images-<v>-amd64.tar.gz` (with its `.sha256` and `.sha256.sig`), and downloads nothing. A native host needs the source tarball, the x86-64 wheelhouse, and operating-system packages from a local mirror. No bundle of operating-system packages ships.

### Scan agent

A host that runs `veyrs-agent` must reach the VEYRS host name and every target in its scan scope. It refuses any target outside `VEYRS_AGENT_ALLOW`. nuclei also contacts `github.com` for engine and template updates, unless you turn that off in the agent host's nuclei configuration.

### Time synchronisation

Keep every node on NTP. Access tokens expire after `VEYRS_ACCESS_TOKEN_MINUTES`. Inbound ITSM webhooks are refused outside a five-minute timestamp window, and RADIUS challenges expire after 180 seconds.

## TLS and reverse proxy

| Requirement | Detail |
|---|---|
| TLS is provided by nginx, never by uvicorn | uvicorn binds `127.0.0.1:8000` over plain HTTP. The vhost that `install.sh` generates listens on port 80 and includes `/etc/veyrs/tls/nginx/*.conf`, a no-op until a platform administrator installs a web certificate in the console (0.42.0); `veyrs-tls-sync.timer` then writes it, tests nginx and reloads on every app node. On Docker the `tls` service and the console's tested reload do the same on `console:8443` (0.57.0). Without a certificate, add a `listen 443 ssl` block or put a TLS proxy in front |
| `VEYRS_PUBLIC_BASE_URL` must be `https://` in production | Enforced at startup (`assert_production_safe`). `install.sh` refuses to write a non-HTTPS URL when the environment is `production`. `veyrs-docker.sh` refuses to start in that case |
| Same-origin API | The console calls `/api/` on its own host name, and its CSP allows `connect-src 'self'` only. Serve the console and the API from one origin |
| `X-Forwarded-For` | The application never reads this header. The caller's address is `request.client.host` everywhere (rate limiting, sign-in, audit log), and uvicorn resolves it through its trusted-proxy list (`--forwarded-allow-ips`), so it is the nearest hop that is not a trusted proxy. A forged header from a caller therefore changes nothing. Behind an additional proxy (for example a load balancer in front of the node's nginx), add that proxy's address to `VEYRS_FORWARDED_ALLOW_IPS`, otherwise every user is recorded and rate-limited as that proxy |
| Trusted proxy address | uvicorn accepts forwarded headers only from `127.0.0.1` (native) or from `VEYRS_CONSOLE_IP` (Docker, default `172.29.0.10`, which must lie inside `VEYRS_SUBNET`) |
| Request size | The shipped vhosts set `client_max_body_size 128m` and `proxy_read_timeout 300s` on `/api/`. A proxy in front needs at least the same |
| `/metrics` | The console vhost that `install.sh` writes does not proxy it, and the Docker console answers 404. The `default_server` vhost `infrastructure/nginx-veyrs-docs.conf` (port 80, not written by `install.sh`; since 0.93.0 it serves no documentation, only redirects to `/docs-center/` of the console host, the API, the probes and this location) proxies it to the API for loopback and one allow-listed monitoring address. Scrape with the bearer token, from the node itself or through that vhost |
| Health probes | `/healthz` (liveness, no I/O) and `/readyz` (PostgreSQL and Redis) are proxied with `Cache-Control: no-store`. Point a load balancer at `/readyz` |

## Configuration

All settings are environment variables with the prefix `VEYRS_`, read from `/opt/veyrs/.env` (mode 0600, owner `root`; systemd hands the settings to the services) on a native install, or from `docker/.env` in the Docker stack. A change takes effect after a restart. The full reference is [System manual §2](SYSTEM_MANUAL.md).

### Refused at startup in production

When `VEYRS_ENVIRONMENT=production`, `Settings.assert_production_safe()` refuses to start if any of the following holds (`backend/veyrs/config.py`):

| Setting | Condition that stops the boot |
|---|---|
| `VEYRS_DEBUG` | `true` |
| `VEYRS_SECRET_KEY` | not set (since 0.41.0) |
| `VEYRS_DATABASE_URL` | still contains the bootstrap credentials `veyrs:veyrs@` |
| `VEYRS_PUBLIC_BASE_URL` | unset or does not start with `https://` |
| `VEYRS_SMTP_FROM` | empty while `VEYRS_SMTP_HOST` is set (since 0.41.0) |
| `VEYRS_ENCRYPTION_KEY` | empty, or equal to a key listed in `VEYRS_ENCRYPTION_KEY_PREVIOUS` (`config.py:334-340`). A key derived from `VEYRS_SECRET_KEY` is refused, because rotating the session secret would orphan every stored credential. Generate one with `veyrs keygen` |
| `VEYRS_SECRET_BACKEND=mirror` or `vault` | incomplete vault block: no `VEYRS_VAULT_ADDR`, a non-`https` address, no role id and secret-id file (AppRole) or token file (token), or a named file that does not exist |

At start-up the production API also refuses a database role that is a superuser or has `BYPASSRLS` (since 0.41.0, `backend/veyrs/main.py`).

`install.sh` writes `VEYRS_ENVIRONMENT=production` by default. In the Docker stack, `docker/compose.yaml` defaults to `production` (R-19), but the `docker/.env` that `veyrs-docker.sh init` writes from `docker/env.example` sets `development` unless `init` was given `VEYRS_ENVIRONMENT=production` and an `https://` public URL.

### Required in practice

| Setting | Why |
|---|---|
| `VEYRS_SECRET_KEY` | Signs JWTs. If set, it must be at least 32 characters, or the process will not start. If unset, every process generates its own random key: with 4 workers, a token signed by one worker is rejected by the other three, and every restart signs everyone out. Production mode refuses to start without it (since 0.41.0). The Docker entrypoint refuses an empty value, and both installers generate one. Every node of an HA pair must use the same value |
| `VEYRS_ENCRYPTION_KEY` | Fernet key for stored third-party credentials. Changing it alone leaves every stored credential undecryptable; to rotate, list the old key in `VEYRS_ENCRYPTION_KEY_PREVIOUS` (decrypt only), run `veyrs secrets rekey --apply`, then remove it (`backend/veyrs/config.py:42-48`). Keep a copy with your backups, and use the same value on every node |
| `VEYRS_DATABASE_URL` | Needs the `postgresql+psycopg://` driver marker |
| `VEYRS_REDIS_URL` | Default `redis://127.0.0.1:6379/0` |
| `VEYRS_CORS_ORIGINS` | Empty by default, which allows no cross-origin caller; the same-origin console needs nothing here. List an origin only for a browser client on another origin |
| `VEYRS_METRICS_TOKEN` | Bearer token for `/metrics`. Without it, `/metrics` answers 404 in production. A missing or wrong token also gets 404, not 401. `install.sh` generates one; the Docker stack does not pass one through |
| `VEYRS_FORWARDED_ALLOW_IPS` | Comma-separated proxy addresses uvicorn believes forwarded headers from. Native default `127.0.0.1` (set in the systemd unit; `.env` overrides it). In Docker it is `VEYRS_CONSOLE_IP` plus, when set, `VEYRS_FRONT_PROXY_IPS` (a front proxy on the Docker host) |

### Defaults to review

| Setting | Default | Note |
|---|---|---|
| `VEYRS_AI_ALLOW_LOCAL` | `true` | Permits AI providers that run on your own network. AI providers (and their endpoints) are configured per organization in the console, not through the environment. `install.sh` writes `false` |
| `VEYRS_AI_ALLOW_EXTERNAL` | `false` | An organization's AI policy can only narrow it |
| `VEYRS_AI_MAX_DATA_CLASSIFICATION` | `internal` | The highest data classification allowed to leave the installation |
| `VEYRS_SMTP_HOST` | empty | Empty turns off e-mail delivery, including e-mail two-factor codes |
| `VEYRS_SMTP_FROM` | empty | Required in production once `VEYRS_SMTP_HOST` is set |
| `VEYRS_ACCESS_TOKEN_MINUTES` | `30` | `install.sh` writes `60` |
| `VEYRS_REFRESH_TOKEN_DAYS` | `14` | |
| `VEYRS_PASSWORD_MIN_LENGTH` | `12` | The installation floor; request schemas and `hash_password` enforce it, and an organization's password policy can only raise it |
| `VEYRS_EXPOSE_OPENAPI` | `false` | `/docs`, `/redoc` and the OpenAPI schema are off in production unless `true` |
| `VEYRS_OUTBOUND_ALLOW_PRIVATE` | `true` | Outbound connectors may reach private ranges; `false` for cloud-only deployments. Link-local/metadata is always refused |
| `VEYRS_OUTBOUND_ALLOW_LOOPBACK` | `false` | Outbound connectors may reach loopback |
| `VEYRS_RATE_LIMIT_PER_MINUTE` | `240` | |
| `VEYRS_AUTH_RATE_LIMIT_PER_MINUTE` | `10` | Raise it when many users sign in from behind one NAT address |
| `VEYRS_EPSS_HISTORY_DAYS` | `365` | Drives most of the disk use |
| `VEYRS_UPDATE_URL` | the public "latest release" API | Set it empty on an air-gapped host |
| `VEYRS_UPDATE_PRE_HOOK` | empty | The in-product updater refuses to run unless a backup is arranged: this hook, `BACKUP_DSN` (read by `scripts/backup.sh`), a local database (then `scripts/backup.sh` is used), or `VEYRS_UPDATE_SKIP_BACKUP=true` (`backup_configured`, `backend/veyrs/services/updates.py:610-616`) |
| `VEYRS_DEFAULT_LOCALE` | `en` | Valid values: `en`, `es`, `de`, `fr`, `it` |

There is no global upload-size setting. The upload limits are fixed per endpoint and are listed under [Request size limits](#request-size-limits).

## Console: browsers and Content-Security-Policy

### Browsers

There is no tested browser matrix. The minimums below come from the features the console uses (`frontend/console/`):

| Feature | Used for | Available from |
|---|---|---|
| CSS `color-mix()` | most colours in `console.css` | Chrome and Edge 111, Firefox 113, Safari 16.2 |
| CSS `:has()` | layout and state selectors: KPI grids, page headers above tabs, checked options, the open mobile menu | Chrome and Edge 105, Firefox 121, Safari 15.4 |
| JavaScript optional chaining, `async`/`await`, `fetch` | the whole console | all of the above |
| `localStorage` | access token, refresh token, organization and permissions | all of the above; the browser must not block storage for the origin |
| Clipboard API | one "copy vector" button | requires a secure context (HTTPS or `localhost`) |

The browser needs to reach the VEYRS host name and nothing else. The console loads no CDN, web font or analytics, and a test enforces this (`backend/veyrs/services/network_requirements.py`).

### Content-Security-Policy

The console vhost (`install.sh`, `infrastructure/nginx-veyrs-console.conf`, `docker/console.conf`) sends:

```
default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline';
img-src 'self' data:; font-src 'self'; connect-src 'self';
frame-ancestors 'none'; base-uri 'self'; form-action 'self'
```

API responses carry a matching policy with `base-uri 'none'`, together with `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `Permissions-Policy` and `Strict-Transport-Security` (`backend/veyrs/observability.py`).

The policy imposes these constraints:

- No inline script and no inline event handlers. Customisations must live in `app.js`.
- No third-party origin of any kind, for scripts, styles, fonts, images or API calls.
- The API must share the console's origin (`connect-src 'self'`).
- The console cannot be embedded in a frame (`frame-ancestors 'none'`, `X-Frame-Options: DENY`).
- Images must come from the origin or from `data:` URLs.

The console page loads `/static/veyrs-tokens.css` and brand images from `/static/`. The Docker console image includes them; on a native install `install.sh` copies them into `<console dir>/static/` and its vhost serves that location (`install.sh:1641-1643,1715`).

## Authentication

Local accounts are always available. Every other method is **off until an administrator enables it per organization**.

| Method | Default | Requirements | Source |
|---|---|---|---|
| Local password | on | Argon2id hash; at least `VEYRS_PASSWORD_MIN_LENGTH` (12) characters, raised and extended per organization by the password policy (0.44.0: classes, history, maximum age; 0.45.0: rotation, `warn_days`, administrator-required change) with self-service reset by e-mail (`POST /auth/password/forgot`) | `backend/veyrs/config.py`, `backend/veyrs/services/password_policy.py`, [Security](SECURITY.md) |
| Two-factor, authenticator app (TOTP) | opt-in per user | Nothing on the server. The QR code is rendered server-side as SVG | `backend/veyrs/security/mfa.py` |
| Two-factor, e-mail code | opt-in per user | A mail relay (`VEYRS_SMTP_HOST`) and Redis | `backend/veyrs/security/mfa_delivery.py` |
| Two-factor, Telegram code | opt-in per user | `VEYRS_TELEGRAM_BOT_TOKEN`, outbound HTTPS to Telegram, and Redis | same |
| LDAP / Active Directory | off | LDAPS on port 636 by default, with certificate verification on; 8-second timeout | `backend/veyrs/services/ldap_auth.py` |
| RADIUS | off | Up to four servers (1812/udp by default), a shared secret of at least 16 characters, a timeout of 1 to 120 s (default 10), and Message-Authenticator on every answer. Register every application node as a RADIUS client. RadSec is not implemented | `backend/veyrs/services/radius_auth.py`, [System manual §2.13](SYSTEM_MANUAL.md) |
| OpenID Connect SSO | off | A confidential client using the authorization code flow, an `https://` issuer, and the redirect URI `https://<console host>/api/v1/auth/oidc/callback`. Just-in-time provisioning is off by default, and so is the `amr` multi-factor requirement | `backend/veyrs/services/oidc_auth.py` |

Two-factor sign-in is opt-in for each person unless required: per organization (`PUT /api/v1/mfa-policy`, `require_mfa`, which also chooses the methods people may set up since 0.52.0) or per account (`users.mfa_required`, 0.51.0). An account without a factor then gets only an enrolment-scoped token (`backend/veyrs/services/mfa_policy.py`). At sign-in, VEYRS checks the local password first, then the directory if it is enabled, then RADIUS. A platform superuser is never delegated to RADIUS. Platform administrators keep their local password under SSO.

## Backups and disaster recovery

| Requirement | Detail | Source |
|---|---|---|
| Dump as a role that bypasses RLS | RLS is FORCEd, and that applies to the table owner too. A dump as the application role fails partway through and leaves a partial file. `scripts/backup.sh` dumps as the `postgres` superuser over peer authentication, or as a superuser or `BYPASSRLS` role named in `BACKUP_DSN`, kept in the root-only `/etc/veyrs/backup.env` | `scripts/backup.sh` |
| Back up the keys with the data | `scripts/backup.sh` archives the database dump, `.env` (which holds `VEYRS_ENCRYPTION_KEY` and `VEYRS_SECRET_KEY`), `var/documents/` if present, a manifest and `SHA256SUMS`. The archive is as sensitive as the database: mode 0600, and keep it off the host | `scripts/backup.sh` |
| Local retention | 30 days (`RETAIN_DAYS`) under `/var/backups/veyrs` | `scripts/backup.sh` |
| Docker stack | `docker/veyrs-docker.sh backup` dumps as `postgres` inside the container and refuses a dump with fewer than 50 `TABLE DATA` sections, counted with the container's own `pg_restore`. It is refused with an external database: back that database up where it lives | `docker/veyrs-docker.sh`, [Docker Compose manual](DOCKER_COMPOSE_MANUAL.md) |
| Restore | Create the target with `createdb -E UTF8 -T template0`. Restore as `postgres`, not with `--role=veyrs`, or RLS blocks foreign-key validation. `scripts/restore.sh` does this: peer authentication as `postgres` when the database is local, otherwise `RESTORE_DSN` (a superuser connection string), and it refuses before dropping anything when neither is available | [High availability](HIGH_AVAILABILITY.md), [Disaster recovery](DISASTER_RECOVERY.md) |
| Update pre-hook | The in-product updater refuses to run unless `VEYRS_UPDATE_PRE_HOOK` (a root-owned executable) or `BACKUP_DSN` is set, the database is on the same host (then `scripts/backup.sh` runs), or `VEYRS_UPDATE_SKIP_BACKUP=true` | `backend/veyrs/services/updates.py` |

For a dedicated database node, optional units ship in `infrastructure/backup/`:

| Unit | Schedule | What it checks |
|---|---|---|
| `veyrs-pgdump.timer` | daily at 02:15, with up to 5 minutes of jitter | `pg_dump -Fc` as a superuser (it refuses any other role), a 20 MB size floor, `TABLE DATA` for each canary table, then a push to an off-host account. Keeps 7 days locally and 30 days off-host |
| `veyrs-pgverify.timer` | Sundays at 04:30 | Restores the latest dump into a scratch database, then compares row counts and the RLS policy count |
| `veyrs-replcheck.timer` | every 15 minutes | The replication slot is active and not lost, the standby is streaming, and replay lag is under 128 MB |

The [Disaster recovery](DISASTER_RECOVERY.md) manual sets design targets of **RPO 24 hours** and **RTO 1 hour**. It states that no rehearsal has been run against this build, so treat both as targets, not measurements.

## High availability

The supported topology is two stateless application nodes in front of one database node with a streaming standby ([High availability](HIGH_AVAILABILITY.md)). The nodes hold no state of their own: sessions are signed tokens checked against the database, short-lived codes live in the shared Redis (`backend/veyrs/security/mfa_delivery.py`), and the only files the API writes are update staging under `/opt/veyrs/var` (`infrastructure/systemd/veyrs-api.service`).

| Requirement | Why |
|---|---|
| Identical `VEYRS_SECRET_KEY` and `VEYRS_ENCRYPTION_KEY` on every application node | A token issued by one node must validate on the other, and both must decrypt the same stored credentials |
| One shared Redis | Rate-limit counters and two-factor codes must be visible to every node. A code sent by one node is accepted by the other after a failover |
| Every node on the same release, including the console files | A node running the new API behind the old console still answers 200 everywhere |
| A load balancer that health-checks `/readyz` and retries on the other node | The [High availability](HIGH_AVAILABILITY.md) runbook uses passive checks and `proxy_connect_timeout 3s`. Without that timeout, losing a node outright leaves connections hanging until nginx's 60-second default expires |
| `veyrs-agent` and the intelligence-sync timer on **exactly one** node | Two runners claim the same jobs, and two syncs compete for the same NVD rate limit |
| One `pg_hba.conf` line per application node (`/32`) | A CIDR range would make any host on that network a database client |
| Primary: `wal_level=replica`, `max_wal_senders` set, a physical replication slot, and `max_slot_wal_keep_size = 20GB` | Without the bound, a standby that is down retains WAL until the primary's disk is full |
| Standby: `hot_standby = on`, the same tuning as the primary | Promotion must not cause a capacity incident |
| A standby on a different physical host, one that is always on | A standby on the primary's host does not survive the loss of that host |

Guarantees and limits:

- **Application node loss:** the load balancer sends traffic to the surviving node. No operator action is needed.
- **Database node loss:** a full outage until an operator promotes the standby, points both `.env` files at it and provides a Redis. **Promotion is manual by design.** Promoting without fencing risks two primaries with divergent security data.
- **Batch work:** scheduled scans and the intelligence sync pause while their node is down, until an operator enables them on the other node.
- **Redis is not replicated.** Losing it loses rate-limit counters and pending two-factor codes, not data.
- The Docker stack is single-node and offers none of the above.

## Non-functional guarantees

### Rate limits

Source: `backend/veyrs/security/ratelimit.py`.

| Traffic | Budget | Key |
|---|---|---|
| Paths containing `/auth/login`, `/auth/refresh`, `/auth/mfa`, `/auth/password`, `/auth/me/email`, `/auth/oidc/` or `/auth/sso` | `VEYRS_AUTH_RATE_LIMIT_PER_MINUTE` (10) per 60 s | client IP |
| Everything else | `VEYRS_RATE_LIMIT_PER_MINUTE` (240) per 60 s | the subject of a bearer token that verifies, an API key already verified by that worker, or else the client IP |
| `/healthz`, `/readyz`, `/metrics`, and all `OPTIONS` requests | exempt | |

A refused request receives `429` with `Retry-After`, `X-RateLimit-Limit` and `X-RateLimit-Remaining: 0`. With Redis, the window is a fixed per-minute bucket shared by every worker and node. For the behaviour without Redis, see [Redis](#redis).

### Sign-in and session limits

| Control | Value | Source |
|---|---|---|
| Sign-in lockout | Per source (account + address, for IPv6 the /64 network): 5 free failures, then 30 s doubling to 15 min. Per account: only failures from several addresses (20 counted) lock it, 1 min doubling to 1 h, except `VEYRS_LOCKOUT_EXEMPT_NETWORKS`. Password and two-factor failures, and the password checks of `/auth/password` and the MFA routes, count against the same budget | `backend/veyrs/security/lockout.py` |
| Access token | 30 minutes by default (60 in the `.env` written by `install.sh`); HS256, HS384 or HS512 | `backend/veyrs/config.py:70`, `install.sh` |
| Refresh token | 14 days, rotated on every use | `backend/veyrs/config.py`, [Security](SECURITY.md) |
| E-mail and Telegram codes | 6 digits, valid for `VEYRS_MFA_CODE_TTL` (default 300 s, range 60 to 900), single use, 5 wrong tries burn the code | `backend/veyrs/security/mfa_delivery.py` |
| Code sending | at most one per 30 s and six per 15 minutes | same |
| Recovery codes | 10, issued once at activation | same |
| RADIUS challenge | 180 s, single use, bound to the account | [System manual §2.13](SYSTEM_MANUAL.md) |

### Database session limits

Every connection runs with `statement_timeout = 30s` and `idle_in_transaction_session_timeout = 60s`. Each worker process has a pool of 8 connections plus 12 overflow (`VEYRS_DB_POOL_SIZE`, `VEYRS_DB_MAX_OVERFLOW`), with `pool_pre_ping` on (`backend/veyrs/db.py`).

### Request size limits

| Limit | Value | Source |
|---|---|---|
| nginx body size on `/api/` | 128 MB | the shipped vhosts |
| Scanner export pulled from a connector | 128 MB | `backend/veyrs/services/scanners.py` |
| Scan-result file import (`POST /integrations/imports`) | 128 MB | `backend/veyrs/api/v1/integrations.py` |
| CMDB export | 64 MB | `backend/veyrs/services/cmdb.py` |
| Knowledge-base document upload | 32 MB | `backend/veyrs/api/v1/knowledge.py` |
| Compliance control-catalogue import (CSV) | 8 MB | `backend/veyrs/api/v1/compliance.py` |
| Agent result | 64 MB | `backend/veyrs/services/agents.py` |
| Inbound ITSM webhook | 1 MB | `backend/veyrs/services/itsm_inbound.py` |
| Update upload chunk | 8 MB | `backend/veyrs/services/updates.py` |

Validation errors (422) return the field location and message, never the submitted value (`backend/veyrs/main.py`, `_validation_handler`). Upload endpoints enforce their own ceilings in code; there is no request-size middleware, so the nginx limit is the only cap on other bodies.

### Audit and logging

- `audit_log`, `auth_events` and `ai_audit_log` are append-only: the application has no update or delete path for them, and since 0.41.0 a database trigger refuses `UPDATE`, `DELETE` and `TRUNCATE` except retention deletes under `SET LOCAL veyrs.audit_prune = 'on'` ([System manual §8](SYSTEM_MANUAL.md)).
- Every endpoint authorizes server-side. A test walks the route table to prove that no route is unprotected.
- Logs are structured JSON on stdout (journald on a native install). Every request carries an `X-Correlation-ID` that also appears in error bodies.
- `/metrics` exposes Prometheus counters for each worker process. One scrape samples one worker.
- In production, `/docs`, `/redoc` and `/api/v1/openapi.json` are off unless `VEYRS_EXPOSE_OPENAPI=true` (`backend/veyrs/main.py:76-87`).

### Retention defaults

| Data | Default | Setting |
|---|---|---|
| EPSS history | 365 days | `VEYRS_EPSS_HISTORY_DAYS` |
| Refresh tokens | 14 days | `VEYRS_REFRESH_TOKEN_DAYS` |
| `scripts/backup.sh` archives | 30 days | `RETAIN_DAYS` |
| `veyrs-pgdump` dumps | 7 days local, 30 days off-host | `KEEP_LOCAL_DAYS`, `KEEP_REMOTE_DAYS` |
| Audit, auth and AI audit trails | 400 days, pruned by the hourly `veyrs maintenance` (`services/tick.py`, `services/retention.py`) | `VEYRS_RETENTION_AUDIT_DAYS` (0 keeps everything) |
| Expired or revoked refresh-token rows | 30 days | `VEYRS_RETENTION_TOKENS_DAYS` |
| Read or delivered notifications | 90 days | `VEYRS_RETENTION_NOTIFICATIONS_DAYS` |
| Workflow, import, asset-source and agent-job run logs | 180 days | `VEYRS_RETENTION_RUNS_DAYS` |
| `job_runs` rows of the scheduled jobs | 14 days | `VEYRS_RETENTION_JOB_RUNS_DAYS` |
| Finding events, SLA events and risk-score history of findings no longer open | 730 days | `VEYRS_RETENTION_EVENTS_DAYS` |
| Threat articles, by publication date | 365 days | `VEYRS_RETENTION_ARTICLES_DAYS` |

### Intelligence feed cadence

Each organization chooses its own feed intervals. The default is 1,440 minutes for CWE, NVD, EPSS and KEV, and the allowed range is 60 to 43,200 minutes. A feed shared by several organizations is fetched at the shortest interval any of them chose (`backend/veyrs/services/intel_schedule.py`). The scheduler (`veyrs intel-due`) runs only when its timer fires:

| Shape | Timer | Source |
|---|---|---|
| Native | `veyrs-intel-sync.timer`: every minute (console refresh); hourly work gated by `intel-refresh hourly-due` (0.59.0) | `integrations/systemd/veyrs-intel-sync.timer` |
| Docker (`workers` profile) | `tick.sh intel 60 5`: the same, every minute | `docker/compose.yaml` |

Both shapes tick hourly, so any interval of an hour or more takes effect as set. `install.sh` installs and enables the intelligence timer (and the digest timer); on a multi-node install keep the intel timer enabled on one node only. The agent unit ships in `integrations/veyrs-agent/` and is installed by hand.

## Known limits

- **x86-64 only.** No arm64 wheels or images are published.
- **No TLS listener until a web certificate is installed** from the console (Settings → Web certificate); then nginx serves it on every app node, or `console:8443` on Docker when `VEYRS_HTTPS_BIND` is set.
- **No automatic database failover.** Redis is not replicated.
- **The Docker stack is single-node.** Its `workers` and `agent` profiles are off by default. Without `workers`, the intelligence data stops refreshing, and the console does not show it.
- **Supported distributions are those listed above.** `veyrs-setup.sh` refuses newer major releases without `--force`. `install.sh` accepts any member of the three families but has been measured only on the five images listed.
- **`/healthz` answering 200 says nothing about the database.** Use `/readyz`.
