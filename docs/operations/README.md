---
title: Operations manual
purpose: Entry point for installing, running, upgrading, monitoring and recovering a VEYRS installation, with the hardware and software requirements.
scope: Index of the operations documents, conventions used in them, requirements and the port map; the per-setting reference and the application internals are in other documents.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [install.sh, veyrs-setup.sh, pyproject.toml, docker/compose.yaml, docker/veyrs-docker.sh, infrastructure/systemd/veyrs-api.service, integrations/systemd/veyrs-intel-sync.timer, backend/veyrs/cli.py, backend/veyrs/config.py, backend/veyrs/db.py, backend/veyrs/services/retention.py, backend/veyrs/services/tick.py, scripts/backup.sh, docs/TECHNICAL_REQUIREMENTS.md]
related: [operations/installation.md, operations/services.md, operations/upgrade-rollback.md, operations/monitoring.md, operations/backup-dr.md, operations/release.md, troubleshooting/README.md, SYSTEM_MANUAL.md, reference/configuration.md]
---

# Operations manual

This is the entry point for the people who run VEYRS: install it, keep it healthy,
upgrade it, back it up and recover it. Everything here was read from the code and
scripts of the 0.91.0 source tree. The Status column is the document's own status:
`Verified` when every claim was read in the code, `Implemented` when the document was
re-checked at 0.91.0 but not claim by claim. Observations of a running installation are
dated where they appear.

## The documents

| Document | Read it when you want to | Status |
|---|---|---|
| [Installation](installation.md) | install VEYRS from nothing, natively or with Docker Compose, and verify a release first | Verified |
| [Services](services.md) | know every systemd unit, timer, container, nginx vhost, port and header VEYRS ships | Verified |
| [Upgrade and rollback](upgrade-rollback.md) | move to a new version, check it landed, restart safely or go back | Verified |
| [Monitoring](monitoring.md) | probe health, scrape metrics, read logs and decide what to alert on | Verified |
| [Backup and disaster recovery](backup-dr.md) | take a backup that restores, rehearse it, rotate keys, recover | Verified |
| [Release](release.md) | produce, sign and publish a release | Verified |
| [Troubleshooting](../troubleshooting/README.md) | find a symptom and its fix | Verified |
| [System manual](../SYSTEM_MANUAL.md) | look up a setting, a CLI command, a surface or an integration | Implemented |
| [High availability](../HIGH_AVAILABILITY.md) | run two application nodes and a database standby | Verified |
| [Docker Compose manual](../DOCKER_COMPOSE_MANUAL.md) | operate the container stack in depth | Implemented |
| [Configuration reference (generated)](../reference/configuration.md) | see every `VEYRS_*` setting with its type and default | Implemented |

## Conventions used in these documents

**Roles of a host.** An *application node* runs `veyrs-api` and nginx. A *database
node* runs PostgreSQL (and, in the reference topology, Redis). On a single-node
install one host plays both roles. Each command says which role it runs on.

**The `veyrs` command.** The CLI is a Python module, not an installed program:
`pyproject.toml` declares `veyrs = "veyrs.cli:main"`, but the installers put only
`requirements.txt` into the virtualenv (`install.sh` step 5, `docker/Dockerfile`), never
the project itself, so no `veyrs` executable exists. Everywhere these documents write
`veyrs <command>`, they mean this, run from the install root so that `.env` is
found (`config.Settings` reads `.env` from the current directory):

```bash
cd /opt/veyrs
veyrs() { PYTHONPATH=backend venv/bin/python -m veyrs "$@"; }
veyrs check
```

`python -m veyrs.cli <command>` is equivalent. In the Docker stack the same
command is `docker/veyrs-docker.sh cli <command>` (or `veyrs-docker cli <command>`
on an install made by `veyrs-setup.sh`). The full command list is in the
[System manual §3](../SYSTEM_MANUAL.md#3-command-line-reference).

**Paths.** `/opt/veyrs` is the install root of a native install (`install.sh`,
`VEYRS_DIR`). `/opt/veyrs-docker` is the root of a Docker install made by
`veyrs-setup.sh`. `/var/www/veyrs-console` is the console document root.
Examples use `veyrs.example.com` and the RFC 5737 range `192.0.2.0/24`.

**Destructive commands** are marked with a CAUTION callout and say what they destroy.

## Deployment shapes

```mermaid
flowchart LR
  subgraph Native["Native (systemd)"]
    N1["nginx :80"] --> N2["veyrs-api :8000 x4 workers"]
    N2 --> N3[("PostgreSQL 15+")]
    N2 --> N4[("Redis")]
    T1["veyrs-intel-sync.timer"] -.every minute, hourly work.-> N3
    T2["veyrs-digest.timer"] -.hourly.-> N3
  end
  subgraph Docker["Docker Compose"]
    D1["console :8080"] --> D2["api :8000 x4 workers"]
    D2 --> D3[("postgres")]
    D2 --> D4[("redis")]
    D5["init (one-shot)"] --> D3
    D6["intel, digest, jobs, module workers (profile workers)"] -.-> D3
    D7["agent (profile agent)"] -.-> D2
  end
```

**Legend.** Boxes are processes or containers, cylinders are data stores, solid
arrows are request paths, dotted arrows are background work. In Docker the
`init` container runs once per `up`, before `api`.

| Shape | Installed by | Intended use | Verified |
|---|---|---|---|
| Single node, native | `veyrs-setup.sh` (native) or `install.sh` | an installation you operate | Implemented |
| Two application nodes and a database node | `install.sh --skip-postgres --skip-redis` on each application node | production ([High availability](../HIGH_AVAILABILITY.md)) | Verified |
| Docker Compose | `veyrs-setup.sh` (Docker) or `docker/veyrs-docker.sh` | evaluation, development, a small single node | Implemented |

The Docker stack is not a smaller production: it puts the application and its
database in one Compose project (`docker/compose.yaml`, header comment).

## Requirements

### Hardware

| Resource | Hard minimum | Recommended | Source |
|---|---|---|---|
| CPU | 1 core (warning below 2) | 2 vCPU for fewer than 50,000 findings; 4 vCPU from 50,000 | `veyrs-setup.sh` `check_requirements`; `INSTALL.md` Sizing |
| RAM | 2 GB (the installer refuses below ~1.9 GB) | 4 GB; 8 GB from 50,000 findings; building images needs 4 GB | `veyrs-setup.sh` `check_requirements` |
| Disk on `/` | 5 GB (installer refuses below) | 12 GB for Docker mode; **60 GB** for a single node with the default EPSS retention; 100 GB for a database node that also holds WAL and dumps | `veyrs-setup.sh`; `INSTALL.md` Sizing |

CPU and RAM follow the number of findings. **Disk follows the intelligence feeds**,
not the findings: the NVD corpus, CPE dictionary and EPSS take about 5 to 6 GB
after the first sync, and `epss_history` adds about 80 MB per scored day for
`VEYRS_EPSS_HISTORY_DAYS` days (default 365, roughly 30 GB; 90 days is roughly
7 GB). The default retention is in `backend/veyrs/config.py`
(`epss_history_days`).

Each API worker process can open up to 20 PostgreSQL connections
(`VEYRS_DB_POOL_SIZE` 8 plus `VEYRS_DB_MAX_OVERFLOW` 12, `backend/veyrs/config.py`, used by
`backend/veyrs/db.py`). The unit runs four workers, so one API node can reach 80
connections at peak, and two application nodes 160, while PostgreSQL's stock
`max_connections` is 100. Raise `max_connections` on the database before raising the
worker count or adding application nodes.

### Software

| Component | Requirement | Where it is enforced |
|---|---|---|
| Operating system | Debian 12, Ubuntu 24.04 (tested); Ubuntu 22.04, Debian 13 (same family); Rocky or AlmaLinux 9 (tested), RHEL 9; openSUSE Leap 15.6 (tested), SLES 15. x86-64. systemd is mandatory for `veyrs-setup.sh` | `veyrs-setup.sh` `detect_os`; `install.sh` header |
| Python | 3.11 or newer, with `venv`, `ensurepip`, `ssl`, `sqlite3`, `lzma` and `pyexpat` importable | `install.sh` `MIN_PY_MINOR=11`, `PY_STDLIB_PROBE` |
| PostgreSQL | 15 or newer, database encoding **UTF8**, application role not a superuser and without `BYPASSRLS` | `install.sh` `MIN_PG_MAJOR=15`; `veyrs-setup.sh` `evaluate_role` |
| Redis | 7 or newer in practice (the Docker stack runs `redis:7`); `requirepass` is set by `install.sh` when Redis is local | `docker/compose.yaml`; `install.sh` step 3 |
| nginx | any current release | `install.sh` step 8 |
| Docker (Docker mode) | Engine with Compose v2.20 or newer; not `docker-compose` v1 | `veyrs-setup.sh` `ensure_docker` |
| OpenSSH client | `ssh-keygen` from OpenSSH 8.1 or newer, to verify release signatures | `veyrs-setup.sh`, `scripts/verify-release.sh` |
| PostgreSQL client tools | `pg_dump` and `pg_restore` 15 or newer on the host that backs up | `scripts/backup.sh`, `docker/veyrs-docker.sh backup` |

The installer measures instead of trusting names: it asks Python candidates for
their version, imports the standard-library modules pip needs, reads the nginx
vhost directory out of `nginx.conf`, and tests a password login to PostgreSQL
before it relies on one (`install.sh`, `resolve_python`, `nginx_resolve_site`,
`pg_ensure_password_auth`). Behind SELinux in Enforcing mode it sets
`httpd_can_network_connect` so nginx can reach the API (`selinux_allow_proxy`).

### Ports

| Port | Who listens | Who connects | Notes |
|---|---|---|---|
| 80/tcp | nginx (native) | clients or a TLS proxy | the shipped vhost serves plain HTTP until a web certificate is installed ([Services](services.md#tls-termination)) |
| 443/tcp | nginx (native), once a certificate chosen in Settings, Web certificate is installed by `veyrs-tls-sync` (0.42.0); otherwise nothing | clients | or terminate TLS on a proxy in front |
| `VEYRS_HTTPS_BIND` (unset by default) | `console` container port 8443 (0.57.0), via `docker/compose.https.yaml` | clients | published only when the variable is set |
| 8000/tcp | uvicorn, on `127.0.0.1` (native) or the stack network (Docker) | nginx | never publish it |
| `VEYRS_HTTP_BIND`, default `127.0.0.1:8080` | `console` container | proxy or browser | the only published port of the Docker stack |
| 5432/tcp | PostgreSQL | API nodes; standby for replication | one `/32` per node in `pg_hba.conf` |
| 6379/tcp | Redis | API nodes | `requirepass` |

Outbound destinations (feeds, release checks, mail, AI providers, connectors) are
listed with their ports and the setting that moves or disables each in
[Technical requirements, Network](../TECHNICAL_REQUIREMENTS.md) and, for a live
installation, on the console page Settings, Administration, Platform, Network access
(`GET /api/v1/admin/system/network`, platform administrators only). Since 0.58.0 an
outbound proxy for all of them is set in Settings, Administration, Platform, Outbound
proxy ([outbound proxy](../functional/outbound-proxy.md)).

## Where state lives

| State | Location | Backed up by |
|---|---|---|
| All data, including uploaded documents (stored as rows in `documents`) | PostgreSQL database `veyrs` | `scripts/backup.sh`, `veyrs-pgdump` ([Backup](backup-dr.md)) |
| `VEYRS_SECRET_KEY`, `VEYRS_ENCRYPTION_KEY`, connection strings | `/opt/veyrs/.env` (`root:veyrs`, mode 0640) | `scripts/backup.sh` copies it into the archive |
| Files under `var/` (backups in `var/backups`, staged console uploads in `var/update-uploads` unless `VEYRS_UPDATE_UPLOAD_DIR` moves them); uploaded documents are database rows, so nothing writes `var/documents` | `/opt/veyrs/var` | `scripts/backup.sh` archives `var/documents` only if the directory exists |
| Rate-limit windows, MFA codes, SSO hand-offs; with the `events` module on, received security events not yet stored (`features/events/buffer.py`) | Redis | not backed up: the keys expire, and the event backlog is lost with Redis |
| Console, docs and product-site files | `/var/www/veyrs-console`, `/var/www/veyrs`, `/var/www/veyrs-web` | rebuilt from the source tree (`scripts/publish-sites.sh`) |
| Installed web certificate and its nginx include files | `/etc/veyrs/tls` (native, written by `veyrs-tls-sync`); the `veyrs-tls` volume (Docker) | the certificate and sealed key are rows in the database; the files are re-rendered from them |
| Installation-wide settings (modules, outbound proxy, update method and git source, NVD history cursor) | table `installation_settings` | the database backup |

Application nodes hold no state of their own beyond `.env` and the document roots:
the API unit may write only `var/` and the update spool (`ReadWritePaths` in
`infrastructure/systemd/veyrs-api.service`), and every record lives in PostgreSQL, so a
lost node is rebuilt with `install.sh` and the same `.env`.

### Retention

Rows that grow without bound are pruned by `veyrs prune`
(`backend/veyrs/services/retention.py`), which reports what it would delete and deletes
only with `--apply` (`--table NAME`, repeatable, limits it). The intel tick runs the same
pruning, applied, as the last step of `veyrs maintenance`
(`backend/veyrs/services/tick.py`, `run_maintenance`), so a node running
`veyrs-intel-sync.timer` keeps the tables trimmed without a separate unit. Each period is a
setting in days, 0 keeps forever (`backend/veyrs/config.py`):

| Setting | Default | Tables |
|---|---|---|
| `VEYRS_RETENTION_AUDIT_DAYS` | 400 | `audit_log`, `ai_audit_log`, `auth_events` |
| `VEYRS_RETENTION_TOKENS_DAYS` | 30 | `refresh_tokens` |
| `VEYRS_RETENTION_NOTIFICATIONS_DAYS` | 90 | `notifications` |
| `VEYRS_RETENTION_RUNS_DAYS` | 180 | `workflow_runs`, `import_runs`, `asset_source_runs`, `agent_job_events`, `feed_runs` |
| `VEYRS_RETENTION_JOB_RUNS_DAYS` | 14 | `job_runs` |
| `VEYRS_RETENTION_EVENTS_DAYS` | 730 | `finding_events`, `sla_events`, `risk_score_history` |
| `VEYRS_RETENTION_ARTICLES_DAYS` | 365 | `threat_articles` |

`epss_history` has its own period and command (`VEYRS_EPSS_HISTORY_DAYS`, `veyrs prune-epss-history`).

## Sources

- `install.sh`, `veyrs-setup.sh`, `docker/compose.yaml`, `docker/veyrs-docker.sh`
- `infrastructure/systemd/veyrs-api.service`, `backend/veyrs/db.py`, `backend/veyrs/config.py`, `backend/veyrs/services/retention.py`, `backend/veyrs/services/tick.py`, `scripts/backup.sh`, `pyproject.toml`
