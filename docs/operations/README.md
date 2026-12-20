---
title: Operations manual
purpose: Entry point for installing, running, upgrading, monitoring and recovering a VEYRS installation.
scope: Index of the operations documents, the conventions used in them, deployment shapes and where state lives; requirements and ports are in the technical requirements, the per-setting reference and the application internals in other documents.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [install.sh, veyrs-setup.sh, pyproject.toml, docker/compose.yaml, docker/veyrs-docker.sh, infrastructure/systemd/veyrs-api.service, integrations/systemd/veyrs-intel-sync.timer, backend/veyrs/cli.py, backend/veyrs/config.py, backend/veyrs/db.py, backend/veyrs/services/retention.py, backend/veyrs/services/tick.py, scripts/backup.sh, docs/TECHNICAL_REQUIREMENTS.md]
related: [operations/installation.md, operations/services.md, operations/upgrade-rollback.md, operations/monitoring.md, operations/backup-dr.md, operations/release.md, troubleshooting/README.md, SYSTEM_MANUAL.md, reference/configuration.md]
---

# Operations manual

This is the entry point for the people who run VEYRS: install it, keep it healthy,
upgrade it, back it up and recover it. Everything here was read from the code and
scripts of the 0.93.0 source tree. The Status column is the document's own status:
`Verified` when every claim was read in the code, `Implemented` when the document was
re-checked at 0.93.0 but not claim by claim. Observations of a running installation are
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

Hardware and sizing, operating systems, the runtime stack, PostgreSQL and Redis
requirements, inbound ports and every outbound destination have one home:
[Technical requirements](../TECHNICAL_REQUIREMENTS.md) ([Sizing](../TECHNICAL_REQUIREMENTS.md#sizing),
[Platform](../TECHNICAL_REQUIREMENTS.md#platform-requirements),
[Network](../TECHNICAL_REQUIREMENTS.md#network-requirements)). The per-distribution facts the
native installer measured are in [Deployment](../DEPLOYMENT.md#native-installer-per-distribution).
For a live installation the outbound list, resolved against its settings, is on Settings,
Administration, Platform, Network access (`GET /api/v1/admin/system/network`, platform
administrators only), and an outbound proxy for all of it is set in Settings,
Administration, Platform, Outbound proxy ([outbound proxy](../functional/outbound-proxy.md)).

### Hardware

[Technical requirements, Sizing](../TECHNICAL_REQUIREMENTS.md#sizing): CPU and RAM follow
the number of findings, **disk follows the intelligence feeds** (plan 60 GB for a single node
with the default EPSS retention), and each API worker can open 20 PostgreSQL connections,
so raise `max_connections` before adding workers or nodes.

## Where state lives

| State | Location | Backed up by |
|---|---|---|
| All data, including uploaded documents (stored as rows in `documents`) | PostgreSQL database `veyrs` | `scripts/backup.sh`, `veyrs-pgdump` ([Backup](backup-dr.md)) |
| `VEYRS_SECRET_KEY`, `VEYRS_ENCRYPTION_KEY`, connection strings | `/opt/veyrs/.env` (`root:veyrs`, mode 0640) | `scripts/backup.sh` copies it into the archive |
| Files under `var/` (backups in `var/backups`, staged console uploads in `var/update-uploads` unless `VEYRS_UPDATE_UPLOAD_DIR` moves them); uploaded documents are database rows, so nothing writes `var/documents` | `/opt/veyrs/var` | `scripts/backup.sh` archives `var/documents` only if the directory exists |
| Rate-limit windows, MFA codes, SSO hand-offs; with the `events` module on, received security events not yet stored (`features/events/buffer.py`) | Redis | not backed up: the keys expire, and the event backlog is lost with Redis |
| Console, Docs Center and product-site files | `/var/www/veyrs-console`, `/var/www/veyrs` (served under `/docs-center/` of the product site), `/var/www/veyrs-web` | rebuilt from the source tree (`scripts/publish-sites.sh`) |
| Installed web certificate and its nginx include files | `/etc/veyrs/tls` (native, written by `veyrs-tls-sync`); the `veyrs-tls` volume (Docker) | the certificate and sealed key are rows in the database; the files are re-rendered from them |
| Installation-wide settings (modules, outbound proxy, update method and git source, NVD history cursor) | table `installation_settings` | the database backup |

Application nodes hold no state of their own beyond `.env` and the document roots:
the API unit may write only `var/` and the update spool (`ReadWritePaths` in
`infrastructure/systemd/veyrs-api.service`), and every record lives in PostgreSQL, so a
lost node is rebuilt with `install.sh` and the same `.env`.

### Retention

Rows that grow without bound are pruned by `veyrs prune` (dry run unless `--apply`), which
the intel tick runs, applied, as the last step of `veyrs maintenance`, so a node running
`veyrs-intel-sync.timer` keeps the tables trimmed without a separate unit. The rules, the
`VEYRS_RETENTION_*` periods and the tables each one trims are in
[Data lifecycle, pruning and retention](../database/lifecycle.md#pruning-and-retention).

## Sources

- `install.sh`, `veyrs-setup.sh`, `docker/compose.yaml`, `docker/veyrs-docker.sh`
- `infrastructure/systemd/veyrs-api.service`, `infrastructure/nginx-veyrs-web.conf`, `backend/veyrs/config.py`, `backend/veyrs/services/tick.py`, `scripts/backup.sh`, `pyproject.toml`
