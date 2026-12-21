---
title: Deployment
purpose: Show what a VEYRS deployment is made of, which deployment shapes exist, and where the one procedure for each deployment task lives.
scope: Reference topology, deployment shapes, the per-distribution facts of the native installer and the index of procedures; every procedure (install, configure, upgrade, verify, monitor, agents) is in the operations documents, and sizing in the technical requirements.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [install.sh, veyrs-setup.sh, infrastructure/systemd/veyrs-api.service, docker/compose.yaml, docker/veyrs-docker.sh, docker/initdb.d/10-app-role.sh, backend/veyrs/config.py, backend/veyrs/services/diagnostics.py, backend/veyrs/services/digest.py]
related: [operations/README.md, operations/installation.md, operations/services.md, operations/upgrade-rollback.md, operations/monitoring.md, HIGH_AVAILABILITY.md, SYSTEM_MANUAL.md, DOCKER_COMPOSE_MANUAL.md, TECHNICAL_REQUIREMENTS.md]
---

# Deployment

The landing page of a VEYRS deployment (0.93.0): the reference topology and where each
procedure lives. The runbooks themselves are in the [Operations manual](operations/README.md).

| Task | The one procedure |
|---|---|
| Requirements and sizing | [Technical requirements, Platform](TECHNICAL_REQUIREMENTS.md#platform-requirements) and [Sizing](TECHNICAL_REQUIREMENTS.md#sizing) |
| Verify a release download | [Installation, Step 1](operations/installation.md#step-1-verify-the-release) |
| Install (guided, `install.sh`, Docker) | [Installation](operations/installation.md); every step by hand: `INSTALL.md` at the repository root |
| Configure | [System manual §2](SYSTEM_MANUAL.md#2-configuration-reference); every setting's type and default: [configuration reference](reference/configuration.md) |
| Units, timers, vhosts, TLS | [Services](operations/services.md) |
| Upgrade and roll back | [Upgrade and rollback](operations/upgrade-rollback.md) |
| Verify a deployment | [Installation, Post-install checks](operations/installation.md#post-install-checks) |
| Monitor | [Monitoring](operations/monitoring.md) |
| Back up and recover | [Backup and DR](operations/backup-dr.md); objectives in [Disaster recovery](DISASTER_RECOVERY.md) |
| Run two application nodes and a standby | [High availability](HIGH_AVAILABILITY.md) |

## Reference topology

Four hosts or containers: two application nodes, the database node and its
streaming standby. The application nodes hold **no state**; see
[High availability](HIGH_AVAILABILITY.md). The API unit may write only `var/` and the
update spool (`ReadWritePaths` in `infrastructure/systemd/veyrs-api.service`) and every
record is in PostgreSQL, so any node can serve any request. A single host that plays every role is
also supported.

| | |
|---|---|
| Entry point | a reverse proxy that terminates TLS and forwards to nginx on port 80 of each application node, with the primary node preferred and the second as backup |
| Application node 1 (primary) | `/opt/veyrs`, virtualenv at `/opt/veyrs/venv`, 4 vCPU and 4 GB RAM in the reference installation |
| Application node 2 (secondary) | the same, serves only when node 1 is down |
| Service | `veyrs-api.service` runs uvicorn with 4 workers on `127.0.0.1:8000` on both nodes |
| Singletons | `veyrs-agent`, `veyrs-intel-sync.timer`, `veyrs-digest.timer`, `veyrs-jobs.timer` and `veyrs-modules-sync.timer` run on the node with `VEYRS_NODE_ROLE=primary` and are stopped on a `secondary`, which Settings, Platform, Diagnostics checks (`UNIT_RULES`, `services/diagnostics.py`); moving them: [High availability, runbooks](HIGH_AVAILABILITY.md#runbooks) |
| Database node | PostgreSQL 15, database `veyrs`, **UTF8**, row level security forced; and Redis with `requirepass` (expiring keys only, not a queue) |
| Standby | a PostgreSQL streaming replica of the database node; promotion is manual |
| Test database | `veyrs_test` stays on each application node's **local** PostgreSQL (`VEYRS_TEST_DATABASE_URL`); never on the production database host |

The internal record of environment A (names, addresses, observed state) is kept outside
the public documentation set.

## Native installer, per distribution

`install.sh` covers three distribution families and was measured on five
images — it does not deduce anything from the distribution's name:

| Image | Interpreter | PostgreSQL | Redis unit | nginx vhost dir | loopback `pg_hba` |
|---|---|---|---|---|---|
| Debian 12 | `python3.11` | 15 | `redis-server` | `sites-available/` | `scram` — left alone |
| Ubuntu 24.04 | `python3.12` | 16 | `redis-server` | `sites-available/` | `scram` — left alone |
| openSUSE Leap 15.6 | `python3.11` (**no `python3`**) | 16 | `redis@default` | `vhosts.d/` | `ident` → rule added |
| Rocky 9 | `python3.11` | 16 | `redis` | `conf.d/` | `ident` → rule added |
| AlmaLinux 9 | `python3.11` | 16 | `redis` | `conf.d/` | `ident` → rule added |

Leap 15.6 is the same code base as **SLES 15 SP6** and is used as its proxy;
SLES itself needs a subscription and is therefore **not tested**. The database must be
created `UTF8` from `template0`: a cluster without a UTF-8 locale produces `SQL_ASCII`, and
psycopg then returns `bytes` instead of `str`.

## Install

The procedures are in [Installation](operations/installation.md) (guided installer,
`install.sh`, Docker Compose, first administrator, post-install checks) and, every command
by hand, in `INSTALL.md`. `install.sh` writes a vhost for your host and installs every unit
and timer; the shipped `infrastructure/nginx-veyrs-console.conf` is the reference
installation's own file ([Services, console vhost](operations/services.md#console-vhost-infrastructurenginx-veyrs-consoleconf-generated-by-installsh)).

## Container stack (Docker Compose)

`docker/` is a complete single-node stack driven by `docker/veyrs-docker.sh`
(`init`, `up`, `status`, `backup`, `down`), for **evaluation and development** and for a
single node: production separates the application from the database onto different nodes
so the standby pair means something, and one compose project re-couples them. The
application role is created `NOSUPERUSER NOBYPASSRLS`, so row level security holds in the
container stack too.

The background work is opt-in (compose profiles): without the `workers` profile the `intel`
service is absent, so CVE, EPSS and KEV data **does not refresh** and SLA deadlines stop
elapsing while the platform keeps scoring against intelligence frozen on install day, and
nothing in the console shows it. Turn `workers` on for anything you intend to keep. The
`agent` profile is the only component that sends traffic to other machines and is off for
that reason. Everything else — services, profiles, operation, backup, upgrade — is in the
[Docker Compose manual](DOCKER_COMPOSE_MANUAL.md).

## Upgrading

The procedure, its rules (back up, `init-db`, refresh the console copy, verify with
artefacts) and rollback are in [Upgrade and rollback](operations/upgrade-rollback.md);
a git-checkout deploy is [Native: git-checkout deploy](operations/upgrade-rollback.md#native-git-checkout-deploy).

### In-product update (native installs)

Settings, Administration, Platform, **Software update** hands a signed release to the
root `veyrs-updater` through a spool; the flow, its refusals, the backup step and the
rollback are in [Upgrade and rollback, In-product update](operations/upgrade-rollback.md#in-product-update)
and its settings in [System manual §2.10](SYSTEM_MANUAL.md#210-software-updates).

## Kubernetes readiness

The API is stateless: all state is in Postgres/Redis (uploaded documents are
stored in the database as metadata and extracted text; the original bytes are
not kept), configuration is environment-driven, and liveness/readiness are
separate probes. The repository ships no Helm chart or Kubernetes manifest; the
Compose files under `docker/` are the only container deployment it contains.

## Execution agents

The scanner agent runs on one node as `veyrs-agent.service`, installed by hand:
[Services, `veyrs-agent.service`](operations/services.md#veyrs-agentservice). How it
leases jobs, its policy and its back-off are in [Execution agent](integrations/agent.md).
