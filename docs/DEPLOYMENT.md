---
title: Deployment
purpose: Describe the reference production topology and the compact procedures to install, configure, upgrade, verify and operate a VEYRS deployment.
scope: Reference topology, requirements, a manual install, the container stack summary, configuration highlights, upgrade, release verification, the in-product updater, sizing, monitoring and the scanner agent; step-by-step runbooks are in the operations manual.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [install.sh, veyrs-setup.sh, infrastructure/systemd/veyrs-api.service, infrastructure/nginx-veyrs-console.conf, scripts/veyrs-updater.sh, scripts/verify-release.sh, scripts/publish-sites.sh, docker/compose.yaml, docker/console.conf, docker/veyrs-docker.sh, docker/initdb.d/10-app-role.sh, integrations/veyrs-agent/veyrs-agent.service, backend/veyrs/config.py, backend/veyrs/db.py, backend/veyrs/main.py, backend/veyrs/services/diagnostics.py]
related: [operations/README.md, operations/installation.md, operations/services.md, operations/upgrade-rollback.md, operations/monitoring.md, HIGH_AVAILABILITY.md, SYSTEM_MANUAL.md, DOCKER_COMPOSE_MANUAL.md]
---

# Deployment

VEYRS 0.91.0: the reference topology and the short forms of the procedures. The
complete runbooks live in the [Operations manual](operations/README.md):
[Installation](operations/installation.md), [Services](operations/services.md),
[Upgrade and rollback](operations/upgrade-rollback.md) and
[Monitoring](operations/monitoring.md).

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
| Singletons | `veyrs-agent`, `veyrs-intel-sync.timer`, `veyrs-digest.timer`, `veyrs-jobs.timer` and `veyrs-modules-sync.timer` run on the node with `VEYRS_NODE_ROLE=primary` and are stopped on a `secondary`, which Settings, Platform, Diagnostics checks (`UNIT_RULES`, `services/diagnostics.py`). The digest's only guard is `last_run_at` in `services/digest.py:due_now`, which prevents a second send within 12 hours but is not a lock |
| Database node | PostgreSQL 15, database `veyrs`, **UTF8**, row level security forced; and Redis with `requirepass` |
| Standby | a PostgreSQL streaming replica of the database node; promotion is manual |
| Test database | `veyrs_test` stays on each application node's **local** PostgreSQL (`VEYRS_TEST_DATABASE_URL`); never on the production database host |

The internal record of environment A (names, addresses, observed state) is kept outside
the public documentation set.

## Requirements

- Application node: 4 vCPU, 4 GB RAM, 20 GB disk. Database node: 4-6 vCPU,
  6-8 GB RAM, 100 GB disk (the intelligence feeds, not the findings, drive it —
  see [INSTALL.md, Sizing](../INSTALL.md#sizing))
- PostgreSQL 15+ with a **UTF8** database
- Redis 7+, Python 3.11+, nginx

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
SLES itself needs a subscription and is therefore **not tested**. Ubuntu 22.04
and RHEL 9 proper are the same families and were not run either.

> **The database must be UTF8.** A cluster initialised without a UTF-8 locale
> produces `SQL_ASCII`, and psycopg then returns `bytes` instead of `str`. For a
> product storing CVE descriptions and vendor advisories in five languages that
> is a defect, not an inconvenience. Create with
> `CREATE DATABASE veyrs ENCODING 'UTF8' TEMPLATE template0;`

## Install

```bash
# 1. system packages
apt install -y python3-venv python3-dev build-essential libpq-dev \
               postgresql-15 redis-server nginx git

# 2. database
sudo -u postgres psql -c "CREATE ROLE veyrs LOGIN PASSWORD '<strong>';"
sudo -u postgres psql -c "CREATE DATABASE veyrs OWNER veyrs ENCODING 'UTF8' TEMPLATE template0;"
sudo -u postgres psql -c "CREATE DATABASE veyrs_test OWNER veyrs ENCODING 'UTF8' TEMPLATE template0;"

# 3. application
git clone <repository URL> /opt/veyrs      # or extract a verified release tarball (see "Verifying a release download")
cd /opt/veyrs
python3 -m venv venv && venv/bin/pip install -r requirements.txt
mkdir -p var/backups var/update-uploads
useradd --system --user-group --no-create-home --home-dir /opt/veyrs/var --shell /usr/sbin/nologin veyrs
chown veyrs:veyrs var var/update-uploads && chmod 700 var/backups   # the unit runs as veyrs; backups stay root-only

# 4. configuration
cp .env.example .env && chown root:veyrs .env && chmod 640 .env
PYTHONPATH=backend venv/bin/python -m veyrs.cli keygen     # -> VEYRS_ENCRYPTION_KEY
python3 -c "import secrets; print(secrets.token_urlsafe(48))"  # -> VEYRS_SECRET_KEY
$EDITOR .env

# 5. schema, RLS policies, roles, compliance catalogues
PYTHONPATH=backend venv/bin/python -m veyrs.cli init-db

# 6. first organization + administrator
PYTHONPATH=backend venv/bin/python -m veyrs.cli bootstrap \
  --org acme --name "Acme Corp" --email admin@acme.com --superuser

# 7. service
cp infrastructure/systemd/veyrs-api.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now veyrs-api

# 8. console files, brand assets and proxy
scripts/publish-sites.sh --only console    # the whole frontend/console/ (fonts, modules, i18n) plus frontend/brand under static/
cp infrastructure/nginx-veyrs-console.conf /etc/nginx/sites-available/veyrs
$EDITOR /etc/nginx/sites-available/veyrs   # REQUIRED: set server_name to YOUR host names and point /documentation at your docs
ln -sf /etc/nginx/sites-available/veyrs /etc/nginx/sites-enabled/
nginx -t && systemctl reload nginx
```

The shipped vhost is the reference environment's: its `server_name` list and its
`/documentation` redirect name that environment's hosts, and its `/static/` location
aliases the documentation site's tree. `install.sh` generates a vhost for your host
instead (with a plain `/static/` location over the copied brand files) and is the
recommended path; the copy above shows what it does by hand. After a manual install
also install the timers, which `install.sh` does for you (it also installs the tls-sync,
diagnose and updater units, the module worker units and the Sentinel responder):

```bash
for u in integrations/systemd/veyrs-intel-sync.service integrations/systemd/veyrs-intel-sync.timer \
         infrastructure/systemd/veyrs-digest.service infrastructure/systemd/veyrs-digest.timer \
         infrastructure/systemd/veyrs-jobs.service infrastructure/systemd/veyrs-jobs.timer \
         infrastructure/systemd/veyrs-modules-sync.service infrastructure/systemd/veyrs-modules-sync.timer; do
  cp "$u" /etc/systemd/system/; done
systemctl daemon-reload && systemctl enable --now veyrs-intel-sync.timer veyrs-digest.timer veyrs-jobs.timer veyrs-modules-sync.timer
```

## Container stack (Docker Compose)

`docker/` is a complete single-node stack, for **evaluation and development**.
It is not a smaller production instance: production separates the application
from the database onto different nodes (see the reference topology above)
precisely so the standby pair means something, and one compose project
re-couples them.

```bash
git clone <repository URL> veyrs && cd veyrs
docker/veyrs-docker.sh init     # writes docker/.env (0600) with real secrets
docker/veyrs-docker.sh up       # builds, starts, waits for /readyz
# -> console on http://127.0.0.1:8080, admin credentials printed by `init`
```

Requires Docker with the **compose plugin** (`docker compose`, not
`docker-compose` v1).

### What it runs

| Service | Port | Notes |
|---|---|---|
| `console` | `127.0.0.1:8080` | nginx. The **only** published port, loopback by default |
| `api` | — | uvicorn ×4. No published port, which is what makes the console's forwarded address trustworthy |
| `postgres` | — | 15, RLS forced. The application role is **not** a superuser |
| `redis` | — | rate-limit windows and short-lived sign-in state, `requirepass`, no volume |
| `init` | — | one-shot `init-db` + `bootstrap`, idempotent, the only holder of the superuser credentials |
| `tls` | — | installs the web certificate chosen in the console for the console container (the counterpart of `veyrs-tls-sync.timer`) |

### The optional profiles

Off by default, and the split is by blast radius:

```bash
docker/veyrs-docker.sh up --with-workers            # intel, digest, jobs and the module workers
docker/veyrs-docker.sh up --with-workers --with-agent
docker/veyrs-docker.sh up --all                     # both
```

| Profile | Service | Host equivalent | If absent |
|---|---|---|---|
| `workers` | `intel` | `veyrs-intel-sync.timer` | **CVE/EPSS/KEV data does not refresh and SLA deadlines stop elapsing.** The platform keeps scoring, at full confidence, against intelligence frozen on install day. Nothing in the console shows this |
| `workers` | `digest` | `veyrs-digest.timer` | notification rows are still written; no digest is mailed |
| `workers` | `jobs`, `ingest-worker`, `soar-worker` | `veyrs-jobs.timer`, the module worker units | the jobs of optional modules do not run; the security-events and SOAR workers are absent |
| `agent` | `agent` | `veyrs-agent.service` | no scans originate here; jobs queue and their leases are reaped |

`workers` is off by default because a first `up` would otherwise begin pulling
the NVD corpus — hours of it, against a feed that rate-limits per source
address — on a stack somebody is merely trying out. **Turn it on for anything
you intend to keep.**

`agent` is off by default for a different reason: it is the one component that
sends unsolicited traffic to other people's machines. It needs
`VEYRS_AGENT_TOKEN` (mint one in the console, Settings → Agents) and
`VEYRS_AGENT_ALLOW`. An **empty allowlist means nothing is scannable, not
everything** — deny-by-default, so the operator of the machine decides what it
may be pointed at rather than trusting whatever the server hands it. `NET_RAW`
is not granted; connect-scan works without it and SYN scanning needs a
deliberate edit to `compose.yaml`.

### Operating it

```bash
docker/veyrs-docker.sh status   # health + which background work is NOT running
docker/veyrs-docker.sh logs -f api
docker/veyrs-docker.sh psql     # as the application role, RLS included
docker/veyrs-docker.sh cli check
docker/veyrs-docker.sh backup   # COMPLETE dump, as the superuser, verified
docker/veyrs-docker.sh down     # keeps the data; `down --volumes` destroys it
```

> **`pg_dump` as the application role produces a truncated backup that looks
> fine.** Every tenant table carries `FORCE ROW LEVEL SECURITY`, and forcing it
> applies to the table **owner** too, so the `COPY` is refused mid-dump — and
> `-Fc` has already written a plausible file. Measured on production
> 2026-09-21: **392 KB where the good dump is 509 MB**. `veyrs-docker.sh
> backup` runs as the superuser and verifies by listing the archive, because
> the file size alone cannot tell a truncated dump from a small database. The
> same trap applies to a host install — see `INSTALL.md`.

`down`, `ps`, `logs` and `restart` always run against **every** profile.
`docker compose down` without the profiles that started a container does not
stop it, prints no warning and exits 0 — an operator who ran `up --with-agent`
and then `down` would be left with a scanner still running on a stack they
believe is off.

### The decision that makes it VEYRS and not an imitation

`POSTGRES_USER=veyrs` — the obvious thing — makes the application role a
PostgreSQL **superuser**, and a superuser bypasses row level security
unconditionally. Under one, every `FORCE ROW LEVEL SECURITY` table silently
stop enforcing: nothing errors, nothing logs, `\d` still lists the policies,
and tenant isolation is gone in the one deployment shape people use to evaluate
the product. The superuser is `postgres`; `docker/initdb.d/10-app-role.sh`
creates the application role `NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`,
owner of its own databases — the same shape as production.

`scripts/test-docker-stack.sh` proves the consequence against a live stack (among
its checks, a cross-tenant read returning zero rows while the superuser sees them); `tests/test_container_stack.py` carries the static guards
and needs no Docker daemon.


## Configuration

Everything is `VEYRS_`-prefixed. The ones that matter:

| Variable | Default | Notes |
|---|---|---|
| `VEYRS_ENVIRONMENT` | development | `production` activates the safety guards |
| `VEYRS_SECRET_KEY` | - | >=32 chars, the same on every node. Unset, each process generates a random key; production refuses to boot that way, and so does the container entrypoint |
| `VEYRS_ENCRYPTION_KEY` | - | `veyrs keygen`. **Required** in production. Rotate only with `VEYRS_ENCRYPTION_KEY_PREVIOUS` and `veyrs secrets rekey` ([Backup and DR](operations/backup-dr.md#key-rotation-and-key-loss)) |
| `VEYRS_DATABASE_URL` | - | Must not carry the bootstrap password in production |
| `VEYRS_REDIS_URL` | localhost | Rate-limit windows, MFA codes, OIDC and RADIUS sign-in state; all expiring. **Not a queue** — see [Architecture §3](ARCHITECTURE.md) |
| `VEYRS_PUBLIC_BASE_URL` | - | Must be set and `https://` in production |
| `VEYRS_CORS_ORIGINS` | - | Explicit list; never `*` |
| `VEYRS_RATE_LIMIT_PER_MINUTE` | 240 | Per credential |
| `VEYRS_AUTH_RATE_LIMIT_PER_MINUTE` | 10 | Per source IP. Raise behind NAT |
| `VEYRS_FORWARDED_ALLOW_IPS` | 127.0.0.1 | Proxies uvicorn trusts for the caller's address. Add a second proxy (load balancer) here, comma-separated |
| `VEYRS_AI_ALLOW_EXTERNAL` | false | Deployment-wide default |
| `VEYRS_NVD_API_KEY` | - | Optional; raises the NVD rate limit |
| `VEYRS_SECRET_BACKEND` | local | `local` \| `mirror` \| `vault`: where stored third-party credentials live. `local` never contacts a vault |
| `VEYRS_VAULT_ADDR` | - | HashiCorp Vault / OpenBao URL; `https://` in production. Needed for `mirror`/`vault` |
| `VEYRS_VAULT_MOUNT` | veyrs | KV v2 mount, one per installation |
| `VEYRS_VAULT_AUTH` | approle | `approle` (+ `VEYRS_VAULT_ROLE_ID`, `VEYRS_VAULT_SECRET_ID_FILE`) or `token` (+ `VEYRS_VAULT_TOKEN_FILE`). The files must not be world-readable |
| `VEYRS_VAULT_CA_FILE` / `VEYRS_VAULT_NAMESPACE` / `VEYRS_VAULT_TIMEOUT` | - / - / 5.0 | Private CA bundle, namespace header, per-request seconds |

Every setting with its type and default is in the generated
[configuration reference](reference/configuration.md); how to configure them is in
[System manual §2](SYSTEM_MANUAL.md#2-configuration-reference).

`assert_production_safe()` refuses to boot production with debug on, an empty
`VEYRS_SECRET_KEY`, the bootstrap database password, an unset or plain-HTTP public URL,
an SMTP host without a sender, a derived encryption key, a previous key equal to the
current one, or
`VEYRS_SECRET_BACKEND=mirror|vault` with an incomplete vault block. Setting up
and migrating to the vault: [ADMIN_GUIDE.md §Secret storage](ADMIN_GUIDE.md#secret-storage-local-or-an-external-vault).

In the container stack the variables pass through `docker/compose.yaml`; the
secret-id (or token) file must be mounted into the `api` container (and the
`init`/worker containers if they run `veyrs secrets`) with an overlay that
bind-mounts it read-only, owned by uid 10001, mode `0400` or `0600`.

## Upgrading

```bash
cd /opt/veyrs
git pull
venv/bin/pip install -r requirements.txt
PYTHONPATH=backend venv/bin/python -m veyrs.cli init-db   # ALWAYS, it is idempotent (one node only on a shared database)
scripts/publish-sites.sh --only console                    # ALWAYS, see below
systemctl restart veyrs-api
timeout 30 bash -c 'until curl -sfo /dev/null http://127.0.0.1:8000/readyz; do sleep 1; done'
```

> **Never skip the console copy.** `git pull` updates the checkout; nginx serves
> `/var/www/veyrs-console`, which is a *copy*. Omit it and the node runs the new
> API behind the old front end, and every surface still answers `200` -- there is
> no health check that can see it. This is exactly how one production
> installation was left serving the 0.22.0 console (`app.js?v=16`) against a 0.25.0
> API for a day after its upgrade. Verify with the artefact, not the status code:
>
> ```bash
> md5sum /opt/veyrs/frontend/console/app.js /var/www/veyrs-console/app.js  # must match
> grep -o 'app.js?v=[0-9]*' /var/www/veyrs-console/index.html
> ```

> **Never skip `init-db`.** A release that adds tables, deployed without it,
> produces `UndefinedTable` 500s on exactly the new endpoints -- and only on
> those, so the service looks healthy. This happened on the first VEYRS
> deployment: `/compliance/frameworks` and `/ai/capabilities` returned 500 while
> `/healthz` was green.

### Verifying a release download

From 0.33.0 every release carries `SHA256SUMS` (the SHA-256 of every other
asset) and `SHA256SUMS.sig`, an OpenSSH signature over it (namespace
`veyrs-release`, principal `release@veyrs`). The public key is
`release/allowed_signers` in the repository — take it from the repository, not
from the release page: a key downloaded next to the signature proves nothing.
`ssh-keygen` from OpenSSH 8.1 or later is all it needs (Debian 12, Ubuntu
22.04/24.04, Rocky/Alma 9 and Leap 15.6 all ship one).

```bash
V=<X.Y.Z>                                   # 0.33.0 or later
B=https://github.com/<owner>/veyrs/releases/download/v$V     # the public repository named in the README
curl -fLO $B/veyrs-$V-src.tar.gz -O $B/SHA256SUMS -O $B/SHA256SUMS.sig
curl -fLo allowed_signers https://raw.githubusercontent.com/<owner>/veyrs/v$V/release/allowed_signers
ssh-keygen -Y verify -f allowed_signers -I release@veyrs -n veyrs-release \
    -s SHA256SUMS.sig < SHA256SUMS          # must print: Good "veyrs-release" signature
sha256sum -c --ignore-missing SHA256SUMS    # every file you downloaded: OK
```

From a checkout, `scripts/verify-release.sh DIR` does both steps and exits
`3` unsigned, `4` bad signature, `5` hash mismatch, `6` cannot verify (no usable
key — the repository's placeholder — or no `ssh-keygen`). `veyrs-setup.sh` carries
its own copy of the key and does the same check before it extracts anything; for
a release from 0.33.0 on, a missing or unverifiable signature stops it unless
`--allow-unsigned` is given (a signature that is present and wrong always stops
it). Releases before 0.33.0 are checked against their `.sha256`, with a warning.

### In-product update (native installs)

Settings → Administration → Platform → **Software update** (platform administrators only) shows the
installed version, the latest release, whether it is signed, the install mode,
and the history of updater runs. The check reads `VEYRS_UPDATE_URL` once an hour;
**set it empty on an air-gapped node** and no request leaves the host.

Applying is split in two on purpose. The API runs sandboxed and cannot write its
own tree; it only records the request in the audit trail and drops a JSON file
into `/var/lib/veyrs/update-requests`. `veyrs-updater.path` (installed and
enabled by `install.sh`) starts the root `veyrs-updater.service`, which runs
`scripts/veyrs-updater.sh`:

| Step | What it does; what stops it |
|---|---|
| request | Reads one request (a version and who asked). Malformed = refused. |
| preflight | Refuses a git checkout ("managed by git deploy"), a container, a target not newer than the installed version, and an update with **no backup arranged**. |
| download | `SHA256SUMS`, `SHA256SUMS.sig`, `veyrs-setup.sh`, the tarball from `VEYRS_UPDATE_DOWNLOAD_BASE` (or an uploaded/local copy, or a git tag since 0.43.0). No signature = refused. A copy without the wheels is accepted when the installed virtualenv already holds every pinned package (0.42.5). |
| verify | `scripts/verify-release.sh` of the **installed** tree against the **installed** `release/allowed_signers`. Any failure = refused, nothing touched. |
| backup | Runs `VEYRS_UPDATE_PRE_HOOK` (root-owned, not group/other-writable, no arguments). With no hook: `scripts/backup.sh` with `BACKUP_DSN` when that is set (0.41.0), or `scripts/backup.sh` against a database on this host (0.42.4, no configuration needed). `VEYRS_UPDATE_SKIP_BACKUP=1` is the explicit alternative; a remote database with none of these is refused. |
| install | The verified `veyrs-setup.sh --yes --source <tarball>` with `SETUP_EXISTING=update` — the same path as a manual update. |
| health | `/healthz` must report the new version and `/readyz` must answer 200 within three minutes. |

Each run leaves `/var/lib/veyrs/update-status/<id>.json` (`steps[]`: name, ok,
detail, at) and `<id>.log`; the request file is removed whatever the outcome. A
failed install does **not** roll back by itself: restore from what the pre-update
backup produced (`scripts/restore.sh`). Check the updater is armed:

```bash
systemctl status veyrs-updater.path        # active (waiting)
```

`scripts/backup.sh` dumps the **local** database by default; with the database on another
host set `BACKUP_DSN` (a superuser or `BYPASSRLS` role there) in the root-only
`/etc/veyrs/backup.env`, or point `VEYRS_UPDATE_PRE_HOOK` at your own wrapper. The health step waits 180 seconds. The full flow, the endpoints
and the rollback procedure are in
[Upgrade and rollback](operations/upgrade-rollback.md#in-product-update).

**Docker** installs show the host command for the public release: a container is
replaced, not patched. The command downloads `veyrs-setup.sh` and runs
`sudo bash veyrs-setup.sh --version X.Y.Z`, which detects the existing stack and
updates it. Since 0.56.0 a Docker install can also apply an **uploaded**
`veyrs-<v>-update.tar` from the console, through the root `veyrs-docker-updater` on the
host; since 0.65.1 that includes the small code-only package
([Upgrade and rollback](operations/upgrade-rollback.md#docker)). **Git
checkouts** — the operator's own environment — always refuse: they are updated
by their git deploy, as in [Upgrading](#upgrading).

## Verifying a deployment

```bash
curl -sf http://127.0.0.1:8000/healthz     # liveness
curl -sf http://127.0.0.1:8000/readyz      # DB + Redis
curl -so /dev/null -w '%{http_code}\n' https://<host>/api/v1/assets   # -> 401
```

Then log in and walk the list endpoints -- `tests/test_phase10_hardening.py`
contains the same walk if you prefer to run it against a staging database.

## Sizing

| Findings | vCPU | RAM | Notes |
|---|---|---|---|
| < 50k | 2 | 4 GB | single node |
| 50k-500k | 4 | 8 GB | separate database host recommended |
| 500k-5M | 8 | 16 GB | separate the database host |
| > 5M | - | - | separate workers; partition `findings` by `organization_id` |

uvicorn workers are processes because VEYRS handlers are synchronous SQLAlchemy;
throughput comes from processes, not a bigger event loop. Raise workers and the
Postgres pool together, never alone.

## Kubernetes readiness

The API is stateless: all state is in Postgres/Redis (uploaded documents are
stored in the database as metadata and extracted text; the original bytes are
not kept), configuration is environment-driven, and liveness/readiness are
separate probes. The repository ships no Helm chart or Kubernetes manifest; the
Compose files under `docker/` are the only container deployment it contains.

## Monitoring

`/metrics` exposes Prometheus text: `veyrs_build_info`, `veyrs_requests_total`
(by method/status/path), `veyrs_request_duration_ms` quantiles and `veyrs_metrics_series`. Route names
and traffic volume are themselves information — an exposition is a map of the
attack surface — so the endpoint is authenticated:

```http
Authorization: Bearer <VEYRS_METRICS_TOKEN value>
```

`install.sh` writes a random `VEYRS_METRICS_TOKEN` into `.env`; put the same value on
the scrape job. A caller with
no token or a wrong one gets **404, not 401**: a probe should not learn that the
endpoint exists. Unset, the endpoint stays open in development and is refused in
production. Neither the generated vhost nor the Docker console proxies the path (the
console answers 404), so scrape `http://127.0.0.1:8000/metrics` on the application node
([Monitoring](operations/monitoring.md#metrics)).

Do **not** rely on an `allow 192.0.2.0/24` in nginx for this. Every request
reaches this host from the fleet reverse proxy, whose address is inside that
range, so the allowlist matches the proxy and not the caller — any
`$remote_addr` rule on this box has the same flaw.

The registry is per worker process and the unit runs `--workers 4`, so one
scrape samples one worker; `veyrs_build_info` carries the pid to make that
visible. Series are capped per metric with an overflow bucket, and an unrouted
path contributes the constant `<unmatched>` rather than an attacker-supplied
label.

Logs are structured JSON on stdout with a correlation id on every line;
`journalctl -u veyrs-api` or ship to Loki.

Alert on: `readyz` failing, 5xx rate, SLA breach count rising, feed runs failing,
and `ai_audit_log` blocked-call spikes. The complete list, with thresholds and the
intelligence, backup and replication health checks, is in
[Monitoring](operations/monitoring.md#what-to-alert-on).

Each API worker can open up to 20 PostgreSQL connections (`VEYRS_DB_POOL_SIZE` 8 plus
`VEYRS_DB_MAX_OVERFLOW` 12, used by `backend/veyrs/db.py`), so four workers can reach 80
and two nodes 160 against PostgreSQL's default `max_connections` of 100: raise the
database limit before adding workers or nodes.

## Execution agents

An agent runs scanners and submits their output; it is **not** a Principal and
reaches nothing but `/api/v1/agents/self/*`. Run it as a service — a scanner
that quietly stops scanning looks exactly like an estate with no findings.

```bash
# 1. credential + policy (0600: the token reaches the agent data plane)
install -d -m 755 /etc/veyrs-agent
( umask 077; cat > /etc/veyrs-agent/agent.env <<'EOF'
VEYRS_URL=https://veyrs.example.com
VEYRS_AGENT_TOKEN=<token minted in Settings, Agents>
VEYRS_AGENT_ALLOW=*.example.com
VEYRS_AGENT_RESOLVERS=/etc/veyrs-agent/resolvers.txt
EOF
)

# 2. resolvers. On a split-horizon estate this is not optional: nuclei
#    ignores /etc/resolv.conf and would resolve internal hosts publicly.
#    Comments are fine here - the agent passes nuclei a sanitised copy,
#    because nuclei reads a comment line as a resolver.
printf '# site resolver\n192.0.2.3\n' > /etc/veyrs-agent/resolvers.txt

# 3. service (install.sh does not install the agent; this step is always by hand)
install -m 644 integrations/veyrs-agent/veyrs-agent.service \
    /etc/systemd/system/veyrs-agent.service
systemctl daemon-reload && systemctl enable --now veyrs-agent
journalctl -u veyrs-agent -n 20     # expect: resolvers, tools, heartbeat ok
```

`VEYRS_URL` must be the final canonical address: a hostname that redirects makes
every heartbeat fail with 405
([Troubleshooting](troubleshooting/README.md#agent-heartbeats-fail-with-405)).

`Restart=always`, and `KillSignal=SIGINT` because the runner exits 0 on
`KeyboardInterrupt`. A job in flight at shutdown is abandoned; the `reap-agents` step of
the hourly `veyrs maintenance` requeues its expired lease (`services/tick.py`), and
`POST /api/v1/agents/maintenance/reap` does the same on demand.

The unit is hardened but deliberately **does not** set `ProtectHome`: nuclei
reads its templates from `/root/nuclei-templates` and keeps state in
`/root/.config/nuclei`. Locking `/root` does not fail loudly — it produces a
zero-template run that exits 0, which is the precise failure the server's coverage
check (`services/agents.py`, `_coverage`) exists to catch. If you harden further, verify with a real scan
and read `job.meta.scan_stats`, not just the exit code.

Enrolment grants nothing on its own: `AgentTool.enabled` must be turned on by an
operator and `allowed_targets` must be non-empty, so an agent enrolled and
forgotten is inert.
