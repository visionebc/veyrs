---
title: Services, units, vhosts and ports
purpose: Describe every process VEYRS runs on a host or in containers, what each one executes, as which user, with which hardening, and how nginx and TLS front it.
scope: systemd units and timers, Docker Compose services, nginx vhosts and headers, TLS termination options; how to install or upgrade them is in the installation and upgrade documents.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [infrastructure/systemd/, infrastructure/nginx-veyrs-web.conf, infrastructure/nginx-veyrs-docs.conf, scripts/publish-sites.sh, site/build.py, site/web/build_web.py, infrastructure/systemd/veyrs-api.service, infrastructure/systemd/veyrs-digest.service, infrastructure/systemd/veyrs-digest.timer, infrastructure/systemd/veyrs-updater.path, infrastructure/systemd/veyrs-updater.service, infrastructure/systemd/veyrs-docker-updater.path, infrastructure/systemd/veyrs-docker-updater.service, integrations/systemd/veyrs-intel-sync.service, integrations/systemd/veyrs-intel-sync.timer, integrations/veyrs-agent/veyrs-agent.service, infrastructure/backup, infrastructure/nginx-veyrs-console.conf, docker/compose.yaml, docker/console.conf, docker/Dockerfile, docker/tick.sh, docker/compose.https.yaml, install.sh, scripts/sync-intel.sh, scripts/send-digest.sh, backend/veyrs/main.py, backend/veyrs/observability.py, backend/veyrs/services/tick.py]
related: [operations/README.md, operations/installation.md, operations/monitoring.md, SYSTEM_MANUAL.md, HIGH_AVAILABILITY.md, DOCKER_COMPOSE_MANUAL.md]
---

# Services, units, vhosts and ports

VEYRS has **no task queue** (`tests/test_docs_are_current.py` fails if a
document presents a queue as a component). The long-running VEYRS processes on
a host are the API and, only while their optional module is switched on, three
module workers (security events, SOAR). Background work is done by systemd
ticks that call the CLI, and by an optional scanner agent. The shipped units are
below (read from `infrastructure/systemd/`, `integrations/systemd/` and
`install.sh` at 0.91.0; the two observations of the reference installation further
down are dated).

## Unit inventory (native install)

| Unit | Source file | Type | Installed by `install.sh` | Runs | User |
|---|---|---|---|---|---|
| `veyrs-api.service` | `infrastructure/systemd/` | long-running | yes, enabled | uvicorn `veyrs.main:app`, 4 workers | `veyrs` (since 0.41.0) |
| `veyrs-intel-sync.timer` and `.service` | `integrations/systemd/` | every-minute tick (hourly before 0.59.0), oneshot | yes, enabled (unless `--skip-timers`) | `scripts/sync-intel.sh` | `veyrs`, sandboxed as `veyrs-api.service` |
| `veyrs-digest.timer` and `.service` | `infrastructure/systemd/` | hourly tick, oneshot | yes, enabled (unless `--skip-timers`) | `scripts/send-digest.sh` | `veyrs`, sandboxed as `veyrs-api.service` |
| `veyrs-retention.timer` and `.service` | `infrastructure/systemd/` | daily, oneshot | yes, enabled (unless `--skip-timers`) | `python -m veyrs prune --apply` for the three audit tables, the only ones whose rows just the table owner may delete ([hardening](../security/hardening.md)) | a transient user of its own (`DynamicUser`) |
| `veyrs-jobs.timer` and `.service` | `infrastructure/systemd/` | every 60 s, oneshot | yes, enabled (unless `--skip-timers`) | `python -m veyrs jobs run-due`: the due jobs of every enabled optional module (0.46) | `veyrs` |
| `veyrs-modules-sync.timer` and `.service` | `infrastructure/systemd/` | every 60 s, oneshot | yes, enabled (unless `--skip-timers`) | `python -m veyrs modules sync-units`: starts the worker units of enabled modules, stops the others | root |
| `veyrs-tls-sync.timer` and `.service` | `infrastructure/systemd/` | every 30 s, oneshot | yes, enabled | `python -m veyrs tls-sync`: installs the web certificate chosen in the console into nginx, `nginx -t`, reload (0.42.0; [web certificate](../functional/web-certificate.md)) | root |
| `veyrs-diagnose.timer` and `.service` | `infrastructure/systemd/` | every 60 s, oneshot | yes, enabled | `python -m veyrs diagnose collect`: records which units run on this node for Settings, Platform, Diagnostics (0.50.0; [diagnostics](../functional/diagnostics.md)) | `veyrs` |
| `veyrs-ingest-syslog.service`, `veyrs-ingest-worker.service` | `infrastructure/systemd/` | long-running | installed, never enabled by `install.sh`; started by `veyrs-modules-sync` while module `events` is on (`ExecCondition` re-checks) | `python -m veyrs ingest-syslog` / `ingest-worker` | `veyrs` |
| `veyrs-soar-worker.service` | `infrastructure/systemd/` | long-running | as above, module `soar` | `python -m veyrs soar-worker` | `veyrs` |
| `veyrs-responder.timer` and `.service` | `infrastructure/systemd/` | every 60 s, oneshot | installed by `install.sh` (with its own system user and root-only `/etc/veyrs-responder/credentials.json`), never enabled; `veyrs-modules-sync` starts the timer while module `sentinel` is on, and `ExecCondition` re-checks | `python -m veyrs sentinel-responder` (the only process that writes to a WAF; credentials via `LoadCredential=`) | `veyrs-responder` |
| `veyrs-updater.path` and `.service` | `infrastructure/systemd/` | path-triggered oneshot | yes, `.path` enabled | `scripts/veyrs-updater.sh` | root |
| `veyrs-docker-updater.path` and `.service` | `infrastructure/systemd/` | path-triggered oneshot | by `veyrs-setup.sh` on a Docker host (0.56.0) | `/opt/veyrs-docker/current/scripts/veyrs-docker-updater.sh` when `/opt/veyrs-docker/updates/requests/request-*.json` appears | root |
| `veyrs-agent.service` | `integrations/veyrs-agent/` | long-running | **no**, by hand | `veyrs_agent.py --poll 5 --job-timeout 1800` | `veyrs-agent` |
| `veyrs-pgdump.timer` and `.service` | `infrastructure/backup/` | nightly, oneshot | opt-in: `--with-backup-timers`, database node only | `/usr/local/sbin/veyrs-pgdump.sh` | root |
| `veyrs-pgverify.timer` and `.service` | `infrastructure/backup/` | weekly, oneshot | opt-in: `--with-backup-timers`, database node only | `/usr/local/sbin/veyrs-pgverify.sh` | root |
| `veyrs-replcheck.timer` and `.service` | `infrastructure/backup/` | every 15 min, oneshot | opt-in: `--with-backup-timers`, database node only | `/usr/local/sbin/veyrs-replcheck.sh` | root |
| `veyrs-alert@.service` | `infrastructure/backup/` | template, oneshot | with `--with-backup-timers` | `/usr/local/sbin/veyrs-alert.sh <failed unit>` | root |

The three backup services name `OnFailure=veyrs-alert@%n.service`. The alert always writes
a `crit` journal line tagged `veyrs-alert`, mails `VEYRS_ALERT_MAIL` (set in
`/etc/default/veyrs-alert`) when `mail` exists, and calls an executable
`/etc/veyrs/alert-hook` if present (since 0.94.1 `infrastructure/backup/veyrs-alert-telegram.py`
is a ready Telegram hook, see [backup and DR](backup-dr.md#scheduled-logical-backups)) (a chat webhook or a pager), so a failed backup is no
longer visible only in `systemctl --failed`.

`install.sh` rewrites `/opt/veyrs` in the units to the chosen install root and
the `redis-server.service` and `postgresql.service` ordering names to the
units this host really has (`redis@default` on SUSE, `redis` on RHEL). A
stale ordering name is not an error in systemd: it is ignored, and the API could
start before Redis (`install.sh`, step 7). The units are installed into
`/etc/systemd/system/`.

```mermaid
flowchart TB
  subgraph App["Application node"]
    NG["nginx :80"] -->|"/api/ /healthz /readyz"| API["veyrs-api.service, uvicorn x4, 127.0.0.1:8000"]
    TI["veyrs-intel-sync.timer, every minute, hourly work gated"] --> SI["sync-intel.sh"]
    TD["veyrs-digest.timer, hourly + 5 min jitter"] --> SD["send-digest.sh"]
    UP["veyrs-updater.path"] -->|"request file appears"| US["veyrs-updater.service"]
    AG["veyrs-agent.service"] -->|"poll /api/v1/agents/self"| API
  end
  subgraph Data["Database node"]
    PG[("PostgreSQL")]
    RD[("Redis")]
    BK["pgdump 02:15 daily, pgverify Sun 04:30, replcheck every 15 min"]
  end
  API --> PG
  API --> RD
  SI --> PG
  SD --> PG
  BK --> PG
```

**Legend.** Rectangles are units or scripts, cylinders are data stores. Solid
arrows are calls. The updater and the agent exist only where installed. The
backup units run on the database node, not on application nodes. The intel tick
wakes every minute and does its hourly work only when `veyrs intel-refresh hourly-due`
allows it. The jobs, modules-sync, tls-sync and diagnose timers and the module workers
in the table above are not drawn.

## `veyrs-api.service`

```ini
ExecStart=/opt/veyrs/venv/bin/uvicorn veyrs.main:app \
    --host 127.0.0.1 --port 8000 --workers 4 \
    --proxy-headers --forwarded-allow-ips=${VEYRS_FORWARDED_ALLOW_IPS} \
    --timeout-keep-alive 30 --no-server-header
```

| Property | Value | Why it matters |
|---|---|---|
| Type, restart | `Type=exec`, `Restart=on-failure`, `RestartSec=5`, `KillSignal=SIGTERM`, `TimeoutStopSec=30` | in-flight requests get 30 s on stop; `ExecReload` sends `SIGHUP` |
| Environment | `EnvironmentFile=/opt/veyrs/.env`, `PYTHONPATH=/opt/veyrs/backend`, `VEYRS_FORWARDED_ALLOW_IPS=127.0.0.1` | systemd lets `EnvironmentFile=` override `Environment=`, so `.env` can widen the trusted-proxy list |
| Ordering | `After=network-online.target postgresql.service redis-server.service` | rewritten per host by `install.sh` |
| Bind | `127.0.0.1:8000` | only nginx reaches it |
| Workers | `--workers 4` | handlers are synchronous SQLAlchemy: throughput comes from processes. Raise together with `max_connections`: each worker can open `VEYRS_DB_POOL_SIZE` + `VEYRS_DB_MAX_OVERFLOW` connections (8 + 12 = 20 by default, so 4 workers stay at 80, under PostgreSQL's default `max_connections` of 100; it was 4 × 30 = 120 before 0.41.0) |
| Sandbox | `NoNewPrivileges`, `PrivateTmp`, `ProtectSystem=strict`, `ProtectHome=yes`, `ProtectKernelTunables/Modules`, `ProtectControlGroups`, `RestrictSUIDSGID`, `RestrictRealtime`, `LockPersonality`, `MemoryDenyWriteExecute`, `SystemCallArchitectures=native`, `LimitNOFILE=65535` | `MemoryDenyWriteExecute` is why scanners (nuclei) cannot run inside the API and why the agent is a separate unit |
| Writable paths | `ReadWritePaths=/opt/veyrs/var` and `ReadWritePaths=-/var/lib/veyrs/update-requests` | the API can only write `var/` and drop update requests into the spool |
| User | `veyrs` / group `veyrs` (since 0.41.0; was `root`) | unprivileged system account created by `install.sh` or `scripts/migrate-service-user.sh`. `CapabilityBoundingSet=` is empty, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, `PrivateDevices=yes`. It owns `var/` only; `.env` is `0600 root:root` and reaches the service through systemd; the spool is `root:veyrs 0770`. The container runs as uid 10001 |

> [!IMPORTANT]
> `/opt/veyrs/var` must exist when the unit starts. Under `ProtectSystem=strict`
> a missing `ReadWritePaths` entry is fatal: systemd fails the start with status
> `226/NAMESPACE` before any VEYRS code runs. `install.sh` creates it and git keeps
> it through `var/.gitkeep`; a tree deployed from a tarball that drops empty
> directories will not have it ([Troubleshooting](../troubleshooting/README.md#api-does-not-start-226namespace)).

## Intelligence tick: `veyrs-intel-sync`

The timer is `OnCalendar=minutely`, `Persistent=true` since 0.59.0 (it was
`hourly` with `RandomizedDelaySec=600`). Each minute `sync-intel.sh` runs a feed
refresh queued from the console, if any, and otherwise exits at once; the hourly
work runs only when `veyrs intel-refresh hourly-due` says the last hourly tick
started 55 or more minutes ago, so every installation keeps its own minute of the
hour (`integrations/systemd/veyrs-intel-sync.timer`). It
is a **tick, not a schedule**: since 0.21.0 the cadence lives in
`organizations.settings.intel_schedule` (Threat Intel, Schedule in the console;
default one day per feed, minimum 60 minutes, maximum 30 days) and `veyrs
intel-due` answers which feeds have reached their interval. The tightest interval
requested by any active organization wins, because the CVE corpus is global
(`backend/veyrs/services/intel_schedule.py`).

`scripts/sync-intel.sh` then:

1. prints the schedule with a reason for every feed, due or not (`DUE` or `skip`, with "N min since last success, interval M min"), so a tick that does nothing is distinguishable from one that crashed;
2. runs the due feeds in the fixed order CWE, NVD, EPSS, KEV: CWE names what NVD creates, EPSS skips CVEs it has never seen, KEV is the last word on priority. Each feed is isolated: one failure does not stop the others, and the exit status is non-zero if any failed;
3. runs `veyrs intel-sources sync --due` (the optional `intel_plus` module's sources; it does nothing while the module is off);
4. always runs `veyrs run-sla`, because SLA deadlines elapse with the clock, not with new intelligence;
5. runs `veyrs maintenance` (`services/tick.py`, `run_maintenance`): per active organization it dispatches queued notifications, reaps expired agent leases, expires due risk acceptances and relinks late CVEs, then prunes by the retention settings (`veyrs prune` is the same pruning by hand). Connected as the API's database role it leaves the audit trails to `veyrs-retention.timer`.

The work is bracketed by `veyrs tick start` and `veyrs tick finish`, which record the result that `GET /api/v1/intel/health` reports.

The service sets `TimeoutStartSec=infinity` (NVD allows 5 requests per 30 s without
an API key, so a large delta legitimately takes hours), `OOMPolicy=continue`
(systemd's default `stop` SIGTERMs the whole unit when any process in it is
OOM-killed; that once stopped `sync-kev` for three nights), `Nice=10` and
`IOSchedulingClass=idle`. `--full-run` on the script forces every feed.

On 2026-11-17 the reference installation's log showed lines such as
`skip nvd 248 min since last success, interval 1440 min`, then `=== run-sla`, then
`=== done ..., status 0`.

## Digest tick: `veyrs-digest`

Same pattern: `OnCalendar=hourly`, `RandomizedDelaySec=300`, `Persistent=true`.
`scripts/send-digest.sh` runs `veyrs digest`, which asks each organization's
settings (Notifications, Digest) whether this is its hour and whether one already
went out in the last 12 hours. It exits 0 when nothing was due, so the timer is not
painted failed every quiet hour. `TimeoutStartSec=600`: a digest stuck on an SMTP
transport is killed and retried by the next tick; the notification rows already
written are not lost.

## Updater: `veyrs-updater.path` and `.service`

The sandboxed API cannot write its own tree. In the console, Settings,
Administration, Platform, Software update, a platform administrator queues a request: the API writes one JSON
file into `/var/lib/veyrs/update-requests` (`VEYRS_UPDATE_SPOOL`). The `.path` unit
(`PathExistsGlob=/var/lib/veyrs/update-requests/*.json`) starts the root
`.service`, which runs `scripts/veyrs-updater.sh` (`TimeoutStartSec=3h`,
`PrivateTmp=yes`, deliberately without `NoNewPrivileges` because the installer
uses `su` and the package manager). The flow is in
[Upgrade and rollback](upgrade-rollback.md#in-product-update). A Docker host has the same split since 0.56.0: the API writes `request-*.json` into its spool `/var/lib/veyrs-updates/requests`, which `docker/compose.updates.yaml` bind-mounts from `${VEYRS_UPDATES_DIR:-/opt/veyrs-docker/updates}` on the host, and the root `veyrs-docker-updater.path`/`.service` pair installed by `veyrs-setup.sh` runs `scripts/veyrs-docker-updater.sh`, which verifies the release with the installed key.

## `veyrs-scanner.service` (0.111.0)

The scanner on this server. `install.sh` installs and starts it; it does nothing until
somebody turns the scanner on in *Settings → Scanning agents*. It runs
`integrations/veyrs-agent/local_scanner.py` as `veyrs-scanner`, reads what the API left in
`var/agent/local` (nuclei, templates, the agent's token and allowlist), unpacks it into
`var/scanner` and keeps one `veyrs_agent.py` per organization. The account is its own
(`install.sh` creates it), because a process of the API's account could read the API's
environment in `/proc`. It has no `EnvironmentFile`: it holds no database credential, and
neither the `.env` files nor the rest of `var/` are visible to it. `OOMScoreAdjust=500`, so a lack of memory ends the scan and not the API.
The console offers the scanner only while this unit file exists. On Docker the same
program is the `scanner` service.

## `veyrs-agent.service`

Runs `veyrs_agent.py` (standard library only) from
`/opt/veyrs/integrations/veyrs-agent`, with its own environment file
`/etc/veyrs-agent/agent.env` (mode 0600: `VEYRS_URL`, `VEYRS_AGENT_TOKEN`,
`VEYRS_AGENT_ALLOW`, `VEYRS_AGENT_RESOLVERS`). `Restart=always`, `RestartSec=10`,
`KillSignal=SIGINT` (the runner exits cleanly on `KeyboardInterrupt`; a job in flight
is abandoned; the `reap-agents` step of the intel tick's `veyrs maintenance` requeues its expired lease, and `POST /api/v1/agents/maintenance/reap` does the same on demand),
`TimeoutStopSec=60`.

It runs as its own account, `veyrs-agent`, without capabilities, with a read-only system
and no view of `/root` or `/home`. Its home is `/var/lib/veyrs-agent`, where nuclei keeps
its templates (`nuclei-templates/`). nuclei without templates does not fail: the run exits
0 and finds nothing. So the unit does not start while nuclei is installed and that folder
holds no template, and the server refuses to believe an empty
result with no coverage numbers (`services/agents.py`, `_coverage`; minimum 80 %
completion, at most 50 % request errors). If you harden further, verify with a real scan
and read `job.meta.scan_stats`, not just the exit code.

`install.sh` does not install this one, which is for a machine other than the VEYRS server; it is placed by hand:

```bash
# 1. credential + policy (0600: the token reaches the agent data plane)
install -d -m 755 /etc/veyrs-agent
( umask 077; cat > /etc/veyrs-agent/agent.env <<'EOF'
VEYRS_URL=https://veyrs.example.com
VEYRS_AGENT_TOKEN=<token from Settings, Scanning agents>
# @console = the targets of the console; or a list of its own: *.example.com,192.0.2.0/24
VEYRS_AGENT_ALLOW=@console
VEYRS_AGENT_RESOLVERS=/etc/veyrs-agent/resolvers.txt
EOF
)
# 2. resolvers: on a split-horizon estate this is not optional (nuclei ignores
#    /etc/resolv.conf); comments are fine, the agent hands nuclei a sanitised copy
printf '# site resolver\n192.0.2.3\n' > /etc/veyrs-agent/resolvers.txt
# 3. the account, and the templates in its home (when nuclei is installed)
useradd --system --user-group --no-create-home --home-dir /var/lib/veyrs-agent \
        --shell /usr/sbin/nologin veyrs-agent
install -d -m 750 -o veyrs-agent -g veyrs-agent /var/lib/veyrs-agent
runuser -u veyrs-agent -- env HOME=/var/lib/veyrs-agent nuclei -update-templates
# 4. the unit
install -m 644 integrations/veyrs-agent/veyrs-agent.service /etc/systemd/system/veyrs-agent.service
systemctl daemon-reload && systemctl enable --now veyrs-agent
journalctl -u veyrs-agent -n 20     # expect: resolvers, tools, heartbeat ok
```

`VEYRS_URL` must be the final canonical address: a hostname that redirects makes every
heartbeat fail with 405 ([Troubleshooting](../troubleshooting/README.md#agent-heartbeats-fail-with-405)).
Enrolment grants nothing on its own: each tool must be enabled by an operator and the
agent's `allowed_targets` must be non-empty, so an agent enrolled and forgotten is inert
([Execution agent](../integrations/agent.md)). Run it on one node only (a singleton).

### Moving an agent that runs as root

Until 0.121 the shipped unit ran the agent, and every scanner it starts, as root. An
update of VEYRS does not touch an agent installed by hand: it keeps running as root
until you do this on its host. The token and the allowlist stay as they are.

```bash
useradd --system --user-group --no-create-home --home-dir /var/lib/veyrs-agent \
        --shell /usr/sbin/nologin veyrs-agent
install -d -m 750 -o veyrs-agent -g veyrs-agent /var/lib/veyrs-agent
cp -r /root/nuclei-templates /var/lib/veyrs-agent/
chown -R veyrs-agent:veyrs-agent /var/lib/veyrs-agent
# systemd reads agent.env as root; the agent itself reads resolvers.txt
chmod 755 /etc/veyrs-agent; chmod 644 /etc/veyrs-agent/resolvers.txt
chown root:root /etc/veyrs-agent/agent.env; chmod 600 /etc/veyrs-agent/agent.env
cp /etc/systemd/system/veyrs-agent.service /root/veyrs-agent.service.root    # the way back
install -m 644 integrations/veyrs-agent/veyrs-agent.service /etc/systemd/system/veyrs-agent.service
systemctl daemon-reload && systemctl restart veyrs-agent
journalctl -u veyrs-agent -n 20     # expect: resolvers, tools, heartbeat ok
```

Then run one scan and read `job.meta.scan_stats`. A scanner installed under `/root` (a
`pip install --user` semgrep, for example) is not visible to the new account: install it
system-wide. nmap without root does a connect scan instead of a SYN scan. To go back,
copy the saved unit over the new one, reload systemd and restart the agent.

## Backup units (database node)

| Unit | Schedule | Script behaviour |
|---|---|---|
| `veyrs-pgdump.timer` | `*-*-* 02:15:00`, 300 s jitter, `Persistent=true` | refuses to run unless the connected role is a superuser; counts canary tables first; dumps with `pg_dump -Fc -Z6`; enforces a 20 MB floor; verifies `TABLE DATA` for each canary table; checksums; pushes off-host over ssh and re-verifies the checksum remotely; prunes last. Service: `Nice=10`, `MemoryMax=2G`, `TimeoutStartSec=3600` |
| `veyrs-pgverify.timer` | `Sun *-*-* 04:30:00`, 600 s jitter | restores the newest dump into scratch database `veyrs_restore_check` (UTF8 from `template0`), compares row counts of `assets`, `findings`, `organizations`, `users`, `asset_products`, `import_runs` and the RLS policy count against the live database, then drops the scratch database. Service: `TimeoutStartSec=5400` |
| `veyrs-replcheck.timer` | `OnBootSec=5min`, `OnUnitActiveSec=15min` | fails (unit `failed`) if the replication slot is missing, inactive or `lost`, the walsender is not `streaming`, or lag exceeds 128 MB |

The scripts keep their last result in `/var/lib/veyrs-backup/{status,verify-status,replication-status}`.
Their defaults for the off-host target and the standby address are environment
specific (`REMOTE_HOST`, `REMOTE_USER`, `REMOTE_DIR`, `STANDBY_IP`, `SLOT`):
set them for your site before enabling the timers
([Backup and DR](backup-dr.md#scheduled-logical-backups)).

> [!NOTE]
> Nothing in VEYRS alerts on a `failed` systemd unit. `veyrs-intel-sync` once failed
> three nights before anyone noticed. Alert on `systemctl --failed` and on the
> status files in your own monitoring ([Monitoring](monitoring.md)).

## Singleton units on multi-node installs

With two application nodes sharing one database, run these on **one** node only
([High availability](../HIGH_AVAILABILITY.md)): `veyrs-agent.service` (two runners
claiming the same jobs corrupt state) and `veyrs-intel-sync.timer` (it is a
singleton). Keep `veyrs-digest.timer` on the same node: `services/digest.py` `due_now`
skips an organization whose digest ran in the last 12 hours, which stops a repeat but is
not a lock against two nodes firing in the same minute. Since 0.50.0 the role is explicit: `VEYRS_NODE_ROLE` (`primary` default, `secondary`) in each node's `.env`, and Settings, Platform, Diagnostics judges every node against it (`UNIT_RULES`, `backend/veyrs/services/diagnostics.py:90`). A primary runs the agent, `veyrs-intel-sync`, `veyrs-digest`, `veyrs-jobs` and `veyrs-modules-sync` (so also the module workers); a secondary keeps those installed but stopped until promoted (the jobs unit says so too: a per-job advisory lock only makes a second node that runs it by mistake record the job as `skipped`). Every node runs `veyrs-api`, `veyrs-diagnose` and `veyrs-tls-sync`. `install.sh` honours an operator's decision on re-run: a timer that was
already installed and is `disabled` or `masked` is left that way. On 2026-11-17 the
reference installation's primary node had the agent, both timers and the local
PostgreSQL enabled; the secondary had the API and nginx only, with the agent and
intel timer installed but disabled.

## Docker Compose services

Project name `veyrs`. Every VEYRS container is read-only, drops all capabilities
and sets `no-new-privileges` (`x-hardening` in `docker/compose.yaml`); `init` is
the one exception (it needs `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETUID`,
`SETGID` to fix the volume owner, then drops to uid 10001 with `setpriv`).

| Service | Image | Profile | User | Ports | Purpose |
|---|---|---|---|---|---|
| `postgres` | `postgres:15-bookworm` pinned by digest | default | image account | none | cluster; `initdb.d/10-app-role.sh` creates the `NOSUPERUSER NOBYPASSRLS` role and both databases on first start only |
| `redis` | `redis:7-alpine` pinned by digest | default | image account | none | `--save '' --appendonly no --requirepass "$REDIS_PASSWORD"`: no persistence, password required |
| `init` | `veyrs` | default | root, then 10001 | none | `init-db`, then bootstrap only if the administrator is absent; exits 78 if there is no administrator and no `VEYRS_ADMIN_PASSWORD` |
| `api` | `veyrs` | default | 10001 | `expose 8000` only | `docker/entrypoint.sh`: uvicorn on `0.0.0.0:8000`, `VEYRS_WORKERS` (default 4); refuses to start with an empty `VEYRS_SECRET_KEY` (exit 78) |
| `console` | `veyrs-console` (nginx 1.28-alpine) | default | 101 | `${VEYRS_HTTP_BIND:-127.0.0.1:8080}` to 8080 | static console, same-origin `/api/` proxy, fixed address `VEYRS_CONSOLE_IP` |
| `tls` | `veyrs` | default | 10001 | none | `docker/tick.sh tls 30 0 python -m veyrs tls-sync --container`: the container counterpart of `veyrs-tls-sync.timer` (0.57.0); writes the active certificate into the `veyrs-tls` volume, which the console's `docker/console-tls-watch.sh` tests and loads |
| `scanner` | `veyrs` | default | 10001 | none | `integrations/veyrs-agent/local_scanner.py` (0.111.0): idle until the scanner is turned on in the console; reads `veyrs-var` read-only, no database credential |
| `intel` | `veyrs` | `workers` | 10001 | none | `docker/tick.sh intel 60 5 bash /opt/veyrs/scripts/sync-intel.sh` (every minute since 0.59.0) |
| `digest` | `veyrs` | `workers` | 10001 | none | `docker/tick.sh digest 3600 300 bash /opt/veyrs/scripts/send-digest.sh` |
| `jobs` | `veyrs` | `workers` | 10001 | none | `docker/tick.sh jobs 60 5 python -m veyrs jobs run-due` |
| `ingest-worker`, `soar-worker` | `veyrs` | `workers` | 10001 | none | `docker/module-worker.sh events ...` / `soar ...`; the syslog receiver and the Sentinel responder are not in the container stack |
| `agent` | `veyrs-agent` | `agent` | 10001 | none | nuclei 3.11.1 pinned by SHA-256; refuses to start with fewer than 100 templates (exit 78); needs `VEYRS_AGENT_TOKEN` and a non-empty `VEYRS_AGENT_ALLOW` |

Volumes: `veyrs-pgdata` (database), `veyrs-var` (`/opt/veyrs/var`), `veyrs-tls` (the
certificate the `tls` service writes for the console), `veyrs-agent-home` (nuclei
templates and cache), `veyrs-scanner` (the same for the `scanner` service). Network: bridge `veyrs`, subnet `VEYRS_SUBNET`
(default `172.29.0.0/16`), console pinned to `VEYRS_CONSOLE_IP` (default
`172.29.0.10`). `api` gets no fixed address, because `docker compose run` (used by
the `cli` verb) creates a second container of the service and cannot reuse one.

Health checks: `api` probes `/readyz` (Postgres and Redis both, 503 if either is
down) with `urllib`, because the image has no curl (`HEALTHCHECK` in `docker/Dockerfile`);
`console` fetches its own index; `postgres` performs a real login as the application
role; `redis` answers `PING`; `init`, `tls`, `intel`, `digest`, `jobs`, `ingest-worker`
and `soar-worker` disable the inherited probe because they do not listen, and `agent`
has none. `api` forwards trust only to the console:
`VEYRS_FORWARDED_ALLOW_IPS` is `$VEYRS_CONSOLE_IP` plus `$VEYRS_FRONT_PROXY_IPS`.

`docker/tick.sh` is the container counterpart of a timer: it carries an interval and
jitter, never a schedule; it ticks once at start-up (the equivalent of
`Persistent=true`) and never exits on a failed run, so `restart: unless-stopped`
cannot turn a feed outage into a restart storm against NVD.

The external-database overlay `docker/compose.external-db.yaml` replaces `postgres`
with a `sleep infinity` probe and points every service that connects to the database
(`init`, `api`, `tls`, `intel`, `digest`, `jobs`, `ingest-worker`, `soar-worker`; all of them
since 0.93.0) at `VEYRS_EXT_DATABASE_URL`.

## nginx

### Console vhost (`infrastructure/nginx-veyrs-console.conf`, generated by `install.sh`)

| Location | Behaviour |
|---|---|
| `/` | `try_files $uri $uri/ /index.html`, `expires -1` (`Cache-Control: no-cache`): hash routing, and a deploy is visible immediately |
| `/fonts/` | `expires 30d` (self-hosted Inter and JetBrains Mono) |
| `/api/` | proxy to `127.0.0.1:8000`, `proxy_read_timeout 300s`, `client_max_body_size 128m`; sets `Host`, `X-Real-IP`, `X-Forwarded-For` (`$proxy_add_x_forwarded_for`), `X-Forwarded-Proto` |
| `~ ^/(healthz\|readyz)$` | proxy, `Cache-Control: no-store`, the security headers repeated (a `location` with its own `add_header` drops the server-level ones) |
| `= /documentation` | 302 to the documentation: `DOCS_URL` in the vhost `install.sh` writes (default: `/docs-center/`, the Docs Center it builds into `$CONSOLE_DIR/docs-center` on every run); the container image and the shipped reference vhost send it to `/docs-center/` too. An image without those pages falls back to the public repository's `docs/` |
| `~ ^/api/v1/sentinel/feed/<org>/<token>/blocklist.txt$` | proxied like `/api/` with `access_log off` (SEC-11, 0.93.0): the legacy Sentinel feed URL carries its token in the path; the header form `.../feed/<org>/blocklist.txt` is logged normally. The default server carries the same location; the vhost `install.sh` writes and the container console (`docker/console.conf`) do not (**Verified**), so on those the legacy URL's token reaches the access log: give the feed consumer the header form |
| `/modules/`, `/i18n/` | `expires 7d`: module scripts and translation catalogs, requested with `?v=<version>`; a missing file is a plain 404 |
| `/static/` | `expires 1h`: `veyrs-tokens.css` and the logos, which `install.sh` copies from `frontend/brand` into `$CONSOLE_DIR/static/` on every run (the container image bakes the same layout). The shipped reference file instead aliases `/var/www/veyrs/static/`, the Docs Center tree of the reference installation, and its `server_name` list names that installation's hosts: use the vhost `install.sh` writes, or edit both |
| `/metrics` | **not proxied**: the generated vhost has no location for it and the container console answers `location = /metrics { return 404; }` (`docker/console.conf`). Scrape the API directly on the node (`127.0.0.1:8000/metrics`) with `Authorization: Bearer $VEYRS_METRICS_TOKEN` ([Monitoring](monitoring.md)) |

Headers added on every response (`always`):

| Header | Value |
|---|---|
| `X-Frame-Options` | `DENY` |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `no-referrer` |
| `Permissions-Policy` | `geolocation=(), microphone=(), camera=()` |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` (host vhost only; the container sends none because it speaks plain HTTP and a pinned `localhost` origin would affect every project on that machine) |
| `Content-Security-Policy` | `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'` |

The API adds its own set on every response (`observability.SECURITY_HEADERS`: the
same plus `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy` both
`same-origin`, and a CSP with `base-uri 'none'`), together with `X-Correlation-ID`
and `X-Response-Time-ms`.

> [!IMPORTANT]
> The cache rule is written with `expires`, never `add_header`: an `add_header`
> inside a `location` silently discards every `add_header` declared on the server.
> The console is a static copy (`/var/www/veyrs-console`) of `frontend/console/`; a
> deploy that does not refresh the copy serves the new API behind the old UI while
> every request still answers 200.

### Hostnames and the default server

`server_name` of the console vhost must list **every** hostname that reaches the
node. A name that is missing does not 404: nginx falls through to the
`default_server` (`infrastructure/nginx-veyrs-docs.conf`), which since 0.93.0 answers a
page request with a 301 to the Docs Center (`/docs-center/` of the console host), and a
`/api/` request by proxying it to the API. A failover test that follows redirects and asserts
only `200` would pass while operators receive documentation pages.
`tests/test_console_vhost_names.py` asserts the set of names, and that the console vhost is
not a catch-all (`_` or wildcards). Check on a live node with `nginx -T | grep server_name`.

### Documentation and product sites

There is one documentation site, the Docs Center, served under `/docs-center/` of the console;
since 0.121.0 it also carries the product pages (`/docs-center/product/`), and the product site
itself is served in public only. `nginx-veyrs-web.conf` stays as the reference for serving the
product site on a name of its own. Both are static, built by dependency-free generators:

| Site | Generator | Default output | Served |
|---|---|---|---|
| Docs Center | `python3 site/build.py [--out DIR] [--base /docs-center]` | `/var/www/veyrs` | by `nginx-veyrs-console.conf` under `/docs-center/` (`alias /var/www/veyrs/`); every absolute URL a page emits starts with `--base` (default `/docs-center`) |
| Product site | `python3 site/web/build_web.py [--out DIR] [--public]` | `/var/www/veyrs-web` | optional, by `nginx-veyrs-web.conf` at `/`, `try_files $uri $uri.html $uri/ =404`, `/assets/` cached 7 days |

The LAN build of the product site carries no documentation pages: its documentation links
open the Docs Center in the same tab, and its header has no console button. The vhost answers the
old `docs.html`, `manual.html` and `install.html` URLs (any locale) with a 301 to
`/docs-center/`, `/docs-center/USER_MANUAL.html` and `/docs-center/DOCKER_COMPOSE_MANUAL.html`.
Only the `--public` build (internet-facing, where the Docs Center does not resolve) still
renders `docs.html`, `manual.html` and `install.html` and links the other documents to the
public mirror.

The `/docs-center/` location has its own headers, because an `add_header` in a location drops
every server-level one: `X-Content-Type-Options`, `X-Frame-Options DENY`,
`Referrer-Policy no-referrer`, `Permissions-Policy`, `Strict-Transport-Security` and a
Content-Security-Policy that allows scripts only from the same origin and inline styles
(`default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; ...`),
plus `expires 1h`. The product site's own pages keep the stricter `script-src 'none'` policy.

All three vhosts are versioned in `infrastructure/` since 0.41.0:
`nginx-veyrs-console.conf`, `nginx-veyrs-web.conf` and `nginx-veyrs-docs.conf`. The last is
still the `default_server` (`server_name _`) but no longer serves files: it proxies `/api/`,
`/healthz`, `/readyz`, `/docs`, `/redoc`, `/openapi.json` and the allow-listed `/metrics`
to the API, and 301-redirects every other path, and the Docs Center's own
`/api/guide.html`, `/api/openapi.json` and `/api/reference/` pages, to the same path under
`/docs-center/` of the console host. The console vhost's `= /documentation` 302s to the
Docs Center. `tests/test_fix_deploy.py` asserts the `server_name` sets (no name in two
vhosts, the docs vhost stays the default), the `/docs-center/` alias, its CSP and HSTS, the
redirects, and that no `location` with its own `add_header` drops the server-level security
headers.

Publish with **`scripts/publish-sites.sh`**, once per node: it builds the Docs Center
(and, with `--only web`, the product site) and the console copy (`frontend/console/` whole, fonts included, plus the brand
files under `static/`), each beside its live directory, and swaps it in atomically
(`renameat2(RENAME_EXCHANGE)`; `site/atomic_swap.py`). The Docs Center keeps its own root, so
swapping the product site never removes it. The previous tree stays in
`<root>.prev` for rollback (`mv`). It ends with one fingerprint line per tree: run it on both
nodes and compare the lines. `site/build.py` itself builds and swaps the same way, so a
rebuild does not remove `static/` from under a loading page, and a document deleted from
`docs/` does not linger.

## TLS termination

Since 0.42.0 (native) and 0.57.0 (Docker) VEYRS can serve its own web
certificate: an operator requests or imports it in Settings, Administration,
Platform, Web certificate, and `veyrs-tls-sync.timer` (native) or the `tls`
service (Docker, HTTPS on `VEYRS_HTTPS_BIND`) installs it, tests nginx and
reloads ([web certificate](../functional/web-certificate.md),
`backend/veyrs/services/web_tls.py`). Without a certificate neither shape listens
on HTTPS. VEYRS refuses to boot in production with an `http://`
`VEYRS_PUBLIC_BASE_URL` (`Settings.assert_production_safe`).

**Option A: a reverse proxy in front** (the reference installation). The proxy terminates TLS and forwards to nginx
port 80 (native) or `VEYRS_HTTP_BIND` (Docker), preserving the `Host` header. Then:

1. Set `VEYRS_PUBLIC_BASE_URL` and `VEYRS_CORS_ORIGINS` to the `https://` origin.
2. Tell uvicorn which proxies to believe. In `/opt/veyrs/.env` (native) list **every** hop in front of the API: `VEYRS_FORWARDED_ALLOW_IPS=127.0.0.1,192.0.2.40` (the second address is the outer proxy as seen by the node's nginx). In Docker set `VEYRS_FRONT_PROXY_IPS`. If you skip this, every user is recorded and rate-limited as the proxy ([Troubleshooting](../troubleshooting/README.md#all-users-are-rate-limited-as-one-client)).
3. Add each public hostname to the console vhost's `server_name`.

**Option B: nginx terminates TLS** on the application node. Add a second server
block (or `listen 443 ssl` to the existing one) with your certificate, keep the
same `location` blocks, and redirect port 80:

```nginx
server {
    listen 443 ssl;
    server_name veyrs.example.com;
    ssl_certificate     /etc/ssl/veyrs/fullchain.pem;
    ssl_certificate_key /etc/ssl/veyrs/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;
    # ... same root, headers and location blocks as the port-80 server ...
}
server { listen 80; server_name veyrs.example.com; return 301 https://$host$request_uri; }
```

With Option B by hand, certificates are your responsibility; VEYRS ships no ACME client (the console flow above produces a CSR for your CA instead). After changing
nginx: `nginx -t && systemctl reload nginx`.

## Sources

- `infrastructure/systemd/*.service|*.timer|*.path` (read at 0.91.0), `integrations/systemd/*`, `integrations/veyrs-agent/veyrs-agent.service`, `infrastructure/backup/*`
- `docker/compose.yaml`, `docker/compose.external-db.yaml`, `docker/compose.https.yaml`, `docker/Dockerfile`, `docker/entrypoint.sh`, `docker/init.sh`, `docker/tick.sh`, `docker/console.conf`
- `infrastructure/nginx-veyrs-console.conf`, `infrastructure/nginx-veyrs-web.conf`, `infrastructure/nginx-veyrs-docs.conf`, `scripts/publish-sites.sh`, `install.sh` (steps 7 and 8), `tests/test_console_vhost_names.py`, `tests/test_fix_deploy.py`
- `backend/veyrs/main.py` (`/metrics`), `backend/veyrs/observability.py`, `backend/veyrs/services/intel_schedule.py`, `backend/veyrs/services/agents.py`, `backend/veyrs/services/tick.py`
- Read-only inspection of both application nodes on 2026-11-17 (the two dated observations)
