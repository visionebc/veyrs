---
title: Backup, restore and disaster recovery
purpose: Give complete, copy-pasteable runbooks to back up, verify, restore and rehearse VEYRS, rotate its keys and recover from the failures that matter.
scope: The one home of every backup, restore, drill, key-rotation and recovery procedure (native, database node, Docker); the recovery objectives are in DISASTER_RECOVERY.md and the standby topology in HIGH_AVAILABILITY.md.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [scripts/backup.sh, scripts/restore.sh, infrastructure/backup/veyrs-pgdump.sh, infrastructure/backup/veyrs-pgverify.sh, infrastructure/backup/veyrs-replcheck.sh, infrastructure/backup/veyrs-alert.sh, infrastructure/backup, install.sh, docker/veyrs-docker.sh, backend/veyrs/cli.py, backend/veyrs/services/secret_storage.py, backend/veyrs/db.py, backend/veyrs/config.py]
related: [DISASTER_RECOVERY.md, HIGH_AVAILABILITY.md, operations/upgrade-rollback.md, operations/monitoring.md, troubleshooting/README.md, SECURITY.md, DATABASE.md]
---

# Backup, restore and disaster recovery

> [!CAUTION]
> **Never take a backup with a bare `pg_dump` as the application role.** Every tenant
> table carries `FORCE ROW LEVEL SECURITY` (237 of the 266 tables of the production
> schema collected for 0.91.0), which binds the table owner too. `pg_dump`
> as the `veyrs` role is refused partway (`query would be affected by row-level
> security policy for table "..."`) after `--format=custom` has already written a
> plausible file: measured on production on 2026-09-21 as 392 KB where the good dump
> was 509 MB. Use `scripts/backup.sh`, `docker/veyrs-docker.sh backup` or the
> database-node units below, and **verify by listing the archive, never by size**.
> The same applies to a restore: it must run as a superuser.

## What to back up

The inventory of what a restorable backup must contain (the database, both keys, vault entries, a ClickHouse event store, `var/documents/`) and what is deliberately not backed up (Redis) is kept once, in [Backup and recovery, data view](../database/backup-recovery.md#what-a-restorable-backup-contains). Which tool covers each item: `scripts/backup.sh` and `veyrs-pgdump` dump the database and `backup.sh` copies `.env` (keep a second copy of the keys off the database host); `veyrs-docker backup` dumps the database but not the `veyrs-var` volume; vault entries follow your vault's own procedure; code is re-downloadable.

The archive contains key material, so it is as sensitive as the database: mode 0600,
and it must leave the host. A backup on the same disk as the database protects you
from mistakes, not from losing the disk.

The recovery objectives (RPO 24 h, RTO 1 h, design figures not yet measured) are stated
once, in [Disaster recovery, objectives](../DISASTER_RECOVERY.md#objectives).

## Native backup: `scripts/backup.sh`

Run on the application node that holds `/opt/veyrs/.env`, as root:

```bash
/opt/veyrs/scripts/backup.sh
# -> /var/backups/veyrs/veyrs-YYYYMMDD-HHMMSS/
#    veyrs.dump  veyrs.toc  env  documents.tar.gz  MANIFEST  SHA256SUMS
```

What it does: dumps as the `postgres` OS user over peer authentication
(`pg_dump --format=custom --clean --if-exists`), proves the archive is readable
with `pg_restore --list` (writing `veyrs.toc`) and **refuses a dump that has fewer `TABLE DATA`
entries than tables** (a truncated or RLS-filtered archive still lists cleanly; a
partitioned parent such as `security_events` holds no rows and is not counted, its
partitions are), copies `.env` (0600), archives
`var/documents` if present, writes a `MANIFEST` (time, host, app version, git
commit) and `SHA256SUMS`, sets the directory to 0700, and deletes backups older than
`RETAIN_DAYS` (default 30).

> [!IMPORTANT]
> Until 0.121 the default folder was `/opt/veyrs/var/backups`, inside the tree the API's
> account can write. New backups go to `/var/backups/veyrs`. The ones already in the old
> folder stay there: nothing moves, prunes or deletes them, and `install.sh` names the
> folder while it holds any. Move or delete them yourself, and point your own copy
> jobs (cron, rsync) at the new folder.

`veyrs-pgdump` and the updater use the same folder. Each prunes only what it made:
`backup.sh` the folders `veyrs-<date>-<time>/`, `veyrs-pgdump` its files
`veyrs-<date>T<time>Z.dump`, the updater nothing (`veyrs-pre-<version>-*`).

On a database node with the scheduled backups, copy `veyrs-pgdump.sh` and
`veyrs-pgverify.sh` to `/usr/local/sbin/` again after updating to 0.122, both together
(below, or `install.sh --with-backup-timers`). The folder now belongs to root, and the
older `veyrs-pgverify.sh` reads the dump as `postgres`.

| Variable | Default | Purpose |
|---|---|---|
| `APP_DIR` | `/opt/veyrs` | where `.env` is read |
| `BACKUP_DIR` | `/var/backups/veyrs` | destination, root-only |
| `RETAIN_DAYS` | `30` | pruning |
| `BACKUP_DSN` | unset | a connection string for a superuser or `BYPASSRLS` role, **required when the database is on another host**. Keep it in the root-only `/etc/veyrs/backup.env` (loaded by `backup.sh` and by `veyrs-updater.service`) rather than in `.env`, whose settings end up in the environment of the API's process |
| `BACKUP_ENV` | `/etc/veyrs/backup.env` | optional root-only file sourced after `.env` |

The script refuses peer authentication when the database in `VEYRS_DATABASE_URL` is
not local: a node that carries a local PostgreSQL only for `veyrs_test` would
otherwise produce a well-formed backup of the wrong server. For a remote or managed
database create a dedicated backup role (run as the server's superuser):

```sql
CREATE ROLE veyrs_backup LOGIN BYPASSRLS PASSWORD '<strong>';
GRANT pg_read_all_data TO veyrs_backup;
```

```bash
BACKUP_DSN='postgresql://veyrs_backup:CHANGE_ME@db.example.com:5432/veyrs' /opt/veyrs/scripts/backup.sh
```

Schedule it and ship the result off the host (cron shown; a systemd timer works the
same):

```bash
cat > /etc/cron.d/veyrs-backup <<'EOF'
30 2 * * * root /opt/veyrs/scripts/backup.sh >>/var/log/veyrs-backup.log 2>&1 && rsync -a --chmod=go-rwx /var/backups/veyrs/ backup@192.0.2.50:/srv/veyrs-backups/
EOF
```

### Verify a dump

Size cannot tell a truncated dump from a small database. List it:

```bash
pg_restore --list /path/veyrs.dump | grep -c 'TABLE DATA'    # close to the table count (266 in the production schema of 0.91.0)
pg_restore --list /path/veyrs.dump | grep 'TABLE DATA' | grep -E ' (assets|findings|organizations|users) '
```

`docker/veyrs-docker.sh backup` refuses a dump with fewer than 50 `TABLE DATA`
entries. A count near 3 means the dump was refused partway by row level security.
`pg_restore` 15 or newer must be on the host that lists the archive.

## Scheduled logical backups

These run on the database node. `infrastructure/backup/` holds three timers and a
failure hook. `install.sh` installs them only when asked, with `--with-backup-timers`,
and they assume PostgreSQL runs locally on the database node under the OS account
`postgres`, database `veyrs`. Each service names `OnFailure=veyrs-alert@%n.service`:
`veyrs-alert.sh` writes a `crit` journal line tagged `veyrs-alert`, mails
`VEYRS_ALERT_MAIL` (set in `/etc/default/veyrs-alert`) when a mailer exists, and runs an
executable `/etc/veyrs/alert-hook` if present.

The journal line alone reaches nobody. Since 0.94.1 the repository ships a Telegram hook,
`infrastructure/backup/veyrs-alert-telegram.py` (standard library only; database hosts
often have no `curl`):

```bash
install -d -m 750 /etc/veyrs
install -m 750 /opt/veyrs/infrastructure/backup/veyrs-alert-telegram.py /etc/veyrs/alert-hook
install -m 600 /dev/null /etc/veyrs/alert-telegram.env
cat > /etc/veyrs/alert-telegram.env <<'EOF2'
VEYRS_ALERT_TELEGRAM_TOKEN=<bot token>
VEYRS_ALERT_TELEGRAM_CHATS=<chat id>[,<chat id>]
EOF2
/etc/veyrs/alert-hook --test     # exit 0 = at least one chat accepted the message
```

A copy of the database node's `/usr/local/sbin/veyrs-alert.sh` older than 0.94.1 works with
it unchanged. Check the whole path with `systemctl start veyrs-alert@veyrs-pgdump.service.service`
(the instance name repeats `.service` because the backup units pass `%n`).

| Timer | Does |
|---|---|
| `veyrs-pgdump.timer` (02:15 daily) | records live row counts of `assets`, `findings`, `organizations`, `users`; dumps as `postgres` with `pg_dump -Fc -Z6`; rejects a dump under 20 MB (`MIN_BYTES`) or lacking `TABLE DATA` for any canary with live rows; writes `<dump>.sha256`; pushes the dump and checksum off-host over ssh and compares the remote SHA-256; prunes local copies after 7 days (`KEEP_LOCAL_DAYS`) and remote after 30 (`KEEP_REMOTE_DAYS`) **only after** the new one is proven. Refuses to run unless the connected role is a superuser; refuses to call an on-host-only dump a backup |
| `veyrs-pgverify.timer` (Sunday 04:30) | restores the latest local dump into scratch database `veyrs_restore_check` (UTF8, `template0`) as `postgres` and checks that every live row of `assets`, `findings`, `organizations`, `users`, `asset_products`, `import_runs` created before the dump started (5 min margin, time read from the dump's file name) is in the restore (rows added after the dump are ignored, since 0.93.0), and the **RLS policies** twice: restored against the dump's own `POLICY` entries, and restored against live with the day partitions of `security_events` left out (they are created and dropped between the dump and the check, each with its own policy copy); drops the scratch database |
| `veyrs-replcheck.timer` (every 15 min) | slot active and not `lost`, walsender `streaming`, lag under 128 MB; the unit fails otherwise |

Install and configure, as root on the database node (the units execute
`/usr/local/sbin/veyrs-*.sh`). With the installer, `install.sh --with-backup-timers` (added
to the flags of that node's install) copies the four scripts to `/usr/local/sbin/` (0750,
root), the six units and `veyrs-alert@.service` to `/etc/systemd/system/`, and enables the
three timers; it then warns that the off-host target must be set. By hand, the same:

```bash
cd /opt/veyrs/infrastructure/backup
install -m 750 veyrs-pgdump.sh veyrs-pgverify.sh veyrs-replcheck.sh veyrs-alert.sh /usr/local/sbin/
install -m 644 veyrs-pgdump.service veyrs-pgdump.timer veyrs-pgverify.service veyrs-pgverify.timer \
               veyrs-replcheck.service veyrs-replcheck.timer veyrs-alert@.service /etc/systemd/system/

# The off-host target is site specific. Set it for YOUR site (the script defaults name a private address).
systemctl edit veyrs-pgdump.service        # add:
#   [Service]
#   Environment=REMOTE_HOST=backup.example.com REMOTE_USER=veyrsbak REMOTE_DIR=/var/backups/veyrs-offhost
#   Environment=REMOTE_KNOWN_HOSTS=/etc/veyrs/backup_known_hosts
# Pin the target's host key (recommended): read the fingerprint ON the target
# (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub), then
#   ssh-keyscan -t ed25519 backup.example.com > /etc/veyrs/backup_known_hosts
#   ssh-keygen -lf /etc/veyrs/backup_known_hosts    # must show the same fingerprint
# With REMOTE_KNOWN_HOSTS set, an unknown or changed key refuses the copy. Without
# it, the first contact is trusted and recorded in root's known_hosts (accept-new).
systemctl edit veyrs-replcheck.service     # add: Environment=STANDBY_IP=192.0.2.87 SLOT=veyrs_db_a2

# A dedicated, unprivileged key. A root key on the target would turn a compromise of the
# database node into root on the backup host.
ssh-keygen -t ed25519 -N '' -f /root/.ssh/id_veyrs_backup
#   on the target: create user veyrsbak owning REMOTE_DIR; authorize the key with the 'restrict' option

systemctl daemon-reload
systemctl enable --now veyrs-pgdump.timer veyrs-pgverify.timer veyrs-replcheck.timer
systemctl start veyrs-pgdump.service       # first run now; then read the result:
cat /var/lib/veyrs-backup/status
```

The off-host target must be a **different physical machine** from the database. If it
shares the machine, losing the machine loses every copy. Streaming replication is not a
backup either: it replicates a `DROP TABLE` within milliseconds.

Why `veyrs-pgdump.sh` looks paranoid: it counts the canary tables **before** dumping, so
the check has a reference that did not come from the dump, and it rotates old copies only
after the new one is proven, so an old backup is never deleted before a good new one
exists. `veyrs-pgverify.sh` restores as `postgres` **without** `--no-owner`: `--role=veyrs`
would submit the restore to row level security and foreign-key validation fails. First
measured run on the reference installation (2026-08-17): 444 MB, 78 data sections,
verified byte-for-byte on the target by SHA-256; the weekly proof compared 78 tables and
61 policies (89 tables and 72 policies on 2026-10-26). The other VEYRS units have no
failure hook: alert on `systemctl --failed` yourself ([Monitoring](monitoring.md#what-to-alert-on)).

## Docker backup

`docker/veyrs-docker.sh backup [FILE]` dumps as the superuser inside the `postgres`
container, refuses a dump with fewer than 50 `TABLE DATA` entries and refuses an external
database; the `veyrs-var` volume and `docker/.env` (the keys) are copied separately. The
procedure is in the [Docker Compose manual §10](../DOCKER_COMPOSE_MANUAL.md#10-backup-and-restore).

## Restore

### Native, with `scripts/restore.sh`

> [!CAUTION]
> This **drops and recreates** the schema of the VEYRS database (`pg_restore --clean
> --if-exists`). Take a fresh backup of the current state first if there is any chance
> you need it.

```bash
/opt/veyrs/scripts/restore.sh /var/backups/veyrs/veyrs-20260810-091500 --yes
```

Without `--yes` it prints the manifest and refuses. In order it: verifies
`SHA256SUMS`; selects a **superuser** route (peer authentication as `postgres` when
the database is on this host, otherwise `RESTORE_DSN`, checked to be a superuser
**before** anything is dropped); stops `veyrs-api`; restores; aborts with the API left
stopped if no `organizations` row came back (a superuser sees every tenant, so an empty
table means the load failed); restores documents; **does not overwrite `.env`**; runs
`init-db`; starts `veyrs-api`.

```bash
# Database on another host:
RESTORE_DSN='postgresql://postgres:CHANGE_ME@db.example.com:5432/veyrs' \
  /opt/veyrs/scripts/restore.sh /path/to/veyrs-20260810-091500 --yes
```

Then, always:

```bash
# Stop veyrs-api on EVERY other application node sharing the database BEFORE the restore (the script stops only its own).
grep ENCRYPTION_KEY /path/to/backup/env /opt/veyrs/.env    # the keys must match
curl -sf http://127.0.0.1:8000/readyz && curl -s http://127.0.0.1:8000/healthz
```

If `VEYRS_ENCRYPTION_KEY` in the backup's `env` differs from the current one, copy
the backup's value over before starting the API, or every stored credential will fail
to decrypt ([Key loss](#encryption-key-loss-with-an-intact-database)). Start the other
nodes only afterwards.

### Native, by hand (database node, or a dump from `veyrs-pgdump`)

Use this when `restore.sh` does not fit (database node, rebuilt host). The dump from
`veyrs-pgdump` has no `--clean`, so restore into an empty database, as `postgres`,
**without** `--no-owner` (the dump assigns tables to the application role; with
`--no-owner` they would belong to `postgres` and `init-db` could not re-apply the
policies):

```bash
systemctl stop veyrs-api                                    # on every application node
su postgres -c "createdb -E UTF8 -T template0 -O veyrs veyrs"   # drop the old one first if it exists; UTF8, never SQL_ASCII
su postgres -c "pg_restore -d veyrs --exit-on-error" < /var/backups/veyrs/veyrs-<stamp>.dump
cd /opt/veyrs && PYTHONPATH=backend venv/bin/python -m veyrs init-db   # idempotent: re-applies policies, seeds roles
systemctl start veyrs-api
```

Check as the superuser that structure survived (a restore that loses policies would
serve one tenant's data to another):

```bash
su postgres -c "psql -d veyrs -tAc \"select count(*) from pg_class where relkind='r' and relforcerowsecurity\""   # compare with the source database
su postgres -c "psql -d veyrs -tAc \"select count(*) from pg_policies\""
su postgres -c "psql -d veyrs -tAc \"select count(*) from organizations\""
```

`createdb -E UTF8 -T template0` is not optional: inheriting `SQL_ASCII` from
`template1` makes psycopg return `bytes`, and `pg_restore` still reports zero errors.

### Docker

Restore as the superuser into a recreated `postgres` volume, without `--no-owner`, with the
`docker/.env` that belongs to the data (same `VEYRS_ENCRYPTION_KEY` and `VEYRS_DB_USER`):
[Docker Compose manual §10.4](../DOCKER_COMPOSE_MANUAL.md#104-restore-bundled-database).

## Restore drill

A backup that has never been restored is a hypothesis. Do this quarterly, and after
any change to the backup procedure. It is also the only way to learn the real RTO.

1. Provision a scratch host or use the database node's spare capacity. Record the start time.
2. Restore the latest backup into a scratch database as in the by-hand procedure, with a different database name.
3. Compare against production as the superuser: `count(*)` of `organizations`, `users`, `assets`, `findings`; `pg_policies` count; `relforcerowsecurity` count.
4. Point a staging API at the scratch database (a separate `.env`, `VEYRS_ENVIRONMENT=development`) and sign in; compare finding counts with the production dashboard.
5. Run `./scripts/test.sh` against the restored data only on a database whose name ends in `_test`; the suite refuses anything else.
6. Record the elapsed time and the problems found. Drop the scratch database.

`veyrs-pgverify` automates steps 2 and 3 weekly for the latest dump; it proves the
data and the policies come back, not that the application works on them.

## Key rotation and key loss

### `VEYRS_ENCRYPTION_KEY`, planned (the old key is known)

Nothing is lost and nobody re-enters a credential. On **every** API node:

```bash
cd /opt/veyrs
veyrs() { PYTHONPATH=backend venv/bin/python -m veyrs "$@"; }
veyrs keygen                                  # prints a new Fernet key
# 1. In .env: VEYRS_ENCRYPTION_KEY=<new>   VEYRS_ENCRYPTION_KEY_PREVIOUS=<old>   (comma-separated if several)
systemctl restart veyrs-api                   # new values are sealed with the new key; old ones still open
veyrs secrets rekey                           # dry run: how many copies are under an old key, any row no key opens
veyrs secrets rekey --apply                   # re-seals every local copy (compare-and-swap per row; a second run converts nothing)
# 2. Remove VEYRS_ENCRYPTION_KEY_PREVIOUS from .env on every node; systemctl restart veyrs-api
#    (a value only the old key opened now fails loudly instead of silently)
```

Then take a fresh backup: older archives carry the old key in their `env`. `vault:`
values have no local copy and are not touched. Every registered credential is covered,
including the optional-module tokens, the RADIUS and OIDC secrets in organization settings
and the installation-wide values (web certificate private key, git update token, outbound
proxy password; only on a run without `--org`); the list is
in [Database, sealed columns](../database/README.md#encryption-at-rest-of-columns). Production refuses to boot if
`VEYRS_ENCRYPTION_KEY_PREVIOUS` contains the current key. Related commands:
`veyrs secrets status` (backend, vault health, counts per column and mode),
`veyrs secrets migrate --to local|mirror|vault [--apply]`, `veyrs secrets gc [--apply]`
([System manual §3](../SYSTEM_MANUAL.md#3-command-line-reference)).

### `VEYRS_SECRET_KEY`

It signs access tokens only. Change it on **every** node at once and restart: users
sign in again; refresh tokens and API keys are hashes and keep working. Different
values on different nodes (or an empty value, which mints a random key per worker)
reject tokens across nodes.

### Encryption key loss with an intact database

Everything except third-party credentials survives. There is no way around this. As
the database superuser, `NULL` the encrypted values, then re-enter them:

1. Generate a new key (`veyrs keygen`), set `VEYRS_ENCRYPTION_KEY`, restart.
2. Clear every value of the secret-storage registry (`backend/veyrs/services/secret_storage.py`; `veyrs secrets status` lists them by label): the tenant columns `COLUMNS` (the core connectors, the optional modules' tokens such as `cloud_clusters.token_enc` or `sentinel_peers.token_enc`, and `users.mfa_secret`), the global `web_certificates.key_sealed` (`GLOBAL_COLUMNS`), each organization's `settings` fields `ldap.bind_password_enc`, `radius.secret_enc` and `oidc.client_secret_enc` (`SETTINGS_SECRETS`), and the installation settings `update.git` token, `outbound_proxy` password and `intel_plus` credentials (`INSTALLATION_SECRETS`).
3. Values sealed with the same key outside the registry must also be re-entered: the credentials of the optional modules that call `encrypt()` directly (for example `features/soar`, `features/tip`, `features/xdr`, `features/secrets_exposure`).
4. Re-enter the credentials in the console; reset people who had TOTP with `veyrs mfa-reset --email USER --reason TEXT` ([Troubleshooting](../troubleshooting/README.md#mfa-reset-lost-phone-and-recovery-codes)) and have them re-enrol.

## Disaster scenarios

### Database corruption or a bad change

1. `systemctl stop veyrs-api` on every application node.
2. Restore the most recent good backup (above).
3. `curl -sf http://127.0.0.1:8000/readyz`.
4. Re-import scanner results since the backup timestamp; findings are deduplicated, so re-importing is idempotent.

Data-loss window: findings and ticket changes since the last backup. Intelligence
(CVE, EPSS, KEV, CWE) is re-fetchable: `veyrs sync-nvd --full`, `sync-epss`, `sync-kev`,
`sync-cwe`, or in the console Settings, Network access, Refresh all feeds now with "Also
reload the whole NVD history". A restored database that lacks the NVD history loads it by
itself on the next NVD pull (0.59.0).

### Loss of an application node

No data is lost: application nodes keep no state of their own beyond `.env` and the document roots ([Operations manual](README.md#where-state-lives)).
The proxy sends traffic to the surviving node. If the lost node ran the singleton units
(agent, intelligence, digest, jobs, module sync), move them with
[High availability, promote node 2](../HIGH_AVAILABILITY.md#promote-node-2-to-the-singleton-node-node-1-lost-for-a-prolonged-period),
**after confirming the dead node is not running them**.

### Loss of the database node

If a streaming standby exists, promote it with the runbook in
[High availability, promotion](../HIGH_AVAILABILITY.md#promotion-is-manual-and-stays-manual)
(manual on purpose: automatic promotion without fencing produces two primaries), then
rebuild a standby and take a fresh backup. Without a standby: provision a database host,
restore the latest verified dump ([by hand](#native-by-hand-database-node-or-a-dump-from-veyrs-pgdump)),
re-point every node's `VEYRS_DATABASE_URL`, restart.

### Host loss

Provision a comparable host, install ([Installation](installation.md)) with
`--skip-bootstrap`, restore instead of creating a new schema, restore `.env` from the
backup (**especially** `VEYRS_ENCRYPTION_KEY`), then re-point DNS or the proxy
upstream.

### Accidental tenant deletion

No API route or console action deletes an organization; it happens only in SQL and
cascades to every tenant row. There is no soft delete, so restoring from backup is the
only route. Treat it as a change request, not a click.

## Continuity of intelligence

If NVD, EPSS or CISA are unreachable, VEYRS keeps working on cached data. Freshness is
at `GET /api/v1/intel/health`, and the compliance signal `threat_feeds_active` reports
staleness as a control finding. Each feed has an offline path
(`POST /api/v1/intel/feeds/<feed>`) or an internal mirror through the `VEYRS_*_URL`
settings ([Technical requirements](../TECHNICAL_REQUIREMENTS.md)).

## Sources

- `scripts/backup.sh`, `scripts/restore.sh` (headers and flow), `infrastructure/backup/*`
- `docker/veyrs-docker.sh` (`cmd_backup`), `backend/veyrs/cli.py` (`init_db`)
- `backend/veyrs/services/secret_storage.py`, `services/ldap_auth.py`, `services/radius_auth.py`, `services/oidc_auth.py`
- `install.sh` (`--with-backup-timers`), `infrastructure/backup/veyrs-alert.sh`
