---
title: Backup and recovery, data view
purpose: Explain what must be preserved to restore VEYRS data, why a dump taken as the application role is unusable, how to verify a dump, and how the shipped scripts and the standby fit together.
scope: Data-level view only - what a restorable backup contains, why the role matters, how a dump is proven to hold data, what the standby does and does not protect; running the scripts and timers, restoring, drills and key rotation are in operations/backup-dr.md, the scenarios in DISASTER_RECOVERY.md and the standby runbook in HIGH_AVAILABILITY.md.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [scripts/backup.sh, scripts/restore.sh, infrastructure/backup/veyrs-pgdump.sh, infrastructure/backup/veyrs-pgverify.sh, infrastructure/backup/veyrs-replcheck.sh, infrastructure/backup/veyrs-alert.sh, infrastructure/backup/veyrs-alert@.service, infrastructure/backup/veyrs-pgdump.service, infrastructure/backup/veyrs-pgdump.timer, infrastructure/backup/veyrs-pgverify.timer, infrastructure/backup/veyrs-replcheck.timer, install.sh, docker/veyrs-docker.sh, tests/test_restore_as_superuser.py, tests/test_fix_deploy.py, backend/veyrs/cli.py, site/devref/data/schema.json]
related: [operations/backup-dr.md, DISASTER_RECOVERY.md, HIGH_AVAILABILITY.md, DOCKER_COMPOSE_MANUAL.md, database/README.md, database/lifecycle.md]
---

# Backup and recovery, data view

This page explains **what** has to be backed up and **how to prove** a backup holds data. How to take, schedule and restore backups (native, database node and container stack), the drill and key rotation are in [Backup, restore and disaster recovery](../operations/backup-dr.md); the scenarios in [DISASTER_RECOVERY.md](../DISASTER_RECOVERY.md); the standby and promotion runbook in [HIGH_AVAILABILITY.md](../HIGH_AVAILABILITY.md#the-database-standby).

## What a restorable backup contains

| Item | Why it is needed | Where it comes from |
|---|---|---|
| The PostgreSQL database (all tables: 236 from the models, plus the events module's partitioned `security_events` and its daily partitions) | All business data, audit trails, credentials ciphertext, the uploaded documents' extracted text and the compliance evidence (`compliance_evidence`) | `pg_dump --format=custom` as a superuser |
| `VEYRS_ENCRYPTION_KEY` (and any `VEYRS_ENCRYPTION_KEY_PREVIOUS`) | Without it every stored third-party credential and every TOTP seed is unrecoverable ciphertext ([README](README.md#encryption-at-rest-of-columns)) | `.env`, copied into the archive by `scripts/backup.sh` |
| `VEYRS_SECRET_KEY` | Signs access tokens; losing it only forces users to sign in again | `.env` |
| External vault entries, when `VEYRS_SECRET_BACKEND` is `vault` or `mirror` | The database then holds only `vault:` references | the vault's own backup; not covered by VEYRS scripts |
| ClickHouse event store, when the events module runs with `VEYRS_EVENT_STORE=clickhouse` | Security events then live outside PostgreSQL (`features/events/store/__init__.py`) | ClickHouse's own backup; no VEYRS backup script references ClickHouse (searched `scripts/`, `infrastructure/`, `docker/`) |
| `var/documents/` | Copied by `backup.sh` when the directory exists. Current releases keep the extracted text in the database and not the uploaded bytes; no code writes `var/documents` (native) or documents into the `veyrs-var` volume (Docker), and under `var/` the API writes only staged update uploads (`var/update-uploads`, `services/updates.py:754`), so it is normally absent | `scripts/backup.sh`; the Docker `backup` verb does not include the volume |

**Not backed up, by design:** Redis (the Compose service runs `--save '' --appendonly no`, `docker/compose.yaml:241`). It holds rate-limit counters, pending MFA and account-recovery codes, lockout back-off, OIDC flow state and RADIUS challenges, all short-lived, plus the events module's ingest buffer (events not yet stored in the database are lost with Redis) ([README](README.md#what-redis-holds)). After a restore, in-flight sign-ins simply start again.

**Re-fetchable instead of restored:** the intelligence catalogues (`cve`, `epss_*`, `kev_entries`, CPE) can be rebuilt with `sync-nvd --full`, `sync-epss` and `sync-kev`, but a restore is much faster than a full NVD backfill (`DISASTER_RECOVERY.md`, "Database corruption").

> [!IMPORTANT]
> The archive holds every tenant's data, every password hash and the encryption key. Treat it as equal in sensitivity to the live database: mode 0600 or 0700 directories, stored off the database host, and with the key never separated from the dump by the same access path as the data.

## The RLS trap: a dump as the application role is unusable

Every tenant table is `FORCE ROW LEVEL SECURITY`, which applies to the table **owner** as well, and the application role is the owner. The role must therefore never take or restore a dump. `pg_dump` as the application role fails with `query would be affected by row-level security policy for table "agent_job_events"` **after** `--format=custom` has already written a partial file: on 2026-09-21 a production measurement gave **392 KB where the good dump is 509 MB**, with a normal file name and extension. `docs/DISASTER_RECOVERY.md`, `docker/veyrs-docker.sh` and the header of `infrastructure/backup/veyrs-pgdump.sh` describe this same behaviour (by default `pg_dump` sets `row_security` off and raises an error when the role cannot bypass it).

The file is not a backup, and **neither the exit code nor the file name nor `pg_restore --list` alone proves otherwise**, because the table of contents lists the tables whether or not their data blocks are present. Rules that follow:

1. Dump as a **superuser** (peer authentication as `postgres` on the database host) or as a dedicated role with `BYPASSRLS` and `pg_read_all_data`, named in `BACKUP_DSN` ([how to create it](../operations/backup-dr.md#native-backup-scriptsbackupsh)).
2. **Restore as a superuser** too, without `--no-owner`: the data load under RLS is refused table by table, and `--no-owner` as `postgres` would leave the tables owned by `postgres` and unusable by the API (`scripts/restore.sh` header; `tests/test_restore_as_superuser.py`).
3. **Verify the content, not the size** (next section).

## Verifying a dump

Run as a superuser, with the archive in a directory the `postgres` OS user can read (not `/root`, where `pg_dump` as `postgres` also cannot write; `/var/tmp` works):

```bash
# on the database host, as root; replace the path
sudo -u postgres pg_restore --list /var/tmp/veyrs.dump | grep -c 'TABLE DATA'
```

`pg_dump` writes one `TABLE DATA` entry per table with storage, empty or not: every ordinary table and every `security_events` partition. The partitioned parent `security_events` holds no rows of its own, and PostgreSQL's `pg_dump` writes no data entry for a partitioned table. On the 2026-12-19 production snapshot that is 236 model tables plus 29 daily partitions, 265 data entries against 266 `TABLE` entries; the partition count changes every day, so compare with the live database rather than with a fixed number. A truncated dump shows a handful (the DR manual's example is "~3").

The stronger check, and the one the shipped timers use, compares **live row counts of tenant tables with the restored counts**, because those are exactly the tables an RLS-filtered dump empties. After restoring into a scratch database, as superuser:

```sql
-- psql as postgres, connected to the restored database
SELECT count(*) FROM organizations;                                   -- must be at least 1
SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public';  -- 266 in the 2026-12-19 production snapshot (237 + 29 partitions; varies)
SELECT count(*) FROM pg_policies;                                     -- 244 in that snapshot (236 veyrs_tenant_isolation: 206 model tables, security_events and its 29 partitions; 6 audit-prune; 2 auth_events)
```

A restore that loses policies would serve one tenant's rows to another, so the policy count belongs in every verification (`veyrs-pgverify.sh` compares it with the dump and, outside partitions, with production; table below). A superuser sees every tenant, so an empty `organizations` table after a restore means the data did not load, not that RLS hides it (`scripts/restore.sh`).

## Checks built into the shipped tools

Each tool applies the rule above automatically; what to run, where and how to schedule or restore with it is in [operations/backup-dr.md](../operations/backup-dr.md).

| Tool | Data check |
|---|---|
| `scripts/backup.sh` (application host) | Peer authentication only when the database is on this host, else `BACKUP_DSN`, so a local test PostgreSQL is never backed up by mistake. Aborts when the listing has fewer `TABLE DATA` entries than tables (`scripts/backup.sh:82-106`, since 0.41.0): partitioned parents (`relkind = 'p'`, read from the database: `security_events`) and `TABLE ATTACH` lines are not counted, their partitions are; `tests/test_restore_as_superuser.py` runs the script on a listing taken from a real dump with partitions. |
| `scripts/restore.sh` | Picks the superuser route (`RESTORE_DSN` must report `rolsuper = t`) **before** stopping the API or dropping anything; restores without `--no-owner` (as `postgres` it would leave the tables owned by `postgres`, unusable by the API); requires at least one `organizations` row afterwards, else leaves the API stopped; re-runs `init-db`. Covered by `tests/test_restore_as_superuser.py`. |
| `veyrs-pgdump.sh` (database node, daily) | Refuses to run unless superuser; counts live rows of the canaries `assets`, `findings`, `organizations`, `users` **before** dumping; fails under 20 MB (`MIN_BYTES`), on an unreadable archive, or when a canary with live rows has no `TABLE DATA`; verifies the off-host copy by SHA-256 and deletes old dumps only after the new one is proven. |
| `veyrs-pgverify.sh` (database node, weekly) | Restores the newest dump into the scratch database `veyrs_restore_check` (UTF8 from `template0`), checks that every production row of `assets`, `findings`, `organizations`, `users`, `asset_products`, `import_runs` created before the dump started (5 min margin) came back (rows created later are ignored: production keeps changing between the 02:15 dump and the check), and the RLS policies twice: restored against the dump's own `POLICY` entries, and restored against live for the policies outside partitions (`pg_class.relispartition`), because day partitions come and go between the dump and the check. |
| `docker/veyrs-docker.sh backup` | Dumps as `postgres` inside the database container and refuses fewer than 50 `TABLE DATA` entries; refuses to run at all against an external database. |

## Standby replication: what it protects

Streaming replication is **not** a backup: it copies a `DROP TABLE` within milliseconds. The asynchronous physical standby protects against the loss of the database node only, not against the loss of the physical host it runs on nor against logical damage; Redis is not replicated, so after a failover only its expiring state (codes, SSO flows) and the events module's unstored backlog are lost. Topology, WAL bounds and the manual promotion are in [HIGH_AVAILABILITY.md](../HIGH_AVAILABILITY.md#the-database-standby).

The data-level consequence: the recovery objective for **logical** damage (a bad `DELETE`, a mistaken tenant removal) is the last verified dump, not the standby.

## Data loss window after a restore

Findings, ticket updates and audit rows written since the backup are lost. Scanner imports are idempotent (findings dedupe on `(organization_id, asset_id, dedupe_key)`), so re-running imports since the backup timestamp is safe ([lifecycle.md](lifecycle.md#finding-identity-reopening-and-closure)). A removed organization is recoverable only from a backup ([lifecycle.md](lifecycle.md#cascade-deletes-when-an-organization-is-removed)).

## Sources

- `scripts/backup.sh`, `scripts/restore.sh`, `tests/test_restore_as_superuser.py`
- `infrastructure/backup/veyrs-pgdump.sh`, `veyrs-pgverify.sh`, `veyrs-replcheck.sh`, `veyrs-alert.sh`, their units and timers; `install.sh` (`--with-backup-timers`)
- `docker/veyrs-docker.sh` (`cmd_backup`)
- `docs/operations/backup-dr.md`, `docs/DISASTER_RECOVERY.md`, `docs/HIGH_AVAILABILITY.md`
