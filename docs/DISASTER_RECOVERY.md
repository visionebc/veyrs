---
title: Disaster recovery
purpose: State the recovery objectives and the rules that keep VEYRS recoverable, and point to the one procedure for each failure.
scope: Objectives, rules and the index of scenarios; every command (backup, verification, restore, drill, key rotation, recovery) is in the operations backup document, and the HA topology in the high availability runbook.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [scripts/backup.sh, scripts/restore.sh, docker/veyrs-docker.sh, install.sh, infrastructure/backup/veyrs-pgdump.sh, infrastructure/backup/veyrs-pgverify.sh, backend/veyrs/cli.py, backend/veyrs/services/secret_storage.py, backend/veyrs/config.py]
related: [operations/backup-dr.md, HIGH_AVAILABILITY.md, SYSTEM_MANUAL.md, SECURITY.md, DEPLOYMENT.md]
---

# Disaster Recovery

This page keeps the objectives, the rules and the index of scenarios. Every procedure
(the commands in full, the database-node timers, Docker, the restore drill, key rotation
and loss) has one home: [Backup, restore and disaster recovery](operations/backup-dr.md).

## Objectives

| | Target | Basis |
|---|---|---|
| RPO | 24 hours | Nightly backup. Lower it by raising backup frequency; the script is idempotent |
| RTO | 1 hour | Restore + verification on comparable hardware |

These are the *design* targets. They become real numbers only after a rehearsal,
and **no rehearsal has been performed against this build**.

## Rules

1. **Back up with the shipped tools, never with a bare `pg_dump` as the application
   role.** Every tenant table carries `FORCE ROW LEVEL SECURITY`, which binds the table
   owner too: `pg_dump` as `veyrs` is refused partway (`query would be affected by
   row-level security policy for table "..."`) after `--format=custom` has already
   written a plausible file (measured on production on 2026-09-21: 392 KB where the good
   dump is 509 MB). Use `scripts/backup.sh` (dumps as `postgres` or a `BYPASSRLS` role in
   `BACKUP_DSN`), `docker/veyrs-docker.sh backup` or the database-node units
   (`install.sh --with-backup-timers`): [what each does](operations/backup-dr.md#native-backup-scriptsbackupsh).
2. **Verify by listing, never by size.** Half a megabyte is plausible for a small
   installation; `pg_restore --list veyrs.dump | grep -c 'TABLE DATA'` must come close to
   the table count ([Verify a dump](operations/backup-dr.md#verify-a-dump)).
3. **The archive is as sensitive as the database**: it carries `.env`, hence
   `VEYRS_ENCRYPTION_KEY` (without it every stored third-party credential and TOTP secret
   is unrecoverable ciphertext). Mode 0600, and it must leave the host for a different
   physical machine ([What to back up](operations/backup-dr.md#what-to-back-up)).
   Streaming replication is not a backup: it replicates a `DROP TABLE` within milliseconds.
4. **Restore as a superuser, never as the application role**, and stop the API on every
   node that shares the database first. `scripts/restore.sh` does not overwrite `.env`:
   compare the encryption keys before starting the API ([Restore](operations/backup-dr.md#restore)).
5. **A backup that has never been restored is a hypothesis**: rehearse quarterly.

## Scenarios

| Failure | Procedure |
|---|---|
| Database corruption or a bad change | [Database corruption](operations/backup-dr.md#database-corruption-or-a-bad-change) |
| Loss of an application node | [Loss of an application node](operations/backup-dr.md#loss-of-an-application-node) |
| Loss of the database node | [Loss of the database node](operations/backup-dr.md#loss-of-the-database-node); promotion stays manual ([High availability](HIGH_AVAILABILITY.md#promotion-is-manual-and-stays-manual)) |
| Host loss | [Host loss](operations/backup-dr.md#host-loss) |
| Encryption key exposed, still known | [Planned key rotation](#planned-key-rotation-the-old-key-is-known) |
| Encryption key lost, database intact | [Key loss](operations/backup-dr.md#encryption-key-loss-with-an-intact-database): everything except third-party credentials survives; there is no way around re-entering them |
| Accidental tenant deletion | [Tenant deletion](operations/backup-dr.md#accidental-tenant-deletion): no API route deletes an organization and there is no soft delete, so restore is the only route |
| Feeds unreachable | [Continuity of intelligence](operations/backup-dr.md#continuity-of-intelligence): VEYRS keeps working on cached data |

### Planned key rotation (the old key is known)

Procedure: [Backup and DR, `VEYRS_ENCRYPTION_KEY` planned](operations/backup-dr.md#veyrs_encryption_key-planned-the-old-key-is-known)
(`veyrs keygen`, `VEYRS_ENCRYPTION_KEY_PREVIOUS`, `veyrs secrets rekey --apply`, then a fresh backup).

## Rehearsing

Procedure: [Restore drill](operations/backup-dr.md#restore-drill). `veyrs-pgverify.timer`
automates the restore and the row-count and policy comparison of the latest dump every
week; it proves the data and the policies come back, not that the application works on them.
