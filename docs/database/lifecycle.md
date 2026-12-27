---
title: Data lifecycle and retention
purpose: Document what creates, changes and removes rows in each major table, what is pruned and what grows without bound, and which integrity guarantees the database itself enforces.
scope: Row lifecycle, soft deletes, finding identity and reimport closure, cascade behaviour, audit immutability and pruning commands; backup and restore are in backup-recovery.md.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/api/v1/engagements.py, backend/veyrs/api/v1/assets.py, backend/veyrs/api/v1/notification_admin.py, backend/veyrs/models/engagement.py, backend/veyrs/services/correlation.py, backend/veyrs/services/engagements.py, backend/veyrs/services/dedupe.py, backend/veyrs/services/cmdb.py, backend/veyrs/services/intelligence.py, backend/veyrs/services/audit.py, backend/veyrs/services/ticketing.py, backend/veyrs/services/risk_register.py, backend/veyrs/services/retention.py, backend/veyrs/services/tick.py, backend/veyrs/services/notifications.py, backend/veyrs/intel/feeds.py, backend/veyrs/models/vulnerability.py, backend/veyrs/models/audit.py, backend/veyrs/schema_steps/step_auth.py, backend/veyrs/schema_steps/step_ingest.py, backend/veyrs/features/events/partitions.py, backend/veyrs/features/events/jobs.py, backend/veyrs/cli.py, backend/veyrs/config.py, site/devref/data/schema.json]
related: [database/README.md, database/er-diagrams.md, database/queries.md, database/backup-recovery.md, DISASTER_RECOVERY.md]
---

# Data lifecycle and retention

Two facts shape everything below.

1. **The application rarely deletes business rows.** Automatic deletion is limited to the retention prune of logs, run records and closed-finding history (`veyrs prune`, since 0.41.0), the EPSS history prune, the retention jobs of the optional modules (event partitions, detection runs and hits, signals, samples, snapshots), and the wholesale replacement of a CVE's child rows. Everything else is soft-deleted, revoked, closed or simply kept.
2. **No foreign key is `RESTRICT`.** Of the 471 foreign keys in the live schema (outside the event partitions), 344 cascade and 127 set the reference to `NULL`, so a manual `DELETE` on a parent never fails and silently removes or detaches children.

## Lifecycle of the major tables

"Writer" lists the module that creates rows (constructor or upsert found by code search); "Removal" is what can delete or retire them.

| Table(s) | Created or changed by | Removal and retention |
|---|---|---|
| `organizations` | `veyrs bootstrap` (`bootstrap`, `cli.py:435-462`), `PATCH /organization` for settings | Has `deleted_at` and `is_active` but **no route or command deletes or deactivates one**. Removal is SQL only. |
| `users`, `user_roles`, `team_members` | Admin API (`api/v1/admin.py`), login provisioning (`api/v1/auth.py`), CSV/team import, `veyrs bootstrap` | `DELETE /users/{id}` sets `deleted_at` and `is_active = false` (`delete_user`, `admin.py:1127-1139`). Manual role grants are replaced; `origin = directory` grants are reconciled on every directory login (`_sync_directory_roles`, `auth.py:191-229`). Rows are never hard-deleted. |
| `refresh_tokens` | Created at login and on every rotation; `revoked_at` set on rotation, expiry, logout; a replay of a rotated token revokes the whole `family_id` (`refresh`, `api/v1/auth.py:727-809`) | Deleted by `veyrs prune` 30 days (`VEYRS_RETENTION_TOKENS_DAYS`) after expiry or revocation; see [Pruning and retention](#pruning-and-retention). |
| `api_keys` | Admin API | Revoked by `revoked_at`; never deleted by the application. |
| `assets`, `asset_products` | Asset API, importers, `veyrs import-inventory`, CMDB promotion, `services/inventory.py` | `DELETE /assets/{id}` soft-deletes (`deleted_at`, `is_active = false`; `api/v1/assets.py:941-954`). An import with `create_assets` that reports a host whose `import:<key>` row was soft-deleted **revives** that row (since 0.41.0, `resolve_asset`, `services/importers/base.py:569-604`; before, the run failed on the unique `(organization_id, external_id)`). `asset_products` rows for one `detected_by` source are deleted when an inventory import runs with `replace` and the product is no longer listed (`services/inventory.py:388-398`). |
| `asset_sources`, `asset_source_runs`, `asset_source_records` | CMDB sync (`services/cmdb.py`) | Records are upserted, flagged `is_absent`/`absent_since` when a pull sync no longer lists them, and un-flagged if they reappear (`services/cmdb.py:1765-1772`). Deleting a source cascades to its runs and records (`delete_source`, `api/v1/cmdb.py:729`). Finished `asset_source_runs` are pruned by `veyrs prune`. |
| `cve`, `cve_references`, `cve_cpe_match`, `cpe`, `vendors`, `products`, `product_versions` | NVD sync (`veyrs sync-nvd`), KEV (can create a stub `cve` row), uploads | CVE rows are upserted. `cve_references` and `cve_cpe_match` of a CVE are **deleted and re-inserted** on every revision, because NVD rewrites the full list (`_replace_children`, `services/intelligence.py:384`). Catalogue rows are never deleted. |
| `epss_scores` | `veyrs sync-epss`: set-based `INSERT ... ON CONFLICT DO UPDATE`, then `cve.epss_score` is refreshed from it (`intelligence.py:581-645`) | One row per CVE, overwritten. |
| `epss_history` | Same sync, one row per CVE per scored day, unique `(cve_id, scored_on)` | **Pruned** by retention: see below. |
| `kev_entries` | `veyrs sync-kev` | Upserted; not deleted if CISA drops an entry (no delete code). |
| `feed_runs` | Every feed run writes one (`feed_run` context manager, `services/intelligence.py:41`) | Pruned by `veyrs prune` after 180 days (`VEYRS_RETENTION_RUNS_DAYS`); the newest run and the newest successful run of each feed always stay. |
| `vulnerabilities` | Created lazily per `(org, cve)` by correlation or per `(org, internal_ref)` by importers, both through `correlation.insert_vulnerability` | Never deleted by the application, except by `veyrs dedupe merge-duplicates --apply`, which merges rows that share `(cve_id, internal_ref)` after moving their findings, tickets and links. Deleting one cascades to its findings. |
| `findings` | Correlation and importers through `ensure_finding` (`correlation.py:682`) | Closed by state, never deleted by the application. See the next section. |
| `finding_events` | `record_event` on every state change, assignment, reopen (`correlation.py:590`) | Append-only in code; cascades from the finding. Rows of findings that are no longer open are pruned after 730 days (`VEYRS_RETENTION_EVENTS_DAYS`). |
| `risk_score_history` | A row is added when a score is new or moves by at least 0.1 (`services/risk.py:165,213`) | Cascades from the finding; rows of findings that are no longer open are pruned after 730 days (`VEYRS_RETENTION_EVENTS_DAYS`). |
| `sla_events`, `notifications`, `workflow_runs` | SLA sweep (`veyrs run-sla`), notification dispatcher, workflow engine | Pruned by `veyrs prune`: `sla_events` of findings no longer open after 730 days, `notifications` (read in-app messages, sent or failed e-mail rows) after 90 days, `workflow_runs` after 180 days. `notifications.status` is `pending`, `sent`, `failed` or `expired` (e-mail still queued after `VEYRS_NOTIFY_EMAIL_MAX_AGE_HOURS`, 0.50.7; `notify_email_max_age_hours`, `services/notifications.py:511-567`); `read_at` set by the user. |
| `tickets`, `ticket_comments`, `ticket_events`, `ticket_counters` | Ticket API and auto-ticketing (`services/ticketing.py`) | Tickets are closed or cancelled by state, never deleted. Since 0.79.0 a comment can be edited or deleted (soft: `deleted_at`, previous text kept in `comment_edited` / `comment_deleted` ticket events); since 0.87.0 a reply points at its thread's first comment (`parent_id`, `ON DELETE CASCADE`; `models/ticketing.py:235-246`). References are `VEYRS-<INC\|PRB\|CHG\|REQ\|REM\|EXC>-nnnnnn` from a per-tenant counter: the row is created with `INSERT ... ON CONFLICT DO NOTHING` and then taken `FOR UPDATE` (`ticketing.next_reference`, 0.41.0). |
| `risk_register` and children | Risk register API (`services/risk_register.py`) | **Soft delete** (`deleted_at`) with an event row, because "was this ever raised?" must stay answerable (`delete_risk`, `api/v1/risk_register.py:447`). Codes are `RISK-nnnnnn` from `ticket_counters` with `ticket_type = 'risk_register'` (`next_code`, `services/risk_register.py:57-88`). RACI rows are deleted and recreated when the RACI is replaced (`services/risk_register.py:358`). |
| `engagements`, `scan_tests`, `test_findings`, `endpoints`, `finding_endpoints` | Importers and `services/engagements.py`, `services/endpoints.py`; `PATCH /engagements/{id}` and `PATCH /engagements/tests/{id}` (0.93.0) | Since 0.93.0 `DELETE /engagements/{id}` (`importer:admin`) hard-deletes an engagement: its `scan_tests` and their `test_findings` sightings cascade (`models/engagement.py:170,220`), so the next import of those scanners starts a fresh reconciliation scope; findings stay, and `import_runs`, `scanner_connectors` and `agent_jobs` keep their rows with the engagement set to `NULL`. The catch-all `continuous-scanning` engagement is refused with 409 (`delete_engagement`, `api/v1/engagements.py:306-331`). Endpoints are not deleted by the application. |
| `risk_acceptances`, `risk_acceptance_findings` | Acceptance workflow (`engagements.py`) | `pending`, `active`, `expired`, `revoked`, `rejected`; the `expire-acceptances` step of the maintenance tick expires them and reactivates their findings (`services/tick.py:188-189`, `services/engagements.py:527`). The same step also ends a single-finding acceptance (`POST /findings/{id}/accept-risk?until=`, stored in `findings.accepted_until`) on its date: the finding goes back to `triaged` unless a formal acceptance still governs it (`expire_finding_acceptances`, `services/engagements.py:540-593`, 0.93.0). Kept. |
| `compliance_*`, `control_*`, `assessment_gaps` | Compliance service and API | `compliance_evidence` has no update route: changed positions create new evidence, so "what did you have on 2026-03-01?" survives later edits. Frameworks seeded by `init-db` are rewritten idempotently. |
| `documents`, `document_chunks` | Document upload (`services/documents.py`) | `DELETE /knowledge/documents/{id}` hard-deletes the row (`delete_document`, `api/v1/knowledge.py:448`); chunks cascade; `compliance_evidence.document_id` and `risk_acceptances.proof_document_id` are set to `NULL`. |
| `knowledge_articles`, `knowledge_revisions`, `threat_sources`, `threat_articles` | Knowledge API; threat articles through `POST /intel/articles` (`ingest_articles`, `services/threatintel.py`) | Revisions append per edit. Threat articles are unique per `(org, content_hash)` and pruned after 365 days by publication date (`VEYRS_RETENTION_ARTICLES_DAYS`). Threat sources are a registry: no code polls them on their `poll_interval_minutes`, so articles arrive through `POST /intel/articles` (installation-wide sources are polled by the optional `intel_plus` module instead). |
| `ai_conversations`, `ai_messages`, `ai_providers`, `ai_policies` | AI API and gateway | Providers can be deleted (`delete_provider`, `api/v1/ai.py:343`); conversations are archived (`is_archived`, `models/ai.py:187`). |
| `exec_agents`, `agent_tools`, `agent_jobs`, `agent_job_events` | Agent API and lease protocol (`services/agents.py`) | Agent delete cascades tools and sets job `agent_id` to `NULL` (`delete_agent`, `api/v1/agents.py:812`). Job states: `queued`, `leased`, `running`, `succeeded`, `failed`, `cancelled`, `expired`. `agent_job_events` of finished jobs are pruned after 180 days (`VEYRS_RETENTION_RUNS_DAYS`); `agent_jobs` rows are kept. |
| `audit_log`, `auth_events`, `ai_audit_log` | `services/audit.py` (`record`, `record_auth`, `record_ai`) | Append-only, enforced by a trigger since 0.41.0; pruned after 400 days (`VEYRS_RETENTION_AUDIT_DAYS`). See "Audit immutability". |
| `saved_views`, `report_queries` | Console users | Deleted by their owner; cascade with the owning user. |
| `report_schedules`, `report_snapshots`, `dashboard_layouts` (dashboards module, 0.86.0) | Report schedules and the module job that runs them (`features/dashboards/jobs.py`) | Snapshots older than 400 days (`HISTORY_DAYS`) are deleted by its `history_retention` job; `report_snapshots.schedule_id` is set to `NULL` when a schedule is deleted. |
| `asset_groups`, `webhook_endpoints`, `notification_templates` | Since 0.93.0: the routes under `/notifications/webhooks` and `/notifications/templates/{event}/{locale}` (`api/v1/notification_admin.py`), and the asset group routes under `/assets/groups` (`AssetGroupWrite`, `api/v1/assets.py:168-281`) | Deleted by their routes (hard delete). A deleted group clears the engagement's `asset_group_id` by its foreign key (`models/engagement.py:110`, `ON DELETE SET NULL`). `notification_templates` rows override a built-in template in `render()`; `webhook_endpoints` rows receive the `webhook` notifications queued by `queue_webhooks()` (`services/notifications.py`), which `veyrs prune` trims like the other notification rows. |

## Pruning and retention

Three retention mechanisms exist: the EPSS history prune (below); `veyrs prune` (`services/retention.py`, since 0.41.0), which the hourly maintenance tick runs with `--apply` (`run_maintenance`, `services/tick.py:251-266`); and the retention jobs of the optional modules, run by `veyrs jobs run-due` (table below).

| Mechanism | Detail | Source |
|---|---|---|
| Setting `VEYRS_EPSS_HISTORY_DAYS` | Default `365`; `0` keeps everything. A scored day is about 370,000 rows (about 80 MB); unpruned the table grew roughly 30 GB per year | `backend/veyrs/config.py` |
| Automatic prune | `sync-epss` prunes after each successful ingest, counted back from the **newest scored day**, not from today, so a stalled feed never erases its own history | `intel/feeds.py:234-238` |
| `python -m veyrs prune-epss-history [--days N] [--dry-run]` | Manual run; `--days 0` keeps all; one scored day per transaction to bound WAL and lock time | `cli.py:520`, `services/intelligence.py:694` |

Dry run first, then delete (run as the application OS user in the install directory, with the environment loaded):

```bash
cd /opt/veyrs
set -a; . ./.env; set +a
PYTHONPATH=backend venv/bin/python -m veyrs prune-epss-history --days 180 --dry-run
PYTHONPATH=backend venv/bin/python -m veyrs prune-epss-history --days 180
```

> [!CAUTION]
> The second command deletes `epss_history` rows older than 180 days before the newest snapshot, and cannot be undone except from a backup. Freed space is reused by PostgreSQL but not returned to the filesystem; that needs `VACUUM FULL`, which locks the table.

**`veyrs prune` rules** (`RULES`, `services/retention.py:54-94`). Each is `<timestamp> < now - days`; `0` keeps forever; dry run unless `--apply`; deletion in batches of 5,000.

| Setting (default days) | Tables | What goes |
|---|---|---|
| `VEYRS_RETENTION_AUDIT_DAYS` (400) | `audit_log`, `ai_audit_log`, `auth_events` | rows older than the cutoff, under `veyrs.audit_prune = 'on'` (the append-only trigger refuses any other delete) |
| `VEYRS_RETENTION_TOKENS_DAYS` (30) | `refresh_tokens` | expired or revoked tokens |
| `VEYRS_RETENTION_NOTIFICATIONS_DAYS` (90) | `notifications` | read in-app messages; sent or failed e-mail/webhook rows |
| `VEYRS_RETENTION_RUNS_DAYS` (180) | `workflow_runs`, `import_runs`, `asset_source_runs`, `agent_job_events`, `feed_runs` | finished runs and log lines of finished jobs; the newest and newest successful run per feed stay |
| `VEYRS_RETENTION_JOB_RUNS_DAYS` (14) | `job_runs` | finished module job runs |
| `VEYRS_RETENTION_EVENTS_DAYS` (730) | `finding_events`, `sla_events`, `risk_score_history` | only rows of findings that are no longer open |
| `VEYRS_RETENTION_ARTICLES_DAYS` (365) | `threat_articles` | by `published_at`, else `created_at` |

Defaults from `config.py:135-148`.

**Module retention jobs.** Each optional module that keeps growing history prunes it in its own job, per tenant:

| Module | Tables | Period (default) | Source |
|---|---|---|---|
| events | `security_events` daily partitions | whole partitions older than `VEYRS_EVENTS_RETENTION_DAYS` (30, the installation cap) are dropped; a tenant whose `retention_days` setting is shorter has its rows deleted | `partition_maintenance`, `retention`, `features/events/jobs.py:25-60`; `drop_expired`, `features/events/partitions.py:44` |
| events | `event_source_stats`, `risk_observations` | 7 days (`STATS_KEEP_DAYS`); the installation events cap | `features/events/health.py:31,119-124`; `features/events/jobs.py:53-55` |
| detection | `detection_rule_runs`, `detection_hits`, `detection_rule_tests`, expired `detection_exceptions` | 14, 90 and 30 days (tenant settings); exceptions 30 days after expiry | `retention`, `features/detection/scheduler.py:227-251`; defaults `features/detection/config.py:32-34` |
| sentinel | closed `sentinel_incidents`, `sentinel_coordination` | 400 days (`RETENTION_DAYS`) | `features/sentinel/jobs.py:15,44-58` |
| soar | finished `soar_runs`; `soar_webhook_deliveries` | tenant `retention_days` (180, at least 7); deliveries after 1 day | `housekeeping`, `features/soar/jobs.py:37-56` |
| tip | `tip_sightings`, `tip_feed_runs` | 365 days by `last_seen` (tenant setting); runs 90 days | `features/tip/jobs.py:17,74-79`, `features/tip/settings.py:48` |
| xdr | `xdr_signals` | 14 days | `prune_signals`, `features/xdr/service.py:152-157` |
| ueba | `ueba_hourly`, `ueba_anomalies` | 90 days (at least the baseline window) and 180 days | `features/ueba/service.py:116,787-792` |
| easm | `easm_observations`, `easm_changes` | tenant `retention_days` (180) | `retention`, `features/easm/jobs.py:48-62` |
| bizservices | `bizservice_kpi_samples`, `bizservice_health` | tenant `retention_days` (90) | `retention`, `features/bizservices/jobs.py:36-49` |
| dashboards | `report_snapshots` | 400 days (`HISTORY_DAYS`) | `history_retention`, `features/dashboards/jobs.py:17,43-53` |
| attack_paths | `ap_snapshots`, `ap_paths` | the newest `keep_snapshots` (5) snapshots per tenant are kept | `_prune`, `features/attack_paths/service.py:317-325` |

`background_jobs` is trimmed outside `veyrs prune`: each time a tenant starts a new console job, its finished jobs older than 14 days (`KEEP_DAYS`) are deleted (`services/background_jobs.py:57,122-124`).

**Tables no code prunes**, among those that grow with use: `ticket_events`, `ticket_comments`, `agent_jobs`, `test_findings`, and the module tables not listed above. Retention for these, if the organisation needs it, is an operator decision made in SQL as a superuser.

Other retention-like settings: `VEYRS_REFRESH_TOKEN_DAYS` (default 14) sets a token's `expires_at` (deletion is the `VEYRS_RETENTION_TOKENS_DAYS` rule); `RETAIN_DAYS` (default 30) in `scripts/backup.sh` prunes **backup directories**, not data.

## Finding identity, reopening and closure

### Identity

`findings` is unique on `(organization_id, asset_id, dedupe_key)` (`uq_findings_organization_id`). `dedupe_key` is `NOT NULL`, 64 characters, and `dedupe_algorithm` records which algorithm produced it.

| Algorithm | Key | Source |
|---|---|---|
| `legacy` (default for scanners already in production, and for CVE correlation) | SHA-256 over organization, asset, `vuln_ref`, port, protocol, path | `services/dedupe.py` `legacy_key`, `correlation.py:67-73` |
| `unique_id_from_tool`, `hash_code`, `unique_id_or_hash_code` | the scanner's own id, a hash of configured fields, or either | `services/dedupe.py` (`ALGORITHMS`) |

`ensure_finding` looks the finding up with `dedupe.find_existing`; if it is missing it inserts a `new` finding and a `detected` event, otherwise it refreshes `last_seen_at`. If the key changed (a tool starts emitting stable ids) the stored key is updated **unless another finding already holds the new key**.

`dedupe_revision` (0.41.0) records which revision of the key formula produced the key. Until 0.41.0 the SCA configurations (`trivy`, `grype`, `snyk`, `dependabot`, `npm_audit`, `pip_audit`) hashed a `cve` field that was always empty, so every CVE on one package and asset merged into one finding. Revision 2 folds the finding's CVE (its vulnerability's `cve_id`, else `internal_ref`) into the old key, so the new key of an existing row is computable from the row alone. Existing rows are at revision 1 (the column's server default) and are re-keyed exactly once, by either path:

- `python -m veyrs dedupe rehash [--org SLUG] [--apply]` re-keys them in place. Dry run by default; idempotent; a row whose new key another finding already holds is listed as a conflict and left alone.
- an import that sees the same record adopts the revision-1 finding of the **same vulnerability** and re-keys it, so deploying before running the command does not duplicate anything.

A pre-0.41.0 finding that had merged several CVEs stays with the CVE it was created for; the other CVEs get findings of their own on the next import. That is exposure the defect hid, not duplication.

```bash
cd /opt/veyrs
set -a; . ./.env; set +a
PYTHONPATH=backend venv/bin/python -m veyrs dedupe rehash            # dry run: counts per organization
PYTHONPATH=backend venv/bin/python -m veyrs dedupe rehash --apply    # write
```

### Reopening a regression

A finding seen again while in `remediated`, `verified` or `closed` (`REOPENABLE_STATES`, `correlation.py:45,741`) is reset to `new`, its `closed_at`, `remediated_at`, `verified_at`, SLA breach flags and escalation level are cleared, `detected_at` is set to now so **the SLA clock restarts**, and a `reopened` event records origin, previous state and import run. The check is on the **state**, not on `closed_at`, because `remediated` never sets `closed_at`.

### Sightings and absence counting

Reimport closure is scoped to a **test** (`scan_tests`), never to a scanner across the organisation, and, since 0.41.0, to the **assets the run covered**. A test is shared by every run of its engagement and scanner, so the test alone let a partial export or an agent job against another host count absences on hosts the run never looked at. A run covers the assets its records name (whatever their severity, including records it then rejects), its `target_asset`, `ImportOptions.covered_targets`, and an agent's job target when the agent attested coverage. A sighting on an uncovered asset is left untouched, so "consecutive" means consecutive runs that covered the asset.

```mermaid
flowchart TD
    I["Import run for a scan test"] --> S["record_sighting for every finding seen"]
    S --> R["reset consecutive_absences to 0, status present"]
    I --> U["reconcile_test over the test sightings not seen this run"]
    U --> A["consecutive_absences + 1, status absent"]
    A --> T{"closure on and consecutive_absences at threshold?"}
    T -- no --> K["finding stays open"]
    T -- yes --> C["finding moved to remediated with evidence absence"]
```

**Legend.** Rectangles are steps in `services/engagements.py` (`record_sighting`, `reconcile_test`); the diamond is the closure decision. Only findings this test has previously reported, on assets this run covered, are considered (since 0.41.0). The threshold defaults by engagement type (`ci_cd` 1, `scheduled` 2, `interactive` 0 = never; `DEFAULT_ABSENCE_THRESHOLD`, `services/engagements.py:48-52`), and closure (`close_absent`) is on by default whenever the threshold is above 0 (`services/engagements.py:281-282`); a caller may pass either explicitly.

- Table `test_findings`: unique `(organization_id, test_id, finding_id)`; columns `status` (`present` or `absent`), `consecutive_absences`, `last_seen_at`, `last_import_run_id`.
- Thresholds by engagement type (`DEFAULT_ABSENCE_THRESHOLD`, `engagements.py:48`): `ci_cd` closes after **1** missed run, `scheduled` after **2**, `interactive` never (`0`). A caller may override with `close_absent` and `absence_threshold`.
- Closure writes a `remediated` event with `reason = "absent from scanner export"`, `evidence = "absence"` (explicitly *not* a verified fix), the consecutive count, the threshold and the absent import run ids, then sets `findings.state = 'remediated'` and `remediated_at`. `remediated` is still an **open** state (`OPEN_STATES` in `models/vulnerability.py`), so the finding stays in the queue until verified.
- Automation's closures (this one and correlation's `no_longer_applicable`) go through `correlation.observe_fix`, allowed only from `OBSERVED_FIX_FROM` (every open state except `remediated` and `verification`). Before 0.41.0 a finding already `remediated` or in `verification` was re-closed on every later run, re-firing the event and resetting `remediated_at`.
- Scanner connectors: `close_absent` requires an engagement (refused otherwise, `services/scanners.py:519`); a failed or unattested agent run forces `close_absent` off (`services/agents.py:1007-1020`).
- `import_runs` records `stale_candidates`, `findings_marked_absent` and `findings_closed_absent` per run.
- CMDB records use a different, simpler flag: `asset_source_records.is_absent` and `absent_since`, set when `mark_absent` is on, which defaults to on for a pull driver and off for a file upload (`services/cmdb.py:1240-1279`), and cleared when the record reappears.

### Lifecycle states

Findings move along a table-driven graph (`ALLOWED_TRANSITIONS`, `models/vulnerability.py:59`); anything else is refused (HTTP 409). Open states: `new`, `triaged`, `risk_assessed`, `assigned`, `in_progress`, `mitigation`, `remediated`, `verification`, `deferred`, plus the extended states `confirmed`, `exploitable`, `mitigated`, `reopened` (`EXTENDED_STATES`, `models/vulnerability.py:55`; offered only while the `intel_plus` module is on, `features/intel_plus/service.py:396-405`). Closed states: `verified`, `closed`, `false_positive`, `duplicate`, `accepted_risk`, `exception`. These strings are not enforced by a database `CHECK`.

## Integrity guarantees: what the database enforces

| Guarantee | Enforced by | Note |
|---|---|---|
| One finding per `(org, asset, dedupe_key)` | unique constraint `uq_findings_organization_id` | all three columns are NOT NULL, so it holds |
| One vulnerability per `(org, cve_id, internal_ref)` | unique constraint `uq_vulnerabilities_organization_id`, `NULLS NOT DISTINCT` since 0.41.0 | Holds. Before, NULLs were distinct, so two concurrent correlators could insert the same `(org, cve, NULL)`. The loser of such a race now gets the winner's row (`correlation.insert_vulnerability`). |
| One accountable person per risk | partial unique index `uq_risk_register_one_accountable` on `risk_register_raci (risk_id) WHERE raci = 'A'` | database-enforced |
| One RACI seat per party | unique `(risk_id, raci, team_id, user_id)`, `NULLS NOT DISTINCT` since 0.41.0 | Holds. Every row has a NULL in `team_id` or `user_id`, so before 0.41.0 the key enforced nothing; the service also checks (`risk_register.py:348`) |
| One ticket reference per tenant | unique `(organization_id, reference)` | the per-tenant counter row is created with `ON CONFLICT DO NOTHING` and then taken `FOR UPDATE`, so two simultaneous first tickets of a type serialise instead of one failing (fixed in 0.41.0) |
| One user email and one username per tenant | unique `(organization_id, email)` and `(organization_id, username)` | `username` may be NULL |
| One EPSS value per CVE per day | unique `(cve_id, scored_on)` | upserted with `ON CONFLICT` |
| One document per content hash per tenant | unique `(organization_id, content_hash)` | |
| One threat article per content hash per tenant | unique `(organization_id, content_hash)` | |
| One engagement slug, one knowledge slug, one connector slug per tenant | unique `(organization_id, slug)` on each | |
| Each credential prefix, token hash, CPE string, vendor name, organization slug globally unique | unique indexes on `api_keys.prefix`, `refresh_tokens.token_hash`, `cpe.cpe23`, `vendors.name`, `organizations.slug`; `exec_agents.token_prefix` | |
| Tenant isolation | RLS, see [README.md](README.md#row-level-security-model) | `compliance_frameworks`, `roles` rely on the application; `auth_events` has its own policies |

Every unique key and index of every table is listed in the generated [DATABASE_SCHEMA.md](../DATABASE_SCHEMA.md); the relationships are drawn in [er-diagrams.md](er-diagrams.md).

The two `NULLS NOT DISTINCT` keys are converted on existing databases by `schema_steps/step_ingest.py`, run by `veyrs init-db`. If rows that differ only by NULL already exist, the step **fails and changes nothing**, naming the first clash. Resolve them with `python -m veyrs dedupe merge-duplicates` (dry run: lists each group) and `--apply` (keeps the oldest row of each group, moves findings, tickets, external links and risk links to it and re-keys `legacy` findings that hashed the removed row's id; a vulnerability with neither a CVE nor an internal ref is not a duplicate of another and is given `internal_ref = 'unidentified:<id>'` instead; duplicate RACI seats are removed), then re-run `veyrs init-db`.

## Cascade deletes when an organization is removed

No API route, console action or CLI command removes an organization (`docs/DISASTER_RECOVERY.md` states the same). It happens only as SQL, run as a superuser:

```sql
-- psql as postgres, connected to the veyrs database. DESTRUCTIVE.
DELETE FROM organizations WHERE slug = 'example-tenant';
```

> [!CAUTION]
> This removes the tenant and everything beneath it in one statement, including its `audit_log` rows. The only recovery is a restore from backup. Take a verified backup first and treat it as a change request.

What the database does (from the foreign keys in the live schema, `site/devref/data/schema.json`):

- **Deleted by cascade:** all **208** tables that have a foreign key to `organizations.id` (207 model tables plus the events module's partitioned `security_events`: every tenant-owned table, including `roles`, `audit_log` and `compliance_frameworks`, whose `organization_id` is nullable). Cascades continue through children, for example `compliance_frameworks` (custom ones) delete their `compliance_controls`, and findings delete their events, history, sightings and links.
- **Left behind:** `auth_events` and `ai_audit_log` rows carry the organization id as a plain `UUID` with no foreign key, so they **remain**. The 26 other tables with no tenant column (catalogues, `feed_runs`, installation tables, module reference data) are untouched.
- **Outside PostgreSQL:** credentials stored in an external vault (`vault:` or `vm1:` values) are not removed; list unreferenced entries with `python -m veyrs secrets gc` and delete them with `--apply`. Redis keys expire by themselves.

Referential actions are executed by PostgreSQL's integrity triggers, which the PostgreSQL documentation states bypass row security, so the cascade works under `FORCE ROW LEVEL SECURITY`. Needs manual verification: the cascade was not exercised live for this document.

## Audit immutability

| Claim | Reality in code | Status |
|---|---|---|
| "No UPDATE or DELETE path exists in the application for `audit_log`, `auth_events`, `ai_audit_log`" | True: `services/audit.py` only inserts, and no query in `api/`, `services/`, `intel/` deletes or updates them | Verified by code search |
| Append-only in the database (`models/audit.py` docstring, since 0.41.0) | A trigger from `schema_steps/step_auth.py` refuses `UPDATE`, `DELETE` and `TRUNCATE` on the three tables, except retention deletes under `SET LOCAL veyrs.audit_prune = 'on'` and foreign-key cascades. No `GRANT`/`REVOKE` is shipped: the application role owns the tables and could disable the trigger | Implemented (`tests/test_fix_auth.py`) |
| `audit_log` survives deletion of its organization | **It does not**: `audit_log.organization_id` is `ON DELETE CASCADE`; `auth_events` and `ai_audit_log` do survive | Implemented |

Audit writes run inside a SAVEPOINT (`session.begin_nested()`, `services/audit.py:128`). A row the policy or a constraint rejects is logged as `audit write failed` and **dropped**; the request continues. Security-relevant actions fail **closed** (SEC-15, `audit.fail_closed`): role, user and API-key changes, the MFA / password / API-key policies, LDAP / RADIUS / OIDC settings, organization slug, software updates, web certificates, trust store changes, module switches and secret-storage migrations. For them a rejected audit row raises, the request fails (500) and the change is rolled back with it, because the row is written in the same transaction before the commit. Secrets are redacted by key name before storage (`scrub`: `password`, `secret`, `token`, `key_hash`, `mfa_secret`, and any key containing `password`, `secret` or `token`).

To get true database-level immutability an operator would have to make the audit tables owned by a different role than the application and grant the application `INSERT, SELECT` only; the repository does not do this, and `init-db` would need the application to remain able to alter RLS on them.

## Sources

- `backend/veyrs/services/correlation.py`, `engagements.py`, `dedupe.py`, `cmdb.py`, `intelligence.py`, `audit.py`, `ticketing.py`, `risk_register.py`
- `backend/veyrs/models/vulnerability.py`, `audit.py`
- `backend/veyrs/cli.py`, `backend/veyrs/config.py`, `backend/veyrs/intel/feeds.py`
- `site/devref/data/schema.json` (live schema at 0.90.1) for foreign keys and unique constraints; `backend/veyrs/services/retention.py`, `services/tick.py`
