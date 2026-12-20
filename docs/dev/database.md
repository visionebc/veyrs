---
title: Database architecture
purpose: Understand how VEYRS talks to PostgreSQL — sessions, tenant isolation, schema management, locking, integrity and error handling — and find which code reads or writes each core table.
scope: The single PostgreSQL database of the API and its CLI/timers, as seen from the 0.93.0 code and the live schema collected at 07c93fe into site/devref/data/schema.json (0.91.0 to 0.93.0 added no model, table or column: 0.93.0 gives writers to three tables that existed, see Data integrity). Not covered — Redis, ClickHouse event storage internals, PostgreSQL server tuning, replication setup (see the operations docs).
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/db.py, backend/veyrs/config.py, backend/veyrs/cli.py, backend/veyrs/main.py, backend/veyrs/schema_steps/__init__.py, backend/veyrs/schema_steps/step_auth.py, backend/veyrs/schema_steps/step_api.py, backend/veyrs/schema_steps/step_ingest.py, backend/veyrs/schema_steps/step_search.py, backend/veyrs/security/deps.py, backend/veyrs/security/agent_auth.py, backend/veyrs/security/tenant_guard.py, backend/veyrs/services/audit.py, backend/veyrs/services/ticketing.py, backend/veyrs/services/background_jobs.py, backend/veyrs/services/importers/__init__.py, backend/veyrs/features/cases/service.py, backend/veyrs/features/events/schema.py, backend/veyrs/modules.py, migrations/README.md, scripts/backup.sh, scripts/restore.sh, infrastructure/backup/veyrs-pgdump.sh, infrastructure/backup/veyrs-pgverify.sh, site/devref/data/schema.json, site/devref/analyze.py, backend/veyrs/api/v1/assets.py, backend/veyrs/api/v1/vuln_schemas.py, backend/veyrs/api/v1/notification_admin.py, backend/veyrs/api/v1/engagements.py]
related: [DATABASE.md, database/README.md, database/lifecycle.md, database/backup-recovery.md, operations/backup-dr.md, THREAT_MODEL.md, security/hardening.md]
---

# Database architecture

> Analysed at commit `61ba3b8` (VEYRS 0.92.2, 2026-12-20), the base of release 0.93.0; the release's own changes on top of it were checked in the 0.93.0 tree: every citation into a file they touch was re-read and re-numbered. First written at `07c93fe` (0.90.1). Method: read `db.py`, `cli.py`, `schema_steps/`, the session dependencies and every lock site found by grep; counts come from the live schema in `site/devref/data/schema.json` and from the static analyzer (`site/devref/analyze.py`). Table usage is detected by call patterns and is a lower bound (see [Usage matrix](#usage-matrix)).

## At a glance

| Fact | Value | Evidence |
|---|---|---|
| Engine | PostgreSQL 15.19 (from `schema.json` `version`) | dev-tables.html |
| Relations in the live schema | 266: 236 model tables + `security_events` (day-partitioned parent) + 29 day partitions | dev-er.html ("(no model) (30 tables)") |
| Row-level security FORCED | 237 of 266: 207 model tables, the `security_events` parent and its 29 day partitions (the collector lists ordinary and partitioned tables, `scripts/devref-collect.py:101`) | `schema.json` `rls`; `schema.py` |
| Tables without RLS (global) | 29 | `schema.json` `rls.enabled = false` |
| Policies | 236 `veyrs_tenant_isolation` (232 strict + 4 credential-keyed), 3 + 3 audit-prune, 2 `auth_events` | `schema.json` `policies` |
| Foreign keys | 500: 373 `ON DELETE CASCADE`, 127 `ON DELETE SET NULL`, none `RESTRICT`/`NO ACTION` | `schema.json` `fks` |
| Unique / check constraints | 137 `UNIQUE`, 1 `CHECK` (`ck_compliance_frameworks_global_is_builtin`) | `schema.json` `uniq` |
| Indexes | 1,269 | `schema.json` `indexes` |
| Migration tool | none — models are the schema; `init-db` reconciles | `init_db`, `migrations/README.md` |
| Pool per worker | `pool_size=8`, `max_overflow=12`, `pool_pre_ping=True` | `db.py`, `config.py` (`db_pool_size`, `db_max_overflow`) |
| Statement guard | `statement_timeout = 30s`, `idle_in_transaction_session_timeout = 60s` per connection | `_harden_connection` |

## Engine and session management

`db.py` builds one module-level `engine` (`create_engine(settings.database_url, pool_pre_ping=True, pool_size=settings.db_pool_size, max_overflow=settings.db_max_overflow, future=True)`) and one `SessionLocal = sessionmaker(autoflush=False, expire_on_commit=False)`. **Verified.**

- **Connection hardening.** `_harden_connection` (engine `connect` event) runs `SET statement_timeout = '30s'` and `SET idle_in_transaction_session_timeout = '60s'`. A failure is not fatal: it logs one warning (`veyrs.db`) and the pool runs unbounded. The report builder lowers the timeout per run with `set_config('statement_timeout', …, true)` in `run`.
- **Connection ceiling.** The shipped unit starts uvicorn with `--workers 4` (`infrastructure/systemd/veyrs-api.service`), so the API alone can open 4 × (8 + 12) = 80 connections, before CLI commands, timers and workers. **Verified** (arithmetic from config defaults; deployed `.env` may override).
- **Request session.** `get_session` yields a `SessionLocal()` and always `close()`s it. There is no implicit commit: every write handler calls `session.commit()` itself; an exception before the commit leaves the transaction uncommitted and `close()` discards it.
- **`autoflush=False`.** Queries do not flush pending objects; code that needs generated ids calls `session.flush()` explicitly (for example `create_ticket`, `run_import`).
- **Session events** registered on the `Session` class (apply to every session, API and CLI):

| Event | Function | What it does |
|---|---|---|
| `after_begin` | `_rebind_tenant` | Re-runs `set_config('veyrs.current_org', …, true)` for every new transaction, so a `commit()` does not drop the tenant binding. |
| `before_flush` | `_note_asset_owner_change` | Remembers assets whose `team_id`/`owner_id` changed (in `session.info`). |
| `before_commit` | `_reassign_findings_of_changed_assets` | Flushes, then calls `reassign_asset_findings` so open findings follow the asset's new owner. |
| `after_soft_rollback` | `_forget_asset_owner_changes` | Drops the remembered asset ids. |

```mermaid
sequenceDiagram
  autonumber
  participant R as Route handler
  participant D as get_principal / tenant_session
  participant S as Session (SessionLocal)
  participant PG as PostgreSQL
  D->>S: SessionLocal() via get_session
  D->>PG: SELECT set_config('veyrs.current_org', org, true)
  Note over S: session.info["veyrs_tenant"] = org
  R->>PG: SELECT / INSERT ... (RLS predicate applies)
  R->>S: session.commit()
  S->>S: before_commit: reassign findings of re-owned assets
  S->>PG: COMMIT (transaction-local tenant setting ends)
  R->>PG: next statement opens a new transaction
  S->>PG: after_begin: set_config(... org ..., true) again
  D->>S: close() (get_session finally)
```

## Row-level security model

### Binding the tenant

`set_tenant` stores the organization id in `session.info["veyrs_tenant"]` and executes `SELECT set_config('veyrs.current_org', :v, true)`. The third argument makes the setting **transaction-local**, so a pooled connection never carries one request's tenant into the next; `_rebind_tenant` restores it after each `commit()`. `current_tenant` reads it back. **Verified.**

Where the binding happens:

| Caller | Context |
|---|---|
| `get_principal` | Every authenticated API request (JWT or API key), immediately after the credential resolves. |
| `tenant_session` | The `TenantSession` dependency (834 of 907 operations list it in `routes.json` `deps`). |
| `effective_permissions` | Before reading `user_roles` (RLS-forced), including on the pre-auth login path. |
| `get_agent`, `agent_session` | Execution-agent requests (`X-Agent-Token`). |
| `_create` | The background-job row, written outside a request session. |
| CLI and jobs | `SessionLocal()` + `set_tenant` per organization, e.g. `bootstrap`, `reassign_findings`, `group_tickets`; `create_case` re-binds defensively. |

### Policy classes

`init_db` creates the policies (`init_db`); the module-level sets `RLS_TABLES_SKIP`, `RLS_TABLES_PREAUTH`, `RLS_TABLES_STRICT_NULLABLE` and the predicates `STRICT_POLICY` / `PREAUTH_POLICY` are at the top of `cli.py` (lines 65-96).

| Class | Tables (live) | Predicate (`USING` and `WITH CHECK`) | Defined by |
|---|---:|---|---|
| Strict | 202 regular tables + `security_events` + 29 partitions | `organization_id::text = NULLIF(current_setting('veyrs.current_org', true), '')` — no tenant bound = zero rows, inserts refused | `init_db`; `schema.py` for the partitions |
| Credential-keyed (pre-auth) | 4: `users`, `refresh_tokens`, `api_keys`, `exec_agents` | `organization_id::text = COALESCE(NULLIF(current_setting(...), ''), organization_id::text)` — every row visible while unbound, strict once bound | `RLS_TABLES_PREAUTH` in `cli.py` |
| Strict despite nullable tenant | `audit_log`, `ai_audit_log` (counted in strict) | strict predicate | `RLS_TABLES_STRICT_NULLABLE` in `cli.py` |
| Own per-command policies | `auth_events` | INSERT `true`; SELECT own org, or unattributed rows when `veyrs.auth_events_unattributed = 'on'` | `_steps` |
| Audit prune | `audit_log`, `ai_audit_log`, `auth_events` | extra SELECT/DELETE policies when `veyrs.audit_prune = 'on'` | `_steps` |
| No RLS (global) | 29 (catalogues: `cve`, `cwe`, `cpe`, `epss_*`, `kev_entries`, `vendors`, `products`, `product_versions`, `compliance_*`, `organizations`, `roles`, `installation_settings`, `job_runs`, `job_state`, `trusted_cas`, `web_*`, module reference data) | — | `RLS_TABLES_SKIP`, tables without `organization_id`, nullable-tenant tables, `ModuleSpec.global_tables` |

`FORCE ROW LEVEL SECURITY` is what makes the policy bind the table **owner**, which is the application role itself (`init-db` runs as the role in `VEYRS_DATABASE_URL`, see `__init__.py`). A superuser or `BYPASSRLS` role still bypasses every policy.

### Guards around RLS

- **Startup refusal.** In production `lifespan` calls `rls_bypass_problem` and raises `RuntimeError("unsafe production configuration: …")` when the role bypasses RLS. **Verified.**
- **Unbound-tenant detector.** `install` (called at import of `security/deps.py`) hooks every ORM statement; `_check` flags a statement touching a table of `strict_tables` while no tenant is bound. Mode `off` in production, `log` with `VEYRS_DEBUG`, `raise`/`record` in tests. Raw `text()` SQL is not inspected (module docstring).
- **Pre-auth window.** The four credential-keyed tables are readable before a tenant is bound by design (login looks a user up by email). `get_principal` binds the tenant right after the credential resolves.

> [!NOTE]
> PostgreSQL does not apply RLS to the referential-integrity check of a foreign key, so a foreign key accepts the id of another tenant's row unless the application validates it. Up to 0.92.2 `update_asset` and `create_asset` copied `team_id`, `owner_id`, `department_id` and `business_service_id` without an ownership check. **Fixed in 0.93.0:** both call `_check_refs` (422 for a row of another tenant), like `_team_ok` in cases; test `test_asset_refs_tenant.py`. Other writers of foreign keys were not re-audited for this release.

## Schema management (no Alembic)

There are no migration files (`migrations/README.md`). The SQLAlchemy models are the schema and three idempotent mechanisms reconcile a live database with them. **Verified.**

| Command / mechanism | What it does | What it never does | Code |
|---|---|---|---|
| `veyrs init-db` | `Base.metadata.create_all()` (missing tables, feature models included), then `sync_columns()`, then RLS enable/force/policy per eligible table in one transaction, then every schema step, then `seed_roles()` and `seed_compliance()` | drop, rename, narrow or retype | `init_db`, `seed_roles`, `seed_compliance` |
| `veyrs sync-schema` | adds missing columns, single-column indexes and FKs; widens `VARCHAR(n)` to longer/`TEXT`; refuses a `NOT NULL` column without default on a non-empty table and prints the DDL | create tables, drop/rename/narrow/retype | `sync_columns` (dispatched from `main`) |
| Schema steps | `(identifier, SQL)` pairs from `schema_steps/step_*.py` in module-name order, then every feature's `ModuleSpec.schema_steps`; each statement in its own transaction; a failure aborts `init-db` with the step id | non-idempotent DDL (forbidden by contract) | `all_steps`, `apply_all`, `feature_schema_steps` |

Core schema steps (5 files listed on dev-tables.html#migrations):

| File | Concern |
|---|---|
| `step_api.py` | `compliance_frameworks`: replaces the global `UNIQUE (slug, version)` with scoped uniqueness; adds the `NOT VALID` check that only built-ins may be global. |
| `step_auth.py` | Append-only trigger `veyrs_audit_append_only()` on `audit_log`, `ai_audit_log`, `auth_events`; prune policies; `auth_events` RLS. |
| `step_ingest.py` | Rebuilds `vulnerabilities (organization_id, cve_id, internal_ref)` and `risk_register_raci` unique keys as `NULLS NOT DISTINCT`; fails instead of deleting duplicates (`_nulls_not_distinct`). |
| `step_search.py` | `gin_trgm_ops` indexes for `ILIKE` search, only when `pg_trgm` is installed (`_guarded`). |

```mermaid
flowchart LR
  A["veyrs init-db"] --> B["create_all()<br/>missing tables"]
  B --> C["sync_columns()<br/>add columns / indexes / FKs, widen VARCHAR"]
  C --> D["RLS loop<br/>ENABLE + FORCE + veyrs_tenant_isolation"]
  D --> E["apply_all()<br/>core step_*.py then feature schema_steps"]
  E --> F["seed_roles() + seed_compliance()"]
  G["veyrs sync-schema"] --> C
  click A "dev-f-backend-veyrs-cli-py.html#fn-init_db"
  click C "dev-f-backend-veyrs-cli-py.html#fn-sync_columns"
  click E "dev-f-backend-veyrs-schema-steps-init-py.html#fn-apply_all"
  click F "dev-f-backend-veyrs-cli-py.html#fn-seed_roles"
```

> [!IMPORTANT]
> A destructive change (drop, rename, narrow, retype) has no automated path. It is hand-written SQL run in a maintenance window (`migrations/README.md`). `sync-schema` alone does not create tables; a release with new tables needs `init-db` (which `scripts/restore.sh` runs unconditionally at line 107).

## Transactions and locking patterns

| Pattern | Where (function) | Purpose |
|---|---|---|
| Explicit `session.commit()` per handler | every write route, e.g. `create_ticket` (commits twice: ticket, then workflow trigger) | No unit-of-work middleware; the handler decides the boundary. |
| Roll back a dry run | `create_import` (`dry_run` → `session.rollback()`) | A preview leaves nothing, audit row included. |
| SAVEPOINT per audit write | `record`, `record_auth` (`session.begin_nested()`) | A rejected audit row is logged and dropped and the request continues, except for security-relevant actions (`fail_closed`: roles, users, API keys, sign-in policies, updates, certificates, trust store, module switches, secret storage), where the error is raised and the change rolls back with it (0.93.0, SEC-15). |
| `SELECT … FOR UPDATE` on a counter | `next_reference` (after `INSERT … ON CONFLICT DO NOTHING`), `next_code` | Gap-free per-tenant sequences without a unique-key race. |
| `FOR UPDATE` on a row being merged | `raise_alert`, `upsert_sighting`, `sync_feed`, `state_row` | Serialise concurrent updates of one aggregate row. |
| `FOR UPDATE SKIP LOCKED` queue claim | `claim_next`, `dispatch`, `_claim` | Several workers drain one queue without double-processing. |
| Transaction advisory lock | `_next_number`, `_next_number` (`pg_advisory_xact_lock(hashtext(...))`); the partition-creating function in `schema.py` | Per-tenant numbering (`MAX(number)+1`) and partition creation without races. |
| Try-lock, session level | `run_job`, `feed_lock`, `_advisory`, `run_source` (`pg_try_advisory_lock` on a dedicated connection) | One runner per job/feed across app nodes; a second runner skips. |
| Try-lock, transaction level | `claim_org` (`pg_try_advisory_xact_lock`) | One digest per organization per run. |
| Cooperative cancel = rollback | `checkpoint` raises `JobCancelled` (a `BaseException`) | A stopped job commits nothing. |

`with_for_update` appears at 9 call sites, advisory locks at 9 (grep of `backend/veyrs`). **Verified.**

## Data integrity

- **Foreign keys** (500) all carry an explicit delete action: tenant data cascades from `organizations` (`ON DELETE CASCADE`), references to users/teams/optional parents become `NULL` (`ON DELETE SET NULL`). Users are soft-deleted (`deleted_at`) by the application, so the cascades run only on hard deletes. Organizations carry `deleted_at` and `is_active`, but no route, console action or CLI command sets either: organizations are created by `veyrs bootstrap` (cli.py:449) and edited through `GET`/`PATCH /api/v1/organization` and `PUT /api/v1/organization/slug` (`routes.json`); `PATCH` answers 422 when `is_active` is sent (`OrganizationUpdate`).
- **Tables and columns nothing writes.** Up to 0.92.2 `asset_groups`, `webhook_endpoints` and `notification_templates` had models and no writer; 0.93.0 adds them (`create_group`, `create_webhook`, `put_template`). `Document.storage_key` is still never assigned. `sla_policies.triage_within_hours` and `verify_within_hours` are accepted by the policy API (vuln_schemas.py:561-562) and set by the built-in seeds, but no deadline logic reads them; only `remediate_within_hours` drives `sla_due_at`. `scan_tests.dedupe_config` is read by the importer (base.py:874) and, since 0.93.0, written by `PATCH /engagements/tests/{test_id}` (`update_test`).
- **Uniqueness** (137 constraints) is mostly per tenant, e.g. `findings UNIQUE (organization_id, asset_id, dedupe_key)`, `tickets UNIQUE (organization_id, reference)`, `assets UNIQUE (organization_id, external_id)`, `cases UNIQUE (organization_id, number)`.
- **Domain values are not CHECK-constrained.** Only one `CHECK` exists. States, severities, `ticket_type`, `criticality`, `exposure` and similar are `VARCHAR` validated (or not) by pydantic and services. Example: `AssetCreate` validates `criticality`/`exposure`/`environment`/`data_classification` against enums, `AssetUpdate` does the same since 0.93.0 (before, `PATCH /assets/{id}` stored any string); ticket `ticket_type`/`priority` became `Literal`s in the same release. Rows written before 0.93.0 are not re-validated. **Verified** (code).
- **Append-only audit trails.** Trigger `veyrs_audit_append_only()` refuses `UPDATE`, `DELETE`, `TRUNCATE` on `audit_log`, `ai_audit_log`, `auth_events` except under `SET LOCAL veyrs.audit_prune = 'on'` (retention, `prune`) or at trigger depth > 1 (FK cascades). The table owner can still disable the trigger (`step_auth.py` docstring).
- **NULL-safe keys.** `NULLS NOT DISTINCT` on two keys whose NULL column would otherwise make them enforce nothing (`step_ingest.py`).
- **Asset ownership consistency** is enforced in the session layer (`before_commit` hook above), not by a trigger.

## Error handling

The HTTP envelopes are listed once, in [API guide, error format](api.md#error-format). What matters at the database level: `IntegrityError` with SQLSTATE `23505` is a 409 `conflict`; every other `IntegrityError` (FK, NOT NULL, CHECK) and every other `SQLAlchemyError` (e.g. `DataError` for a value longer than its `VARCHAR`, `OperationalError` on `statement_timeout`) is a 500 `internal_error` logged with its traceback (`create_app._integrity_handler`, `create_app._db_handler`); an unreadable sealed credential is a 503 (`create_app._secret_handler`).

Patterns inside the code: an import whose parser or ingest fails is **recorded** on its `import_runs` row (`status = failed`, `error`) instead of raised (`run_import`); audit write failures are logged and swallowed except for fail-closed actions (`record`). Since 0.93.0 `"name": null` in `PATCH /assets/{id}` is refused by `AssetUpdate` with 422 instead of reaching the `NOT NULL` constraint (500).

## Backup and restore

| Artifact | What it does | Schedule |
|---|---|---|
| `scripts/backup.sh` | `pg_dump --format=custom` (as `BACKUP_DSN`, a superuser or `BYPASSRLS` role from the root-only `/etc/veyrs/backup.env`) + `.env` secrets + documents; 30-day retention (`RETAIN_DAYS`) | manual / operator cron |
| `scripts/restore.sh` | `pg_restore --clean --if-exists`, then `veyrs init-db` | manual |
| `veyrs-pgdump.sh` + `.timer` | logical dump as `postgres`, table-count sanity check (partitioned parents and `TABLE ATTACH` entries left out since 0.93.0), off-host copy whose SSH host key can be pinned with `REMOTE_KNOWN_HOSTS` (SEC-14) | daily 02:15 |
| `veyrs-pgverify.sh` + `.timer` | restores the dump into a scratch database and compares row counts; RLS policies are compared against the dump's own `POLICY` entries and, partitions left out, against live (0.93.0) | Sunday 04:30 |
| `veyrs-replcheck.sh` + `.timer` | replication health check | every 15 min |

Why the dump role matters: `pg_dump` as the application role meets `FORCE ROW LEVEL SECURITY` on the first tenant table and fails after writing a truncated archive (comment block in `veyrs-pgdump.sh`). Operational procedure: [backup and DR](../operations/backup-dr.md), [backup and recovery at data level](../database/backup-recovery.md), [disaster recovery](../DISASTER_RECOVERY.md). Whether the timers are enabled on a given installation: **Needs manual verification**.

## ER overview of the core domain

Drawn from `schema.json` foreign keys. Every table below also has `organization_id → organizations(id) ON DELETE CASCADE` (shown only for a few to keep the diagram readable). Full diagrams: dev-er.html.

```mermaid
erDiagram
  organizations ||--o{ users : "organization_id CASCADE"
  organizations ||--o{ teams : "organization_id CASCADE"
  organizations ||--o{ assets : "organization_id CASCADE"
  teams ||--o{ team_members : "team_id CASCADE"
  users ||--o{ team_members : "user_id CASCADE"
  teams |o--o{ assets : "team_id SET NULL"
  users |o--o{ assets : "owner_id SET NULL"
  assets ||--o{ asset_products : "asset_id CASCADE"
  products ||--o{ asset_products : "product_id CASCADE"
  cve |o--o{ vulnerabilities : "cve_id SET NULL"
  vulnerabilities ||--o{ findings : "vulnerability_id CASCADE"
  assets ||--o{ findings : "asset_id CASCADE"
  asset_products |o--o{ findings : "asset_product_id SET NULL"
  teams |o--o{ findings : "assigned_team_id SET NULL"
  findings ||--o{ finding_events : "finding_id CASCADE"
  findings |o--o{ tickets : "finding_id SET NULL"
  vulnerabilities |o--o{ tickets : "vulnerability_id SET NULL"
  assets |o--o{ tickets : "asset_id SET NULL"
  tickets |o--o{ tickets : "parent_id SET NULL"
  tickets ||--o{ ticket_events : "ticket_id CASCADE"
  engagements ||--o{ scan_tests : "engagement_id CASCADE"
  engagements |o--o{ import_runs : "engagement_id SET NULL"
  scan_tests |o--o{ import_runs : "test_id SET NULL"
  import_runs |o--o{ scan_tests : "last_import_run_id SET NULL"
  scan_tests ||--o{ test_findings : "test_id CASCADE"
  findings ||--o{ test_findings : "finding_id CASCADE"
  risk_acceptances ||--o{ risk_acceptance_findings : "acceptance_id CASCADE"
  findings ||--o{ risk_acceptance_findings : "finding_id CASCADE"
```

Reading it: a **vulnerability** is a tenant's view of one CVE (or an internal reference); a **finding** is that vulnerability on one asset and is the unit of work; an **import run** records one scanner file, optionally scoped to an **engagement**'s **scan test**, and `test_findings` records which findings a test reported (the basis of absence-based closure). Table pages: `organizations`, `users`, `teams`, `assets`, `vulnerabilities`, `cve`, `findings`, `tickets`, `engagements`, `scan_tests`, `import_runs`, `test_findings`.

## Usage matrix

The 25 tables referenced by the most application functions (tests excluded), from the same analyzer data that dev-tables.html shows as **Modified by** / **Referenced by functions**. Counts in parentheses are the number of functions.

> [!NOTE]
> Detection rule (heuristic, `site/devref/analyze.py` `_resolve_file`): a function "references" a table when it names the table's model class; it "modifies" it when it also calls `session.add/delete/merge/bulk_*` or `insert/update/delete()`. An ORM attribute assignment followed by `commit()` (for example `update_asset`) is **not** detected as a modification, and a function that adds an unrelated model while naming this one is a false positive. Treat the "modified by" column as a lower bound with noise.

| # | Table | Model (owning module) | Modified by (functions, top 4) | Operations in modifying functions | Referenced by (functions per module group, top 4) |
|---:|---|---|---|---|---|
| 1 | `findings` | `Finding` · `models.vulnerability` | `request_acceptance` (`services.engagements`), `evaluate_findings` (`services.sla`), `generate` (`features.remediation_plus.service`), `ensure_finding` (`services.correlation`) +5 (9) | COMMIT, DELETE, FLUSH, INSERT/UPDATE (ORM add), SELECT, SELECT by PK, SQL execute | `services` 63, `api.v1` 20, `features.dashboards` 20, `features.grc` 6 (135) |
| 2 | `assets` | `Asset` · `models.assets` | `upsert_asset` (`services.inventory`), `score_finding` (`services.risk`), `generate` (`features.remediation_plus.service`), `discover` (`features.cloud.service`) +7 (11) | COMMIT, FLUSH, INSERT/UPDATE (ORM add), ROLLBACK, SELECT, SELECT by PK, SQL execute | `services` 59, `api.v1` 11, `features.dashboards` 9, `features.soar` 5 (120) |
| 3 | `organizations` | `Organization` · `models.tenancy` | `_write` (`services.secret_storage`), `bootstrap` (`cli`), `build` (`features.grc.package`), `history_retention` (`features.dashboards.jobs`) +1 (5) | COMMIT, DELETE, FLUSH, INSERT/UPDATE (ORM add), SELECT, SELECT by PK, SQL execute, UPDATE | `services` 48, `api.v1` 12, `veyrs(core)` 3, `features.xdr` 3 (86) |
| 4 | `users` | `User` · `models.tenancy` | `queue` (`services.notifications`), `charge` (`security.lockout`), `_provision_from_directory` (`api.v1.auth`), `_sync_members` (`services.team_import`) +9 (13) | COMMIT, DELETE, FLUSH, INSERT/UPDATE (ORM add), ROLLBACK, SELECT, SELECT by PK, SQL execute, UPDATE | `api.v1` 21, `services` 17, `features.cases` 3, `features.dashboards` 2 (52) |
| 5 | `vulnerabilities` | `Vulnerability` · `models.vulnerability` | `score_finding` (`services.risk`), `generate` (`features.remediation_plus.service`), `insert_vulnerability` (`services.correlation`), `ensure_finding` (`services.correlation`) +1 (5) | DELETE, FLUSH, INSERT/UPDATE (ORM add), SAVEPOINT, SELECT, SELECT by PK, SQL execute | `services` 26, `api.v1` 10, `features.intel_plus` 3, `features.sentinel` 2 (46) |
| 6 | `teams` | `Team` · `models.tenancy` | `apply` (`services.team_import`), `_assign_roles` (`api.v1.admin`), `add_member` (`api.v1.admin`), `create_rule` (`api.v1.policies`) +5 (9) | COMMIT, DELETE, FLUSH, INSERT/UPDATE (ORM add), ROLLBACK, SELECT, SELECT by PK, SQL execute | `services` 15, `api.v1` 11, `features.cases` 1, `features.soar` 1 (29) |
| 7 | `tickets` | `Ticket` · `models.ticketing` | `create_ticket` (`services.ticketing`), `merge_duplicates` (`services.ingest_admin`) (2) | DELETE, FLUSH, INSERT/UPDATE (ORM add), SELECT, SQL execute | `services` 22, `api.v1` 6, `features.soar` 4, `features.cases` 2 (36) |
| 8 | `cve` | `Cve` · `models.intelligence` | `ingest` (`services.documents`), `score_finding` (`services.risk`), `ingest_articles` (`services.threatintel`), `ingest_epss` (`services.intelligence`) +2 (6) | COMMIT, FLUSH, INSERT/UPDATE (ORM add), SELECT, SELECT by PK, SQL execute, UPDATE | `services` 15, `api.v1` 4, `features.intel_plus` 3, `features.attack_paths` 1 (27) |
| 9 | `asset_products` | `AssetProduct` · `models.assets` | `install` (`services.inventory`), `generate` (`features.remediation_plus.service`), `_install_products` (`api.v1.assets`), `resolve_installation` (`services.importers.base`) +1 (5) | COMMIT, DELETE, FLUSH, INSERT/UPDATE (ORM add), SELECT, SELECT by PK, SQL execute | `services` 23, `api.v1` 2, `features.remediation_plus` 1, `features.sentinel` 1 (27) |
| 10 | `sentinel_incidents` | `SentinelIncident` · `features.sentinel.models` | `open_incident` (`features.sentinel.incident`), `retention` (`features.sentinel.jobs`) (2) | DELETE, FLUSH, INSERT/UPDATE (ORM add) | `features.sentinel` 23 (23) |
| 11 | `compliance_controls` | `ComplianceControl` · `models.compliance` | `refresh_automated_evidence` (`services.compliance`), `seed_frameworks` (`services.compliance`), `seed_library` (`features.grc.service`), `import_controls_csv` (`services.compliance`) +1 (5) | FLUSH, INSERT/UPDATE (ORM add), SELECT, SELECT by PK, SQL execute | `features.grc` 10, `api.v1` 3, `services` 3, `features.dashboards` 1 (17) |
| 12 | `products` | `Product` · `models.intelligence` | `upsert_product` (`services.intelligence`), `generate` (`features.remediation_plus.service`), `note_inventory_change` (`services.attribution`) (3) | FLUSH, INSERT/UPDATE (ORM add), SELECT, SELECT by PK, SQL execute | `services` 17, `api.v1` 2 (19) |
| 13 | `installation_settings` | `InstallationSetting` · `models.web_tls` | `set_state` (`modules`), `_store` (`services.intel_refresh`), `save_block` (`features.intel_plus.sources`), `seed_library` (`features.grc.service`) +5 (9) | COMMIT, FLUSH, INSERT/UPDATE (ORM add), SELECT, SELECT by PK, SQL execute | `services` 8, `features.grc` 1, `features.intel_plus` 1, `veyrs(core)` 1 (11) |
| 14 | `compliance_frameworks` | `ComplianceFramework` · `models.compliance` | `complete_assessment` (`services.compliance`), `seed_frameworks` (`services.compliance`), `seed_library` (`features.grc.service`), `create_framework` (`api.v1.compliance`) (4) | COMMIT, FLUSH, INSERT/UPDATE (ORM add), SELECT, SELECT by PK, SQL execute | `features.grc` 11, `api.v1` 2, `features.dashboards` 1, `services` 1 (15) |
| 15 | `sentinel_actions` | `SentinelAction` · `features.sentinel.models` | `propose` (`features.sentinel.service`) (1) | FLUSH, INSERT/UPDATE (ORM add), SELECT, SQL execute | `features.sentinel` 18 (18) |
| 16 | `asset_source_records` | `AssetSourceRecord` · `models.cmdb` | `clear` (`services.cmdb`), `_ingest` (`services.cmdb`) (2) | DELETE, FLUSH, INSERT/UPDATE (ORM add), SELECT, SELECT by PK, SQL execute | `services` 10, `api.v1` 6 (16) |
| 17 | `vendors` | `Vendor` · `models.intelligence` | `upsert_vendor` (`services.intelligence`) (1) | FLUSH, INSERT/UPDATE (ORM add), SELECT, SQL execute | `services` 11, `api.v1` 5, `features.remediation_plus` 1 (17) |
| 18 | `detection_alerts` | `Alert` · `features.detection.models` | `raise_alert` (`features.detection.alerts`), `link_case` (`features.detection.alerts`), `merge` (`features.cases.service`), `remove_link` (`features.cases.service`) (4) | DELETE, FLUSH, INSERT/UPDATE (ORM add), SAVEPOINT, SELECT, SELECT by PK, SQL execute, row lock (FOR UPDATE) | `features.detection` 9, `features.cases` 4 (13) |
| 19 | `roles` | `Role` · `models.tenancy` | `_sync_directory_roles` (`api.v1.auth`), `_assign_roles` (`api.v1.admin`), `seed_roles` (`cli`), `bootstrap` (`cli`) +1 (5) | COMMIT, DELETE, FLUSH, INSERT/UPDATE (ORM add), ROLLBACK, SELECT, SELECT by PK, SQL execute | `api.v1` 4, `features.soar` 3, `features.changes` 2, `features.sentinel` 1 (12) |
| 20 | `tip_indicators` | `TipIndicator` · `features.tip.models` | — (no add/delete detected) (0) | — | `features.tip` 17 (17) |
| 21 | `external_links` | `ExternalLink` · `models.integration` | `push_ticket` (`services.itsm`), `publish_article` (`services.docs`), `merge_duplicates` (`services.ingest_admin`), `push_finding` (`services.itsm`) (4) | DELETE, FLUSH, INSERT/UPDATE (ORM add), SELECT, SQL execute | `api.v1` 5, `services` 5, `features.soar` 1 (11) |
| 22 | `itsm_connectors` | `ItsmConnector` · `models.ticketing` | `create_connector` (`api.v1.integrations`) (1) | COMMIT, FLUSH, INSERT/UPDATE (ORM add), SELECT, SQL execute | `api.v1` 8, `services` 5, `features.soar` 1 (14) |
| 23 | `agent_jobs` | `AgentJob` · `models.agent` | `queue_job` (`services.agents`), `delete_agent` (`api.v1.agents`) (2) | COMMIT, DELETE, FLUSH, INSERT/UPDATE (ORM add), SELECT, SELECT by PK, SQL execute | `services` 8, `api.v1` 2, `features.changes` 1, `features.easm` 1 (12) |
| 24 | `cve_cpe_match` | `CveCpeMatch` · `models.intelligence` | `upsert_cve` (`services.intelligence`) (1) | FLUSH, INSERT/UPDATE (ORM add), SELECT by PK | `services` 11, `features.remediation_plus` 1, `features.sbom` 1 (13) |
| 25 | `soar_runs` | `SoarRun` · `features.soar.models` | `kill_active` (`features.soar.engine`), `_insert_run` (`features.soar.service`), `_reap` (`features.soar.engine`), `delete_playbook` (`features.soar.api`) +1 (5) | COMMIT, DELETE, FLUSH, INSERT/UPDATE (ORM add), ROLLBACK, SAVEPOINT, SELECT, SQL execute, UPDATE | `features.soar` 9 (9) |

## Related generated pages

dev-tables.html (every table: columns, FKs, indexes, RLS, functions) · dev-er.html (ER diagrams per model file) · dev-tables.html#migrations (schema steps) · `veyrs.models` · `veyrs.schema_steps` · [API guide](api.md) · [Code reference guide](code-reference.md)
