---
title: Database architecture
purpose: Explain how VEYRS uses PostgreSQL and Redis, how tenants are isolated, how the schema is created and changed, and how secrets are protected at rest.
scope: Engines, connections, tenant binding, row level security, schema management (init-db and sync-schema), seeding and column encryption; the column-level reference, ER diagrams, lifecycle, queries and backups live in the sibling documents.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/db.py, backend/veyrs/cli.py, backend/veyrs/config.py, backend/veyrs/main.py, backend/veyrs/models/base.py, backend/veyrs/models/__init__.py, backend/veyrs/schema_steps/__init__.py, backend/veyrs/schema_steps/step_api.py, backend/veyrs/schema_steps/step_auth.py, backend/veyrs/schema_steps/step_search.py, backend/veyrs/security/secrets.py, backend/veyrs/services/secret_storage.py, backend/veyrs/security/ratelimit.py, backend/veyrs/security/mfa_delivery.py, backend/veyrs/security/account_codes.py, backend/veyrs/security/lockout.py, backend/veyrs/security/deps.py, backend/veyrs/services/oidc_auth.py, backend/veyrs/services/radius_auth.py, backend/veyrs/services/notifications.py, backend/veyrs/features/events/buffer.py, docker/initdb.d/10-app-role.sh, install.sh, infrastructure/systemd/veyrs-api.service, tests/test_audit_rls.py, tests/test_schema_reconcile.py, tests/test_phase48_secret_vault.py, site/devref/data/schema.json, site/devref/data/results.json.gz]
related: [DATABASE.md, DATABASE_SCHEMA.md, database/er-diagrams.md, database/lifecycle.md, database/queries.md, database/backup-recovery.md, DISASTER_RECOVERY.md, HIGH_AVAILABILITY.md, THREAT_MODEL.md]
---

# Database architecture

VEYRS keeps all durable state in **one PostgreSQL 15+ database** (236 model tables, 99 core and 137 in the optional-module packages; the live schema adds the partitioned `security_events` and its daily partitions, created by a schema step) and all short-lived coordination state in **Redis**. There is no Alembic and no migration directory: the SQLAlchemy models are the schema, and two CLI commands reconcile a live database with them.

| Fact | Value | Source |
|---|---|---|
| Engine | PostgreSQL 15 or newer; `install.sh` refuses an older major | `install.sh:100` (`MIN_PG_MAJOR=15`) |
| Driver and ORM | psycopg 3 through SQLAlchemy 2.0 (`postgresql+psycopg://` URL) | `backend/veyrs/config.py` (`database_url`) |
| Encoding | UTF8 is mandatory; create the database from `template0` | `INSTALL.md` section 2 |
| Extensions | none required. `pg_trgm` is optional: when a superuser has installed it, `init-db` creates eight trigram indexes for the lexical search; without it the step does nothing (the 2026-12-19 production snapshot has all eight). No `pgvector`, no `uuid-ossp` | `backend/veyrs/schema_steps/step_search.py`; [queries.md](queries.md#search) |
| Primary keys | `UUID` generated in Python (`uuid.uuid4`), except `cve.id`, `cwe.id` (text identifiers) and the two 1:1 tables `epss_scores`/`kev_entries` (keyed by `cve_id`) | `backend/veyrs/models/base.py` (`uuid_pk`), `schema.json` |
| Foreign key actions | 471 FKs outside the event partitions: 344 `ON DELETE CASCADE`, 127 `ON DELETE SET NULL`; none is `RESTRICT` or `NO ACTION` | `site/devref/data/schema.json` (live production schema, 2026-12-19) |
| Constraint types in use | primary key, foreign key, unique (and unique indexes), and one `CHECK`: `ck_compliance_frameworks_global_is_builtin` (`is_builtin OR organization_id IS NOT NULL`, added `NOT VALID` by a schema step). **No PostgreSQL enum types**: states and kinds are `VARCHAR` validated by the application | `backend/veyrs/schema_steps/step_api.py`; no `CheckConstraint` or `Enum(` in `models/` or `features/*/models.py` |
| Constraint names | fixed by a naming convention so DDL is reproducible | `backend/veyrs/models/base.py:15` (`NAMING`) |
| Table count guard | `docs/DATABASE.md` must state the real table count; `DATABASE_SCHEMA.md` must match the models | `tests/test_docs_are_current.py` |

## Engines

```mermaid
flowchart LR
    subgraph app["API process, 4 uvicorn workers"]
        W["worker N"]
        P["SQLAlchemy pool, per worker"]
    end
    CLI["veyrs CLI and timers"]
    PG[("PostgreSQL 15, database veyrs")]
    RD[("Redis")]
    W --> P --> PG
    CLI --> PG
    W -. "rate limits, MFA codes, SSO state" .-> RD
    CLI -. "veyrs check: ping only" .-> RD
```

**Legend.** Solid arrows are durable-state access over the database role from `VEYRS_DATABASE_URL`; dashed arrows are Redis access through `VEYRS_REDIS_URL`. The CLI touches Redis only in `veyrs check` (a ping, `cli.py:526-532`); `mfa-test`, `mfa-setup` and `mfa-reset` deliver or reset factors without storing anything in Redis (`services/mfa_admin.py`). Worker count comes from `infrastructure/systemd/veyrs-api.service:28` (`--workers 4`).

### What PostgreSQL holds

Everything the product remembers: tenants, identities, assets, findings and their history, tickets, compliance evidence, uploaded document text, audit trails, feed catalogues. Binary uploads are **not** stored as files by default: `documents.text_content` holds the extracted text and `documents.storage_key` is optional (`backend/veyrs/models/knowledge.py`; `docs/DISASTER_RECOVERY.md` states the original bytes are not kept).

### What Redis holds

Redis holds short-lived coordination state; every family below expires except the events module's streams, which the ingest worker deletes once stored. The key families found in the code:

| Key pattern | Purpose | Lifetime | Source |
|---|---|---|---|
| `veyrs:rl:<identity>:<window>` | Rate-limit counters (general and `/auth/*` budgets) | window + 1 s | `backend/veyrs/security/ratelimit.py:130` |
| `veyrs:mfa:otp:<user_id>` | Hashed e-mail or Telegram sign-in code, with a try counter | `VEYRS_MFA_CODE_TTL`, default 300 s | `_key`, `backend/veyrs/security/mfa_delivery.py:19,152-153` |
| `veyrs:mfa:sent:<user_id>`, `veyrs:mfa:count:<user_id>` | Send throttles: one message per 30 s, six per 15 minutes | 30 s / 15 min | `backend/veyrs/security/mfa_delivery.py:53-55` |
| `veyrs:oidc:flow:<state>` | OIDC authorisation state, nonce and PKCE verifier (single use) | 600 s | `backend/veyrs/services/oidc_auth.py:63,273` |
| `veyrs:oidc:handoff:<token>` | One-time hand-off from the SSO callback to the console | 60 s | `backend/veyrs/services/oidc_auth.py:64,391` |
| `veyrs:radius:ch:<challenge_id>` | Pending RADIUS challenge (single use) | 180 s (`CHALLENGE_TTL`) | `backend/veyrs/services/radius_auth.py:77,379` |
| `veyrs:acct:<purpose>:<kind>:<user_id>` | Password-reset and e-mail-change codes (since 0.44.0), hashed, with send throttles | 900 s | `backend/veyrs/security/account_codes.py:31,35-37` |
| `veyrs:lockout:<user_id>:<generation>:<source>`, `veyrs:lockout:gen:<user_id>` | Per-source failed-credential back-off (since 0.41.0) | 1 day / 30 days | `backend/veyrs/security/lockout.py:54-58,98-99` |
| `veyrs:ev:<org>`, `veyrs:ev:streams`, `veyrs:ev:cnt:<source>`, `veyrs:ev:unknown`, `veyrs:ev:fp:<org>:<fingerprint>` | Events module (optional): Redis Streams buffer between the receivers and the ingest worker, plus dedupe markers | streams: until the worker stores the entry (not a TTL); dedupe markers: the tenant's dedupe window | `backend/veyrs/features/events/buffer.py:1-37` |

Failure behaviour differs per use, and this matters for operations:

- **Rate limiting fails open.** With Redis unreachable the limiter falls back to an in-process window (roughly N times the rate with N workers) or allows the request (`ratelimit.py:15`).
- **MFA codes and SSO state fail closed.** No Redis means no e-mail or Telegram code and no OIDC callback; login never degrades to password-only (`mfa_delivery.py:19-22`, `api/v1/auth.py:1226`).
- **Account lockout is split.** The account layer is stored in `users.failed_logins` and `users.locked_until`; the per-source back-off (since 0.41.0) is in Redis, and without Redis every failure counts toward the account layer instead (`security/lockout.py` docstring).

`veyrs check` and `GET /readyz` ping both PostgreSQL and Redis (`backend/veyrs/cli.py:512`, `backend/veyrs/main.py:116-131`).

## Connection management

All of it is in `backend/veyrs/db.py`.

| Setting | Value | Notes |
|---|---|---|
| Pool | `pool_size` = `VEYRS_DB_POOL_SIZE` (8), `max_overflow` = `VEYRS_DB_MAX_OVERFLOW` (12), `pool_pre_ping=True` | Per worker process (`db.py:26-33`, `config.py:94-95`, since 0.41.0). |
| Session factory | `autoflush=False`, `expire_on_commit=False` | `SessionLocal`, `db.py:35`. Code must `flush()` explicitly before queries that depend on pending rows; the `before_commit` hook flushes once itself (`db.py:117`). |
| Per-connection hardening | `SET statement_timeout = '30s'` and `SET idle_in_transaction_session_timeout = '60s'` on every new connection | `db.py:41-57`. A failed `SET` does not block the connection; it is logged once as a warning (`veyrs.db`). |
| Per-request override | the report builder sets `statement_timeout` to 20 s with `set_config(..., true)` (transaction-local) | `backend/veyrs/services/report_builder.py:938` |
| FastAPI dependency | `get_session()` yields a `SessionLocal()` and always closes it | `db.py:130-136` |

**Pool arithmetic.** With the shipped service unit (4 workers) and the 0.41.0 defaults the ceiling is `4 x (8 + 12) = 80` connections from the API alone, before the CLI and timers. PostgreSQL's default `max_connections` is 100, so raise `max_connections` or lower workers before raising pool sizes; `docs/DOCKER_COMPOSE_MANUAL.md` gives the same advice for the container stack, with an overlay example that sets `max_connections=200`.

**The idle-in-transaction timeout shapes code.** A transaction idle for more than 60 s is killed by the server. That is why feed ingestion commits between pages and between EPSS batches instead of holding one transaction across network waits (`tests/test_phase21_inventory_correlation.py`, section 8).

## Session and tenant binding

```mermaid
sequenceDiagram
    participant C as Client
    participant D as get_principal
    participant S as Session
    participant PG as PostgreSQL
    C->>D: request with token or API key
    D->>PG: look up credential (pre-auth policy)
    D->>S: set_tenant(session, organization_id)
    S->>PG: SELECT set_config('veyrs.current_org', id, true)
    C->>S: handler queries
    S->>PG: queries filtered by the RLS policy
    S->>PG: COMMIT (binding is transaction-local and ends)
    S->>PG: new transaction: after_begin re-applies the binding
```

**Legend.** `set_config(..., true)` is transaction-local, so a pooled connection cannot carry one request's tenant into another. The `after_begin` hook re-applies the binding after every `commit()` inside the same session.

- `set_tenant(session, org_id)` stores the value in `session.info["veyrs_tenant"]` and executes `SELECT set_config('veyrs.current_org', :v, true)` (`db.py:66-81`).
- The `after_begin` event on `Session` re-executes it for each new transaction (`db.py:88-93`). Without it, a handler that commits and keeps working would silently read zero rows, because a policy with no tenant matches nothing.
- Bound by: `get_principal` after resolving the credential (`security/deps.py:197-210`), the `TenantSession` dependency (`tenant_session`, `security/deps.py:284-293`), execution-agent authentication (`security/agent_auth.py:50,71`), and every CLI path that touches tenant tables (`cli.py:441,584,614,658`; `engines/risk.py:821`; `services/sla.py:801,868`; `services/secret_storage.py`; `services/digest.py:428`).
- `intel_pipeline` loops over tenants with `set_tenant` and restores the previous binding in a `finally` block (`services/intel_pipeline.py:72,170`).

> [!NOTE]
> The application layer is *explicit `organization_id` filters in every service*, not an enforcing query wrapper: `TenantSession` (`security/deps.py`) is a FastAPI dependency alias for a session already bound to the caller's tenant (the `db.py` docstring said otherwise until 0.41.0). What is enforced since 0.41.0 (`security/tenant_guard.py`): the production API refuses an RLS-bypassing role, and a debug-mode hook flags tenant-table statements run with no tenant bound. Only the analytics module has a source-level test (`tests/test_phase26_scope.py`) that fails when a query bypasses its scope helpers.

## Row level security model

Every table falls into exactly one of five classes. Counts below are for the 236 model tables and were checked against the live production schema snapshot of 2026-12-19 (`site/devref/data/schema.json`); `scripts/gen-schema-doc.py` lists each table's class in `DATABASE_SCHEMA.md` (it files `auth_events` under global, so it prints 28 global).

| Class | Tables | Policy | Rule in code |
|---|---|---|---|
| **strict** | 202 | `ENABLE` + `FORCE`, policy `veyrs_tenant_isolation`, no tenant bound = zero rows | every table with `organization_id`, except the sets below; includes `audit_log` and `ai_audit_log` (`RLS_TABLES_STRICT_NULLABLE`, `cli.py:71`). The events module's partitioned `security_events` (not a model table) and each daily partition carry the same policy from a schema step |
| **pre-auth** | 4 | same policy, but permissive while `veyrs.current_org` is unset | `users`, `refresh_tokens`, `api_keys`, `exec_agents` (`RLS_TABLES_PREAUTH`, `cli.py:63`) |
| **global** | 27 | no policy, not tenant data, no `organization_id` column | 19 of the 20 names in `models/base.py` `GLOBAL_TABLES` (catalogue, `trusted_cas`, `web_certificates`, `web_tls_nodes`, `installation_settings`, `job_runs`, `job_state`, `diagnostic_nodes`; all but `compliance_frameworks`), the 6 module reference tables declared in `global_tables` (`intel_advisories`, `intel_cve_history`, `intel_exploit_refs`, `sbom_osv_advisories`, `sbom_osv_packages`, `sentinel_responder_status`; `modules.feature_global_tables()`, merged into `GLOBAL_TABLES` by `models/__init__.py:155`), plus `organizations` and `feed_runs` |
| **own policies** | 1 | `ENABLE` + `FORCE`, per-command policies from `schema_steps/step_auth.py` (since 0.41.0): any session inserts, a session reads only its bound organization's rows | `auth_events` |
| **app-only** | 2 | no policy; nullable `organization_id`, isolated by the application | `roles` (built-ins have no organization), `compliance_frameworks` (built-ins global, custom frameworks per tenant; listed in `GLOBAL_TABLES` and `RLS_TABLES_SKIP`) |

202 + 4 + 1 + 27 + 2 = 236, so **207 model tables carry `FORCE ROW LEVEL SECURITY`** (plus `security_events` and its partitions). `audit_log`, `ai_audit_log` and `auth_events` also carry the permissive `veyrs_audit_prune_read` / `veyrs_audit_prune_delete` policies, open only in a transaction that set `veyrs.audit_prune = 'on'` (`schema_steps/step_auth.py:90-97`).

The policy bodies are built from two constants in `backend/veyrs/cli.py:74-80`:

```sql
-- strict: applied to USING and WITH CHECK
organization_id::text = NULLIF(current_setting('veyrs.current_org', true), '')

-- pre-auth: visible while unbound, tenant-filtered once bound
organization_id::text = COALESCE(
    NULLIF(current_setting('veyrs.current_org', true), ''), organization_id::text)
```

`init_db` runs, per table, `ALTER TABLE ... ENABLE ROW LEVEL SECURITY`, `... FORCE ROW LEVEL SECURITY`, `DROP POLICY IF EXISTS veyrs_tenant_isolation`, and `CREATE POLICY veyrs_tenant_isolation ... USING (p) WITH CHECK (p)` (`cli.py:337-343`).

### Why FORCE, and why the role matters

Plain `ENABLE` exempts the table owner, and the application role owns every table it creates. `FORCE` makes the policy bind the owner too. A PostgreSQL **superuser or a `BYPASSRLS` role skips every policy silently**, so:

- The application role must be `NOSUPERUSER NOBYPASSRLS` and own the database. `docker/initdb.d/10-app-role.sh` creates it that way and keeps `postgres` as the only superuser; `veyrs-setup.sh` refuses an external database role that is a superuser or has `BYPASSRLS`.
- `tests/test_audit_rls.py` refuses to run as such a role, because every isolation assertion would pass vacuously.
- Operational tasks that must see every tenant (backup, restore, `DELETE FROM organizations`) run as a superuser or a dedicated `BYPASSRLS` role. See [backup-recovery.md](backup-recovery.md).
- The same tenant-blindness hits a hand-run `psql`: `SELECT * FROM findings` returns no rows until `SELECT set_config('veyrs.current_org', '<uuid>', false)` is issued (session-level here, unlike the application).

### Isolation limits

| Limit | Evidence | Status |
|---|---|---|
| `compliance_frameworks` has no RLS (it is in `GLOBAL_TABLES` and `RLS_TABLES_SKIP`) yet has a nullable `organization_id` for tenant-authored custom frameworks; `compliance_controls` has no tenant column at all. Visibility of custom frameworks is enforced only in `api/v1/compliance.py:129-130,159-160`. | `cli.py:48-54`, `models/compliance.py` | Implemented, application-enforced only |
| Fixed in 0.41.0: `uq_compliance_frameworks_slug` was replaced by partial unique indexes, `(slug, version)` for built-ins and `(organization_id, slug, version)` for custom frameworks, and the 409 check in `create_framework` is scoped the same way. | `schema_steps/step_api.py` | Fixed |
| `auth_events` and `ai_audit_log.organization_id` have no foreign key to `organizations`; `auth_events` has its own row policies (since 0.41.0). | `schema.json`, `cli.py:48-54` | Implemented |
| Since 0.41.0 a trigger refuses `UPDATE`, `DELETE` and `TRUNCATE` on the three audit tables, except retention deletes under `veyrs.audit_prune = 'on'` and foreign-key cascades. No `GRANT`/`REVOKE` exists in the code and the application role owns the tables, so that role can still disable the trigger. | `backend/veyrs/models/audit.py:10-18`, `schema_steps/step_auth.py` | Implemented; owner can bypass |

## Schema management

VEYRS has **no migration tool**. `migrations/README.md` says so, and `tests/test_docs_are_current.py` fails if the docs promise Alembic while `migrations/versions/` is empty. Two commands (`backend/veyrs/cli.py`) do all the work. Both connect with the application role, so that role must own the tables.

| Command | What it does | What it does not do |
|---|---|---|
| `python -m veyrs init-db` | 1. `Base.metadata.create_all()` (missing **tables**, the optional-module tables included); 2. `sync_columns()`; 3. RLS enable/force/policy for every eligible table in one transaction; 4. `schema_steps.apply_all()`: idempotent DDL `create_all` cannot express (the `step_*.py` modules, then each feature package's steps from `modules.feature_schema_steps()`), one transaction per statement; 5. `seed_roles()`; 6. `seed_compliance()` (`cli.py:320-356`) | Drop, rename, narrow or retype anything |
| `python -m veyrs sync-schema` | Runs only step 2 | Create tables, apply RLS, run schema steps, seed |

Optional modules reach both commands the same way, whether they are switched on or off: `models/__init__.py:153` imports every module listed by `modules.feature_model_modules()`, so their tables are in `Base.metadata`, and their partitioning, triggers and policies (for example the day-partitioned `security_events` of the events module) are feature schema steps run by `init-db`.

`sync_columns()` (`cli.py:82-246`) walks every model table that already exists and:

1. **adds missing columns** with `ADD COLUMN IF NOT EXISTS`, using the model's scalar default (`'{}'::jsonb` and `'[]'::jsonb` for `default=dict`/`list`). A `NOT NULL` column with no usable default on any table is **refused** and the three statements to backfill it are printed (`cli.py:150-162`);
2. **creates a foreign key only for a column it just added** (named `fk_<table>_<column>_<parent>`). A foreign key missing on a column that already existed is not repaired;
3. **creates every index declared in `table.indexes` that is missing by name**, composite and partial ones included (`CREATE INDEX IF NOT EXISTS`);
4. **creates missing named unique constraints** as `CREATE UNIQUE INDEX IF NOT EXISTS`; if duplicates already exist it prints the `GROUP BY ... HAVING count(*) > 1` query and counts the table as needing manual work (`cli.py:209-237`);
5. **widens** `VARCHAR(n)` to a longer `VARCHAR` or to `TEXT`, inside a savepoint so a refused `ALTER` (for example a dependent view) only reports the statement (`cli.py:125-149`, `_widened_type` at `cli.py:248`).

It never drops, renames, narrows or otherwise retypes, and it does not reconcile `CHECK` constraints (the schema has none), changed defaults, nullability changes on existing columns, or changed foreign key actions.

> [!WARNING]
> **The deploy trap.** On a database that lacks a release's new tables, `sync-schema` prints `schema reconcile: 0 columns, 0 indexes, 0 constraints added` and exits 0, because it skips tables that do not exist (`live_tables`, `cli.py:114-119`). The new endpoints then fail with `UndefinedTable`. Always run `init-db` on deploy: it is idempotent. `scripts/restore.sh` runs it unconditionally (`scripts/restore.sh`, last step).

> [!NOTE]
> `init-db` takes `ACCESS EXCLUSIVE` locks while it alters tables for RLS and recreates the policies, all in one transaction (`engine.begin()`, `cli.py:327`). That is PostgreSQL's behaviour for `ALTER TABLE` and `DROP/CREATE POLICY`; it is brief but not zero-impact on a busy node. This has not been measured live.

A destructive or semantic change (drop, rename, narrowing, retyping, backfilling a `NOT NULL` column, de-duplicating before a new unique key) is hand-written SQL, reviewed and run in a maintenance window. Because every foreign key is `CASCADE` or `SET NULL` there is no `RESTRICT` safety net: a mistaken `DELETE` on a parent removes or detaches children without error (see [lifecycle.md](lifecycle.md)).

The reconciler is covered by `tests/test_schema_reconcile.py` (unique-constraint names must be unique per table and explicit, `users.username` is unique per tenant, the reconciler reads unique constraints).

## Seeding

| What | When | Where |
|---|---|---|
| Built-in global roles (`organization_id IS NULL`), 14 of them (`BUILTIN_ROLES`) | `init-db` (`seed_roles`) | `cli.py:383-407`, `BUILTIN_ROLES` in `security/permissions.py:67` |
| Compliance framework catalogues (global rows) | `init-db` | `cli.py:372-380`, `services/compliance.py:48` |
| First organization and administrator | `python -m veyrs bootstrap --org SLUG --email ADDR` (password from `--password`, else `VEYRS_BOOTSTRAP_PASSWORD`, else a prompt) | `cli.py:410-420` |
| Per-tenant workflows | `POST /api/v1/workflows/seed` | `api/v1/tickets.py:868` |
| Per-user saved views | seeded lazily on first list | `api/v1/views.py:74` |
| Per-tenant risk profiles (`seed_profiles`), SLA and escalation policies (`seed_policies`) | `bootstrap` when it creates a tenant with no SLA policy; for existing tenants `python -m veyrs seed-defaults --org SLUG [--apply]` (since 0.41.0; additive, never edits a row) | `cli.py:441-450`, `services/tenant_defaults.py`, `services/risk.py:29`, `services/sla.py:133` |

Until 0.41.0 the last row was test-only, so a tenant created by `bootstrap` had no `risk_profiles` and no `sla_policies` rows (`services/tenant_defaults.py` docstring). A tenant that still has none falls back the same way: `resolve_profile` returns `None` and the risk engine uses its built-in weights, and `resolve_policy` returns `None` so no SLA due date is set (`resolve_profile`: `services/risk.py:57-71`; `resolve_policy`: `services/sla.py:240-250`). Status: Implemented, runtime behaviour not observed.

## Encryption at rest of columns

Reversible third-party credentials are sealed with Fernet (`cryptography`), implemented in `backend/veyrs/security/secrets.py`. The registry of sealed columns is `COLUMNS` in `backend/veyrs/services/secret_storage.py:57-71`; the `secrets status`, `migrate`, `rekey` and `gc` commands work only on what that registry lists (plus the LDAP bind password).

| Column | Holds |
|---|---|
| `ai_providers.api_key_enc`, `ai_providers.auth_secret_enc` | AI provider API key; client secret for providers that sign in with an expiring token (0.42.3) |
| `itsm_connectors.credentials_enc`, `itsm_connectors.inbound_secret_enc` | ITSM credentials, inbound webhook secret |
| `scanner_connectors.credentials_enc` | scanner API credentials |
| `asset_sources.credentials_enc` | CMDB source credentials |
| `threat_sources.credentials_enc` | threat feed credentials |
| `webhook_endpoints.secret_enc` | webhook signing secret. No route or service writes `webhook_endpoints`, and nothing sends outbound webhooks: `sign_webhook()` and `webhook_targets()` in `services/notifications.py` are never called |
| `tip_feeds.credentials_enc` | TIP module feed credentials (optional module) |
| `soar_webhooks.secret_enc` | SOAR module inbound webhook secret (optional module) |
| `xdr_connectors.credentials_enc` | XDR vendor connector client secret / indexer password (optional module) |
| `users.mfa_secret` | TOTP seed |
| `organizations.settings["ldap"]["bind_password_enc"]` | LDAP bind password inside a JSONB value (registered as `LDAP_LABEL`) |

Sealed with the same keyring but **not in the registry**:

| Column | Holds |
|---|---|
| the RADIUS `secret_enc` and OIDC `client_secret_enc` fields in `organizations.settings` | directory secrets (`SECRET_FIELD` in `services/radius_auth.py` and `services/oidc_auth.py`) |
| `bizservice_settings.metrics_token_enc`, `cloud_clusters.token_enc`, `identity_directories.secret_enc`, `secret_repositories.token_enc`, `sentinel_peers.token_enc`, `sentinel_settings.metrics_token_enc` | optional-module credentials |

`tests/test_phase48_secret_vault.py::test_every_encrypted_column_is_registered` requires every `*_enc` model column to be registered; the full run of 2026-12-19 failed it, naming exactly these six module columns. Consequences, read in `services/secret_storage.py` (`items()` iterates `COLUMNS` and the LDAP field only): `secrets rekey` does not re-seal these values, `secrets migrate` does not move them to a vault, and `secrets status` does not count them. They stay readable while the old key is listed in `VEYRS_ENCRYPTION_KEY_PREVIOUS`; once it is removed (rotation step 4 below) they no longer decrypt and must be entered again.

Not reversible, by design: `users.password_hash` (Argon2id), `api_keys.key_hash`, `refresh_tokens.token_hash`, `exec_agents.token_hash`, and `users.mfa_recovery_codes` (SHA-256 of each normalised code, `mfa_delivery.py`). Free text such as `documents.text_content`, `ai_messages.content` and `findings.evidence` is **not** encrypted at the column level.

**Stored formats** (`secrets.py` module docstring): `v1:<fernet token>` for local, `vault:<uuid>` when `VEYRS_SECRET_BACKEND=vault` (the database keeps only a reference), `vm1:<uuid>:<fernet token>` for mirror mode (both). `decrypt()` dispatches on the prefix, so a row written in one mode stays readable after the mode changes.

**Keys.** `VEYRS_ENCRYPTION_KEY` is a Fernet key (`veyrs keygen`). If empty it is derived from `VEYRS_SECRET_KEY` by HKDF-SHA256, and production refuses to boot without an explicit key. `VEYRS_ENCRYPTION_KEY_PREVIOUS` lists older keys, comma-separated, used to decrypt only; `_keyring()` builds a `MultiFernet` with the current key first (`secrets.py:109`).

**Rotation**, with the commands the CLI provides (`cli.py:1120-1123`, `services/secret_storage.py`):

1. Generate a key with `python -m veyrs keygen`; put it in `VEYRS_ENCRYPTION_KEY` and the old one in `VEYRS_ENCRYPTION_KEY_PREVIOUS` on every API node; restart.
2. Dry run: `python -m veyrs secrets rekey` reports how many local copies are still sealed under an old key and any row no configured key opens.
3. `python -m veyrs secrets rekey --apply` re-seals every local copy under the current key, one row per savepoint with compare-and-swap, so a value replaced mid-run is left alone. A second run converts nothing.
4. Re-enter the credentials the registry does not cover (the RADIUS and OIDC secrets and the six module columns listed above), so they are sealed under the current key. Then remove `VEYRS_ENCRYPTION_KEY_PREVIOUS` everywhere and restart. Take a fresh backup, because older backups carry the old key.

`python -m veyrs secrets status|migrate --to local|mirror|vault [--apply]|gc [--apply]` move credentials between the local database and an external vault. Migration never blanks or deletes; `--to local` is a real rollback because old vault entries stay until `gc`.

> [!IMPORTANT]
> A backup that omits `VEYRS_ENCRYPTION_KEY` is a backup of unrecoverable ciphertext. `scripts/backup.sh` therefore copies `.env` into the archive, which makes the archive as sensitive as the database. See [backup-recovery.md](backup-recovery.md).

## Observations on a live node

A read-only check of the primary application node on 2026-11-17 found that `.env` defined `VEYRS_DATABASE_URL`, `VEYRS_REDIS_URL`, `VEYRS_ENCRYPTION_KEY` and `VEYRS_TEST_DATABASE_URL`; `VEYRS_SECRET_BACKEND` and `VEYRS_ENCRYPTION_KEY_PREVIOUS` were unset (local mode, no rotation in progress). The test-database URL is expected there: the node runbook in [HIGH_AVAILABILITY.md](../HIGH_AVAILABILITY.md) sets `VEYRS_TEST_DATABASE_URL` to `127.0.0.1` on every application node. Row counts, `pg_policies`, and the database node itself were not inspected on that date.

## Sources

- `backend/veyrs/db.py`, `backend/veyrs/cli.py`, `backend/veyrs/models/base.py`
- `backend/veyrs/security/secrets.py`, `backend/veyrs/services/secret_storage.py`
- `backend/veyrs/security/ratelimit.py`, `backend/veyrs/security/mfa_delivery.py`, `backend/veyrs/services/oidc_auth.py`, `backend/veyrs/services/radius_auth.py`
- `docker/initdb.d/10-app-role.sh`, `install.sh`, `veyrs-setup.sh`, `infrastructure/systemd/veyrs-api.service`
- `site/devref/data/schema.json` (live production schema collected at commit `07c93fe` on 2026-12-19, unchanged at 0.91.0: 237 tables plus 29 daily `security_events` partitions)
