---
title: Database manual
purpose: Describe how the VEYRS schema is organised, which guarantees it makes and how to operate PostgreSQL for it.
scope: Overview manual for the single PostgreSQL database (headline facts, domain sketches, design decisions, hand-run operator checks); row level security, connections, schema management and column encryption are in database/README.md, lifecycle and retention in database/lifecycle.md, indexes and heavy queries in database/queries.md, backups in database/backup-recovery.md, and the generated column reference is DATABASE_SCHEMA.md.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/services/analytics.py, backend/veyrs/api/v1/notification_admin.py, backend/veyrs/api/v1/assets.py, backend/veyrs/db.py, backend/veyrs/cli.py, backend/veyrs/config.py, backend/veyrs/models/base.py, backend/veyrs/models/__init__.py, backend/veyrs/services/secret_storage.py, backend/veyrs/security/secrets.py, backend/veyrs/services/retention.py, backend/veyrs/services/dedupe.py, backend/veyrs/services/correlation.py, backend/veyrs/services/ticketing.py, backend/veyrs/services/risk_register.py, backend/veyrs/services/importers/base.py, backend/veyrs/schema_steps/step_auth.py, backend/veyrs/schema_steps/step_search.py, infrastructure/systemd/veyrs-api.service, install.sh, scripts/backup.sh, scripts/restore.sh, scripts/gen-schema-doc.py, tests/test_docs_are_current.py, site/devref/data/schema.json]
related: [DATABASE_SCHEMA.md, database/README.md, database/er-diagrams.md, database/lifecycle.md, database/queries.md, database/backup-recovery.md, DISASTER_RECOVERY.md, HIGH_AVAILABILITY.md, THREAT_MODEL.md]
---

# Database manual

PostgreSQL 15. **236 tables.** Multi-tenancy enforced in two independent layers.

This is the manual: how the schema is organised, what guarantees it makes, and
how to operate it. The table-by-table reference — every column, type, key and
index — is [DATABASE_SCHEMA.md](DATABASE_SCHEMA.md), and it is **generated from
the models**, not written by hand.

Deeper views, each verified against the code: [architecture, RLS and schema
management](database/README.md), [ER diagrams](database/er-diagrams.md) (every
table, by domain and module), [data lifecycle and retention](database/lifecycle.md), [heavy
queries](database/queries.md) and [backup and recovery at data
level](database/backup-recovery.md).

| | |
|---|---|
| Engine | PostgreSQL 15 or newer (tested on 15.19; the installers refuse anything older: `install.sh:100`, `MIN_PG_MAJOR=15`) |
| Driver | `psycopg` 3 through SQLAlchemy 2.0 ORM (`postgresql+psycopg://` URL, `database_url` in `backend/veyrs/config.py`) |
| Encoding | **UTF8 mandatory**, database created from `template0` — see [INSTALL.md](../INSTALL.md#2-create-the-databases) |
| Extensions | none required; `pg_trgm` optional (installed by a superuser, it enables the eight search trigram indexes of `schema_steps/step_search.py`, 0.41.0; [queries.md](database/queries.md#search)). No `pgvector`, no `uuid-ossp` |
| Tables | 236: 99 core + 137 in the optional-module packages (`backend/veyrs/features/<module>/models.py`; created by `init-db` whether the module is on or off) |
| RLS | 202 strictly isolated + 4 credential-keyed + `auth_events` with its own policies (207 model tables carry `FORCE ROW LEVEL SECURITY`; plus the day-partitioned `security_events` of the events module and each of its partitions, created by schema steps rather than the models); the five classes are in [database/README.md](database/README.md#row-level-security-model) |
| Global (shared) tables | 27 without an `organization_id` column, listed in [database/README.md](database/README.md#row-level-security-model) |
| Connections | per-worker pool, statement and idle timeouts, and how to size `max_connections`: [database/README.md](database/README.md#connection-management) |

---

## 1. The tenancy model

Every tenant-owned table carries `organization_id NOT NULL`, indexed, and it is
the first key of nearly every composite index. Isolation is enforced twice:
services filter on `organization_id` explicitly, and PostgreSQL row level
security (`ENABLE` + **`FORCE`**, policy `veyrs_tenant_isolation`) filters every
row on the transaction-local setting `veyrs.current_org`, so a bug in one layer
cannot leak another organization's rows. The policy bodies, the five table
classes (strict, pre-auth, global, own policies, application-only), why `FORCE`
and the role's attributes matter, and the known isolation limits are in
[database/README.md](database/README.md#row-level-security-model); the
pre-auth window is threat **T-TENANT-01** in the [Threat Model](THREAT_MODEL.md).

### 1.1 The transaction-local gotcha

`set_config('veyrs.current_org', v, true)` ends with the transaction: after a
`commit()` an RLS query with no tenant **silently returns zero rows**. VEYRS
re-applies the binding from an `after_begin` hook (`backend/veyrs/db.py::set_tenant`);
how and where the tenant is bound is in
[database/README.md](database/README.md#session-and-tenant-binding).

---

## 2. Entity relationships

### Identity

```
organizations ─┬─< users ─< user_roles >─ roles
               ├─< teams ─< team_members >─ users
               ├─< departments
               └─< api_keys, refresh_tokens
```

### Intelligence → asset → finding (the spine)

```
cve ──< cve_references
 │   ──< cve_cpe_match >── products
 │   ──1 epss_scores
 │   ──< epss_history
 │   ──1 kev_entries
 │
 └──< vulnerabilities (per tenant)
         │
         └──< findings >── assets ──< asset_products >── products >── vendors
                 │            └── business_services
                 ├──< finding_events        (append-only lifecycle history)
                 ├──< risk_score_history
                 └──< tickets
```

### Inventory ingestion (asset sources)

```
asset_sources ──< asset_source_records ──promote──> assets
     │
     └── driver: file | http_json | netbox
         field_map      (override layer over the driver's own mapping)
         value_maps     (applied to the RAW token, before typing)
         include_fields (allowlist; empty = every field)
```

A record is **staged first** and promoted second. A record whose asset cannot be
identified is rejected with a reason — never attached to a plausible neighbour.

### Remediation: internal queue **or** external ITSM

```
organizations.settings["ticketing"] = {mode: internal|external, connector_id}

internal:  findings ──< tickets ──< ticket_comments, ticket_events
                          └── ticket_counters  (per-tenant sequence, FOR UPDATE)
           references look like VEYRS-INC-000001 (INC, PRB, CHG, REQ, REM, EXC)

external:  findings ──< external_links >── itsm_connectors
                          (finding_id, asset_id, vulnerability_id, cve_id,
                           summary, severity, risk_score, due_at,
                           remote_status, remote_priority, remote_assignee, …)
```

`external_links` is the same table that mirrors Confluence pages
(`object_type = "knowledge"`). It is **deliberately denormalised**: a relation
you can only read by joining four tables and calling Jira is not a relation an
operator can put in a report, and the snapshot stays true after the finding is
re-scored.

### SLA, workflow, notifications

```
findings ──< sla_events          (sla_events.sla_policy_id: plain UUID, no FK)
sla_policies, escalation_policies
workflow_definitions ──< workflow_runs
users, teams ──< notifications
users ──< notification_preferences
notification_templates, webhook_endpoints   (per tenant; written by /notifications/templates and /notifications/webhooks, 0.93.0)
```

### Risk register (not attached to an asset)

```
risk_register ──< risk_register_raci   (R/A/C/I; A is exactly one PERSON)
     │        ──< risk_register_links  (asset | finding | vulnerability | control)
     └────────< risk_register_events   (append-only history)
```

There is **no `owner_team_id` column**. The `A` row of the RACI *is* the owner —
a second column answering the same question is how two authorities get created.
A partial unique index enforces it in the database, not only in the service:

```sql
CREATE UNIQUE INDEX uq_risk_register_one_accountable
  ON risk_register_raci (risk_id) WHERE raci = 'A';
```

### Compliance

```
compliance_frameworks ──< compliance_controls
                              │
        control_implementations ──< compliance_evidence
                              │
                     control_risk_links ──→ asset | finding | ticket
compliance_assessments ──< assessment_gaps
```

### Knowledge and AI

```
knowledge_articles ──< knowledge_revisions
        └──publish──> external_links (object_type="knowledge") >── itsm_connectors
documents ──< document_chunks
threat_sources ──< threat_articles

ai_policies (1 per org)   ai_providers
ai_conversations ──< ai_messages
ai_audit_log      (append-only; every call, including the blocked ones)
```

---

## 3. Design decisions worth not re-litigating

**Findings vs vulnerabilities.** A `Vulnerability` is the tenant's view of one
CVE. A `Finding` is that vulnerability *on one asset at one location*
(port/protocol/path). One CVE on 40 servers is 1 vulnerability and 40 findings.

**Dedupe key.** `findings.dedupe_key` is `NOT NULL` and unique per
`(organization_id, asset_id, dedupe_key)`, so re-importing a scan updates rather
than duplicating, and a finding seen again after `remediated` is **reopened** as
a regression, keyed on the *state* (not on `closed_at`, which `remediated` never
sets: that was a real bug, a failed patch silently vanished). It is normally
computed by the deduplicator, so a fixture that invents a finding must supply
one. The algorithms, the key revisions and the reopening rules are in
[database/lifecycle.md](database/lifecycle.md#finding-identity-reopening-and-closure).

**CVSS revisions side by side.** `cve` stores `cvss2_*`, `cvss3_*` and `cvss4_*`
in parallel rather than collapsing them, because the risk engine and the UI both
want to show the difference. `best_cvss_score` prefers v4 > v3 > v2.

**`vulnerabilities.cve_id` is a real foreign key** against the `cve` table. A
fixture that invents a CVE identifier fails with `ForeignKeyViolation`; seed the
catalogue row first.

**Soft delete is the default for assets.** `DELETE /assets/{id}` sets
`deleted_at` + `is_active = false`; packages, findings and tickets survive, and
the deletion is reversible with an `UPDATE`. What the importer does with a
soft-deleted host is in the `assets` row of
[database/lifecycle.md](database/lifecycle.md#lifecycle-of-the-major-tables). The
executive dashboard counts open findings without joining `assets.deleted_at`
(only its asset total excludes deleted assets, `services/analytics.py:135-142`),
so its open-findings number can exceed the number of findings on live assets.

**Append-only history.** The three audit trails are append-only in the
application and, since 0.41.0, in the database (a trigger, with one retention
exception); `compliance_evidence` has no update route, so "what did you have on
2026-03-01?" survives later edits (the `compliance_*` row of
[database/lifecycle.md](database/lifecycle.md#lifecycle-of-the-major-tables);
the audit trigger is under
[Audit immutability](database/lifecycle.md#audit-immutability)).

**Per-tenant sequences.** `ticket_counters` issues both `VEYRS-INC-000001`
ticket references and `RISK-000001` risk codes (under
`ticket_type='risk_register'`): badly named for the second use, reused because
it is already a per-tenant sequence taken `FOR UPDATE` and isolated by RLS
([database/lifecycle.md](database/lifecycle.md#lifecycle-of-the-major-tables)).

**Naming convention.** Constraint names are declared in `models/base.NAMING`
(`backend/veyrs/models/base.py:15`), so generated DDL and any future migration
tool produce stable, reviewable names rather than database-assigned ones.

---

## 4. Indexing

Composite indexes lead with `organization_id`. The indexes that matter under
load, what each serves and what the schema does not provide are catalogued with
the queries they serve in
[database/queries.md](database/queries.md#indexes-that-matter-and-what-the-schema-does-not-provide);
the unique keys that enforce integrity are in
[database/lifecycle.md](database/lifecycle.md#integrity-guarantees-what-the-database-enforces).

---

## 5. Schema management

**There is no Alembic, and no migration files.** `migrations/` holds only a
README. `veyrs init-db` creates missing tables, reconciles columns, applies the
RLS policies, runs the schema steps and seeds; `veyrs sync-schema` only adds
columns, indexes and unique keys and widens `VARCHAR` columns. Neither drops,
renames, narrows or retypes anything: a destructive change is hand-written SQL,
reviewed and run in a window.

> **The deploy trap.** On a database missing a release's new tables,
> `sync-schema` prints `0 columns, 0 indexes, 0 constraints added` and exits
> **0**. Run `init-db` on every deploy; it is idempotent.

What each command does step by step, what it refuses and how it is tested:
[database/README.md](database/README.md#schema-management).

---

## 6. Encryption at rest

Reversible third-party credentials (connector, feed, AI-provider and webhook
secrets, the TOTP seed, the directory secrets in `organizations.settings`, the
web certificate's private key and the installation-wide secrets) are
Fernet-sealed with a `v1:` prefix, or held in an external vault as a `vault:`
reference; passwords are Argon2id hashes and never reversible. The column
registry, the stored formats, the keyring and the rotation procedure
(`veyrs secrets rekey`) are in
[database/README.md](database/README.md#encryption-at-rest-of-columns).

> **Do not just replace `VEYRS_ENCRYPTION_KEY`.** Swapping the value makes the
> existing ciphertext undecryptable; rotate it with the keyring as described
> there. A backup that omits the key is a backup of unrecoverable ciphertext,
> which is why `scripts/backup.sh` includes it, and why that archive is as
> sensitive as the database itself.

---

## 7. Operating the database

### 7.1 Backup and restore

```bash
/opt/veyrs/scripts/backup.sh      # database + .env secrets + uploaded documents
/opt/veyrs/scripts/restore.sh     # runs init-db afterwards
```

**The dump and the restore must run as a role that bypasses RLS** (the
`postgres` superuser or a dedicated `BYPASSRLS` role): a `pg_dump` as the
`veyrs` role writes a partial file and fails partway, which looks like a backup.
What a restorable backup contains, how to verify a dump, what both scripts and
the database-node timers do, and the container stack's helper are in
[database/backup-recovery.md](database/backup-recovery.md); the runbooks are in
[DISASTER_RECOVERY.md](DISASTER_RECOVERY.md) and streaming replication in
[HIGH_AVAILABILITY.md](HIGH_AVAILABILITY.md).

### 7.2 Verifying tenancy after a deploy

```sql
-- every table that should be isolated, and whether it actually is
SELECT c.relname,
       c.relrowsecurity      AS rls_enabled,
       c.relforcerowsecurity AS rls_forced,
       p.polname
FROM   pg_class c
JOIN   pg_namespace n ON n.oid = c.relnamespace
LEFT   JOIN pg_policy p ON p.polrelid = c.oid
WHERE  c.relkind = 'r' AND n.nspname = 'public'
ORDER  BY c.relrowsecurity DESC, c.relname;
```

Expect `rls_enabled = t`, `rls_forced = t`, `polname = veyrs_tenant_isolation`
on every tenant table. A table with `organization_id NOT NULL` and no policy is
a finding, not a curiosity.

### 7.3 Checking the audit trails

```sql
SELECT c.relname, c.relforcerowsecurity, p.polname
FROM   pg_class c
JOIN   pg_namespace n ON n.oid = c.relnamespace
LEFT   JOIN pg_policy p ON p.polrelid = c.oid
WHERE  n.nspname = 'public' AND c.relname IN ('audit_log', 'ai_audit_log');
```

Expect `t` and `veyrs_tenant_isolation` on both rows. A deployment created
before 0.32.3 with a fresh `init-db` shows `f` and no policy. Running
`python -m veyrs.cli init-db` again brings it in line, which is idempotent and
touches no data. Then:

```sql
SELECT count(*) FROM audit_log    WHERE organization_id IS NULL;  -- as a BYPASSRLS role
SELECT count(*) FROM ai_audit_log WHERE organization_id IS NULL;
```

A non-zero count means rows from an older writer that the application can no
longer read back. They are still there for a superuser, and nothing deletes them.

### 7.4 Size and growth

```sql
SELECT relname,
       pg_size_pretty(pg_total_relation_size(c.oid)) AS total,
       n_live_tup
FROM   pg_class c
JOIN   pg_namespace n ON n.oid = c.relnamespace
LEFT   JOIN pg_stat_user_tables s ON s.relid = c.oid
WHERE  c.relkind = 'r' AND n.nspname = 'public'
ORDER  BY pg_total_relation_size(c.oid) DESC
LIMIT  15;
```

The catalogues dominate: `cve`, `cve_cpe_match`, `cpe` and `epss_history` are
global and grow with the feeds, not with your estate. `epss_history` is the one
to watch — it gains a row per scored CVE per refresh **by design**, because
"was this exploited-in-the-wild score rising when we deprioritised it?" is a
question that needs history to answer; `VEYRS_EPSS_HISTORY_DAYS` bounds it.
Use-driven tables (audit trails, tokens, notifications, run logs, closed-finding
history, threat articles) are pruned by age by `veyrs prune`, which the hourly
maintenance tick runs with `--apply`; the optional modules prune their own
history. Settings, tables, module jobs and the manual EPSS prune:
[database/lifecycle.md](database/lifecycle.md#pruning-and-retention).

### 7.5 Autovacuum

Defaults are fine. The tables worth a lower `autovacuum_vacuum_scale_factor` if
your estate is large are `findings` (updated on every scan import) and
`epss_scores` (updated wholesale on every refresh).

### 7.6 Connecting by hand

```bash
set -a; . /opt/veyrs/.env; set +a
psql "$(sed 's|postgresql+psycopg|postgresql|' <<<"$VEYRS_DATABASE_URL")"
```

Remember you are subject to RLS: `SELECT * FROM findings` returns **nothing**
until you bind a tenant.

```sql
SELECT set_config('veyrs.current_org', '<organization uuid>', false);
SELECT count(*) FROM findings;
```

`false` makes the binding session-local rather than transaction-local, which is
what you want in an interactive shell and never what the application wants.

---

## 8. The full reference, and how it stays true

[DATABASE_SCHEMA.md](DATABASE_SCHEMA.md) lists all 236 tables with every column,
type, key, index and isolation marker. It is **generated**:

```bash
python3 scripts/gen-schema-doc.py            # regenerate
python3 scripts/gen-schema-doc.py --check    # exit 1 if stale
```

`tests/test_docs_are_current.py` runs `--check`, so a model change that
skips the regeneration fails a test with a name — instead of quietly publishing
a schema reference that describes last month's database. That guard exists
because the hand-written version of this page claimed **67 tables** for six
weeks while the models carried 87, and nothing failed.

No database connection is needed to regenerate it: `init-db` builds the schema
from the same metadata the generator reads, so the models *are* the schema.
