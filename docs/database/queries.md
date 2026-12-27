---
title: Relevant and heavy queries
purpose: Catalogue the queries that dominate VEYRS database work (risk recompute, correlation, dashboards, reports, search, feeds), the indexes that serve them, and the performance considerations the code itself shows.
scope: Query shapes read in the code and the indexes of the live schema snapshot; row estimates come from that snapshot, and no execution plan was measured.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/services/analytics.py, backend/veyrs/services/report_builder.py, backend/veyrs/services/reporting.py, backend/veyrs/services/search.py, backend/veyrs/services/risk.py, backend/veyrs/engines/risk.py, backend/veyrs/services/correlation.py, backend/veyrs/services/intel_pipeline.py, backend/veyrs/services/intelligence.py, backend/veyrs/services/sla.py, backend/veyrs/api/v1/findings.py, backend/veyrs/api/v1/engagements.py, backend/veyrs/api/v1/intel.py, backend/veyrs/models/vulnerability.py, backend/veyrs/models/views.py, backend/veyrs/models/report_queries.py, backend/veyrs/schema_steps/step_search.py, site/devref/data/schema.json]
related: [database/README.md, database/er-diagrams.md, database/lifecycle.md, DATABASE_SCHEMA.md, api/reference/dashboards-reports.md]
---

# Relevant and heavy queries

Everything here is derived from reading the code at 0.91.0, re-checked at 0.93.0 (the query code did not change; only cited line numbers moved), and the indexes of the live production schema snapshot `site/devref/data/schema.json` (collected at commit `07c93fe` on 2026-12-19; the models are unchanged through 0.93.0). **No execution plan or timing was observed**; "serves" means the index exists and matches the predicate, not that the planner chose it. Row counts quoted below are the planner's estimates in that snapshot. Verify any suspicion with `EXPLAIN (ANALYZE, BUFFERS)` as shown at the end.

## Conventions that shape every query

- **Tenant first.** Every tenant query filters `organization_id` explicitly and RLS adds the same predicate (`organization_id::text = current_setting(...)`). The explicit filter keeps composite indexes that lead with `organization_id` usable; the policy's `::text` cast on the column is evaluated against the row, and the indexes are on the `uuid` column, so the explicit filter is what gives the planner an index condition. Whether the policy predicate also uses the index was not tested.
- **Open work is a state set.** "Open" means `state IN OPEN_STATES` (`new`, `triaged`, `risk_assessed`, `assigned`, `in_progress`, `mitigation`, `remediated`, `verification`, `deferred`, plus the extended states `confirmed`, `exploitable`, `mitigated`, `reopened`; `OPEN_STATES`, `models/vulnerability.py:91-93`). The index for it is `ix_findings_org_state (organization_id, state)`.
- **Team scope.** Restricted principals get an extra clause from `security/scope.py` (`finding_clause`, `asset_clause`, `ticket_clause`). Analytics routes every predicate through `_scoped*` helpers (`services/analytics.py:86-122`), enforced by `tests/test_phase26_scope.py`.
- **Timeouts.** Connections default to `statement_timeout = 30s` and `idle_in_transaction_session_timeout = 60s` (`db.py`); the report builder lowers the statement timeout to 20 s per run.
- **Pagination.** List endpoints use `LIMIT/OFFSET` plus a separate `count(*)` over the same filtered statement (for example `list_findings`, `api/v1/findings.py:359-413`; `search_endpoints`, `api/v1/engagements.py:455-474`). Deep pages cost proportionally to the offset.

## Query catalogue

| Query | Where | Indexes available | Considerations |
|---|---|---|---|
| **Risk recompute, full** (`python -m veyrs recompute-risk [--org SLUG]`) | `run_cli`, `engines/risk.py:923-949`; `rescore_findings`, `services/risk.py:196`; `score_finding`, `services/risk.py:100-125` | `ix_findings_org_state` | Loads **every open finding of an organization into memory** (`.scalars().all()`), then for each finding does `session.get` of its asset, vulnerability, CVE and business service (`score_finding`, `services/risk.py:100-125`). The identity map caches by primary key, so repeated assets cost nothing, but each distinct row is its own round trip (N+1 on first touch). Writes one `UPDATE` per changed finding and one `risk_score_history` row when the score is new or moves by at least 0.1. One commit per organization. |
| **Risk rescore after EPSS or KEV feed** | `rescore_for_cves`, `services/intel_pipeline.py:91-146` | `ix_findings_org_state`, `ix_vulnerabilities_cve_id`, `findings.vulnerability_id` index | Joins `findings` to `vulnerabilities` with `cve_id IN (...)`; ids are **windowed to 5,000 per statement** because the EPSS id list is the whole corpus (hundreds of thousands) and a statement with that many bind parameters is expensive to render and plan (`RESCORE_ID_WINDOW`, line 88). Runs per organization with the tenant re-bound each time. |
| **CVE correlation** (new NVD records, new inventory) | `affected_installations`, `services/correlation.py:109-152`; `correlate_cve`, `services/correlation.py:884-961` | `ix_cve_cpe_cve`, `ix_cve_cpe_product`, `ix_asset_products_product`, `ix_asset_products_product_id` | Loop shape is **per CVE, per organization**: `session.get(Cve)`, one query on `cve_cpe_match` by `cve_id`, one on `asset_products` joined to `assets` with `product_id IN (...)`, then version-range matching in Python (`match_covers`). Cost scales with CVEs times tenants. The `vulnerable = true` filter has no index of its own; `cve_id` narrows first. |
| **Asset resolution during scanner import** | `services/importers/base.py` `AssetIndex`, built once per `ingest` and once per `ingest_inventory` | `ix_assets_organization_id` | Since 0.41.0 the tenant's live assets are read **once per run** (`SELECT * FROM assets WHERE organization_id = :org AND deleted_at IS NULL`) and indexed in memory by FQDN, hostname rules and IP; each record is then a dictionary lookup. Until 0.41.0 that query ran for every record and matched in Python, records times assets rows transferred. Memory is one ORM object per live asset for the duration of the run. |
| **Finding upsert** (importers, correlation) | `services/dedupe.py` `find_existing`; `ensure_finding`, `correlation.py:682-718` | unique `uq_findings_organization_id (organization_id, asset_id, dedupe_key)`, `ix_findings_unique_id (organization_id, unique_id_from_tool)` | The importer upsert path. The unique key is also what stops duplicate findings under concurrency. |
| **EPSS ingest** | `ingest_epss`, `services/intelligence.py:537-679` | primary key `epss_scores.cve_id`, unique `uq_epss_history_cve_id (cve_id, scored_on)` | Set-based `INSERT ... ON CONFLICT DO UPDATE` in batches, no ORM instances loaded: the earlier ORM version OOM-killed the nightly job three nights running. Each scored day is about 370,000 rows in `epss_history` (the snapshot of 2026-12-19 estimated 28 million rows in the table and 422,000 in `epss_scores`); each batch commits so no transaction outlives the 60 s idle limit. |
| **EPSS prune** | `prune_epss_history`, `services/intelligence.py:694-748` | `ix_epss_history_cve_date (cve_id, scored_on)` | The delete is `WHERE scored_on = :day`, one day per transaction. The only index leads with `cve_id`, so a `scored_on`-only predicate cannot use it as a prefix; the code does not show an index on `scored_on` alone. Not measured. |
| **CVE child replace** | `_replace_children`, `services/intelligence.py:384-400` | `ix_cve_references_cve`, `ix_cve_cpe_cve` | Deletes and re-inserts all `cve_references` and `cve_cpe_match` rows of a CVE on every NVD revision. Churn grows with NVD revisions, and `cve_cpe_match` is the largest per-CVE child table. |
| **Executive dashboard** | `executive_dashboard`, `services/analytics.py:162-247` | `ix_findings_org_state`, `ix_findings_asset`, `ix_assets_org_exposure` | About twenty sequential statements per call (twelve headline counts and groupings, then the sub-reports), each a `count`/`group by` or row fetch over the organization's open findings: by severity, by risk level, KEV, EPSS at least 0.5, SLA breached, escalated, distinct assets, average risk, plus joins to `assets` for internet-exposed counts. The sub-reports are `mttr`, `risk_trend`, `finding_trend` (two statements), `top_products`, `top_assets`, `top_teams` and `by_environment`. Cost is linear in open findings. No caching layer exists in the code. |
| **Trend and MTTR** | `mttr`, `finding_trend`, `risk_trend`, `services/analytics.py:297-376` | `ix_findings_org_detected`, `ix_findings_org_remediated`, `ix_risk_history_org_created` | `mttr` and `finding_trend` fetch the **rows** (`detected_at`, `remediated_at`) for the window into Python and bucket there. Since 0.41.0 the window predicates are served by `ix_findings_org_detected (organization_id, detected_at)` and `ix_findings_org_remediated (organization_id, remediated_at)`, declared on `Finding` in `models/vulnerability.py`. `risk_trend` reads `risk_score_history` filtered on `organization_id` and `created_at`, served by `ix_risk_history_org_created (organization_id, created_at)` (`models/vulnerability.py:377`). A team-restricted caller adds an `IN (SELECT id FROM findings ...)` subquery. |
| **Top lists** | `top_products`, `top_assets`, `top_teams`, `services/analytics.py:393-472` | `ix_findings_org_state`, `ix_asset_products_*` | Join `findings` to `asset_products`, `products`, `vendors`, or to `assets`/`teams`, `GROUP BY` and `LIMIT`. Top assets orders by `max(risk_score) DESC NULLS LAST`. |
| **CWE rollup** | `top_cwe`, `services/analytics.py:548-576` | none useful | Groups open findings by the `cve.cwe_ids` JSONB array **as a whole** (no GIN index, no unnesting), then tallies per CWE in Python. Distinct arrays are grouped separately. |
| **Findings list** | `_filtered_findings`, `list_findings`, `api/v1/findings.py:290-413` | `ix_findings_org_risk`, `ix_findings_org_state`, `ix_findings_team (organization_id, assigned_team_id, state)`, `ix_findings_due (organization_id, sla_due_at)`, `ix_findings_org_kev`, `ix_findings_org_epss`, `ix_trgm_finding_title` (when `pg_trgm` is installed) | Default order is `risk_score DESC NULLS LAST`. `ix_findings_org_risk` is declared with default (ascending) ordering and no `NULLS` option, which does not match `DESC NULLS LAST` directly; whether the planner can use it for the sort is a question for `EXPLAIN`. The free-text filter is `title ILIKE '%q%'`, which only a trigram index can serve (see Search). `exposure` joins `assets`. Count and page are two statements. |
| **Exposure lookups** | `executive_dashboard`, `analytics.py:162-199`; `_filtered_findings`, `findings.py:290-325` | `ix_assets_org_exposure (organization_id, exposure)`, `ix_findings_asset` | "Internet-facing open" and "KEV and internet-facing" are joins from `findings` to `assets` on `asset_id` filtered by `assets.exposure = 'internet'`. Since 0.41.0 the KEV and EPSS filters have `ix_findings_org_kev (organization_id, kev)` and `ix_findings_org_epss (organization_id, epss_score)`. |
| **KEV overdue queue** | `kev_list`, `api/v1/intel.py:247-294` | `ix_kev_entries_due_date`, `ix_kev_entries_date_added` | Global table, small; range on `due_date`. |
| **SLA sweep** (`python -m veyrs run-sla`) | `evaluate_findings`, `services/sla.py:591-732`; `run_cli`, `services/sla.py:863-892` | `ix_findings_org_state`, `ix_findings_due` | Loads all open findings of each active organization into memory and evaluates them in Python; flips breach flags and writes `sla_events` and notifications. One commit per organization. |
| **Ticket reference counter** | `next_reference`, `services/ticketing.py:71-97` | unique `(organization_id, ticket_type)` | `SELECT ... FOR UPDATE` on the counter row serialises ticket creation per organization and type. |
| **Report builder** | `compile`, `run`, `services/report_builder.py:872-1021` | whichever the entity's own list route uses | Specifications are compiled to SQLAlchemy expressions against a curated catalog, never to client SQL. Joins are `LEFT OUTER` and many-to-one only, so counts cannot multiply. Limits: 25 columns, 20 filters, 3 group-bys, 6 aggregates, 3 sorts, 100 `IN` values, `RUN_LIMIT` 5,000 rows on screen, `EXPORT_LIMIT` 50,000 in a file, `statement_timeout` 20 s, a canceled query is reported as a 422 (`sqlstate 57014`). Saved specifications live in `report_queries.spec` (JSONB) and are re-validated on every run. |
| **Fixed reports** | `services/reporting.py` | as the dashboards | Executive, technical, SLA, vulnerability register, asset register, team performance, compliance and ticket reports reuse the analytics functions, so they inherit their cost. |
| **Search** | `search`, `services/search.py:69-242` | none | See below. |
| **Endpoint search** | `search_endpoints`, `api/v1/engagements.py:455-474` | unique `(organization_id, canonical)`, `ix_endpoints_org_host` | `host ILIKE '%x%'`, which cannot use a B-tree index (leading wildcard). |
| **Saved views** | `models/views.py`, `services/views.py` | `ix_saved_views_org_entity`, unique `(organization_id, owner_id, entity, name)` | Stores a filter set that is replayed as query parameters against the list routes, so it adds no query of its own. |

## Search

`GET /api/v1/search` (`search`, `services/search.py:69-242`) runs up to nine independent `ILIKE '%term%'` queries, one per entity type (CVE, vulnerability, finding, asset, product, ticket, document, knowledge, news; `ENTITY_PERMISSIONS`, `services/search.py:37-47`), each with `LIMIT 10` (`limit_per_type`), filtered by tenant and by the caller's permission for that entity.

A B-tree cannot serve a leading-wildcard `ILIKE`; a GIN trigram index can. `schema_steps/step_search.py` (0.41.0) creates eight of them, **only when the `pg_trgm` extension is already installed** (`CREATE EXTENSION` needs a superuser, and `init-db` runs as the application role, so without the extension the step does nothing and search keeps working unindexed):

| Index | Column |
|---|---|
| `ix_trgm_cve_id`, `ix_trgm_cve_title` | `cve.id`, `cve.title` |
| `ix_trgm_vuln_title` | `vulnerabilities.title` |
| `ix_trgm_finding_title` | `findings.title` |
| `ix_trgm_asset_name`, `ix_trgm_asset_hostname`, `ix_trgm_asset_fqdn` | `assets.name`, `assets.hostname`, `assets.fqdn` |
| `ix_trgm_product_name` | `products.name` |

All eight exist in the 2026-12-19 production snapshot, so `pg_trgm` was installed there. The other searched columns have no trigram index: `cve.description`, `vulnerabilities.cve_id` and `description`, `tickets.reference` and `title`, `documents.filename` and `text_content` (the largest text column in the schema), `assets.ip_addresses` and `aliases` (JSONB, compared as text), `knowledge_articles.title` and `body`, `threat_articles.title` and `summary`. A branch that ORs an indexed column with an unindexed one (the CVE branch matches `id`, `title` and `description`) cannot be answered from the indexes alone, because PostgreSQL needs an index for every arm of an `OR` to combine them (Hypothesis: not checked with `EXPLAIN`). `semantic_search` uses a pluggable vector backend and falls back to the same lexical search when none is configured (`NullVectorBackend`); the schema stores `document_chunks.vector_id` as a reference to an external vector store and has no vector column.

## Indexes that matter, and what the schema does not provide

All present in the live schema snapshot (`site/devref/data/schema.json`):

| Index | Serves |
|---|---|
| `ix_findings_org_state`, `ix_findings_org_risk`, `ix_findings_team`, `ix_findings_due`, `ix_findings_unique_id`, `ix_findings_asset`, `ix_findings_vulnerability_id`, `ix_findings_risk_score` | findings list, dashboards, SLA sweep, importer lookup, correlation |
| `ix_findings_org_detected`, `ix_findings_org_remediated`, `ix_findings_org_kev`, `ix_findings_org_epss` | trend and MTTR windows, KEV and EPSS filters (0.41.0) |
| `uq_findings_organization_id (organization_id, asset_id, dedupe_key)` | importer upsert and duplicate protection |
| `ix_vulns_org_state`, `ix_vulns_org_risk`, `ix_vulnerabilities_cve_id` | vulnerability register, feed rescoring |
| `ix_assets_hostname (organization_id, hostname)`, `ix_assets_org_type`, `ix_assets_org_criticality`, `ix_assets_org_exposure`, `ix_assets_team_id`, `ix_assets_owner_id` | asset lists and exposure |
| `ix_asset_products_product (product_id, version_key)`, `ix_asset_products_asset_id` | correlation from CVE to installations, and from asset to CVEs |
| `ix_cve_cpe_cve`, `ix_cve_cpe_product` | CPE matching |
| `ix_cve_cvss3`, `ix_cve_cvss4`, `ix_cve_epss_score`, `ix_cve_kev`, `ix_cve_published` | CVE catalogue filters |
| `ix_epss_scores_score`, `ix_epss_history_cve_date`, `ix_kev_entries_due_date` | EPSS above X, EPSS trend per CVE, KEV queue |
| `ix_audit_org_time`, `ix_audit_object`, `ix_ai_audit_org_time` | audit paging |
| `ix_risk_history_finding (finding_id, created_at)`, `ix_risk_history_org_created (organization_id, created_at)` | per-finding score history, `risk_trend` |
| the eight `ix_trgm_*` indexes | lexical search (only with `pg_trgm`) |

Not provided by the schema, and implied by queries above: an index serving `ILIKE '%x%'` on the columns listed under Search; an index on `epss_history.scored_on` alone; a GIN index over JSONB arrays such as `cve.cwe_ids`. Adding one is a hand-written `CREATE INDEX CONCURRENTLY` plus a model change; `sync-schema` creates only indexes declared in the models.

## Row growth that affects query cost

`epss_history` (about 370,000 rows per scored day, pruned by `VEYRS_EPSS_HISTORY_DAYS`), `cve_cpe_match` and `cpe` grow with the feeds. `audit_log`, `finding_events`, `risk_score_history`, `agent_job_events`, `notifications` and `job_runs` grow with use and are trimmed by `veyrs prune` (see [lifecycle.md](lifecycle.md#pruning-and-retention)). The largest row estimates in the 2026-12-19 production snapshot: `epss_history` 28.1 million, `cve` 442,000, `epss_scores` 422,000, `intel_cve_history` 178,000, `job_runs` 142,000, `intel_advisories` 101,000, `intel_exploit_refs` 38,000; no tenant table was estimated above 30,000 rows. These are planner statistics and can lag behind the real count (the same snapshot estimated `assets` at 0 rows and `findings` at 3,270). The header of `infrastructure/backup/veyrs-pgdump.sh` quotes the production database as about 2.6 GB raw and 350 MB compressed; that figure is a comment, not a measurement taken for this document.

## Investigating a slow query

Run as the application role (so RLS applies exactly as in production), on any host with `psql` access to the database. `EXPLAIN ANALYZE` executes the statement; use a `SELECT` and roll back.

```sql
BEGIN;
SELECT set_config('veyrs.current_org', '00000000-0000-0000-0000-000000000000', true);  -- replace with the organization uuid
EXPLAIN (ANALYZE, BUFFERS)
SELECT id, title, risk_score
FROM findings
WHERE organization_id = '00000000-0000-0000-0000-000000000000'  -- same uuid
  AND state IN ('new','triaged','assigned','in_progress')
ORDER BY risk_score DESC NULLS LAST
LIMIT 50;
ROLLBACK;
```

Look for `Seq Scan` on `findings` (no usable index), a `Sort` node above an index scan (the ordering mismatch described above), and large differences between estimated and actual rows. The repository ships no `pg_stat_statements` or slow-query logging configuration; enabling `shared_preload_libraries = 'pg_stat_statements'` and `log_min_duration_statement` is a database-node decision outside VEYRS.

## Sources

- `backend/veyrs/services/analytics.py`, `report_builder.py`, `reporting.py`, `search.py`, `risk.py`, `correlation.py`, `intel_pipeline.py`, `intelligence.py`, `sla.py`
- `backend/veyrs/engines/risk.py`, `backend/veyrs/api/v1/findings.py`, `backend/veyrs/api/v1/engagements.py`, `backend/veyrs/api/v1/intel.py`
- `site/devref/data/schema.json` (live schema snapshot, 2026-12-19), `backend/veyrs/schema_steps/step_search.py`, `backend/veyrs/models/vulnerability.py`, `backend/veyrs/models/views.py`, `backend/veyrs/models/report_queries.py`
