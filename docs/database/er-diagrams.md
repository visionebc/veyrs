---
title: Entity-relationship diagrams
purpose: Show how every VEYRS table relates to the others, split by functional domain and optional module, with the real table and column names.
scope: Primary keys, foreign key columns and foreign key relationships of the 236 model tables and the partitioned security_events, grouped by model file; columns, types, unique keys and indexes are in the generated DATABASE_SCHEMA.md. The daily security_events partitions are not drawn.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [site/devref/data/schema.json, backend/veyrs/features/attack_paths/models.py, backend/veyrs/features/bizservices/models.py, backend/veyrs/features/cases/models.py, backend/veyrs/features/changes/models.py, backend/veyrs/features/cloud/models.py, backend/veyrs/features/dashboards/models.py, backend/veyrs/features/detection/models.py, backend/veyrs/features/easm/models.py, backend/veyrs/features/events/models.py, backend/veyrs/features/grc/models.py, backend/veyrs/features/hunting/models.py, backend/veyrs/features/identity/models.py, backend/veyrs/features/intel_plus/models.py, backend/veyrs/features/remediation_plus/models.py, backend/veyrs/features/sbom/models.py, backend/veyrs/features/secrets_exposure/models.py, backend/veyrs/features/sentinel/models.py, backend/veyrs/features/soar/models.py, backend/veyrs/features/tip/models.py, backend/veyrs/features/ueba/models.py, backend/veyrs/features/xdr/models.py, backend/veyrs/models/advisory.py, backend/veyrs/models/agent.py, backend/veyrs/models/ai.py, backend/veyrs/models/appsec.py, backend/veyrs/models/assets.py, backend/veyrs/models/audit.py, backend/veyrs/models/background_jobs.py, backend/veyrs/models/cmdb.py, backend/veyrs/models/compliance.py, backend/veyrs/models/diagnostics.py, backend/veyrs/models/engagement.py, backend/veyrs/models/integration.py, backend/veyrs/models/intelligence.py, backend/veyrs/models/jobs.py, backend/veyrs/models/knowledge.py, backend/veyrs/models/report_queries.py, backend/veyrs/models/risk_register.py, backend/veyrs/models/sla.py, backend/veyrs/models/tenancy.py, backend/veyrs/models/ticketing.py, backend/veyrs/models/trust.py, backend/veyrs/models/upgrade.py, backend/veyrs/models/views.py, backend/veyrs/models/vulnerability.py, backend/veyrs/models/web_tls.py, backend/veyrs/models/workflow.py]
related: [DATABASE.md, DATABASE_SCHEMA.md, database/README.md, database/lifecycle.md, database/queries.md]
---

# Entity-relationship diagrams

The schema has 236 model tables (`Base.metadata`: 99 in `backend/veyrs/models/`, 137 in the optional-module packages `backend/veyrs/features/<module>/models.py`) plus the events module's partitioned `security_events`, which is a Core `Table` outside `Base.metadata`. All 237 are drawn below, **each in exactly one diagram**: ten diagrams for the core model files and one per optional module package (M1 to M21). The grouping follows the model file that declares the table (the coverage table at the end lists the file of every table). The optional-module tables exist in every database, because `init-db` creates them whether the module is switched on or off.

Every box, column and edge was generated from `site/devref/data/schema.json`, the live production schema collected at commit `07c93fe` (the schema is unchanged at 0.91.0), and checked by script against the `__tablename__` declarations of the model files: every table appears once, and the coverage table matches the diagrams.

Conventions that apply to all diagrams:

- A box lists the table's primary key (`PK`) and every foreign key column (`FK`), in column order. Types are simplified: `string` is any `VARCHAR`, `timestamptz` is `TIMESTAMP WITH TIME ZONE`. The other columns are in [DATABASE_SCHEMA.md](../DATABASE_SCHEMA.md).
- An edge is a foreign key whose parent is in the same diagram, labelled with the child column. `||` is a required parent (`NOT NULL` column), `|o` an optional parent (nullable column), `o{` zero or more children, `o|` zero or one child (the foreign key column is also the primary key or a single-column unique key).
- `organization_id` → `organizations.id ON DELETE CASCADE` is on 208 of the 237 tables (207 model tables and `security_events`). It is drawn only in diagram 1; elsewhere the column is listed in the box and the edge is left out. Tables with a different arrangement: `roles`, `audit_log` and `compliance_frameworks` have a nullable `organization_id` with that foreign key; `auth_events` and `ai_audit_log` have a nullable `organization_id` with no foreign key; 27 tables have no `organization_id` column (`organizations` and the global tables, listed in [README.md](README.md#row-level-security-model)).
- A foreign key whose parent is in another diagram is not drawn; it is listed under the child's diagram with the parent's diagram and its `ON DELETE` action.
- There are 471 foreign keys outside the partitions: 344 `ON DELETE CASCADE` and 127 `ON DELETE SET NULL`; none is `RESTRICT` or `NO ACTION`. No optional module table is the parent of a core table's foreign key, and no module has a foreign key into another module: modules reference only core tables.
- All primary keys are single `UUID` columns except: `cve.id`, `cwe.id`, `sbom_osv_advisories.id` (text identifiers), `epss_scores.cve_id` and `kev_entries.cve_id` (the primary key is the foreign key to `cve`), `installation_settings.key`, `job_state.name`, `diagnostic_nodes.node`, `web_tls_nodes.node`, `sentinel_responder_status.node` (natural keys), and `security_events (id, ts)` (composite, because the partition key must be part of the primary key).
- A column named `*_id` without a foreign key is listed after each diagram. The database neither checks such a value nor deletes or nulls it when the row it names goes away; some of these columns hold external identifiers rather than row ids.

| Diagram | Domain | Model file | Tables | Foreign keys drawn | Foreign keys to other diagrams |
|---|---|---|---|---|---|
| [1](#1-identity-and-tenancy) | Identity and tenancy | `models/tenancy.py` | 9 | 19 | 0 |
| [2](#2-assets-and-cmdb) | Assets and CMDB | `models/assets.py`, `models/cmdb.py` | 7 | 7 | 8 |
| [3](#3-vulnerabilities-and-intelligence) | Vulnerabilities and intelligence | `models/advisory.py`, `models/intelligence.py`, `models/vulnerability.py` | 14 | 10 | 2 |
| [4](#4-findings-and-remediation) | Findings and remediation | `models/appsec.py`, `models/engagement.py`, `models/risk_register.py`, `models/upgrade.py`, `models/vulnerability.py` | 18 | 13 | 26 |
| [5](#5-tickets-itsm-and-workflow) | Tickets, ITSM and workflow | `models/integration.py`, `models/sla.py`, `models/ticketing.py`, `models/workflow.py` | 15 | 7 | 17 |
| [6](#6-compliance-and-grc) | Compliance and GRC | `models/compliance.py` | 7 | 7 | 9 |
| [7](#7-reporting-and-dashboards) | Reporting and dashboards | `models/report_queries.py`, `models/views.py` | 2 | 0 | 2 |
| [8](#8-knowledge-and-ai) | Knowledge and AI | `models/ai.py`, `models/knowledge.py` | 10 | 4 | 7 |
| [9](#9-agents-imports-and-scanning) | Agents, imports and scanning | `models/agent.py`, `models/integration.py` | 6 | 6 | 9 |
| [10](#10-platform-settings-and-audit) | Platform, settings and audit | `models/audit.py`, `models/background_jobs.py`, `models/diagnostics.py`, `models/jobs.py`, `models/trust.py`, `models/web_tls.py` | 11 | 0 | 3 |
| [M1](#m1-attack-paths-module) | Attack paths module | `features/attack_paths/models.py` | 6 | 3 | 0 |
| [M2](#m2-business-services-module) | Business services module | `features/bizservices/models.py` | 7 | 1 | 7 |
| [M3](#m3-cases-module) | Cases module | `features/cases/models.py` | 9 | 7 | 0 |
| [M4](#m4-change-management-module) | Change management module | `features/changes/models.py` | 4 | 2 | 0 |
| [M5](#m5-cloud-security-module) | Cloud security module | `features/cloud/models.py` | 3 | 1 | 3 |
| [M6](#m6-dashboards-and-scheduled-reports-module) | Dashboards and scheduled reports module | `features/dashboards/models.py` | 3 | 1 | 2 |
| [M7](#m7-detection-module) | Detection module | `features/detection/models.py` | 11 | 8 | 0 |
| [M8](#m8-easm-module) | EASM module | `features/easm/models.py` | 8 | 7 | 3 |
| [M9](#m9-grc-module) | GRC module | `features/grc/models.py` | 8 | 1 | 14 |
| [M10](#m10-identity-exposure-module) | Identity exposure module | `features/identity/models.py` | 5 | 7 | 0 |
| [M11](#m11-intel-plus-module) | Intel Plus module | `features/intel_plus/models.py` | 3 | 0 | 0 |
| [M12](#m12-remediation-plus-module) | Remediation Plus module | `features/remediation_plus/models.py` | 3 | 1 | 0 |
| [M13](#m13-sbom-module) | SBOM module | `features/sbom/models.py` | 8 | 6 | 2 |
| [M14](#m14-secrets-exposure-module) | Secrets exposure module | `features/secrets_exposure/models.py` | 5 | 4 | 3 |
| [M15](#m15-security-events-module) | Security events module | `features/events/models.py` | 8 | 1 | 0 |
| [M16](#m16-sentinel-module) | Sentinel module | `features/sentinel/models.py` | 13 | 5 | 2 |
| [M17](#m17-soar-module) | SOAR module | `features/soar/models.py` | 10 | 8 | 0 |
| [M18](#m18-threat-hunting-module) | Threat hunting module | `features/hunting/models.py` | 7 | 5 | 2 |
| [M19](#m19-threat-intelligence-platform-module) | Threat intelligence platform module | `features/tip/models.py` | 7 | 5 | 1 |
| [M20](#m20-ueba-module) | UEBA module | `features/ueba/models.py` | 6 | 3 | 0 |
| [M21](#m21-xdr-module) | XDR module | `features/xdr/models.py` | 4 | 0 | 0 |
| | **Total** | | **237** | | |

## 1. Identity and tenancy

**Tables (9):** `organizations`, `users`, `roles`, `user_roles`, `teams`, `team_members`, `departments`, `api_keys`, `refresh_tokens`.

**Model file:** `backend/veyrs/models/tenancy.py`.

The root of every authorisation decision. `organizations` has no tenant column and no row level security. A user holds roles through `user_roles`, optionally scoped to a team (RBAC shape in the `backend/veyrs/models/tenancy.py` docstring); built-in roles are the rows with `roles.organization_id IS NULL`. `users`, `refresh_tokens` and `api_keys` (and `exec_agents`, diagram 9) are read before a tenant is bound, which is why they carry the permissive pre-auth policy described in [README.md](README.md#row-level-security-model). This is the only diagram that draws the `organization_id` edges.

```mermaid
erDiagram
    organizations {
        uuid id PK
    }
    users {
        uuid id PK
        uuid department_id FK
        uuid organization_id FK
    }
    roles {
        uuid id PK
        uuid organization_id FK
    }
    user_roles {
        uuid id PK
        uuid user_id FK
        uuid role_id FK
        uuid team_id FK
        uuid organization_id FK
    }
    teams {
        uuid id PK
        uuid department_id FK
        uuid manager_id FK
        uuid organization_id FK
    }
    team_members {
        uuid id PK
        uuid team_id FK
        uuid user_id FK
        uuid organization_id FK
    }
    departments {
        uuid id PK
        uuid manager_id FK
        uuid organization_id FK
    }
    api_keys {
        uuid id PK
        uuid created_by_id FK
        uuid organization_id FK
    }
    refresh_tokens {
        uuid id PK
        uuid user_id FK
        uuid organization_id FK
    }
    organizations ||--o{ departments : "organization_id"
    users |o--o{ departments : "manager_id"
    departments |o--o{ users : "department_id"
    organizations ||--o{ users : "organization_id"
    organizations |o--o{ roles : "organization_id"
    users |o--o{ api_keys : "created_by_id"
    departments |o--o{ teams : "department_id"
    organizations ||--o{ teams : "organization_id"
    users |o--o{ teams : "manager_id"
    organizations ||--o{ api_keys : "organization_id"
    organizations ||--o{ user_roles : "organization_id"
    roles ||--o{ user_roles : "role_id"
    teams |o--o{ user_roles : "team_id"
    users ||--o{ user_roles : "user_id"
    users ||--o{ refresh_tokens : "user_id"
    organizations ||--o{ refresh_tokens : "organization_id"
    organizations ||--o{ team_members : "organization_id"
    teams ||--o{ team_members : "team_id"
    users ||--o{ team_members : "user_id"
```

Columns named `*_id` with no foreign key: `users.mfa_telegram_chat_id` (string), `refresh_tokens.family_id` (uuid).

## 2. Assets and CMDB

**Tables (7):** `assets`, `asset_groups`, `business_services`, `asset_products`, `asset_sources`, `asset_source_runs`, `asset_source_records`.

**Model file:** `backend/veyrs/models/assets.py`, `backend/veyrs/models/cmdb.py`.

Assets, the software installed on them, the business services they support, and the staging area for external inventory. `assets` is soft-deleted (`deleted_at`). A record from an external source is staged in `asset_source_records` and promoted into `assets` by `services/cmdb.py` `sync()`, the only writer (`backend/veyrs/models/cmdb.py` docstring). `asset_groups` is referenced by `engagements.asset_group_id`, but no route or service creates rows in it: no code outside `models/` names `AssetGroup`. The business-services module (diagram M2) adds its tables around `business_services` without changing it.

```mermaid
erDiagram
    assets {
        uuid id PK
        uuid owner_id FK
        uuid team_id FK
        uuid department_id FK
        uuid business_service_id FK
        uuid organization_id FK
    }
    asset_groups {
        uuid id PK
        uuid organization_id FK
    }
    business_services {
        uuid id PK
        uuid owner_id FK
        uuid team_id FK
        uuid organization_id FK
    }
    asset_products {
        uuid id PK
        uuid asset_id FK
        uuid product_id FK
        uuid organization_id FK
    }
    asset_sources {
        uuid id PK
        uuid last_run_id FK
        uuid organization_id FK
    }
    asset_source_runs {
        uuid id PK
        uuid source_id FK
        uuid started_by_id FK
        uuid organization_id FK
    }
    asset_source_records {
        uuid id PK
        uuid source_id FK
        uuid asset_id FK
        uuid last_run_id FK
        uuid promoted_by_id FK
        uuid organization_id FK
    }
    assets ||--o{ asset_products : "asset_id"
    business_services |o--o{ assets : "business_service_id"
    asset_sources ||--o{ asset_source_runs : "source_id"
    asset_sources ||--o{ asset_source_records : "source_id"
    assets |o--o{ asset_source_records : "asset_id"
    asset_source_runs |o--o{ asset_source_records : "last_run_id"
    asset_source_runs |o--o{ asset_sources : "last_run_id"
```

Foreign keys to tables in other diagrams:

| Column | Parent | Parent diagram | On delete | Nullable |
|---|---|---|---|---|
| `asset_products.product_id` | `products` | 3. Vulnerabilities and intelligence | CASCADE | no |
| `business_services.owner_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `business_services.team_id` | `teams` | 1. Identity and tenancy | SET NULL | yes |
| `assets.department_id` | `departments` | 1. Identity and tenancy | SET NULL | yes |
| `assets.owner_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `assets.team_id` | `teams` | 1. Identity and tenancy | SET NULL | yes |
| `asset_source_runs.started_by_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `asset_source_records.promoted_by_id` | `users` | 1. Identity and tenancy | SET NULL | yes |

Columns named `*_id` with no foreign key: `assets.external_id` (string).

## 3. Vulnerabilities and intelligence

**Tables (14):** `vulnerabilities`, `vendor_advisories`, `cve`, `cwe`, `cpe`, `cve_references`, `cve_cpe_match`, `epss_scores`, `epss_history`, `kev_entries`, `vendors`, `products`, `product_versions`, `feed_runs`.

**Model file:** `backend/veyrs/models/advisory.py`, `backend/veyrs/models/intelligence.py`, `backend/veyrs/models/vulnerability.py`.

The installation-wide intelligence catalogues and the tenant's judgement about them. `cve`, `cwe`, `cpe`, `cve_references`, `cve_cpe_match`, `epss_scores`, `epss_history`, `kev_entries`, `vendors`, `products`, `product_versions` and `feed_runs` have no `organization_id` and no row level security: a CVE is the same fact for every tenant (`backend/veyrs/models/intelligence.py` docstring). `epss_scores` and `kev_entries` use `cve_id` as primary key and foreign key, so each is one-to-one with `cve`. `vulnerabilities` is one tenant's judgement about one CVE (or one internal flaw), unique per `(organization_id, cve_id, internal_ref)`; its `cve_id` is a real foreign key (`SET NULL`). `vendor_advisories` holds advisories entered by hand with their own affected version ranges (`backend/veyrs/models/advisory.py`).

```mermaid
erDiagram
    vulnerabilities {
        uuid id PK
        string cve_id FK
        uuid triaged_by_id FK
        uuid organization_id FK
    }
    vendor_advisories {
        uuid id PK
        uuid created_by_id FK
        uuid organization_id FK
    }
    cve {
        string id PK
    }
    cwe {
        string id PK
    }
    cpe {
        uuid id PK
        uuid product_id FK
    }
    cve_references {
        uuid id PK
        string cve_id FK
    }
    cve_cpe_match {
        uuid id PK
        string cve_id FK
        uuid product_id FK
    }
    epss_scores {
        string cve_id PK, FK
    }
    epss_history {
        uuid id PK
        string cve_id FK
    }
    kev_entries {
        string cve_id PK, FK
    }
    vendors {
        uuid id PK
    }
    products {
        uuid id PK
        uuid vendor_id FK
    }
    product_versions {
        uuid id PK
        uuid product_id FK
    }
    feed_runs {
        uuid id PK
    }
    vendors ||--o{ products : "vendor_id"
    products |o--o{ cpe : "product_id"
    products ||--o{ product_versions : "product_id"
    products |o--o{ cve_cpe_match : "product_id"
    cve ||--o{ cve_references : "cve_id"
    cve ||--o| epss_scores : "cve_id"
    cve ||--o{ epss_history : "cve_id"
    cve ||--o| kev_entries : "cve_id"
    cve |o--o{ vulnerabilities : "cve_id"
    cve ||--o{ cve_cpe_match : "cve_id"
```

Foreign keys to tables in other diagrams:

| Column | Parent | Parent diagram | On delete | Nullable |
|---|---|---|---|---|
| `vulnerabilities.triaged_by_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `vendor_advisories.created_by_id` | `users` | 1. Identity and tenancy | SET NULL | yes |

## 4. Findings and remediation

**Tables (18):** `findings`, `finding_events`, `risk_score_history`, `risk_profiles`, `assignment_rules`, `engagements`, `scan_tests`, `endpoints`, `finding_endpoints`, `test_findings`, `risk_acceptances`, `risk_acceptance_findings`, `risk_register`, `risk_register_raci`, `risk_register_links`, `risk_register_events`, `code_ownership_rules`, `upgrade_path_rules`.

**Model file:** `backend/veyrs/models/appsec.py`, `backend/veyrs/models/engagement.py`, `backend/veyrs/models/risk_register.py`, `backend/veyrs/models/upgrade.py`, `backend/veyrs/models/vulnerability.py`.

The spine of remediation work. A `findings` row is one vulnerability on one asset at one location, unique per `(organization_id, asset_id, dedupe_key)` (`uq_findings_organization_id`). Engagements group scan tests and bound what a reimport may close; `test_findings` are the sightings that closure counts; `finding_endpoints` attach web endpoints to a finding; `risk_acceptance_findings` link findings to an acceptance; `finding_events` and `risk_score_history` are per-finding history. The risk register holds risks that are not findings; `uq_risk_register_one_accountable` (a partial unique index on `risk_register_raci (risk_id) WHERE raci = 'A'`) allows one accountable row per risk. `assignment_rules` decide ownership (first match by `priority`), `code_ownership_rules` map repository paths to teams with CODEOWNERS semantics (`backend/veyrs/models/appsec.py`), and `upgrade_path_rules` are operator-maintained vendor upgrade hops read by the fix plan (`backend/veyrs/models/upgrade.py`).

```mermaid
erDiagram
    findings {
        uuid id PK
        uuid vulnerability_id FK
        uuid asset_id FK
        uuid asset_product_id FK
        uuid risk_profile_id FK
        uuid assigned_team_id FK
        uuid assigned_user_id FK
        uuid sla_policy_id FK
        uuid accepted_by_id FK
        uuid organization_id FK
    }
    finding_events {
        uuid id PK
        uuid finding_id FK
        uuid actor_id FK
        uuid organization_id FK
    }
    risk_score_history {
        uuid id PK
        uuid finding_id FK
        uuid organization_id FK
    }
    risk_profiles {
        uuid id PK
        uuid organization_id FK
    }
    assignment_rules {
        uuid id PK
        uuid team_id FK
        uuid user_id FK
        uuid organization_id FK
    }
    engagements {
        uuid id PK
        uuid business_service_id FK
        uuid asset_group_id FK
        uuid lead_user_id FK
        uuid organization_id FK
    }
    scan_tests {
        uuid id PK
        uuid engagement_id FK
        uuid last_import_run_id FK
        uuid organization_id FK
    }
    endpoints {
        uuid id PK
        uuid asset_id FK
        uuid organization_id FK
    }
    finding_endpoints {
        uuid id PK
        uuid finding_id FK
        uuid endpoint_id FK
        uuid mitigated_by_id FK
        uuid organization_id FK
    }
    test_findings {
        uuid id PK
        uuid test_id FK
        uuid finding_id FK
        uuid organization_id FK
    }
    risk_acceptances {
        uuid id PK
        uuid requested_by_id FK
        uuid approved_by_id FK
        uuid proof_document_id FK
        uuid organization_id FK
    }
    risk_acceptance_findings {
        uuid id PK
        uuid acceptance_id FK
        uuid finding_id FK
        uuid organization_id FK
    }
    risk_register {
        uuid id PK
        uuid created_by_id FK
        uuid updated_by_id FK
        uuid organization_id FK
    }
    risk_register_raci {
        uuid id PK
        uuid risk_id FK
        uuid team_id FK
        uuid user_id FK
        uuid organization_id FK
    }
    risk_register_links {
        uuid id PK
        uuid risk_id FK
        uuid organization_id FK
    }
    risk_register_events {
        uuid id PK
        uuid risk_id FK
        uuid actor_id FK
        uuid organization_id FK
    }
    code_ownership_rules {
        uuid id PK
        uuid team_id FK
        uuid organization_id FK
    }
    upgrade_path_rules {
        uuid id PK
        uuid created_by_id FK
        uuid organization_id FK
    }
    risk_profiles |o--o{ findings : "risk_profile_id"
    findings ||--o{ finding_events : "finding_id"
    findings ||--o{ risk_score_history : "finding_id"
    engagements ||--o{ scan_tests : "engagement_id"
    endpoints ||--o{ finding_endpoints : "endpoint_id"
    findings ||--o{ finding_endpoints : "finding_id"
    risk_acceptances ||--o{ risk_acceptance_findings : "acceptance_id"
    findings ||--o{ risk_acceptance_findings : "finding_id"
    findings ||--o{ test_findings : "finding_id"
    scan_tests ||--o{ test_findings : "test_id"
    risk_register ||--o{ risk_register_raci : "risk_id"
    risk_register ||--o{ risk_register_links : "risk_id"
    risk_register ||--o{ risk_register_events : "risk_id"
```

Foreign keys to tables in other diagrams:

| Column | Parent | Parent diagram | On delete | Nullable |
|---|---|---|---|---|
| `findings.accepted_by_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `findings.asset_id` | `assets` | 2. Assets and CMDB | CASCADE | no |
| `findings.asset_product_id` | `asset_products` | 2. Assets and CMDB | SET NULL | yes |
| `findings.assigned_team_id` | `teams` | 1. Identity and tenancy | SET NULL | yes |
| `findings.assigned_user_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `findings.sla_policy_id` | `sla_policies` | 5. Tickets, ITSM and workflow | SET NULL | yes |
| `findings.vulnerability_id` | `vulnerabilities` | 3. Vulnerabilities and intelligence | CASCADE | no |
| `assignment_rules.team_id` | `teams` | 1. Identity and tenancy | CASCADE | yes |
| `assignment_rules.user_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `finding_events.actor_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `engagements.asset_group_id` | `asset_groups` | 2. Assets and CMDB | SET NULL | yes |
| `engagements.business_service_id` | `business_services` | 2. Assets and CMDB | SET NULL | yes |
| `engagements.lead_user_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `endpoints.asset_id` | `assets` | 2. Assets and CMDB | CASCADE | yes |
| `risk_acceptances.approved_by_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `risk_acceptances.proof_document_id` | `documents` | 8. Knowledge and AI | SET NULL | yes |
| `risk_acceptances.requested_by_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `scan_tests.last_import_run_id` | `import_runs` | 9. Agents, imports and scanning | SET NULL | yes |
| `finding_endpoints.mitigated_by_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `risk_register.created_by_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `risk_register.updated_by_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `risk_register_raci.team_id` | `teams` | 1. Identity and tenancy | CASCADE | yes |
| `risk_register_raci.user_id` | `users` | 1. Identity and tenancy | CASCADE | yes |
| `risk_register_events.actor_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `upgrade_path_rules.created_by_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `code_ownership_rules.team_id` | `teams` | 1. Identity and tenancy | CASCADE | yes |

Columns named `*_id` with no foreign key: `findings.scanner_plugin_id` (string), `findings.import_run_id` (uuid), `risk_score_history.risk_profile_id` (uuid), `engagements.build_id` (string), `scan_tests.build_id` (string), `test_findings.last_import_run_id` (uuid), `risk_register_links.object_id` (uuid).

## 5. Tickets, ITSM and workflow

**Tables (15):** `tickets`, `ticket_comments`, `ticket_events`, `ticket_counters`, `itsm_connectors`, `external_links`, `sla_policies`, `sla_events`, `escalation_policies`, `workflow_definitions`, `workflow_runs`, `notification_templates`, `notifications`, `notification_preferences`, `webhook_endpoints`.

**Model file:** `backend/veyrs/models/integration.py`, `backend/veyrs/models/sla.py`, `backend/veyrs/models/ticketing.py`, `backend/veyrs/models/workflow.py`.

The internal ticket store and its link to external ITSM, SLA and escalation policies, workflows and notifications. `ticket_counters` is the per-tenant sequence behind ticket references, unique per `(organization_id, ticket_type)`. `external_links` maps a VEYRS object to a record in an external system through an `itsm_connectors` row. Two tables are read but never written by the code: `notification_templates` is read by `services/notifications.py` to override a built-in template, and `webhook_endpoints` is read by `webhook_targets()` next to the signing helper `sign_webhook()` in the same file; no route or service inserts rows into either table, and neither helper is called, so nothing sends outbound webhooks.

```mermaid
erDiagram
    tickets {
        uuid id PK
        uuid assigned_team_id FK
        uuid assigned_user_id FK
        uuid requested_by_id FK
        uuid approver_id FK
        uuid finding_id FK
        uuid vulnerability_id FK
        uuid asset_id FK
        uuid business_service_id FK
        uuid parent_id FK
        uuid organization_id FK
    }
    ticket_comments {
        uuid id PK
        uuid ticket_id FK
        uuid author_id FK
        uuid organization_id FK
        uuid parent_id FK
    }
    ticket_events {
        uuid id PK
        uuid ticket_id FK
        uuid actor_id FK
        uuid organization_id FK
    }
    ticket_counters {
        uuid id PK
        uuid organization_id FK
    }
    itsm_connectors {
        uuid id PK
        uuid organization_id FK
    }
    external_links {
        uuid id PK
        uuid connector_id FK
        uuid organization_id FK
        uuid finding_id FK
        uuid asset_id FK
        uuid vulnerability_id FK
    }
    sla_policies {
        uuid id PK
        uuid escalation_policy_id FK
        uuid organization_id FK
    }
    sla_events {
        uuid id PK
        uuid finding_id FK
        uuid organization_id FK
    }
    escalation_policies {
        uuid id PK
        uuid organization_id FK
    }
    workflow_definitions {
        uuid id PK
        uuid organization_id FK
    }
    workflow_runs {
        uuid id PK
        uuid definition_id FK
        uuid organization_id FK
    }
    notification_templates {
        uuid id PK
        uuid organization_id FK
    }
    notifications {
        uuid id PK
        uuid recipient_user_id FK
        uuid recipient_team_id FK
        uuid organization_id FK
    }
    notification_preferences {
        uuid id PK
        uuid user_id FK
        uuid organization_id FK
    }
    webhook_endpoints {
        uuid id PK
        uuid organization_id FK
    }
    escalation_policies |o--o{ sla_policies : "escalation_policy_id"
    tickets |o--o{ tickets : "parent_id"
    tickets ||--o{ ticket_comments : "ticket_id"
    tickets ||--o{ ticket_events : "ticket_id"
    workflow_definitions ||--o{ workflow_runs : "definition_id"
    itsm_connectors ||--o{ external_links : "connector_id"
    ticket_comments |o--o{ ticket_comments : "parent_id"
```

Foreign keys to tables in other diagrams:

| Column | Parent | Parent diagram | On delete | Nullable |
|---|---|---|---|---|
| `sla_events.finding_id` | `findings` | 4. Findings and remediation | CASCADE | no |
| `tickets.approver_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `tickets.asset_id` | `assets` | 2. Assets and CMDB | SET NULL | yes |
| `tickets.assigned_team_id` | `teams` | 1. Identity and tenancy | SET NULL | yes |
| `tickets.assigned_user_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `tickets.business_service_id` | `business_services` | 2. Assets and CMDB | SET NULL | yes |
| `tickets.finding_id` | `findings` | 4. Findings and remediation | SET NULL | yes |
| `tickets.requested_by_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `tickets.vulnerability_id` | `vulnerabilities` | 3. Vulnerabilities and intelligence | SET NULL | yes |
| `notifications.recipient_team_id` | `teams` | 1. Identity and tenancy | CASCADE | yes |
| `notifications.recipient_user_id` | `users` | 1. Identity and tenancy | CASCADE | yes |
| `notification_preferences.user_id` | `users` | 1. Identity and tenancy | CASCADE | no |
| `ticket_comments.author_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `ticket_events.actor_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `external_links.finding_id` | `findings` | 4. Findings and remediation | SET NULL | yes |
| `external_links.asset_id` | `assets` | 2. Assets and CMDB | SET NULL | yes |
| `external_links.vulnerability_id` | `vulnerabilities` | 3. Vulnerabilities and intelligence | SET NULL | yes |

Columns named `*_id` with no foreign key: `external_links.object_id` (string), `external_links.remote_id` (string), `external_links.cve_id` (string), `sla_events.sla_policy_id` (uuid), `workflow_runs.finding_id` (uuid), `workflow_runs.ticket_id` (uuid), `notifications.finding_id` (uuid), `notifications.ticket_id` (uuid).

## 6. Compliance and GRC

**Tables (7):** `compliance_frameworks`, `compliance_controls`, `control_implementations`, `compliance_evidence`, `control_risk_links`, `compliance_assessments`, `assessment_gaps`.

**Model file:** `backend/veyrs/models/compliance.py`.

Framework catalogues, per-tenant control implementations, evidence, links from controls to other objects, and assessments with their gaps. `compliance_controls` has no tenant column. `compliance_frameworks` has a nullable `organization_id`: built-in frameworks are global, custom frameworks belong to a tenant, and `ck_compliance_frameworks_global_is_builtin` (`CHECK (is_builtin OR organization_id IS NOT NULL)`, added by `schema_steps/step_api.py`) is the only `CHECK` constraint in the schema. The GRC module (diagram M9) extends these tables rather than copying them (`backend/veyrs/features/grc/models.py` docstring).

```mermaid
erDiagram
    compliance_frameworks {
        uuid id PK
        uuid organization_id FK
    }
    compliance_controls {
        uuid id PK
        uuid framework_id FK
    }
    control_implementations {
        uuid id PK
        uuid control_id FK
        uuid owner_id FK
        uuid team_id FK
        uuid organization_id FK
    }
    compliance_evidence {
        uuid id PK
        uuid implementation_id FK
        uuid document_id FK
        uuid ticket_id FK
        uuid finding_id FK
        uuid asset_id FK
        uuid collected_by_id FK
        uuid organization_id FK
    }
    control_risk_links {
        uuid id PK
        uuid control_id FK
        uuid linked_by_id FK
        uuid organization_id FK
    }
    compliance_assessments {
        uuid id PK
        uuid framework_id FK
        uuid organization_id FK
    }
    assessment_gaps {
        uuid id PK
        uuid assessment_id FK
        uuid control_id FK
        uuid ticket_id FK
        uuid organization_id FK
    }
    compliance_frameworks ||--o{ compliance_controls : "framework_id"
    compliance_frameworks ||--o{ compliance_assessments : "framework_id"
    compliance_controls ||--o{ control_implementations : "control_id"
    compliance_assessments ||--o{ assessment_gaps : "assessment_id"
    compliance_controls |o--o{ assessment_gaps : "control_id"
    compliance_controls ||--o{ control_risk_links : "control_id"
    control_implementations |o--o{ compliance_evidence : "implementation_id"
```

Foreign keys to tables in other diagrams:

| Column | Parent | Parent diagram | On delete | Nullable |
|---|---|---|---|---|
| `control_implementations.owner_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `control_implementations.team_id` | `teams` | 1. Identity and tenancy | SET NULL | yes |
| `assessment_gaps.ticket_id` | `tickets` | 5. Tickets, ITSM and workflow | SET NULL | yes |
| `control_risk_links.linked_by_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `compliance_evidence.asset_id` | `assets` | 2. Assets and CMDB | SET NULL | yes |
| `compliance_evidence.collected_by_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `compliance_evidence.document_id` | `documents` | 8. Knowledge and AI | SET NULL | yes |
| `compliance_evidence.finding_id` | `findings` | 4. Findings and remediation | SET NULL | yes |
| `compliance_evidence.ticket_id` | `tickets` | 5. Tickets, ITSM and workflow | SET NULL | yes |

Columns named `*_id` with no foreign key: `control_risk_links.object_id` (string).

## 7. Reporting and dashboards

**Tables (2):** `report_queries`, `saved_views`.

**Model file:** `backend/veyrs/models/report_queries.py`, `backend/veyrs/models/views.py`.

Per-user saved questions. `report_queries` stores a report-builder specification, never a result (`backend/veyrs/models/report_queries.py`); `saved_views` stores a console filter set (`backend/veyrs/models/views.py`). Both are owned by a user and deleted with that user. The dashboards module (diagram M6) adds dashboard layouts and scheduled report snapshots.

```mermaid
erDiagram
    report_queries {
        uuid id PK
        uuid owner_id FK
        uuid organization_id FK
    }
    saved_views {
        uuid id PK
        uuid owner_id FK
        uuid organization_id FK
    }
```

Foreign keys to tables in other diagrams:

| Column | Parent | Parent diagram | On delete | Nullable |
|---|---|---|---|---|
| `saved_views.owner_id` | `users` | 1. Identity and tenancy | CASCADE | no |
| `report_queries.owner_id` | `users` | 1. Identity and tenancy | CASCADE | no |

## 8. Knowledge and AI

**Tables (10):** `knowledge_articles`, `knowledge_revisions`, `documents`, `document_chunks`, `threat_sources`, `threat_articles`, `ai_policies`, `ai_providers`, `ai_conversations`, `ai_messages`.

**Model file:** `backend/veyrs/models/ai.py`, `backend/veyrs/models/knowledge.py`.

The knowledge base, document intelligence, per-tenant threat sources, and the AI gateway's configuration and conversations. `ai_policies` is one row per organization (`uq_ai_policies_organization_id`). `documents.text_content` holds the extracted text of an upload (`backend/veyrs/models/knowledge.py`). The AI call log, `ai_audit_log`, is drawn in diagram 10.

```mermaid
erDiagram
    knowledge_articles {
        uuid id PK
        uuid author_id FK
        uuid organization_id FK
    }
    knowledge_revisions {
        uuid id PK
        uuid article_id FK
        uuid author_id FK
        uuid organization_id FK
    }
    documents {
        uuid id PK
        uuid uploaded_by_id FK
        uuid organization_id FK
        uuid team_id FK
        uuid vendor_id FK
    }
    document_chunks {
        uuid id PK
        uuid document_id FK
        uuid organization_id FK
    }
    threat_sources {
        uuid id PK
        uuid vendor_id FK
        uuid organization_id FK
    }
    threat_articles {
        uuid id PK
        uuid source_id FK
        uuid organization_id FK
    }
    ai_policies {
        uuid id PK
        uuid organization_id FK
    }
    ai_providers {
        uuid id PK
        uuid organization_id FK
    }
    ai_conversations {
        uuid id PK
        uuid user_id FK
        uuid organization_id FK
    }
    ai_messages {
        uuid id PK
        uuid conversation_id FK
        uuid organization_id FK
    }
    threat_sources |o--o{ threat_articles : "source_id"
    documents ||--o{ document_chunks : "document_id"
    knowledge_articles ||--o{ knowledge_revisions : "article_id"
    ai_conversations ||--o{ ai_messages : "conversation_id"
```

Foreign keys to tables in other diagrams:

| Column | Parent | Parent diagram | On delete | Nullable |
|---|---|---|---|---|
| `threat_sources.vendor_id` | `vendors` | 3. Vulnerabilities and intelligence | SET NULL | yes |
| `documents.uploaded_by_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `knowledge_articles.author_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `ai_conversations.user_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `knowledge_revisions.author_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `documents.team_id` | `teams` | 1. Identity and tenancy | SET NULL | yes |
| `documents.vendor_id` | `vendors` | 3. Vulnerabilities and intelligence | SET NULL | yes |

Columns named `*_id` with no foreign key: `document_chunks.vector_id` (string), `threat_articles.external_id` (string).

## 9. Agents, imports and scanning

**Tables (6):** `exec_agents`, `agent_tools`, `agent_jobs`, `agent_job_events`, `scanner_connectors`, `import_runs`.

**Model file:** `backend/veyrs/models/agent.py`, `backend/veyrs/models/integration.py`.

Remote execution agents and the scanner and import plumbing. `exec_agents` is authenticated by token before a tenant is bound (pre-auth policy). An agent runs `agent_jobs` with the tools registered in `agent_tools` and streams `agent_job_events` back (`backend/veyrs/models/agent.py`). `import_runs` is the record of every ingestion, with counts of new and rejected records (`backend/veyrs/models/integration.py` docstring).

```mermaid
erDiagram
    exec_agents {
        uuid id PK
        uuid created_by_id FK
        uuid organization_id FK
    }
    agent_tools {
        uuid id PK
        uuid agent_id FK
        uuid organization_id FK
    }
    agent_jobs {
        uuid id PK
        uuid agent_id FK
        uuid requested_agent_id FK
        uuid engagement_id FK
        uuid test_id FK
        uuid asset_id FK
        uuid requested_by_id FK
        uuid import_run_id FK
        uuid organization_id FK
    }
    agent_job_events {
        uuid id PK
        uuid job_id FK
        uuid organization_id FK
    }
    scanner_connectors {
        uuid id PK
        uuid engagement_id FK
        uuid last_run_id FK
        uuid organization_id FK
    }
    import_runs {
        uuid id PK
        uuid started_by_id FK
        uuid organization_id FK
        uuid engagement_id FK
        uuid test_id FK
    }
    exec_agents ||--o{ agent_tools : "agent_id"
    exec_agents |o--o{ agent_jobs : "agent_id"
    import_runs |o--o{ agent_jobs : "import_run_id"
    exec_agents |o--o{ agent_jobs : "requested_agent_id"
    agent_jobs ||--o{ agent_job_events : "job_id"
    import_runs |o--o{ scanner_connectors : "last_run_id"
```

Foreign keys to tables in other diagrams:

| Column | Parent | Parent diagram | On delete | Nullable |
|---|---|---|---|---|
| `import_runs.started_by_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `import_runs.engagement_id` | `engagements` | 4. Findings and remediation | SET NULL | yes |
| `import_runs.test_id` | `scan_tests` | 4. Findings and remediation | SET NULL | yes |
| `exec_agents.created_by_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `agent_jobs.asset_id` | `assets` | 2. Assets and CMDB | SET NULL | yes |
| `agent_jobs.engagement_id` | `engagements` | 4. Findings and remediation | SET NULL | yes |
| `agent_jobs.requested_by_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `agent_jobs.test_id` | `scan_tests` | 4. Findings and remediation | SET NULL | yes |
| `scanner_connectors.engagement_id` | `engagements` | 4. Findings and remediation | SET NULL | yes |

## 10. Platform, settings and audit

**Tables (11):** `audit_log`, `auth_events`, `ai_audit_log`, `background_jobs`, `job_runs`, `job_state`, `installation_settings`, `trusted_cas`, `web_certificates`, `web_tls_nodes`, `diagnostic_nodes`.

**Model file:** `backend/veyrs/models/audit.py`, `backend/veyrs/models/background_jobs.py`, `backend/veyrs/models/diagnostics.py`, `backend/veyrs/models/jobs.py`, `backend/veyrs/models/trust.py`, `backend/veyrs/models/web_tls.py`.

The audit trails and the installation-wide tables. `audit_log`, `auth_events` and `ai_audit_log` are append-only (a trigger from `schema_steps/step_auth.py` refuses `UPDATE`, `DELETE` and `TRUNCATE` except a retention delete under `SET LOCAL veyrs.audit_prune = 'on'` and a foreign-key cascade); `auth_events` and `ai_audit_log` have no foreign key at all, so their rows survive the user and organization they name. `background_jobs` holds the console's asynchronous writes (`backend/veyrs/models/background_jobs.py`). `job_runs`, `job_state`, `installation_settings`, `trusted_cas`, `web_certificates`, `web_tls_nodes` and `diagnostic_nodes` have no `organization_id`: they describe the installation, not a tenant.

```mermaid
erDiagram
    audit_log {
        uuid id PK
        uuid organization_id FK
        uuid actor_id FK
    }
    auth_events {
        uuid id PK
    }
    ai_audit_log {
        uuid id PK
    }
    background_jobs {
        uuid id PK
        uuid organization_id FK
    }
    job_runs {
        uuid id PK
    }
    job_state {
        string name PK
    }
    installation_settings {
        string key PK
    }
    trusted_cas {
        uuid id PK
        uuid added_by_id FK
    }
    web_certificates {
        uuid id PK
        uuid created_by_id FK
    }
    web_tls_nodes {
        string node PK
    }
    diagnostic_nodes {
        string node PK
    }
```

Foreign keys to tables in other diagrams:

| Column | Parent | Parent diagram | On delete | Nullable |
|---|---|---|---|---|
| `audit_log.actor_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `trusted_cas.added_by_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `web_certificates.created_by_id` | `users` | 1. Identity and tenancy | SET NULL | yes |

Columns named `*_id` with no foreign key: `audit_log.object_id` (string), `audit_log.correlation_id` (string), `auth_events.organization_id` (uuid), `auth_events.user_id` (uuid), `auth_events.correlation_id` (string), `ai_audit_log.organization_id` (uuid), `ai_audit_log.user_id` (uuid), `background_jobs.requested_by_id` (uuid).

## M1. Attack paths module

**Tables (6):** `ap_paths`, `ap_relationships`, `ap_settings`, `ap_snapshots`, `ap_zone_flows`, `ap_zones`.

**Model file:** `backend/veyrs/features/attack_paths/models.py`.

A per-tenant attack graph: zones, relationships between nodes, snapshots and the computed paths (`backend/veyrs/features/attack_paths/__init__.py`).

```mermaid
erDiagram
    ap_paths {
        uuid id PK
        uuid snapshot_id FK
        uuid organization_id FK
    }
    ap_relationships {
        uuid id PK
        uuid organization_id FK
    }
    ap_settings {
        uuid id PK
        uuid organization_id FK
    }
    ap_snapshots {
        uuid id PK
        uuid organization_id FK
    }
    ap_zone_flows {
        uuid id PK
        uuid src_zone_id FK
        uuid dst_zone_id FK
        uuid organization_id FK
    }
    ap_zones {
        uuid id PK
        uuid organization_id FK
    }
    ap_zones ||--o{ ap_zone_flows : "src_zone_id"
    ap_zones ||--o{ ap_zone_flows : "dst_zone_id"
    ap_snapshots ||--o{ ap_paths : "snapshot_id"
```

Columns named `*_id` with no foreign key: `ap_paths.target_asset_id` (uuid).

## M2. Business services module

**Tables (7):** `bizservice_components`, `bizservice_dependencies`, `bizservice_health`, `bizservice_kpi_samples`, `bizservice_kpis`, `bizservice_profiles`, `bizservice_settings`.

**Model file:** `backend/veyrs/features/bizservices/models.py`.

Business service intelligence built on the core `business_services` register: components (assets with roles), dependencies between services, KPIs and their samples, health history and per-tenant settings (`backend/veyrs/features/bizservices/models.py` docstring).

```mermaid
erDiagram
    bizservice_components {
        uuid id PK
        uuid service_id FK
        uuid asset_id FK
        uuid organization_id FK
    }
    bizservice_dependencies {
        uuid id PK
        uuid service_id FK
        uuid depends_on_id FK
        uuid organization_id FK
    }
    bizservice_health {
        uuid id PK
        uuid service_id FK
        uuid organization_id FK
    }
    bizservice_kpi_samples {
        uuid id PK
        uuid kpi_id FK
        uuid organization_id FK
    }
    bizservice_kpis {
        uuid id PK
        uuid service_id FK
        uuid organization_id FK
    }
    bizservice_profiles {
        uuid id PK
        uuid service_id FK
        uuid organization_id FK
    }
    bizservice_settings {
        uuid id PK
        uuid organization_id FK
    }
    bizservice_kpis ||--o{ bizservice_kpi_samples : "kpi_id"
```

Foreign keys to tables in other diagrams:

| Column | Parent | Parent diagram | On delete | Nullable |
|---|---|---|---|---|
| `bizservice_profiles.service_id` | `business_services` | 2. Assets and CMDB | CASCADE | no |
| `bizservice_components.service_id` | `business_services` | 2. Assets and CMDB | CASCADE | no |
| `bizservice_components.asset_id` | `assets` | 2. Assets and CMDB | CASCADE | no |
| `bizservice_dependencies.service_id` | `business_services` | 2. Assets and CMDB | CASCADE | no |
| `bizservice_dependencies.depends_on_id` | `business_services` | 2. Assets and CMDB | CASCADE | no |
| `bizservice_kpis.service_id` | `business_services` | 2. Assets and CMDB | CASCADE | no |
| `bizservice_health.service_id` | `business_services` | 2. Assets and CMDB | CASCADE | no |

## M3. Cases module

**Tables (9):** `case_events`, `case_evidence`, `case_links`, `case_notes`, `case_observables`, `case_reviews`, `case_settings`, `case_tasks`, `cases`.

**Model file:** `backend/veyrs/features/cases/models.py`.

Security case management: cases with tasks, notes, observables, evidence, links to other objects, reviews and an event history (`backend/veyrs/features/cases/__init__.py`).

```mermaid
erDiagram
    case_events {
        uuid id PK
        uuid case_id FK
        uuid organization_id FK
    }
    case_evidence {
        uuid id PK
        uuid case_id FK
        uuid organization_id FK
    }
    case_links {
        uuid id PK
        uuid case_id FK
        uuid organization_id FK
    }
    case_notes {
        uuid id PK
        uuid case_id FK
        uuid organization_id FK
    }
    case_observables {
        uuid id PK
        uuid case_id FK
        uuid organization_id FK
    }
    case_reviews {
        uuid id PK
        uuid case_id FK
        uuid organization_id FK
    }
    case_settings {
        uuid id PK
        uuid organization_id FK
    }
    case_tasks {
        uuid id PK
        uuid case_id FK
        uuid organization_id FK
    }
    cases {
        uuid id PK
        uuid organization_id FK
    }
    cases ||--o{ case_tasks : "case_id"
    cases ||--o{ case_notes : "case_id"
    cases ||--o{ case_observables : "case_id"
    cases ||--o{ case_evidence : "case_id"
    cases ||--o{ case_links : "case_id"
    cases ||--o{ case_events : "case_id"
    cases ||--o| case_reviews : "case_id"
```

Columns named `*_id` with no foreign key: `case_events.actor_id` (uuid), `case_evidence.uploaded_by_id` (uuid), `case_links.ref_id` (string), `case_notes.supersedes_id` (uuid), `case_notes.author_id` (uuid), `case_tasks.assignee_id` (uuid), `cases.owner_id` (uuid), `cases.assignee_id` (uuid), `cases.team_id` (uuid), `cases.source_id` (string), `cases.merged_into_id` (uuid).

## M4. Change management module

**Tables (4):** `change_approvals`, `change_events`, `change_policies`, `change_requests`.

**Model file:** `backend/veyrs/features/changes/models.py`.

Change requests with approvals, policies and an event history. Change windows are the shared `maintenance_windows` of the events module (diagram M15), not a table of this module (`backend/veyrs/features/changes/models.py` docstring).

```mermaid
erDiagram
    change_approvals {
        uuid id PK
        uuid change_id FK
        uuid organization_id FK
    }
    change_events {
        uuid id PK
        uuid change_id FK
        uuid organization_id FK
    }
    change_policies {
        uuid id PK
        uuid organization_id FK
    }
    change_requests {
        uuid id PK
        uuid organization_id FK
    }
    change_requests ||--o{ change_approvals : "change_id"
    change_requests ||--o{ change_events : "change_id"
```

Columns named `*_id` with no foreign key: `change_approvals.decided_by_id` (uuid), `change_requests.ticket_id` (uuid), `change_requests.window_id` (uuid), `change_requests.requested_by_id` (uuid).

## M5. Cloud security module

**Tables (3):** `cloud_analyses`, `cloud_clusters`, `cloud_posture_runs`.

**Model file:** `backend/veyrs/features/cloud/models.py`.

Read-only posture of clouds, Kubernetes clusters and Docker hosts: clusters, analyses and posture runs (`backend/veyrs/features/cloud/__init__.py`).

```mermaid
erDiagram
    cloud_analyses {
        uuid id PK
        uuid cluster_id FK
        uuid asset_id FK
        uuid organization_id FK
    }
    cloud_clusters {
        uuid id PK
        uuid asset_id FK
        uuid organization_id FK
    }
    cloud_posture_runs {
        uuid id PK
        uuid import_run_id FK
        uuid organization_id FK
    }
    cloud_clusters |o--o{ cloud_analyses : "cluster_id"
```

Foreign keys to tables in other diagrams:

| Column | Parent | Parent diagram | On delete | Nullable |
|---|---|---|---|---|
| `cloud_clusters.asset_id` | `assets` | 2. Assets and CMDB | SET NULL | yes |
| `cloud_posture_runs.import_run_id` | `import_runs` | 9. Agents, imports and scanning | SET NULL | yes |
| `cloud_analyses.asset_id` | `assets` | 2. Assets and CMDB | SET NULL | yes |

Columns named `*_id` with no foreign key: `cloud_clusters.last_analysis_id` (uuid).

## M6. Dashboards and scheduled reports module

**Tables (3):** `dashboard_layouts`, `report_schedules`, `report_snapshots`.

**Model file:** `backend/veyrs/features/dashboards/models.py`.

Customisable dashboard layouts, report schedules and the snapshots they produce (`backend/veyrs/features/dashboards/models.py`).

```mermaid
erDiagram
    dashboard_layouts {
        uuid id PK
        uuid owner_id FK
        uuid organization_id FK
    }
    report_schedules {
        uuid id PK
        uuid owner_id FK
        uuid organization_id FK
    }
    report_snapshots {
        uuid id PK
        uuid schedule_id FK
        uuid organization_id FK
    }
    report_schedules |o--o{ report_snapshots : "schedule_id"
```

Foreign keys to tables in other diagrams:

| Column | Parent | Parent diagram | On delete | Nullable |
|---|---|---|---|---|
| `dashboard_layouts.owner_id` | `users` | 1. Identity and tenancy | CASCADE | yes |
| `report_schedules.owner_id` | `users` | 1. Identity and tenancy | SET NULL | yes |

## M7. Detection module

**Tables (11):** `detection_alert_events`, `detection_alerts`, `detection_exceptions`, `detection_hits`, `detection_rule_events`, `detection_rule_runs`, `detection_rule_tests`, `detection_rule_versions`, `detection_rules`, `detection_settings`, `detection_suppressions`.

**Model file:** `backend/veyrs/features/detection/models.py`.

The detection engine: rules with immutable versions, tests, runs and events, hits, alerts with their events, suppressions, exceptions and per-tenant settings (`backend/veyrs/features/detection/__init__.py`).

```mermaid
erDiagram
    detection_alert_events {
        uuid id PK
        uuid alert_id FK
        uuid organization_id FK
    }
    detection_alerts {
        uuid id PK
        uuid organization_id FK
    }
    detection_exceptions {
        uuid id PK
        uuid rule_id FK
        uuid organization_id FK
    }
    detection_hits {
        uuid id PK
        uuid rule_id FK
        uuid organization_id FK
    }
    detection_rule_events {
        uuid id PK
        uuid rule_id FK
        uuid organization_id FK
    }
    detection_rule_runs {
        uuid id PK
        uuid rule_id FK
        uuid organization_id FK
    }
    detection_rule_tests {
        uuid id PK
        uuid rule_id FK
        uuid organization_id FK
    }
    detection_rule_versions {
        uuid id PK
        uuid rule_id FK
        uuid organization_id FK
    }
    detection_rules {
        uuid id PK
        uuid organization_id FK
    }
    detection_settings {
        uuid id PK
        uuid organization_id FK
    }
    detection_suppressions {
        uuid id PK
        uuid rule_id FK
        uuid organization_id FK
    }
    detection_rules ||--o{ detection_rule_versions : "rule_id"
    detection_rules ||--o{ detection_rule_events : "rule_id"
    detection_rules |o--o{ detection_rule_tests : "rule_id"
    detection_rules ||--o{ detection_rule_runs : "rule_id"
    detection_rules ||--o{ detection_hits : "rule_id"
    detection_alerts ||--o{ detection_alert_events : "alert_id"
    detection_rules |o--o{ detection_suppressions : "rule_id"
    detection_rules |o--o{ detection_exceptions : "rule_id"
```

Columns named `*_id` with no foreign key: `detection_alert_events.actor_id` (uuid), `detection_alerts.source_id` (string), `detection_alerts.rule_id` (uuid), `detection_alerts.assignee_id` (uuid), `detection_alerts.case_id` (uuid), `detection_hits.alert_id` (uuid), `detection_rule_events.actor_id` (uuid), `detection_rule_versions.created_by_id` (uuid), `detection_rules.author_id` (uuid), `detection_rules.approved_by_id` (uuid).

## M8. EASM module

**Tables (8):** `easm_certificates`, `easm_changes`, `easm_hosts`, `easm_observations`, `easm_runs`, `easm_scopes`, `easm_services`, `easm_settings`.

**Model file:** `backend/veyrs/features/easm/models.py`.

External attack surface management: authorised scopes, discovery runs, and the hosts, services, certificates, observations and changes they find (`backend/veyrs/features/easm/__init__.py`).

```mermaid
erDiagram
    easm_certificates {
        uuid id PK
        uuid organization_id FK
    }
    easm_changes {
        uuid id PK
        uuid run_id FK
        uuid host_id FK
        uuid organization_id FK
    }
    easm_hosts {
        uuid id PK
        uuid scope_id FK
        uuid asset_id FK
        uuid organization_id FK
    }
    easm_observations {
        uuid id PK
        uuid run_id FK
        uuid host_id FK
        uuid organization_id FK
    }
    easm_runs {
        uuid id PK
        uuid scope_id FK
        uuid job_id FK
        uuid organization_id FK
    }
    easm_scopes {
        uuid id PK
        uuid agent_id FK
        uuid organization_id FK
    }
    easm_services {
        uuid id PK
        uuid host_id FK
        uuid organization_id FK
    }
    easm_settings {
        uuid id PK
        uuid organization_id FK
    }
    easm_scopes ||--o{ easm_runs : "scope_id"
    easm_scopes |o--o{ easm_hosts : "scope_id"
    easm_hosts |o--o{ easm_services : "host_id"
    easm_runs |o--o{ easm_observations : "run_id"
    easm_hosts ||--o{ easm_observations : "host_id"
    easm_runs |o--o{ easm_changes : "run_id"
    easm_hosts |o--o{ easm_changes : "host_id"
```

Foreign keys to tables in other diagrams:

| Column | Parent | Parent diagram | On delete | Nullable |
|---|---|---|---|---|
| `easm_scopes.agent_id` | `exec_agents` | 9. Agents, imports and scanning | SET NULL | yes |
| `easm_runs.job_id` | `agent_jobs` | 9. Agents, imports and scanning | SET NULL | yes |
| `easm_hosts.asset_id` | `assets` | 2. Assets and CMDB | SET NULL | yes |

Columns named `*_id` with no foreign key: `easm_changes.alert_id` (string).

## M9. GRC module

**Tables (8):** `grc_assessment_scopes`, `grc_assessment_snapshots`, `grc_audit_packages`, `grc_control_results`, `grc_exceptions`, `grc_policies`, `grc_policy_versions`, `grc_treatment_plans`.

**Model file:** `backend/veyrs/features/grc/models.py`.

Governance, risk and compliance on top of the core compliance tables (diagram 6): policies and their versions, assessment scopes, snapshots and per-control results, exceptions, treatment plans and audit packages (`backend/veyrs/features/grc/models.py` docstring).

```mermaid
erDiagram
    grc_assessment_scopes {
        uuid id PK
        uuid assessment_id FK
        uuid organization_id FK
    }
    grc_assessment_snapshots {
        uuid id PK
        uuid assessment_id FK
        uuid organization_id FK
    }
    grc_audit_packages {
        uuid id PK
        uuid framework_id FK
        uuid assessment_id FK
        uuid organization_id FK
    }
    grc_control_results {
        uuid id PK
        uuid assessment_id FK
        uuid control_id FK
        uuid assessor_id FK
        uuid organization_id FK
    }
    grc_exceptions {
        uuid id PK
        uuid control_id FK
        uuid risk_acceptance_id FK
        uuid risk_id FK
        uuid organization_id FK
    }
    grc_policies {
        uuid id PK
        uuid owner_id FK
        uuid organization_id FK
    }
    grc_policy_versions {
        uuid id PK
        uuid policy_id FK
        uuid approved_by_id FK
        uuid organization_id FK
    }
    grc_treatment_plans {
        uuid id PK
        uuid risk_id FK
        uuid owner_id FK
        uuid organization_id FK
    }
    grc_policies ||--o{ grc_policy_versions : "policy_id"
```

Foreign keys to tables in other diagrams:

| Column | Parent | Parent diagram | On delete | Nullable |
|---|---|---|---|---|
| `grc_policies.owner_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `grc_assessment_scopes.assessment_id` | `compliance_assessments` | 6. Compliance and GRC | CASCADE | no |
| `grc_control_results.assessment_id` | `compliance_assessments` | 6. Compliance and GRC | CASCADE | no |
| `grc_control_results.control_id` | `compliance_controls` | 6. Compliance and GRC | CASCADE | no |
| `grc_control_results.assessor_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `grc_assessment_snapshots.assessment_id` | `compliance_assessments` | 6. Compliance and GRC | CASCADE | no |
| `grc_treatment_plans.risk_id` | `risk_register` | 4. Findings and remediation | CASCADE | no |
| `grc_treatment_plans.owner_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `grc_exceptions.control_id` | `compliance_controls` | 6. Compliance and GRC | CASCADE | no |
| `grc_exceptions.risk_acceptance_id` | `risk_acceptances` | 4. Findings and remediation | SET NULL | yes |
| `grc_exceptions.risk_id` | `risk_register` | 4. Findings and remediation | SET NULL | yes |
| `grc_audit_packages.framework_id` | `compliance_frameworks` | 6. Compliance and GRC | CASCADE | no |
| `grc_audit_packages.assessment_id` | `compliance_assessments` | 6. Compliance and GRC | SET NULL | yes |
| `grc_policy_versions.approved_by_id` | `users` | 1. Identity and tenancy | SET NULL | yes |

## M10. Identity exposure module

**Tables (5):** `identity_detections`, `identity_directories`, `identity_memberships`, `identity_policies`, `identity_principals`.

**Model file:** `backend/veyrs/features/identity/models.py`.

Read-only directory posture: directories, principals, memberships, policies and detections. The only secret in the module is the directory's own read-only credential, sealed in `identity_directories.secret_enc` (`backend/veyrs/features/identity/models.py` docstring).

```mermaid
erDiagram
    identity_detections {
        uuid id PK
        uuid directory_id FK
        uuid principal_id FK
        uuid organization_id FK
    }
    identity_directories {
        uuid id PK
        uuid organization_id FK
    }
    identity_memberships {
        uuid id PK
        uuid directory_id FK
        uuid group_id FK
        uuid member_id FK
        uuid organization_id FK
    }
    identity_policies {
        uuid id PK
        uuid directory_id FK
        uuid organization_id FK
    }
    identity_principals {
        uuid id PK
        uuid directory_id FK
        uuid organization_id FK
    }
    identity_directories ||--o{ identity_principals : "directory_id"
    identity_directories ||--o{ identity_policies : "directory_id"
    identity_directories ||--o{ identity_memberships : "directory_id"
    identity_principals ||--o{ identity_memberships : "group_id"
    identity_principals ||--o{ identity_memberships : "member_id"
    identity_directories ||--o{ identity_detections : "directory_id"
    identity_principals |o--o{ identity_detections : "principal_id"
```

Columns named `*_id` with no foreign key: `identity_principals.external_id` (string).

## M11. Intel Plus module

**Tables (3):** `intel_advisories`, `intel_cve_history`, `intel_exploit_refs`.

**Model file:** `backend/veyrs/features/intel_plus/models.py`.

Installation-wide intelligence collected by the module's sources: advisories, exploit references and CVE history. No `organization_id` (listed in the module's `global_tables`), and only references are stored, no exploit code (`backend/veyrs/features/intel_plus/models.py` docstring). None of the three tables has a foreign key.

```mermaid
erDiagram
    intel_advisories {
        uuid id PK
    }
    intel_cve_history {
        uuid id PK
    }
    intel_exploit_refs {
        uuid id PK
    }
```

Columns named `*_id` with no foreign key: `intel_advisories.advisory_id` (string), `intel_cve_history.cve_id` (string), `intel_exploit_refs.ref_id` (string), `intel_exploit_refs.cve_id` (string).

## M12. Remediation Plus module

**Tables (3):** `remediation_guidance`, `remediation_script_events`, `remediation_scripts`.

**Model file:** `backend/veyrs/features/remediation_plus/models.py`.

Curated remediation guidance per tenant and generated remediation scripts with their event history (`backend/veyrs/features/remediation_plus/models.py` docstring).

```mermaid
erDiagram
    remediation_guidance {
        uuid id PK
        uuid organization_id FK
    }
    remediation_script_events {
        uuid id PK
        uuid script_id FK
        uuid organization_id FK
    }
    remediation_scripts {
        uuid id PK
        uuid organization_id FK
    }
    remediation_scripts ||--o{ remediation_script_events : "script_id"
```

Columns named `*_id` with no foreign key: `remediation_guidance.cve_id` (string), `remediation_script_events.actor_id` (uuid), `remediation_scripts.cve_id` (string), `remediation_scripts.finding_id` (uuid), `remediation_scripts.asset_id` (uuid), `remediation_scripts.author_id` (uuid), `remediation_scripts.last_editor_id` (uuid), `remediation_scripts.approver_id` (uuid).

## M13. SBOM module

**Tables (8):** `sbom_components`, `sbom_dependencies`, `sbom_osv_advisories`, `sbom_osv_packages`, `sbom_settings`, `sbom_subjects`, `sbom_versions`, `sbom_vulnerabilities`.

**Model file:** `backend/veyrs/features/sbom/models.py`.

Software bills of materials. Subjects, their imported versions, components, dependency edges, vulnerability matches and settings are tenant tables; `sbom_osv_advisories` and `sbom_osv_packages` are the global local OSV store (`backend/veyrs/features/sbom/models.py` docstring).

```mermaid
erDiagram
    sbom_components {
        uuid id PK
        uuid version_id FK
        uuid organization_id FK
    }
    sbom_dependencies {
        uuid id PK
        uuid version_id FK
        uuid organization_id FK
    }
    sbom_osv_advisories {
        string id PK
    }
    sbom_osv_packages {
        uuid id PK
        string advisory_id FK
    }
    sbom_settings {
        uuid id PK
        uuid organization_id FK
    }
    sbom_subjects {
        uuid id PK
        uuid asset_id FK
        uuid business_service_id FK
        uuid organization_id FK
    }
    sbom_versions {
        uuid id PK
        uuid subject_id FK
        uuid organization_id FK
    }
    sbom_vulnerabilities {
        uuid id PK
        uuid version_id FK
        uuid component_id FK
        uuid organization_id FK
    }
    sbom_subjects ||--o{ sbom_versions : "subject_id"
    sbom_osv_advisories ||--o{ sbom_osv_packages : "advisory_id"
    sbom_versions ||--o{ sbom_components : "version_id"
    sbom_versions ||--o{ sbom_dependencies : "version_id"
    sbom_versions ||--o{ sbom_vulnerabilities : "version_id"
    sbom_components ||--o{ sbom_vulnerabilities : "component_id"
```

Foreign keys to tables in other diagrams:

| Column | Parent | Parent diagram | On delete | Nullable |
|---|---|---|---|---|
| `sbom_subjects.asset_id` | `assets` | 2. Assets and CMDB | SET NULL | yes |
| `sbom_subjects.business_service_id` | `business_services` | 2. Assets and CMDB | SET NULL | yes |

Columns named `*_id` with no foreign key: `sbom_subjects.latest_version_id` (uuid), `sbom_vulnerabilities.advisory_id` (string).

## M14. Secrets exposure module

**Tables (5):** `exposed_secrets`, `secret_exposure_state`, `secret_repositories`, `secret_scan_jobs`, `secret_sightings`.

**Model file:** `backend/veyrs/features/secrets_exposure/models.py`.

Leaked credentials found in code, archives and scanner reports: exposed secrets (type, HMAC fingerprint, short preview and length, never the plaintext), sightings, repositories, scan jobs and per-tenant state (`backend/veyrs/features/secrets_exposure/models.py` docstring).

```mermaid
erDiagram
    exposed_secrets {
        uuid id PK
        uuid organization_id FK
    }
    secret_exposure_state {
        uuid id PK
        uuid organization_id FK
    }
    secret_repositories {
        uuid id PK
        uuid asset_id FK
        uuid organization_id FK
    }
    secret_scan_jobs {
        uuid id PK
        uuid repository_id FK
        uuid organization_id FK
    }
    secret_sightings {
        uuid id PK
        uuid secret_id FK
        uuid asset_id FK
        uuid finding_id FK
        uuid repository_id FK
        uuid scan_job_id FK
        uuid organization_id FK
    }
    secret_repositories |o--o{ secret_scan_jobs : "repository_id"
    exposed_secrets ||--o{ secret_sightings : "secret_id"
    secret_repositories |o--o{ secret_sightings : "repository_id"
    secret_scan_jobs |o--o{ secret_sightings : "scan_job_id"
```

Foreign keys to tables in other diagrams:

| Column | Parent | Parent diagram | On delete | Nullable |
|---|---|---|---|---|
| `secret_repositories.asset_id` | `assets` | 2. Assets and CMDB | SET NULL | yes |
| `secret_sightings.asset_id` | `assets` | 2. Assets and CMDB | SET NULL | yes |
| `secret_sightings.finding_id` | `findings` | 4. Findings and remediation | SET NULL | yes |

Columns named `*_id` with no foreign key: `secret_sightings.rule_id` (string).

## M15. Security events module

**Tables (8):** `entity_risk`, `event_settings`, `event_source_stats`, `event_sources`, `maintenance_windows`, `risk_observations`, `security_events`, `trusted_networks`.

**Model file:** `backend/veyrs/features/events/models.py`.

The event platform the SOC modules build on. `security_events` is not on `Base.metadata`: it is a Core `Table` on a private `MetaData`, created by the module's schema steps as `PARTITION BY RANGE (ts)` with one partition per day (`backend/veyrs/features/events/models.py` docstring); its primary key is `(id, ts)`. The daily partitions (`security_events_pYYYYMMDD`, 29 in the 2026-12-19 production snapshot) are not drawn. The other tables are ordinary tenant tables: event sources and their statistics, trusted networks, maintenance windows (shared with the change-management module), settings, risk observations and the decaying entity risk.

```mermaid
erDiagram
    entity_risk {
        uuid id PK
        uuid organization_id FK
    }
    event_settings {
        uuid id PK
        uuid organization_id FK
    }
    event_source_stats {
        uuid id PK
        uuid source_id FK
        uuid organization_id FK
    }
    event_sources {
        uuid id PK
        uuid organization_id FK
    }
    maintenance_windows {
        uuid id PK
        uuid organization_id FK
    }
    risk_observations {
        uuid id PK
        uuid organization_id FK
    }
    security_events {
        uuid id PK
        timestamptz ts PK
        uuid organization_id FK
    }
    trusted_networks {
        uuid id PK
        uuid organization_id FK
    }
    event_sources ||--o{ event_source_stats : "source_id"
```

Columns named `*_id` with no foreign key: `risk_observations.source_id` (string), `security_events.source_id` (uuid), `security_events.asset_id` (uuid), `security_events.rule_id` (string).

## M16. Sentinel module

**Tables (13):** `sentinel_action_results`, `sentinel_actions`, `sentinel_baselines`, `sentinel_coordination`, `sentinel_devices`, `sentinel_evidence`, `sentinel_incident_events`, `sentinel_incidents`, `sentinel_metric_queries`, `sentinel_peers`, `sentinel_policies`, `sentinel_responder_status`, `sentinel_settings`.

**Model file:** `backend/veyrs/features/sentinel/models.py`.

WAF correlation, scoring and a separated responder. Every table is a tenant table except `sentinel_responder_status`, the heartbeat of the one responder process of the installation (`backend/veyrs/features/sentinel/models.py` docstring).

```mermaid
erDiagram
    sentinel_action_results {
        uuid id PK
        uuid action_id FK
        uuid organization_id FK
    }
    sentinel_actions {
        uuid id PK
        uuid incident_id FK
        uuid organization_id FK
    }
    sentinel_baselines {
        uuid id PK
        uuid organization_id FK
    }
    sentinel_coordination {
        uuid id PK
        uuid organization_id FK
    }
    sentinel_devices {
        uuid id PK
        uuid asset_id FK
        uuid organization_id FK
    }
    sentinel_evidence {
        uuid id PK
        uuid incident_id FK
        uuid organization_id FK
    }
    sentinel_incident_events {
        uuid id PK
        uuid incident_id FK
        uuid organization_id FK
    }
    sentinel_incidents {
        uuid id PK
        uuid device_id FK
        uuid organization_id FK
    }
    sentinel_metric_queries {
        uuid id PK
        uuid asset_id FK
        uuid organization_id FK
    }
    sentinel_peers {
        uuid id PK
        uuid organization_id FK
    }
    sentinel_policies {
        uuid id PK
        uuid organization_id FK
    }
    sentinel_responder_status {
        string node PK
    }
    sentinel_settings {
        uuid id PK
        uuid organization_id FK
    }
    sentinel_devices |o--o{ sentinel_incidents : "device_id"
    sentinel_incidents ||--o{ sentinel_incident_events : "incident_id"
    sentinel_incidents ||--o{ sentinel_evidence : "incident_id"
    sentinel_incidents |o--o{ sentinel_actions : "incident_id"
    sentinel_actions ||--o{ sentinel_action_results : "action_id"
```

Foreign keys to tables in other diagrams:

| Column | Parent | Parent diagram | On delete | Nullable |
|---|---|---|---|---|
| `sentinel_devices.asset_id` | `assets` | 2. Assets and CMDB | SET NULL | yes |
| `sentinel_metric_queries.asset_id` | `assets` | 2. Assets and CMDB | CASCADE | no |

Columns named `*_id` with no foreign key: `sentinel_actions.correlation_id` (string), `sentinel_actions.device_id` (uuid), `sentinel_actions.source_id` (string), `sentinel_evidence.asset_id` (uuid).

## M17. SOAR module

**Tables (10):** `soar_approvals`, `soar_compensations`, `soar_evidence`, `soar_playbook_versions`, `soar_playbooks`, `soar_runs`, `soar_settings`, `soar_step_runs`, `soar_webhook_deliveries`, `soar_webhooks`.

**Model file:** `backend/veyrs/features/soar/models.py`.

Orchestration with versioned playbooks: playbooks and their immutable published versions, runs and step runs, approvals, compensations, evidence, inbound webhooks with their deliveries, and settings (`backend/veyrs/features/soar/models.py` docstring).

```mermaid
erDiagram
    soar_approvals {
        uuid id PK
        uuid run_id FK
        uuid organization_id FK
    }
    soar_compensations {
        uuid id PK
        uuid run_id FK
        uuid organization_id FK
    }
    soar_evidence {
        uuid id PK
        uuid run_id FK
        uuid organization_id FK
    }
    soar_playbook_versions {
        uuid id PK
        uuid playbook_id FK
        uuid organization_id FK
    }
    soar_playbooks {
        uuid id PK
        uuid organization_id FK
    }
    soar_runs {
        uuid id PK
        uuid playbook_id FK
        uuid version_id FK
        uuid organization_id FK
    }
    soar_settings {
        uuid id PK
        uuid organization_id FK
    }
    soar_step_runs {
        uuid id PK
        uuid run_id FK
        uuid organization_id FK
    }
    soar_webhook_deliveries {
        uuid id PK
        uuid webhook_id FK
        uuid organization_id FK
    }
    soar_webhooks {
        uuid id PK
        uuid organization_id FK
    }
    soar_playbooks ||--o{ soar_playbook_versions : "playbook_id"
    soar_webhooks ||--o{ soar_webhook_deliveries : "webhook_id"
    soar_playbooks ||--o{ soar_runs : "playbook_id"
    soar_playbook_versions ||--o{ soar_runs : "version_id"
    soar_runs ||--o{ soar_step_runs : "run_id"
    soar_runs ||--o{ soar_approvals : "run_id"
    soar_runs ||--o{ soar_compensations : "run_id"
    soar_runs ||--o{ soar_evidence : "run_id"
```

Columns named `*_id` with no foreign key: `soar_approvals.playbook_id` (uuid), `soar_approvals.step_id` (string), `soar_approvals.decided_by_id` (uuid), `soar_compensations.step_id` (string), `soar_compensations.target_id` (string), `soar_evidence.step_id` (string), `soar_evidence.case_id` (string), `soar_playbooks.current_version_id` (uuid), `soar_runs.initiated_by_id` (uuid), `soar_step_runs.step_id` (string).

## M18. Threat hunting module

**Tables (7):** `hunt_evidence`, `hunt_notes`, `hunt_queries`, `hunt_saved_queries`, `hunt_templates`, `hunt_timeline`, `hunts`.

**Model file:** `backend/veyrs/features/hunting/models.py`.

The threat-hunting workspace: hunts with queries, saved queries, templates, notes, evidence and a timeline (`backend/veyrs/features/hunting/__init__.py`).

```mermaid
erDiagram
    hunt_evidence {
        uuid id PK
        uuid hunt_id FK
        uuid organization_id FK
    }
    hunt_notes {
        uuid id PK
        uuid hunt_id FK
        uuid organization_id FK
    }
    hunt_queries {
        uuid id PK
        uuid hunt_id FK
        uuid saved_query_id FK
        uuid organization_id FK
    }
    hunt_saved_queries {
        uuid id PK
        uuid owner_user_id FK
        uuid organization_id FK
    }
    hunt_templates {
        uuid id PK
        uuid organization_id FK
    }
    hunt_timeline {
        uuid id PK
        uuid hunt_id FK
        uuid organization_id FK
    }
    hunts {
        uuid id PK
        uuid owner_user_id FK
        uuid organization_id FK
    }
    hunts ||--o{ hunt_queries : "hunt_id"
    hunt_saved_queries |o--o{ hunt_queries : "saved_query_id"
    hunts ||--o{ hunt_notes : "hunt_id"
    hunts ||--o{ hunt_evidence : "hunt_id"
    hunts ||--o{ hunt_timeline : "hunt_id"
```

Foreign keys to tables in other diagrams:

| Column | Parent | Parent diagram | On delete | Nullable |
|---|---|---|---|---|
| `hunts.owner_user_id` | `users` | 1. Identity and tenancy | SET NULL | yes |
| `hunt_saved_queries.owner_user_id` | `users` | 1. Identity and tenancy | SET NULL | yes |

Columns named `*_id` with no foreign key: `hunt_timeline.ref_id` (string), `hunts.template_id` (string), `hunts.case_id` (string).

## M19. Threat intelligence platform module

**Tables (7):** `tip_feed_runs`, `tip_feeds`, `tip_indicators`, `tip_objects`, `tip_relationships`, `tip_settings`, `tip_sightings`.

**Model file:** `backend/veyrs/features/tip/models.py`.

A STIX 2.1-aligned store of indicators and objects with their relationships and sightings, plus feeds and feed runs. Relationships point at STIX ids, not at row ids, so `tip_relationships` has no foreign key to `tip_objects` or `tip_indicators` (`backend/veyrs/features/tip/models.py` docstring).

```mermaid
erDiagram
    tip_feed_runs {
        uuid id PK
        uuid feed_id FK
        uuid organization_id FK
    }
    tip_feeds {
        uuid id PK
        uuid organization_id FK
    }
    tip_indicators {
        uuid id PK
        uuid feed_id FK
        uuid organization_id FK
    }
    tip_objects {
        uuid id PK
        uuid article_id FK
        uuid feed_id FK
        uuid organization_id FK
    }
    tip_relationships {
        uuid id PK
        uuid feed_id FK
        uuid organization_id FK
    }
    tip_settings {
        uuid id PK
        uuid organization_id FK
    }
    tip_sightings {
        uuid id PK
        uuid indicator_id FK
        uuid organization_id FK
    }
    tip_feeds ||--o{ tip_feed_runs : "feed_id"
    tip_feeds |o--o{ tip_indicators : "feed_id"
    tip_feeds |o--o{ tip_objects : "feed_id"
    tip_feeds |o--o{ tip_relationships : "feed_id"
    tip_indicators ||--o{ tip_sightings : "indicator_id"
```

Foreign keys to tables in other diagrams:

| Column | Parent | Parent diagram | On delete | Nullable |
|---|---|---|---|---|
| `tip_objects.article_id` | `threat_articles` | 8. Knowledge and AI | SET NULL | yes |

Columns named `*_id` with no foreign key: `tip_indicators.stix_id` (string), `tip_objects.stix_id` (string), `tip_relationships.stix_id` (string), `tip_sightings.stix_id` (string), `tip_sightings.alert_id` (string).

## M20. UEBA module

**Tables (6):** `ueba_anomalies`, `ueba_baselines`, `ueba_entities`, `ueba_hourly`, `ueba_state`, `ueba_suppressions`.

**Model file:** `backend/veyrs/features/ueba/models.py`.

User and entity behaviour analytics: entities derived from the event store, hourly features, baselines, anomalies, suppressions and job state (`backend/veyrs/features/ueba/__init__.py`).

```mermaid
erDiagram
    ueba_anomalies {
        uuid id PK
        uuid entity_id FK
        uuid organization_id FK
    }
    ueba_baselines {
        uuid id PK
        uuid entity_id FK
        uuid organization_id FK
    }
    ueba_entities {
        uuid id PK
        uuid organization_id FK
    }
    ueba_hourly {
        uuid id PK
        uuid entity_id FK
        uuid organization_id FK
    }
    ueba_state {
        uuid id PK
        uuid organization_id FK
    }
    ueba_suppressions {
        uuid id PK
        uuid organization_id FK
    }
    ueba_entities ||--o{ ueba_hourly : "entity_id"
    ueba_entities ||--o{ ueba_baselines : "entity_id"
    ueba_entities ||--o{ ueba_anomalies : "entity_id"
```

Columns named `*_id` with no foreign key: `ueba_anomalies.rba_observation_id` (string), `ueba_anomalies.alert_id` (string).

## M21. XDR module

**Tables (4):** `xdr_chains`, `xdr_connectors`, `xdr_detections`, `xdr_signals`.

**Model file:** `backend/veyrs/features/xdr/models.py`.

Cross-domain detection on top of the events platform: vendor pull connectors, the signals kept from the event stream, detections and correlation chains (`backend/veyrs/features/xdr/models.py` docstring). None of the four tables has a foreign key except to `organizations`.

```mermaid
erDiagram
    xdr_chains {
        uuid id PK
        uuid organization_id FK
    }
    xdr_connectors {
        uuid id PK
        uuid organization_id FK
    }
    xdr_detections {
        uuid id PK
        uuid organization_id FK
    }
    xdr_signals {
        uuid id PK
        uuid organization_id FK
    }
```

Columns named `*_id` with no foreign key: `xdr_chains.alert_id` (string), `xdr_detections.alert_id` (string), `xdr_signals.event_id` (uuid).

## References that are not foreign keys

The lists after each diagram name every `*_id` column without a foreign key. The ones below matter most in the core, because the model code says what they point at; the database does not check them and does not cascade deletes through them, so the application owns their integrity.

| Column | Points at | Note |
|---|---|---|
| `findings.import_run_id`, `test_findings.last_import_run_id` | `import_runs.id` | plain `UUID` (`backend/veyrs/models/vulnerability.py:298`, `backend/veyrs/models/engagement.py:237`); the value stays if the run row is deleted |
| `risk_score_history.risk_profile_id` | `risk_profiles.id` | plain `UUID` (`backend/veyrs/models/vulnerability.py:379`); the live reference is `findings.risk_profile_id` (`SET NULL`) |
| `sla_events.sla_policy_id` | `sla_policies.id` | plain `UUID` (`backend/veyrs/models/sla.py:101`); the live reference is `findings.sla_policy_id` (`SET NULL`) |
| `workflow_runs.finding_id`, `workflow_runs.ticket_id`, `notifications.finding_id`, `notifications.ticket_id` | `findings.id`, `tickets.id` | plain `UUID`; "what the run was about, so a run is traceable back into the graph" (`backend/veyrs/models/workflow.py:86-88`) |
| `risk_register_links.object_type` + `object_id` | asset, finding, vulnerability or control (`RISK_LINK_TYPES`, `backend/veyrs/models/risk_register.py:96`) | polymorphic; `object_id` is a `UUID` |
| `control_risk_links.object_type` + `object_id` | the object a control is linked to (asset, finding and others, per the column comment in `backend/veyrs/models/compliance.py:340`) | polymorphic; `object_id` is `VARCHAR(80)` |
| `external_links.object_type` + `object_id` (+ `cve_id`) | finding, ticket or knowledge article (`object_type = "knowledge"` is the Confluence mirror of `services/docs.py`) | polymorphic; `finding_id`, `asset_id` and `vulnerability_id` are real `SET NULL` foreign keys, `cve_id` is text with none |
| `audit_log.object_type` + `object_id` | any audited object | `VARCHAR(80)` identifier |
| `auth_events.user_id`, `auth_events.organization_id`, `ai_audit_log.user_id`, `ai_audit_log.organization_id` | `users.id`, `organizations.id` | plain `UUID`; these rows are not removed when the user or organization is |
| `refresh_tokens.family_id` | a token family (no table) | groups rotated tokens so that reuse of a rotated token revokes the whole family (`backend/veyrs/models/tenancy.py:342`) |

## Cascade behaviour in one paragraph

Because no foreign key is `RESTRICT`, deleting a parent never fails: 344 relations delete the children and 127 detach them (`SET NULL`). The chain that matters most is `organizations`: 208 tables, every module table with a tenant included, are deleted with their organization through `organization_id ... ON DELETE CASCADE`, while `auth_events` and `ai_audit_log` keep their rows. The full reasoning, and what is and is not deleted when an organization or a finding is removed, is in [lifecycle.md](lifecycle.md).


## Coverage: every table and its diagram

Generated from `site/devref/data/schema.json` (the 237 tables that are not daily `security_events` partitions) and the `__tablename__` declarations of the model files. Each table appears in exactly one diagram.

| Table | Diagram | Model file |
|---|---|---|
| `agent_job_events` | 9. Agents, imports and scanning | `backend/veyrs/models/agent.py` |
| `agent_jobs` | 9. Agents, imports and scanning | `backend/veyrs/models/agent.py` |
| `agent_tools` | 9. Agents, imports and scanning | `backend/veyrs/models/agent.py` |
| `ai_audit_log` | 10. Platform, settings and audit | `backend/veyrs/models/audit.py` |
| `ai_conversations` | 8. Knowledge and AI | `backend/veyrs/models/ai.py` |
| `ai_messages` | 8. Knowledge and AI | `backend/veyrs/models/ai.py` |
| `ai_policies` | 8. Knowledge and AI | `backend/veyrs/models/ai.py` |
| `ai_providers` | 8. Knowledge and AI | `backend/veyrs/models/ai.py` |
| `ap_paths` | M1. Attack paths module | `backend/veyrs/features/attack_paths/models.py` |
| `ap_relationships` | M1. Attack paths module | `backend/veyrs/features/attack_paths/models.py` |
| `ap_settings` | M1. Attack paths module | `backend/veyrs/features/attack_paths/models.py` |
| `ap_snapshots` | M1. Attack paths module | `backend/veyrs/features/attack_paths/models.py` |
| `ap_zone_flows` | M1. Attack paths module | `backend/veyrs/features/attack_paths/models.py` |
| `ap_zones` | M1. Attack paths module | `backend/veyrs/features/attack_paths/models.py` |
| `api_keys` | 1. Identity and tenancy | `backend/veyrs/models/tenancy.py` |
| `assessment_gaps` | 6. Compliance and GRC | `backend/veyrs/models/compliance.py` |
| `asset_groups` | 2. Assets and CMDB | `backend/veyrs/models/assets.py` |
| `asset_products` | 2. Assets and CMDB | `backend/veyrs/models/assets.py` |
| `asset_source_records` | 2. Assets and CMDB | `backend/veyrs/models/cmdb.py` |
| `asset_source_runs` | 2. Assets and CMDB | `backend/veyrs/models/cmdb.py` |
| `asset_sources` | 2. Assets and CMDB | `backend/veyrs/models/cmdb.py` |
| `assets` | 2. Assets and CMDB | `backend/veyrs/models/assets.py` |
| `assignment_rules` | 4. Findings and remediation | `backend/veyrs/models/vulnerability.py` |
| `audit_log` | 10. Platform, settings and audit | `backend/veyrs/models/audit.py` |
| `auth_events` | 10. Platform, settings and audit | `backend/veyrs/models/audit.py` |
| `background_jobs` | 10. Platform, settings and audit | `backend/veyrs/models/background_jobs.py` |
| `bizservice_components` | M2. Business services module | `backend/veyrs/features/bizservices/models.py` |
| `bizservice_dependencies` | M2. Business services module | `backend/veyrs/features/bizservices/models.py` |
| `bizservice_health` | M2. Business services module | `backend/veyrs/features/bizservices/models.py` |
| `bizservice_kpi_samples` | M2. Business services module | `backend/veyrs/features/bizservices/models.py` |
| `bizservice_kpis` | M2. Business services module | `backend/veyrs/features/bizservices/models.py` |
| `bizservice_profiles` | M2. Business services module | `backend/veyrs/features/bizservices/models.py` |
| `bizservice_settings` | M2. Business services module | `backend/veyrs/features/bizservices/models.py` |
| `business_services` | 2. Assets and CMDB | `backend/veyrs/models/assets.py` |
| `case_events` | M3. Cases module | `backend/veyrs/features/cases/models.py` |
| `case_evidence` | M3. Cases module | `backend/veyrs/features/cases/models.py` |
| `case_links` | M3. Cases module | `backend/veyrs/features/cases/models.py` |
| `case_notes` | M3. Cases module | `backend/veyrs/features/cases/models.py` |
| `case_observables` | M3. Cases module | `backend/veyrs/features/cases/models.py` |
| `case_reviews` | M3. Cases module | `backend/veyrs/features/cases/models.py` |
| `case_settings` | M3. Cases module | `backend/veyrs/features/cases/models.py` |
| `case_tasks` | M3. Cases module | `backend/veyrs/features/cases/models.py` |
| `cases` | M3. Cases module | `backend/veyrs/features/cases/models.py` |
| `change_approvals` | M4. Change management module | `backend/veyrs/features/changes/models.py` |
| `change_events` | M4. Change management module | `backend/veyrs/features/changes/models.py` |
| `change_policies` | M4. Change management module | `backend/veyrs/features/changes/models.py` |
| `change_requests` | M4. Change management module | `backend/veyrs/features/changes/models.py` |
| `cloud_analyses` | M5. Cloud security module | `backend/veyrs/features/cloud/models.py` |
| `cloud_clusters` | M5. Cloud security module | `backend/veyrs/features/cloud/models.py` |
| `cloud_posture_runs` | M5. Cloud security module | `backend/veyrs/features/cloud/models.py` |
| `code_ownership_rules` | 4. Findings and remediation | `backend/veyrs/models/appsec.py` |
| `compliance_assessments` | 6. Compliance and GRC | `backend/veyrs/models/compliance.py` |
| `compliance_controls` | 6. Compliance and GRC | `backend/veyrs/models/compliance.py` |
| `compliance_evidence` | 6. Compliance and GRC | `backend/veyrs/models/compliance.py` |
| `compliance_frameworks` | 6. Compliance and GRC | `backend/veyrs/models/compliance.py` |
| `control_implementations` | 6. Compliance and GRC | `backend/veyrs/models/compliance.py` |
| `control_risk_links` | 6. Compliance and GRC | `backend/veyrs/models/compliance.py` |
| `cpe` | 3. Vulnerabilities and intelligence | `backend/veyrs/models/intelligence.py` |
| `cve` | 3. Vulnerabilities and intelligence | `backend/veyrs/models/intelligence.py` |
| `cve_cpe_match` | 3. Vulnerabilities and intelligence | `backend/veyrs/models/intelligence.py` |
| `cve_references` | 3. Vulnerabilities and intelligence | `backend/veyrs/models/intelligence.py` |
| `cwe` | 3. Vulnerabilities and intelligence | `backend/veyrs/models/intelligence.py` |
| `dashboard_layouts` | M6. Dashboards and scheduled reports module | `backend/veyrs/features/dashboards/models.py` |
| `departments` | 1. Identity and tenancy | `backend/veyrs/models/tenancy.py` |
| `detection_alert_events` | M7. Detection module | `backend/veyrs/features/detection/models.py` |
| `detection_alerts` | M7. Detection module | `backend/veyrs/features/detection/models.py` |
| `detection_exceptions` | M7. Detection module | `backend/veyrs/features/detection/models.py` |
| `detection_hits` | M7. Detection module | `backend/veyrs/features/detection/models.py` |
| `detection_rule_events` | M7. Detection module | `backend/veyrs/features/detection/models.py` |
| `detection_rule_runs` | M7. Detection module | `backend/veyrs/features/detection/models.py` |
| `detection_rule_tests` | M7. Detection module | `backend/veyrs/features/detection/models.py` |
| `detection_rule_versions` | M7. Detection module | `backend/veyrs/features/detection/models.py` |
| `detection_rules` | M7. Detection module | `backend/veyrs/features/detection/models.py` |
| `detection_settings` | M7. Detection module | `backend/veyrs/features/detection/models.py` |
| `detection_suppressions` | M7. Detection module | `backend/veyrs/features/detection/models.py` |
| `diagnostic_nodes` | 10. Platform, settings and audit | `backend/veyrs/models/diagnostics.py` |
| `document_chunks` | 8. Knowledge and AI | `backend/veyrs/models/knowledge.py` |
| `documents` | 8. Knowledge and AI | `backend/veyrs/models/knowledge.py` |
| `easm_certificates` | M8. EASM module | `backend/veyrs/features/easm/models.py` |
| `easm_changes` | M8. EASM module | `backend/veyrs/features/easm/models.py` |
| `easm_hosts` | M8. EASM module | `backend/veyrs/features/easm/models.py` |
| `easm_observations` | M8. EASM module | `backend/veyrs/features/easm/models.py` |
| `easm_runs` | M8. EASM module | `backend/veyrs/features/easm/models.py` |
| `easm_scopes` | M8. EASM module | `backend/veyrs/features/easm/models.py` |
| `easm_services` | M8. EASM module | `backend/veyrs/features/easm/models.py` |
| `easm_settings` | M8. EASM module | `backend/veyrs/features/easm/models.py` |
| `endpoints` | 4. Findings and remediation | `backend/veyrs/models/engagement.py` |
| `engagements` | 4. Findings and remediation | `backend/veyrs/models/engagement.py` |
| `entity_risk` | M15. Security events module | `backend/veyrs/features/events/models.py` |
| `epss_history` | 3. Vulnerabilities and intelligence | `backend/veyrs/models/intelligence.py` |
| `epss_scores` | 3. Vulnerabilities and intelligence | `backend/veyrs/models/intelligence.py` |
| `escalation_policies` | 5. Tickets, ITSM and workflow | `backend/veyrs/models/sla.py` |
| `event_settings` | M15. Security events module | `backend/veyrs/features/events/models.py` |
| `event_source_stats` | M15. Security events module | `backend/veyrs/features/events/models.py` |
| `event_sources` | M15. Security events module | `backend/veyrs/features/events/models.py` |
| `exec_agents` | 9. Agents, imports and scanning | `backend/veyrs/models/agent.py` |
| `exposed_secrets` | M14. Secrets exposure module | `backend/veyrs/features/secrets_exposure/models.py` |
| `external_links` | 5. Tickets, ITSM and workflow | `backend/veyrs/models/integration.py` |
| `feed_runs` | 3. Vulnerabilities and intelligence | `backend/veyrs/models/intelligence.py` |
| `finding_endpoints` | 4. Findings and remediation | `backend/veyrs/models/engagement.py` |
| `finding_events` | 4. Findings and remediation | `backend/veyrs/models/vulnerability.py` |
| `findings` | 4. Findings and remediation | `backend/veyrs/models/vulnerability.py` |
| `grc_assessment_scopes` | M9. GRC module | `backend/veyrs/features/grc/models.py` |
| `grc_assessment_snapshots` | M9. GRC module | `backend/veyrs/features/grc/models.py` |
| `grc_audit_packages` | M9. GRC module | `backend/veyrs/features/grc/models.py` |
| `grc_control_results` | M9. GRC module | `backend/veyrs/features/grc/models.py` |
| `grc_exceptions` | M9. GRC module | `backend/veyrs/features/grc/models.py` |
| `grc_policies` | M9. GRC module | `backend/veyrs/features/grc/models.py` |
| `grc_policy_versions` | M9. GRC module | `backend/veyrs/features/grc/models.py` |
| `grc_treatment_plans` | M9. GRC module | `backend/veyrs/features/grc/models.py` |
| `hunt_evidence` | M18. Threat hunting module | `backend/veyrs/features/hunting/models.py` |
| `hunt_notes` | M18. Threat hunting module | `backend/veyrs/features/hunting/models.py` |
| `hunt_queries` | M18. Threat hunting module | `backend/veyrs/features/hunting/models.py` |
| `hunt_saved_queries` | M18. Threat hunting module | `backend/veyrs/features/hunting/models.py` |
| `hunt_templates` | M18. Threat hunting module | `backend/veyrs/features/hunting/models.py` |
| `hunt_timeline` | M18. Threat hunting module | `backend/veyrs/features/hunting/models.py` |
| `hunts` | M18. Threat hunting module | `backend/veyrs/features/hunting/models.py` |
| `identity_detections` | M10. Identity exposure module | `backend/veyrs/features/identity/models.py` |
| `identity_directories` | M10. Identity exposure module | `backend/veyrs/features/identity/models.py` |
| `identity_memberships` | M10. Identity exposure module | `backend/veyrs/features/identity/models.py` |
| `identity_policies` | M10. Identity exposure module | `backend/veyrs/features/identity/models.py` |
| `identity_principals` | M10. Identity exposure module | `backend/veyrs/features/identity/models.py` |
| `import_runs` | 9. Agents, imports and scanning | `backend/veyrs/models/integration.py` |
| `installation_settings` | 10. Platform, settings and audit | `backend/veyrs/models/web_tls.py` |
| `intel_advisories` | M11. Intel Plus module | `backend/veyrs/features/intel_plus/models.py` |
| `intel_cve_history` | M11. Intel Plus module | `backend/veyrs/features/intel_plus/models.py` |
| `intel_exploit_refs` | M11. Intel Plus module | `backend/veyrs/features/intel_plus/models.py` |
| `itsm_connectors` | 5. Tickets, ITSM and workflow | `backend/veyrs/models/ticketing.py` |
| `job_runs` | 10. Platform, settings and audit | `backend/veyrs/models/jobs.py` |
| `job_state` | 10. Platform, settings and audit | `backend/veyrs/models/jobs.py` |
| `kev_entries` | 3. Vulnerabilities and intelligence | `backend/veyrs/models/intelligence.py` |
| `knowledge_articles` | 8. Knowledge and AI | `backend/veyrs/models/knowledge.py` |
| `knowledge_revisions` | 8. Knowledge and AI | `backend/veyrs/models/knowledge.py` |
| `maintenance_windows` | M15. Security events module | `backend/veyrs/features/events/models.py` |
| `notification_preferences` | 5. Tickets, ITSM and workflow | `backend/veyrs/models/workflow.py` |
| `notification_templates` | 5. Tickets, ITSM and workflow | `backend/veyrs/models/workflow.py` |
| `notifications` | 5. Tickets, ITSM and workflow | `backend/veyrs/models/workflow.py` |
| `organizations` | 1. Identity and tenancy | `backend/veyrs/models/tenancy.py` |
| `product_versions` | 3. Vulnerabilities and intelligence | `backend/veyrs/models/intelligence.py` |
| `products` | 3. Vulnerabilities and intelligence | `backend/veyrs/models/intelligence.py` |
| `refresh_tokens` | 1. Identity and tenancy | `backend/veyrs/models/tenancy.py` |
| `remediation_guidance` | M12. Remediation Plus module | `backend/veyrs/features/remediation_plus/models.py` |
| `remediation_script_events` | M12. Remediation Plus module | `backend/veyrs/features/remediation_plus/models.py` |
| `remediation_scripts` | M12. Remediation Plus module | `backend/veyrs/features/remediation_plus/models.py` |
| `report_queries` | 7. Reporting and dashboards | `backend/veyrs/models/report_queries.py` |
| `report_schedules` | M6. Dashboards and scheduled reports module | `backend/veyrs/features/dashboards/models.py` |
| `report_snapshots` | M6. Dashboards and scheduled reports module | `backend/veyrs/features/dashboards/models.py` |
| `risk_acceptance_findings` | 4. Findings and remediation | `backend/veyrs/models/engagement.py` |
| `risk_acceptances` | 4. Findings and remediation | `backend/veyrs/models/engagement.py` |
| `risk_observations` | M15. Security events module | `backend/veyrs/features/events/models.py` |
| `risk_profiles` | 4. Findings and remediation | `backend/veyrs/models/vulnerability.py` |
| `risk_register` | 4. Findings and remediation | `backend/veyrs/models/risk_register.py` |
| `risk_register_events` | 4. Findings and remediation | `backend/veyrs/models/risk_register.py` |
| `risk_register_links` | 4. Findings and remediation | `backend/veyrs/models/risk_register.py` |
| `risk_register_raci` | 4. Findings and remediation | `backend/veyrs/models/risk_register.py` |
| `risk_score_history` | 4. Findings and remediation | `backend/veyrs/models/vulnerability.py` |
| `roles` | 1. Identity and tenancy | `backend/veyrs/models/tenancy.py` |
| `saved_views` | 7. Reporting and dashboards | `backend/veyrs/models/views.py` |
| `sbom_components` | M13. SBOM module | `backend/veyrs/features/sbom/models.py` |
| `sbom_dependencies` | M13. SBOM module | `backend/veyrs/features/sbom/models.py` |
| `sbom_osv_advisories` | M13. SBOM module | `backend/veyrs/features/sbom/models.py` |
| `sbom_osv_packages` | M13. SBOM module | `backend/veyrs/features/sbom/models.py` |
| `sbom_settings` | M13. SBOM module | `backend/veyrs/features/sbom/models.py` |
| `sbom_subjects` | M13. SBOM module | `backend/veyrs/features/sbom/models.py` |
| `sbom_versions` | M13. SBOM module | `backend/veyrs/features/sbom/models.py` |
| `sbom_vulnerabilities` | M13. SBOM module | `backend/veyrs/features/sbom/models.py` |
| `scan_tests` | 4. Findings and remediation | `backend/veyrs/models/engagement.py` |
| `scanner_connectors` | 9. Agents, imports and scanning | `backend/veyrs/models/integration.py` |
| `secret_exposure_state` | M14. Secrets exposure module | `backend/veyrs/features/secrets_exposure/models.py` |
| `secret_repositories` | M14. Secrets exposure module | `backend/veyrs/features/secrets_exposure/models.py` |
| `secret_scan_jobs` | M14. Secrets exposure module | `backend/veyrs/features/secrets_exposure/models.py` |
| `secret_sightings` | M14. Secrets exposure module | `backend/veyrs/features/secrets_exposure/models.py` |
| `security_events` | M15. Security events module | `backend/veyrs/features/events/models.py` |
| `sentinel_action_results` | M16. Sentinel module | `backend/veyrs/features/sentinel/models.py` |
| `sentinel_actions` | M16. Sentinel module | `backend/veyrs/features/sentinel/models.py` |
| `sentinel_baselines` | M16. Sentinel module | `backend/veyrs/features/sentinel/models.py` |
| `sentinel_coordination` | M16. Sentinel module | `backend/veyrs/features/sentinel/models.py` |
| `sentinel_devices` | M16. Sentinel module | `backend/veyrs/features/sentinel/models.py` |
| `sentinel_evidence` | M16. Sentinel module | `backend/veyrs/features/sentinel/models.py` |
| `sentinel_incident_events` | M16. Sentinel module | `backend/veyrs/features/sentinel/models.py` |
| `sentinel_incidents` | M16. Sentinel module | `backend/veyrs/features/sentinel/models.py` |
| `sentinel_metric_queries` | M16. Sentinel module | `backend/veyrs/features/sentinel/models.py` |
| `sentinel_peers` | M16. Sentinel module | `backend/veyrs/features/sentinel/models.py` |
| `sentinel_policies` | M16. Sentinel module | `backend/veyrs/features/sentinel/models.py` |
| `sentinel_responder_status` | M16. Sentinel module | `backend/veyrs/features/sentinel/models.py` |
| `sentinel_settings` | M16. Sentinel module | `backend/veyrs/features/sentinel/models.py` |
| `sla_events` | 5. Tickets, ITSM and workflow | `backend/veyrs/models/sla.py` |
| `sla_policies` | 5. Tickets, ITSM and workflow | `backend/veyrs/models/sla.py` |
| `soar_approvals` | M17. SOAR module | `backend/veyrs/features/soar/models.py` |
| `soar_compensations` | M17. SOAR module | `backend/veyrs/features/soar/models.py` |
| `soar_evidence` | M17. SOAR module | `backend/veyrs/features/soar/models.py` |
| `soar_playbook_versions` | M17. SOAR module | `backend/veyrs/features/soar/models.py` |
| `soar_playbooks` | M17. SOAR module | `backend/veyrs/features/soar/models.py` |
| `soar_runs` | M17. SOAR module | `backend/veyrs/features/soar/models.py` |
| `soar_settings` | M17. SOAR module | `backend/veyrs/features/soar/models.py` |
| `soar_step_runs` | M17. SOAR module | `backend/veyrs/features/soar/models.py` |
| `soar_webhook_deliveries` | M17. SOAR module | `backend/veyrs/features/soar/models.py` |
| `soar_webhooks` | M17. SOAR module | `backend/veyrs/features/soar/models.py` |
| `team_members` | 1. Identity and tenancy | `backend/veyrs/models/tenancy.py` |
| `teams` | 1. Identity and tenancy | `backend/veyrs/models/tenancy.py` |
| `test_findings` | 4. Findings and remediation | `backend/veyrs/models/engagement.py` |
| `threat_articles` | 8. Knowledge and AI | `backend/veyrs/models/knowledge.py` |
| `threat_sources` | 8. Knowledge and AI | `backend/veyrs/models/knowledge.py` |
| `ticket_comments` | 5. Tickets, ITSM and workflow | `backend/veyrs/models/ticketing.py` |
| `ticket_counters` | 5. Tickets, ITSM and workflow | `backend/veyrs/models/ticketing.py` |
| `ticket_events` | 5. Tickets, ITSM and workflow | `backend/veyrs/models/ticketing.py` |
| `tickets` | 5. Tickets, ITSM and workflow | `backend/veyrs/models/ticketing.py` |
| `tip_feed_runs` | M19. Threat intelligence platform module | `backend/veyrs/features/tip/models.py` |
| `tip_feeds` | M19. Threat intelligence platform module | `backend/veyrs/features/tip/models.py` |
| `tip_indicators` | M19. Threat intelligence platform module | `backend/veyrs/features/tip/models.py` |
| `tip_objects` | M19. Threat intelligence platform module | `backend/veyrs/features/tip/models.py` |
| `tip_relationships` | M19. Threat intelligence platform module | `backend/veyrs/features/tip/models.py` |
| `tip_settings` | M19. Threat intelligence platform module | `backend/veyrs/features/tip/models.py` |
| `tip_sightings` | M19. Threat intelligence platform module | `backend/veyrs/features/tip/models.py` |
| `trusted_cas` | 10. Platform, settings and audit | `backend/veyrs/models/trust.py` |
| `trusted_networks` | M15. Security events module | `backend/veyrs/features/events/models.py` |
| `ueba_anomalies` | M20. UEBA module | `backend/veyrs/features/ueba/models.py` |
| `ueba_baselines` | M20. UEBA module | `backend/veyrs/features/ueba/models.py` |
| `ueba_entities` | M20. UEBA module | `backend/veyrs/features/ueba/models.py` |
| `ueba_hourly` | M20. UEBA module | `backend/veyrs/features/ueba/models.py` |
| `ueba_state` | M20. UEBA module | `backend/veyrs/features/ueba/models.py` |
| `ueba_suppressions` | M20. UEBA module | `backend/veyrs/features/ueba/models.py` |
| `upgrade_path_rules` | 4. Findings and remediation | `backend/veyrs/models/upgrade.py` |
| `user_roles` | 1. Identity and tenancy | `backend/veyrs/models/tenancy.py` |
| `users` | 1. Identity and tenancy | `backend/veyrs/models/tenancy.py` |
| `vendor_advisories` | 3. Vulnerabilities and intelligence | `backend/veyrs/models/advisory.py` |
| `vendors` | 3. Vulnerabilities and intelligence | `backend/veyrs/models/intelligence.py` |
| `vulnerabilities` | 3. Vulnerabilities and intelligence | `backend/veyrs/models/vulnerability.py` |
| `web_certificates` | 10. Platform, settings and audit | `backend/veyrs/models/web_tls.py` |
| `web_tls_nodes` | 10. Platform, settings and audit | `backend/veyrs/models/web_tls.py` |
| `webhook_endpoints` | 5. Tickets, ITSM and workflow | `backend/veyrs/models/workflow.py` |
| `workflow_definitions` | 5. Tickets, ITSM and workflow | `backend/veyrs/models/workflow.py` |
| `workflow_runs` | 5. Tickets, ITSM and workflow | `backend/veyrs/models/workflow.py` |
| `xdr_chains` | M21. XDR module | `backend/veyrs/features/xdr/models.py` |
| `xdr_connectors` | M21. XDR module | `backend/veyrs/features/xdr/models.py` |
| `xdr_detections` | M21. XDR module | `backend/veyrs/features/xdr/models.py` |
| `xdr_signals` | M21. XDR module | `backend/veyrs/features/xdr/models.py` |
