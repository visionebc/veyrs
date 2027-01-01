---
title: Database schema reference
purpose: Every table VEYRS creates, column by column, generated from the SQLAlchemy models.
scope: Tables, columns, keys, indexes and tenant isolation. Design, tenancy and operations are in DATABASE.md.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-schema-doc.py, backend/veyrs/models, backend/veyrs/cli.py]
related: [DATABASE.md, database/er-diagrams.md]
---

# Database schema reference

> [!NOTE]
> GENERATED FILE - do not edit by hand. Regenerate with `python3 scripts/gen-schema-doc.py`.
> Guarded by `tests/test_docs_are_current.py`.

Every table VEYRS creates, generated from the models that create them. The
prose manual - tenancy, RLS, the design decisions, operations - is
[DATABASE.md](DATABASE.md); this file is the reference you look a column up in.

**How to read the isolation column:**

| Marker | Meaning |
|---|---|
| **strict** | `ENABLE` + `FORCE ROW LEVEL SECURITY`, policy `veyrs_tenant_isolation`. A query with no tenant bound returns zero rows. |
| **pre-auth** | Same policy, permissive while `veyrs.current_org` is unset. Only the four tables a login must read before the tenant is known. |
| **global** | Shared reference data (the CVE catalogue and friends). Not tenant-owned, no policy. |
| **app-only** | Carries a nullable `organization_id` (a platform-level row is legal), so isolation is enforced by the application layer alone. |

Legend for column flags: `PK` primary key, `FK` foreign key (target shown),
`NOT NULL` required, `UQ` unique, `IDX` indexed, `enc` sealed at rest (the secret-storage registry).


**245 tables**: 209 strictly isolated, 4 pre-auth, 30 global, 2 application-enforced.

The policy body, identical on every RLS table:

```sql
-- strict
USING (organization_id::text = NULLIF(current_setting('veyrs.current_org', true), ''))
-- pre-auth
USING (organization_id::text = COALESCE(NULLIF(current_setting('veyrs.current_org', true), ''), organization_id::text))
```

## Contents

- [Identity and tenancy](#identity-and-tenancy) - 9 tables
- [Intelligence catalogues](#intelligence-catalogues) - 12 tables
- [Assets](#assets) - 4 tables
- [CMDB and asset sources](#cmdb-and-asset-sources) - 3 tables
- [Vulnerabilities and findings](#vulnerabilities-and-findings) - 6 tables
- [Ticketing (ITSM)](#ticketing-itsm) - 5 tables
- [SLA and escalation](#sla-and-escalation) - 3 tables
- [Risk register](#risk-register) - 4 tables
- [Workflow and notifications](#workflow-and-notifications) - 6 tables
- [Compliance](#compliance) - 7 tables
- [Knowledge and documents](#knowledge-and-documents) - 6 tables
- [Integrations](#integrations) - 3 tables
- [Engagements](#engagements) - 7 tables
- [AI gateway](#ai-gateway) - 4 tables
- [Execution agents](#execution-agents) - 4 tables
- [Audit trails](#audit-trails) - 3 tables
- [Saved views](#saved-views) - 1 tables
- [Upgrade paths](#upgrade-paths) - 1 tables
- [Report builder](#report-builder) - 1 tables
- [Advisory](#advisory) - 1 tables
- [Appsec](#appsec) - 1 tables
- [Background Jobs](#background-jobs) - 1 tables
- [Diagnostics](#diagnostics) - 1 tables
- [Jobs](#jobs) - 2 tables
- [Models](#models) - 146 tables
- [Trust](#trust) - 1 tables
- [Web Tls](#web-tls) - 3 tables

## Identity and tenancy

Organizations, users, roles, teams, API keys.

Declared in `backend/veyrs/models/tenancy.py`.

#### `api_keys`

*Isolation:* **pre-auth**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(160)` | NOT NULL |
| `prefix` | `VARCHAR(16)` | NOT NULL, UQ |
| `key_hash` | `VARCHAR(255)` | NOT NULL |
| `created_by_id` | `UUID` | FK -> `users.id` |
| `scopes` | `JSONB` | NOT NULL |
| `expires_at` | `TIMESTAMPTZ` |  |
| `last_used_at` | `TIMESTAMPTZ` |  |
| `revoked_at` | `TIMESTAMPTZ` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

#### `departments`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(160)` | NOT NULL |
| `description` | `TEXT` |  |
| `manager_id` | `UUID` | FK -> `users.id` |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_departments_organization_id` (organization_id, name)

#### `organizations`

*Isolation:* **global**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(200)` | NOT NULL |
| `slug` | `VARCHAR(80)` | NOT NULL, UQ |
| `invoicing_code` | `VARCHAR(40)` | IDX |
| `default_locale` | `VARCHAR(5)` | NOT NULL |
| `timezone` | `VARCHAR(64)` | NOT NULL |
| `is_active` | `BOOLEAN` | NOT NULL |
| `settings` | `JSONB` | NOT NULL |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |
| `deleted_at` | `TIMESTAMPTZ` |  |

#### `refresh_tokens`

*Isolation:* **pre-auth**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `user_id` | `UUID` | FK -> `users.id`, NOT NULL, IDX |
| `token_hash` | `VARCHAR(255)` | NOT NULL, UQ |
| `family_id` | `UUID` | NOT NULL, IDX |
| `auth_method` | `VARCHAR(16)` |  |
| `expires_at` | `TIMESTAMPTZ` | NOT NULL |
| `revoked_at` | `TIMESTAMPTZ` |  |
| `user_agent` | `VARCHAR(255)` |  |
| `ip_address` | `VARCHAR(64)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

#### `roles`

*Isolation:* **app-only**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `organization_id` | `UUID` | FK -> `organizations.id`, IDX |
| `name` | `VARCHAR(120)` | NOT NULL |
| `slug` | `VARCHAR(80)` | NOT NULL |
| `description` | `TEXT` |  |
| `is_builtin` | `BOOLEAN` | NOT NULL |
| `permissions` | `JSONB` | NOT NULL |
| `attributes` | `JSONB` | NOT NULL |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_roles_organization_id` (organization_id, slug)

#### `team_members`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `team_id` | `UUID` | FK -> `teams.id`, NOT NULL, IDX |
| `user_id` | `UUID` | FK -> `users.id`, NOT NULL, IDX |
| `role_in_team` | `VARCHAR(40)` | NOT NULL |
| `emails` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_team_members_team_id` (team_id, user_id)

#### `teams`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(160)` | NOT NULL |
| `slug` | `VARCHAR(80)` | NOT NULL |
| `description` | `TEXT` |  |
| `department_id` | `UUID` | FK -> `departments.id` |
| `manager_id` | `UUID` | FK -> `users.id` |
| `email` | `VARCHAR(255)` |  |
| `emails` | `JSONB` | NOT NULL |
| `escalation_chain` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_teams_organization_id` (organization_id, slug)

#### `user_roles`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `user_id` | `UUID` | FK -> `users.id`, NOT NULL, IDX |
| `role_id` | `UUID` | FK -> `roles.id`, NOT NULL, IDX |
| `team_id` | `UUID` | FK -> `teams.id` |
| `origin` | `VARCHAR(16)` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_user_roles_user_id` (user_id, role_id, team_id)

#### `users`

*Isolation:* **pre-auth**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `email` | `VARCHAR(255)` | NOT NULL |
| `username` | `VARCHAR(150)` |  |
| `full_name` | `VARCHAR(200)` | NOT NULL |
| `password_hash` | `VARCHAR(255)` |  |
| `password_changed_at` | `TIMESTAMPTZ` |  |
| `password_history` | `JSONB` |  |
| `password_must_change` | `BOOLEAN` | NOT NULL |
| `is_active` | `BOOLEAN` | NOT NULL |
| `is_superuser` | `BOOLEAN` | NOT NULL |
| `locale` | `VARCHAR(5)` | NOT NULL |
| `job_title` | `VARCHAR(160)` |  |
| `department_id` | `UUID` | FK -> `departments.id` |
| `oidc_subject` | `VARCHAR(255)` | IDX |
| `ldap_dn` | `VARCHAR(512)` | IDX |
| `mfa_enabled` | `BOOLEAN` | NOT NULL |
| `mfa_required` | `BOOLEAN` | NOT NULL |
| `mfa_secret` | `VARCHAR(255)` | enc |
| `mfa_last_step` | `BIGINT` |  |
| `mfa_method` | `VARCHAR(20)` |  |
| `mfa_telegram_chat_id` | `VARCHAR(64)` |  |
| `mfa_recovery_codes` | `JSONB` |  |
| `last_login_at` | `TIMESTAMPTZ` |  |
| `failed_logins` | `INTEGER` | NOT NULL |
| `locked_until` | `TIMESTAMPTZ` |  |
| `token_version` | `INTEGER` | NOT NULL |
| `attributes` | `JSONB` | NOT NULL |
| `preferences` | `JSONB` | NOT NULL |
| `primary_user_id` | `UUID` | FK -> `users.id`, IDX |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |
| `deleted_at` | `TIMESTAMPTZ` |  |

*Composite indexes:* `ix_users_org_active` (organization_id, is_active)

*Composite unique:* `uq_users_organization_id` (organization_id, email), `uq_users_organization_id_username` (organization_id, username)

## Intelligence catalogues

CVE/CWE/CPE, EPSS, CISA KEV, vendors and products. Global, not tenant-scoped.

Declared in `backend/veyrs/models/intelligence.py`.

#### `cpe`

*Isolation:* **global**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `cpe23` | `VARCHAR(600)` | NOT NULL, UQ |
| `part` | `VARCHAR(2)` | NOT NULL |
| `vendor` | `VARCHAR(200)` | NOT NULL, IDX |
| `product` | `VARCHAR(300)` | NOT NULL, IDX |
| `version` | `VARCHAR(120)` | NOT NULL |
| `update` | `VARCHAR(120)` | NOT NULL |
| `edition` | `VARCHAR(120)` | NOT NULL |
| `language` | `VARCHAR(40)` | NOT NULL |
| `sw_edition` | `VARCHAR(120)` | NOT NULL |
| `target_sw` | `VARCHAR(120)` | NOT NULL |
| `target_hw` | `VARCHAR(120)` | NOT NULL |
| `other` | `VARCHAR(120)` | NOT NULL |
| `title` | `VARCHAR(500)` |  |
| `deprecated` | `BOOLEAN` | NOT NULL |
| `product_id` | `UUID` | FK -> `products.id`, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

#### `cve`

*Isolation:* **global**

| Column | Type | Notes |
|---|---|---|
| `id` | `VARCHAR(30)` | PK |
| `source` | `VARCHAR(40)` | NOT NULL |
| `state` | `VARCHAR(20)` | NOT NULL |
| `title` | `VARCHAR(500)` |  |
| `description` | `TEXT` |  |
| `published_at` | `TIMESTAMPTZ` |  |
| `modified_at` | `TIMESTAMPTZ` |  |
| `first_seen_at` | `TIMESTAMPTZ` |  |
| `last_seen_at` | `TIMESTAMPTZ` |  |
| `cvss2_vector` | `VARCHAR(200)` |  |
| `cvss2_base_score` | `FLOAT` |  |
| `cvss3_vector` | `VARCHAR(200)` |  |
| `cvss3_base_score` | `FLOAT` |  |
| `cvss3_severity` | `VARCHAR(20)` |  |
| `cvss3_version` | `VARCHAR(5)` |  |
| `cvss4_vector` | `VARCHAR(400)` |  |
| `cvss4_score` | `FLOAT` |  |
| `cvss4_severity` | `VARCHAR(20)` |  |
| `cvss4_nomenclature` | `VARCHAR(10)` |  |
| `cwe_ids` | `JSONB` | NOT NULL |
| `affected` | `JSONB` | NOT NULL |
| `fixed_versions` | `JSONB` | NOT NULL |
| `exploit_known` | `BOOLEAN` | NOT NULL |
| `exploit_maturity` | `VARCHAR(20)` |  |
| `exploit_references` | `JSONB` | NOT NULL |
| `epss_score` | `FLOAT` | IDX |
| `epss_percentile` | `FLOAT` |  |
| `kev` | `BOOLEAN` | NOT NULL, IDX |
| `kev_due_date` | `DATE` |  |
| `raw` | `JSONB` | NOT NULL |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Named single-column indexes:* `ix_cve_cvss3` (cvss3_base_score), `ix_cve_cvss4` (cvss4_score), `ix_cve_published` (published_at)

#### `cve_cpe_match`

*Isolation:* **global**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `cve_id` | `VARCHAR(30)` | FK -> `cve.id`, NOT NULL |
| `cpe23` | `VARCHAR(600)` | NOT NULL |
| `product_id` | `UUID` | FK -> `products.id` |
| `vulnerable` | `BOOLEAN` | NOT NULL |
| `version_start_including` | `VARCHAR(120)` |  |
| `version_start_excluding` | `VARCHAR(120)` |  |
| `version_end_including` | `VARCHAR(120)` |  |
| `version_end_excluding` | `VARCHAR(120)` |  |

*Named single-column indexes:* `ix_cve_cpe_cve` (cve_id), `ix_cve_cpe_product` (product_id)

#### `cve_references`

*Isolation:* **global**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `cve_id` | `VARCHAR(30)` | FK -> `cve.id`, NOT NULL |
| `url` | `TEXT` | NOT NULL |
| `source` | `VARCHAR(120)` |  |
| `tags` | `JSONB` | NOT NULL |

*Named single-column indexes:* `ix_cve_references_cve` (cve_id)

#### `cwe`

*Isolation:* **global**

| Column | Type | Notes |
|---|---|---|
| `id` | `VARCHAR(20)` | PK |
| `name` | `VARCHAR(400)` | NOT NULL |
| `description` | `TEXT` |  |
| `abstraction` | `VARCHAR(40)` |  |
| `status` | `VARCHAR(40)` |  |
| `categories` | `JSONB` | NOT NULL |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

#### `epss_history`

*Isolation:* **global**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `cve_id` | `VARCHAR(30)` | FK -> `cve.id`, NOT NULL |
| `score` | `FLOAT` | NOT NULL |
| `percentile` | `FLOAT` | NOT NULL |
| `scored_on` | `DATE` | NOT NULL |

*Composite indexes:* `ix_epss_history_cve_date` (cve_id, scored_on)

*Composite unique:* `uq_epss_history_cve_id` (cve_id, scored_on)

#### `epss_scores`

*Isolation:* **global**

| Column | Type | Notes |
|---|---|---|
| `cve_id` | `VARCHAR(30)` | PK, FK -> `cve.id` |
| `score` | `FLOAT` | NOT NULL, IDX |
| `percentile` | `FLOAT` | NOT NULL |
| `model_version` | `VARCHAR(40)` |  |
| `scored_on` | `DATE` | NOT NULL |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

#### `feed_runs`

*Isolation:* **global**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `feed` | `VARCHAR(40)` | NOT NULL |
| `started_at` | `TIMESTAMPTZ` | NOT NULL |
| `finished_at` | `TIMESTAMPTZ` |  |
| `status` | `VARCHAR(20)` | NOT NULL |
| `records_seen` | `INTEGER` | NOT NULL |
| `records_created` | `INTEGER` | NOT NULL |
| `records_updated` | `INTEGER` | NOT NULL |
| `watermark` | `VARCHAR(120)` |  |
| `error` | `TEXT` |  |
| `details` | `JSONB` | NOT NULL |

*Composite indexes:* `ix_feed_runs_feed_time` (feed, started_at)

#### `kev_entries`

*Isolation:* **global**

| Column | Type | Notes |
|---|---|---|
| `cve_id` | `VARCHAR(30)` | PK, FK -> `cve.id` |
| `vendor_project` | `VARCHAR(200)` |  |
| `product` | `VARCHAR(300)` |  |
| `vulnerability_name` | `VARCHAR(500)` |  |
| `short_description` | `TEXT` |  |
| `required_action` | `TEXT` |  |
| `date_added` | `DATE` | IDX |
| `due_date` | `DATE` | IDX |
| `known_ransomware` | `BOOLEAN` | NOT NULL |
| `notes` | `TEXT` |  |
| `imported_at` | `TIMESTAMPTZ` | NOT NULL |

#### `product_versions`

*Isolation:* **global**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `product_id` | `UUID` | FK -> `products.id`, NOT NULL, IDX |
| `version` | `VARCHAR(120)` | NOT NULL |
| `version_key` | `VARCHAR(200)` | NOT NULL, IDX |
| `release_date` | `DATE` |  |
| `eol_date` | `DATE` |  |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_product_versions_lookup` (product_id, version)

*Composite unique:* `uq_product_versions_product_id` (product_id, version)

#### `products`

*Isolation:* **global**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `vendor_id` | `UUID` | FK -> `vendors.id`, NOT NULL, IDX |
| `name` | `VARCHAR(300)` | NOT NULL, IDX |
| `normalized_name` | `VARCHAR(300)` | NOT NULL |
| `product_type` | `VARCHAR(40)` | NOT NULL |
| `cpe_part` | `VARCHAR(2)` | NOT NULL |
| `eol_date` | `DATE` |  |
| `default_team_hint` | `VARCHAR(80)` |  |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_products_vendor_id` (vendor_id, normalized_name)

#### `vendors`

*Isolation:* **global**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(200)` | NOT NULL, UQ |
| `normalized_name` | `VARCHAR(200)` | NOT NULL, IDX |
| `homepage` | `VARCHAR(400)` |  |
| `advisory_url` | `VARCHAR(400)` |  |
| `default_team_hint` | `VARCHAR(80)` |  |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

## Assets

The estate: assets, groups, business services, installed software.

Declared in `backend/veyrs/models/assets.py`.

#### `asset_groups`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(200)` | NOT NULL |
| `description` | `TEXT` |  |
| `criteria` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_asset_groups_organization_id` (organization_id, name)

#### `asset_products`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `asset_id` | `UUID` | FK -> `assets.id`, NOT NULL, IDX |
| `product_id` | `UUID` | FK -> `products.id`, NOT NULL, IDX |
| `version` | `VARCHAR(120)` |  |
| `version_key` | `VARCHAR(200)` |  |
| `raw_version` | `VARCHAR(200)` |  |
| `cpe23` | `VARCHAR(600)` |  |
| `install_path` | `VARCHAR(500)` |  |
| `detected_by` | `VARCHAR(40)` | NOT NULL |
| `last_seen_at` | `TIMESTAMPTZ` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_asset_products_product` (product_id, version_key)

*Composite unique:* `uq_asset_products_asset_id` (asset_id, product_id, version)

#### `assets`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `external_id` | `VARCHAR(200)` |  |
| `name` | `VARCHAR(255)` | NOT NULL |
| `asset_type` | `VARCHAR(30)` | NOT NULL |
| `hostname` | `VARCHAR(255)` |  |
| `fqdn` | `VARCHAR(400)` |  |
| `ip_addresses` | `JSONB` | NOT NULL |
| `mac_addresses` | `JSONB` | NOT NULL |
| `aliases` | `JSONB` | NOT NULL |
| `operating_system` | `VARCHAR(200)` |  |
| `os_version` | `VARCHAR(120)` |  |
| `owner_id` | `UUID` | FK -> `users.id`, IDX |
| `team_id` | `UUID` | FK -> `teams.id`, IDX |
| `department_id` | `UUID` | FK -> `departments.id` |
| `business_service_id` | `UUID` | FK -> `business_services.id` |
| `criticality` | `VARCHAR(20)` | NOT NULL |
| `data_classification` | `VARCHAR(20)` | NOT NULL |
| `exposure` | `VARCHAR(20)` | NOT NULL |
| `environment` | `VARCHAR(20)` | NOT NULL |
| `location` | `VARCHAR(200)` |  |
| `compensating_controls` | `JSONB` | NOT NULL |
| `tags` | `JSONB` | NOT NULL |
| `attributes` | `JSONB` | NOT NULL |
| `source` | `VARCHAR(40)` | NOT NULL |
| `first_seen_at` | `TIMESTAMPTZ` |  |
| `last_seen_at` | `TIMESTAMPTZ` |  |
| `decommissioned_at` | `DATE` |  |
| `is_active` | `BOOLEAN` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |
| `deleted_at` | `TIMESTAMPTZ` |  |

*Composite indexes:* `ix_assets_hostname` (organization_id, hostname), `ix_assets_org_criticality` (organization_id, criticality), `ix_assets_org_exposure` (organization_id, exposure), `ix_assets_org_type` (organization_id, asset_type)

*Composite unique:* `uq_assets_organization_id` (organization_id, external_id)

#### `business_services`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(200)` | NOT NULL |
| `description` | `TEXT` |  |
| `criticality` | `VARCHAR(20)` | NOT NULL |
| `owner_id` | `UUID` | FK -> `users.id` |
| `team_id` | `UUID` | FK -> `teams.id` |
| `revenue_per_hour` | `INTEGER` |  |
| `currency` | `VARCHAR(3)` | NOT NULL |
| `sla_tier` | `VARCHAR(40)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_business_services_organization_id` (organization_id, name)

## CMDB and asset sources

External inventory sources and their staged records.

Declared in `backend/veyrs/models/cmdb.py`.

#### `asset_source_records`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `source_id` | `UUID` | FK -> `asset_sources.id`, NOT NULL, IDX |
| `external_key` | `VARCHAR(300)` | NOT NULL |
| `identity_key` | `VARCHAR(300)` |  |
| `match_keys` | `JSONB` | NOT NULL |
| `asset_id` | `UUID` | FK -> `assets.id` |
| `match_status` | `VARCHAR(20)` | NOT NULL |
| `matched_by` | `VARCHAR(40)` |  |
| `name` | `VARCHAR(255)` |  |
| `hostname` | `VARCHAR(255)` |  |
| `fqdn` | `VARCHAR(400)` |  |
| `serial` | `VARCHAR(200)` |  |
| `asset_type` | `VARCHAR(30)` |  |
| `operating_system` | `VARCHAR(200)` |  |
| `os_version` | `VARCHAR(120)` |  |
| `environment` | `VARCHAR(20)` |  |
| `criticality` | `VARCHAR(20)` |  |
| `exposure` | `VARCHAR(20)` |  |
| `data_classification` | `VARCHAR(20)` |  |
| `location` | `VARCHAR(200)` |  |
| `owner_label` | `VARCHAR(200)` |  |
| `team_label` | `VARCHAR(200)` |  |
| `status_label` | `VARCHAR(80)` |  |
| `ip_addresses` | `JSONB` | NOT NULL |
| `mac_addresses` | `JSONB` | NOT NULL |
| `tags` | `JSONB` | NOT NULL |
| `extra` | `JSONB` | NOT NULL |
| `raw` | `JSONB` | NOT NULL |
| `content_hash` | `VARCHAR(64)` |  |
| `first_seen_at` | `TIMESTAMPTZ` |  |
| `last_seen_at` | `TIMESTAMPTZ` |  |
| `last_run_id` | `UUID` | FK -> `asset_source_runs.id` |
| `is_absent` | `BOOLEAN` | NOT NULL |
| `absent_since` | `TIMESTAMPTZ` |  |
| `promoted_at` | `TIMESTAMPTZ` |  |
| `promoted_by_id` | `UUID` | FK -> `users.id` |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_asset_source_records_asset` (organization_id, asset_id), `ix_asset_source_records_identity` (organization_id, identity_key)

*Composite unique:* `uq_asset_source_records_organization_id` (organization_id, source_id, external_key)

#### `asset_source_runs`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `source_id` | `UUID` | FK -> `asset_sources.id`, NOT NULL, IDX |
| `status` | `VARCHAR(20)` | NOT NULL |
| `trigger` | `VARCHAR(20)` | NOT NULL |
| `dry_run` | `BOOLEAN` | NOT NULL |
| `filename` | `VARCHAR(400)` |  |
| `content_hash` | `VARCHAR(64)` | IDX |
| `size_bytes` | `INTEGER` | NOT NULL |
| `started_at` | `TIMESTAMPTZ` | NOT NULL |
| `finished_at` | `TIMESTAMPTZ` |  |
| `records_seen` | `INTEGER` | NOT NULL |
| `records_created` | `INTEGER` | NOT NULL |
| `records_updated` | `INTEGER` | NOT NULL |
| `records_unchanged` | `INTEGER` | NOT NULL |
| `records_rejected` | `INTEGER` | NOT NULL |
| `assets_matched` | `INTEGER` | NOT NULL |
| `assets_unmatched` | `INTEGER` | NOT NULL |
| `assets_promoted` | `INTEGER` | NOT NULL |
| `assets_created` | `INTEGER` | NOT NULL |
| `records_absent` | `INTEGER` | NOT NULL |
| `reject_reasons` | `JSONB` | NOT NULL |
| `reject_samples` | `JSONB` | NOT NULL |
| `error` | `TEXT` |  |
| `started_by_id` | `UUID` | FK -> `users.id` |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_asset_source_runs_org_started` (organization_id, started_at)

#### `asset_sources`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `slug` | `VARCHAR(80)` | NOT NULL |
| `name` | `VARCHAR(200)` | NOT NULL |
| `driver` | `VARCHAR(40)` | NOT NULL |
| `description` | `TEXT` |  |
| `base_url` | `VARCHAR(600)` |  |
| `is_enabled` | `BOOLEAN` | NOT NULL |
| `verify_tls` | `BOOLEAN` | NOT NULL |
| `credentials_enc` | `TEXT` | enc |
| `collections` | `JSONB` | NOT NULL |
| `record_path` | `VARCHAR(200)` |  |
| `field_map` | `JSONB` | NOT NULL |
| `value_maps` | `JSONB` | NOT NULL |
| `include_fields` | `JSONB` | NOT NULL |
| `netbox_template` | `JSONB` |  |
| `team_match` | `JSONB` |  |
| `match_order` | `JSONB` | NOT NULL |
| `auto_promote` | `BOOLEAN` | NOT NULL |
| `promote_creates_assets` | `BOOLEAN` | NOT NULL |
| `priority` | `INTEGER` | NOT NULL |
| `sync_interval_hours` | `INTEGER` | NOT NULL |
| `sync_state` | `JSONB` | NOT NULL |
| `last_sync_at` | `TIMESTAMPTZ` |  |
| `last_error` | `TEXT` |  |
| `last_run_id` | `UUID` | FK -> `asset_source_runs.id` |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_asset_sources_organization_id` (organization_id, slug)

## Vulnerabilities and findings

The tenant's view of a CVE, and that CVE on one asset at one location.

Declared in `backend/veyrs/models/vulnerability.py`.

#### `assignment_rules`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(200)` | NOT NULL |
| `description` | `TEXT` |  |
| `priority` | `INTEGER` | NOT NULL |
| `is_enabled` | `BOOLEAN` | NOT NULL |
| `conditions` | `JSONB` | NOT NULL |
| `team_id` | `UUID` | FK -> `teams.id` |
| `user_id` | `UUID` | FK -> `users.id` |
| `match_count` | `INTEGER` | NOT NULL |
| `last_matched_at` | `TIMESTAMPTZ` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_assignment_rules_org_priority` (organization_id, priority)

#### `finding_events`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `finding_id` | `UUID` | FK -> `findings.id`, NOT NULL |
| `created_at` | `TIMESTAMPTZ` | NOT NULL |
| `actor_id` | `UUID` | FK -> `users.id` |
| `actor_label` | `VARCHAR(200)` | NOT NULL |
| `event` | `VARCHAR(60)` | NOT NULL |
| `from_state` | `VARCHAR(30)` |  |
| `to_state` | `VARCHAR(30)` |  |
| `note` | `TEXT` |  |
| `details` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_finding_events_finding` (finding_id, created_at)

#### `findings`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `vulnerability_id` | `UUID` | FK -> `vulnerabilities.id`, NOT NULL, IDX |
| `asset_id` | `UUID` | FK -> `assets.id`, NOT NULL |
| `asset_product_id` | `UUID` | FK -> `asset_products.id` |
| `dedupe_key` | `VARCHAR(64)` | NOT NULL |
| `dedupe_algorithm` | `VARCHAR(40)` | NOT NULL |
| `dedupe_revision` | `INTEGER` | NOT NULL |
| `unique_id_from_tool` | `VARCHAR(255)` |  |
| `state` | `VARCHAR(30)` | NOT NULL |
| `severity` | `VARCHAR(20)` |  |
| `title` | `VARCHAR(500)` | NOT NULL |
| `detail` | `TEXT` |  |
| `recommendation` | `TEXT` |  |
| `port` | `INTEGER` |  |
| `protocol` | `VARCHAR(10)` |  |
| `path` | `VARCHAR(500)` |  |
| `evidence` | `JSONB` | NOT NULL |
| `cvss_vector` | `VARCHAR(400)` |  |
| `cvss_score` | `FLOAT` |  |
| `epss_score` | `FLOAT` |  |
| `kev` | `BOOLEAN` | NOT NULL |
| `risk_score` | `FLOAT` | IDX |
| `risk_level` | `VARCHAR(20)` |  |
| `technical_risk` | `FLOAT` |  |
| `exploitability_risk` | `FLOAT` |  |
| `business_risk` | `FLOAT` |  |
| `exposure_risk` | `FLOAT` |  |
| `risk_explanation` | `JSONB` | NOT NULL |
| `environmental` | `JSONB` |  |
| `risk_profile_id` | `UUID` | FK -> `risk_profiles.id` |
| `assigned_team_id` | `UUID` | FK -> `teams.id` |
| `assigned_user_id` | `UUID` | FK -> `users.id` |
| `assignment_reason` | `VARCHAR(300)` |  |
| `sla_policy_id` | `UUID` | FK -> `sla_policies.id` |
| `sla_due_at` | `TIMESTAMPTZ` |  |
| `sla_breached` | `BOOLEAN` | NOT NULL |
| `sla_breached_at` | `TIMESTAMPTZ` |  |
| `escalation_level` | `INTEGER` | NOT NULL |
| `escalated_at` | `TIMESTAMPTZ` |  |
| `detected_at` | `TIMESTAMPTZ` | NOT NULL |
| `first_seen_at` | `TIMESTAMPTZ` |  |
| `last_seen_at` | `TIMESTAMPTZ` |  |
| `triaged_at` | `TIMESTAMPTZ` |  |
| `assigned_at` | `TIMESTAMPTZ` |  |
| `remediated_at` | `TIMESTAMPTZ` |  |
| `verified_at` | `TIMESTAMPTZ` |  |
| `closed_at` | `TIMESTAMPTZ` |  |
| `accepted_by_id` | `UUID` | FK -> `users.id` |
| `accepted_reason` | `TEXT` |  |
| `accepted_until` | `DATE` |  |
| `accepted_controls` | `JSONB` |  |
| `ips_coverage` | `JSONB` |  |
| `scanner` | `VARCHAR(60)` |  |
| `scanner_plugin_id` | `VARCHAR(80)` |  |
| `import_run_id` | `UUID` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_findings_due` (organization_id, sla_due_at), `ix_findings_org_detected` (organization_id, detected_at), `ix_findings_org_epss` (organization_id, epss_score), `ix_findings_org_kev` (organization_id, kev), `ix_findings_org_remediated` (organization_id, remediated_at), `ix_findings_org_risk` (organization_id, risk_score), `ix_findings_org_state` (organization_id, state), `ix_findings_team` (organization_id, assigned_team_id, state), `ix_findings_unique_id` (organization_id, unique_id_from_tool)

*Named single-column indexes:* `ix_findings_asset` (asset_id)

*Composite unique:* `uq_findings_organization_id` (organization_id, asset_id, dedupe_key)

#### `risk_profiles`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(160)` | NOT NULL |
| `slug` | `VARCHAR(80)` | NOT NULL |
| `description` | `TEXT` |  |
| `is_default` | `BOOLEAN` | NOT NULL |
| `is_builtin` | `BOOLEAN` | NOT NULL |
| `weights` | `JSONB` | NOT NULL |
| `options` | `JSONB` | NOT NULL |
| `shared_from_id` | `UUID` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_risk_profiles_organization_id` (organization_id, slug)

#### `risk_score_history`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `finding_id` | `UUID` | FK -> `findings.id`, NOT NULL |
| `created_at` | `TIMESTAMPTZ` | NOT NULL |
| `risk_profile_id` | `UUID` |  |
| `risk_score` | `FLOAT` | NOT NULL |
| `risk_level` | `VARCHAR(20)` | NOT NULL |
| `technical_risk` | `FLOAT` |  |
| `exploitability_risk` | `FLOAT` |  |
| `business_risk` | `FLOAT` |  |
| `exposure_risk` | `FLOAT` |  |
| `reason` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_risk_history_finding` (finding_id, created_at), `ix_risk_history_org_created` (organization_id, created_at)

#### `vulnerabilities`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `cve_id` | `VARCHAR(30)` | FK -> `cve.id`, IDX |
| `internal_ref` | `VARCHAR(80)` |  |
| `title` | `VARCHAR(500)` | NOT NULL |
| `description` | `TEXT` |  |
| `source` | `VARCHAR(40)` | NOT NULL |
| `state` | `VARCHAR(30)` | NOT NULL |
| `severity` | `VARCHAR(20)` | IDX |
| `cvss_vector` | `VARCHAR(400)` |  |
| `cvss_version` | `VARCHAR(5)` |  |
| `cvss_score` | `FLOAT` |  |
| `epss_score` | `FLOAT` |  |
| `epss_percentile` | `FLOAT` |  |
| `kev` | `BOOLEAN` | NOT NULL |
| `risk_score` | `FLOAT` |  |
| `risk_level` | `VARCHAR(20)` |  |
| `triaged_by_id` | `UUID` | FK -> `users.id` |
| `triaged_at` | `TIMESTAMPTZ` |  |
| `triage_notes` | `TEXT` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_vulns_org_risk` (organization_id, risk_score), `ix_vulns_org_state` (organization_id, state)

*Composite unique:* `uq_vulnerabilities_organization_id` (organization_id, cve_id, internal_ref)

## Ticketing (ITSM)

Internal queue, counters, and external ITSM connectors.

Declared in `backend/veyrs/models/ticketing.py`.

#### `itsm_connectors`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `slug` | `VARCHAR(80)` | NOT NULL |
| `name` | `VARCHAR(200)` | NOT NULL |
| `system` | `VARCHAR(40)` | NOT NULL |
| `base_url` | `VARCHAR(600)` |  |
| `is_enabled` | `BOOLEAN` | NOT NULL |
| `credentials_enc` | `TEXT` | enc |
| `ticket_types` | `JSONB` | NOT NULL |
| `field_mapping` | `JSONB` | NOT NULL |
| `last_sync_at` | `TIMESTAMPTZ` |  |
| `last_pull_at` | `TIMESTAMPTZ` |  |
| `sync_interval_hours` | `INTEGER` | NOT NULL |
| `last_error` | `TEXT` |  |
| `inbound_enabled` | `BOOLEAN` | NOT NULL |
| `inbound_secret_enc` | `TEXT` | enc |
| `inbound_transitions` | `JSONB` | NOT NULL |
| `last_inbound_at` | `TIMESTAMPTZ` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_itsm_connectors_organization_id` (organization_id, slug)

#### `ticket_comments`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `ticket_id` | `UUID` | FK -> `tickets.id`, NOT NULL |
| `created_at` | `TIMESTAMPTZ` | NOT NULL |
| `author_id` | `UUID` | FK -> `users.id` |
| `author_label` | `VARCHAR(200)` | NOT NULL |
| `body` | `TEXT` | NOT NULL |
| `is_internal` | `BOOLEAN` | NOT NULL |
| `external_key` | `VARCHAR(120)` |  |
| `updated_at` | `TIMESTAMPTZ` |  |
| `edited_by_label` | `VARCHAR(200)` |  |
| `deleted_at` | `TIMESTAMPTZ` |  |
| `deleted_by_label` | `VARCHAR(200)` |  |
| `parent_id` | `UUID` | FK -> `ticket_comments.id` |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_ticket_comments_ticket` (ticket_id, created_at)

#### `ticket_counters`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `ticket_type` | `VARCHAR(30)` | NOT NULL |
| `last_value` | `INTEGER` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite unique:* `uq_ticket_counters_organization_id` (organization_id, ticket_type)

#### `ticket_events`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `ticket_id` | `UUID` | FK -> `tickets.id`, NOT NULL |
| `created_at` | `TIMESTAMPTZ` | NOT NULL |
| `actor_id` | `UUID` | FK -> `users.id` |
| `actor_label` | `VARCHAR(200)` | NOT NULL |
| `event` | `VARCHAR(60)` | NOT NULL |
| `details` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_ticket_events_ticket` (ticket_id, created_at)

#### `tickets`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `reference` | `VARCHAR(40)` | NOT NULL |
| `ticket_type` | `VARCHAR(30)` | NOT NULL |
| `state` | `VARCHAR(30)` | NOT NULL |
| `priority` | `VARCHAR(20)` | NOT NULL |
| `title` | `VARCHAR(500)` | NOT NULL |
| `description` | `TEXT` |  |
| `resolution` | `TEXT` |  |
| `assigned_team_id` | `UUID` | FK -> `teams.id` |
| `assigned_user_id` | `UUID` | FK -> `users.id` |
| `requested_by_id` | `UUID` | FK -> `users.id` |
| `approver_id` | `UUID` | FK -> `users.id` |
| `approved_at` | `TIMESTAMPTZ` |  |
| `approval_note` | `TEXT` |  |
| `finding_id` | `UUID` | FK -> `findings.id`, IDX |
| `vulnerability_id` | `UUID` | FK -> `vulnerabilities.id` |
| `asset_id` | `UUID` | FK -> `assets.id` |
| `business_service_id` | `UUID` | FK -> `business_services.id` |
| `parent_id` | `UUID` | FK -> `tickets.id` |
| `change_type` | `VARCHAR(20)` |  |
| `risk_of_change` | `VARCHAR(20)` |  |
| `scheduled_start` | `TIMESTAMPTZ` |  |
| `scheduled_end` | `TIMESTAMPTZ` |  |
| `implementation_plan` | `TEXT` |  |
| `rollback_plan` | `TEXT` |  |
| `due_at` | `TIMESTAMPTZ` |  |
| `sla_breached` | `BOOLEAN` | NOT NULL |
| `resolved_at` | `TIMESTAMPTZ` |  |
| `closed_at` | `TIMESTAMPTZ` |  |
| `external_system` | `VARCHAR(40)` |  |
| `external_key` | `VARCHAR(120)` |  |
| `external_url` | `VARCHAR(600)` |  |
| `external_state` | `VARCHAR(60)` |  |
| `external_synced_at` | `TIMESTAMPTZ` |  |
| `sync_direction` | `VARCHAR(20)` | NOT NULL |
| `labels` | `JSONB` | NOT NULL |
| `attributes` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_tickets_external` (external_system, external_key), `ix_tickets_org_state` (organization_id, state), `ix_tickets_org_type` (organization_id, ticket_type), `ix_tickets_org_vulnerability` (organization_id, vulnerability_id), `ix_tickets_parent_state` (parent_id, state)

*Composite unique:* `uq_tickets_organization_id` (organization_id, reference)

## SLA and escalation

Due dates, breach events and escalation chains.

Declared in `backend/veyrs/models/sla.py`.

#### `escalation_policies`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(200)` | NOT NULL |
| `slug` | `VARCHAR(80)` | NOT NULL |
| `description` | `TEXT` |  |
| `is_enabled` | `BOOLEAN` | NOT NULL |
| `is_default` | `BOOLEAN` | NOT NULL |
| `levels` | `JSONB` | NOT NULL |
| `targets` | `JSONB` | NOT NULL |
| `shared_from_id` | `UUID` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_escalation_policies_organization_id` (organization_id, slug)

#### `sla_events`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `finding_id` | `UUID` | FK -> `findings.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL |
| `event` | `VARCHAR(40)` | NOT NULL |
| `sla_policy_id` | `UUID` |  |
| `escalation_level` | `INTEGER` |  |
| `details` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_sla_events_org_time` (organization_id, created_at)

#### `sla_policies`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(200)` | NOT NULL |
| `slug` | `VARCHAR(80)` | NOT NULL |
| `description` | `TEXT` |  |
| `priority` | `INTEGER` | NOT NULL |
| `is_enabled` | `BOOLEAN` | NOT NULL |
| `is_default` | `BOOLEAN` | NOT NULL |
| `conditions` | `JSONB` | NOT NULL |
| `remediate_within_hours` | `INTEGER` | NOT NULL |
| `triage_within_hours` | `INTEGER` |  |
| `verify_within_hours` | `INTEGER` |  |
| `warn_at_percent` | `INTEGER` | NOT NULL |
| `business_hours_only` | `BOOLEAN` | NOT NULL |
| `escalation_policy_id` | `UUID` | FK -> `escalation_policies.id` |
| `shared_from_id` | `UUID` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_sla_policies_org_priority` (organization_id, priority)

*Composite unique:* `uq_sla_policies_organization_id` (organization_id, slug)

## Risk register

Security risks that are not attached to an asset, with their RACI.

Declared in `backend/veyrs/models/risk_register.py`.

#### `risk_register`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `code` | `VARCHAR(40)` | NOT NULL |
| `title` | `VARCHAR(300)` | NOT NULL |
| `description` | `TEXT` |  |
| `category` | `VARCHAR(60)` | IDX |
| `source` | `VARCHAR(40)` |  |
| `status` | `VARCHAR(30)` | NOT NULL |
| `treatment` | `VARCHAR(30)` | NOT NULL |
| `treatment_plan` | `TEXT` |  |
| `likelihood` | `INTEGER` |  |
| `impact` | `INTEGER` |  |
| `score` | `INTEGER` | IDX |
| `residual_likelihood` | `INTEGER` |  |
| `residual_impact` | `INTEGER` |  |
| `residual_score` | `INTEGER` | IDX |
| `identified_at` | `DATE` |  |
| `review_due_at` | `DATE` |  |
| `closed_at` | `TIMESTAMPTZ` |  |
| `closure_note` | `TEXT` |  |
| `tags` | `JSONB` | NOT NULL |
| `external_ref` | `VARCHAR(300)` |  |
| `created_by_id` | `UUID` | FK -> `users.id` |
| `updated_by_id` | `UUID` | FK -> `users.id` |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |
| `deleted_at` | `TIMESTAMPTZ` |  |

*Composite indexes:* `ix_risk_register_org_review` (organization_id, review_due_at), `ix_risk_register_org_status` (organization_id, status)

*Composite unique:* `uq_risk_register_organization_id` (organization_id, code)

#### `risk_register_events`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `risk_id` | `UUID` | FK -> `risk_register.id`, NOT NULL, IDX |
| `event` | `VARCHAR(40)` | NOT NULL |
| `actor_id` | `UUID` | FK -> `users.id` |
| `actor_label` | `VARCHAR(200)` | NOT NULL |
| `details` | `JSONB` | NOT NULL |
| `note` | `TEXT` |  |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_risk_register_events_risk` (risk_id, created_at)

#### `risk_register_links`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `risk_id` | `UUID` | FK -> `risk_register.id`, NOT NULL, IDX |
| `object_type` | `VARCHAR(30)` | NOT NULL |
| `object_id` | `UUID` | NOT NULL |
| `label` | `VARCHAR(300)` |  |
| `note` | `VARCHAR(400)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_risk_register_links_object` (object_type, object_id)

*Composite unique:* `uq_risk_register_links_risk_id` (risk_id, object_type, object_id)

#### `risk_register_raci`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `risk_id` | `UUID` | FK -> `risk_register.id`, NOT NULL, IDX |
| `raci` | `VARCHAR(1)` | NOT NULL |
| `party_type` | `VARCHAR(10)` | NOT NULL |
| `team_id` | `UUID` | FK -> `teams.id` |
| `user_id` | `UUID` | FK -> `users.id` |
| `note` | `VARCHAR(400)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Named single-column indexes:* `ix_risk_register_raci_team` (team_id), `ix_risk_register_raci_user` (user_id), `uq_risk_register_one_accountable` (risk_id) [unique; partial: raci = 'A']

*Composite unique:* `uq_risk_register_raci_risk_id` (risk_id, raci, team_id, user_id)

## Workflow and notifications

Rules, runs, templates, deliveries, webhooks.

Declared in `backend/veyrs/models/workflow.py`.

#### `notification_preferences`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `user_id` | `UUID` | FK -> `users.id`, NOT NULL |
| `event` | `VARCHAR(60)` | NOT NULL |
| `email` | `BOOLEAN` | NOT NULL |
| `in_app` | `BOOLEAN` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite unique:* `uq_notification_preferences_organization_id` (organization_id, user_id, event)

#### `notification_templates`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `slug` | `VARCHAR(80)` | NOT NULL |
| `locale` | `VARCHAR(5)` | NOT NULL |
| `subject` | `VARCHAR(300)` | NOT NULL |
| `body` | `TEXT` | NOT NULL |
| `body_html` | `TEXT` |  |
| `is_builtin` | `BOOLEAN` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_notification_templates_organization_id` (organization_id, slug, locale)

#### `notifications`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `created_at` | `TIMESTAMPTZ` | NOT NULL |
| `channel` | `VARCHAR(20)` | NOT NULL |
| `event` | `VARCHAR(60)` | NOT NULL |
| `subject` | `VARCHAR(300)` | NOT NULL |
| `body` | `TEXT` | NOT NULL |
| `locale` | `VARCHAR(5)` | NOT NULL |
| `recipient_user_id` | `UUID` | FK -> `users.id` |
| `recipient_team_id` | `UUID` | FK -> `teams.id` |
| `recipient_address` | `VARCHAR(320)` |  |
| `finding_id` | `UUID` |  |
| `ticket_id` | `UUID` |  |
| `status` | `VARCHAR(20)` | NOT NULL |
| `attempts` | `INTEGER` | NOT NULL |
| `sent_at` | `TIMESTAMPTZ` |  |
| `read_at` | `TIMESTAMPTZ` |  |
| `error` | `TEXT` |  |
| `payload` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_notifications_org_status` (organization_id, status), `ix_notifications_recipient` (recipient_user_id, read_at)

#### `webhook_endpoints`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `slug` | `VARCHAR(80)` | NOT NULL |
| `name` | `VARCHAR(200)` | NOT NULL |
| `url` | `VARCHAR(1000)` | NOT NULL |
| `is_enabled` | `BOOLEAN` | NOT NULL |
| `events` | `JSONB` | NOT NULL |
| `secret_enc` | `TEXT` | enc |
| `last_status` | `INTEGER` |  |
| `last_error` | `TEXT` |  |
| `last_sent_at` | `TIMESTAMPTZ` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_webhook_endpoints_organization_id` (organization_id, slug)

#### `workflow_definitions`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `slug` | `VARCHAR(80)` | NOT NULL |
| `name` | `VARCHAR(200)` | NOT NULL |
| `description` | `TEXT` |  |
| `is_enabled` | `BOOLEAN` | NOT NULL |
| `trigger` | `VARCHAR(40)` | NOT NULL |
| `conditions` | `JSONB` | NOT NULL |
| `steps` | `JSONB` | NOT NULL |
| `stop_on_error` | `BOOLEAN` | NOT NULL |
| `run_count` | `INTEGER` | NOT NULL |
| `last_run_at` | `TIMESTAMPTZ` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_workflows_org_trigger` (organization_id, trigger)

*Composite unique:* `uq_workflow_definitions_organization_id` (organization_id, slug)

#### `workflow_runs`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `definition_id` | `UUID` | FK -> `workflow_definitions.id`, NOT NULL |
| `trigger` | `VARCHAR(40)` | NOT NULL |
| `started_at` | `TIMESTAMPTZ` | NOT NULL |
| `finished_at` | `TIMESTAMPTZ` |  |
| `status` | `VARCHAR(20)` | NOT NULL |
| `finding_id` | `UUID` |  |
| `ticket_id` | `UUID` |  |
| `context` | `JSONB` | NOT NULL |
| `step_results` | `JSONB` | NOT NULL |
| `error` | `TEXT` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_workflow_runs_org_time` (organization_id, started_at)

## Compliance

Frameworks, controls, implementations, evidence, assessments.

Declared in `backend/veyrs/models/compliance.py`.

#### `assessment_gaps`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `assessment_id` | `UUID` | FK -> `compliance_assessments.id`, NOT NULL |
| `control_id` | `UUID` | FK -> `compliance_controls.id` |
| `severity` | `VARCHAR(20)` | NOT NULL |
| `title` | `VARCHAR(400)` | NOT NULL |
| `detail` | `TEXT` |  |
| `remediation_plan` | `TEXT` |  |
| `due_date` | `DATE` |  |
| `ticket_id` | `UUID` | FK -> `tickets.id` |
| `closed_at` | `TIMESTAMPTZ` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

#### `compliance_assessments`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `framework_id` | `UUID` | FK -> `compliance_frameworks.id`, NOT NULL |
| `name` | `VARCHAR(240)` | NOT NULL |
| `status` | `VARCHAR(20)` | NOT NULL |
| `scope` | `TEXT` |  |
| `assessor` | `VARCHAR(200)` |  |
| `started_on` | `DATE` |  |
| `completed_on` | `DATE` |  |
| `snapshot` | `JSONB` | NOT NULL |
| `summary` | `TEXT` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_assessments_org_framework` (organization_id, framework_id)

#### `compliance_controls`

*Isolation:* **global**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `framework_id` | `UUID` | FK -> `compliance_frameworks.id`, NOT NULL |
| `ref` | `VARCHAR(40)` | NOT NULL |
| `title` | `VARCHAR(400)` | NOT NULL |
| `normative_text` | `TEXT` |  |
| `veyrs_guidance` | `TEXT` |  |
| `theme` | `VARCHAR(120)` |  |
| `parent_ref` | `VARCHAR(40)` |  |
| `sort_order` | `INTEGER` | NOT NULL |
| `crosswalk` | `JSONB` | NOT NULL |
| `automation_signal` | `VARCHAR(60)` |  |

*Composite indexes:* `ix_controls_framework_ref` (framework_id, ref)

*Composite unique:* `uq_compliance_controls_framework_id` (framework_id, ref)

#### `compliance_evidence`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `implementation_id` | `UUID` | FK -> `control_implementations.id` |
| `kind` | `VARCHAR(30)` | NOT NULL |
| `title` | `VARCHAR(300)` | NOT NULL |
| `summary` | `TEXT` |  |
| `document_id` | `UUID` | FK -> `documents.id` |
| `ticket_id` | `UUID` | FK -> `tickets.id` |
| `finding_id` | `UUID` | FK -> `findings.id` |
| `asset_id` | `UUID` | FK -> `assets.id` |
| `external_url` | `VARCHAR(1000)` |  |
| `payload` | `JSONB` | NOT NULL |
| `collected_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `collected_by_id` | `UUID` | FK -> `users.id` |
| `valid_until` | `DATE` |  |
| `content_hash` | `VARCHAR(64)` |  |
| `is_automated` | `BOOLEAN` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_evidence_collected` (organization_id, collected_at), `ix_evidence_org_control` (organization_id, implementation_id)

#### `compliance_frameworks`

*Isolation:* **global**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `slug` | `VARCHAR(60)` | NOT NULL, IDX |
| `name` | `VARCHAR(200)` | NOT NULL |
| `version` | `VARCHAR(40)` | NOT NULL |
| `publisher` | `VARCHAR(120)` | NOT NULL |
| `description` | `TEXT` |  |
| `source_url` | `VARCHAR(500)` |  |
| `licence_note` | `TEXT` |  |
| `is_partial` | `BOOLEAN` | NOT NULL |
| `official_control_count` | `INTEGER` |  |
| `is_builtin` | `BOOLEAN` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, IDX |

#### `control_implementations`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `control_id` | `UUID` | FK -> `compliance_controls.id`, NOT NULL |
| `status` | `VARCHAR(20)` | NOT NULL |
| `owner_id` | `UUID` | FK -> `users.id` |
| `team_id` | `UUID` | FK -> `teams.id` |
| `statement` | `TEXT` |  |
| `justification` | `TEXT` |  |
| `review_period_days` | `INTEGER` | NOT NULL |
| `last_reviewed_at` | `TIMESTAMPTZ` |  |
| `next_review_at` | `TIMESTAMPTZ` | IDX |
| `automated_result` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_ctrl_impl_org_status` (organization_id, status)

*Composite unique:* `uq_control_implementations_organization_id` (organization_id, control_id)

#### `control_risk_links`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `control_id` | `UUID` | FK -> `compliance_controls.id`, NOT NULL |
| `object_type` | `VARCHAR(30)` | NOT NULL |
| `object_id` | `VARCHAR(80)` | NOT NULL |
| `rationale` | `TEXT` |  |
| `linked_by_id` | `UUID` | FK -> `users.id` |
| `is_automatic` | `BOOLEAN` | NOT NULL |
| `confidence` | `FLOAT` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_ctrl_link_org_control` (organization_id, control_id)

*Composite unique:* `uq_control_risk_links_organization_id` (organization_id, control_id, object_type, object_id)

## Knowledge and documents

Runbooks, revisions, documents, threat sources.

Declared in `backend/veyrs/models/knowledge.py`.

#### `document_chunks`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `document_id` | `UUID` | FK -> `documents.id`, NOT NULL |
| `ordinal` | `INTEGER` | NOT NULL |
| `text` | `TEXT` | NOT NULL |
| `tokens` | `INTEGER` | NOT NULL |
| `embedded` | `BOOLEAN` | NOT NULL |
| `vector_id` | `VARCHAR(80)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Named single-column indexes:* `ix_document_chunks_org` (organization_id)

*Composite unique:* `uq_document_chunks_document_id` (document_id, ordinal)

#### `documents`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `filename` | `VARCHAR(400)` | NOT NULL |
| `title` | `VARCHAR(400)` |  |
| `notes` | `TEXT` |  |
| `content_type` | `VARCHAR(120)` | NOT NULL |
| `source_url` | `VARCHAR(1000)` |  |
| `size_bytes` | `INTEGER` | NOT NULL |
| `content_hash` | `VARCHAR(64)` | NOT NULL |
| `storage_key` | `VARCHAR(600)` |  |
| `status` | `VARCHAR(20)` | NOT NULL |
| `error` | `TEXT` |  |
| `text_content` | `TEXT` |  |
| `page_count` | `INTEGER` |  |
| `ocr_used` | `BOOLEAN` | NOT NULL |
| `doc_class` | `VARCHAR(40)` |  |
| `extracted` | `JSONB` | NOT NULL |
| `cve_ids` | `JSONB` | NOT NULL |
| `manual_cve_ids` | `JSONB` | NOT NULL |
| `team_id` | `UUID` | FK -> `teams.id` |
| `vendor_id` | `UUID` | FK -> `vendors.id` |
| `uploaded_by_id` | `UUID` | FK -> `users.id` |
| `data_classification` | `VARCHAR(20)` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_documents_org_status` (organization_id, status)

*Composite unique:* `uq_documents_organization_id` (organization_id, content_hash)

#### `knowledge_articles`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `slug` | `VARCHAR(120)` | NOT NULL |
| `title` | `VARCHAR(400)` | NOT NULL |
| `kind` | `VARCHAR(40)` | NOT NULL |
| `body` | `TEXT` | NOT NULL |
| `summary` | `TEXT` |  |
| `locale` | `VARCHAR(5)` | NOT NULL |
| `version` | `INTEGER` | NOT NULL |
| `is_published` | `BOOLEAN` | NOT NULL |
| `required_permissions` | `JSONB` | NOT NULL |
| `tags` | `JSONB` | NOT NULL |
| `cve_ids` | `JSONB` | NOT NULL |
| `product_ids` | `JSONB` | NOT NULL |
| `cwe_ids` | `JSONB` | NOT NULL |
| `author_id` | `UUID` | FK -> `users.id` |
| `view_count` | `INTEGER` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_knowledge_org_kind` (organization_id, kind)

*Composite unique:* `uq_knowledge_articles_organization_id` (organization_id, slug)

#### `knowledge_revisions`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `article_id` | `UUID` | FK -> `knowledge_articles.id`, NOT NULL |
| `version` | `INTEGER` | NOT NULL |
| `title` | `VARCHAR(400)` | NOT NULL |
| `body` | `TEXT` | NOT NULL |
| `created_at` | `TIMESTAMPTZ` | NOT NULL |
| `author_id` | `UUID` | FK -> `users.id` |
| `change_note` | `TEXT` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_knowledge_revisions_article` (article_id, version)

*Composite unique:* `uq_knowledge_revisions_article_id` (article_id, version)

#### `threat_articles`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `source_id` | `UUID` | FK -> `threat_sources.id` |
| `external_id` | `VARCHAR(400)` |  |
| `url` | `VARCHAR(1000)` |  |
| `title` | `VARCHAR(600)` | NOT NULL |
| `summary` | `TEXT` |  |
| `body` | `TEXT` |  |
| `author` | `VARCHAR(200)` |  |
| `language` | `VARCHAR(5)` | NOT NULL |
| `published_at` | `TIMESTAMPTZ` |  |
| `content_hash` | `VARCHAR(64)` | NOT NULL |
| `cve_ids` | `JSONB` | NOT NULL |
| `product_ids` | `JSONB` | NOT NULL |
| `vendors` | `JSONB` | NOT NULL |
| `severity` | `VARCHAR(20)` |  |
| `confidence` | `FLOAT` | NOT NULL |
| `relevant_asset_count` | `INTEGER` | NOT NULL |
| `is_relevant` | `BOOLEAN` | NOT NULL, IDX |
| `read_by` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_threat_articles_org_published` (organization_id, published_at)

*Composite unique:* `uq_threat_articles_organization_id` (organization_id, content_hash)

#### `threat_sources`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `slug` | `VARCHAR(80)` | NOT NULL |
| `name` | `VARCHAR(200)` | NOT NULL |
| `kind` | `VARCHAR(30)` | NOT NULL |
| `url` | `VARCHAR(1000)` |  |
| `vendor_id` | `UUID` | FK -> `vendors.id` |
| `is_enabled` | `BOOLEAN` | NOT NULL |
| `trust` | `FLOAT` | NOT NULL |
| `credentials_enc` | `TEXT` | enc |
| `poll_interval_minutes` | `INTEGER` | NOT NULL |
| `last_polled_at` | `TIMESTAMPTZ` |  |
| `last_error` | `TEXT` |  |
| `tags` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_threat_sources_organization_id` (organization_id, slug)

## Integrations

Scanners, importers, external links, connector state.

Declared in `backend/veyrs/models/integration.py`.

#### `external_links`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `connector_id` | `UUID` | FK -> `itsm_connectors.id`, NOT NULL |
| `object_type` | `VARCHAR(30)` | NOT NULL |
| `object_id` | `VARCHAR(80)` | NOT NULL |
| `remote_id` | `VARCHAR(120)` | NOT NULL |
| `remote_key` | `VARCHAR(120)` |  |
| `remote_url` | `VARCHAR(1000)` |  |
| `remote_status` | `VARCHAR(60)` |  |
| `last_pushed_at` | `TIMESTAMPTZ` |  |
| `last_pulled_at` | `TIMESTAMPTZ` |  |
| `last_error` | `TEXT` |  |
| `payload_digest` | `VARCHAR(64)` |  |
| `is_active` | `BOOLEAN` | NOT NULL |
| `finding_id` | `UUID` | FK -> `findings.id`, IDX |
| `asset_id` | `UUID` | FK -> `assets.id`, IDX |
| `vulnerability_id` | `UUID` | FK -> `vulnerabilities.id` |
| `cve_id` | `VARCHAR(40)` | IDX |
| `summary` | `VARCHAR(500)` |  |
| `severity` | `VARCHAR(20)` |  |
| `risk_score` | `FLOAT` |  |
| `due_at` | `TIMESTAMPTZ` |  |
| `remote_created_at` | `TIMESTAMPTZ` |  |
| `remote_updated_at` | `TIMESTAMPTZ` |  |
| `remote_priority` | `VARCHAR(40)` |  |
| `remote_type` | `VARCHAR(60)` |  |
| `remote_assignee` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_external_links_remote` (organization_id, remote_id)

*Composite unique:* `uq_external_links_organization_id` (organization_id, connector_id, object_type, object_id)

#### `import_runs`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `source` | `VARCHAR(40)` | NOT NULL, IDX |
| `filename` | `VARCHAR(400)` |  |
| `content_hash` | `VARCHAR(64)` | IDX |
| `size_bytes` | `INTEGER` | NOT NULL |
| `status` | `VARCHAR(20)` | NOT NULL |
| `started_at` | `TIMESTAMPTZ` | NOT NULL |
| `finished_at` | `TIMESTAMPTZ` |  |
| `records_seen` | `INTEGER` | NOT NULL |
| `findings_created` | `INTEGER` | NOT NULL |
| `findings_updated` | `INTEGER` | NOT NULL |
| `assets_created` | `INTEGER` | NOT NULL |
| `records_rejected` | `INTEGER` | NOT NULL |
| `reject_reasons` | `JSONB` | NOT NULL |
| `reject_samples` | `JSONB` | NOT NULL |
| `stale_candidates` | `INTEGER` | NOT NULL |
| `findings_marked_absent` | `INTEGER` | NOT NULL |
| `findings_closed_absent` | `INTEGER` | NOT NULL |
| `endpoints_created` | `INTEGER` | NOT NULL |
| `inventory_hosts` | `INTEGER` | NOT NULL |
| `inventory_added` | `INTEGER` | NOT NULL |
| `inventory_updated` | `INTEGER` | NOT NULL |
| `inventory_unmatched` | `INTEGER` | NOT NULL |
| `engagement_id` | `UUID` | FK -> `engagements.id` |
| `test_id` | `UUID` | FK -> `scan_tests.id` |
| `dedupe_algorithm` | `VARCHAR(40)` |  |
| `options` | `JSONB` | NOT NULL |
| `error` | `TEXT` |  |
| `started_by_id` | `UUID` | FK -> `users.id` |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_import_runs_org_started` (organization_id, started_at)

#### `scanner_connectors`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `slug` | `VARCHAR(80)` | NOT NULL |
| `name` | `VARCHAR(200)` | NOT NULL |
| `driver` | `VARCHAR(40)` | NOT NULL |
| `base_url` | `VARCHAR(600)` |  |
| `is_enabled` | `BOOLEAN` | NOT NULL |
| `verify_tls` | `BOOLEAN` | NOT NULL |
| `credentials_enc` | `TEXT` | enc |
| `allowed_scans` | `JSONB` | NOT NULL |
| `engagement_id` | `UUID` | FK -> `engagements.id` |
| `create_assets` | `BOOLEAN` | NOT NULL |
| `close_absent` | `BOOLEAN` | NOT NULL |
| `absence_threshold` | `INTEGER` | NOT NULL |
| `min_severity` | `VARCHAR(20)` |  |
| `import_inventory` | `BOOLEAN` | NOT NULL |
| `inventory_from_plugin_output` | `BOOLEAN` | NOT NULL |
| `sync_state` | `JSONB` | NOT NULL |
| `last_sync_at` | `TIMESTAMPTZ` |  |
| `sync_interval_hours` | `INTEGER` | NOT NULL |
| `last_error` | `TEXT` |  |
| `last_run_id` | `UUID` | FK -> `import_runs.id` |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_scanner_connectors_organization_id` (organization_id, slug)

## Engagements

Pentest/assessment engagements and their findings.

Declared in `backend/veyrs/models/engagement.py`.

#### `endpoints`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `asset_id` | `UUID` | FK -> `assets.id` |
| `protocol` | `VARCHAR(20)` |  |
| `userinfo` | `VARCHAR(120)` |  |
| `host` | `VARCHAR(255)` | NOT NULL |
| `port` | `INTEGER` |  |
| `path` | `VARCHAR(1000)` |  |
| `query` | `VARCHAR(1000)` |  |
| `fragment` | `VARCHAR(500)` |  |
| `canonical` | `VARCHAR(2000)` | NOT NULL |
| `tags` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_endpoints_org_host` (organization_id, host)

*Named single-column indexes:* `ix_endpoints_asset` (asset_id)

*Composite unique:* `uq_endpoints_organization_id` (organization_id, canonical)

#### `engagements`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(200)` | NOT NULL |
| `slug` | `VARCHAR(120)` | NOT NULL |
| `description` | `TEXT` |  |
| `engagement_type` | `VARCHAR(20)` | NOT NULL |
| `status` | `VARCHAR(20)` | NOT NULL |
| `business_service_id` | `UUID` | FK -> `business_services.id` |
| `asset_group_id` | `UUID` | FK -> `asset_groups.id` |
| `target_start` | `DATE` |  |
| `target_end` | `DATE` |  |
| `started_at` | `TIMESTAMPTZ` |  |
| `completed_at` | `TIMESTAMPTZ` |  |
| `lead_user_id` | `UUID` | FK -> `users.id` |
| `version` | `VARCHAR(80)` |  |
| `branch_tag` | `VARCHAR(200)` |  |
| `commit_hash` | `VARCHAR(80)` |  |
| `build_id` | `VARCHAR(120)` |  |
| `dedupe_within_engagement` | `BOOLEAN` | NOT NULL |
| `tags` | `JSONB` | NOT NULL |
| `meta` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_engagements_org_status` (organization_id, status)

*Composite unique:* `uq_engagements_organization_id` (organization_id, slug)

#### `finding_endpoints`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `finding_id` | `UUID` | FK -> `findings.id`, NOT NULL |
| `endpoint_id` | `UUID` | FK -> `endpoints.id`, NOT NULL |
| `first_seen_at` | `TIMESTAMPTZ` | NOT NULL |
| `last_seen_at` | `TIMESTAMPTZ` | NOT NULL |
| `mitigated` | `BOOLEAN` | NOT NULL |
| `mitigated_at` | `TIMESTAMPTZ` |  |
| `mitigated_by_id` | `UUID` | FK -> `users.id` |
| `false_positive` | `BOOLEAN` | NOT NULL |
| `risk_accepted` | `BOOLEAN` | NOT NULL |
| `method` | `VARCHAR(10)` |  |
| `request` | `TEXT` |  |
| `response` | `TEXT` |  |
| `params` | `TEXT` |  |
| `param_location` | `VARCHAR(20)` |  |
| `website` | `VARCHAR(500)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Named single-column indexes:* `ix_finding_endpoints_endpoint` (endpoint_id)

*Composite unique:* `uq_finding_endpoints_organization_id` (organization_id, finding_id, endpoint_id)

#### `risk_acceptance_findings`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `acceptance_id` | `UUID` | FK -> `risk_acceptances.id`, NOT NULL |
| `finding_id` | `UUID` | FK -> `findings.id`, NOT NULL |
| `added_at` | `TIMESTAMPTZ` | NOT NULL |
| `previous_state` | `VARCHAR(30)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Named single-column indexes:* `ix_ra_findings_finding` (finding_id)

*Composite unique:* `uq_risk_acceptance_findings_organization_id` (organization_id, acceptance_id, finding_id)

#### `risk_acceptances`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(300)` | NOT NULL |
| `decision` | `VARCHAR(30)` | NOT NULL |
| `state` | `VARCHAR(20)` | NOT NULL |
| `reason` | `TEXT` | NOT NULL |
| `compensating_controls` | `TEXT` |  |
| `requested_by_id` | `UUID` | FK -> `users.id` |
| `approved_by_id` | `UUID` | FK -> `users.id` |
| `approved_at` | `TIMESTAMPTZ` |  |
| `decided_note` | `TEXT` |  |
| `expires_on` | `DATE` |  |
| `expiration_warned_at` | `TIMESTAMPTZ` |  |
| `expired_at` | `TIMESTAMPTZ` |  |
| `reactivate_on_expiry` | `BOOLEAN` | NOT NULL |
| `restart_sla_on_expiry` | `BOOLEAN` | NOT NULL |
| `proof_document_id` | `UUID` | FK -> `documents.id` |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_risk_acceptances_expiry` (organization_id, expires_on), `ix_risk_acceptances_org_state` (organization_id, state)

#### `scan_tests`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `engagement_id` | `UUID` | FK -> `engagements.id`, NOT NULL |
| `title` | `VARCHAR(300)` |  |
| `scanner` | `VARCHAR(60)` | NOT NULL |
| `environment` | `VARCHAR(30)` |  |
| `target_start` | `TIMESTAMPTZ` |  |
| `target_end` | `TIMESTAMPTZ` |  |
| `version` | `VARCHAR(80)` |  |
| `branch_tag` | `VARCHAR(200)` |  |
| `commit_hash` | `VARCHAR(80)` |  |
| `build_id` | `VARCHAR(120)` |  |
| `last_import_run_id` | `UUID` | FK -> `import_runs.id` |
| `reimport_count` | `INTEGER` | NOT NULL |
| `dedupe_config` | `JSONB` | NOT NULL |
| `meta` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_scan_tests_org_engagement` (organization_id, engagement_id), `ix_scan_tests_org_scanner` (organization_id, scanner)

#### `test_findings`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `test_id` | `UUID` | FK -> `scan_tests.id`, NOT NULL |
| `finding_id` | `UUID` | FK -> `findings.id`, NOT NULL |
| `status` | `VARCHAR(20)` | NOT NULL |
| `first_seen_at` | `TIMESTAMPTZ` | NOT NULL |
| `last_seen_at` | `TIMESTAMPTZ` | NOT NULL |
| `last_import_run_id` | `UUID` |  |
| `consecutive_absences` | `INTEGER` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_test_findings_test_status` (test_id, status)

*Named single-column indexes:* `ix_test_findings_finding` (finding_id)

*Composite unique:* `uq_test_findings_organization_id` (organization_id, test_id, finding_id)

## AI gateway

Providers, policy, conversations, messages.

Declared in `backend/veyrs/models/ai.py`.

#### `ai_conversations`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `user_id` | `UUID` | FK -> `users.id` |
| `title` | `VARCHAR(240)` | NOT NULL |
| `capability` | `VARCHAR(40)` | NOT NULL |
| `permission_snapshot` | `JSONB` | NOT NULL |
| `locale` | `VARCHAR(5)` | NOT NULL |
| `is_archived` | `BOOLEAN` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_ai_conv_org_user` (organization_id, user_id)

#### `ai_messages`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `conversation_id` | `UUID` | FK -> `ai_conversations.id`, NOT NULL |
| `role` | `VARCHAR(20)` | NOT NULL |
| `content` | `TEXT` | NOT NULL |
| `citations` | `JSONB` | NOT NULL |
| `provider` | `VARCHAR(60)` |  |
| `model` | `VARCHAR(160)` |  |
| `blocked` | `BOOLEAN` | NOT NULL |
| `block_reason` | `VARCHAR(200)` |  |
| `redactions` | `JSONB` | NOT NULL |
| `duration_ms` | `INTEGER` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_ai_messages_conv` (conversation_id, created_at)

#### `ai_policies`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `allow_external` | `BOOLEAN` | NOT NULL |
| `allow_local` | `BOOLEAN` | NOT NULL |
| `allowed_providers` | `JSONB` | NOT NULL |
| `allowed_models` | `JSONB` | NOT NULL |
| `max_external_classification` | `VARCHAR(20)` | NOT NULL |
| `max_local_classification` | `VARCHAR(20)` | NOT NULL |
| `redact_secrets` | `BOOLEAN` | NOT NULL |
| `redact_pii` | `BOOLEAN` | NOT NULL |
| `block_on_injection` | `BOOLEAN` | NOT NULL |
| `disabled_capabilities` | `JSONB` | NOT NULL |
| `max_prompt_chars` | `INTEGER` | NOT NULL |
| `daily_call_limit` | `INTEGER` | NOT NULL |
| `notes` | `TEXT` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

#### `ai_providers`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `slug` | `VARCHAR(60)` | NOT NULL |
| `name` | `VARCHAR(160)` | NOT NULL |
| `kind` | `VARCHAR(40)` | NOT NULL |
| `base_url` | `VARCHAR(500)` |  |
| `model` | `VARCHAR(160)` | NOT NULL |
| `is_external` | `BOOLEAN` | NOT NULL |
| `is_enabled` | `BOOLEAN` | NOT NULL |
| `is_default` | `BOOLEAN` | NOT NULL |
| `api_key_enc` | `TEXT` | enc |
| `auth_mode` | `VARCHAR(20)` |  |
| `auth_config` | `JSONB` |  |
| `auth_secret_enc` | `TEXT` | enc |
| `timeout_seconds` | `INTEGER` | NOT NULL |
| `direct` | `BOOLEAN` |  |
| `temperature` | `FLOAT` | NOT NULL |
| `max_output_tokens` | `INTEGER` | NOT NULL |
| `capabilities` | `JSONB` | NOT NULL |
| `last_error` | `TEXT` |  |
| `last_used_at` | `TIMESTAMPTZ` |  |
| `shared_from_id` | `UUID` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_ai_providers_org_enabled` (organization_id, is_enabled)

*Composite unique:* `uq_ai_providers_organization_id` (organization_id, slug)

## Execution agents

Scanner runners, their leases and jobs.

Declared in `backend/veyrs/models/agent.py`.

#### `agent_job_events`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `job_id` | `UUID` | FK -> `agent_jobs.id`, NOT NULL |
| `seq` | `INTEGER` | NOT NULL |
| `kind` | `VARCHAR(20)` | NOT NULL |
| `message` | `TEXT` |  |
| `data` | `JSONB` | NOT NULL |
| `created_at` | `TIMESTAMPTZ` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_agent_job_events_job_seq` (job_id, seq)

*Composite unique:* `uq_agent_job_events_organization_id` (organization_id, job_id, seq)

#### `agent_jobs`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `agent_id` | `UUID` | FK -> `exec_agents.id` |
| `requested_agent_id` | `UUID` | FK -> `exec_agents.id` |
| `tool` | `VARCHAR(60)` | NOT NULL |
| `target` | `VARCHAR(500)` | NOT NULL |
| `profile` | `VARCHAR(60)` |  |
| `params` | `JSONB` | NOT NULL |
| `engagement_id` | `UUID` | FK -> `engagements.id` |
| `test_id` | `UUID` | FK -> `scan_tests.id` |
| `asset_id` | `UUID` | FK -> `assets.id` |
| `state` | `VARCHAR(20)` | NOT NULL |
| `priority` | `INTEGER` | NOT NULL |
| `reason` | `TEXT` |  |
| `requested_by_id` | `UUID` | FK -> `users.id` |
| `lease_token` | `VARCHAR(64)` |  |
| `leased_at` | `TIMESTAMPTZ` |  |
| `lease_expires_at` | `TIMESTAMPTZ` |  |
| `attempts` | `INTEGER` | NOT NULL |
| `max_attempts` | `INTEGER` | NOT NULL |
| `started_at` | `TIMESTAMPTZ` |  |
| `finished_at` | `TIMESTAMPTZ` |  |
| `exit_code` | `INTEGER` |  |
| `error` | `TEXT` |  |
| `import_run_id` | `UUID` | FK -> `import_runs.id` |
| `output_bytes` | `INTEGER` |  |
| `output_sha256` | `VARCHAR(64)` |  |
| `last_event_seq` | `INTEGER` | NOT NULL |
| `meta` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_agent_jobs_agent_state` (agent_id, state), `ix_agent_jobs_org_state` (organization_id, state), `ix_agent_jobs_queue` (organization_id, state, priority)

#### `agent_tools`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `agent_id` | `UUID` | FK -> `exec_agents.id`, NOT NULL |
| `name` | `VARCHAR(60)` | NOT NULL |
| `tool_version` | `VARCHAR(60)` |  |
| `parser` | `VARCHAR(60)` |  |
| `enabled` | `BOOLEAN` | NOT NULL |
| `profiles` | `JSONB` | NOT NULL |
| `declared_at` | `TIMESTAMPTZ` |  |
| `meta` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_agent_tools_org_name` (organization_id, name)

*Composite unique:* `uq_agent_tools_organization_id` (organization_id, agent_id, name)

#### `exec_agents`

*Isolation:* **pre-auth**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(200)` | NOT NULL |
| `slug` | `VARCHAR(120)` | NOT NULL |
| `description` | `TEXT` |  |
| `token_prefix` | `VARCHAR(16)` | NOT NULL |
| `token_hash` | `VARCHAR(255)` | NOT NULL |
| `token_issued_at` | `TIMESTAMPTZ` |  |
| `status` | `VARCHAR(20)` | NOT NULL |
| `agent_version` | `VARCHAR(40)` |  |
| `hostname` | `VARCHAR(255)` |  |
| `platform` | `VARCHAR(120)` |  |
| `last_ip` | `VARCHAR(64)` |  |
| `last_heartbeat_at` | `TIMESTAMPTZ` |  |
| `allowed_targets` | `JSONB` | NOT NULL |
| `denied_targets` | `JSONB` | NOT NULL |
| `require_asset_match` | `BOOLEAN` | NOT NULL |
| `auto_enable_tools` | `BOOLEAN` | NOT NULL |
| `max_concurrency` | `INTEGER` | NOT NULL |
| `lease_seconds` | `INTEGER` | NOT NULL |
| `labels` | `JSONB` | NOT NULL |
| `meta` | `JSONB` | NOT NULL |
| `created_by_id` | `UUID` | FK -> `users.id` |
| `disabled_at` | `TIMESTAMPTZ` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_exec_agents_org_status` (organization_id, status)

*Composite unique:* `uq_exec_agents_organization_id` (organization_id, slug)

## Audit trails

Append-only: audit log, auth events, AI audit log.

Declared in `backend/veyrs/models/audit.py`.

#### `ai_audit_log`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `created_at` | `TIMESTAMPTZ` | NOT NULL |
| `organization_id` | `UUID` |  |
| `user_id` | `UUID` |  |
| `capability` | `VARCHAR(60)` | NOT NULL, IDX |
| `provider` | `VARCHAR(40)` | NOT NULL |
| `model` | `VARCHAR(120)` | NOT NULL |
| `external` | `BOOLEAN` | NOT NULL |
| `data_classification` | `VARCHAR(20)` | NOT NULL |
| `decision` | `VARCHAR(20)` | NOT NULL |
| `block_reason` | `VARCHAR(200)` |  |
| `prompt_tokens` | `INTEGER` |  |
| `completion_tokens` | `INTEGER` |  |
| `duration_ms` | `INTEGER` |  |
| `redactions` | `JSONB` | NOT NULL |
| `prompt_digest` | `VARCHAR(64)` |  |
| `notes` | `TEXT` |  |

*Composite indexes:* `ix_ai_audit_org_time` (organization_id, created_at)

#### `audit_log`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `organization_id` | `UUID` | FK -> `organizations.id`, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL |
| `actor_id` | `UUID` | FK -> `users.id` |
| `actor_label` | `VARCHAR(255)` | NOT NULL |
| `action` | `VARCHAR(80)` | NOT NULL, IDX |
| `object_type` | `VARCHAR(80)` | NOT NULL |
| `object_id` | `VARCHAR(80)` |  |
| `object_label` | `VARCHAR(255)` |  |
| `changes` | `JSONB` | NOT NULL |
| `correlation_id` | `VARCHAR(64)` | IDX |
| `ip_address` | `VARCHAR(64)` |  |
| `user_agent` | `VARCHAR(255)` |  |

*Composite indexes:* `ix_audit_object` (object_type, object_id), `ix_audit_org_time` (organization_id, created_at)

#### `auth_events`

*Isolation:* **app-only**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `created_at` | `TIMESTAMPTZ` | NOT NULL |
| `organization_id` | `UUID` |  |
| `user_id` | `UUID` |  |
| `email_attempted` | `VARCHAR(255)` | IDX |
| `event` | `VARCHAR(60)` | NOT NULL, IDX |
| `success` | `BOOLEAN` | NOT NULL |
| `reason` | `VARCHAR(160)` |  |
| `ip_address` | `VARCHAR(64)` | IDX |
| `user_agent` | `VARCHAR(255)` |  |
| `correlation_id` | `VARCHAR(64)` |  |

*Named single-column indexes:* `ix_auth_events_time` (created_at)

## Saved views

Per-user saved filters and column sets.

Declared in `backend/veyrs/models/views.py`.

#### `saved_views`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `owner_id` | `UUID` | FK -> `users.id`, NOT NULL |
| `entity` | `VARCHAR(30)` | NOT NULL |
| `name` | `VARCHAR(120)` | NOT NULL |
| `description` | `VARCHAR(400)` |  |
| `filters` | `JSONB` | NOT NULL |
| `is_shared` | `BOOLEAN` | NOT NULL |
| `is_pinned` | `BOOLEAN` | NOT NULL |
| `position` | `INTEGER` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_saved_views_org_entity` (organization_id, entity)

*Composite unique:* `uq_saved_views_owner_name` (organization_id, owner_id, entity, name)

## Upgrade paths

Operator-maintained vendor upgrade-path rules the fix plan applies.

Declared in `backend/veyrs/models/upgrade.py`.

#### `upgrade_path_rules`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `vendor` | `VARCHAR(200)` | NOT NULL |
| `product` | `VARCHAR(300)` | NOT NULL |
| `vendor_key` | `VARCHAR(200)` | NOT NULL |
| `product_key` | `VARCHAR(300)` | NOT NULL |
| `from_start_including` | `VARCHAR(120)` |  |
| `from_start_excluding` | `VARCHAR(120)` |  |
| `from_end_including` | `VARCHAR(120)` |  |
| `from_end_excluding` | `VARCHAR(120)` |  |
| `via_version` | `VARCHAR(120)` |  |
| `prerequisite` | `TEXT` |  |
| `source_url` | `VARCHAR(1000)` |  |
| `is_enabled` | `BOOLEAN` | NOT NULL |
| `created_by_id` | `UUID` | FK -> `users.id` |
| `shared_from_id` | `UUID` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_upgrade_path_rules_product` (organization_id, vendor_key, product_key)

## Report builder

Saved ad-hoc report specs, validated against the builder catalog on every run.

Declared in `backend/veyrs/models/report_queries.py`.

#### `report_queries`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `owner_id` | `UUID` | FK -> `users.id`, NOT NULL, IDX |
| `name` | `VARCHAR(120)` | NOT NULL |
| `description` | `VARCHAR(400)` |  |
| `spec` | `JSONB` | NOT NULL |
| `is_shared` | `BOOLEAN` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_report_queries_owner_name` (organization_id, owner_id, name)

## Advisory

Declared in `backend/veyrs/models/advisory.py`.

#### `vendor_advisories`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `reference` | `VARCHAR(120)` |  |
| `title` | `VARCHAR(500)` | NOT NULL |
| `vendor` | `VARCHAR(200)` |  |
| `product` | `VARCHAR(300)` |  |
| `cve_ids` | `JSONB` | NOT NULL |
| `cwe_ids` | `JSONB` | NOT NULL |
| `severity` | `VARCHAR(20)` |  |
| `cvss_vector` | `VARCHAR(400)` |  |
| `cvss_version` | `VARCHAR(5)` |  |
| `cvss_base_score` | `FLOAT` |  |
| `tlp` | `VARCHAR(20)` |  |
| `known_exploited` | `BOOLEAN` |  |
| `summary` | `TEXT` |  |
| `solution` | `TEXT` |  |
| `affected` | `JSONB` | NOT NULL |
| `source_text` | `TEXT` |  |
| `vulnerability_ids` | `JSONB` | NOT NULL |
| `created_by_id` | `UUID` | FK -> `users.id` |
| `created_by_label` | `VARCHAR(255)` |  |
| `last_checked_at` | `TIMESTAMPTZ` |  |
| `last_check` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_vendor_advisories_org_created` (organization_id, created_at)

## Appsec

Declared in `backend/veyrs/models/appsec.py`.

#### `code_ownership_rules`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `repository` | `VARCHAR(400)` | NOT NULL |
| `path_pattern` | `VARCHAR(500)` | NOT NULL |
| `team_id` | `UUID` | FK -> `teams.id` |
| `position` | `INTEGER` | NOT NULL |
| `source` | `VARCHAR(20)` | NOT NULL |
| `note` | `TEXT` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_code_ownership_rules_org_position` (organization_id, position)

## Background Jobs

Declared in `backend/veyrs/models/background_jobs.py`.

#### `background_jobs`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `requested_by_id` | `UUID` |  |
| `requested_by_label` | `VARCHAR(255)` |  |
| `method` | `VARCHAR(10)` | NOT NULL |
| `path` | `VARCHAR(500)` | NOT NULL |
| `title` | `VARCHAR(255)` | NOT NULL |
| `status` | `VARCHAR(16)` | NOT NULL |
| `progress` | `VARCHAR(500)` |  |
| `created_at` | `TIMESTAMPTZ` | NOT NULL |
| `started_at` | `TIMESTAMPTZ` |  |
| `finished_at` | `TIMESTAMPTZ` |  |
| `heartbeat_at` | `TIMESTAMPTZ` |  |
| `cancel_requested` | `BOOLEAN` | NOT NULL |
| `http_status` | `INTEGER` |  |
| `result_type` | `VARCHAR(120)` |  |
| `result_body` | `BLOB` |  |
| `error` | `TEXT` |  |
| `node` | `VARCHAR(255)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_background_jobs_org_created` (organization_id, created_at)

## Diagnostics

Declared in `backend/veyrs/models/diagnostics.py`.

#### `diagnostic_nodes`

*Isolation:* **global**

| Column | Type | Notes |
|---|---|---|
| `node` | `VARCHAR(255)` | PK |
| `role` | `VARCHAR(16)` | NOT NULL |
| `version` | `VARCHAR(32)` | NOT NULL |
| `commit` | `VARCHAR(64)` | NOT NULL |
| `collected_at` | `TIMESTAMPTZ` | NOT NULL |
| `report` | `JSONB` | NOT NULL |

## Jobs

Declared in `backend/veyrs/models/jobs.py`.

#### `job_runs`

*Isolation:* **global**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(120)` | NOT NULL |
| `module` | `VARCHAR(64)` | NOT NULL |
| `started_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `finished_at` | `TIMESTAMPTZ` |  |
| `status` | `VARCHAR(16)` | NOT NULL |
| `duration_ms` | `INTEGER` |  |
| `result` | `TEXT` |  |
| `error` | `TEXT` |  |
| `node` | `VARCHAR(255)` |  |

*Composite indexes:* `ix_job_runs_name_started` (name, started_at)

#### `job_state`

*Isolation:* **global**

| Column | Type | Notes |
|---|---|---|
| `name` | `VARCHAR(120)` | PK |
| `module` | `VARCHAR(64)` | NOT NULL |
| `last_started_at` | `TIMESTAMPTZ` |  |
| `last_finished_at` | `TIMESTAMPTZ` |  |
| `last_status` | `VARCHAR(16)` |  |
| `last_success_at` | `TIMESTAMPTZ` |  |
| `last_duration_ms` | `INTEGER` |  |
| `last_result` | `TEXT` |  |
| `last_error` | `TEXT` |  |
| `consecutive_errors` | `INTEGER` | NOT NULL |

## Models

Declared in `backend/veyrs/models/models.py`.

#### `ap_paths`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `snapshot_id` | `UUID` | FK -> `ap_snapshots.id`, NOT NULL |
| `rank` | `INTEGER` | NOT NULL |
| `entry` | `VARCHAR(300)` | NOT NULL |
| `target` | `VARCHAR(300)` | NOT NULL |
| `target_asset_id` | `UUID` |  |
| `nodes` | `JSONB` | NOT NULL |
| `edges` | `JSONB` | NOT NULL |
| `asset_ids` | `JSONB` | NOT NULL |
| `finding_ids` | `JSONB` | NOT NULL |
| `probability` | `FLOAT` | NOT NULL |
| `impact` | `FLOAT` | NOT NULL |
| `score` | `FLOAT` | NOT NULL |
| `confidence` | `VARCHAR(12)` | NOT NULL |
| `hops` | `INTEGER` | NOT NULL |
| `kinds` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_ap_paths_org_snapshot` (organization_id, snapshot_id, score)

#### `ap_relationships`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `src` | `VARCHAR(300)` | NOT NULL |
| `dst` | `VARCHAR(300)` | NOT NULL |
| `kind` | `VARCHAR(30)` | NOT NULL |
| `confidence` | `VARCHAR(12)` | NOT NULL |
| `evidence` | `TEXT` |  |
| `source` | `VARCHAR(40)` | NOT NULL |
| `created_by_label` | `VARCHAR(255)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_ap_rel_org_src` (organization_id, src)

*Composite unique:* `uq_ap_relationships_organization_id` (organization_id, src, dst, kind)

#### `ap_settings`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `values` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

#### `ap_snapshots`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `computed_at` | `TIMESTAMPTZ` | NOT NULL |
| `trigger` | `VARCHAR(20)` | NOT NULL |
| `duration_ms` | `INTEGER` | NOT NULL |
| `nodes` | `JSONB` | NOT NULL |
| `edges` | `JSONB` | NOT NULL |
| `stats` | `JSONB` | NOT NULL |
| `analyses` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_ap_snapshots_org_ts` (organization_id, computed_at)

#### `ap_zone_flows`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `src_zone_id` | `UUID` | FK -> `ap_zones.id`, NOT NULL |
| `dst_zone_id` | `UUID` | FK -> `ap_zones.id`, NOT NULL |
| `ports` | `JSONB` | NOT NULL |
| `note` | `TEXT` |  |
| `source` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_ap_zone_flows_organization_id` (organization_id, src_zone_id, dst_zone_id)

#### `ap_zones`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(120)` | NOT NULL |
| `kind` | `VARCHAR(20)` | NOT NULL |
| `cidrs` | `JSONB` | NOT NULL |
| `description` | `TEXT` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_ap_zones_organization_id` (organization_id, name)

#### `bizservice_components`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `service_id` | `UUID` | FK -> `business_services.id`, NOT NULL |
| `asset_id` | `UUID` | FK -> `assets.id`, NOT NULL |
| `role` | `VARCHAR(12)` | NOT NULL |
| `note` | `TEXT` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_bizsvc_comp_org_asset` (organization_id, asset_id)

*Composite unique:* `uq_bizservice_components_organization_id` (organization_id, service_id, asset_id)

#### `bizservice_dependencies`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `service_id` | `UUID` | FK -> `business_services.id`, NOT NULL |
| `depends_on_id` | `UUID` | FK -> `business_services.id`, NOT NULL |
| `kind` | `VARCHAR(8)` | NOT NULL |
| `note` | `TEXT` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_bizservice_dependencies_organization_id` (organization_id, service_id, depends_on_id)

#### `bizservice_health`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `service_id` | `UUID` | FK -> `business_services.id`, NOT NULL |
| `ts` | `TIMESTAMPTZ` | NOT NULL |
| `score` | `FLOAT` |  |
| `state` | `VARCHAR(10)` | NOT NULL |
| `classification` | `VARCHAR(24)` | NOT NULL |
| `available` | `BOOLEAN` |  |
| `kpis` | `JSONB` | NOT NULL |
| `evidence` | `JSONB` | NOT NULL |
| `reasoning` | `TEXT` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_bizsvc_health_org_svc_ts` (organization_id, service_id, ts)

#### `bizservice_kpi_samples`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `kpi_id` | `UUID` | FK -> `bizservice_kpis.id`, NOT NULL |
| `ts` | `TIMESTAMPTZ` | NOT NULL |
| `value` | `FLOAT` |  |
| `state` | `VARCHAR(10)` | NOT NULL |
| `error` | `TEXT` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_bizsvc_samples_org_kpi_ts` (organization_id, kpi_id, ts)

#### `bizservice_kpis`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `service_id` | `UUID` | FK -> `business_services.id`, NOT NULL |
| `name` | `VARCHAR(120)` | NOT NULL |
| `source` | `VARCHAR(12)` | NOT NULL |
| `query` | `TEXT` | NOT NULL |
| `unit` | `VARCHAR(20)` |  |
| `category` | `VARCHAR(16)` | NOT NULL |
| `direction` | `VARCHAR(6)` | NOT NULL |
| `warning` | `FLOAT` | NOT NULL |
| `critical` | `FLOAT` | NOT NULL |
| `weight` | `FLOAT` | NOT NULL |
| `window_minutes` | `INTEGER` | NOT NULL |
| `interval_seconds` | `INTEGER` | NOT NULL |
| `enabled` | `BOOLEAN` | NOT NULL |
| `last_value` | `FLOAT` |  |
| `last_state` | `VARCHAR(10)` | NOT NULL |
| `last_evaluated_at` | `TIMESTAMPTZ` |  |
| `last_error` | `TEXT` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_bizservice_kpis_organization_id` (organization_id, service_id, name)

#### `bizservice_profiles`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `service_id` | `UUID` | FK -> `business_services.id`, NOT NULL |
| `data_sensitivity` | `VARCHAR(20)` | NOT NULL |
| `owner_label` | `VARCHAR(200)` |  |
| `availability_target` | `FLOAT` |  |
| `tags` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_bizservice_profiles_organization_id` (organization_id, service_id)

#### `bizservice_settings`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `values` | `JSONB` | NOT NULL |
| `metrics_token_enc` | `TEXT` | enc |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

#### `case_events`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `case_id` | `UUID` | FK -> `cases.id`, NOT NULL |
| `kind` | `VARCHAR(30)` | NOT NULL |
| `summary` | `TEXT` | NOT NULL |
| `details` | `JSONB` | NOT NULL |
| `actor_id` | `UUID` |  |
| `actor_label` | `VARCHAR(200)` | NOT NULL |
| `created_at` | `TIMESTAMPTZ` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_case_events_case` (case_id, created_at)

#### `case_evidence`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `case_id` | `UUID` | FK -> `cases.id`, NOT NULL |
| `filename` | `VARCHAR(400)` | NOT NULL |
| `content_type` | `VARCHAR(120)` | NOT NULL |
| `size_bytes` | `BIGINT` | NOT NULL |
| `sha256` | `VARCHAR(64)` | NOT NULL |
| `data` | `BLOB` | NOT NULL |
| `description` | `TEXT` | NOT NULL |
| `text_preview` | `TEXT` |  |
| `uploaded_by_id` | `UUID` |  |
| `uploaded_by_label` | `VARCHAR(200)` | NOT NULL |
| `withdrawn_at` | `TIMESTAMPTZ` |  |
| `withdrawn_reason` | `TEXT` |  |
| `created_at` | `TIMESTAMPTZ` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_case_evidence_case` (case_id, created_at)

#### `case_links`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `case_id` | `UUID` | FK -> `cases.id`, NOT NULL |
| `kind` | `VARCHAR(30)` | NOT NULL |
| `ref_id` | `VARCHAR(200)` | NOT NULL |
| `label` | `VARCHAR(500)` |  |
| `note` | `TEXT` | NOT NULL |
| `created_by_label` | `VARCHAR(200)` |  |
| `created_at` | `TIMESTAMPTZ` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_case_links_org_ref` (organization_id, kind, ref_id)

*Composite unique:* `uq_case_links_case_kind_ref` (case_id, kind, ref_id)

#### `case_notes`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `case_id` | `UUID` | FK -> `cases.id`, NOT NULL |
| `body` | `TEXT` | NOT NULL |
| `supersedes_id` | `UUID` |  |
| `author_id` | `UUID` |  |
| `author_label` | `VARCHAR(200)` | NOT NULL |
| `created_at` | `TIMESTAMPTZ` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_case_notes_case` (case_id, created_at)

#### `case_observables`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `case_id` | `UUID` | FK -> `cases.id`, NOT NULL |
| `type` | `VARCHAR(20)` | NOT NULL |
| `value` | `VARCHAR(2000)` | NOT NULL |
| `description` | `TEXT` | NOT NULL |
| `ioc` | `BOOLEAN` | NOT NULL |
| `sighted` | `BOOLEAN` | NOT NULL |
| `tlp` | `VARCHAR(20)` | NOT NULL |
| `tags` | `JSONB` | NOT NULL |
| `source` | `VARCHAR(40)` | NOT NULL |
| `tip_matches` | `JSONB` |  |
| `tip_checked_at` | `TIMESTAMPTZ` |  |
| `created_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_case_observables_org_value` (organization_id, value)

*Composite unique:* `uq_case_observables_case_type_value` (case_id, type, value)

#### `case_reviews`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `case_id` | `UUID` | FK -> `cases.id`, NOT NULL |
| `summary` | `TEXT` | NOT NULL |
| `root_cause` | `TEXT` | NOT NULL |
| `lessons_learned` | `TEXT` | NOT NULL |
| `went_well` | `TEXT` | NOT NULL |
| `went_wrong` | `TEXT` | NOT NULL |
| `actions` | `JSONB` | NOT NULL |
| `completed_at` | `TIMESTAMPTZ` |  |
| `completed_by_label` | `VARCHAR(200)` |  |
| `updated_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

#### `case_settings`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `values` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

#### `case_tasks`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `case_id` | `UUID` | FK -> `cases.id`, NOT NULL |
| `title` | `VARCHAR(300)` | NOT NULL |
| `description` | `TEXT` | NOT NULL |
| `status` | `VARCHAR(20)` | NOT NULL |
| `assignee_id` | `UUID` |  |
| `assignee_label` | `VARCHAR(200)` |  |
| `due_at` | `TIMESTAMPTZ` |  |
| `completed_at` | `TIMESTAMPTZ` |  |
| `position` | `INTEGER` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_case_tasks_case` (case_id, position)

#### `cases`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `number` | `BIGINT` | NOT NULL |
| `title` | `VARCHAR(500)` | NOT NULL |
| `description` | `TEXT` | NOT NULL |
| `severity` | `VARCHAR(20)` | NOT NULL |
| `priority` | `VARCHAR(4)` | NOT NULL |
| `status` | `VARCHAR(20)` | NOT NULL |
| `resolution` | `VARCHAR(30)` |  |
| `resolution_note` | `TEXT` |  |
| `owner_id` | `UUID` |  |
| `owner_label` | `VARCHAR(200)` |  |
| `assignee_id` | `UUID` |  |
| `assignee_label` | `VARCHAR(200)` |  |
| `team_id` | `UUID` |  |
| `tlp` | `VARCHAR(20)` | NOT NULL |
| `pap` | `VARCHAR(20)` | NOT NULL |
| `tags` | `JSONB` | NOT NULL |
| `source_kind` | `VARCHAR(40)` | NOT NULL |
| `source_id` | `VARCHAR(200)` |  |
| `entities` | `JSONB` | NOT NULL |
| `evidence` | `JSONB` | NOT NULL |
| `auto_grouped` | `BOOLEAN` | NOT NULL |
| `ack_due_at` | `TIMESTAMPTZ` |  |
| `resolve_due_at` | `TIMESTAMPTZ` |  |
| `acknowledged_at` | `TIMESTAMPTZ` |  |
| `resolved_at` | `TIMESTAMPTZ` |  |
| `closed_at` | `TIMESTAMPTZ` |  |
| `sla_ack_breached` | `BOOLEAN` | NOT NULL |
| `sla_resolve_breached` | `BOOLEAN` | NOT NULL |
| `escalation_level` | `INTEGER` | NOT NULL |
| `escalated_at` | `TIMESTAMPTZ` |  |
| `merged_into_id` | `UUID` |  |
| `last_activity_at` | `TIMESTAMPTZ` | NOT NULL |
| `created_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_cases_org_status` (organization_id, status, last_activity_at)

*Composite unique:* `uq_cases_org_number` (organization_id, number)

#### `change_approvals`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `change_id` | `UUID` | FK -> `change_requests.id`, NOT NULL |
| `approver_kind` | `VARCHAR(10)` | NOT NULL |
| `approver_value` | `VARCHAR(200)` | NOT NULL |
| `decision` | `VARCHAR(20)` | NOT NULL |
| `decided_by_id` | `UUID` |  |
| `decided_by_label` | `VARCHAR(200)` |  |
| `decided_at` | `TIMESTAMPTZ` |  |
| `comment` | `TEXT` |  |
| `created_at` | `TIMESTAMPTZ` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_change_approvals_org_decision` (organization_id, decision)

*Named single-column indexes:* `ix_change_approvals_change` (change_id)

#### `change_events`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `change_id` | `UUID` | FK -> `change_requests.id`, NOT NULL |
| `event` | `VARCHAR(40)` | NOT NULL |
| `from_state` | `VARCHAR(20)` |  |
| `to_state` | `VARCHAR(20)` |  |
| `actor_label` | `VARCHAR(200)` | NOT NULL |
| `details` | `JSONB` | NOT NULL |
| `created_at` | `TIMESTAMPTZ` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_change_events_change` (change_id, created_at)

#### `change_policies`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `change_type` | `VARCHAR(20)` | NOT NULL |
| `approvers` | `JSONB` | NOT NULL |
| `min_approvals` | `INTEGER` | NOT NULL |
| `auto_approve` | `BOOLEAN` | NOT NULL |
| `require_window` | `BOOLEAN` | NOT NULL |
| `require_approved_scripts` | `BOOLEAN` | NOT NULL |
| `updated_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_change_policies_org_type` (organization_id, change_type)

#### `change_requests`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `reference` | `VARCHAR(30)` | NOT NULL |
| `title` | `VARCHAR(300)` | NOT NULL |
| `description` | `TEXT` |  |
| `change_type` | `VARCHAR(20)` | NOT NULL |
| `state` | `VARCHAR(20)` | NOT NULL |
| `risk_level` | `VARCHAR(20)` |  |
| `risk_score` | `INTEGER` |  |
| `risk_factors` | `JSONB` | NOT NULL |
| `risk_override` | `VARCHAR(20)` |  |
| `impact` | `JSONB` | NOT NULL |
| `implementation_plan` | `TEXT` |  |
| `backout_plan` | `TEXT` |  |
| `verification_plan` | `JSONB` | NOT NULL |
| `emergency_justification` | `TEXT` |  |
| `asset_ids` | `JSONB` | NOT NULL |
| `finding_ids` | `JSONB` | NOT NULL |
| `ticket_ids` | `JSONB` | NOT NULL |
| `script_ids` | `JSONB` | NOT NULL |
| `ticket_id` | `UUID` |  |
| `scheduled_start` | `TIMESTAMPTZ` |  |
| `scheduled_end` | `TIMESTAMPTZ` |  |
| `window_id` | `UUID` |  |
| `outside_window` | `BOOLEAN` | NOT NULL |
| `post_review_required` | `BOOLEAN` | NOT NULL |
| `requested_by_id` | `UUID` |  |
| `requested_by_label` | `VARCHAR(200)` | NOT NULL |
| `implementer_label` | `VARCHAR(200)` |  |
| `implemented_at` | `TIMESTAMPTZ` |  |
| `verification_jobs` | `JSONB` | NOT NULL |
| `verification_result` | `JSONB` | NOT NULL |
| `verified_at` | `TIMESTAMPTZ` |  |
| `closed_at` | `TIMESTAMPTZ` |  |
| `review_notes` | `TEXT` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_change_requests_org_start` (organization_id, scheduled_start), `ix_change_requests_org_state` (organization_id, state)

*Composite unique:* `uq_change_requests_org_reference` (organization_id, reference)

#### `cloud_analyses`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `kind` | `VARCHAR(30)` | NOT NULL |
| `origin` | `VARCHAR(20)` | NOT NULL |
| `label` | `VARCHAR(300)` | NOT NULL |
| `cluster_id` | `UUID` | FK -> `cloud_clusters.id` |
| `asset_id` | `UUID` | FK -> `assets.id` |
| `summary` | `JSONB` | NOT NULL |
| `detections` | `JSONB` | NOT NULL |
| `findings_created` | `INTEGER` | NOT NULL |
| `findings_updated` | `INTEGER` | NOT NULL |
| `created_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_cloud_analyses_org_created` (organization_id, created_at)

#### `cloud_clusters`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(160)` | NOT NULL |
| `server_url` | `VARCHAR(500)` | NOT NULL |
| `token_enc` | `TEXT` | enc |
| `ca_pem` | `TEXT` |  |
| `verify_tls` | `BOOLEAN` | NOT NULL |
| `asset_id` | `UUID` | FK -> `assets.id` |
| `collect_interval_hours` | `INTEGER` | NOT NULL |
| `include_system_namespaces` | `BOOLEAN` | NOT NULL |
| `enabled` | `BOOLEAN` | NOT NULL |
| `last_collected_at` | `TIMESTAMPTZ` |  |
| `last_status` | `VARCHAR(20)` | NOT NULL |
| `last_error` | `TEXT` |  |
| `last_analysis_id` | `UUID` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_cloud_clusters_org_name` (organization_id, name)

#### `cloud_posture_runs`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `source` | `VARCHAR(40)` | NOT NULL |
| `filename` | `VARCHAR(400)` |  |
| `import_run_id` | `UUID` | FK -> `import_runs.id` |
| `status` | `VARCHAR(20)` | NOT NULL |
| `target_asset` | `VARCHAR(300)` |  |
| `summary` | `JSONB` | NOT NULL |
| `findings_created` | `INTEGER` | NOT NULL |
| `findings_updated` | `INTEGER` | NOT NULL |
| `records_rejected` | `INTEGER` | NOT NULL |
| `error` | `TEXT` |  |
| `created_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_cloud_posture_runs_org_created` (organization_id, created_at)

#### `dashboard_layouts`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `owner_id` | `UUID` | FK -> `users.id` |
| `name` | `VARCHAR(120)` | NOT NULL |
| `description` | `TEXT` |  |
| `base` | `VARCHAR(40)` |  |
| `widgets` | `JSONB` | NOT NULL |
| `created_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_dashboard_layouts_org_owner` (organization_id, owner_id)

#### `detection_alert_events`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `alert_id` | `UUID` | FK -> `detection_alerts.id`, NOT NULL |
| `kind` | `VARCHAR(30)` | NOT NULL |
| `from_status` | `VARCHAR(20)` |  |
| `to_status` | `VARCHAR(20)` |  |
| `note` | `TEXT` | NOT NULL |
| `details` | `JSONB` | NOT NULL |
| `actor_id` | `UUID` |  |
| `actor_label` | `VARCHAR(200)` |  |
| `created_at` | `TIMESTAMPTZ` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_detection_alert_events_alert` (alert_id, created_at)

#### `detection_alerts`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `number` | `BIGINT` | NOT NULL |
| `title` | `VARCHAR(500)` | NOT NULL |
| `description` | `TEXT` | NOT NULL |
| `severity` | `VARCHAR(20)` | NOT NULL |
| `status` | `VARCHAR(20)` | NOT NULL |
| `resolution` | `VARCHAR(30)` |  |
| `source_kind` | `VARCHAR(40)` | NOT NULL |
| `source_id` | `VARCHAR(200)` | NOT NULL |
| `rule_id` | `UUID` |  |
| `rule_version` | `INTEGER` |  |
| `entities` | `JSONB` | NOT NULL |
| `evidence` | `JSONB` | NOT NULL |
| `technique_ids` | `JSONB` | NOT NULL |
| `dedupe_key` | `VARCHAR(300)` |  |
| `occurrence_count` | `BIGINT` | NOT NULL |
| `event_count` | `BIGINT` | NOT NULL |
| `first_seen_at` | `TIMESTAMPTZ` | NOT NULL |
| `last_seen_at` | `TIMESTAMPTZ` | NOT NULL |
| `assignee_id` | `UUID` |  |
| `assignee_label` | `VARCHAR(200)` |  |
| `case_id` | `UUID` |  |
| `acknowledged_at` | `TIMESTAMPTZ` |  |
| `resolved_at` | `TIMESTAMPTZ` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_detection_alerts_org_created` (organization_id, created_at), `ix_detection_alerts_org_dedupe` (organization_id, dedupe_key, last_seen_at), `ix_detection_alerts_org_status` (organization_id, status, last_seen_at)

#### `detection_exceptions`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `rule_id` | `UUID` | FK -> `detection_rules.id` |
| `conditions` | `JSONB` | NOT NULL |
| `reason` | `TEXT` | NOT NULL |
| `expires_at` | `TIMESTAMPTZ` | NOT NULL |
| `hit_count` | `BIGINT` | NOT NULL |
| `last_hit_at` | `TIMESTAMPTZ` |  |
| `created_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

#### `detection_hits`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `rule_id` | `UUID` | FK -> `detection_rules.id`, NOT NULL |
| `rule_key` | `VARCHAR(120)` | NOT NULL |
| `rule_type` | `VARCHAR(20)` | NOT NULL |
| `version` | `INTEGER` |  |
| `group_key` | `VARCHAR(64)` | NOT NULL |
| `group_values` | `JSONB` | NOT NULL |
| `entities` | `JSONB` | NOT NULL |
| `value` | `FLOAT` | NOT NULL |
| `event_count` | `BIGINT` | NOT NULL |
| `first_ts` | `TIMESTAMPTZ` |  |
| `last_ts` | `TIMESTAMPTZ` |  |
| `events` | `JSONB` | NOT NULL |
| `context` | `JSONB` | NOT NULL |
| `suppressed_by` | `VARCHAR(80)` |  |
| `alert_id` | `UUID` |  |
| `updates` | `INTEGER` | NOT NULL |
| `created_at` | `TIMESTAMPTZ` | NOT NULL |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_detection_hits_org_created` (organization_id, created_at), `ix_detection_hits_org_last` (organization_id, last_ts), `ix_detection_hits_rule_group` (rule_id, group_key, last_ts)

#### `detection_rule_events`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `rule_id` | `UUID` | FK -> `detection_rules.id`, NOT NULL |
| `action` | `VARCHAR(40)` | NOT NULL |
| `from_status` | `VARCHAR(20)` |  |
| `to_status` | `VARCHAR(20)` |  |
| `version` | `INTEGER` |  |
| `note` | `TEXT` | NOT NULL |
| `actor_id` | `UUID` |  |
| `actor_label` | `VARCHAR(200)` |  |
| `created_at` | `TIMESTAMPTZ` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_detection_rule_events_rule` (rule_id, created_at)

#### `detection_rule_runs`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `rule_id` | `UUID` | FK -> `detection_rules.id`, NOT NULL |
| `version` | `INTEGER` |  |
| `started_at` | `TIMESTAMPTZ` | NOT NULL |
| `window_start` | `TIMESTAMPTZ` |  |
| `window_end` | `TIMESTAMPTZ` |  |
| `status` | `VARCHAR(20)` | NOT NULL |
| `runtime_ms` | `FLOAT` | NOT NULL |
| `rows_scanned` | `BIGINT` | NOT NULL |
| `hits` | `INTEGER` | NOT NULL |
| `alerts` | `INTEGER` | NOT NULL |
| `suppressed` | `INTEGER` | NOT NULL |
| `truncated` | `BOOLEAN` | NOT NULL |
| `error` | `TEXT` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_detection_rule_runs_org` (organization_id, started_at), `ix_detection_rule_runs_rule` (rule_id, started_at)

#### `detection_rule_tests`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `rule_id` | `UUID` | FK -> `detection_rules.id` |
| `version` | `INTEGER` |  |
| `mode` | `VARCHAR(20)` | NOT NULL |
| `earliest` | `TIMESTAMPTZ` |  |
| `latest` | `TIMESTAMPTZ` |  |
| `sample_count` | `INTEGER` | NOT NULL |
| `hit_count` | `INTEGER` | NOT NULL |
| `rows_scanned` | `BIGINT` | NOT NULL |
| `runtime_ms` | `FLOAT` | NOT NULL |
| `ok` | `BOOLEAN` | NOT NULL |
| `error` | `TEXT` |  |
| `result` | `JSONB` | NOT NULL |
| `created_by_label` | `VARCHAR(200)` |  |
| `created_at` | `TIMESTAMPTZ` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_detection_rule_tests_rule` (rule_id, created_at)

#### `detection_rule_versions`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `rule_id` | `UUID` | FK -> `detection_rules.id`, NOT NULL |
| `version` | `INTEGER` | NOT NULL |
| `snapshot` | `JSONB` | NOT NULL |
| `change_note` | `TEXT` | NOT NULL |
| `created_by_id` | `UUID` |  |
| `created_by_label` | `VARCHAR(200)` |  |
| `created_at` | `TIMESTAMPTZ` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite unique:* `uq_detection_rule_versions_rule_version` (rule_id, version)

#### `detection_rules`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `key` | `VARCHAR(120)` | NOT NULL |
| `name` | `VARCHAR(300)` | NOT NULL |
| `description` | `TEXT` | NOT NULL |
| `rule_type` | `VARCHAR(20)` | NOT NULL |
| `status` | `VARCHAR(20)` | NOT NULL |
| `severity` | `VARCHAR(20)` | NOT NULL |
| `risk_score` | `FLOAT` | NOT NULL |
| `rba_only` | `BOOLEAN` | NOT NULL |
| `technique_ids` | `JSONB` | NOT NULL |
| `tactics` | `JSONB` | NOT NULL |
| `tags` | `JSONB` | NOT NULL |
| `logic_notes` | `TEXT` | NOT NULL |
| `data_dependencies` | `JSONB` | NOT NULL |
| `false_positive_notes` | `TEXT` | NOT NULL |
| `references` | `JSONB` | NOT NULL |
| `definition` | `JSONB` | NOT NULL |
| `entity_mapping` | `JSONB` | NOT NULL |
| `interval_seconds` | `INTEGER` | NOT NULL |
| `lookback_seconds` | `INTEGER` | NOT NULL |
| `lag_seconds` | `INTEGER` | NOT NULL |
| `dedupe_window_seconds` | `INTEGER` | NOT NULL |
| `title_template` | `VARCHAR(300)` |  |
| `builtin` | `BOOLEAN` | NOT NULL |
| `source_meta` | `JSONB` | NOT NULL |
| `current_version` | `INTEGER` | NOT NULL |
| `deployed_version` | `INTEGER` |  |
| `tested_version` | `INTEGER` |  |
| `enabled` | `BOOLEAN` | NOT NULL |
| `author_id` | `UUID` |  |
| `author_label` | `VARCHAR(200)` |  |
| `approved_by_id` | `UUID` |  |
| `approved_by_label` | `VARCHAR(200)` |  |
| `approved_at` | `TIMESTAMPTZ` |  |
| `approved_version` | `INTEGER` |  |
| `deployed_at` | `TIMESTAMPTZ` |  |
| `retired_at` | `TIMESTAMPTZ` |  |
| `watermark` | `TIMESTAMPTZ` |  |
| `next_run_at` | `TIMESTAMPTZ` |  |
| `last_run_at` | `TIMESTAMPTZ` |  |
| `last_status` | `VARCHAR(20)` |  |
| `last_error` | `TEXT` |  |
| `consecutive_timeouts` | `INTEGER` | NOT NULL |
| `consecutive_errors` | `INTEGER` | NOT NULL |
| `auto_disabled_at` | `TIMESTAMPTZ` |  |
| `auto_disabled_reason` | `TEXT` |  |
| `runs_total` | `BIGINT` | NOT NULL |
| `hits_total` | `BIGINT` | NOT NULL |
| `alerts_total` | `BIGINT` | NOT NULL |
| `errors_total` | `BIGINT` | NOT NULL |
| `avg_runtime_ms` | `FLOAT` | NOT NULL |
| `last_runtime_ms` | `FLOAT` |  |
| `last_rows_scanned` | `BIGINT` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_detection_rules_org_due` (organization_id, enabled, next_run_at)

*Composite unique:* `uq_detection_rules_org_key` (organization_id, key)

#### `detection_settings`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `values` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

#### `detection_suppressions`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(200)` | NOT NULL |
| `rule_id` | `UUID` | FK -> `detection_rules.id` |
| `conditions` | `JSONB` | NOT NULL |
| `starts_at` | `TIMESTAMPTZ` |  |
| `ends_at` | `TIMESTAMPTZ` |  |
| `reason` | `TEXT` | NOT NULL |
| `enabled` | `BOOLEAN` | NOT NULL |
| `hit_count` | `BIGINT` | NOT NULL |
| `last_hit_at` | `TIMESTAMPTZ` |  |
| `created_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

#### `dns_domains`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `domain` | `VARCHAR(255)` | NOT NULL |
| `first_day` | `DATE` | NOT NULL |
| `last_day` | `DATE` | NOT NULL |
| `first_device` | `VARCHAR(255)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_dns_domains_first` (organization_id, first_day)

*Composite unique:* `uq_dns_domains` (organization_id, domain)

#### `dns_findings`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `day` | `DATE` | NOT NULL |
| `device` | `VARCHAR(255)` | NOT NULL |
| `asset_id` | `UUID` |  |
| `kind` | `VARCHAR(12)` | NOT NULL |
| `direction` | `VARCHAR(3)` | NOT NULL |
| `subject` | `VARCHAR(300)` | NOT NULL |
| `reasons` | `JSONB` | NOT NULL |
| `score` | `INTEGER` | NOT NULL |
| `severity` | `VARCHAR(10)` | NOT NULL |
| `count` | `INTEGER` | NOT NULL |
| `blocked` | `INTEGER` | NOT NULL |
| `first_seen` | `TIMESTAMPTZ` | NOT NULL |
| `last_seen` | `TIMESTAMPTZ` | NOT NULL |
| `examples` | `JSONB` | NOT NULL |
| `status` | `VARCHAR(10)` | NOT NULL |
| `risk_recorded` | `BOOLEAN` | NOT NULL |
| `alert_id` | `UUID` |  |
| `case_id` | `UUID` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_dns_findings_score` (organization_id, day, score)

*Composite unique:* `uq_dns_findings` (organization_id, day, device, subject)

#### `dns_rules`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `kind` | `VARCHAR(10)` | NOT NULL |
| `value` | `VARCHAR(300)` | NOT NULL |
| `device` | `VARCHAR(255)` |  |
| `reason` | `TEXT` | NOT NULL |
| `expires_at` | `TIMESTAMPTZ` |  |
| `created_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_dns_rules_kind` (organization_id, kind)

#### `dns_state`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `first_day` | `DATE` |  |
| `reviewed_at` | `TIMESTAMPTZ` |  |
| `requested_at` | `TIMESTAMPTZ` |  |
| `last_run` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

#### `easm_certificates`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `sha256` | `VARCHAR(64)` | NOT NULL |
| `subject_cn` | `VARCHAR(400)` |  |
| `issuer_cn` | `VARCHAR(400)` |  |
| `issuer_org` | `VARCHAR(400)` |  |
| `san` | `JSONB` | NOT NULL |
| `not_before` | `TIMESTAMPTZ` |  |
| `not_after` | `TIMESTAMPTZ` |  |
| `key_type` | `VARCHAR(20)` |  |
| `key_bits` | `INTEGER` |  |
| `signature_algorithm` | `VARCHAR(60)` |  |
| `weak` | `BOOLEAN` | NOT NULL |
| `self_signed` | `BOOLEAN` | NOT NULL |
| `seen_on` | `JSONB` | NOT NULL |
| `alerted_threshold` | `INTEGER` |  |
| `first_seen_at` | `TIMESTAMPTZ` | NOT NULL |
| `last_seen_at` | `TIMESTAMPTZ` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_easm_certs_org_expiry` (organization_id, not_after)

*Composite unique:* `uq_easm_certificates_organization_id` (organization_id, sha256)

#### `easm_changes`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `run_id` | `UUID` | FK -> `easm_runs.id` |
| `host_id` | `UUID` | FK -> `easm_hosts.id` |
| `ts` | `TIMESTAMPTZ` | NOT NULL |
| `kind` | `VARCHAR(40)` | NOT NULL |
| `severity` | `VARCHAR(16)` | NOT NULL |
| `target` | `VARCHAR(400)` | NOT NULL |
| `summary` | `TEXT` | NOT NULL |
| `detail` | `JSONB` | NOT NULL |
| `alert_id` | `VARCHAR(64)` |  |
| `acknowledged` | `BOOLEAN` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_easm_changes_org_ts` (organization_id, ts)

#### `easm_hosts`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `scope_id` | `UUID` | FK -> `easm_scopes.id` |
| `kind` | `VARCHAR(10)` | NOT NULL |
| `name` | `VARCHAR(400)` | NOT NULL |
| `ips` | `JSONB` | NOT NULL |
| `private_ips` | `JSONB` | NOT NULL |
| `records` | `JSONB` | NOT NULL |
| `sources` | `JSONB` | NOT NULL |
| `status` | `VARCHAR(10)` | NOT NULL |
| `classification` | `VARCHAR(12)` | NOT NULL |
| `match_reason` | `VARCHAR(200)` |  |
| `asset_id` | `UUID` | FK -> `assets.id` |
| `open_ports` | `JSONB` | NOT NULL |
| `technologies` | `JSONB` | NOT NULL |
| `admin_interfaces` | `JSONB` | NOT NULL |
| `exposures` | `JSONB` | NOT NULL |
| `attributes` | `JSONB` | NOT NULL |
| `internet_reachable` | `BOOLEAN` | NOT NULL |
| `first_seen_at` | `TIMESTAMPTZ` | NOT NULL |
| `last_seen_at` | `TIMESTAMPTZ` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_easm_hosts_org_asset` (organization_id, asset_id), `ix_easm_hosts_org_class` (organization_id, classification)

*Composite unique:* `uq_easm_hosts_organization_id` (organization_id, kind, name)

#### `easm_observations`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `run_id` | `UUID` | FK -> `easm_runs.id` |
| `host_id` | `UUID` | FK -> `easm_hosts.id`, NOT NULL |
| `ts` | `TIMESTAMPTZ` | NOT NULL |
| `ips` | `JSONB` | NOT NULL |
| `ports` | `JSONB` | NOT NULL |
| `services` | `JSONB` | NOT NULL |
| `certificates` | `JSONB` | NOT NULL |
| `technologies` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_easm_obs_org_host_ts` (organization_id, host_id, ts)

#### `easm_runs`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `scope_id` | `UUID` | FK -> `easm_scopes.id`, NOT NULL |
| `job_id` | `UUID` | FK -> `agent_jobs.id`, IDX |
| `profile` | `VARCHAR(12)` | NOT NULL |
| `trigger` | `VARCHAR(12)` | NOT NULL |
| `state` | `VARCHAR(12)` | NOT NULL |
| `started_at` | `TIMESTAMPTZ` |  |
| `finished_at` | `TIMESTAMPTZ` |  |
| `stats` | `JSONB` | NOT NULL |
| `changes` | `INTEGER` | NOT NULL |
| `dropped_out_of_scope` | `INTEGER` | NOT NULL |
| `error` | `TEXT` |  |
| `requested_by_label` | `VARCHAR(255)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_easm_runs_org_scope` (organization_id, scope_id, created_at)

#### `easm_scopes`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `kind` | `VARCHAR(10)` | NOT NULL |
| `value` | `VARCHAR(253)` | NOT NULL |
| `cidrs` | `JSONB` | NOT NULL |
| `description` | `TEXT` |  |
| `status` | `VARCHAR(12)` | NOT NULL |
| `verification_token` | `VARCHAR(80)` | NOT NULL |
| `verification_method` | `VARCHAR(20)` |  |
| `verified_at` | `TIMESTAMPTZ` |  |
| `last_verification_at` | `TIMESTAMPTZ` |  |
| `verification_detail` | `TEXT` |  |
| `attestation_justification` | `TEXT` |  |
| `attested_by_label` | `VARCHAR(255)` |  |
| `attested_at` | `TIMESTAMPTZ` |  |
| `expires_at` | `TIMESTAMPTZ` |  |
| `enabled` | `BOOLEAN` | NOT NULL |
| `exclusions` | `JSONB` | NOT NULL |
| `cloud_patterns` | `JSONB` | NOT NULL |
| `allow_resolved_addresses` | `BOOLEAN` | NOT NULL |
| `schedule_seconds` | `INTEGER` | NOT NULL |
| `profile` | `VARCHAR(12)` | NOT NULL |
| `qps` | `FLOAT` | NOT NULL |
| `concurrency` | `INTEGER` | NOT NULL |
| `max_hosts` | `INTEGER` | NOT NULL |
| `ports_profile` | `VARCHAR(12)` | NOT NULL |
| `ports` | `JSONB` | NOT NULL |
| `http_paths` | `VARCHAR(10)` | NOT NULL |
| `ct` | `BOOLEAN` | NOT NULL |
| `brute` | `BOOLEAN` | NOT NULL |
| `cloud` | `BOOLEAN` | NOT NULL |
| `agent_id` | `UUID` | FK -> `exec_agents.id` |
| `next_run_at` | `TIMESTAMPTZ` |  |
| `last_run_at` | `TIMESTAMPTZ` |  |
| `created_by_label` | `VARCHAR(255)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_easm_scopes_org_status` (organization_id, status)

*Composite unique:* `uq_easm_scopes_organization_id` (organization_id, kind, value)

#### `easm_services`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `host_id` | `UUID` | FK -> `easm_hosts.id` |
| `ip` | `VARCHAR(64)` | NOT NULL |
| `port` | `INTEGER` | NOT NULL |
| `transport` | `VARCHAR(4)` | NOT NULL |
| `names` | `JSONB` | NOT NULL |
| `service` | `VARCHAR(40)` |  |
| `product` | `VARCHAR(120)` |  |
| `version` | `VARCHAR(80)` |  |
| `banner` | `TEXT` |  |
| `tls` | `JSONB` | NOT NULL |
| `http` | `JSONB` | NOT NULL |
| `technologies` | `JSONB` | NOT NULL |
| `admin_interfaces` | `JSONB` | NOT NULL |
| `exposure` | `JSONB` | NOT NULL |
| `certificate_sha256` | `VARCHAR(64)` |  |
| `status` | `VARCHAR(10)` | NOT NULL |
| `first_seen_at` | `TIMESTAMPTZ` | NOT NULL |
| `last_seen_at` | `TIMESTAMPTZ` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_easm_services_org_host` (organization_id, host_id)

*Composite unique:* `uq_easm_services_organization_id` (organization_id, ip, port, transport)

#### `easm_settings`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `values` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

#### `entity_risk`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `entity_type` | `VARCHAR(20)` | NOT NULL |
| `entity_value` | `VARCHAR(400)` | NOT NULL |
| `score` | `FLOAT` | NOT NULL |
| `threshold` | `FLOAT` | NOT NULL |
| `above_threshold` | `BOOLEAN` | NOT NULL |
| `crossed_at` | `TIMESTAMPTZ` |  |
| `observation_count` | `INTEGER` | NOT NULL |
| `source_count` | `INTEGER` | NOT NULL |
| `last_observation_at` | `TIMESTAMPTZ` |  |
| `technique_ids` | `JSONB` | NOT NULL |
| `contributions` | `JSONB` | NOT NULL |
| `computed_at` | `TIMESTAMPTZ` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_entity_risk_org_score` (organization_id, score)

*Composite unique:* `uq_entity_risk_entity` (organization_id, entity_type, entity_value)

#### `event_settings`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `values` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

#### `event_source_stats`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `source_id` | `UUID` | FK -> `event_sources.id`, NOT NULL |
| `minute` | `TIMESTAMPTZ` | NOT NULL |
| `received` | `INTEGER` | NOT NULL |
| `stored` | `INTEGER` | NOT NULL |
| `parse_errors` | `INTEGER` | NOT NULL |
| `duplicates` | `INTEGER` | NOT NULL |
| `dropped` | `INTEGER` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_event_source_stats_org_minute` (organization_id, minute)

*Composite unique:* `uq_event_source_stats_source_minute` (source_id, minute)

#### `event_sources`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(160)` | NOT NULL |
| `slug` | `VARCHAR(80)` | NOT NULL |
| `kind` | `VARCHAR(30)` | NOT NULL |
| `description` | `TEXT` |  |
| `enabled` | `BOOLEAN` | NOT NULL |
| `sender_ips` | `JSONB` | NOT NULL |
| `field_map` | `JSONB` | NOT NULL |
| `dataset` | `VARCHAR(120)` |  |
| `timezone` | `VARCHAR(64)` | NOT NULL |
| `options` | `JSONB` | NOT NULL |
| `expected_interval_minutes` | `INTEGER` |  |
| `last_event_at` | `TIMESTAMPTZ` |  |
| `events_total` | `BIGINT` | NOT NULL |
| `parse_errors_total` | `BIGINT` | NOT NULL |
| `dropped_total` | `BIGINT` | NOT NULL |
| `duplicates_total` | `BIGINT` | NOT NULL |
| `last_error` | `TEXT` |  |
| `last_error_at` | `TIMESTAMPTZ` |  |
| `health_status` | `VARCHAR(20)` | NOT NULL |
| `health_checked_at` | `TIMESTAMPTZ` |  |
| `silent_since` | `TIMESTAMPTZ` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_event_sources_org_slug` (organization_id, slug)

#### `exposed_secrets`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `fingerprint` | `VARCHAR(40)` | NOT NULL |
| `secret_type` | `VARCHAR(80)` | NOT NULL |
| `preview` | `VARCHAR(16)` | NOT NULL |
| `length` | `INTEGER` |  |
| `severity` | `VARCHAR(20)` | NOT NULL |
| `status` | `VARCHAR(20)` | NOT NULL |
| `status_reason` | `TEXT` |  |
| `status_changed_at` | `TIMESTAMPTZ` |  |
| `status_changed_by_label` | `VARCHAR(200)` |  |
| `first_seen_at` | `TIMESTAMPTZ` | NOT NULL |
| `last_seen_at` | `TIMESTAMPTZ` | NOT NULL |
| `sources` | `JSONB` | NOT NULL |
| `sighting_count` | `INTEGER` | NOT NULL |
| `remediation_key` | `VARCHAR(80)` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_exposed_secrets_org_status` (organization_id, status)

*Composite unique:* `uq_exposed_secrets_org_fp` (organization_id, fingerprint)

#### `grc_assessment_scopes`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `assessment_id` | `UUID` | FK -> `compliance_assessments.id`, NOT NULL |
| `scope` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_grc_assessment_scopes_organization_id` (organization_id, assessment_id)

#### `grc_assessment_snapshots`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `assessment_id` | `UUID` | FK -> `compliance_assessments.id`, NOT NULL |
| `label` | `VARCHAR(200)` | NOT NULL |
| `taken_at` | `TIMESTAMPTZ` | NOT NULL |
| `taken_by_label` | `VARCHAR(200)` |  |
| `data` | `JSONB` | NOT NULL |
| `content_hash` | `VARCHAR(64)` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_grc_snapshots_assessment` (organization_id, assessment_id)

#### `grc_audit_packages`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `framework_id` | `UUID` | FK -> `compliance_frameworks.id`, NOT NULL |
| `assessment_id` | `UUID` | FK -> `compliance_assessments.id` |
| `created_at` | `TIMESTAMPTZ` | NOT NULL |
| `created_by_label` | `VARCHAR(200)` |  |
| `manifest` | `JSONB` | NOT NULL |
| `sha256` | `VARCHAR(64)` | NOT NULL |
| `size_bytes` | `INTEGER` | NOT NULL |
| `content` | `BLOB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_grc_packages_org_created` (organization_id, created_at)

#### `grc_control_results`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `assessment_id` | `UUID` | FK -> `compliance_assessments.id`, NOT NULL |
| `control_id` | `UUID` | FK -> `compliance_controls.id`, NOT NULL |
| `status` | `VARCHAR(20)` | NOT NULL |
| `justification` | `TEXT` |  |
| `assessor_id` | `UUID` | FK -> `users.id` |
| `assessor_label` | `VARCHAR(200)` | NOT NULL |
| `evidence_ids` | `JSONB` | NOT NULL |
| `finding_ids` | `JSONB` | NOT NULL |
| `assessed_at` | `TIMESTAMPTZ` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_grc_results_assessment_control` (organization_id, assessment_id, control_id, assessed_at)

#### `grc_exceptions`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `control_id` | `UUID` | FK -> `compliance_controls.id`, NOT NULL |
| `title` | `VARCHAR(300)` | NOT NULL |
| `justification` | `TEXT` | NOT NULL |
| `compensating_controls` | `TEXT` |  |
| `risk_acceptance_id` | `UUID` | FK -> `risk_acceptances.id` |
| `risk_id` | `UUID` | FK -> `risk_register.id` |
| `finding_ids` | `JSONB` | NOT NULL |
| `status` | `VARCHAR(20)` | NOT NULL |
| `requested_by_label` | `VARCHAR(200)` |  |
| `decided_by_label` | `VARCHAR(200)` |  |
| `decided_at` | `TIMESTAMPTZ` |  |
| `decision_note` | `TEXT` |  |
| `expires_on` | `DATE` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_grc_exceptions_org_status` (organization_id, status)

#### `grc_policies`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `code` | `VARCHAR(40)` | NOT NULL |
| `title` | `VARCHAR(300)` | NOT NULL |
| `category` | `VARCHAR(80)` |  |
| `status` | `VARCHAR(20)` | NOT NULL |
| `owner_id` | `UUID` | FK -> `users.id` |
| `owner_label` | `VARCHAR(200)` |  |
| `review_period_days` | `INTEGER` | NOT NULL |
| `current_version` | `INTEGER` |  |
| `approved_at` | `TIMESTAMPTZ` |  |
| `approved_by_label` | `VARCHAR(200)` |  |
| `next_review_on` | `DATE` |  |
| `control_refs` | `JSONB` | NOT NULL |
| `tags` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_grc_policies_org_review` (organization_id, next_review_on)

*Composite unique:* `uq_grc_policies_organization_id` (organization_id, code)

#### `grc_policy_versions`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `policy_id` | `UUID` | FK -> `grc_policies.id`, NOT NULL |
| `version` | `INTEGER` | NOT NULL |
| `body` | `TEXT` | NOT NULL |
| `change_note` | `TEXT` |  |
| `content_hash` | `VARCHAR(64)` | NOT NULL |
| `status` | `VARCHAR(20)` | NOT NULL |
| `created_by_label` | `VARCHAR(200)` |  |
| `approved_by_id` | `UUID` | FK -> `users.id` |
| `approved_by_label` | `VARCHAR(200)` |  |
| `approved_at` | `TIMESTAMPTZ` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_grc_policy_versions_organization_id` (organization_id, policy_id, version)

#### `grc_treatment_plans`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `risk_id` | `UUID` | FK -> `risk_register.id`, NOT NULL |
| `title` | `VARCHAR(300)` | NOT NULL |
| `strategy` | `VARCHAR(20)` | NOT NULL |
| `status` | `VARCHAR(20)` | NOT NULL |
| `owner_id` | `UUID` | FK -> `users.id` |
| `owner_label` | `VARCHAR(200)` |  |
| `due_on` | `DATE` |  |
| `control_ids` | `JSONB` | NOT NULL |
| `actions` | `JSONB` | NOT NULL |
| `target_residual_score` | `INTEGER` |  |
| `notes` | `TEXT` |  |
| `completed_at` | `TIMESTAMPTZ` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_grc_treatment_org_risk` (organization_id, risk_id)

#### `hunt_evidence`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `hunt_id` | `UUID` | FK -> `hunts.id`, NOT NULL |
| `title` | `VARCHAR(300)` | NOT NULL |
| `kind` | `VARCHAR(20)` | NOT NULL |
| `query` | `TEXT` |  |
| `earliest` | `VARCHAR(60)` |  |
| `latest` | `VARCHAR(60)` |  |
| `columns` | `JSONB` | NOT NULL |
| `rows` | `JSONB` | NOT NULL |
| `row_count` | `INTEGER` | NOT NULL |
| `truncated` | `BOOLEAN` | NOT NULL |
| `sha256` | `VARCHAR(64)` | NOT NULL |
| `note` | `TEXT` |  |
| `pinned_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_hunt_evidence_hunt` (organization_id, hunt_id)

#### `hunt_notes`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `hunt_id` | `UUID` | FK -> `hunts.id`, NOT NULL |
| `kind` | `VARCHAR(10)` | NOT NULL |
| `body` | `TEXT` | NOT NULL |
| `created_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_hunt_notes_hunt` (organization_id, hunt_id)

#### `hunt_queries`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `hunt_id` | `UUID` | FK -> `hunts.id`, NOT NULL |
| `title` | `VARCHAR(300)` | NOT NULL |
| `query` | `TEXT` | NOT NULL |
| `earliest` | `VARCHAR(60)` |  |
| `latest` | `VARCHAR(60)` |  |
| `saved_query_id` | `UUID` | FK -> `hunt_saved_queries.id` |
| `last_run_at` | `TIMESTAMPTZ` |  |
| `last_row_count` | `INTEGER` |  |
| `created_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_hunt_queries_hunt` (organization_id, hunt_id)

#### `hunt_saved_queries`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(200)` | NOT NULL |
| `description` | `TEXT` |  |
| `query` | `TEXT` | NOT NULL |
| `visibility` | `VARCHAR(10)` | NOT NULL |
| `technique_ids` | `JSONB` | NOT NULL |
| `tags` | `JSONB` | NOT NULL |
| `owner_user_id` | `UUID` | FK -> `users.id` |
| `owner_label` | `VARCHAR(200)` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_hunt_saved_owner` (organization_id, owner_user_id)

#### `hunt_templates`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(200)` | NOT NULL |
| `tactic` | `VARCHAR(40)` | NOT NULL |
| `technique_ids` | `JSONB` | NOT NULL |
| `hypothesis` | `TEXT` | NOT NULL |
| `query` | `TEXT` | NOT NULL |
| `data_sources` | `JSONB` | NOT NULL |
| `description` | `TEXT` |  |
| `created_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

#### `hunt_timeline`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `hunt_id` | `UUID` | FK -> `hunts.id`, NOT NULL |
| `ts` | `TIMESTAMPTZ` | NOT NULL |
| `kind` | `VARCHAR(20)` | NOT NULL |
| `summary` | `TEXT` | NOT NULL |
| `ref_id` | `VARCHAR(80)` |  |
| `actor_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_hunt_timeline_hunt` (organization_id, hunt_id, ts)

#### `hunts`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `title` | `VARCHAR(300)` | NOT NULL |
| `hypothesis` | `TEXT` | NOT NULL |
| `status` | `VARCHAR(20)` | NOT NULL |
| `priority` | `VARCHAR(10)` | NOT NULL |
| `technique_ids` | `JSONB` | NOT NULL |
| `data_sources` | `JSONB` | NOT NULL |
| `tags` | `JSONB` | NOT NULL |
| `owner_user_id` | `UUID` | FK -> `users.id` |
| `owner_label` | `VARCHAR(200)` |  |
| `template_id` | `VARCHAR(80)` |  |
| `started_at` | `TIMESTAMPTZ` |  |
| `concluded_at` | `TIMESTAMPTZ` |  |
| `outcome` | `VARCHAR(20)` |  |
| `conclusion` | `TEXT` |  |
| `case_id` | `VARCHAR(80)` |  |
| `created_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_hunts_status` (organization_id, status)

#### `identity_detections`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `directory_id` | `UUID` | FK -> `identity_directories.id`, NOT NULL, IDX |
| `principal_id` | `UUID` | FK -> `identity_principals.id` |
| `kind` | `VARCHAR(60)` | NOT NULL |
| `severity` | `VARCHAR(20)` | NOT NULL |
| `title` | `VARCHAR(500)` | NOT NULL |
| `detail` | `TEXT` |  |
| `evidence` | `JSONB` | NOT NULL |
| `dedupe_key` | `VARCHAR(700)` | NOT NULL |
| `status` | `VARCHAR(20)` | NOT NULL |
| `first_seen_at` | `TIMESTAMPTZ` | NOT NULL |
| `last_seen_at` | `TIMESTAMPTZ` | NOT NULL |
| `resolved_at` | `TIMESTAMPTZ` |  |
| `status_by_label` | `VARCHAR(200)` |  |
| `note` | `TEXT` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_identity_detections_org_status` (organization_id, status, severity)

*Composite unique:* `uq_identity_detections_dir_key` (directory_id, dedupe_key)

#### `identity_directories`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(160)` | NOT NULL |
| `kind` | `VARCHAR(10)` | NOT NULL |
| `enabled` | `BOOLEAN` | NOT NULL |
| `config` | `JSONB` | NOT NULL |
| `secret_enc` | `TEXT` | enc |
| `collect_interval_hours` | `INTEGER` | NOT NULL |
| `last_collected_at` | `TIMESTAMPTZ` |  |
| `last_attempt_at` | `TIMESTAMPTZ` |  |
| `last_status` | `VARCHAR(10)` | NOT NULL |
| `last_error` | `TEXT` |  |
| `last_counts` | `JSONB` | NOT NULL |
| `availability` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_identity_directories_org_name` (organization_id, name)

#### `identity_memberships`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `directory_id` | `UUID` | FK -> `identity_directories.id`, NOT NULL, IDX |
| `group_id` | `UUID` | FK -> `identity_principals.id`, NOT NULL |
| `member_id` | `UUID` | FK -> `identity_principals.id`, NOT NULL |
| `kind` | `VARCHAR(10)` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Named single-column indexes:* `ix_identity_memberships_member` (member_id)

*Composite unique:* `uq_identity_memberships_edge` (group_id, member_id, kind)

#### `identity_policies`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `directory_id` | `UUID` | FK -> `identity_directories.id`, NOT NULL, IDX |
| `kind` | `VARCHAR(30)` | NOT NULL |
| `name` | `VARCHAR(400)` | NOT NULL |
| `data` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_identity_policies_dir_kind_name` (directory_id, kind, name)

#### `identity_principals`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `directory_id` | `UUID` | FK -> `identity_directories.id`, NOT NULL, IDX |
| `external_id` | `VARCHAR(600)` | NOT NULL |
| `kind` | `VARCHAR(20)` | NOT NULL |
| `name` | `VARCHAR(400)` | NOT NULL |
| `upn` | `VARCHAR(400)` |  |
| `sam` | `VARCHAR(256)` |  |
| `display_name` | `VARCHAR(400)` |  |
| `dn` | `TEXT` |  |
| `sid` | `VARCHAR(200)` |  |
| `enabled` | `BOOLEAN` | NOT NULL |
| `user_type` | `VARCHAR(20)` |  |
| `uac` | `INTEGER` |  |
| `flags` | `JSONB` | NOT NULL |
| `last_logon_at` | `TIMESTAMPTZ` |  |
| `pwd_last_set_at` | `TIMESTAMPTZ` |  |
| `created_in_source_at` | `TIMESTAMPTZ` |  |
| `admin_count` | `BOOLEAN` | NOT NULL |
| `spns` | `JSONB` | NOT NULL |
| `delegation` | `JSONB` | NOT NULL |
| `is_service_account` | `BOOLEAN` | NOT NULL |
| `privileged` | `BOOLEAN` | NOT NULL |
| `tier0` | `BOOLEAN` | NOT NULL |
| `privileged_reasons` | `JSONB` | NOT NULL |
| `exposure_score` | `FLOAT` | NOT NULL |
| `exposure_explanation` | `JSONB` | NOT NULL |
| `asset_ids` | `JSONB` | NOT NULL |
| `attributes` | `JSONB` | NOT NULL |
| `credentials` | `JSONB` | NOT NULL |
| `last_seen_at` | `TIMESTAMPTZ` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_identity_principals_org_priv` (organization_id, privileged), `ix_identity_principals_org_score` (organization_id, exposure_score)

*Composite unique:* `uq_identity_principals_dir_ext` (directory_id, external_id)

#### `intel_advisories`

*Isolation:* **global**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `source` | `VARCHAR(30)` | NOT NULL |
| `advisory_id` | `VARCHAR(160)` | NOT NULL |
| `kind` | `VARCHAR(20)` | NOT NULL |
| `title` | `VARCHAR(500)` |  |
| `severity` | `VARCHAR(20)` |  |
| `url` | `TEXT` |  |
| `published_at` | `TIMESTAMPTZ` |  |
| `updated_at` | `TIMESTAMPTZ` |  |
| `withdrawn_at` | `TIMESTAMPTZ` |  |
| `cve_ids` | `JSONB` | NOT NULL |
| `aliases` | `JSONB` | NOT NULL |
| `packages` | `JSONB` | NOT NULL |
| `patch_available` | `BOOLEAN` | NOT NULL |
| `patched_at` | `TIMESTAMPTZ` |  |
| `exploited` | `BOOLEAN` | NOT NULL |
| `cvss_vector` | `VARCHAR(400)` |  |
| `cvss_score` | `FLOAT` |  |
| `details` | `JSONB` | NOT NULL |
| `first_seen_at` | `TIMESTAMPTZ` | NOT NULL |
| `last_seen_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_intel_advisories_source_updated` (source, updated_at)

*Named single-column indexes:* `ix_intel_advisories_cves` (cve_ids), `ix_intel_advisories_packages` (packages)

*Composite unique:* `uq_intel_advisories_source` (source, advisory_id)

#### `intel_cve_history`

*Isolation:* **global**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `cve_id` | `VARCHAR(30)` | NOT NULL |
| `kind` | `VARCHAR(40)` | NOT NULL |
| `source` | `VARCHAR(30)` | NOT NULL |
| `occurred_at` | `TIMESTAMPTZ` |  |
| `recorded_at` | `TIMESTAMPTZ` | NOT NULL |
| `old_value` | `JSONB` | NOT NULL |
| `new_value` | `JSONB` | NOT NULL |
| `ref` | `VARCHAR(300)` |  |
| `url` | `TEXT` |  |
| `dedupe_key` | `VARCHAR(64)` | NOT NULL, UQ |

*Composite indexes:* `ix_intel_cve_history_cve` (cve_id, occurred_at)

*Named single-column indexes:* `ix_intel_cve_history_recorded` (recorded_at)

#### `intel_exploit_refs`

*Isolation:* **global**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `source` | `VARCHAR(30)` | NOT NULL |
| `ref_id` | `VARCHAR(200)` | NOT NULL |
| `cve_id` | `VARCHAR(30)` | NOT NULL |
| `kind` | `VARCHAR(20)` | NOT NULL |
| `title` | `VARCHAR(500)` |  |
| `url` | `TEXT` |  |
| `published_on` | `DATE` |  |
| `verified` | `BOOLEAN` | NOT NULL |
| `rank` | `VARCHAR(20)` |  |
| `platform` | `VARCHAR(80)` |  |
| `exploit_type` | `VARCHAR(40)` |  |
| `details` | `JSONB` | NOT NULL |
| `first_seen_at` | `TIMESTAMPTZ` | NOT NULL |
| `last_seen_at` | `TIMESTAMPTZ` | NOT NULL |

*Named single-column indexes:* `ix_intel_exploit_refs_cve` (cve_id)

*Composite unique:* `uq_intel_exploit_refs_source` (source, ref_id, cve_id)

#### `ip_block_points`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(120)` | NOT NULL |
| `kind` | `VARCHAR(16)` | NOT NULL |
| `base_url` | `VARCHAR(500)` |  |
| `vdom` | `VARCHAR(64)` |  |
| `zone` | `VARCHAR(253)` |  |
| `account_id` | `VARCHAR(64)` |  |
| `condition` | `VARCHAR(500)` |  |
| `read_only` | `BOOLEAN` | NOT NULL |
| `verify_tls` | `BOOLEAN` | NOT NULL |
| `credentials_enc` | `TEXT` | enc |
| `checked_at` | `TIMESTAMPTZ` |  |
| `last_error` | `TEXT` |  |
| `state` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_ip_block_points_org_name` (organization_id, name)

#### `ip_block_pushes`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `block_id` | `UUID` | FK -> `ip_blocks.id`, NOT NULL |
| `point_id` | `UUID` | FK -> `ip_block_points.id`, IDX |
| `point_name` | `VARCHAR(120)` | NOT NULL |
| `status` | `VARCHAR(12)` | NOT NULL |
| `detail` | `TEXT` | NOT NULL |
| `rule_id` | `VARCHAR(64)` |  |
| `hits` | `BIGINT` |  |
| `changed_at` | `TIMESTAMPTZ` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite unique:* `uq_ip_block_pushes_block_point` (block_id, point_id)

#### `ip_blocks`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `ip` | `VARCHAR(253)` | NOT NULL |
| `direction` | `VARCHAR(12)` | NOT NULL |
| `status` | `VARCHAR(12)` | NOT NULL |
| `enabled` | `BOOLEAN` | NOT NULL |
| `name` | `VARCHAR(120)` |  |
| `requested_by` | `VARCHAR(200)` |  |
| `reason` | `VARCHAR(600)` | NOT NULL |
| `expires_at` | `TIMESTAMPTZ` |  |
| `created_by_label` | `VARCHAR(200)` |  |
| `edited_at` | `TIMESTAMPTZ` |  |
| `edited_by_label` | `VARCHAR(200)` |  |
| `released_at` | `TIMESTAMPTZ` |  |
| `released_by_label` | `VARCHAR(200)` |  |
| `release_reason` | `VARCHAR(600)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ux_ip_blocks_active` (organization_id, ip, direction) [unique; partial: status = 'active']

#### `ip_lists`

*Isolation:* **global**

| Column | Type | Notes |
|---|---|---|
| `key` | `VARCHAR(20)` | PK |
| `enabled` | `BOOLEAN` | NOT NULL |
| `ranges` | `INTEGER` | NOT NULL |
| `loaded_at` | `TIMESTAMPTZ` |  |
| `origin` | `VARCHAR(300)` |  |
| `tried_at` | `TIMESTAMPTZ` |  |
| `last_error` | `TEXT` |  |

#### `ip_ranges`

*Isolation:* **global**

| Column | Type | Notes |
|---|---|---|
| `list_key` | `VARCHAR(20)` | PK |
| `first` | `INET` | PK |
| `last` | `INET` | NOT NULL |
| `label` | `VARCHAR(8)` | NOT NULL |

#### `maintenance_windows`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(200)` | NOT NULL |
| `description` | `TEXT` |  |
| `kind` | `VARCHAR(20)` | NOT NULL |
| `starts_at` | `TIMESTAMPTZ` |  |
| `ends_at` | `TIMESTAMPTZ` |  |
| `weekdays` | `JSONB` | NOT NULL |
| `start_time` | `VARCHAR(5)` |  |
| `duration_minutes` | `INTEGER` |  |
| `timezone` | `VARCHAR(64)` | NOT NULL |
| `asset_ids` | `JSONB` | NOT NULL |
| `hostnames` | `JSONB` | NOT NULL |
| `cidrs` | `JSONB` | NOT NULL |
| `enabled` | `BOOLEAN` | NOT NULL |
| `created_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

#### `remediation_guidance`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `cve_id` | `VARCHAR(30)` | NOT NULL, IDX |
| `vendor_key` | `VARCHAR(200)` | NOT NULL |
| `product_key` | `VARCHAR(200)` | NOT NULL |
| `recommended_patch` | `TEXT` |  |
| `mitigation` | `TEXT` |  |
| `workaround` | `TEXT` |  |
| `dependencies` | `JSONB` | NOT NULL |
| `effort` | `VARCHAR(20)` |  |
| `effort_hours` | `FLOAT` |  |
| `downtime` | `VARCHAR(30)` |  |
| `downtime_minutes` | `INTEGER` |  |
| `restart` | `VARCHAR(20)` |  |
| `rollback` | `TEXT` |  |
| `verification` | `TEXT` |  |
| `references` | `JSONB` | NOT NULL |
| `notes` | `TEXT` |  |
| `updated_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_remediation_guidance_org_cve_product` (organization_id, cve_id, vendor_key, product_key)

#### `remediation_script_events`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `script_id` | `UUID` | FK -> `remediation_scripts.id`, NOT NULL |
| `event` | `VARCHAR(30)` | NOT NULL |
| `actor_id` | `UUID` |  |
| `actor_label` | `VARCHAR(200)` | NOT NULL |
| `digest` | `VARCHAR(64)` |  |
| `note` | `TEXT` |  |
| `created_at` | `TIMESTAMPTZ` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_remediation_script_events_script` (script_id, created_at)

#### `remediation_scripts`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `title` | `VARCHAR(300)` | NOT NULL |
| `cve_id` | `VARCHAR(30)` |  |
| `finding_id` | `UUID` |  |
| `asset_id` | `UUID` |  |
| `product` | `VARCHAR(300)` |  |
| `platform` | `VARCHAR(40)` | NOT NULL |
| `language` | `VARCHAR(20)` | NOT NULL |
| `template_version` | `INTEGER` | NOT NULL |
| `params` | `JSONB` | NOT NULL |
| `body` | `TEXT` | NOT NULL |
| `procedure` | `JSONB` | NOT NULL |
| `procedure_polished` | `JSONB` |  |
| `verification` | `JSONB` | NOT NULL |
| `rollback` | `JSONB` | NOT NULL |
| `notes` | `JSONB` | NOT NULL |
| `restart` | `VARCHAR(20)` |  |
| `downtime` | `VARCHAR(30)` |  |
| `sources` | `JSONB` | NOT NULL |
| `digest` | `VARCHAR(64)` | NOT NULL |
| `status` | `VARCHAR(20)` | NOT NULL |
| `author_id` | `UUID` |  |
| `author_label` | `VARCHAR(200)` | NOT NULL |
| `last_editor_id` | `UUID` |  |
| `approver_id` | `UUID` |  |
| `approver_label` | `VARCHAR(200)` |  |
| `approved_at` | `TIMESTAMPTZ` |  |
| `approved_digest` | `VARCHAR(64)` |  |
| `review_note` | `TEXT` |  |
| `ai_decision` | `VARCHAR(20)` |  |
| `ai_note` | `TEXT` |  |
| `downloads` | `INTEGER` | NOT NULL |
| `is_archived` | `BOOLEAN` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_remediation_scripts_org_status` (organization_id, status)

*Named single-column indexes:* `ix_remediation_scripts_finding` (finding_id)

#### `report_schedules`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(200)` | NOT NULL |
| `report_type` | `VARCHAR(60)` | NOT NULL |
| `format` | `VARCHAR(10)` | NOT NULL |
| `params` | `JSONB` | NOT NULL |
| `cron` | `VARCHAR(120)` | NOT NULL |
| `recipient_user_ids` | `JSONB` | NOT NULL |
| `enabled` | `BOOLEAN` | NOT NULL |
| `next_run_at` | `TIMESTAMPTZ` |  |
| `last_run_at` | `TIMESTAMPTZ` |  |
| `last_status` | `VARCHAR(20)` |  |
| `last_error` | `TEXT` |  |
| `owner_id` | `UUID` | FK -> `users.id` |
| `created_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_report_schedules_due` (organization_id, enabled, next_run_at)

#### `report_snapshots`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `schedule_id` | `UUID` | FK -> `report_schedules.id` |
| `report_type` | `VARCHAR(60)` | NOT NULL |
| `title` | `VARCHAR(300)` | NOT NULL |
| `format` | `VARCHAR(10)` | NOT NULL |
| `params` | `JSONB` | NOT NULL |
| `data_sources` | `JSONB` | NOT NULL |
| `generated_at` | `TIMESTAMPTZ` | NOT NULL |
| `generated_by_label` | `VARCHAR(200)` |  |
| `status` | `VARCHAR(20)` | NOT NULL |
| `error` | `TEXT` |  |
| `delivered` | `INTEGER` | NOT NULL |
| `sha256` | `VARCHAR(64)` |  |
| `size_bytes` | `INTEGER` | NOT NULL |
| `content` | `BLOB` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_report_snapshots_org_generated` (organization_id, generated_at)

#### `risk_observations`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `ts` | `TIMESTAMPTZ` | NOT NULL |
| `entity_type` | `VARCHAR(20)` | NOT NULL |
| `entity_value` | `VARCHAR(400)` | NOT NULL |
| `score` | `FLOAT` | NOT NULL |
| `reason` | `TEXT` | NOT NULL |
| `source_kind` | `VARCHAR(30)` | NOT NULL |
| `source_id` | `VARCHAR(200)` | NOT NULL |
| `technique_ids` | `JSONB` | NOT NULL |
| `evidence` | `JSONB` | NOT NULL |
| `created_at` | `TIMESTAMPTZ` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_risk_observations_entity` (organization_id, entity_type, entity_value, ts), `ix_risk_observations_org_ts` (organization_id, ts)

#### `sbom_components`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `version_id` | `UUID` | FK -> `sbom_versions.id`, NOT NULL, IDX |
| `bom_ref` | `VARCHAR(500)` | NOT NULL |
| `type` | `VARCHAR(40)` | NOT NULL |
| `name` | `VARCHAR(400)` | NOT NULL |
| `group_name` | `VARCHAR(400)` |  |
| `version` | `VARCHAR(200)` |  |
| `purl` | `TEXT` |  |
| `cpe` | `VARCHAR(600)` |  |
| `ecosystem` | `VARCHAR(40)` |  |
| `package_name` | `VARCHAR(500)` |  |
| `supplier` | `VARCHAR(300)` |  |
| `scope` | `VARCHAR(20)` |  |
| `hashes` | `JSONB` | NOT NULL |
| `license_expression` | `TEXT` |  |
| `license_class` | `VARCHAR(20)` | NOT NULL |
| `is_root` | `BOOLEAN` | NOT NULL |
| `direct` | `BOOLEAN` | NOT NULL |
| `depth` | `INTEGER` |  |
| `flags` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_sbom_components_pkg` (organization_id, ecosystem, package_name), `ix_sbom_components_purl` (organization_id, purl)

*Composite unique:* `uq_sbom_components_version_ref` (version_id, bom_ref)

#### `sbom_dependencies`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `version_id` | `UUID` | FK -> `sbom_versions.id`, NOT NULL, IDX |
| `parent_ref` | `VARCHAR(500)` | NOT NULL |
| `child_ref` | `VARCHAR(500)` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite unique:* `uq_sbom_dependencies_edge` (version_id, parent_ref, child_ref)

#### `sbom_osv_advisories`

*Isolation:* **global**

| Column | Type | Notes |
|---|---|---|
| `id` | `VARCHAR(120)` | PK |
| `aliases` | `JSONB` | NOT NULL |
| `summary` | `TEXT` |  |
| `details` | `TEXT` |  |
| `severity` | `VARCHAR(20)` |  |
| `cvss_vector` | `VARCHAR(400)` |  |
| `cvss_score` | `FLOAT` |  |
| `affected` | `JSONB` | NOT NULL |
| `published` | `TIMESTAMPTZ` |  |
| `modified` | `TIMESTAMPTZ` |  |
| `withdrawn` | `TIMESTAMPTZ` |  |
| `origin` | `VARCHAR(20)` | NOT NULL |
| `fetched_at` | `TIMESTAMPTZ` | NOT NULL |

#### `sbom_osv_packages`

*Isolation:* **global**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `advisory_id` | `VARCHAR(120)` | FK -> `sbom_osv_advisories.id`, NOT NULL |
| `ecosystem` | `VARCHAR(60)` | NOT NULL |
| `name` | `VARCHAR(500)` | NOT NULL |

*Composite indexes:* `ix_sbom_osv_packages_pkg` (ecosystem, name)

*Composite unique:* `uq_sbom_osv_packages_key` (advisory_id, ecosystem, name)

#### `sbom_settings`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `values` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

#### `sbom_subjects`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(300)` | NOT NULL |
| `description` | `TEXT` |  |
| `application` | `VARCHAR(300)` |  |
| `asset_id` | `UUID` | FK -> `assets.id`, IDX |
| `business_service_id` | `UUID` | FK -> `business_services.id` |
| `latest_version_id` | `UUID` |  |
| `created_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_sbom_subjects_org_name` (organization_id, name)

#### `sbom_versions`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `subject_id` | `UUID` | FK -> `sbom_subjects.id`, NOT NULL, IDX |
| `version_no` | `INTEGER` | NOT NULL |
| `format` | `VARCHAR(20)` | NOT NULL |
| `spec_version` | `VARCHAR(20)` | NOT NULL |
| `serial_number` | `VARCHAR(200)` |  |
| `document_name` | `VARCHAR(300)` |  |
| `document_hash` | `VARCHAR(64)` | NOT NULL |
| `filename` | `VARCHAR(400)` |  |
| `root_ref` | `VARCHAR(500)` |  |
| `doc_metadata` | `JSONB` | NOT NULL |
| `warnings` | `JSONB` | NOT NULL |
| `component_count` | `INTEGER` | NOT NULL |
| `dependency_count` | `INTEGER` | NOT NULL |
| `vulnerable_count` | `INTEGER` | NOT NULL |
| `matched_at` | `TIMESTAMPTZ` |  |
| `imported_by_label` | `VARCHAR(200)` |  |
| `created_at` | `TIMESTAMPTZ` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite unique:* `uq_sbom_versions_subject_no` (subject_id, version_no)

#### `sbom_vulnerabilities`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `version_id` | `UUID` | FK -> `sbom_versions.id`, NOT NULL, IDX |
| `component_id` | `UUID` | FK -> `sbom_components.id`, NOT NULL, IDX |
| `advisory_id` | `VARCHAR(120)` | NOT NULL |
| `source` | `VARCHAR(20)` | NOT NULL |
| `aliases` | `JSONB` | NOT NULL |
| `summary` | `TEXT` |  |
| `severity` | `VARCHAR(20)` |  |
| `cvss_score` | `FLOAT` |  |
| `cvss_vector` | `VARCHAR(400)` |  |
| `fixed_versions` | `JSONB` | NOT NULL |
| `malicious` | `BOOLEAN` | NOT NULL |
| `chains` | `JSONB` | NOT NULL |
| `direct` | `BOOLEAN` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite unique:* `uq_sbom_vulnerabilities_comp_adv` (component_id, advisory_id)

#### `secret_exposure_state`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `last_sync_at` | `TIMESTAMPTZ` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

#### `secret_repositories`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(200)` | NOT NULL |
| `url` | `TEXT` | NOT NULL |
| `branch` | `VARCHAR(200)` |  |
| `mode` | `VARCHAR(10)` | NOT NULL |
| `token_enc` | `TEXT` | enc |
| `asset_id` | `UUID` | FK -> `assets.id` |
| `enabled` | `BOOLEAN` | NOT NULL |
| `max_bytes` | `BIGINT` | NOT NULL |
| `last_scan_at` | `TIMESTAMPTZ` |  |
| `last_status` | `VARCHAR(20)` | NOT NULL |
| `last_error` | `TEXT` |  |
| `created_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_secret_repositories_org_name` (organization_id, name)

#### `secret_scan_jobs`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `kind` | `VARCHAR(20)` | NOT NULL |
| `status` | `VARCHAR(20)` | NOT NULL |
| `repository_id` | `UUID` | FK -> `secret_repositories.id` |
| `label` | `VARCHAR(400)` |  |
| `requested_by_label` | `VARCHAR(200)` |  |
| `created_at` | `TIMESTAMPTZ` | NOT NULL |
| `started_at` | `TIMESTAMPTZ` |  |
| `finished_at` | `TIMESTAMPTZ` |  |
| `files_scanned` | `INTEGER` | NOT NULL |
| `bytes_scanned` | `BIGINT` | NOT NULL |
| `hits` | `INTEGER` | NOT NULL |
| `secrets_new` | `INTEGER` | NOT NULL |
| `sightings_new` | `INTEGER` | NOT NULL |
| `findings` | `INTEGER` | NOT NULL |
| `skipped` | `JSONB` | NOT NULL |
| `error` | `TEXT` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_secret_scan_jobs_org_status` (organization_id, status)

#### `secret_sightings`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `secret_id` | `UUID` | FK -> `exposed_secrets.id`, NOT NULL, IDX |
| `source` | `VARCHAR(40)` | NOT NULL |
| `rule_id` | `VARCHAR(120)` |  |
| `repository` | `VARCHAR(400)` |  |
| `path` | `TEXT` |  |
| `line` | `INTEGER` |  |
| `commit_sha` | `VARCHAR(80)` |  |
| `archive_member` | `TEXT` |  |
| `asset_id` | `UUID` | FK -> `assets.id` |
| `finding_id` | `UUID` | FK -> `findings.id` |
| `repository_id` | `UUID` | FK -> `secret_repositories.id` |
| `scan_job_id` | `UUID` | FK -> `secret_scan_jobs.id` |
| `location_hash` | `VARCHAR(64)` | NOT NULL |
| `seen_count` | `INTEGER` | NOT NULL |
| `first_seen_at` | `TIMESTAMPTZ` | NOT NULL |
| `last_seen_at` | `TIMESTAMPTZ` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_secret_sightings_place` (organization_id, asset_id, path, line)

*Composite unique:* `uq_secret_sightings_secret_loc` (secret_id, location_hash)

#### `sentinel_action_results`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `action_id` | `UUID` | FK -> `sentinel_actions.id`, NOT NULL |
| `at` | `TIMESTAMPTZ` | NOT NULL |
| `phase` | `VARCHAR(20)` | NOT NULL |
| `applied_ok` | `BOOLEAN` |  |
| `effective` | `BOOLEAN` |  |
| `expected` | `VARCHAR(300)` |  |
| `observed` | `VARCHAR(500)` |  |
| `verdict` | `VARCHAR(24)` | NOT NULL |
| `detail` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_sentinel_action_results_action` (organization_id, action_id)

#### `sentinel_actions`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `incident_id` | `UUID` | FK -> `sentinel_incidents.id` |
| `correlation_id` | `VARCHAR(80)` | NOT NULL |
| `action_type` | `VARCHAR(40)` | NOT NULL |
| `target` | `VARCHAR(200)` | NOT NULL |
| `device_id` | `UUID` |  |
| `params` | `JSONB` | NOT NULL |
| `level` | `INTEGER` | NOT NULL |
| `status` | `VARCHAR(20)` | NOT NULL |
| `proposed_by` | `VARCHAR(200)` | NOT NULL |
| `source_kind` | `VARCHAR(40)` | NOT NULL |
| `source_id` | `VARCHAR(200)` |  |
| `reason` | `TEXT` |  |
| `evidence` | `JSONB` | NOT NULL |
| `policy_snapshot` | `JSONB` | NOT NULL |
| `checks` | `JSONB` | NOT NULL |
| `exec_checks` | `JSONB` | NOT NULL |
| `detail` | `TEXT` |  |
| `approved_by_label` | `VARCHAR(200)` |  |
| `approved_at` | `TIMESTAMPTZ` |  |
| `applied_at` | `TIMESTAMPTZ` |  |
| `expires_at` | `TIMESTAMPTZ` |  |
| `rolled_back_at` | `TIMESTAMPTZ` |  |
| `effect` | `VARCHAR(16)` |  |
| `attempts` | `INTEGER` | NOT NULL |
| `escalated` | `BOOLEAN` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_sentinel_actions_incident` (organization_id, incident_id), `ix_sentinel_actions_status` (organization_id, status)

#### `sentinel_baselines`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `series_key` | `VARCHAR(300)` | NOT NULL |
| `dow_hour` | `INTEGER` | NOT NULL |
| `median` | `FLOAT` | NOT NULL |
| `mad` | `FLOAT` | NOT NULL |
| `p95` | `FLOAT` | NOT NULL |
| `n` | `INTEGER` | NOT NULL |
| `state` | `VARCHAR(16)` | NOT NULL |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite unique:* `uq_sentinel_baselines_bucket` (organization_id, series_key, dow_hour)

#### `sentinel_coordination`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `ts` | `TIMESTAMPTZ` | NOT NULL |
| `kind` | `VARCHAR(30)` | NOT NULL |
| `peer_state` | `VARCHAR(20)` | NOT NULL |
| `responder_active` | `BOOLEAN` |  |
| `detail` | `TEXT` |  |
| `actor_label` | `VARCHAR(200)` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_sentinel_coordination_org_ts` (organization_id, ts)

#### `sentinel_devices`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(200)` | NOT NULL |
| `product` | `VARCHAR(20)` | NOT NULL |
| `observer_name` | `VARCHAR(255)` | NOT NULL |
| `base_url` | `VARCHAR(500)` |  |
| `verify_tls` | `BOOLEAN` | NOT NULL |
| `vdom` | `VARCHAR(64)` |  |
| `asset_id` | `UUID` | FK -> `assets.id` |
| `credential_ref` | `VARCHAR(120)` |  |
| `enabled` | `BOOLEAN` | NOT NULL |
| `policies` | `JSONB` | NOT NULL |
| `capability` | `JSONB` | NOT NULL |
| `capability_checked_at` | `TIMESTAMPTZ` |  |
| `capability_requested_at` | `TIMESTAMPTZ` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_sentinel_devices_name` (organization_id, name)

#### `sentinel_evidence`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `incident_id` | `UUID` | FK -> `sentinel_incidents.id`, NOT NULL |
| `layer` | `VARCHAR(24)` | NOT NULL |
| `claim` | `TEXT` | NOT NULL |
| `observed` | `FLOAT` |  |
| `baseline` | `FLOAT` |  |
| `deviation` | `FLOAT` |  |
| `unit` | `VARCHAR(24)` |  |
| `ts` | `TIMESTAMPTZ` |  |
| `source` | `VARCHAR(60)` | NOT NULL |
| `confidence` | `VARCHAR(16)` | NOT NULL |
| `asset_id` | `UUID` |  |
| `correlation` | `VARCHAR(120)` |  |
| `weight_hint` | `VARCHAR(16)` | NOT NULL |
| `detail` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_sentinel_evidence_inc` (organization_id, incident_id)

#### `sentinel_incident_events`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `incident_id` | `UUID` | FK -> `sentinel_incidents.id`, NOT NULL |
| `ts` | `TIMESTAMPTZ` | NOT NULL |
| `kind` | `VARCHAR(32)` | NOT NULL |
| `layer` | `VARCHAR(24)` |  |
| `text` | `TEXT` | NOT NULL |
| `event_ref` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_sentinel_incident_events_inc` (organization_id, incident_id, ts)

#### `sentinel_incidents`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `ref` | `VARCHAR(32)` | NOT NULL |
| `status` | `VARCHAR(20)` | NOT NULL, IDX |
| `first_seen` | `TIMESTAMPTZ` | NOT NULL |
| `last_seen` | `TIMESTAMPTZ` | NOT NULL |
| `closed_at` | `TIMESTAMPTZ` |  |
| `device_id` | `UUID` | FK -> `sentinel_devices.id` |
| `equipment` | `VARCHAR(255)` | NOT NULL |
| `product` | `VARCHAR(20)` | NOT NULL |
| `policy` | `VARCHAR(200)` |  |
| `src_ip` | `VARCHAR(64)` | NOT NULL |
| `src_country` | `VARCHAR(64)` |  |
| `src_trusted` | `BOOLEAN` | NOT NULL |
| `attack_family` | `VARCHAR(40)` | NOT NULL |
| `severity` | `VARCHAR(16)` | NOT NULL |
| `severity_history` | `JSONB` | NOT NULL |
| `event_count` | `INTEGER` | NOT NULL |
| `blocked_count` | `INTEGER` | NOT NULL |
| `passed_count` | `INTEGER` | NOT NULL |
| `score` | `INTEGER` | NOT NULL |
| `confidence` | `FLOAT` | NOT NULL |
| `score_factors` | `JSONB` | NOT NULL |
| `impact` | `JSONB` | NOT NULL |
| `layers_unknown` | `JSONB` | NOT NULL |
| `notes` | `JSONB` | NOT NULL |
| `exploit_available` | `BOOLEAN` | NOT NULL |
| `target_vulnerable` | `BOOLEAN` | NOT NULL |
| `waf_blocked` | `BOOLEAN` | NOT NULL |
| `window_start` | `TIMESTAMPTZ` |  |
| `window_end` | `TIMESTAMPTZ` |  |
| `related_assets` | `JSONB` | NOT NULL |
| `cves` | `JSONB` | NOT NULL |
| `context` | `JSONB` | NOT NULL |
| `recommendation` | `VARCHAR(40)` |  |
| `ai` | `JSONB` | NOT NULL |
| `similar` | `JSONB` | NOT NULL |
| `fp_reason` | `VARCHAR(60)` |  |
| `resolution_note` | `TEXT` |  |
| `closed_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_sentinel_incidents_key` (organization_id, equipment, src_ip, attack_family, status), `ix_sentinel_incidents_org_score` (organization_id, score)

*Composite unique:* `uq_sentinel_incidents_ref` (organization_id, ref)

#### `sentinel_metric_queries`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `asset_id` | `UUID` | FK -> `assets.id`, NOT NULL |
| `kind` | `VARCHAR(20)` | NOT NULL |
| `label` | `VARCHAR(120)` | NOT NULL |
| `unit` | `VARCHAR(20)` | NOT NULL |
| `query` | `TEXT` | NOT NULL |
| `enabled` | `BOOLEAN` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_sentinel_metric_queries_asset` (organization_id, asset_id)

#### `sentinel_peers`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(120)` | NOT NULL |
| `url` | `VARCHAR(500)` | NOT NULL |
| `token_enc` | `TEXT` | enc |
| `verify_tls` | `BOOLEAN` | NOT NULL |
| `enabled` | `BOOLEAN` | NOT NULL |
| `state` | `VARCHAR(20)` | NOT NULL |
| `responder_active` | `BOOLEAN` |  |
| `last_checked_at` | `TIMESTAMPTZ` |  |
| `last_detail` | `TEXT` |  |
| `delegated_at` | `TIMESTAMPTZ` |  |
| `reverted_at` | `TIMESTAMPTZ` |  |
| `reverted_by_label` | `VARCHAR(200)` |  |
| `revert_reason` | `TEXT` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

#### `sentinel_policies`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `action_type` | `VARCHAR(40)` | NOT NULL |
| `level` | `INTEGER` | NOT NULL |
| `min_confidence` | `INTEGER` | NOT NULL |
| `ttl_minutes` | `INTEGER` | NOT NULL |
| `max_ttl_minutes` | `INTEGER` | NOT NULL |
| `max_per_hour` | `INTEGER` | NOT NULL |
| `enabled` | `BOOLEAN` | NOT NULL |
| `note` | `VARCHAR(300)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_sentinel_policies_action` (organization_id, action_type)

#### `sentinel_responder_status`

*Isolation:* **global**

| Column | Type | Notes |
|---|---|---|
| `node` | `VARCHAR(120)` | PK |
| `last_tick_at` | `TIMESTAMPTZ` | NOT NULL |
| `ok` | `BOOLEAN` | NOT NULL |
| `run_as` | `VARCHAR(64)` |  |
| `credentials_ok` | `BOOLEAN` | NOT NULL |
| `credential_problems` | `JSONB` | NOT NULL |
| `credential_refs` | `JSONB` | NOT NULL |
| `summary` | `JSONB` | NOT NULL |

#### `sentinel_settings`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `values` | `JSONB` | NOT NULL |
| `metrics_token_enc` | `TEXT` | enc |
| `feed_token_hash` | `VARCHAR(64)` |  |
| `feed_token_rotated_at` | `TIMESTAMPTZ` |  |
| `sweep_cursor` | `TIMESTAMPTZ` |  |
| `sweep_cursor_ids` | `JSONB` | NOT NULL |
| `last_sweep_at` | `TIMESTAMPTZ` |  |
| `last_sweep` | `JSONB` | NOT NULL |
| `risk_ack_label` | `VARCHAR(200)` |  |
| `risk_ack_at` | `TIMESTAMPTZ` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

#### `soar_approvals`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `run_id` | `UUID` | FK -> `soar_runs.id`, NOT NULL |
| `playbook_id` | `UUID` | NOT NULL |
| `step_id` | `VARCHAR(80)` | NOT NULL |
| `state` | `VARCHAR(20)` | NOT NULL |
| `approver_role` | `VARCHAR(80)` | NOT NULL |
| `escalate_to_role` | `VARCHAR(80)` |  |
| `escalation_minutes` | `INTEGER` |  |
| `prompt` | `TEXT` | NOT NULL |
| `summary` | `JSONB` | NOT NULL |
| `requested_at` | `TIMESTAMPTZ` | NOT NULL |
| `due_at` | `TIMESTAMPTZ` | NOT NULL |
| `escalated_at` | `TIMESTAMPTZ` |  |
| `decided_at` | `TIMESTAMPTZ` |  |
| `decided_by_id` | `UUID` |  |
| `decided_by_label` | `VARCHAR(200)` |  |
| `comment` | `TEXT` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_soar_approvals_org_state_due` (organization_id, state, due_at)

*Composite unique:* `uq_soar_approvals_run_step` (run_id, step_id)

#### `soar_compensations`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `run_id` | `UUID` | FK -> `soar_runs.id`, NOT NULL |
| `step_id` | `VARCHAR(80)` | NOT NULL |
| `kind` | `VARCHAR(30)` | NOT NULL |
| `target_type` | `VARCHAR(30)` | NOT NULL |
| `target_id` | `VARCHAR(80)` | NOT NULL |
| `field` | `VARCHAR(60)` |  |
| `before` | `JSONB` | NOT NULL |
| `after` | `JSONB` | NOT NULL |
| `state` | `VARCHAR(20)` | NOT NULL |
| `detail` | `TEXT` |  |
| `created_at` | `TIMESTAMPTZ` | NOT NULL |
| `reverted_at` | `TIMESTAMPTZ` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Named single-column indexes:* `ix_soar_compensations_run` (run_id)

#### `soar_evidence`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `run_id` | `UUID` | FK -> `soar_runs.id`, NOT NULL |
| `step_id` | `VARCHAR(80)` | NOT NULL |
| `case_id` | `VARCHAR(80)` |  |
| `label` | `VARCHAR(200)` | NOT NULL |
| `snapshot` | `JSONB` | NOT NULL |
| `digest` | `VARCHAR(64)` | NOT NULL |
| `collected_at` | `TIMESTAMPTZ` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Named single-column indexes:* `ix_soar_evidence_run` (run_id)

#### `soar_playbook_versions`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `playbook_id` | `UUID` | FK -> `soar_playbooks.id`, NOT NULL, IDX |
| `version` | `INTEGER` | NOT NULL |
| `definition` | `JSONB` | NOT NULL |
| `digest` | `VARCHAR(64)` | NOT NULL |
| `step_classes` | `JSONB` | NOT NULL |
| `notes` | `TEXT` |  |
| `published_by_label` | `VARCHAR(200)` |  |
| `published_at` | `TIMESTAMPTZ` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite unique:* `uq_soar_playbook_versions_pb_version` (playbook_id, version)

#### `soar_playbooks`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `slug` | `VARCHAR(80)` | NOT NULL |
| `name` | `VARCHAR(200)` | NOT NULL |
| `description` | `TEXT` |  |
| `enabled` | `BOOLEAN` | NOT NULL |
| `draft` | `JSONB` | NOT NULL |
| `draft_updated_at` | `TIMESTAMPTZ` |  |
| `draft_updated_by_label` | `VARCHAR(200)` |  |
| `current_version_id` | `UUID` |  |
| `current_version` | `INTEGER` | NOT NULL |
| `tags` | `JSONB` | NOT NULL |
| `starter` | `VARCHAR(80)` |  |
| `schedule_state` | `JSONB` | NOT NULL |
| `run_count` | `INTEGER` | NOT NULL |
| `last_run_at` | `TIMESTAMPTZ` |  |
| `created_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_soar_playbooks_org_slug` (organization_id, slug)

#### `soar_runs`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `playbook_id` | `UUID` | FK -> `soar_playbooks.id`, NOT NULL |
| `version_id` | `UUID` | FK -> `soar_playbook_versions.id`, NOT NULL |
| `version` | `INTEGER` | NOT NULL |
| `trigger_event` | `VARCHAR(60)` | NOT NULL |
| `trigger_payload` | `JSONB` | NOT NULL |
| `inputs` | `JSONB` | NOT NULL |
| `state` | `VARCHAR(20)` | NOT NULL |
| `cursor` | `VARCHAR(80)` |  |
| `context` | `JSONB` | NOT NULL |
| `outputs` | `JSONB` | NOT NULL |
| `error` | `TEXT` |  |
| `idempotency_key` | `VARCHAR(64)` | NOT NULL |
| `resume_at` | `TIMESTAMPTZ` |  |
| `claimed_by` | `VARCHAR(120)` |  |
| `claimed_at` | `TIMESTAMPTZ` |  |
| `steps_executed` | `INTEGER` | NOT NULL |
| `compensated` | `BOOLEAN` | NOT NULL |
| `initiated_by_id` | `UUID` |  |
| `initiated_by_label` | `VARCHAR(200)` | NOT NULL |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `started_at` | `TIMESTAMPTZ` |  |
| `finished_at` | `TIMESTAMPTZ` |  |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_soar_runs_org_state_resume` (organization_id, state, resume_at), `ix_soar_runs_playbook_created` (playbook_id, created_at)

*Composite unique:* `uq_soar_runs_org_idem` (organization_id, idempotency_key)

#### `soar_settings`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `kill_switch` | `BOOLEAN` | NOT NULL |
| `kill_reason` | `TEXT` |  |
| `killed_by_label` | `VARCHAR(200)` |  |
| `killed_at` | `TIMESTAMPTZ` |  |
| `max_concurrent_runs` | `INTEGER` | NOT NULL |
| `max_runs_per_hour` | `INTEGER` | NOT NULL |
| `allowed_integration_ops` | `JSONB` | NOT NULL |
| `approval_for_automated` | `BOOLEAN` | NOT NULL |
| `retention_days` | `INTEGER` | NOT NULL |
| `suppressed_total` | `INTEGER` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

#### `soar_step_runs`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `run_id` | `UUID` | FK -> `soar_runs.id`, NOT NULL |
| `step_id` | `VARCHAR(80)` | NOT NULL |
| `step_type` | `VARCHAR(40)` | NOT NULL |
| `step_class` | `VARCHAR(30)` | NOT NULL |
| `iteration` | `INTEGER` | NOT NULL |
| `attempt` | `INTEGER` | NOT NULL |
| `status` | `VARCHAR(20)` | NOT NULL |
| `input` | `JSONB` | NOT NULL |
| `output` | `JSONB` | NOT NULL |
| `error` | `TEXT` |  |
| `next_step` | `VARCHAR(80)` |  |
| `resume_at` | `TIMESTAMPTZ` |  |
| `started_at` | `TIMESTAMPTZ` | NOT NULL |
| `finished_at` | `TIMESTAMPTZ` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_soar_step_runs_run` (run_id, started_at)

*Composite unique:* `uq_soar_step_runs_run_step_iter_attempt` (run_id, step_id, iteration, attempt)

#### `soar_webhook_deliveries`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `webhook_id` | `UUID` | FK -> `soar_webhooks.id`, NOT NULL |
| `signature_digest` | `VARCHAR(64)` | NOT NULL |
| `received_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite unique:* `uq_soar_webhook_deliveries_sig` (organization_id, signature_digest)

#### `soar_webhooks`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `slug` | `VARCHAR(80)` | NOT NULL |
| `name` | `VARCHAR(200)` | NOT NULL |
| `enabled` | `BOOLEAN` | NOT NULL |
| `secret_enc` | `TEXT` | enc |
| `last_received_at` | `TIMESTAMPTZ` |  |
| `received_count` | `INTEGER` | NOT NULL |
| `created_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_soar_webhooks_org_slug` (organization_id, slug)

#### `tip_feed_runs`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `feed_id` | `UUID` | FK -> `tip_feeds.id`, NOT NULL |
| `started_at` | `TIMESTAMPTZ` | NOT NULL |
| `finished_at` | `TIMESTAMPTZ` |  |
| `status` | `VARCHAR(20)` | NOT NULL |
| `attempts` | `SMALLINT` | NOT NULL |
| `trigger` | `VARCHAR(20)` | NOT NULL |
| `counts` | `JSONB` | NOT NULL |
| `error` | `TEXT` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_tip_feed_runs_feed` (organization_id, feed_id, started_at)

#### `tip_feeds`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(160)` | NOT NULL |
| `kind` | `VARCHAR(20)` | NOT NULL |
| `url` | `VARCHAR(1000)` | NOT NULL |
| `enabled` | `BOOLEAN` | NOT NULL |
| `interval_minutes` | `INTEGER` | NOT NULL |
| `auth_kind` | `VARCHAR(20)` | NOT NULL |
| `credentials_enc` | `TEXT` | enc |
| `verify_tls` | `BOOLEAN` | NOT NULL |
| `options` | `JSONB` | NOT NULL |
| `default_type` | `VARCHAR(20)` | NOT NULL |
| `default_confidence` | `SMALLINT` | NOT NULL |
| `default_tlp` | `VARCHAR(20)` | NOT NULL |
| `default_labels` | `JSONB` | NOT NULL |
| `valid_days` | `INTEGER` | NOT NULL |
| `reliability` | `VARCHAR(1)` | NOT NULL |
| `credibility` | `SMALLINT` | NOT NULL |
| `max_retries` | `SMALLINT` | NOT NULL |
| `cursor` | `VARCHAR(200)` |  |
| `last_sync_at` | `TIMESTAMPTZ` |  |
| `last_success_at` | `TIMESTAMPTZ` |  |
| `next_run_at` | `TIMESTAMPTZ` |  |
| `last_status` | `VARCHAR(20)` | NOT NULL |
| `last_error` | `TEXT` |  |
| `consecutive_failures` | `INTEGER` | NOT NULL |
| `last_counts` | `JSONB` | NOT NULL |
| `total_items` | `INTEGER` | NOT NULL |
| `created_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_tip_feeds_name` (organization_id, name)

#### `tip_indicators`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `stix_id` | `VARCHAR(120)` | NOT NULL |
| `type` | `VARCHAR(20)` | NOT NULL |
| `value` | `TEXT` | NOT NULL |
| `value_norm` | `TEXT` | NOT NULL |
| `net` | `INET` |  |
| `pattern` | `TEXT` | NOT NULL |
| `pattern_type` | `VARCHAR(20)` | NOT NULL |
| `name` | `VARCHAR(400)` |  |
| `description` | `TEXT` |  |
| `base_confidence` | `SMALLINT` | NOT NULL |
| `confidence` | `SMALLINT` | NOT NULL |
| `valid_from` | `TIMESTAMPTZ` | NOT NULL |
| `valid_until` | `TIMESTAMPTZ` |  |
| `revoked` | `BOOLEAN` | NOT NULL |
| `expired_at` | `TIMESTAMPTZ` |  |
| `tlp` | `VARCHAR(20)` | NOT NULL |
| `labels` | `JSONB` | NOT NULL |
| `kill_chain_phases` | `JSONB` | NOT NULL |
| `technique_ids` | `JSONB` | NOT NULL |
| `external_refs` | `JSONB` | NOT NULL |
| `sources` | `JSONB` | NOT NULL |
| `source` | `VARCHAR(200)` |  |
| `reliability` | `VARCHAR(1)` |  |
| `credibility` | `SMALLINT` |  |
| `feed_id` | `UUID` | FK -> `tip_feeds.id` |
| `first_seen_at` | `TIMESTAMPTZ` |  |
| `last_seen_at` | `TIMESTAMPTZ` |  |
| `sighting_count` | `INTEGER` | NOT NULL |
| `last_sighted_at` | `TIMESTAMPTZ` |  |
| `decayed_at` | `TIMESTAMPTZ` |  |
| `created_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_tip_indicators_updated` (organization_id, updated_at), `ix_tip_indicators_value` (organization_id, value_norm)

*Named single-column indexes:* `ix_tip_indicators_net` (net)

*Composite unique:* `uq_tip_indicator_stix` (organization_id, stix_id), `uq_tip_indicator_value` (organization_id, type, value_norm)

#### `tip_objects`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `stix_id` | `VARCHAR(120)` | NOT NULL |
| `type` | `VARCHAR(40)` | NOT NULL |
| `name` | `VARCHAR(400)` | NOT NULL |
| `description` | `TEXT` |  |
| `aliases` | `JSONB` | NOT NULL |
| `labels` | `JSONB` | NOT NULL |
| `confidence` | `SMALLINT` | NOT NULL |
| `tlp` | `VARCHAR(20)` | NOT NULL |
| `revoked` | `BOOLEAN` | NOT NULL |
| `first_seen` | `TIMESTAMPTZ` |  |
| `last_seen` | `TIMESTAMPTZ` |  |
| `technique_ids` | `JSONB` | NOT NULL |
| `kill_chain_phases` | `JSONB` | NOT NULL |
| `external_refs` | `JSONB` | NOT NULL |
| `properties` | `JSONB` | NOT NULL |
| `article_id` | `UUID` | FK -> `threat_articles.id` |
| `source` | `VARCHAR(200)` |  |
| `feed_id` | `UUID` | FK -> `tip_feeds.id` |
| `created_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_tip_objects_type` (organization_id, type)

*Composite unique:* `uq_tip_object_stix` (organization_id, stix_id)

#### `tip_relationships`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `stix_id` | `VARCHAR(120)` | NOT NULL |
| `relationship_type` | `VARCHAR(40)` | NOT NULL |
| `source_ref` | `VARCHAR(120)` | NOT NULL |
| `target_ref` | `VARCHAR(120)` | NOT NULL |
| `description` | `TEXT` |  |
| `confidence` | `SMALLINT` | NOT NULL |
| `start_time` | `TIMESTAMPTZ` |  |
| `stop_time` | `TIMESTAMPTZ` |  |
| `tlp` | `VARCHAR(20)` | NOT NULL |
| `feed_id` | `UUID` | FK -> `tip_feeds.id` |
| `created_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_tip_rel_source` (organization_id, source_ref), `ix_tip_rel_target` (organization_id, target_ref)

*Composite unique:* `uq_tip_relationship` (organization_id, source_ref, relationship_type, target_ref)

#### `tip_settings`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `values` | `JSONB` | NOT NULL |
| `index_generation` | `INTEGER` | NOT NULL |
| `updated_at` | `TIMESTAMPTZ` |  |
| `updated_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

#### `tip_sightings`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `stix_id` | `VARCHAR(120)` | NOT NULL |
| `indicator_id` | `UUID` | FK -> `tip_indicators.id`, NOT NULL |
| `origin` | `VARCHAR(10)` | NOT NULL |
| `where_kind` | `VARCHAR(10)` | NOT NULL |
| `where_value` | `VARCHAR(400)` | NOT NULL |
| `count` | `INTEGER` | NOT NULL |
| `first_seen` | `TIMESTAMPTZ` | NOT NULL |
| `last_seen` | `TIMESTAMPTZ` | NOT NULL |
| `field` | `VARCHAR(80)` |  |
| `event_refs` | `JSONB` | NOT NULL |
| `note` | `TEXT` |  |
| `alert_id` | `VARCHAR(80)` |  |
| `created_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_tip_sightings_last` (organization_id, last_seen)

*Composite unique:* `uq_tip_sighting` (organization_id, indicator_id, origin, where_kind, where_value)

#### `trusted_networks`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `cidr` | `VARCHAR(64)` | NOT NULL |
| `reason` | `TEXT` | NOT NULL |
| `created_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_trusted_networks_org_cidr` (organization_id, cidr)

#### `ueba_anomalies`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `entity_id` | `UUID` | FK -> `ueba_entities.id`, NOT NULL |
| `detector` | `VARCHAR(40)` | NOT NULL |
| `feature` | `VARCHAR(40)` | NOT NULL |
| `hour` | `TIMESTAMPTZ` | NOT NULL |
| `observed` | `FLOAT` | NOT NULL |
| `baseline_median` | `FLOAT` |  |
| `baseline_mad` | `FLOAT` |  |
| `samples` | `INTEGER` | NOT NULL |
| `z_score` | `FLOAT` | NOT NULL |
| `score` | `FLOAT` | NOT NULL |
| `classification` | `VARCHAR(30)` | NOT NULL |
| `explanation` | `TEXT` | NOT NULL |
| `details` | `JSONB` | NOT NULL |
| `status` | `VARCHAR(20)` | NOT NULL |
| `suppressed_by` | `VARCHAR(80)` |  |
| `rba_observation_id` | `VARCHAR(80)` |  |
| `alert_id` | `VARCHAR(80)` |  |
| `reviewed_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_ueba_anomalies_hour` (organization_id, hour)

*Composite unique:* `uq_ueba_anomaly` (organization_id, entity_id, detector, feature, hour)

#### `ueba_baselines`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `entity_id` | `UUID` | FK -> `ueba_entities.id`, NOT NULL |
| `feature` | `VARCHAR(40)` | NOT NULL |
| `medians` | `JSONB` | NOT NULL |
| `mads` | `JSONB` | NOT NULL |
| `samples` | `JSONB` | NOT NULL |
| `computed_at` | `TIMESTAMPTZ` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite unique:* `uq_ueba_baseline` (organization_id, entity_id, feature)

#### `ueba_entities`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `entity_type` | `VARCHAR(20)` | NOT NULL |
| `name` | `VARCHAR(400)` | NOT NULL |
| `display_name` | `VARCHAR(400)` |  |
| `first_seen` | `TIMESTAMPTZ` | NOT NULL |
| `last_seen` | `TIMESTAMPTZ` | NOT NULL |
| `attributes` | `JSONB` | NOT NULL |
| `profile` | `JSONB` | NOT NULL |
| `baseline_state` | `VARCHAR(30)` | NOT NULL |
| `history_hours` | `INTEGER` | NOT NULL |
| `risk_score` | `FLOAT` | NOT NULL |
| `anomaly_count_7d` | `INTEGER` | NOT NULL |
| `last_anomaly_at` | `TIMESTAMPTZ` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_ueba_entities_risk` (organization_id, risk_score)

*Composite unique:* `uq_ueba_entity` (organization_id, entity_type, name)

#### `ueba_hourly`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `entity_id` | `UUID` | FK -> `ueba_entities.id`, NOT NULL |
| `hour` | `TIMESTAMPTZ` | NOT NULL |
| `metrics` | `JSONB` | NOT NULL |
| `sets` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_ueba_hourly_hour` (organization_id, hour)

*Composite unique:* `uq_ueba_hourly` (organization_id, entity_id, hour)

#### `ueba_state`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `values` | `JSONB` | NOT NULL |
| `last_hour` | `TIMESTAMPTZ` |  |
| `peers` | `JSONB` | NOT NULL |
| `last_run` | `JSONB` | NOT NULL |
| `updated_at` | `TIMESTAMPTZ` |  |
| `updated_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

#### `ueba_suppressions`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `entity_type` | `VARCHAR(20)` |  |
| `entity_pattern` | `VARCHAR(400)` |  |
| `detector` | `VARCHAR(40)` |  |
| `value` | `VARCHAR(400)` |  |
| `reason` | `TEXT` | NOT NULL |
| `expires_at` | `TIMESTAMPTZ` |  |
| `hits` | `INTEGER` | NOT NULL |
| `created_by_label` | `VARCHAR(200)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

#### `xdr_chains`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `entity_type` | `VARCHAR(20)` | NOT NULL |
| `entity_value` | `VARCHAR(255)` | NOT NULL |
| `entities` | `JSONB` | NOT NULL |
| `domains` | `JSONB` | NOT NULL |
| `steps` | `INTEGER` | NOT NULL |
| `score` | `FLOAT` | NOT NULL |
| `technique_ids` | `JSONB` | NOT NULL |
| `timeline` | `JSONB` | NOT NULL |
| `vulnerabilities` | `JSONB` | NOT NULL |
| `first_seen` | `TIMESTAMPTZ` | NOT NULL |
| `last_seen` | `TIMESTAMPTZ` | NOT NULL |
| `status` | `VARCHAR(20)` | NOT NULL |
| `dedupe_key` | `VARCHAR(200)` | NOT NULL |
| `alert_id` | `VARCHAR(80)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_xdr_chains_org_last` (organization_id, last_seen)

*Composite unique:* `uq_xdr_chains_organization_id` (organization_id, dedupe_key)

#### `xdr_connectors`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `kind` | `VARCHAR(20)` | NOT NULL |
| `name` | `VARCHAR(120)` | NOT NULL |
| `enabled` | `BOOLEAN` | NOT NULL |
| `config` | `JSONB` | NOT NULL |
| `credentials_enc` | `TEXT` | enc |
| `poll_interval_minutes` | `INTEGER` | NOT NULL |
| `cursor` | `JSONB` | NOT NULL |
| `status` | `VARCHAR(20)` | NOT NULL |
| `last_pull_at` | `TIMESTAMPTZ` |  |
| `last_success_at` | `TIMESTAMPTZ` |  |
| `last_error` | `TEXT` |  |
| `consecutive_errors` | `INTEGER` | NOT NULL |
| `pulled_total` | `BIGINT` | NOT NULL |
| `last_pull_count` | `INTEGER` | NOT NULL |
| `rate_limit_remaining` | `INTEGER` |  |
| `rate_limited_until` | `TIMESTAMPTZ` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite unique:* `uq_xdr_connectors_organization_id` (organization_id, name)

#### `xdr_detections`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `rule` | `VARCHAR(60)` | NOT NULL |
| `title` | `VARCHAR(300)` | NOT NULL |
| `severity` | `SMALLINT` | NOT NULL |
| `entity_type` | `VARCHAR(20)` | NOT NULL |
| `entity_value` | `VARCHAR(255)` | NOT NULL |
| `domains` | `JSONB` | NOT NULL |
| `technique_ids` | `JSONB` | NOT NULL |
| `evidence` | `JSONB` | NOT NULL |
| `first_seen` | `TIMESTAMPTZ` | NOT NULL |
| `last_seen` | `TIMESTAMPTZ` | NOT NULL |
| `hits` | `INTEGER` | NOT NULL |
| `dedupe_key` | `VARCHAR(200)` | NOT NULL |
| `alert_id` | `VARCHAR(80)` |  |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

*Composite indexes:* `ix_xdr_detections_org_last` (organization_id, last_seen)

*Composite unique:* `uq_xdr_detections_organization_id` (organization_id, dedupe_key)

#### `xdr_signals`

*Isolation:* **strict**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `ts` | `TIMESTAMPTZ` | NOT NULL |
| `event_id` | `UUID` |  |
| `event_ts` | `TIMESTAMPTZ` |  |
| `dataset` | `VARCHAR(120)` | NOT NULL |
| `domain` | `VARCHAR(20)` | NOT NULL |
| `kind` | `VARCHAR(40)` | NOT NULL |
| `severity` | `SMALLINT` | NOT NULL |
| `user_name` | `VARCHAR(255)` |  |
| `host_name` | `VARCHAR(255)` |  |
| `source_ip` | `VARCHAR(64)` |  |
| `destination_ip` | `VARCHAR(64)` |  |
| `technique_ids` | `JSONB` | NOT NULL |
| `count` | `INTEGER` | NOT NULL |
| `summary` | `VARCHAR(500)` | NOT NULL |
| `detail` | `JSONB` | NOT NULL |
| `organization_id` | `UUID` | FK -> `organizations.id`, NOT NULL, IDX |

*Composite indexes:* `ix_xdr_signals_org_host` (organization_id, host_name), `ix_xdr_signals_org_ts` (organization_id, ts), `ix_xdr_signals_org_user` (organization_id, user_name)

## Trust

Declared in `backend/veyrs/models/trust.py`.

#### `trusted_cas`

*Isolation:* **global**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `name` | `VARCHAR(200)` | NOT NULL, UQ |
| `pem` | `TEXT` | NOT NULL |
| `fingerprint` | `VARCHAR(64)` | NOT NULL, UQ |
| `subject` | `VARCHAR(1000)` | NOT NULL |
| `issuer` | `VARCHAR(1000)` | NOT NULL |
| `serial` | `VARCHAR(80)` | NOT NULL |
| `role` | `VARCHAR(16)` | NOT NULL |
| `not_before` | `TIMESTAMPTZ` |  |
| `not_after` | `TIMESTAMPTZ` |  |
| `is_enabled` | `BOOLEAN` | NOT NULL |
| `note` | `VARCHAR(500)` | NOT NULL |
| `added_by_id` | `UUID` | FK -> `users.id` |
| `added_by_label` | `VARCHAR(255)` | NOT NULL |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

## Web Tls

Declared in `backend/veyrs/models/web_tls.py`.

#### `installation_settings`

*Isolation:* **global**

| Column | Type | Notes |
|---|---|---|
| `key` | `VARCHAR(64)` | PK |
| `value` | `JSONB` | NOT NULL |
| `updated_at` | `TIMESTAMPTZ` |  |
| `updated_by_label` | `VARCHAR(255)` |  |

#### `web_certificates`

*Isolation:* **global**

| Column | Type | Notes |
|---|---|---|
| `id` | `UUID` | PK |
| `status` | `VARCHAR(16)` | NOT NULL, IDX |
| `source` | `VARCHAR(16)` | NOT NULL |
| `common_name` | `VARCHAR(255)` | NOT NULL |
| `requested_names` | `JSONB` | NOT NULL |
| `requested_subject` | `JSONB` | NOT NULL |
| `key_type` | `VARCHAR(16)` | NOT NULL |
| `key_sealed` | `TEXT` | NOT NULL |
| `key_fingerprint` | `VARCHAR(64)` | NOT NULL, IDX |
| `csr_pem` | `TEXT` |  |
| `cert_pem` | `TEXT` |  |
| `chain_pem` | `TEXT` |  |
| `cert_fingerprint` | `VARCHAR(64)` | IDX |
| `subject` | `VARCHAR(1000)` |  |
| `issuer` | `VARCHAR(1000)` |  |
| `serial` | `VARCHAR(80)` |  |
| `names` | `JSONB` | NOT NULL |
| `not_before` | `TIMESTAMPTZ` |  |
| `not_after` | `TIMESTAMPTZ` |  |
| `checks` | `JSONB` | NOT NULL |
| `note` | `VARCHAR(500)` | NOT NULL |
| `created_by_id` | `UUID` | FK -> `users.id` |
| `created_by_label` | `VARCHAR(255)` | NOT NULL |
| `activated_at` | `TIMESTAMPTZ` |  |
| `activated_by_label` | `VARCHAR(255)` |  |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, IDX |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL |

#### `web_tls_nodes`

*Isolation:* **global**

| Column | Type | Notes |
|---|---|---|
| `node` | `VARCHAR(255)` | PK |
| `state` | `VARCHAR(32)` | NOT NULL |
| `detail` | `TEXT` | NOT NULL |
| `desired_fingerprint` | `VARCHAR(64)` |  |
| `served_fingerprint` | `VARCHAR(64)` |  |
| `redirect_http` | `BOOLEAN` | NOT NULL |
| `nginx_version` | `VARCHAR(64)` |  |
| `checked_at` | `TIMESTAMPTZ` |  |
| `applied_at` | `TIMESTAMPTZ` |  |
