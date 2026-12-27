---
title: Assets and software inventory
purpose: Describe how VEYRS stores the asset register, business services and installed-software inventory, and how identity resolution decides whether software can ever match a CVE.
scope: Backend behaviour of the `assets` API tag (asset CRUD, business services, bulk ownership, software inventory and coverage). External CMDB feeds are in cmdb-asset-sources.md; team import is in authentication-accounts.md; the per-asset fix plan route is in remediation-fix-plans.md.
version: 0.113.0
verified: 2026-12-22
status: Verified
sources: [backend/veyrs/api/v1/assets.py, backend/veyrs/services/synced_fields.py, frontend/console/modules/xdr.js, backend/veyrs/api/v1/vuln_schemas.py, backend/veyrs/services/inventory.py, backend/veyrs/services/versions.py, backend/veyrs/models/assets.py, backend/veyrs/models/engagement.py, backend/veyrs/security/scope.py, frontend/console/app.js]
related: [functional/README.md, functional/cmdb-asset-sources.md, functional/vulnerability-management.md, functional/risk-engine.md, api/guide.md, DATABASE_SCHEMA.md]
---

# Assets and software inventory

Assets carry the **business context** (criticality, data classification, exposure, environment, owner, team) that the risk engine multiplies CVSS by. Installed software (`asset_products`) is the join that turns a CVE into a finding: CVE -> product -> version range -> installation -> asset. If the software cannot be resolved to a CPE-anchored product, no finding can ever be raised, silently. Most of this module exists to make that failure visible.

Full per-endpoint parameter reference: [`../api/reference/assets.md`](../api/reference/assets.md).

Console: *Estate → Inventory* (`#/assets`, with filter entries such as *Internet-exposed* and *No owning team*, `frontend/console/app.js:2179-2194`) and the asset page; the list title carries the 0.91.0 ⓘ *About this section* help (`PAGE_HELP.assets`). The console creates (`:5365`), deletes (`:5340`), re-correlates (`:5334`) and bulk-assigns (`:5270`) assets and reads the synced fields; it never calls `PATCH /assets/{asset_id}`, the core business-service routes, the installed-software routes or the `/assets/inventory/*` routes, so editing an asset's context, recording software by hand, onboarding hosts in bulk and reading the inventory coverage are API only.

## Vocabulary

Enumerations are validated in `backend/veyrs/api/v1/vuln_schemas.py:183-217` against `backend/veyrs/models/assets.py:23-71`.

| Field | Allowed values |
|-------|----------------|
| `asset_type` | `server`, `vm`, `container`, `kubernetes`, `workstation`, `laptop`, `firewall`, `router`, `switch`, `network_device`, `application`, `database`, `website`, `api`, `cloud_resource`, `saas`, `iot`, `other` |
| `criticality` | `critical`, `high`, `medium`, `low` |
| `data_classification` | `restricted`, `confidential`, `internal`, `public` |
| `exposure` | `internet`, `partner`, `internal`, `isolated` |
| `environment` | `production`, `staging`, `test`, `development`, `dr` |

Weights fed to the risk engine live next to the enums (`EXPOSURE_WEIGHT` and siblings, `models/assets.py:75-79`): for example exposure internet 1.0, partner 0.7, internal 0.4, isolated 0.1. See [risk-engine.md](risk-engine.md).

## Team scope on this router

`assets` is in `SCOPED_TAGS` (`backend/veyrs/security/scope.py:52`). A team-restricted principal only sees assets of its teams. Every single-asset route funnels through `_get_asset` (`api/v1/assets.py:42-57`), which answers **404, not 403**, for an asset that is deleted, in another organization or out of scope, so existence is never confirmed. API keys are never narrowed (`security/deps.py`, `Principal.scope` comment).

## Features

### 1. Business services

| Item | Detail |
|------|--------|
| What | A named service the business sells or depends on, with criticality, optional owner/team, `revenue_per_hour` and `currency` (default `CHF`). |
| Why | ITIL-style CMDB grouping; `revenue_per_hour` feeds the Executive risk profile (`models/assets.py:99`). |
| How | `create_service` `api/v1/assets.py:126`; `list_services` `api/v1/assets.py:140` (ordered by name, page size max 200). Unique per `(organization_id, name)` (`models/assets.py:86`). |
| Use | `POST /api/v1/assets/services`, `GET /api/v1/assets/services`. Console: Assets, business services. |
| Permissions | `asset:write` (create), `asset:read` (list). |
| Data | `business_services`. |
| Errors | 422 validation (`name` 1-200 chars, `currency` exactly 3 chars, `vuln_schemas.py:26-32`). A duplicate name is **not** handled in code: the unique constraint raises `IntegrityError`, which is a `SQLAlchemyError` and therefore surfaces as the generic 500 `internal_error` envelope (`main.py` handler). |
| Exceptional | The core `assets` router has no update or delete route for business services; the optional `bizservices` module adds `PATCH` and `DELETE /business-services/{service_id}` over the same table (see [business-services](business-services.md)). List is not team-scoped. |
| Status | Verified |

### 2. Create, list, read, update, delete assets

| Item | Detail |
|------|--------|
| What | CRUD of the asset register with soft delete. |
| Why | Single source of business context for risk, SLA, ownership and compliance signals. |
| How | `create_asset` `api/v1/assets.py:414`: persists, installs optional `products`, then **correlates immediately** (`correlation.correlate_asset`) so a known-vulnerable host does not wait for the next feed cycle (`correlate_asset`, `api/v1/assets.py:433`). `list_assets` `api/v1/assets.py:489`. `get_asset` `api/v1/assets.py:866` returns `AssetDetail` with installed products, `open_findings` and `max_risk_score` (`_detail`, `api/v1/assets.py:731`). `update_asset` `api/v1/assets.py:908` applies only fields present in the body (`exclude_unset`); if any risk-relevant field changed (`criticality`, `data_classification`, `exposure`, `environment`, `business_service_id`, `compensating_controls`) every open finding on the asset is re-scored with reason `asset context changed`. `delete_asset` `api/v1/assets.py:941` sets `deleted_at` and `is_active=false` (soft delete) and returns 204. |
| Use | `POST /api/v1/assets`, `GET /api/v1/assets`, `GET|PATCH|DELETE /api/v1/assets/{asset_id}`. Console: Assets. |
| Permissions | `asset:read`; `asset:write` (create/update); `asset:delete`. |
| Data | `assets`, `asset_products`, `products`, `vendors`, `findings` (read for counts / re-score), `audit_log`. |
| Components | `services/correlation.py`, `services/risk.py` (`rescore_findings`), `services/teams.py` (name resolution), `services/audit.py`. |
| Errors | 404 `asset not found`; 422 on invalid enum value (`asset_type`, `criticality`, `data_classification`, `exposure`, `environment`) on create **and, since 0.93.0, on update**; 422 on update for an explicit `null` on a field that cannot be empty (`name`, the five enums, `ip_addresses`, `compensating_controls`, `tags`, `attributes`, `is_active`; it was a 500); 401/403 per [API guide](../api/guide.md). |
| Exceptional | `UNIQUE(organization_id, external_id)` on assets (`models/assets.py:107`): a create with a duplicate `external_id` fails with the generic 500 envelope, not 409. Deleting an asset does not close its findings in this code path. `AssetOut` carries `team_name`, `owner_name`, `department_name` filled by one batched lookup per page (`_label`, `api/v1/assets.py:59-76`). |
| Status | Verified (see the example in the [API guide](../api/guide.md)) |

#### Aliases (0.113.0)

`assets.aliases` is a list of other names, set with `POST` or `PATCH` (up to 50, 255 characters each). `_clean_aliases` (`api/v1/vuln_schemas.py`) drops blanks and repeats (ignoring case) and splits an entry at its commas, because the console edits the list as one line. They exist for search and display: `asset_text` and `asset_ids` (`services/search.py`) are the one definition of "this text names a device", used by the asset, finding, ticket, issue and Sentinel incident lists and by the global search. They are not used to match a scan result or a scan target to an asset (`AssetIndex`, `find_asset`), and no asset source writes them. They are not unique.

#### List filters (as implemented)

`GET /api/v1/assets` (`api/v1/assets.py:488-603`):

| Parameter | Semantics |
|-----------|-----------|
| `q` | Case-insensitive substring on `name`, `hostname`, `fqdn`, an IP address or an alias (`asset_text`, `services/search.py`; addresses and aliases since 0.113.0). |
| `asset_type`, `criticality`, `data_classification` (0.75.0), `team_id`, `owner_id`, `department_id`, `business_service_id` | Exact match. |
| `exposure`, `environment` | Comma-separated list, "any of". |
| `exclude_exposure`, `exclude_environment` | Comma-separated list, "none of". Separate parameters on purpose so "not production" stays correct if a sixth environment is added. |
| `unowned=true` | Only assets with no team (invisible to team-scoped users). |
| `tag` | Asset `tags` array contains the value. |
| `is_active` | Boolean. |
| `fields` (0.75.0) | Comma-separated synced fields (`extra.vmid`, `serial`); their values are returned per row under `synced` (`synced_fields.values_for`). |
| `sf.<field>=text` (0.75.0) | Contains, case-insensitive, on one synced field (`synced_fields.asset_filter`); an unknown field is 422 (`api/v1/assets.py:582-589`). |
| `order` (0.50.5) | `name` (default), `type`, `environment`, `criticality`, `exposure`, `classification`; criticality and exposure sort by weight, not alphabetically (`_ASSET_ORDER`, `api/v1/assets.py:478-487`). Ties break on `name`, `id`. |
| `page` (>=1), `size` (1-200, default 50) | Pagination. |

The response is `Page[AssetOut]`: `items`, `total`, `limit`, `offset`, `page`, `size`.

### 3. Bulk edit: ownership and business context

| Item | Detail |
|------|--------|
| What | On up to 500 assets in one request: set `team_id`, `owner_id`, `department_id`, `business_service_id`, `location`, `criticality`, `data_classification`, `exposure`, `environment`; add or remove tags and compensating controls (`add_tags`, `remove_tags`, `add_controls`, `remove_controls`). Ownership, business service and location listed in `clear` are set to null. |
| Why | Ownership drives finding routing and SLA, and the business context drives every risk score; fixing them asset by asset does not scale. |
| How | `bulk_assign_assets` `api/v1/assets.py:649`. References are validated **once** before the loop (`_check_refs`), so an unknown team fails the whole request, while unknown or out-of-scope assets are reported per id under `rejected`. Tags and controls are merged, never replaced (`_merged`, `api/v1/assets.py:634`). A change to a risk input re-scores the open findings of the changed assets in one batch (`_rescore_open_findings`, `api/v1/assets.py:619`). A team-restricted principal may only assign into its own teams (403 otherwise), because handing an asset to an unseen team is a one-way door. |
| Use | Console: select rows on *Assets*, **Edit selected…**. API: `POST /api/v1/assets/bulk-assign`; response `{changed, unchanged, rejected, changed_count, unchanged_count, rejected_count}`. |
| Permissions | `asset:write`. |
| Data | `assets`, `findings` and `risk_score_history` through the re-score, `audit_log`: one `asset.update` per changed asset with old and new values, plus one `asset.bulk_assign` for the request, under the same correlation id. |
| Errors | 422 `nothing to assign: set a field or list it in clear`; 422 unknown tier, team, user, department or business service; 403 `cannot assign ownership outside your own team scope`. |
| Exceptional | An asset that already has every value is `unchanged` and gets no audit entry. Open findings that follow their asset change team at commit (`db.py`, 0.77.0). |
| Status | Verified |

### 4. Installed software on an asset

| Item | Detail |
|------|--------|
| What | Record which product and version is installed on an asset. Two flavours exist. |
| Why | Feeds correlation. |
| How (legacy) | `POST /assets/{asset_id}/products` (`add_products`, `api/v1/assets.py:961`) takes `[{vendor, product, version, install_path, detected_by}]` and trusts the operator's vendor string (`_install_products`, `api/v1/assets.py:79-116`), upserting a product by that name. A changed version records an inventory-change note on linked findings (`attribution.note_inventory_change`). Correlation runs afterwards. |
| How (CPE-aware) | `POST /assets/{asset_id}/products/bulk` (`add_products_bulk`, `api/v1/assets.py:994`) resolves every row through `inventory.install` (see feature 6) and returns a per-row verdict. Options: `detected_by` (default `manual`), `replace`, `correlate` (default true). 1-5000 items (`vuln_schemas.py:90`). |
| Remove | `DELETE /assets/{asset_id}/products/{install_id}` (`remove_product`, `api/v1/assets.py:977`), 204. No audit record is written for this route. |
| Permissions | `asset:write`. |
| Data | `asset_products` (unique `(asset_id, product_id, version)`, `models/assets.py:180`), `products`, `vendors`, `cpe`. |
| Errors | 404 `asset not found`, 404 `installation not found`; 422 when an item has neither `cpe` nor `product` (`vuln_schemas.py:82-86`). |
| Exceptional | The legacy route can create product rows that no CVE references; prefer the bulk route. |
| Status | Verified (tests: `tests/test_phase21_inventory_correlation.py`) |

### 5. Re-scan (re-correlate) one asset

| Item | Detail |
|------|--------|
| What | Re-run correlation for one asset against already-ingested CVEs. |
| How | `rescan_asset` `api/v1/assets.py:1026` -> `correlation.correlate_asset`; returns the stats dictionary. It does **not** launch a network scan. |
| Use | `POST /api/v1/assets/{asset_id}/rescan`. |
| Permissions | `asset:write`. |
| Errors | 404 `asset not found`. |
| Status | Verified |

### 6. Identity resolution (CPE anchoring)

| Item | Detail |
|------|--------|
| What | Decide which registry `Product` an inventory row refers to. |
| Why | NVD creates products from CPE tokens (`nginx` is vendor `f5`). An inventory saying vendor `Nginx` creates a second product the CVE join never finds, and the estate looks unaffected (module docstring `services/inventory.py:1-37`). |
| How | `resolve_identity` `services/inventory.py:183`, in order: (1) explicit CPE 2.3 string, no inference; (2) exact vendor+product hit in the registry; (3) product token alone, disambiguated by evidence (the registry product that has CVE applicability rows); (4) curated alias map `PRODUCT_ALIASES` (`inventory.py:57`, for example `nginx` to `f5:nginx`, `apache` to `apache:http_server`); (5) record as given but `matched=false`. Each resolution reports `anchored` (identity certain) and `matched` (CVE applicability rows exist) as separate claims, plus `source` and a note. |
| Versions | `install` (`inventory.py:262`) reduces distro package versions to upstream (`1:9.2p1-2+deb12u10` becomes the upstream version) and keeps the verbatim string in `raw_version`, because a distro backport leaves the upstream version unchanged (`services/inventory.py:305-318`). A versionless install never matches a range (the coverage report lists it). |
| `replace` | Drops installs previously reported by the same `detected_by` that are absent now; scoped so an agent sweep never deletes manually entered rows (`inventory.py:387-399`). |
| Status | Verified (tests: `tests/test_phase21_inventory_correlation.py`, names include `test_free_text_nginx_resolves_to_the_same_product_as_the_cpe`, `test_replace_is_scoped_to_the_reporting_source`) |

### 7. Dry-run resolution

| Item | Detail |
|------|--------|
| What | Show how an inventory export would be interpreted without committing. |
| How | `inventory_resolve` `api/v1/assets.py:790` resolves every item, builds per-row results and then calls `session.rollback()`. |
| Use | `POST /api/v1/assets/inventory/resolve`, body `{items:[{cpe|vendor+product, version}]}`. Response `{items, matched, results}`. |
| Permissions | `asset:read` (despite being a POST; nothing persists). |
| Errors | Per-row `error` for a malformed CPE or wildcard CPE (`not a CPE 2.3 string`, `CPE names no concrete vendor/product`), not an HTTP error. |
| Status | Verified |

### 8. Bulk host onboarding

| Item | Detail |
|------|--------|
| What | Create or update up to 2000 hosts together with their software in one call. |
| How | `inventory_import` `api/v1/assets.py:819`. For each host: `inventory.upsert_asset` (`inventory.py:431`) finds by `external_id`, then `fqdn`, then `hostname`, then `name` (in that order, so a rename does not fork an asset), then `inventory.install`, then optional correlation (`correlate`, default true). Findings are created in the same request. |
| Use | `POST /api/v1/assets/inventory/import`. Response includes `hosts`, `assets_created`, `added`, `updated`, `removed`, `anchored`, `matched`, `unmatched`, `findings_created`, `hosts_detail`. |
| Permissions | `asset:write`. |
| Data | `assets`, `asset_products`, `findings`, `audit_log` (`asset.inventory.import` per host). |
| Exceptional | Everything is one transaction: a failure on host 1500 rolls back all hosts. Request size is bounded by the 2000-host and 5000-items-per-host schema limits only. |
| Status | Verified |

### 9. Coverage and alias self-check

| Item | Detail |
|------|--------|
| What | Separate "nothing is vulnerable" from "nothing is matchable". |
| How | `inventory.coverage` (`inventory.py:487`) walks every installation of the organization and reports `installations`, `matchable`, `unmatched` (no applicability rows, with name suggestions) and `missing_version`, each detail list truncated to 200 entries. `inventory.verify_aliases` (`inventory.py:579`) checks each curated alias against the CPE data actually present. |
| Use | `GET /api/v1/assets/inventory/coverage`, `GET /api/v1/assets/inventory/aliases`. |
| Permissions | `asset:read`. |
| Exceptional | Since 0.41.0 `coverage` counts in SQL (one aggregate with an indexed `EXISTS` per installation) and fetches at most 200 detail rows per list, ordered by asset, vendor and product; before, it loaded every `asset_products` row and ran one applicability query per row. These two routes are declared before `/{asset_id}` deliberately (`api/v1/assets.py:758-764`); reordering them breaks them with a UUID parse error. |
| Status | Verified (on 2026-11-17 `coverage` on environment A reported 4246 installations, 221 matchable, 4025 unmatched) |

### 10. Synced-field columns and per-source records (0.75.0)

| Item | Detail |
|------|--------|
| What | Use any field an asset source synced as a list column or filter, and see every source record linked to one asset. |
| How | `synced_field_list` (`api/v1/assets.py:606`) returns every key that records linked to an asset carry, with how many assets carry it (`available`, `services/synced_fields.py:82`): the text columns, `tags`/`ip_addresses`/`mac_addresses`, and every `extra.*` key except `unmapped`. `asset_synced` (`api/v1/assets.py:875`) returns one entry per source record: source, external key, match status, `is_absent`, the synced `fields`, `raw` (the record exactly as the source sent it) and `can_sync` (0.109.0: the source is enabled and is not an upload). |
| Use | `GET /api/v1/assets/synced-fields?source_id=`, `GET /api/v1/assets/{asset_id}/synced`; `fields` / `sf.<field>` on the list (above). Console: *Assets → Columns…* (choice kept per browser) and the source cards on the asset page, each with *Sync this device* (0.109.0, `importer:write`; see [cmdb-asset-sources.md](cmdb-asset-sources.md), *One device*). |
| Permissions | `asset:read`. |
| Status | Verified |

Pairing assets with teams by a synced field (*Assets → Match to teams*, `POST /api/v1/teams/import/match-assets`, `team:write`, `api/v1/team_import.py:149`) is described with team import in [authentication-accounts.md](authentication-accounts.md).

### 11. Host activity panel (XDR module, 0.90.1)

When the optional `xdr` module is on and the user holds `xdr:read`, the asset page (core panel slot `asset-detail`, `frontend/console/app.js:5854`) and the finding page (`finding-detail`) show *Host activity*: the signals the connected EDR or SIEM reported on the asset's `hostname` over the last 7 days, grouped by alert summary (highest severity, hits, last seen; top 10), the number of XDR detections and chains involving the host, and a link to the entity timeline (`hostPanel`, `frontend/console/modules/xdr.js:298-323`). It reads `GET /api/v1/xdr/timeline/host/{hostname}?hours=168&events=false`. The panel is removed when the asset has no hostname; the hostname must equal the agent name in the SIEM. See [xdr.md](xdr.md). Status: Verified.

### 12. Asset groups (0.93.0)

The model `AssetGroup` (table `asset_groups`, `models/assets.py`) is a saved dynamic selection of assets: a `name` (unique per organization), a `description` and `criteria`, a map of `asset_type`, `criticality`, `data_classification`, `exposure`, `environment` and `tags` to lists of values. Until 0.93.0 nothing wrote it; since then:

| Operation | Endpoint | Permission |
|---|---|---|
| List | `GET /api/v1/assets/groups` | `asset:read` |
| Create | `POST /api/v1/assets/groups` with `{name, description, criteria}` (201) | `asset:admin` |
| Replace | `PUT /api/v1/assets/groups/{group_id}` | `asset:admin` |
| Delete | `DELETE /api/v1/assets/groups/{group_id}` (204) | `asset:admin` |

An unknown criteria key, or an enum value that is not a value of that asset field, is 422; a duplicate name is 409; a team-restricted principal is refused on writes (a group is organization-wide). Writes are audited (`asset_group.create`, `.update`, `.delete`). A group is stored, not evaluated: nothing resolves its criteria to a list of assets yet, and there is no console page. Its reference is `engagements.asset_group_id`: creating or updating an engagement with a group of another organization, or a missing one, is 422 (it was a foreign-key 500), and deleting a group clears the reference (ON DELETE SET NULL). Tests: `tests/test_engagement_admin_0930.py`.

## Errors common to the module

| Code | Condition |
|------|-----------|
| 401 | Missing or invalid credentials. |
| 403 | Missing permission; restricted team scope assigning outside scope (`bulk-assign`, and `team_id` in `PATCH /assets/{asset_id}`). |
| 404 | Asset absent, soft-deleted, other tenant or out of team scope. |
| 422 | Enum validation, empty `bulk-assign`, bad CPE rows; an `owner_id`, `team_id`, `department_id` or `business_service_id` that is not this tenant's on `POST /assets`, `PATCH /assets/{asset_id}` or `bulk-assign` (a foreign key alone would accept another tenant's id, RLS does not apply to it). |
| 500 | `internal_error` envelope for unhandled `SQLAlchemyError` (for example unique violations that are not pre-checked). |

## Tests

`tests/test_phase21_inventory_correlation.py`, `tests/test_phase34_inventory_and_scanning.py`, `tests/test_phase37_estate_lens.py`, `tests/test_phase10_hardening.py` exercise this module.
