---
title: CMDB and asset sources
purpose: Explain how VEYRS reads external asset inventories (uploaded exports, generic JSON APIs, NetBox) into a staging area, compares them and promotes them into the asset register.
scope: Backend behaviour of the `asset sources` API tag routes under `/asset-sources`. It does not cover the asset register itself (assets-inventory.md), team import (authentication-accounts.md) or scanner connectors (integrations.md).
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/api/v1/cmdb.py, backend/veyrs/services/cmdb.py, backend/veyrs/services/netbox_template.py, backend/veyrs/services/netbox_reader.py, backend/veyrs/models/cmdb.py, backend/veyrs/api/v1/__init__.py, frontend/console/app.js, tests/test_phase40_asset_sources.py, tests/test_phase42_netbox_and_team_import.py, tests/test_asset_source_preview.py]
related: [functional/assets-inventory.md, functional/integrations.md, integrations/README.md, api/guide.md, DATABASE_SCHEMA.md]
---

# CMDB and asset sources

Full per-endpoint reference: [`../api/reference/asset-sources.md`](../api/reference/asset-sources.md). Connector internals (driver HTTP details) are owned by [`../integrations/README.md`](../integrations/README.md); this page documents the behaviour contract.

## Design

```mermaid
flowchart LR
  S["asset_sources row"] --> D["ASSET_DRIVERS: file, http_json, netbox"]
  D --> R["SourceRecord list, no DB access"]
  N["NetBox template"] --> D
  R --> Y["cmdb.sync: the only writer"]
  Y --> T["asset_source_records staging"]
  T -->|"explicit promote"| A["assets register"]
  T --> C["cmdb.compare"]
```

**Legend.** Rectangles are code or tables. Solid arrows are data flow. The only edge into `assets` is the explicit promote step, which is the design point: a sync writes to `assets` only through promotion (`services/cmdb.py:1-40`, `models/cmdb.py:1-45`). Since 0.68.0 a NetBox source always auto-promotes and creates assets (`auto_promotes` / `creates_assets`, `services/cmdb.py:1023-1031`), so for NetBox the promotion step runs inside every sync; other drivers keep the explicit step.

Invariants stated in the code:

- A source is created **disabled** (`is_enabled: bool = False`, `api/v1/cmdb.py:70`) and a disabled source refuses to sync (`services/cmdb.py:1225-1232`).
- A pull source with no `collections` is **inert**, not "everything" (`is_inert` in `_out`, `api/v1/cmdb.py:245-255`). A NetBox source with no NetBox template syncs nothing (`NO_TEMPLATE`, `services/cmdb.py:556-559`).
- Credentials are stored in `credentials_enc` (Fernet envelope, `security/secrets.py`) and never returned: `AssetSourceOut` has only `credentials_set`.
- A record that a source stops reporting is marked **absent**; the asset is never deleted, deactivated or emptied by an import (`services/cmdb.py:1598-1605`). A NetBox record that the template's filter leaves out is **out of scope**, not absent: the sync asks NetBox (ids only) which unseen records still exist and marks absent only the ones NetBox deleted (`out_of_scope`, `services/cmdb.py:642`; 0.66.0).
- Identity per source is `UNIQUE(organization_id, source_id, external_key)`, so NetBox device 42 and CMDB record 42 never collide with `assets.external_id`.

Team scope: tag `asset sources` is in `REFUSED_TAGS` (`security/scope.py:104-105`), so any team-restricted principal gets 403 `this endpoint reports on the whole estate and cannot be narrowed to a team` on every route here.

Module and console: the routes belong to the built-in module `cmdb` ("CMDB sources", on by default); switched off, the router answers 404 (`api/v1/__init__.py:31`). The console page is *Settings → Data intake → Asset sources* (`#/admin?tab=sources`, hidden while the module is off), whose title carries the 0.91.0 ⓘ *About this section* help (`PAGE_HELP['admin:sources']`).

**When a sync runs**: only when someone starts it (console *Sync*, *Save* of a NetBox source, `POST .../sync`, `POST .../upload`). `AssetSourceRun.trigger` has a `scheduled` value (`models/cmdb.py:235-236`), but no timer, tick step or module job calls `cmdb.sync`: its only callers are the two routes (`api/v1/cmdb.py:959`, `:986`). The page help's "read on a schedule" describes that intent, not a running schedule; an installation that wants periodic syncs calls the sync route from its own scheduler.

## Features

### 1. Driver catalogue

| Item | Detail |
|------|--------|
| What | Lists the three drivers, the normalised field vocabulary and the fields compared between sources. |
| How | `list_drivers` `api/v1/cmdb.py:330` returns `describe_drivers` (`services/cmdb.py:953`). |
| Use | `GET /api/v1/asset-sources/drivers` |
| Permissions | `importer:read` |
| Drivers | `file` (upload of CSV, TSV, JSON or XLSX; no credentials; needs a field map); `http_json` (any JSON API; credentials `scheme`, `token`, `username`, `password`, `header_name`; needs a field map); `netbox` (ONE sign-in method since 0.60.0: credential `token`, or `username` + `password` exchanged on every run at `/api/users/tokens/provision/` for a read-only token that expires within 30 minutes and is deleted afterwards when NetBox allows it; a stored v2 token `nbt_…` is sent as `Bearer`; no field map: what syncs is the source's NetBox template, see below; asset collections `dcim.devices`, `virtualization.virtual-machines`). |
| Known fields | `external_id, name, hostname, fqdn, serial, asset_type, operating_system, os_version, environment, criticality, exposure, data_classification, location, owner_label, team_label, status_label, ip_addresses, mac_addresses, tags` (`KNOWN_FIELDS`, `services/cmdb.py:89-94`). |
| Status | Verified (test `test_the_drivers_endpoint_names_all_three`) |

### 2. Register, read, update, delete a source

| Item | Detail |
|------|--------|
| What | CRUD of `asset_sources`. |
| How | `create_source` `api/v1/cmdb.py:362`, `read_source` `:667`, `update_source` `:676`, `delete_source` `:713`, `list_sources` `:348` (ordered by `priority`, then `slug`). A NetBox source is always stored with `auto_promote` and `promote_creates_assets` on and empty `value_maps` (0.68.0). Validation `_validate` (`api/v1/cmdb.py:264`): driver must be a known driver; every `field_map` key must be a known field or `extra.<name>`; every `value_maps` target for an enum field must map only to values VEYRS accepts; `include_fields` must be known fields and must keep at least one field the `match_order` ladder can read; `match_order` rungs are `external_id, serial, fqdn, hostname, ip, name`; NetBox `collections` must be one of the two known. On update the **resulting** row is re-validated (an enabled fetching source must have a base URL). Passing `credentials: {}` clears the stored secret; omitting the key keeps it. Delete removes the source and its staging rows only; assets previously promoted are untouched. |
| Use | `GET|POST /api/v1/asset-sources`, `GET|PATCH|DELETE /api/v1/asset-sources/{source_id}`. Console: *Settings → Data intake → Asset sources*. |
| Permissions | `importer:read` (read), `importer:admin` (create, update, delete). |
| Data | `asset_sources`, `audit_log` (`cmdb.source.created|updated|deleted`). |

### 2b. Clear the data of a source (0.62.0)

| Item | Detail |
|------|--------|
| What | Empty a source and keep its configuration (URL, credentials, sections, fields, overrides). |
| How | `clear_preview` / `clear_source` in `api/v1/cmdb.py` -> `cmdb.clear_summary` / `cmdb.clear`. Always removes the staged records (`asset_source_records`) and the run history (`asset_source_runs`) of that source and resets `last_sync_at`, `last_error`, `last_run_id`. With `delete_assets` it also soft-deletes (`deleted_at`, `is_active=false`, the same as `DELETE /assets/{id}`) the live assets whose `assets.source` is this source slug, **except** an asset another source also describes (a record of another source points at it, or `attributes.sources` names another feed). Assets created by a scanner, an agent or an operator carry another `source` and are never touched. Findings, tickets and history stay in the database. |
| Use | `GET /api/v1/asset-sources/{source_id}/clear` = what would be removed: `records`, `runs`, `assets`, `assets_shared`, `open_findings`, `open_tickets`. `POST /api/v1/asset-sources/{source_id}/clear` body `{delete_assets: bool, confirm: "<slug>"}`; returns the same counts plus `assets_deleted`. Console: Asset sources, **Clear data**, option A (data only, default) or B (data and the assets it created). |
| Permissions | `importer:admin`; `delete_assets` also needs `asset:delete` (403 otherwise). |
| Data | `asset_source_records`, `asset_source_runs`, `assets` (option B only), `audit_log` (`cmdb.source.cleared`, plus one `asset.delete` per asset removed). |
| Errors | 422 when `confirm` is not the source slug. |
| Status | Verified (tests `tests/test_asset_source_clear_0620.py`) |
| Key fields | `priority` (default 100; lower number wins at promotion), `auto_promote`, `promote_creates_assets`, `verify_tls`, `record_path` (JSON path to the list), `match_order`, `include_fields`. |
| Errors | 404 `asset source not found`; 409 `asset source '<slug>' already exists`; 422 for each validation above and `base_url is required for a source VEYRS fetches from`. |
| Status | Verified (tests `test_a_source_is_created_disabled_and_never_echoes_its_credentials`, `test_a_field_map_targeting_a_field_veyrs_does_not_have_is_refused`) |

### 3. Test a source

| Item | Detail |
|------|--------|
| What | Reach the source and report a sample record; writes no VEYRS row. |
| How | `test_source` `api/v1/cmdb.py:819` -> `test_connection` (`services/cmdb.py:1081`). For `file` it answers `ok` without reaching anything. For NetBox (0.60.0) the driver's `probe` (`services/cmdb.py:697-725`) signs in and reads ONE record of each templated collection: it returns how it signed in (`auth`: `token` or `username_password`), per collection the NetBox `count`, their sum as `records`, and a sample record, in seconds whatever the estate size. Other pull drivers fetch only the first page (`PAGE_SIZE`, 200 records) and return that count, a lower bound, and the first record. A sync still uses the full cap (`MAX_RECORDS` 50,000, `MAX_PAGES` 500). |
| Use | `POST /api/v1/asset-sources/{source_id}/test` |
| Permissions | `importer:admin` |
| Errors | 502 with the `CmdbError` message (rejected credentials HTTP 401/403, remote HTTP >= 400, non-JSON body, undecryptable credentials `re-enter them`, `could not reach <host>: ...` since 0.55.1, a NetBox source without a template). |
| Status | Verified |

### 3b. Preview an import (the console Test button, 0.55.0)

| Item | Detail |
|------|--------|
| What | Read the whole source and say, record by record, what a sync would stage. Writes nothing: no staging row, no run, no audit entry. |
| How | `preview_source` -> `cmdb.preview`. Fetches with the full cap, then for each record computes its state against the staged rows (`new`, `changed`, `unchanged`, same `content_hash` rule as `_ingest`) and the asset it would link to (`resolve_asset`, then `_sibling`). Fields come back **un-narrowed** so the operator can choose; the state uses the narrowing the import would use (`include_fields` in the body, else the source allowlist). Also returns `coverage` (records carrying a value, per field), `counts` (incl. `absent`, `duplicate`, `out_of_scope`), and at most `PREVIEW_ROWS` (2,000) records (`truncated` says when there are more). Since 0.60.0 the read itself stops at 2,000 records per section and a body `collections` (for example `["dcim.devices"]`) previews one section (`previewable_collections`, `services/cmdb.py:1346`); when the read stopped early the answer carries `complete: false`, counts cover what was read and nothing is reported absent. A disabled source may be previewed. |
| Use | `POST /api/v1/asset-sources/{source_id}/preview` body `{"include_fields": [...], "collections": [...]}` (both optional). |
| Permissions | `importer:write` |
| Errors | 502 for any `CmdbError`; 422 for an `include_fields` the match ladder cannot use; `file` sources are previewed by uploading with `dry_run`. |
| Console | Settings → Data intake → Asset sources → **Test** opens the preview: tick the fields (count of records carrying each) and the records (filter by text or state), optionally save the fields as the source allowlist, then **Import selected**. |
| Status | Verified (tests `tests/test_asset_source_preview.py`) |

### 4. Sync (pull) into staging

| Item | Detail |
|------|--------|
| What | Read every configured collection and write staging rows; optionally preview. |
| How | `sync_source` `api/v1/cmdb.py:923` -> `sync` (`services/cmdb.py:1198`). Steps: refuse if disabled; build a `SourceSpec`; leave the transaction and fetch via the driver (NetBox: the template's lists page by page through `every_row`, `services/netbox_reader.py:74`, following NetBox's own `next` link with only scheme and host reset to the base URL; 429/502/503/504 retried after 2, 5, 15 s; 0.67.0); compute out-of-scope keys; create an `AssetSourceRun` (not persisted for a dry run); `narrow` to `include_fields`; `_ingest` (`services/cmdb.py:1487`). After a real run the saved team-match rule is re-applied (`reapply`) and the OS rows that moved are re-correlated (`correlate_os_changes`, `services/cmdb.py:1883`) (`services/cmdb.py:1336-1338`). |
| Ingest rules | Duplicate `external_key` inside one fetch is rejected. An unchanged `content_hash` counts as `records_unchanged`. Otherwise `resolve_asset` walks `match_order` (`services/cmdb.py:1113`); if nothing matches, `_sibling` looks for a record of **another** source sharing any match key (JSONB `?|`, `services/cmdb.py:1167-1174`) and inherits its asset or identity key. Status becomes `matched` or `unmatched`; `ignored` records are never re-linked. With `auto_promote` on the source, promotion runs inline. With `mark_absent` (default true for a pull), previously known keys not seen are flagged `is_absent`. |
| Selection (0.55.0) | Optional body `{external_keys, include_fields, save_include_fields}`. `external_keys` limits the run to those records (an empty list is 422) and such a run **never marks anything absent**; `include_fields` overrides the allowlist for this run only (same ladder validation as the source form); `save_include_fields` also stores it on the source and needs `importer:admin` (403 otherwise), audited as `cmdb.source.updated`. The `cmdb.source.synced` audit entry records `selected` and `fields`. No body = the previous behaviour. |
| Use | `POST /api/v1/asset-sources/{source_id}/sync?dry_run=false`. Response is the run summary (`AssetSourceRunOut`): `records_seen/created/updated/unchanged/rejected`, `assets_matched/unmatched/promoted/created`, `records_absent`, `reject_reasons`, `reject_samples` (max 20). |
| Permissions | `importer:write` |
| Data | `asset_source_runs`, `asset_source_records`, `assets` (only via auto promote), `audit_log` (`cmdb.source.synced`). |
| Errors | 422 `this source is fed by upload; POST the export to /asset-sources/{id}/upload` for a `file` driver; 502 for any `CmdbError` (the failure is committed first so `last_error` is kept); a disabled source is also a `CmdbError` and therefore 502 `source '<slug>' is disabled...`. |
| Transaction (0.62.0) | The remote is read **before** anything is written and with no database transaction open (`_leave_transaction` commits first; the same applies to Preview). Every connection has `idle_in_transaction_session_timeout = 60s`: before 0.62.0 a NetBox that took longer than a minute to read had its transaction terminated by PostgreSQL, and the sync failed with a 500 `internal_error` and no failed run recorded. The run row is created after the read and carries the time the read started. |
| Background job (0.68.0) | The console sends the sync (like every write) with `Prefer: respond-async`; it runs as a background job (the *Jobs* page, icon beside Settings) that can be stopped at its next checkpoint (every NetBox page, every 250 staged records), in which case nothing is saved. See [administration-platform](administration-platform.md). |
| Exceptional | A dry run creates no rows but counts identically to a real run. On the generic `http_json` driver a `next` link to a different origin is refused with a `CmdbError` instead of receiving the credentials (`services/cmdb.py:529-536`); the 0.39.1 finding about credentials following an off-host `next` link no longer applies. |
| Status | Verified (tests `test_a_sync_stages_the_record_and_writes_no_asset`, `test_a_dry_run_writes_nothing_at_all`, `test_a_record_the_source_stops_reporting_never_touches_its_asset`) |

### 5. Upload an export

| Item | Detail |
|------|--------|
| What | Feed a `file` source (or any source) with a CMDB export. |
| How | `upload_export` `api/v1/cmdb.py:971`: reads the whole body, rejects over 64 MiB (`MAX_UPLOAD_BYTES`, `services/cmdb.py:70`) or empty, then `cmdb.sync(blob=..., trigger="upload")`. `FileDriver.rows` picks XLSX (by `.xlsx` or `PK` magic), JSON (by `.json` or leading `{`/`[`) or delimited text with its own delimiter. Rows with no identifier at all (no external id, serial, fqdn, hostname, IP or name) are rejected with a reason. `mark_absent` defaults to **false** for uploads, because an operator may upload a filtered extract. |
| Use | `POST /api/v1/asset-sources/{source_id}/upload?dry_run=&mark_absent=` as `multipart/form-data` with field `file`. |
| Permissions | `importer:write` |
| Errors | 413 `export exceeds 64 MB`; 422 `the export is empty`; 422 with the `CmdbError` text (for example a header-less export). Note the size is checked after the whole file has been read into memory. |
| Status | Verified (tests `test_csv_is_read_with_its_own_delimiter`, `test_an_upload_does_not_declare_the_rest_of_the_estate_absent`) |

### 6. Run history

| Item | Detail |
|------|--------|
| How | `list_runs` `api/v1/cmdb.py:998`, newest first, `limit` 1-200 (default 25). |
| Use | `GET /api/v1/asset-sources/{source_id}/runs` |
| Permissions | `importer:read` |
| Errors | 404 `asset source not found`. |
| Status | Verified |

### 7. Staged records

| Item | Detail |
|------|--------|
| What | Browse and correct the per-source staging rows. |
| How | `list_records` `api/v1/cmdb.py:479`: filters `source_id`, `match_status`, `is_absent`, `promoted`, `location`, `owner_label`, `asset_type`, `status_label` (exact) and `q` (substring on name, hostname, fqdn, serial, external key, location, owner, team, operating system, status, type, and the IP list as text; 0.64.0); `limit` 1-500 (default 100), `offset`; ordered by name. **Returns a plain array** (no `Page` envelope, no total): the total and the drill-down come from `GET /asset-sources/records/facets` (same filters; `total`, `promoted`, `promotable`, `matched`, `unmatched`, `ignored`, `absent`, and the top 100 values with counts of `location`, `owner_label`, `asset_type`, `status_label`, each computed on the filtered set). The console screen is **Records** on each source (0.64.0). `patch_record` `api/v1/cmdb.py:563` accepts `match_status` (`matched|unmatched|ignored`) and `asset_id` (link by hand, `matched_by="manual"`; `null` unlinks). `ignored` removes a row from comparison and promotion without deleting it, so the next sync does not undo the operator's judgement. |
| Use | `GET /api/v1/asset-sources/records`, `PATCH /api/v1/asset-sources/records/{record_id}` |
| Permissions | `asset:read` (list), `asset:write` (patch) |
| Errors | 404 `record not found`, 404 `asset not found`, 422 `match_status must be one of [...]`. |
| Status | Verified |

### 8. Compare sources

| Item | Detail |
|------|--------|
| What | Side-by-side view of what several sources say about the same host. |
| How | `compare_sources` `api/v1/cmdb.py:414` -> `compare` (`services/cmdb.py:1959`). Records are grouped by `asset_id` when resolved, else by `identity_key`, so the comparison works before anything is promoted. `mode=conflicts` (groups where two sources disagree on a comparable field), `gaps` (groups a selected source does not know), `all`. Set fields (IPs, MACs) are compared as sets; strings case-insensitively; a field only one source knows is not a conflict. Comparable fields are listed in `models/cmdb.py` `COMPARABLE_FIELDS`. |
| Use | `GET /api/v1/asset-sources/compare?source_id=...&source_id=...&mode=conflicts&include_absent=false&limit=100&offset=0` (`mode` must match `^(conflicts|gaps|all)$`, `limit` max 500). |
| Permissions | `asset:read` |
| Status | Verified (tests `test_a_disagreement_between_two_sources_is_one_row`, `test_the_same_ips_in_a_different_order_are_not_a_conflict`, `test_a_host_one_source_has_never_heard_of_is_a_gap`) |

### 9. Summary

| Item | Detail |
|------|--------|
| How | `sources_summary` `api/v1/cmdb.py:406` -> `summary` (`services/cmdb.py:2070`): per source `records`, `matched`, `unmatched`, `absent`, `last_sync_at`, `last_error`. |
| Use | `GET /api/v1/asset-sources/summary` |
| Permissions | `asset:read` |
| Status | Verified |

### 10. Promote staged records into the register

| Item | Detail |
|------|--------|
| What | The only act that copies source values into `assets`. |
| How | `promote_records` `api/v1/cmdb.py:605` -> `promote` (`services/cmdb.py:1914`) -> `promote_record` (`services/cmdb.py:1721`). Copies only `PROMOTABLE_FIELDS` (`name, hostname, fqdn, asset_type, operating_system, os_version, environment, criticality, exposure, data_classification, location, ip_addresses, mac_addresses`); ownership foreign keys are never touched. A record with no linked asset is **declined** unless `create_assets=true`. Records are applied from highest `priority` number to lowest, so the lowest number is applied last and its values survive. Provenance is recorded on the asset (`attributes.sources[<slug>]`, `attributes.serial`); `assets.source` is set only when the asset is created. Since 0.77.0 promotion also turns the record's `operating_system` + `os_version` into installed software (see OS to CVE below). |
| Use | `POST /api/v1/asset-sources/promote` with `{record_ids:[...], create_assets:false}`. Response `{promoted, created, declined, requested}`. For a whole filter: `POST /api/v1/asset-sources/{source_id}/promote-batch` with the record filters plus `create_assets`, `after_id` and `limit` (≤ 500): promotes the next unpromoted, non-ignored, still-reported records ordered by id and returns `{promoted, created, declined, requested, next_after, remaining, done}`. Declined records keep their place behind the cursor, so a walk ends; an interrupted walk restarted without `after_id` resumes with what is left (0.64.0, console **Records → Promote all that match**). |
| Permissions | `asset:write` |
| Data | `assets`, `asset_source_records`, `audit_log` (`cmdb.record.promoted`). |
| Errors | 422 when `record_ids` is empty (`min_length=1`). Unknown ids are silently not selected and counted only in `requested`. |
| Status | Verified (tests `test_promotion_declines_to_invent_an_asset_by_default`, `test_the_lower_priority_number_is_the_one_whose_value_survives`) |

## NetBox driver notes

Since 0.67.0 a NetBox source syncs exactly what its **NetBox template** names (kind `veyrs.netbox-template/1`, `services/netbox_template.py:1-26`): per asset collection a NetBox filter in NetBox's own syntax and `{VEYRS field: NetBox path}` (for example `hostname` <- `name`, `extra.rack` <- `rack.name`), plus an optional `teams` list used by team import. Applying a template replaces the source's collections, field overrides and field allowlist; without one, Test and Sync answer `NO_TEMPLATE`. The built-in default mapping, *Field overrides*, *Collections* and the older `netbox-tree` route were removed in 0.67.0. Device roles still map to asset types through `NETBOX_ROLE_TYPES` (`services/cmdb.py:569`).

| Route | Behaviour |
|-------|-----------|
| `GET /asset-sources/{source_id}/netbox-template` | The template as a file (`get_netbox_template`, `api/v1/cmdb.py:845`). |
| `POST /asset-sources/{source_id}/netbox-template/plan` | What applying a template would change: fields that stop syncing, NetBox records matching each filter; writes nothing (`plan`, `services/netbox_template.py:211`). |
| `PUT` / `DELETE /asset-sources/{source_id}/netbox-template` | Apply / remove; audited `cmdb.source.template_applied` / `cmdb.source.template_removed`. |
| `POST /asset-sources/netbox-browse` | The NetBox explorer inside the source form (0.68.0-0.69.0): with the saved connection or the one being typed (also before the source exists), `path` `""` lists the apps (and `netbox_version`), `dcim` its endpoints, `dcim/devices` up to `limit` sample records (max 200) matching `filter`, with every field path they carry. One GET, writes nothing (`netbox_browse`, `api/v1/cmdb.py:636`; service `services/cmdb.py:771`). |

All four template routes and `netbox-browse` need `importer:admin`. In the console the NetBox source form has *Connection*, *Credentials*, *What to sync* (**By template**: the standard devices template or a file saved by the standalone `tools/netbox_explorer.py`; or **By API selection**: the explorer, where ticked fields are added to *What syncs*) and *Behaviour*; Save stores the selection and starts the sync as a background job. Since 0.73.0 a filter typed in the explorer only narrows the search unless *Also limits the sync* is chosen.

### OS to CVE (0.77.0-0.77.2)

A promoted record's `operating_system` + `os_version` become one `asset_products` row per asset and source, `detected_by = "cmdb:<slug>"` (`install_os`, `services/cmdb.py:1796-1850`). The version is read the way the advisory matcher reads it (`v7.2.4,build1234` -> `7.2.4`); with no version field the NetBox custom field `os_version` is used, and with no platform the NetBox device type stands in when the CVE dictionary cites it (Fortinet hardware names map to their firmware, `_FIRMWARE`, `services/cmdb.py:1852`). A product a scanner or agent already reports on the asset is left to it. When the OS moves the row is replaced; when the source stops reporting it, removed. After every sync and promotion `correlate_os_changes` re-matches the CVEs of the products that moved and closes what no longer applies. A scanner import adopts the inventory finding for the same CVE on the same asset instead of opening a second one. A name that resolves to no CVE product shows in `GET /assets/inventory/coverage` ([assets-inventory](assets-inventory.md)). Tests: `tests/test_cmdb_os_cve_0770.py`.

## Errors summary

| Code | Condition |
|------|-----------|
| 403 | Team-restricted principal (all routes); missing permission. |
| 404 | Source, record or asset not found in this organization. |
| 409 | Duplicate slug. |
| 413 | Upload over 64 MiB. |
| 422 | Validation (see features 2, 4, 5, 7). |
| 502 | Remote unreachable, credentials rejected or undecryptable, disabled source on sync/test. |

## Tests

`tests/test_phase40_asset_sources.py` (normalisation, identity, sync, comparison, promotion and the router), `tests/test_phase42_netbox_and_team_import.py`, `tests/test_asset_source_clear_0620.py` (clear data, no transaction during the read), `tests/test_asset_records_0640.py`, `tests/test_netbox_test_preview_0600.py`, `tests/test_netbox_template_0660.py`, `tests/test_netbox_reader_0670.py`, `tests/test_cmdb_os_cve_0770.py`.
