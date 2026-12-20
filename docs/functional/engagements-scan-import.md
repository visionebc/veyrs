---
title: Engagements, scan import and risk acceptance
purpose: Document how scanner output is scoped into engagements and tests, de-duplicated into findings, reconciled on re-import, and how formal risk acceptances are requested, approved and expired.
scope: Backend behaviour of the `engagements` API tag (engagements, tests, dedupe registry, endpoints, risk acceptances) and the shared import pipeline. The upload route itself and scanner connectors are in integrations.md; parser and feed internals are owned by integrations/README.md.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/api/v1/engagements.py, backend/veyrs/services/engagements.py, backend/veyrs/services/dedupe.py, backend/veyrs/services/endpoints.py, backend/veyrs/services/importers/base.py, backend/veyrs/services/importers/__init__.py, backend/veyrs/models/engagement.py, backend/veyrs/api/v1/integrations.py, backend/veyrs/services/tick.py, frontend/console/app.js, frontend/console/modules/grc.js]
related: [functional/integrations.md, functional/vulnerability-management.md, functional/sla-escalation.md, integrations/README.md, api/guide.md, DATABASE_SCHEMA.md]
---

# Engagements, scan import and risk acceptance

Full per-endpoint reference: [`../api/reference/engagements.md`](../api/reference/engagements.md).

## Permission mapping (no dedicated resource)

Stated in `backend/veyrs/api/v1/engagements.py:1-17`: engagements and tests use `importer:*`; endpoints use `asset:*`; risk acceptance uses `risk:*` (the built-in `executive` role carries `risk:write` for formal acceptance). Reusing existing resources avoids a role migration, because unknown permission strings are rejected at import time by `require()` (`security/deps.py`).

Team scope: tag `engagements` is in `REFUSED_TAGS` (`security/scope.py:104`): team-restricted principals receive 403 on every route here. Consequently the helper lookups `_engagement`, `_finding`, `_acceptance` (`api/v1/engagements.py:720-738`) check only the organization, not team ownership.

Console: the core console calls none of the `/engagements` routes. Imports land in engagements implicitly (the `continuous-scanning` catch-all, or an `engagement_id` sent to the upload API); the finding page's *Accept risk* uses the single-finding route `POST /findings/{finding_id}/accept-risk` (`frontend/console/app.js:4633`), not the formal workflow below; and the optional `grc` module reads `GET /engagements/risk-acceptances/list` to bind exceptions (`frontend/console/modules/grc.js:326`). Engagements (including their update and delete), scan tests and their dedupe override, the dedupe registry, endpoints and requesting, approving, rejecting, revoking or expiring a formal acceptance are API only.

## The import pipeline (shared)

```mermaid
flowchart LR
  U["POST /integrations/imports or connector sync or agent result"] --> P["parser: PARSERS by format"]
  P --> I["base.ingest"]
  I --> A["resolve_asset: fqdn, hostname, ip"]
  I --> D["dedupe.resolve_identity"]
  D --> F["correlation.ensure_finding"]
  F --> S["record_sighting on ScanTest"]
  S --> R["reconcile_test: absent counters"]
  R -->|"threshold reached"| C["finding remediated, evidence absence"]
```

**Legend.** Boxes are functions or entry points. The final edge only fires when absence closure is on and the consecutive-absence threshold is reached. Source: `services/importers/__init__.py:29-153`, `services/importers/base.py:849-1090`.

Key behaviours in `base.ingest`:

- Every import lands in a `ScanTest` (`resolve_scope`, `services/importers/base.py:823`), inside an `Engagement`. With no engagement named, the catch-all engagement `continuous-scanning` is created on demand (`default_engagement`, `services/engagements.py:111`).
- Assets are resolved by FQDN, then hostname/name (also the left label of an FQDN), then IP (`AssetIndex` and `resolve_asset`, `services/importers/base.py:487-641`). Unknown assets are rejected `unknown asset (create_assets is off)` unless `create_assets` is set; VEYRS never infers an asset. Reports without a host (SAST, SCA, cloud) need `target_asset`.
- A CVE-backed finding keeps NVD scoring; the scanner's own score is used only when no CVE exists (`services/importers/base.py:1023-1027`).
- `process_finding` (`services/correlation.py`) then scores, assigns and applies SLA to the finding.
- A failed parse is stored as a `FAILED` `ImportRun`, not raised (`importers/__init__.py:95-110`). A failure in the optional inventory pass is recorded and swallowed (`importers/__init__.py:113-140`).
- **Empty files**: the upload route refuses an empty file (422 `file is empty`). `ImportOptions.allow_empty` (`services/importers/base.py:341`) is not a form field; only the agent result path sets it, for an attested complete scan (`services/agents.py:1023`).
- **Identical re-upload**: every run stores the file's `content_hash`. The helper `previous_run_with_hash` (`services/importers/__init__.py:156-167`) would find an earlier completed run of the same file, but nothing calls it: uploading the same file twice is not warned about and is processed again (its records count as fresh sightings of the same findings). The import review's `review_hash` only guards that the reviewed file is the one imported.
- **Late CVEs (0.53.0)**: a record naming a CVE VEYRS does not have yet hangs off a provisional scanner-native vulnerability (`provisional_vulnerability`, `services/importers/base.py:693`). When the CVE arrives, the import also tries the key the record had under the provisional vulnerability (`provisional_keys`, `services/dedupe.py:355`, looked up at `services/dedupe.py:494-498`) and re-keys that finding instead of forking a second one. Findings still on a provisional vulnerability move to the CVE on every maintenance tick (step `relink-cves`, `services/tick.py:185-186`) or with `veyrs dedupe relink-cves [--apply]` (`relink_pending_cves`, `services/ingest_admin.py:198`).
- **Import review (0.53.0)**: a dry-run upload returns `review` (up to 2,000 rows that would create a finding, each flagged when it looks like an open finding already on the same asset, or identified by title only; `possible_duplicate` / `review_entry`, `services/importers/base.py:724-775`) and the file's `content_hash`. The import then takes `skip_records` (row numbers) and `review_hash` (another file is 409); a skipped row flagged as a duplicate counts as a sighting of the existing finding, so absence closure does not close it (`services/importers/base.py:910`). The upload route is documented in [integrations](integrations.md). Imports without `skip_records` (agents, connectors, scripts) behave as before.

Supported formats (`PARSERS`, `importers/parsers.py:571-590`, plus `MODERN_PARSERS` at `importers/parsers_modern.py:967` and `APPSEC_PARSERS` at `importers/parsers_appsec.py:516`): `nessus`, `greenbone` (alias `openvas`), `qualys`, `csv`, `json`, `nmap`; `sarif`, `codeql`, `trivy`, `grype`, `semgrep`, `bandit`, `gitleaks`, `checkov`, `nuclei`, `zap`, `npm_audit`, `pip_audit`, `dependabot`, `prowler`; `sonarqube`, `trufflehog`, `dependency_track`, `dependency_check`, `tfsec`, `kube_bench`, `trivy_k8s`. Format detection (`detect_format`, `importers/parsers.py:593`) sniffs bytes when `source` is not given. Parser details: [`../integrations/README.md`](../integrations/README.md).

CSV (0.51.0): the delimiter is taken from the header line (`,` `;` tab `|`; Excel in a German, French or Swiss locale writes `;`), UTF-8 with or without BOM, or Windows encoding. Columns are matched by name (`CSV_ALIASES`); a Tenable.sc export (Plugin, Plugin Name, Severity, CVE, IP Address, Port, Hostname) maps directly. Plugin Output, See Also, First Discovered, Last Observed, Exploit and Patch Publication Date are kept as evidence (`CSV_EVIDENCE`), never as identity. In the console, Findings carries **Import scan results** (needs `importer:write`).

## Features

### 1. Engagements

| Item | Detail |
|------|--------|
| What | A scope for imports: a pentest, a CI pipeline, a recurring sweep. Types `ci_cd`, `interactive`, `scheduled`; statuses `not_started`, `in_progress`, `paused`, `completed`, `cancelled` (`models/engagement.py:40-54`). |
| Why | Scoped re-import: before engagements, a three-host export closed every finding of that scanner in the organization (`services/engagements.py:3-9`). |
| How | `create_engagement` `services/engagements.py:65` slugifies the name and de-duplicates the slug (`-2`, `-3`...). A new test moves a `not_started` engagement to `in_progress` (`get_or_create_test`, `services/engagements.py:137-202`). Fields include `business_service_id`, `asset_group_id`, `lead_user_id`, target dates, CI provenance (`version`, `branch_tag`, `commit_hash`, `build_id`), `dedupe_within_engagement`, `tags`. |
| Use | `GET /api/v1/engagements` (filters `status`, `engagement_type`; `limit` 1-200, `offset`; newest first), `POST /api/v1/engagements`, `GET /api/v1/engagements/{engagement_id}`; since 0.93.0 `PATCH /api/v1/engagements/{engagement_id}` (any of `name`, `description`, `status`, `business_service_id`, `asset_group_id`, `lead_user_id`, target dates, CI provenance, `dedupe_within_engagement`, `tags`; only the fields sent change, `null` clears an optional one; `status: completed` stamps `completed_at`, `in_progress` stamps `started_at` if unset) and `DELETE /api/v1/engagements/{engagement_id}` (204). |
| Permissions | `importer:read` (reads), `importer:write` (create, update), `importer:admin` (delete: destructive). |
| Data | `engagements`, `audit_log` (`engagement.create`, `engagement.update`, `engagement.delete`). |
| Errors | 404 `engagement not found`; 422 `unknown engagement type '...'`, an unknown `status`, `null` for `name`/`status`/`dedupe_within_engagement`/`tags`, and (since 0.93.0, on create and update) an `asset_group_id`, `business_service_id` or `lead_user_id` that names no row of this organization (it used to be a foreign-key 500); 409 deleting the catch-all `continuous-scanning` engagement. |
| Exceptional | Deleting an engagement deletes its scan tests and their sightings (ON DELETE CASCADE), so the next import of those scanners starts a fresh reconciliation scope; findings stay, and import runs and agent jobs keep their rows with the engagement cleared. `asset_group_id` names an asset group (writable since 0.93.0, see [assets-inventory](assets-inventory.md)); deleting the group clears it. `EngagementOut` declares `commit_hash` twice (harmless duplicate). |
| Status | Verified |

### 2. Scan tests

| Item | Detail |
|------|--------|
| What | One scanner's run history inside an engagement. `reuse_test=true` (default) makes the nightly import reconcile against yesterday's sighting set; a pentest uses `reuse_test=false` so every pass is its own record. |
| How | `list_tests` `api/v1/engagements.py:377`, `read_test` `:396` returning `ScanTestDetail`: `scope_size` (findings ever reported), `present`, `absent`, `effective_dedupe` (the config actually applied, `dedupe.config_for`). |
| Use | `GET /api/v1/engagements/{engagement_id}/tests?limit=&offset=` (newest first; `limit` default 200, at most 1,000: a CI engagement gains one test per import), `GET /api/v1/engagements/tests/{test_id}`; `PATCH /api/v1/engagements/tests/{test_id}` with `title` and/or `dedupe_config` (a `DedupeConfig`: `algorithm`, `fields`, `scope`; `null` or `{}` returns the test to its scanner's default). |
| Permissions | `importer:read`; `importer:write` (update, audited as `scan_test.update`). |
| Data | `scan_tests`, `test_findings` (sightings, with `consecutive_absences`, `status` present or absent). |
| Errors | 404 `engagement not found` / `scan test not found`; 422 an invalid `dedupe_config` (unknown algorithm or field, a hash algorithm without fields, an unknown scope). |
| Exceptional | `scan_tests.dedupe_config` is read by the importer and by `dedupe.config_for`. Changing it changes how the test's **next** imports match existing findings; findings already stored keep their keys until `veyrs dedupe rehash` re-keys them. A single import can also override it with the `dedupe_config` form field of `POST /integrations/imports` (feature 4). `allow_empty` is a property of one run (the scan completed with no output), not of the test, so it is an import option only. |
| Status | Verified |

### 3. Deduplication registry

| Item | Detail |
|------|--------|
| What | Which identity rule each scanner uses to decide "same finding". |
| How | `dedupe_registry` `api/v1/engagements.py:335` returns the algorithm descriptions, the valid field vocabulary and `dedupe.describe_registry()`. Algorithms (`ALGORITHMS`, `services/dedupe.py:84-89`): `legacy` (sha256 over org, asset, CVE/plugin ref, port, protocol, path; the default for `nessus`, `qualys`, `greenbone`, `csv`, `json` and any unregistered scanner), `unique_id_from_tool`, `hash_code` (configured field list), `unique_id_or_hash_code` (matches on either, so a tool that starts emitting ids mid-life does not fork findings). Per-scanner defaults live in `SCANNER_REGISTRY` (`dedupe.py:155`), for example `zap` hash of `title, cwe, asset`, `semgrep` `plugin_id, file_path, line, asset`, `trivy` `cve, component_name, component_version, asset`. Valid fields: `title, description, severity, cwe, cve, plugin_id, unique_id, file_path, line, component_name, component_version, endpoint, asset, port, protocol, path, vuln_ref`. A bad config raises `DedupeConfigError`. Missing ids on a `unique_id_from_tool` scanner fall back to `legacy` with a WARNING log. Scope may be `organization` (default) or `engagement`. |
| Use | `GET /api/v1/engagements/dedupe-registry`. Registered **before** `/{engagement_id}` (`engagements.py:237`) so it is not parsed as a UUID. |
| Permissions | `importer:read`. |
| Exceptional | `legacy` reproduces the historical key byte for byte so existing findings never re-key. The registry itself is read-only (no route changes a scanner's default); a test's override is set with `PATCH /engagements/tests/{test_id}` and one import's with the `dedupe_config` form field (features 2 and 4). |
| Status | Verified |

### 4. Absence-based reconciliation

| Item | Detail |
|------|--------|
| What | Closing findings a scanner stops reporting, scoped to what that test looked at. |
| How | `reconcile_test` `services/engagements.py:234`. Only findings the test previously reported (sightings) are considered. Each missed run increments `consecutive_absences`; at `absence_threshold` the finding becomes `remediated` with event `remediated`, `evidence: "absence"` (explicitly not a verified fix), the run ids that missed it and any coverage attestation. Default thresholds by engagement type (`DEFAULT_ABSENCE_THRESHOLD`, `services/engagements.py:48-52`): `ci_cd` 1, `scheduled` 2, `interactive` 0 (never auto-close). `close_absent` unset defaults to "on when threshold > 0". Endpoint-scoped findings are discussed under feature 5. |
| Use | Options on `POST /api/v1/integrations/imports` and on scanner connectors: `close_absent`, `absence_threshold` (0-30, 422 otherwise), `engagement_id`, `test_id`, `reuse_test`. Since 0.93.0 the upload also takes `dedupe_config` (a JSON `DedupeConfig` for this import; 422 when it is not valid JSON or not a valid config) and `allow_empty` (an empty file is accepted as a completed scan that found nothing, and the test's scope is reconciled against it; without it an empty file is 422 `file is empty`). An upload whose sha256 equals a completed earlier import is still imported, and the response carries `duplicate_of` (the earlier run id) and a `warnings` entry (`importers.previous_run_with_hash`). |
| Data | `test_findings`, `findings`, `finding_events`. |
| Exceptional | The wording `absent from scanner export` is a contract matched by reports and tests (`services/engagements.py:333`, read back by `services/attribution.py:342`). A host powered off during the window looks identical to a patched host, which is why the threshold exists. `close_missing` is a deprecated alias with threshold 1. |
| Status | Verified (tests `test_absent_findings_are_stale_candidates_not_closures`, `test_close_missing_is_opt_in_and_records_why` in `tests/test_phase8_integrations.py`) |

### 5. Endpoints and per-endpoint mitigation

| Item | Detail |
|------|--------|
| What | Web-style locations (host, port, path, query) attached to a finding, canonicalised so one endpoint is one row across tools. |
| How | Canonicalisation rules (module docstring and `canonicalise`, `services/endpoints.py:118`): lower-case scheme and host, drop default port, strip trailing dot, normalise path slashes, sort query parameters, drop empty fragment. `mitigate` `:356` flags `finding_endpoints.mitigated`; `outstanding` counts endpoints that are neither mitigated, false positive nor risk accepted; `fully_mitigated` is true only when the finding **has** endpoints and none are outstanding. The mitigate route deliberately does **not** close the finding: closure remains a lifecycle transition with verification (`api/v1/engagements.py:517-557`). |
| Use | `GET /api/v1/engagements/endpoints/search?host=&asset_id=&limit=&offset=` (`asset:read`), `GET /api/v1/engagements/findings/{finding_id}/endpoints?limit=&offset=` (`finding:read`; `items` paged, oldest sighting first, `limit` default 500, at most 5,000, with `total`; `outstanding` and `fully_mitigated` always cover every endpoint), `POST /api/v1/engagements/findings/{finding_id}/endpoints/mitigate` with `{endpoint_ids:[...]}` (`asset:write`). |
| Data | `endpoints` (unique canonical per organization), `finding_endpoints`. |
| Errors | 404 `finding not found`; 422 empty `endpoint_ids`. |
| Exceptional | Route order matters: `/endpoints/search` is declared after `/tests/{test_id}` but is a distinct two-segment path. The mitigate route has an audit record `finding.endpoints.mitigate`. |
| Status | Verified |

### 6. Risk acceptance workflow

```mermaid
stateDiagram-v2
  [*] --> pending: request
  pending --> active: approve
  pending --> rejected: reject
  active --> revoked: revoke
  active --> expired: expire_due
```

**Legend.** States are `risk_acceptances.state` (`RiskAcceptanceState`, `models/engagement.py:76-81`). Approval also moves covered findings to `accepted_risk`; `revoke` and `expire_due` (when `reactivate_on_expiry`) put them back.

| Item | Detail |
|------|--------|
| What | A formal, time-limited exception for one or more findings. |
| Why | Previously three columns on `Finding` with no approver and no expiry; ISO 27001 auditors test exactly that (`services/engagements.py:17-19`). |
| Request | `request_acceptance` `services/engagements.py:368` creates a `pending` acceptance. Findings are **not** touched. `reason` must be at least 10 chars (`RiskAcceptanceWrite`, `api/v1/engagements.py:205-209`), at least one finding is required, and each finding must belong to the organization. The previous state of each finding is stored on `risk_acceptance_findings.previous_state`. |
| Approve | `POST /engagements/risk-acceptances/{acceptance_id}/approve`, `approve` `services/engagements.py:417`: requires `pending`; **the requester cannot approve their own acceptance**; sets state `active`, moves every covered finding to `accepted_risk` (event `risk_accepted`), copies `accepted_by_id`, `accepted_reason`, `accepted_until`. The route additionally refuses a principal with no `user_id` (API keys) with 403 `risk acceptance must be approved by a named user` (`api/v1/engagements.py:620-625`). |
| Reject | `POST /engagements/risk-acceptances/{acceptance_id}/reject`, `reject` `services/engagements.py:471`: requires `pending`; state `rejected`. |
| Revoke | `revoke` `services/engagements.py:485`: requires `active`; state `revoked`; findings return to their `previous_state` (or `triaged` if that was not an open state) via `_reactivate` (`services/engagements.py:595`). |
| Expire | `expire_due` `services/engagements.py:499`: for `active` acceptances with `expires_on <= today` sets `expired`, and if `reactivate_on_expiry` restores the findings; those expiring within `warn_days` (default 14) are warned once (`expiration_warned_at`) through `notifications.queue("risk_acceptance.expiring")` to the requester, best effort. |
| SLA on restore | `_reactivate` recomputes the SLA with `force=True` from the **original** detection date, so an acceptance cannot launder an overdue finding; `restart_sla_on_expiry=true` resets `detected_at`, the breach flags and the escalation level. |
| Use | `GET /api/v1/engagements/risk-acceptances/list?state=&expiring_within_days=&limit=&offset=` (`risk:read`; `expiring_within_days` 0-365 limits to active acceptances), `POST /api/v1/engagements/risk-acceptances`, `POST .../{acceptance_id}/approve|reject|revoke` with `{note}`, `POST /api/v1/engagements/risk-acceptances/expire?warn_days=14`. |
| Permissions | `risk:read`, `risk:write` for every mutation (including approve). |
| Data | `risk_acceptances`, `risk_acceptance_findings`, `findings`, `finding_events`, `notifications`, `audit_log`. |
| Errors | 404 `risk acceptance not found`; 409 `acceptance is <state>, not pending|active` and `the requester cannot approve their own risk acceptance`; 403 for an API key approving; 422 for a missing reason, no findings, or a finding not in this organization. |
| Exceptional | `page` and `size` in the list response are derived from `limit` and `offset` (`Page`, `api/v1/schemas.py:94-130`). `expire` is idempotent per day. `expire_due` is scheduled: the hourly maintenance tick (`scripts/sync-intel.sh` -> `veyrs maintenance`) runs step `expire-acceptances` for every organization (`_step_expire`, `services/tick.py`, `STEPS`); the route runs it on demand. Since 0.93.0 the same step also ends single-finding acceptances on their `until` date (`expire_finding_acceptances`, see [vulnerability-management.md](vulnerability-management.md#risk-acceptance)); the route does not. Request, approve, reject (`risk_acceptance.reject`, with the note; since 0.93.0) and revoke each write an audit record. The route path `risk-acceptances/list` is unusual but intentional (a literal `list` segment avoids the `{acceptance_id}` route). |
| Status | Verified in code; API only except the list read by the `grc` module |

## Errors summary

| Code | Condition |
|------|-----------|
| 401/403 | Auth, missing permission, team-restricted principal, API key approving. |
| 404 | Engagement, test, finding or acceptance not in this organization. |
| 409 | Acceptance state conflict or self-approval. |
| 422 | Validation (engagement type, reason length, empty lists, `absence_threshold` range, `expiring_within_days` range). |

## Tests

`tests/test_phase8_integrations.py` (import behaviour), `tests/test_phase15_unified_ingest.py` and `tests/test_phase51_attribution.py` reference acceptances or the unified ingest path; `tests/test_phase15_api.py`, `tests/test_phase18_hardening.py` and `tests/test_phase19_coverage.py` mention engagements. The suites were not run for this document.
