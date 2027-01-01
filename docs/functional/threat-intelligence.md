---
title: Threat intelligence
purpose: Explain how VEYRS ingests CVE, EPSS, KEV and CWE data, links it to a tenant's estate, and exposes it through the API and console.
scope: Functional behaviour of the threat-intelligence routes and the ingest/correlation services; feed connector and parser internals are owned by the integrations documents.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/api/v1/intel.py, backend/veyrs/api/v1/advisories.py, backend/veyrs/api/v1/knowledge.py, backend/veyrs/services/advisories.py, backend/veyrs/services/intelligence.py, backend/veyrs/services/intel_pipeline.py, backend/veyrs/services/intel_schedule.py, backend/veyrs/services/threatintel.py, backend/veyrs/services/retention.py, backend/veyrs/intel/feeds.py, backend/veyrs/features/intel_plus/sources.py, backend/veyrs/cli.py, scripts/sync-intel.sh, frontend/console/app.js]
related: [api/reference/threat-intelligence.md, integrations/README.md, functional/knowledge-search.md, functional/risk-engine.md, database/README.md]
---

# Threat intelligence

The threat-intelligence area holds the **global vulnerability corpus** (CVE, CPE applicability, EPSS, CISA KEV, CWE) and turns it into tenant findings. Everything under `/api/v1/intel/*` that is tagged `threat intelligence` is described here. The `/intel/sources`, `/intel/articles` and `/intel/news` routes (tagged `intelligence & knowledge`) are in [knowledge-search.md](knowledge-search.md#threat-news-sources-and-articles); the `/intel/feed-sources`, `/intel/due`, `/intel/cves/*`, `/intel/history` and `/intel/lifecycle` routes belong to the optional `intel_plus` module ([intel-plus.md](intel-plus.md)).

Per-endpoint parameters and schemas are generated in [../api/reference/threat-intelligence.md](../api/reference/threat-intelligence.md). This page covers what the generator cannot know.

## Architecture in one picture

```mermaid
flowchart LR
  subgraph Sources
    NVD[NVD 2.0 API]
    EPSS[FIRST EPSS CSV]
    KEV[CISA KEV JSON]
    CWE[MITRE CWE XML]
  end
  subgraph VEYRS
    FEEDS[intel/feeds.py sync_*]
    API[POST /intel/feeds/*]
    ING[services/intelligence.py ingest_*]
    PIPE[services/intel_pipeline.py]
    COR[services/correlation.py]
    RISK[services/risk.py rescore_findings]
  end
  DB[(cve, epss_scores, kev_entries, cwe, feed_runs)]
  NVD --> FEEDS
  EPSS --> FEEDS
  KEV --> FEEDS
  CWE --> FEEDS
  FEEDS --> ING
  API --> ING
  ING --> DB
  ING --> PIPE
  PIPE -->|NVD| COR
  PIPE -->|EPSS and KEV| RISK
```

**Legend.** Rectangles are code modules or external sources, the cylinder is storage. Arrows show data flow. NVD records go through full correlation; EPSS and KEV only rescore existing findings.

## Cross-cutting facts

- **The corpus is global, not tenant-scoped.** `cve`, `epss_scores`, `kev_entries`, `cwe`, `feed_runs`, `vendors`, `products` carry no `organization_id` (`services/intel_schedule.py:10-13`; the live schema has no `organization_id` column on any of them). Tenant data is only reached through `Vulnerability`, `Finding`, `AssetProduct`.
- **Team scope.** The `threat intelligence` tag is in `EXEMPT_TAGS` (`security/scope.py:84`), so team-restricted principals read it unfiltered, except `/intel/cve/{id}/exposure`, which applies `team_scope.findings` itself (`api/v1/intel.py:198`).
- **Estate lens.** `estate_cve_ids` (`services/intelligence.py:993`) selects CVEs whose CPE match names a product installed in the tenant. It compares product only, not versions. `exposed_cve_ids` (`:1011`) selects CVEs with at least one **open** finding; this is the authoritative "affects you" definition.
- **Feed-run bookkeeping.** Every importer runs inside `intelligence.feed_run` (`:41`) which writes a `feed_runs` row with status `running` then `succeeded` or `failed`; a failure stores `error` (max 2000 chars) and re-raises.
- **Threat news sources are not polled.** The per-tenant source registry is stored, never fetched: [knowledge-search.md](knowledge-search.md#sources-ingest-and-digest). Polled news and vendor advisories come from the fixed, installation-wide sources of the optional `intel_plus` module: [intel-plus.md](intel-plus.md#sources).

## Features

### CVE catalogue search

| Item | Detail |
|---|---|
| What | Paginated, filterable list of CVEs. `GET /intel/cve` |
| Why | The catalogue is the index, not the worklist; analysts need the estate-relevant slice by default. |
| How it works | `search_cve` (`api/v1/intel.py:57`) builds a `select(Cve)`; applies `estate_cve_ids` first so `total` reflects the lens (`:88-95`), then `q` (ILIKE over id/title/description), `kev`, `min_cvss`, `min_epss`, `cwe` (array contains), `published_after`; orders by `risk`, `published`, `epss`, `cvss` or `id` (`:122-131`); fills `affected_assets` via `affected_asset_counts` (`services/intelligence.py:1087`). |
| How to use | Console: Intelligence > Threat Intel > CVE tab (`#/intel?tab=cve`, `frontend/console/app.js:2210`, page `:6403`). Query: `?affects_estate=false` to research the whole corpus; `?exposed=true` for CVEs with open findings; `page`, `size` (1-200, default 50). |
| Permissions | `cve:read` |
| Data | `cve`, `cve_cpe_match`, `asset_products`, `findings`, `vulnerabilities` |
| Dependencies | `services/intelligence.py` |
| Errors | 422 for out-of-range `min_cvss` (0-10), `min_epss` (0-1), `order` not in `risk\|published\|epss\|cvss\|id`, `size` > 200. |
| Exceptional | `affects_estate` defaults to **true**: an API client that expects the full corpus gets only estate CVEs unless it passes `false`. A tenant with no resolved inventory sees an empty list. |
| Status | Verified (read in code) |

### CVE detail

| Item | Detail |
|---|---|
| What | `GET /intel/cve/{cve_id}`: full snapshot with CVSS v2/v3/v4, EPSS, KEV, CWE ids, exploit maturity, references and CPE matches. |
| How it works | `cve_detail` (`api/v1/intel.py:147`) upper-cases the id and calls `intelligence_snapshot` (`services/intelligence.py:874`). Severity prefers v4, then v3, then derived from the best score. |
| How to use | Console: click a CVE in Threat Intel. |
| Permissions | `cve:read` |
| Data | `cve`, `kev_entries`, `epss_scores`, `cve_references`, `cve_cpe_match` |
| Errors | 404 `CVE not found`. |
| Status | Verified (read in code) |

### Tenant exposure to a CVE

| Item | Detail |
|---|---|
| What | `GET /intel/cve/{cve_id}/exposure`: assets with an **open** finding for the CVE, internet-facing count, lead vulnerability risk. |
| Why | Bridges global intelligence and tenant reality; feeds the console "Affected assets" table. |
| How it works | `cve_exposure` (`api/v1/intel.py:159`) loads every `Vulnerability` for the CVE in the tenant (several can exist), joins findings and assets, narrows with `team_scope.findings(stmt, principal.scope)`, keeps one row per asset in `OPEN_STATES`, and picks the vulnerability with the highest `risk_score` as lead. |
| Permissions | `finding:read` (not `cve:read`) |
| Errors | None specific. A CVE with no vulnerability row returns 200 with zeros and `risk_score: null`. |
| Status | Verified (covered by `tests/test_phase59_cve_exposure.py`) |

### EPSS history

| Item | Detail |
|---|---|
| What | `GET /intel/cve/{cve_id}/epss-history?days=90`: daily EPSS points. |
| How it works | `epss_trend` (`services/intelligence.py:680`) reads `epss_history`. Retention: every EPSS sync trims the history to `VEYRS_EPSS_HISTORY_DAYS` (default 365) through `prune_epss_history` (`:694`, called at `intel/feeds.py:236`); the `prune-epss-history` CLI command (`cli.py:497`) does the same on demand. |
| Permissions | `cve:read`. `days` 1-3650. |
| Errors | 422 on `days` out of range. Unknown CVE returns an empty `points` list, not 404. |
| Status | Verified (`tests/test_epss_retention.py`) |

### CISA KEV catalogue

| Item | Detail |
|---|---|
| What | `GET /intel/kev`: KEV entries with due dates, filterable. |
| How it works | `kev_list` (`api/v1/intel.py:247`): `affects_estate` (default true), `exposed`, `due_within_days`; ordered by `due_date` ascending; hand-built page dict carries `total,page,size,limit,offset,items`. |
| Permissions | `cve:read` |
| Status | Verified (read in code) |

### CWE detail

| Item | Detail |
|---|---|
| What | `GET /intel/cwe/{cwe_id}`: weakness metadata plus the count of the tenant's open findings whose CVE lists that CWE. |
| How it works | `cwe_detail` (`api/v1/intel.py:298`); `name` is `null` while the row is only a placeholder created by an NVD id (`resolved` false). |
| Permissions | `cve:read` |
| Errors | 404 `CWE not found`. |
| Status | Verified (`tests/test_phase25_cwe_catalog.py`) |

### Vendor dictionary

| Item | Detail |
|---|---|
| What | `GET /intel/vendors`: the shared CPE vendor dictionary with the tenant's `installations` count. Not third-party risk management. |
| How it works | `list_vendors` (`api/v1/intel.py:428`) left-joins a per-vendor count subquery in SQL so ordering (installed first, then name) is correct across pages. Filters `q`, `in_use`. |
| Permissions | `cve:read` |
| Status | Verified (`tests/test_phase35_operability.py`) |

### Feed ingest endpoints

| Item | Detail |
|---|---|
| What | `POST /intel/feeds/nvd`, `/feeds/epss`, `/feeds/kev`: push records produced elsewhere into the corpus. Platform administrators only since 0.41.0 (TD-04): the corpus is shared by every tenant. |
| Why | Air-gapped or proxy-mediated installs, and tests, can load data without the outbound fetchers. |
| How it works | `ingest_nvd` (`api/v1/intel.py:342`), `ingest_epss` (`:370`), `ingest_kev` (`:391`) call `intelligence.ingest_*` with `collect=touched`, commit, then (query `correlate=true`, default) `intel_pipeline.refresh_after_feed`. Response status is **200** (it was 202 before 0.41.0) because execution is synchronous. |
| Permissions | platform administrator (`is_superuser`, human user); a tenant `intel:write` no longer suffices (0.41.0) |
| Components | `ingest_nvd` (`services/intelligence.py:493`), `ingest_epss` (`:537`, batches of 5 000), `ingest_kev` (`:749`). |
| Errors | 422 on schema mismatch of the request body (`NvdIngestRequest`, `EpssIngestRequest`, `KevIngestRequest` in `api/v1/vuln_schemas.py`). |
| Exceptional | These write **global** tables, which is why only a platform administrator may call them (fixed in 0.41.0, TD-04). The routes answer 200 and run synchronously (202 before 0.41.0). |
| Status | Implemented (no test posts to the endpoints; the services are covered by `tests/test_phase3_intel.py`) |

### Correlation and rescoring after a feed

| Item | Detail |
|---|---|
| What | `intel_pipeline.refresh_after_feed(session, feed, cve_ids)` (`services/intel_pipeline.py:146`). |
| How it works | `nvd` -> `correlate_new_cves` (`:51`): for each active organization, bind tenant, `correlation.correlate_batch`, commit. `epss`/`kev` -> `rescore_for_cves` (`:91`): find open findings by CVE in windows of 5 000 ids (`RESCORE_ID_WINDOW`), `risk_service.rescore_findings(..., reason="epss refresh")`. The previous tenant binding is captured and restored (`:169`). |
| Why different | EPSS and KEV change urgency, never applicability; correlating ~250k CVEs daily would find nothing new. |
| Errors | `ValueError("unknown feed ...")` for any other feed name. |
| Status | Verified (`tests/test_phase3_intel.py`) |

### Scheduled sync (CLI and timer)

| Item | Detail |
|---|---|
| What | Outbound fetchers and the schedule that decides when they run. |
| How it works | `intel/feeds.py`: `sync_kev` (`:148`), `sync_epss` (`:217`), `sync_nvd` (`:347`, incremental on `lastModified`, windows of at most 120 days, API key via `settings.nvd_api_key`, delay 7 s anonymous / 1 s keyed), `sync_cwe` (`:536`). `run_cli` (`:573`) backs `python -m veyrs sync-kev\|sync-epss\|sync-nvd\|sync-cwe`. The NVD watermark is the end of the last window asked for (`nvd_window`, `:323`); since 0.59.0 an installation without the NVD history loads it from 2002 on its next NVD pull, resumably (`services/nvd_backfill.py`), and each feed runs in one process at a time (`feed_lock`, `:550`). A fetch that returns nothing raises `FeedError` so no empty "succeeded" run is recorded. `python -m veyrs intel-due` (`cli.py:745`, parser `:970`) prints which feeds are due; `scripts/sync-intel.sh` runs from a timer that wakes every minute since 0.59.0 and does the hourly work only when the last tick started 55+ minutes ago. Platform administrators can queue a refresh of every feed from Settings (`/admin/intel-refresh`, `api/v1/intel_refresh.py`), described in [../integrations/threat-intel.md](../integrations/threat-intel.md). |
| Details | Connector/HTTP/retry detail: [../integrations/README.md](../integrations/README.md). |
| Status | Verified (read in code; `tests/test_sync_intel_script.py`, `tests/test_intel_refresh_0590.py`) |

### Vendor advisories (0.63.0)

| Item | Detail |
|---|---|
| What | A vendor advisory (PSIRT e-mail, PDF text, web page) entered by hand or pasted, checked against the inventory and turned into findings. API tag `vulnerability management`, prefix `/advisories` (`api/v1/advisories.py:26`). |
| How it works | `parse` (`api/v1/advisories.py:116`) calls `parse_text` (`services/advisories.py:251`): deterministic regular expressions, no AI model, so text under TLP stays in the installation; it fills title, vendor reference (FG-IR, VMSA, cisco-sa, PAN-SA, ...; `_REFERENCES`, `services/advisories.py:56`), CVEs, CWEs, severity, CVSS vector, TLP, summary, solution and the affected-version rows. `preview` (`:113`) runs `check_inventory` (`services/advisories.py:415`) and writes nothing: an asset is affected only when its installed version (software, operating system, or the OS version field, which accepts a bare major such as `12` since 0.63.1, `_FIELD_VERSION`, `:48`) falls in a stated range; an unknown version is listed for review and never gets a finding. `create` (`:122`) stores a `vendor_advisories` row and raises one finding per affected asset with scanner `veyrs-advisory` (`SCANNER`, `services/advisories.py:40`) and opens (or reuses) each open finding's remediation ticket whatever the auto-ticket policy says (since 0.95.0; external ticketing skips TLP:AMBER and above); a CVE not yet in the corpus is registered as a stub CVE row (identifier only, source `vendor-advisory`, state `RESERVED`) that NVD later fills in, so correlation adopts the same finding and ticket. `recheck` (`:191`) applies the advisory to the inventory as it is now: new affected assets get findings, an asset now outside every range has its finding closed as an observed fix. |
| Record, then integrate (0.120.0) | `POST /advisories` with `integrate: false`, what the console sends, records the advisory and its check of the inventory and raises nothing. `GET /advisories/{id}/impact` answers which assets it affects now and what VEYRS already has of its CVEs (`with_known`, `services/advisories.py`), and writes nothing; the page of the advisory asks for it when it opens. *Integrate with VEYRS* is `POST /advisories/{id}/recheck`. `integrated` is true once its CVEs are registered. |
| No duplicates (0.120.0) | An affected asset that has a finding of the same CVE, from any source, keeps it: `_apply` makes sure of its ticket and counts it in `linked`. The same `reference` a second time answers 409; `replace: true` writes over the recorded one (`recorded`, `services/advisories.py`; audited `advisory.update`). `GET /vulnerabilities/{id}` and, with `vulnerability:read`, `GET /intel/cve/{cve_id}/exposure` list the `advisories` that name the CVE. |
| How to use | Console: Intelligence > Vendor advisories (`#/advisories`, `frontend/console/app.js:2216`, page `:8848`); **Add advisory** on Findings and on Documents & Advisories (`app.js:4776`, `:8524`). |
| Permissions | `vulnerability:read` (parse, list, detail); `finding:read` + `asset:read` (preview, impact); `finding:write` + `asset:read` (create, recheck). Preview, impact, create and recheck are refused to team-scoped principals because they read or write estate-wide (`refuse_if_restricted`, `api/v1/advisories.py:122,133,207`). Audited `advisory.create`, `advisory.update`, `advisory.recheck`. |
| Data | `vendor_advisories`, `vulnerabilities`, `findings`. |
| Exceptional | Findings from an AMBER, AMBER+STRICT or RED advisory are sent to AI only as `restricted` data (`is_restricted`, `services/advisories.py:746`, used by `services/ai/capabilities.py:211-213`). |
| Status | Implemented (read in code; `tests/test_vendor_advisories_0630.py`) |

### Feed run history

| Item | Detail |
|---|---|
| What | `GET /intel/feeds/runs?feed=&page=&size=`: `feed_runs` newest first (default size 25, max 200). |
| How to use | Console: Settings > Threat intel feeds > Feed runs (`#/feeds?tab=runs`). |
| Permissions | `intel:read` |
| Data | Retention: `veyrs prune` (hourly tick) deletes runs older than `VEYRS_RETENTION_RUNS_DAYS` (default 180) but always keeps the newest run and the newest successful run of each feed (`services/retention.py:84-89`). |
| Status | Verified (read in code) |

### Refresh schedule

| Item | Detail |
|---|---|
| What | `GET /intel/schedule` and `PUT /intel/schedule`: per-tenant demand for each feed (`cwe`, `nvd`, `epss`, `kev`), next to the effective schedule. |
| Why | Cadence used to be a systemd unit detail; operators need to see and change it (for example hourly KEV during an exploitation wave). |
| How it works | `intel_schedule.state` (`services/intel_schedule.py:125`) returns requested vs effective values. `effective_schedule` (`:169`) = a feed runs if **any** active tenant enables it, at the **smallest** interval requested; `shared: true` is returned so a tenant that set 24 h and observes 1 h understands why. `set_schedule` (`:242`) refuses unknown feed names and intervals outside 60 to 43 200 minutes, stores the block in `organizations.settings["intel_schedule"]` by reassigning the JSON (in-place mutation is not tracked). `due_feeds` (`:196`) measures from the last **successful** run so a failure does not reset the clock. Defaults: all feeds enabled, 1 440 minutes. |
| How to use | Console: Settings > Threat intel feeds > Schedule (`#/feeds?tab=schedule`, `frontend/console/app.js:2279`, tab `:6896`). |
| Permissions | `intel:read` (GET), `intel:write` (PUT) |
| Errors | PUT: 403 `team-scoped identity` (`refuse_if_restricted`, `api/v1/intel.py:520`), 422 `ScheduleError` (unknown feed, out-of-range interval), 404 organization not found. |
| Exceptional | An audit event `organization.intel_schedule_changed` is recorded. The hourly work of the tick runs at most once every 55 minutes, which is why 60 minutes is the smallest interval. |
| Status | Verified (read in code; `tests/test_phase35_operability.py`) |

### Feed health

| Item | Detail |
|---|---|
| What | `GET /intel/health`: per feed (`nvd`, `epss`, `kev`, `cwe`) `ok`/`stale`/`never_run`, age in hours, records seen, watermark; counts of CVE, KEV, EPSS; estate and exposed counts; inventory resolution. |
| How it works | `intel_health` (`api/v1/intel.py:560`). Staleness thresholds: nvd 48 h, epss 48 h, kev 72 h, cwe 72 h. `estate_inventory_health` (`services/intelligence.py:1063`) reports installations resolved to a CPE product vs unresolved, so a shrinking "affecting you" number caused by a broken inventory is visible. The response also carries `tick`, the health of the hourly tick that drives the feeds, the SLA sweep and housekeeping (`tick_service.health`). |
| How to use | Console: the freshness pills and the tick banner at the top of Threat Intel (`frontend/console/app.js:7181`). |
| Permissions | `intel:read` |
| Status | Verified (read in code) |

## Errors summary

| Code | Condition |
|---|---|
| 401 | No or invalid credentials (global, see [../api/guide.md](../api/guide.md)). |
| 403 | Missing `cve:read`, `intel:read`, `intel:write` or `finding:read`; team-scoped identity on `PUT /intel/schedule`. |
| 404 | Unknown CVE or CWE. |
| 422 | Query bounds, unknown schedule feed, out-of-range interval, invalid ingest body. |

## Sources

- `backend/veyrs/api/v1/intel.py:57-604`, `backend/veyrs/api/v1/advisories.py`
- `backend/veyrs/services/intelligence.py`, `intel_pipeline.py`, `intel_schedule.py`, `advisories.py`
- `backend/veyrs/intel/feeds.py:138-643`
- `backend/veyrs/security/scope.py:84-94`
