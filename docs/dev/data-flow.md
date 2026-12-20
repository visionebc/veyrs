---
title: Data flow
purpose: Trace where data enters VEYRS, how it is validated and processed into findings and scores, where it is stored, how it leaves (API, exports, reports, tickets) and what happens when a step fails.
scope: Sources (scanner uploads, scanner connectors, agents, CMDB sources, intelligence feeds, events/syslog, users), validation, processing (dedupe, scoring, correlation, SLA), database writes, outputs and error handling. Two diagrams; the per-table schema is in database, request mechanics in execution-flow.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/api/v1/integrations.py, backend/veyrs/api/v1/uploads.py, backend/veyrs/api/v1/exports.py, backend/veyrs/services/importers/__init__.py, backend/veyrs/services/importers/base.py, backend/veyrs/services/importers/parsers.py, backend/veyrs/services/correlation.py, backend/veyrs/services/dedupe.py, backend/veyrs/services/risk.py, backend/veyrs/engines/risk.py, backend/veyrs/services/sla.py, backend/veyrs/services/autoticket.py, backend/veyrs/services/engagements.py, backend/veyrs/services/scanners.py, backend/veyrs/services/cmdb.py, backend/veyrs/services/agents.py, backend/veyrs/services/intel_pipeline.py, backend/veyrs/services/reporting.py, backend/veyrs/services/xmlsafe.py, backend/veyrs/intel/feeds.py, backend/veyrs/features/events/api.py, backend/veyrs/features/events/buffer.py, backend/veyrs/features/events/syslog_receiver.py, backend/veyrs/features/events/worker.py, backend/veyrs/features/events/pipeline.py, backend/veyrs/db.py, backend/veyrs/main.py, scripts/sync-intel.sh, backend/veyrs/api/v1/notification_admin.py, backend/veyrs/services/notifications.py, backend/veyrs/services/net_guard.py, backend/veyrs/services/workflow.py, backend/veyrs/api/v1/engagements.py]
related: [dev/execution-flow.md, dev/architecture.md, dev/database.md, architecture/data-flows.md, functional/engagements-scan-import.md, functional/risk-engine.md, integrations/scanners.md]
---

# Data flow

> Analysed at commit `61ba3b8` (VEYRS 0.92.2, 2026-12-20), the base of release 0.93.0; the release's own changes on top of it were checked in the 0.93.0 tree: every citation into a file they touch was re-read and re-numbered. First written at `07c93fe` (0.90.1). Every step names the function that performs it; table names come from the live schema. Volumes and timings were not measured.

## 1. Overall flow

```mermaid
flowchart LR
  subgraph SRC["Sources"]
    UP["Scanner upload<br/>POST /integrations/imports"]
    CON["Scanner connectors<br/>scanners.sync"]
    AGT["Execution agent<br/>submit_result"]
    CMDB["CMDB / asset sources<br/>cmdb.sync"]
    FEED["NVD, EPSS, KEV, CWE<br/>intel.feeds"]
    EVT["Syslog, events API<br/>events module"]
    USR["Users and API keys<br/>REST writes"]
  end
  subgraph VAL["Validation"]
    V1["size cap, format detect,<br/>XML entity guard, parser"]
    V2["Pydantic models,<br/>require(), RLS WITH CHECK"]
  end
  subgraph PROC["Processing"]
    IMP["importers.ingest<br/>normalise, resolve asset + vuln"]
    DED["dedupe.resolve_identity"]
    COR["correlation.ensure_finding<br/>+ process_finding"]
    SCO["risk.score_finding<br/>CVSS, EPSS, KEV, context"]
    SLA["apply_assignment, apply_sla"]
    TKT["autoticket, workflow"]
    REC["engagements.reconcile_test"]
    IP["intel_pipeline<br/>correlate / rescore"]
    STG["staging rows<br/>asset_source_records"]
    EVP["events pipeline<br/>parse, dedupe, enrich"]
  end
  subgraph DB["PostgreSQL (RLS)"]
    T1[("findings, vulnerabilities,<br/>assets, import_runs")]
    T2[("cve, epss_scores, kev_entries,<br/>cwe, feed_runs")]
    T3[("tickets, finding_events,<br/>risk_score_history, audit_log")]
    T4[("security_events<br/>daily partitions")]
  end
  subgraph OUT["Outputs"]
    API["REST API / console"]
    EXP["Exports, reports<br/>reporting.render_document"]
    ITSM["ITSM tickets, notifications,<br/>digest"]
  end
  UP --> V1
  CON --> V1
  AGT --> V1
  V1 --> IMP --> DED --> COR --> SCO --> SLA --> TKT
  IMP --> REC
  CMDB --> STG
  FEED --> T2 --> IP --> COR
  EVT -->|"Redis Streams"| EVP --> T4
  USR --> V2 --> COR
  COR --> T1
  SCO --> T3
  TKT --> T3
  REC --> T1
  T1 --> API
  T3 --> API
  T4 --> API
  API --> EXP
  TKT --> ITSM
  click UP "dev-f-backend-veyrs-api-v1-integrations-py.html#fn-create_import"
  click CON "dev-f-backend-veyrs-services-scanners-py.html#fn-sync"
  click AGT "dev-f-backend-veyrs-services-agents-py.html#fn-submit_result"
  click CMDB "dev-f-backend-veyrs-services-cmdb-py.html#fn-sync"
  click FEED "dev-f-backend-veyrs-intel-feeds-py.html#fn-run_cli"
  click EVT "dev-f-backend-veyrs-features-events-buffer-py.html#fn-enqueue"
  click IMP "dev-f-backend-veyrs-services-importers-base-py.html#fn-ingest"
  click DED "dev-f-backend-veyrs-services-dedupe-py.html#fn-resolve_identity"
  click COR "dev-f-backend-veyrs-services-correlation-py.html#fn-process_finding"
  click SCO "dev-f-backend-veyrs-services-risk-py.html#fn-score_finding"
  click SLA "dev-f-backend-veyrs-services-sla-py.html#fn-apply_sla"
  click TKT "dev-f-backend-veyrs-services-autoticket-py.html#fn-consider"
  click REC "dev-f-backend-veyrs-services-engagements-py.html#fn-reconcile_test"
  click IP "dev-f-backend-veyrs-services-intel-pipeline-py.html#fn-refresh_after_feed"
  click EVP "dev-f-backend-veyrs-features-events-pipeline-py.html#fn-ingest_batch"
  click EXP "dev-f-backend-veyrs-services-reporting-py.html#fn-render_document"
```

## 2. Sources

| Source | Entry point | Transport | Lands in | Evidence |
|---|---|---|---|---|
| Scanner export upload | `create_import`, permission `importer:write` | multipart upload, ≤ 128 MiB | `import_runs`, `findings` | endpoint |
| Scanner connector pull | `scanners.sync` | httpx to the scanner API, credentials via `decrypt` | same pipeline (`run_import`) | scanners.py:564 |
| Execution agent | `agents.submit_result` | agent HTTPS POST `/agents/self/jobs/{id}/result` | same pipeline, with a coverage attestation and `allow_empty` | services/agents.py:1023 |
| Module imports (cloud posture, secrets exposure) | feature services | upload | same pipeline | cloud, secrets exposure |
| CMDB / asset sources | `cmdb.sync` | NetBox and other drivers, or an uploaded export | `asset_source_runs`, `asset_source_records` (staging; never writes `assets` directly) | docstring |
| Intelligence feeds | `sync_nvd`, `sync_epss`, `sync_kev`, `sync_cwe` | httpx (`VEYRS_NVD_API_URL`, `VEYRS_EPSS_CSV_URL`, `VEYRS_KEV_JSON_URL`, `VEYRS_CWE_CATALOG_URL`), run by the hourly tick | `cve`, `epss_scores`, `epss_history`, `kev_entries`, `cwe`, `feed_runs` | sync-intel.sh |
| Security events | `POST /api/v1/events/ingest` (endpoint), syslog receiver UDP/TCP 5514 | Redis Streams `veyrs:ev:<org>` via `enqueue` | `security_events` (daily partitions) through `ingest_batch` | worker |
| Threat articles | `POST /api/v1/intel/articles` → `ingest_articles`, idempotent on content hash | JSON | `threat_articles`; posting for a registered source stamps its `last_polled_at` (threatintel.py:145) | knowledge.py:503 |
| Documents | `POST /api/v1/documents` → `upload_document` | multipart upload | `documents` (extracted text, entities, known CVEs) and its chunks; the uploaded bytes are not kept | documents.py:359 |
| Users / API clients | 907 operations in `routes.json`, plus 21 added since ([API guide](api.md#operations-added-after-the-route-table)) | JSON | any tenant table | endpoints |

What these intake paths do not do (**Verified**):

- **Per-tenant threat sources are a registry, not a poller.** `threat_sources` rows (kind `rss` by default; `atom`, `json`, `misp`, `opencti` are accepted values) store `poll_interval_minutes`, but no code reads it (models/knowledge.py:62); articles enter only through `POST /intel/articles`. The optional `intel_plus` module polls its own installation-wide sources (`features/intel_plus/sources.py`).
- **Documents keep text only.** `Document.storage_key` is never written (models/knowledge.py:136). A PDF without a text layer gets status `needs_ocr`; no OCR runs and `ocr_used` is always set to False (documents.py:361).
- **Search is lexical.** The vector backend is the process-wide `NullVectorBackend` unless code calls `set_vector_backend` (only a test does); `semantic_search` then answers with `mode: "lexical"` (search.py:301).
- **Import options outside the form.** `ImportOptions.allow_empty` and `dedupe_config` (base.py:341-344) are not fields of the multipart form of the import route (integrations.py:228-249); only the agent path sets the first, and no caller sets the second. A scan test's own `dedupe_config` is used when the options carry none (base.py:874); since 0.93.0 `PATCH /engagements/tests/{test_id}` writes it (`update_test`). `importers.previous_run_with_hash` (identical re-upload lookup) is called only by a test (importers/__init__.py:156).

## 3. Validation

| Check | Where | Behaviour on failure |
|---|---|---|
| Upload size | `read_capped`, `MAX_IMPORT_BYTES = 128 MiB` (integrations.py:34) | 413 at the first chunk over the cap |
| Empty file, unknown `source`, bad `min_severity`, `absence_threshold` outside 0-30, `skip_records` format | `create_import` | 422 |
| `skip_records` for a different file | `review_hash` vs `payload_hash` | 409 |
| Format | `detect_format`, `get_parser` | `ParserError` → run recorded `failed` |
| XML entity expansion | `reject_entity_declarations` | refused before parsing |
| Per record | `ScanRecord.normalise`; title required; `min_severity`; skipped-at-review | `ImportResult.reject(reason)` with samples, the run continues |
| Request bodies | Pydantic models; validation handler echoes field errors, never values | 422 |
| Tenant | RLS `WITH CHECK` on every insert/update; `set_tenant` per request | row refused by PostgreSQL |
| Outbound URLs | `net_guard.check_url` (private/loopback policy); since 0.93.0 clients built with `guard=True` connect through `guarded_transport` to the address `pinned_address` resolved and judged at connect time (DNS rebinding, SEC-16; not through the outbound proxy) | connector call refused |

## 4. Processing

| Stage | Function | What it computes |
|---|---|---|
| Scope | `resolve_scope` | the engagement and scan test the run belongs to (`engagements`, `scan_tests`) |
| Asset | `resolve_asset` | match by the in-memory `AssetIndex`; create only with `create_assets` |
| Vulnerability | `resolve_vulnerability` | CVE-backed or provisional vulnerability |
| Dedupe | `config_for`, `resolve_identity`, `find_existing` | per-scanner algorithm and hash; provisional keys let a later CVE adopt the earlier finding |
| Finding | `ensure_finding` | create or refresh the finding for (asset, vulnerability, location); sighting via `record_sighting` |
| Scoring | `score_finding` → `engines.risk.evaluate` | technical (CVSS v4 > v3 > v2), exploitability (EPSS, KEV floors 75/90), business and exposure sub-scores; history in `risk_score_history`. Scanner CVSS is kept only when no CVE backs the finding (base.py:1022) |
| Assignment | `apply_assignment` | owning team from assignment rules |
| SLA | `apply_sla`; hourly `evaluate_findings` (`run-sla`) | due date from the matching policy; breaches and escalations |
| Auto-ticket, workflows | `autoticket.consider`, `workflow.trigger` | after scoring, assignment and SLA, never before (correlation.py:782) |
| Reconciliation | `reconcile_test` | findings this test reported before and not now are marked absent; closed only after the threshold and only on assets this run covered |
| Feed reaction | `refresh_after_feed` | NVD → `correlate_new_cves`; EPSS/KEV → `rescore_for_cves` |
| Ownership change | `_reassign_findings_of_changed_assets` | an asset's new team or owner propagates to its findings at commit |

## 5. Diagram: scanner-import pipeline in detail

```mermaid
flowchart TD
  A["POST /api/v1/integrations/imports<br/>create_import"] --> B{"read_capped<br/>≤ 128 MiB, non-empty"}
  B -- no --> E413["413 / 422"]
  B -- yes --> C{"source known,<br/>options valid,<br/>review_hash matches"}
  C -- no --> E422["422 / 409"]
  C -- yes --> D["run_import: INSERT import_runs (running)"]
  D --> F{"detect_format + parser"}
  F -- ParserError --> FF["import_runs.status = failed,<br/>error recorded, returned"]
  F -- records --> G["ingest: resolve_scope<br/>(engagement, scan test)"]
  G --> H["for each record:<br/>checkpoint every 250, normalise"]
  H --> I{"title, min_severity,<br/>skip_records"}
  I -- reject --> R["ImportResult.reject(reason)"]
  I -- keep --> J["resolve_asset / resolve_vulnerability /<br/>resolve_installation / endpoint"]
  J --> K["dedupe.resolve_identity"]
  K --> L["correlation.ensure_finding"]
  L --> M["record_sighting"]
  M --> N["process_finding:<br/>score, assign, SLA, auto-ticket, workflow"]
  N --> H
  H -- done --> O["reconcile_test:<br/>absent / closed on covered assets"]
  O --> P{"import_inventory?"}
  P -- yes --> Q["ingest_inventory: asset_products<br/>(failure recorded, not fatal)"]
  P -- no --> S
  Q --> S["import_runs: counters, status complete/preview"]
  S --> T["audit.record(import.run)"]
  T --> U{"dry_run?"}
  U -- yes --> V["session.rollback: nothing kept,<br/>review rows returned"]
  U -- no --> W["COMMIT, 201 ImportRunOut"]
  G -. exception .-> X["import_runs.status = failed"]
  click A "dev-f-backend-veyrs-api-v1-integrations-py.html#fn-create_import"
  click B "dev-f-backend-veyrs-api-v1-uploads-py.html#fn-read_capped"
  click D "dev-f-backend-veyrs-services-importers-init-py.html#fn-run_import"
  click F "dev-f-backend-veyrs-services-importers-parsers-py.html#fn-detect_format"
  click G "dev-f-backend-veyrs-services-importers-base-py.html#fn-resolve_scope"
  click H "dev-f-backend-veyrs-services-importers-base-py.html#fn-ingest"
  click J "dev-f-backend-veyrs-services-importers-base-py.html#fn-resolve_asset"
  click K "dev-f-backend-veyrs-services-dedupe-py.html#fn-resolve_identity"
  click L "dev-f-backend-veyrs-services-correlation-py.html#fn-ensure_finding"
  click M "dev-f-backend-veyrs-services-engagements-py.html#fn-record_sighting"
  click N "dev-f-backend-veyrs-services-correlation-py.html#fn-process_finding"
  click O "dev-f-backend-veyrs-services-engagements-py.html#fn-reconcile_test"
  click Q "dev-f-backend-veyrs-services-importers-base-py.html#fn-ingest_inventory"
  click T "dev-f-backend-veyrs-services-audit-py.html#fn-record"
```

**Verified**: `run_import`, `ingest`, `create_import`. The same function serves connectors and agents; only the options differ (agents pass `allow_empty` and a coverage attestation so a clean completed scan can close findings).

## 6. Database operations

| Step | Tables written | Transaction |
|---|---|---|
| Import | `import_runs`, `assets` (with `create_assets`), `vulnerabilities`, `findings`, `test_findings`, `endpoints`, `finding_endpoints`, `finding_events`, `risk_score_history`, `tickets`, `audit_log` | one request session; `flush()` per step, one `commit()` at the end, `rollback()` for a dry run |
| Feed sync | `cve`, `cve_references`, `cve_cpe_match`, `epss_scores`, `epss_history`, `kev_entries`, `cwe`, `feed_runs`, then tenant `findings` | per feed under `feed_lock`; tenant re-scoring binds each organization in turn (`active_organizations`) |
| CMDB | `asset_source_runs`, `asset_source_records`; promotion to `assets` is a separate step | per run |
| Events | `security_events` partitions, `event_source_stats` | per batch; Redis entries acked after commit |
| Background job | `background_jobs` (state, result body ≤ 20 MiB) | own short transactions, separate from the request's |

Reference tables (`cve`, `cwe`, `epss_scores`, `kev_entries`, ...) carry no RLS (cli.py:65); tenant tables do. Per-table readers and writers: table reference, relationships: ER diagrams.

## 7. Outputs

| Output | Path | Evidence |
|---|---|---|
| REST responses | Pydantic response models, paginated `Page[...]` | endpoints |
| Section export (CSV, XLSX, JSON, Word) | `POST /api/v1/exports/section` → `export_section` → `render_document`; audited `report.exported` | exports.py:1 |
| Reports | `reporting.render`; report builder reuses `render_document` (provenance header, formula guard) | reporting.py:330 |
| Tickets to ITSM | `services/itsm.py` over httpx | itsm.py:73 |
| Notifications, digest | `veyrs maintenance` dispatch step, `veyrs digest` timer | `run_maintenance` |
| Outbound webhooks (0.93.0) | endpoints managed under `/notifications/webhooks` (`create_webhook`); a workflow `notify` step with the `webhook` channel calls `queue_webhooks` (one `notifications` row per subscribed endpoint, workflow.py:208); the dispatcher sends it with `_send_webhook`: JSON, HMAC `X-VEYRS-Signature`, `net_guard` on every attempt, no redirects, retried until `max_attempts`. The SOAR module's `/soar/webhooks` are inbound triggers | notifications.py:402-490 |
| Metrics | `/metrics` (token-protected) | `metrics` |

Notification delivery has three transports since 0.93.0, `in_app`, `email` and `webhook` (`TRANSPORTS`). The links SLA and workflow notifications carry go through `console_link` since 0.93.0: `<public base URL>/#/findings/<id>` when `public_base_url` is set, else the relative console address `/#/findings/<id>` (sla.py:547, workflow.py:113); before, they were bare `/findings/<id>` paths that the fragment-routed console did not open. The in-app (bell) copy follows teams since 0.92.1 (`_bell_audience`). Feature description: [notifications](../functional/notifications-digest.md).

## 8. Error handling

| Failure | Handling | Evidence |
|---|---|---|
| Unparseable export | run stored `failed` with the parser message; HTTP 201 with the failed run | `run_import` |
| Exception during ingest | logged, run stored `failed` with exception class and message (≤ 2000 chars) | `importers/__init__.py:105` |
| Inventory pass fails | counted in `reject_reasons`, vulnerability data kept | `importers/__init__.py:132` |
| Background job cancelled | `JobCancelled` at the next checkpoint, session rolled back, status `cancelled` | `_run` |
| Feed download fails | `FeedError` recorded on the `feed_runs` row and re-raised; the tick marks the step failed and continues | feeds.py:90, sync-intel.sh |
| Poison event | moved to `veyrs:ev:dead:<org>` after `MAX_DELIVERIES` | worker.py:145 |

Request-level failures (duplicate unique value 409, other database errors 500, unreadable stored credential 503, `statement_timeout`) are answered by the application's exception handlers: [API guide, error format](api.md#error-format) and [Database architecture, error handling](database.md#error-handling).
