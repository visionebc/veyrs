---
title: Documents, knowledge base, threat news and search
purpose: Describe how VEYRS stores and analyses uploaded documents, runs the versioned knowledge base, ingests threat news and answers global and semantic searches.
scope: Routes tagged `intelligence & knowledge` (documents, intel sources/articles/news, knowledge, search, wiki publishing) and their services; the AI assistant that retrieves through search is in ai.md.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/api/v1/knowledge.py, backend/veyrs/api/v1/__init__.py, backend/veyrs/models/knowledge.py, backend/veyrs/services/documents.py, backend/veyrs/services/threatintel.py, backend/veyrs/services/search.py, backend/veyrs/services/docs.py, backend/veyrs/services/retention.py, frontend/console/app.js]
related: [api/reference/intelligence-knowledge.md, functional/ai.md, functional/threat-intelligence.md, integrations/README.md, database/README.md]
---

# Documents, knowledge base, threat news and search

Reference per endpoint: [../api/reference/intelligence-knowledge.md](../api/reference/intelligence-knowledge.md). Router: `api/v1/knowledge.py` (`tags=["intelligence & knowledge"]`, no prefix). The tag is in `EXEMPT_TAGS` (`security/scope.py:84`): every row here is tenant-scoped by `organization_id` but not narrowed by team. Since 0.47.0 the built-in module `knowledge` gates `/knowledge*`, `/knowledge-publishing` and `/documents*` (`api/v1/__init__.py:36`; every gated route answers 404 module_disabled while the module is off); global search and threat news stay on, but search skips documents and knowledge articles while the module is off (see [modules.md](modules.md)).

## Documents

### Upload and analyse

| Item | Detail |
|---|---|
| What | `POST /documents` (multipart `file`) stores a document, extracts text, classifies it, extracts entities and optionally correlates. |
| Why | Vendor advisories and scan reports carry CVE ids, versions and fixes that should link to the estate. |
| How it works | `upload_document` (`api/v1/knowledge.py:179`) reads at most `MAX_UPLOAD_BYTES` = 32 MiB + 1 (`:27`, `:203`), then `documents.ingest` (`services/documents.py:314`): SHA-256 content hash, **dedupe per organization** (same bytes return the existing row with `created=False` and metadata is not overwritten); `extract_text` (`:80`) handles text/markdown/log, JSON, CSV, HTML (tags stripped textually, scripts removed), XML/`.nessus` (entity resolution disabled via `xmlsafe`), PDF (needs `pypdf`), DOCX; unsupported types (and PDF or DOCX without their parser installed) set status `unsupported_format`, unexpected failures `failed` (no 500); extracted text is truncated at `MAX_TEXT_CHARS` = 4 000 000 characters (`:62`). `classify` (`:205`) picks `vendor_advisory`, `scan_report`, `runbook`, `policy`, `news` or `other` by keyword. `extract_entities` (`:221`) finds CVE, CWE, CVSS vectors/scores, versions, severities, fixed-in versions, products. Only CVE ids present in the `cve` table are stored in `cve_ids`; others are reported as `unknown_cves`. Text is chunked (1 200 chars, 150 overlap) into `document_chunks` (`chunk_text`, `:282`). If `correlate` (default true) and CVEs were found, `correlation.correlate_batch` runs. |
| How to use | Console: Intelligence > Documents & Advisories (`#/documents`, `frontend/console/app.js:9354`); with `finding:write` its head also offers *Add advisory* (`#/advisories/new`, `app.js:9358`), the structured vendor-advisory form of 0.63.0 described in [threat-intelligence.md](threat-intelligence.md). Query: `data_classification` (default `internal`), `correlate`, `title`, `notes`, `team_id`, `vendor_id`. |
| Permissions | `document:write` |
| Data | `documents`, `document_chunks`, `cve`, `audit_log` |
| Errors | 413 over 32 MiB; 422 `empty upload`, `unknown team` (another tenant's team counts as unknown), `unknown vendor`. |
| Exceptional | **No OCR.** A PDF whose pages yield no text gets status `needs_ocr` and stays without text, chunks or CVEs; `ocr_used` is always set to false (`services/documents.py:361,371-372`). **The original file is not kept.** Only the extracted text, metadata and SHA-256 hash are stored; `Document.storage_key` (`models/knowledge.py:136`) is never written, so a document cannot be downloaded in its original form. Team and vendor are checked after extraction but before commit, so a 422 leaves nothing behind. The upload is audited as `document.upload`. |
| Status | Verified (read in code; `tests/test_phase10_hardening.py`, `test_write_paths.py` exercise the route) |

### List, read, edit, delete

| Item | Detail |
|---|---|
| What | `GET /documents`, `GET /documents/{document_id}`, `PATCH /documents/{document_id}`, `DELETE /documents/{document_id}`. |
| How it works | `list_documents` (`:298`) filters `doc_class`, `status`, `team_id`, `vendor_id`, `cve_id` (matches extracted **and** hand-attached CVEs), `q` (title or filename ILIKE), `page`, `size` (max 200); team and vendor names are resolved with two batched lookups. `get_document` (`:349`) adds `extracted`, `unknown_cves`, `chunk_count`, 2 000-char `text_preview`. `patch_document` (`:362`) edits only operator metadata: `title`, `notes`, `team_id`, `vendor_id`, `doc_class`, `data_classification`, `manual_cve_ids` (full replacement) and `clear` (names among `team_id,vendor_id,title,notes,doc_class` to null). `filename` is not editable. `delete_document` (`:448`) returns 204. PATCH and DELETE are audited as `document.update` and `document.delete`. |
| Permissions | `document:read` (GET), `document:write` (PATCH), `document:delete` (DELETE) |
| Errors | 404 `document not found` (also for another tenant's id); PATCH 422 for `cannot clear ...`, `nothing to change`, `unknown team`, `unknown vendor`, `not in the CVE catalogue: ...` (a document may reference a vulnerability but cannot invent one). |
| Status | Verified |

## Threat news, sources and articles

### Sources, ingest and digest

| Item | Detail |
|---|---|
| What | `GET /intel/sources`, `POST /intel/sources`, `POST /intel/articles`, `GET /intel/news`. |
| Why | Per-tenant news sources (RSS, advisories) ranked by relevance to the tenant's inventory. |
| How it works | `create_source` (`:484`) stores a `ThreatSource` (`slug` required and unique per tenant, `name`, free-text `kind` defaulting to `rss`, `url`, `is_enabled`, `trust` 0-1, `poll_interval_minutes` 5-10080, `tags`). `ingest_articles` route (`:505`, up to 500 entries) calls `threatintel.ingest_articles` (`services/threatintel.py:82`): idempotent on (organization, content hash of title+url+body); extracts entities with the document extractor; keeps only known CVE ids; `confidence` = source trust x (1.0 with CVEs, else 0.6); `relevant_asset_count` via `relevance` (`:54`) counting distinct active, non-deleted assets whose installed products match the article's products or the products of its CVEs; `is_relevant` when > 0. `feed_digest` (`:151`) returns articles created in the last `days` (1-365, default 7) ordered relevant first, then asset count, then publication date, capped by `limit` (1-200). |
| Important | **Nothing fetches a source.** Articles enter only through `POST /intel/articles`. No poller reads the `threat_sources` registry: `url`, `kind` (`rss`, `atom`, `json`, `misp`, `opencti` or any other text), `is_enabled`, `credentials_enc` and `poll_interval_minutes` are stored and never acted on; it is set only when an ingest names the source (`last_polled_at`, `services/threatintel.py:144-146`). The optional `intel_plus` module does poll sources, including vendor RSS feeds, but its sources are fixed and installation-wide and it writes its own tables, not `threat_articles` ([intel-plus.md](intel-plus.md)). |
| How to use | Console: Settings > Threat intel feeds > Sources lists and adds sources (`#/feeds?tab=sources`, route `feeds`). The *Add source* form posts `name`, `kind`, `url` and a `slug` derived from the name (the console's `slugify`, the same rule as the other create dialogs; a name whose slug already exists answers 409); the list shows `is_enabled` and `last_polled_at` as *Enabled* and *Last fetched*. The News table's Source and Relevance columns read fields the digest does not return and show a dash (Threat Intel > News, `app.js:7372-7380`). |
| Permissions | `intel:read` (sources, news), `intel:write` (create source, ingest) |
| Data | `threat_sources`, `threat_articles`. Retention: `veyrs prune` (hourly tick) deletes articles older than `VEYRS_RETENTION_ARTICLES_DAYS` (default 365, by publication date, else creation date; `services/retention.py:92-93`). |
| Errors | `POST /intel/sources` 409 `slug already exists`, 422 missing `slug` or `name`; `POST /intel/articles` 404 `source not found` when `source_slug` does not exist; 422 body validation (entries 1-500). |
| Status | Verified (read in code) |

## Knowledge base

### Articles and revisions

| Item | Detail |
|---|---|
| What | `GET /knowledge`, `POST /knowledge`, `GET /knowledge/{article_id}`, `PATCH /knowledge/{article_id}`, `GET /knowledge/{article_id}/revisions/{version}`. |
| Why | Runbooks and guides linked to CVEs, products and CWEs, with history. |
| How it works | `create_article` (`services/threatintel.py:184`) writes version 1 and a revision labelled `created`; slug defaults to `slugify(title)` and 409 on duplicates. `update_article` (`:220`) increments `version` and writes a revision only when title or body changed. Article-level access: `required_permissions` (any-of); `visible_to` (`:271`) hides articles the caller lacks permission for; the detail and view routes return **404**, not 403, to hide existence. `list_articles` (`api/v1/knowledge.py:547`) filters kind, tag, `cve_id`, `published_only` (default **true**) and applies the visibility check in Python before paginating so counts match what the caller may open. `GET /knowledge/{id}` is read-only; `POST /knowledge/{article_id}/view` (204) increments `view_count`. |
| How to use | Console: the Knowledge Base button in the top bar (`#kb-btn`), route `#/knowledge` (`frontend/console/app.js:9767`); the menu entry is hidden (`app.js:2206`). |
| Permissions | `knowledge:read`, `knowledge:write` |
| Data | `knowledge_articles`, `knowledge_revisions` |
| Errors | 404 `article not found` / `revision not found`; 409 `slug already exists`; 422 validation (`title` 1-400, `body` required). |
| Exceptional | Every article route applies `visible_to` (`_visible_article`, `api/v1/knowledge.py`): `PATCH`, `GET /knowledge/{article_id}/revisions/{version}`, `POST .../publish` and `GET .../publications` answer **404** for an article hidden from the caller by `required_permissions`, exactly like the detail page, so knowing its id is not enough to edit it, read an old revision or publish it to a wiki. |
| Status | Verified (read in code; `tests/test_phase5_intel_docs.py`) |

### Publish to a wiki (Confluence)

| Item | Detail |
|---|---|
| What | `POST /knowledge/{article_id}/publish?connector_id=`, `GET /knowledge/{article_id}/publications`, `GET /knowledge-publishing`. |
| Why | Push runbooks to the team wiki while VEYRS stays the system of record (one-way, nothing is pulled back). |
| How it works | `publish_article` route (`:771`) selects `ItsmConnector` rows whose `system` is in `DOCS_SYSTEMS` (= `{"confluence"}`, `services/docs.py:61`). `docs.publish_article` (`:392`) is idempotent by payload digest, creates or updates the page through `ConfluenceAdapter` and records an `ExternalLink` (`object_type="knowledge"`); a publish is audited as `knowledge.published`. Markdown is converted by `markdown_to_storage` (headings, paragraphs, lists, fenced code, inline code, bold, italic, links). `GET /knowledge-publishing` (`:855`) reports `ready` only when a connector has credentials **and** a `space_key`. |
| Permissions | `knowledge:write` (publish), `knowledge:read` (others) |
| Errors | 404 article; 409 `no Confluence connector is configured`, 409 `more than one documentation connector exists; name the one ... ?connector_id=`; 502 remote refusal or unreachable wiki (`last_error` is kept on the connector). |
| Dependencies | Connector configuration: [integrations.md](integrations.md), [../integrations/README.md](../integrations/README.md). |
| Status | Verified (read in code; `tests/test_phase44_confluence.py`) |

## Search

### Global lexical search

| Item | Detail |
|---|---|
| What | `GET /search?q=&types=&limit_per_type=` (q 1-200 chars, limit 1-50). |
| How it works | `search.search` (`services/search.py:69`, one query block per entity from `:111`) runs ILIKE across `cve`, `vulnerability`, `finding`, `asset`, `product`, `ticket`, `document` (filename or text), `knowledge`, `news`. Each entity type is gated by `ENTITY_PERMISSIONS` (`:37`); types the caller may not read appear in `denied_types` so "no results" and "not allowed" differ. Knowledge results also apply `required_permissions`. The AI assistant retrieves through this same function. |
| Permissions | Authenticated only at the route; per-type permission in the service (`cve:read`, `vulnerability:read`, `finding:read`, `asset:read`, `product:read`, `ticket:read`, `document:read`, `knowledge:read`, `intel:read`). Superusers bypass. |
| Team scope | Although the tag is exempt, the route passes `principal.scope` and the service narrows vulnerabilities (visible when one of their findings is), findings, assets and tickets to the caller's teams (`services/search.py:130-186`). CVEs, products, documents, knowledge and news are tenant-wide. |
| Exceptional | Queries use `ILIKE '%term%'` (no full-text index). Assets match on name, hostname, FQDN, address or alias; findings and tickets match on their own text or on that of their asset (`asset_text`, `asset_ids`, 0.113.0). Documents and knowledge are skipped, and not listed in `denied_types`, while the `knowledge` module is off (`:80-90`). |
| How to use | Console: the command palette (Ctrl K / ⌘K) and the Search page `#/search?q=` (`frontend/console/app.js:16637`), which calls `/search` and `/search/semantic` together. |
| Status | Verified (read in code) |

### Semantic search

| Item | Detail |
|---|---|
| What | `GET /search/semantic?q=&limit=` (q 1-500). |
| How it works | `semantic_search` (`services/search.py:299`) uses a pluggable `VectorBackend` (`:259`). The only implementation is `NullVectorBackend` (`available=False`, `:275`), and nothing calls `set_vector_backend`, so there is no vector search: every call falls back to lexical search over documents and knowledge and returns `mode:"lexical"` with `note: "semantic search is not configured; results are lexical"` (`:310-318`). No embedding pipeline exists either: `DocumentChunk.embedded` (`models/knowledge.py:197`) is never set, and no Qdrant or other vector client is used (only docstrings mention Qdrant). |
| Status | Verified (read in code): the route always answers in lexical mode. |

## Behaviour notes (from code reading)

1. `PATCH /knowledge/{id}` validates against `KnowledgeUpdate`: every field is optional and only the fields the client sent are applied, so a partial update cannot unpublish an article or clear its permissions. An explicit `[]` clears a list; an explicit `null` is ignored.
2. `update_article` stores the **new** title and body under the new version number, so revision N is the text of version N.
3. `/intel/articles` answers 200 and processes synchronously.

## Errors summary

| Code | Conditions |
|---|---|
| 401 | Missing or invalid credentials. |
| 403 | Missing the permission listed per feature. |
| 404 | Unknown document, article, revision, source; article hidden by `required_permissions`. |
| 409 | Duplicate slug; connector ambiguity or absence on publish. |
| 413 | Document larger than 32 MiB. |
| 422 | Validation, empty upload, unknown team/vendor/CVE. |
| 502 | Wiki publish failed. |
