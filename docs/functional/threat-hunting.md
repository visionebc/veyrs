---
title: Threat hunting
purpose: Describe the hunting module - hunts with hypotheses, linked VQL queries, evidence snapshots, notes, timeline and conclusion; quick pivots, saved queries, hunting templates, query export and the ATT&CK coverage / detection-gap view.
scope: The optional module `hunting` (feature package backend/veyrs/features/hunting, API tag "Threat hunting" under /hunting, console hunting.js). Depends on `events`.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/features/hunting/__init__.py, backend/veyrs/features/hunting/models.py, backend/veyrs/features/hunting/service.py, backend/veyrs/features/hunting/templates.py, backend/veyrs/features/hunting/attack.py, backend/veyrs/data/attack.py, backend/veyrs/features/hunting/api.py, backend/veyrs/features/detection/service.py, backend/veyrs/security/scope.py, backend/veyrs/services/retention.py, frontend/console/modules/hunting.js, tests/test_mod_hunting.py, tests/test_mod_tip_platform.py]
related: [functional/security-events.md, functional/threat-intelligence-platform.md, functional/ueba.md]
---

# Threat hunting

The `hunting` module ("Threat hunting", domain "Security Operations", **off by
default**, depends on `events`) is the workspace for hypothesis-driven
searches over the event store. Every query is VQL executed through
`events.vql.run` for the caller's tenant. There are no jobs and no workers:
switched off, only the API (404 `module_disabled`) and the console pages go
away. With `events` off, `hunting` is effectively off too.

## Hunts

A hunt has a title, a **hypothesis**, a status (`draft` -> `active` ->
`concluded`; a concluded hunt can be reopened), a priority, ATT&CK technique
ids (validated `T1234` / `T1234.001`; tactics are derived), data sources,
tags, an owner and, when started from a template, the template's query linked.

* **Queries** (`hunt_queries`): inline VQL or a saved query (validated by the
  VQL compiler when linked), with an optional range; `POST .../run` executes
  one and records the row count.
* **Notes and findings** (`hunt_notes`).
* **Evidence** (`hunt_evidence`): a snapshot of a query result (up to 500
  rows, the query, the resolved range) or of pinned events (by id and time,
  fetched from the store). Each snapshot carries a SHA-256 over its canonical
  JSON; `GET .../evidence/{id}` recomputes it and reports `intact` - an
  altered snapshot is visible.
* **Timeline** (`hunt_timeline`): created, status changes, queries linked and
  unlinked, notes, evidence, conclusion - written automatically.
* **Conclusion**: `true_positive`, `no_finding` or `inconclusive` with a
  summary. A true positive with `open_case` calls the cases contract
  (`cases.service.open_case` with `source_kind=hunt`, the hypothesis,
  conclusion, techniques and evidence summaries, then `link(..., "hunt", id)`);
  while the cases module is off or absent the conclusion is saved and the
  response says why no case was opened.
* **Retention**: hunts, their queries, notes, evidence and timeline are kept
  until a user deletes the hunt. The module has no jobs, and the core
  `veyrs prune` command has no rule for the hunting tables.

## Pivots, saved queries, templates, export

* `POST /hunting/pivot` searches one value everywhere it can appear: `ip`
  (source/destination/host address), `domain` (URL, DNS, TLS SNI, source and
  destination domains), `url`, `hash` (MD5 also as JA3, SHA-1, SHA-256),
  `user`/`email` (`user.name`, `user.target.name`), `asset` (host name,
  observer, address or asset id) or `ioc` (detected). Values are validated and
  quoted, never spliced into VQL. The answer has the events, a per-dataset
  summary and, while the TIP is on, the active indicators for the value.
  Historical search is the range (`earliest`); longer than the tenant's
  non-admin window needs `event:admin`, as in event search.
* **Saved queries** are private (owner only) or shared (whole organization);
  only the owner or `hunt:admin` may change or delete a shared one.
* **Templates**: 25 built-in starter templates covering every ATT&CK tactic
  except Resource Development (nothing observable in events) - written for
  this module against the normalized fields; two need the TIP lookup and are
  flagged unavailable while it is off. Tenants add their own
  (`hunt_templates`).
* **Export** (`POST /hunting/export`): `vql` (the query text), `csv` or `json`
  (the results); CSV cells that start with `= + - @` are prefixed with `'`
  (formula injection). Exports are audited.
* Sigma export is the detection module's job; the console links the current
  query to `#/detection?from_vql=...` while that module is on (no contract).

## ATT&CK coverage

`GET /hunting/coverage` returns, per tactic and technique, the hunts (active,
concluded, true positives), templates and - while `detection` is on - the
deployed detection rules, with a state: `detected`, `hunted`, `in_progress` or
`gap`. Detection data is read only through `service.detection_coverage()`,
guarded by `modules.is_enabled("detection")`, which calls the detection
contract `detection.service.technique_coverage(session, org_id)` ({technique:
live rule count}; a sub-technique rule also counts for its parent). Tactics
and techniques come from the shared ATT&CK catalogue `veyrs.data.attack`
(MITRE ATT&CK Enterprise, the same copy as detection's coverage matrix; it is
reference data, so the view works with detection off): every top-level
technique of each tactic, plus any sub-technique a hunt, template or rule
names. Unknown technique ids are still counted ("techniques outside this
catalogue").

## API (prefix `/hunting`, tag "Threat hunting")

GET/POST `/hunts` · GET/PATCH/DELETE `/hunts/{id}` · POST `/hunts/{id}/notes`
· POST `/hunts/{id}/queries` · DELETE `/hunts/{id}/queries/{qid}` · POST
`/hunts/{id}/queries/{qid}/run` · POST `/hunts/{id}/evidence` · GET
`/hunts/{id}/evidence/{eid}` · POST `/hunts/{id}/conclude` · POST `/pivot` ·
POST `/export` · GET/POST `/saved-queries` · PATCH/DELETE
`/saved-queries/{id}` · GET/POST `/templates` · DELETE `/templates/{id}` · GET
`/coverage`.

Permissions: `hunt:read`, `hunt:write`, `hunt:delete` (hunts, templates),
`hunt:admin` (other users' shared queries). Running a query, a pivot, pinning
evidence or exporting results also needs `event:read`. Every write and export
is audited. The tag is in `REFUSED_TAGS` (team-restricted principals are
refused: hunts read the whole estate's events).

## Console

`hunting.js`, under Security operations -> Threat hunting (Hunts, Quick
pivot, Templates, Saved queries, ATT&CK coverage): hunt list; the hunt workspace (hypothesis, VQL editor running on
`/events/search`, pin as evidence, link to the hunt, save, CSV/JSON/VQL
export, linked queries, evidence with checksum status, notes and findings,
timeline, conclude); quick pivot; templates by tactic with "start hunt";
saved queries; the ATT&CK matrix.
