---
title: Detection and alerts
purpose: Describe the detection engine - rule types, the Sigma compiler, the engineering lifecycle, the scheduler and its watermarks, suppressions and exceptions, deduplication, risk-based alerting, the alert queue and the ATT&CK coverage matrix.
scope: The optional module `detection` (feature package backend/veyrs/features/detection, API tag "detection" under /detection, two jobs, console module detection.js). It depends on the `events` module. Case management is the separate `cases` module.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/features/detection/__init__.py, backend/veyrs/features/detection/config.py, backend/veyrs/features/detection/models.py, backend/veyrs/features/detection/yamlsafe.py, backend/veyrs/features/detection/sigma.py, backend/veyrs/features/detection/fieldmap.py, backend/veyrs/features/detection/logic.py, backend/veyrs/features/detection/engine.py, backend/veyrs/features/detection/runner.py, backend/veyrs/features/detection/scheduler.py, backend/veyrs/features/detection/rules.py, backend/veyrs/features/detection/alerts.py, backend/veyrs/features/detection/attack.py, backend/veyrs/data/attack.py, backend/veyrs/features/detection/starter.py, backend/veyrs/features/detection/hooks.py, backend/veyrs/features/detection/service.py, backend/veyrs/features/detection/api.py, frontend/console/modules/detection.js, tests/test_mod_detection_engine.py, tests/test_mod_detection_sigma.py, tests/test_mod_detection_alerts.py, tests/test_mod_detection_api.py]
related: [functional/security-events.md, functional/cases.md, functional/threat-hunting.md, functional/modules.md]
---

# Detection and alerts

The `detection` module (name "Detection and alerts", domain "Security
Operations", **off by default**, needs `events`; `features/detection/__init__.py:13-39`)
runs detection rules over the security-event store, turns their matches into risk and alerts, and gives the
SOC one deduplicated alert queue. Other modules raise alerts into the same
queue through `service.raise_alert`.

Switched off: the API answers 404 `module_disabled`, the scheduler and
retention jobs do not run, `raise_alert` returns `None` for every caller, the
console does not load `detection.js`. Rules, versions and alerts stay.

## Rule types

| Type | What it evaluates | Typical use |
|---|---|---|
| `vql` | A VQL search (and optional `where`/`eval` pipes) with an optional threshold: `count`, `dc`, `sum`, `avg`, `min`, `max` of a field over the window, grouped by up to 8 fields, compared with `>= > <= < = !=`. Without a threshold every match is a hit, grouped by the entity fields. | Brute force, password spray, single high-signal events |
| `sigma` | A Sigma rule (YAML), compiled by VEYRS's own compiler into a VQL search plus a `where` expression and, for Sigma v1 aggregations, a threshold. | Community and in-house Sigma content |
| `statistical` | Per-entity metric (`count`, `dc`, `sum`) per bucket (default 1 h) against the entity's own history (default 168 buckets): robust z = (value - median) / (1.4826 x MAD); hit when z >= k and value >= a floor. A flat history uses sqrt(median) (at least 1) as its spread. | Spikes: 5xx per server, logons per host |
| `sequence` | 2 to 6 ordered steps (each a VQL search, with a minimum count) on the same entity inside a window. Evaluated when the last step's event arrives; greedy backward matching (latest events first), so "failures -> success" only matches in that order. | Failed logons -> success -> privileged action |
| `correlation` | N distinct rules hitting the same entity (type + value) within a window, optionally restricted to rule keys and entity types. Reads the stored rule hits. | Several detections on one user / host / address |

Common to all: severity, risk score (1-1000), **risk-only** (adds risk, never
alerts), ATT&CK technique ids and tactics, entity mapping (`{type, field}`:
user, host, ip, asset, application, service, indicator, domain, url, hash,
process, email), interval, window, ingestion lag, dedupe window, alert title
template (`{user.name}`, `{value}`, `{count}`), documentation (logic notes,
data dependencies, false positives, references), maintenance handling (events
inside a maintenance window are excluded unless `include_maintenance`) and
**context conditions** that join a hit to the asset inventory and findings:
`asset_kev_finding` (the involved asset has an open KEV finding) and
`asset_open_finding` with a minimum severity. Assets are found from
`asset.id` of the events (enrichment), entity asset ids, host names and IP
addresses.

## Sigma

The compiler is written from the public Sigma specification (no pySigma, which
is LGPL). YAML is read by `yamlsafe` (no YAML library is installed): mappings,
sequences, plain/quoted/block scalars, flow collections, comments, multiple
documents; anchors, aliases, tags and duplicate keys are refused.

**Supported:** search identifiers as maps (AND), lists of maps (OR) and
keyword lists (contains on `message`); `null`; modifiers `contains startswith
endswith all cased re` (+ `i m s`) `cidr lt lte gt gte exists fieldref base64
base64offset utf16le utf16be utf16 wide windash`; conditions with `and or not`,
parentheses, `1 of` / `any of` / `all of` / `N of` with name wildcards and
`them` (identifiers starting with `_` excluded); a list of conditions (OR);
aggregations `count() count(field) sum min max avg` with `by` and a comparison,
bounded by `timeframe`.

**Refused with the reason:** `near`, `|expand`, correlation meta-rules,
`action:` collections, wildcards inside base64 values, utf16 without base64,
unknown modifiers, unmapped logsources and fields, aggregations in a list of
conditions, constant conditions.

Matching is case-insensitive (`lower(field) = value`, `like(lower(field), pattern)`)
unless `|cased`. VQL has no regular expressions: a `re` leaf is relaxed in SQL
(`true` where positive, `false` under `not`, so SQL returns a superset) and
every row is re-checked in Python by the same logic tree, bounded by the
tenant's `max_scan_rows` (a truncated run is flagged).

**Logsources** (`GET /detection/sigma/logsources`): windows (security, system,
sysmon, powershell, application, any), windows process_creation and
network_connection, linux (auth, sshd, process_creation, any), webserver,
proxy, firewall, network_connection, dns, dns_query, ids, suricata, zeek
(service = log name), fortiweb, waf. Each selects its events with a VQL search
(`event.dataset=windows.security`, `event.category=process event.type=start`...)
and maps the Sigma taxonomy to VEYRS fields, trying several targets in order
(`coalesce`): e.g. `Image` -> `process.executable`, `winlog.event_data.Image`,
`winlog.Image`, `winlog.event_data.NewProcessName`... Windows, Suricata and Zeek
fall back to the raw vendor document (`winlog.event_data.<Field>` /
`winlog.<Field>`), which is how one rule reads Winlogbeat and NXLog events. Any
field can also be written with its VEYRS name.

## Lifecycle and versions

| Action | Transition | Rule |
|---|---|---|
| `submit_test` | draft -> testing | |
| `submit_review` | testing, tuning -> review | the current version passed a test |
| `approve` | review -> approved | four eyes: not the author of the version, not an API key |
| `reject` | review -> draft | a note is required |
| `deploy` | approved -> deployed | `deployed_version` = the approved version; the watermark starts now (no back-fill) |
| `monitor` | deployed -> monitoring | |
| `tune` | deployed, monitoring -> tuning | the deployed version keeps running |
| `cancel_tuning` | tuning -> monitoring | |
| `retire` | any state but retired -> retired | stops running |
| `revive` | retired -> draft | |

Every logic change creates a new **immutable version** (a database trigger
refuses an UPDATE of `detection_rule_versions`). Editing is allowed in draft,
testing and tuning; an edit in review or approved sends the rule back to draft.
A live rule is edited through `tune`; what runs is always `deployed_version`
(`ACTIONS`, `features/detection/rules.py:56-68`).
`GET /rules/{id}/diff?a=&b=` returns the changed fields and a unified diff of
the two snapshots. Only rules that were never deployed can be deleted.

**Tests** (`POST /rules/{id}/test`, `POST /test` for an unsaved definition):
`historical` runs the real queries over a range (max 31 days; aggregations in
tumbling windows of the rule's window); `samples` parses pasted events with the
ingestion parsers into a temporary table in the same transaction and runs the
very same SQL against it, so a sample test exercises exactly the production
path. Nothing is stored except the test record; tests never alert.

## Scheduler (job `detection.scheduler`, every 60 s)

For every tenant, every live rule (deployed, switched on, not auto-disabled)
whose `next_run_at` has come runs from its **watermark**:

- window `[watermark, now - lag)`; event rules select by **ingestion time**
  (`ingested_at`, half-open), so every event is evaluated exactly once even
  when its own timestamp is hours old (late window: 24 h by default);
- aggregating rules count by event time over `[end - window, end]` and report
  only groups that received an event ingested since the watermark; a group
  that keeps matching **continues** its previous hit (count, last time,
  events updated) instead of being counted twice;
- statistical rules evaluate each complete bucket once (the watermark is the
  end of the last evaluated bucket); correlation rules read the hits created
  in `[watermark, now)` and run after the other rules of the tenant;
- the watermark only moves on success, so a failure is retried from the same
  point; a rule that fell behind processes at most `max_catchup_seconds` per
  run and is rescheduled at once until it has caught up.

Every run is recorded (`detection_rule_runs`: window, status, runtime, rows
read, hits, alerts, silenced, truncation). `auto_disable_timeouts` consecutive
timeouts (default 3) or `auto_disable_errors` errors (default 10) switch the
rule off, record why and raise a "Detection rule disabled" alert.

## From hit to alert

Per hit: an **exception** (rule-scoped or global, conditions on the hit's
fields and entities, with a reason and an expiry of at most a year) means "not
a detection": the hit is stored as excepted, no risk, no alert. Otherwise every
entity of an RBA type gets a **risk observation**
(`events.rba.add_observation`, source `rule` / `detection:<key>`, the rule's
risk score and techniques, the events as evidence). A **suppression**
(field conditions, optional time window, rule-scoped or global, applies to
alerts of every module) then silences the alert but keeps the risk. Unless the
rule is risk-only an alert is raised with the dedupe key `rule:<id>:<group>`.

**Deduplication and storms:** `raise_alert` with a dedupe key that matches an
open alert last seen inside the dedupe window updates that alert
(`occurrence_count`, `event_count`, `last_seen_at`, merged entities, highest
severity, the last 20 occurrences) instead of creating another.

**Risk notables:** the module registers `events.rba.on_threshold`; when an
entity's decayed risk crosses its threshold, one alert (source `rba`, severity
`notable_severity`, critical at twice the threshold) lists the contributions
that got it there. Deduplicated per entity.

**Triage:** statuses new, acknowledged, investigating, escalated, resolved,
closed; resolving needs a resolution (true positive, benign positive, false
positive, duplicate, not applicable); reopening is allowed. Linking to a case
sets `case_id` and moves the alert to escalated. Triage needs
`detection:write` **or** `case:write` (the SOC analyst triages; the detection
engineer writes rules).

## Starter rules

Installed per tenant (by the scheduler the first time, or
`POST /rules/starter`) as **deployed and switched off**: brute force (4625
bursts per user), password spray (distinct users per source address), success
after failures (sequence 4625 x5 -> 4624), member added to a privileged group
(Sigma, 4728/4732/4756), new service installed (Sigma, 7045, risk only),
high-severity Suricata alert on an asset with a KEV finding, WAF attack burst
(risk only), WAF burst against a vulnerable asset (open high finding), web 5xx
spike (statistical, risk only), 5xx spike with WAF attacks (correlation), and
several detections on one entity (correlation).

## ATT&CK coverage

The technique catalogue is shared reference data: `backend/veyrs/data/attack_enterprise.json`
(tactics in kill-chain order, techniques and sub-techniques with their tactics)
generated from MITRE's public `enterprise-attack.json` STIX bundle by
`veyrs.data.attack.build` (`python -m veyrs.data.attack <bundle>`), with MITRE's
attribution. Hunting and the other modules read the same copy.
`service.technique_coverage(session, org_id)` gives other modules {technique:
live rule count} (hunting's coverage view reads it).
`GET /attack/coverage` returns tactics x techniques with the live rules naming
each technique (a sub-technique also counts for its parent).

## API (prefix `/detection`, tag `detection`)

Alerts: `GET /alerts`, `GET /alerts/summary`, `GET/PATCH /alerts/{id}`,
`GET /alerts/{id}/events`, `POST /alerts/{id}/comments`, `POST /alerts/bulk`.
Rules: `GET/POST /rules`, `GET/PATCH/DELETE /rules/{id}`,
`POST /rules/{id}/transition|enable|disable|test`, `GET /rules/{id}/versions`,
`GET /rules/{id}/versions/{vnum}`, `GET /rules/{id}/diff`, `GET /rules/{id}/history|tests|runs|hits`,
`POST /rules/starter`, `POST /test`. Sigma: `POST /sigma/compile`,
`POST /sigma/import`, `GET /sigma/logsources`. `GET /performance`, `GET /hits`,
`GET/POST /suppressions`, `PATCH/DELETE /suppressions/{id}`,
`GET/POST /exceptions`, `PATCH/DELETE /exceptions/{id}`,
`GET /attack/techniques`, `GET /attack/coverage`, `GET/PUT /settings` (`PUT` body: only the known setting names, an unknown one is refused with 422), `GET /meta`.

Permissions: `detection:read`, `detection:write` (rules, tests, lifecycle,
suppressions, exceptions), `detection:delete` (never-deployed drafts),
`detection:admin` (settings, starter content). The console never calls
`POST /test` (testing an unsaved definition), `GET /rules/{id}/versions/{vnum}`,
`GET /hits`, `GET /attack/techniques` or `GET /meta`: those are API only. Every write is audited
(`detection.*` actions). The router tag is in `REFUSED_TAGS`: team-restricted
principals are refused (the queue is estate-wide by nature).

## Console

`detection.js` adds *Security operations → Alerts*, *Detection rules* and
*ATT&CK coverage*, the pages `#/detection-performance` and
`#/detection-tuning` (suppressions and exceptions) linked from the rules page,
and *Settings → Policies & automation → Detection* (`registerModule`,
`frontend/console/modules/detection.js:974-989`). Each page carries the 0.91.0 ⓘ
*About this section* help (`PAGE_HELP` keys `detection`, `detection-rules`,
`detection-coverage`, `detection-performance`, `detection-tuning`,
`detection-config`).

## Settings (`detection_settings`)

`dedupe_window_seconds` 3600, `max_scan_rows` 10000, `max_hits_per_run` 500,
`auto_disable_timeouts` 3, `auto_disable_errors` 10, `late_window_seconds`
86400, `max_catchup_seconds` 21600, `rba_notables` true, `notable_severity`
high, `run_retention_days` 14, `hit_retention_days` 90, `test_retention_days`
30, `starter_rules` true (`DEFAULTS` and bounds, `features/detection/config.py:13-45`).
The `detection.retention` job (hourly) prunes runs, hits, tests and exceptions
expired for 30 days.

## Public Python API (`veyrs.features.detection.service`)

- `raise_alert(session, org_id, *, source_kind, source_id, title, severity,
  entities, evidence, technique_ids=(), dedupe_key=None, description="") -> alert_id | None`
- `alerts_for_entities(session, org_id, entities, open_only=True)`
- `on_alert(fn)` / `remove_listener(fn)`: `fn(session, org_id, alert)` after an alert is created
- `link_case(session, org_id, alert_id, case_id)`

## Tables

`detection_rules`, `detection_rule_versions` (immutable), `detection_rule_events`,
`detection_rule_tests`, `detection_rule_runs`, `detection_hits`,
`detection_alerts`, `detection_alert_events`, `detection_suppressions`,
`detection_exceptions`, `detection_settings` - all tenant tables (RLS).

## Limits

- No regex in VQL: regex Sigma rules (`|re`) are the only rules evaluated in Python.
  They are bounded by `max_scan_rows` and run in a child process with a time limit
  (0.25 s per event, 20 s per run): an event that exceeds it is not evaluated, the
  run says how many, and the other events and rules go on.
- A regular expression with a repeat inside a repeat that can take exponential time,
  such as `(a+)+` or `(\w+\s?)*`, is refused when a rule is saved or imported. Rules
  stored before this check keep running under the time limit.
- Doc-path fields holding JSON arrays are compared as their JSON text.
- Statistical rules detect spikes upward only, for the top 50 candidates per bucket.
- Late events older than the aggregation window are not counted by threshold rules
  (they are by event rules).
