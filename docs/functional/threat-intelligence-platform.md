---
title: Threat intelligence platform
purpose: Describe the TIP module - the STIX 2.1-aligned indicator and object store, feeds (STIX, TAXII 2.1, MISP, CSV, plain lists), sightings, the events indicator matcher, the VQL indicators lookup, sharing by TLP and the active-exploitation priority factor.
scope: The optional module `tip` (feature package backend/veyrs/features/tip, API tag "Threat intelligence platform" under /tip, two jobs, console tip.js). The threat NEWS feed (/intel, threat_sources / threat_articles) stays in the core and is described in threat-intelligence.md.
version: 0.45.0
verified: 2026-11-29
status: Implemented
sources: [backend/veyrs/features/tip/__init__.py, backend/veyrs/features/tip/models.py, backend/veyrs/features/tip/normalize.py, backend/veyrs/features/tip/service.py, backend/veyrs/features/tip/stix.py, backend/veyrs/features/tip/taxii.py, backend/veyrs/features/tip/misp.py, backend/veyrs/features/tip/csvfeed.py, backend/veyrs/features/tip/feeds.py, backend/veyrs/features/tip/matcher.py, backend/veyrs/features/tip/hooks.py, backend/veyrs/features/tip/jobs.py, backend/veyrs/features/tip/api.py, tests/test_mod_tip_normalize.py, tests/test_mod_tip_stix.py, tests/test_mod_tip_feeds.py, tests/test_mod_tip_matching.py, tests/test_mod_tip_api.py, tests/test_mod_tip_perf.py, tests/test_mod_tip_platform.py]
related: [ADRs/0017-tip-hunting-ueba.md, functional/security-events.md, functional/threat-hunting.md, functional/ueba.md, functional/threat-intelligence.md]
---

# Threat intelligence platform

The `tip` module (name "Threat intelligence platform", domain "Threat
Intelligence", **off by default**, no module dependency) stores indicators of
compromise and the STIX 2.1 objects around them, keeps them current from
feeds, matches them against ingested events and turns matches into
sightings, risk and - for confident indicators - alerts.

Switched off: the API answers 404 `module_disabled`, the two jobs do not run
(no outbound feed traffic), the matcher and the post-store hook return at once
(no index is built), the VQL `indicators` lookup answers a clean
`vql_lookup` error, the priority factor contributes nothing and the console
does not load `tip.js`. Stored intelligence stays.

## What is stored

| Table | Contents |
|---|---|
| `tip_indicators` | One row per (type, normalized value): STIX id, pattern, asserted (`base_confidence`) and decayed (`confidence`) confidence, `valid_from`/`valid_until`, `revoked`, TLP, labels, kill chain, ATT&CK ids, references, every asserting source (`sources`) with its Admiralty rating, sighting counters. |
| `tip_objects` | threat-actor, campaign, malware, intrusion-set, attack-pattern, infrastructure, report, tool, vulnerability, identity, course-of-action; type-specific STIX properties in `properties`; a report may point at a core threat-news article (`article_id`). |
| `tip_relationships` | STIX relationships between two STIX ids (uses, targets, indicates, attributed-to, ...). |
| `tip_sightings` | An indicator seen somewhere: `auto` (events) or `manual`; one row per (indicator, where), counted, first/last seen, last 10 event references, alert id. |
| `tip_feeds`, `tip_feed_runs` | Feed configuration (credentials encrypted, write-only) and the run history. |
| `tip_settings` | Per-tenant settings and the matcher's index generation. |

All are tenant tables (RLS forced). `tip_feeds.credentials_enc` is registered
in `secret_storage.COLUMNS`, so `veyrs secrets migrate|rekey` covers it.

## Indicator types and normalization

`ip`, `cidr`, `domain`, `url`, `md5`, `sha1`, `sha256`, `sha512`, `email`,
`filename`, `ja3`, `user-agent`, `cve`. Values are refanged
(`hxxp`, `[.]`, `[@]`), then normalized per type (compressed IPs; network
address of a CIDR, prefixes broader than /8 or /16 refused; lower-case IDNA
domains; URLs with lower-case scheme/host and no default port or fragment;
lower-case hashes; upper-case CVE ids). An `ip` with a prefix becomes a `cidr`;
a `/32` becomes an `ip`. `auto` detects the type.

Patterns are written as one comparison (`[ipv4-addr:value = '203.0.113.7']`).
Imported patterns are accepted when they are `=` comparisons joined by `OR`
(each becomes an indicator); AND, FOLLOWEDBY, qualifiers and other operators
are counted `unsupported_pattern` and not imported.

## When an indicator is an active threat

Active = not revoked **and** `valid_from <= now < valid_until` (or no end)
**and** `confidence >= min_active_confidence` (default 30). The predicate is
evaluated in `lookup()`, in the VQL lookup SQL and in the matcher at match
time; nothing else is ever treated as a threat.

* **Lifetime**: an indicator without `valid_until` gets a per-type default
  (`default_lifetime_days`: ip 90, cidr 180, url 180, domain/email/filename/
  ja3/user-agent 365, hashes and CVEs none).
* **Decay**: `confidence = base_confidence * 0.5 ^ (age_days / half_life)`,
  age from the last time a source asserted it (`decay_half_life_days`: ip 30,
  cidr 60, url 60, domain 120, email/ja3 180, filename/user-agent 90, hashes
  and CVEs no decay). The `tip.lifecycle` job (hourly) applies decay, marks
  expired indicators and prunes old sightings and feed runs. A feed
  re-asserting a value resets its age and revives it.
* **Source weighting**: an item's confidence is multiplied by
  `(reliability weight + credibility weight) / 2` of its feed (Admiralty code
  A-F / 1-6; A=1.0, B=0.9, C=0.75, D=0.5, E=0.3, F=0.6, same for 1-6).
* **Merging**: one indicator per value; the highest asserted confidence and
  the latest validity win; labels, techniques, kill chain and references are
  unioned; each feed is listed in `sources`; a feed's `revoked` revokes.

## Feeds

| Kind | Protocol |
|---|---|
| `taxii` | TAXII 2.1 client: discovery, API root, collections, `GET .../collections/{id}/objects/` with `limit`, `added_after` (cursor = `X-TAXII-Date-Added-Last`) and `next` paging; basic or bearer auth. `POST /tip/feeds/{id}/discover` lists the readable collections. |
| `misp` | `POST events/restSearch` (or `attributes/restSearch`), JSON, the automation key in `Authorization`; events become reports, `to_ids` attributes become indicators (composite types split), `tlp:` tags set TLP, MITRE ATT&CK galaxy tags set techniques; cursor = newest `timestamp` + 1. |
| `csv` | Column mapping by index or header name (`header_in_comment` for abuse.ch-style dumps), `type_map`, labels column, comment prefixes. |
| `plain` | One value per line, `ip:port` stripped. |
| `stix` | A URL returning a STIX 2.1 bundle. |

Every feed has a schedule (`interval_minutes`), `max_retries` (timeouts,
connection errors, HTTP 429/5xx are retried in the run with 1, 2, 4 ... s
back-off; 401/403/redirects/other 4xx are not), back-off of the next run after
a failure (`interval * 2^(failures-1)`, at most 24 h), last sync / last success
/ counts / errors, and a health state (ok, failing, stale = no success for
3 intervals, never_run, disabled). Outbound requests go through `net_guard`
(checked for every URL, also TAXII `next` pages; no redirects) and the trust
store (private CAs). A fetch never holds a database transaction open.

## Matching events (the seam with `events`)

`hooks.py` registers `matcher.match_rows` with
`events.hooks.register_indicator_matcher`. The matcher keeps a per-tenant
in-memory index: an exact dictionary per type and, for addresses and
networks, a dictionary per (IP version, prefix length) keyed by the masked
network - an address costs one lookup per prefix length present. Every
5 seconds (per tenant) it reads the index generation and `max(updated_at)`;
a delete bumps the generation (full rebuild), anything else is applied as a
delta (rows updated since the watermark minus a 5-minute overlap).
Measured on a1: 100 000 indicators index in 1.35 s, 10 000 events match in
47 ms (`tests/test_mod_tip_perf.py`).

Fields checked: `source.ip`, `destination.ip`, `host.ip` (ip/cidr);
`url.domain`, `dns.question.name`, `tls.server.name`, `source.domain`,
`destination.domain` (domain, also parent domains while
`match_parent_domains` is on); `url.full`; `file.hash.*`; `file.name`;
`tls.client.ja3`; `user_agent.original`; `user.name` when it is an address.

The `on_stored` post-store hook turns the batch's matches into **sightings**
(where = the host name, else the other side's address, else the source),
records **risk observations** (`source_kind=tip`, entity `indicator` and the
host/ip, score `rba_max_score * confidence / 100`) and, when the indicator's
confidence is at least `alert_min_confidence` (75) and the detection module is
on, raises an **alert** through `detection.service.raise_alert` (dedupe key
`tip:<indicator>:<where>`).

## Other seams

* `service.lookup(session, org_id, values) -> {value: [summaries]}` (active
  only; address in a CIDR, sub-domain of a domain indicator, md5 also
  matches ja3). `{}` while the module is off.
* VQL `| lookup indicators on <field>` adds `indicator.id`, `indicator.type`,
  `indicator.confidence`, `indicator.tlp`, `indicator.source`,
  `indicator.labels` (PostgreSQL: a LATERAL join filtered on the tenant and
  the active predicate; ClickHouse: resolved after the query).
* Priority factor `active_exploitation_tip` (owner `tip`, 15 points): a
  finding whose CVE is an active `cve` indicator, or is targeted / exploited /
  used by a campaign, threat actor, intrusion set, malware or tool seen within
  `active_campaign_days` (180). Evidence names the indicators and campaigns.

## Sharing

`POST /tip/export/stix` exports the selected ids and/or types as a STIX 2.1
bundle containing only objects whose TLP is at or below `max_tlp`, the
relationships between exported objects, report `object_refs` restricted to
exported objects, the TLP marking definitions used and optionally sighting
counts **without** `where_sighted_refs`. The number withheld by the TLP rule
is returned in `X-VEYRS-Withheld`. Exports are audited.

## API (prefix `/tip`, tag "Threat intelligence platform")

GET/POST `/indicators` · GET/PATCH/DELETE `/indicators/{id}` ·
POST `/indicators/{id}/revoke` · POST `/lookup` · GET/POST `/objects` ·
GET/PATCH/DELETE `/objects/{id}` · GET/POST `/relationships` ·
DELETE `/relationships/{id}` · GET `/graph?ref=&depth=` · GET/POST
`/sightings` · POST `/import/stix?dry_run=` · POST `/export/stix` ·
GET/POST `/feeds` · PATCH/DELETE `/feeds/{id}` · POST `/feeds/{id}/sync` ·
POST `/feeds/{id}/discover` · GET `/feeds/{id}/runs` · GET/PUT `/settings` ·
GET `/stats`.

Permissions: `tip:read` (explore, lookup, graph, export, feeds health),
`tip:write` (indicators, objects, relationships, manual sightings, import),
`tip:delete`, `tip:admin` (feeds - they hold credentials - and settings).
Every write is audited; credentials never appear in responses or audit
records. The tag is in `security.scope.REFUSED_TAGS`: team-restricted
principals are refused (the data is estate-wide).

## Console

`tip.js`: indicator explorer (KPIs, filters, add, STIX import with a dry-run
preview, export by TLP, bulk lookup), indicator page (sources, relationships,
sightings, edit, revoke, record a sighting), threat objects and object page
(relationships, report contents), the object graph (SVG, two steps), sightings,
feeds (health, runs, sync now, TAXII discovery, add/edit with write-only
credentials) and Settings -> Threat intelligence (thresholds, decay,
lifetimes).
