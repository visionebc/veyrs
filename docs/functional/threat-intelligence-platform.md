---
title: Threat intelligence platform
purpose: Describe the TIP module - the STIX 2.1-aligned indicator and object store, feeds (STIX, TAXII 2.1, MISP, CSV, plain lists), sightings, the events indicator matcher, the VQL indicators lookup, sharing by TLP and the active-exploitation priority factor.
scope: The optional module `tip` (feature package backend/veyrs/features/tip, API tag "Threat intelligence platform" under /tip, two jobs, console tip.js). The threat NEWS feed (/intel, threat_sources / threat_articles) stays in the core and is described in knowledge-search.md.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/features/tip/__init__.py, backend/veyrs/features/tip/models.py, backend/veyrs/features/tip/settings.py, backend/veyrs/features/tip/normalize.py, backend/veyrs/features/tip/service.py, backend/veyrs/features/tip/stix.py, backend/veyrs/features/tip/http.py, backend/veyrs/features/tip/taxii.py, backend/veyrs/features/tip/misp.py, backend/veyrs/features/tip/csvfeed.py, backend/veyrs/features/tip/feeds.py, backend/veyrs/features/tip/matcher.py, backend/veyrs/features/tip/hooks.py, backend/veyrs/features/tip/jobs.py, backend/veyrs/features/tip/api.py, backend/veyrs/services/secret_storage.py, backend/veyrs/services/retention.py, backend/veyrs/models/knowledge.py, frontend/console/modules/tip.js, tests/test_mod_tip_normalize.py, tests/test_mod_tip_stix.py, tests/test_mod_tip_feeds.py, tests/test_mod_tip_matching.py, tests/test_mod_tip_api.py, tests/test_mod_tip_perf.py, tests/test_mod_tip_platform.py]
related: [functional/security-events.md, functional/threat-hunting.md, functional/ueba.md, functional/threat-intelligence.md]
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

**Retention.** The `tip.lifecycle` job deletes sightings whose last occurrence
is older than `sighting_retention_days` (365) and feed runs older than 90 days.
Indicators are never deleted by a job: past `valid_until` they are marked
expired and stop matching, and they stay until a user deletes them, as do
objects and relationships. The core `veyrs prune` command has no rule for the
TIP tables.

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
  expired indicators and prunes old sightings and feed runs (see Retention
  above). A feed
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
| `taxii` | TAXII 2.1 client: discovery, API root, collections, `GET .../collections/{id}/objects/` with `limit`, `added_after` (cursor = `X-TAXII-Date-Added-Last`) and `next` paging (at most `max_pages`, 50, per run; the cursor resumes the rest); basic or bearer auth. `POST /tip/feeds/{id}/discover` lists the readable collections. |
| `misp` | `POST events/restSearch` (or `attributes/restSearch`), JSON, the automation key in `Authorization`; events become reports, `to_ids` attributes become indicators (composite types split), `tlp:` tags set TLP, MITRE ATT&CK galaxy tags set techniques; cursor = newest `timestamp` + 1. |
| `csv` | Column mapping by index or header name (`header_in_comment` for abuse.ch-style dumps), `type_map`, labels column, comment prefixes. |
| `plain` | One value per line, `ip:port` stripped. |
| `stix` | A URL returning a STIX 2.1 bundle. |

Every feed has a schedule (`interval_minutes`), `max_retries` (timeouts,
connection errors, HTTP 429/5xx are retried in the run with 1, 2, 4 ... s
back-off; 401/403/redirects/other 4xx are not), back-off of the next run after
a failure (`interval * 2^(failures-1)`, at most 24 h; the in-run retry waits
are capped at 30 s), last sync / last success
/ counts / errors, and a health state (ok, failing, stale = no success for
3 intervals, never_run, disabled). Authentication is `none`, `basic`,
`token` (bearer), `misp_key` (the key as the `Authorization` value) or
`header` (one custom header). Outbound requests go through `net_guard`
(checked for every URL, also TAXII `next` pages; no redirects) and the trust
store (private CAs). A fetch never holds a database transaction open.

These feeds are the only intelligence the platform polls per tenant. The core
threat-news source registry (`threat_sources`, `/intel/sources`, see
[knowledge-search.md](knowledge-search.md)) is separate: it stores a
`poll_interval_minutes` per source that no code reads, and its articles arrive
only through `POST /intel/articles`.

## Matching events (the seam with `events`)

`hooks.py` registers `matcher.match_rows` with
`events.hooks.register_indicator_matcher`. The matcher keeps a per-tenant
in-memory index: an exact dictionary per type and, for addresses and
networks, a dictionary per (IP version, prefix length) keyed by the masked
network - an address costs one lookup per prefix length present. Every
5 seconds (per tenant) it reads the index generation and `max(updated_at)`;
a delete bumps the generation (full rebuild), anything else is applied as a
delta (rows updated since the watermark minus a 5-minute overlap).
A run of `tests/test_mod_tip_perf.py` recorded with release 0.45.0
(2026-11-29) indexed 100 000 indicators in 1.35 s and matched 10 000 events in
47 ms; the test asserts under 30 s and under 3 s.

Fields checked: `source.ip`, `destination.ip`, `host.ip` (ip/cidr);
`url.domain`, `dns.question.name`, `tls.server.name`, `source.domain`,
`destination.domain` (domain, also parent domains while
`match_parent_domains` is on); `url.full`; `file.hash.*`; `file.name`;
`tls.client.ja3`; `user_agent.original`; `user.name` when it is an address.

The `on_stored` post-store hook turns the batch's matches into **sightings**
(where = the host name, else the other side's address, else the source),
records **risk observations** (`source_kind=tip`, entity `indicator` and the
host/ip, score `rba_max_score * confidence / 100`, `rba_max_score` 60) and,
when `sighting_alerts` is on (default), the indicator's confidence is at least
`alert_min_confidence` (75) and the detection module is on, raises an
**alert** through `detection.service.raise_alert` (severity high from
confidence 90, else medium; dedupe key `tip:<indicator>:<where kind>:<where>`).

## Other seams

* `service.lookup(session, org_id, values) -> {value: [summaries]}` (active
  only; address in a CIDR, sub-domain of a domain indicator, md5 also
  matches ja3). `{}` while the module is off.
* VQL `| lookup indicators on <field>` adds `indicator.id`, `indicator.type`,
  `indicator.confidence`, `indicator.tlp`, `indicator.source`,
  `indicator.labels` (PostgreSQL: a LATERAL join filtered on the tenant and
  the active predicate; ClickHouse: resolved after the query).
* Priority factor `active_exploitation_tip` (owner `tip`, `priority_points`
  15): a finding whose CVE is an active `cve` indicator, or whose
  `vulnerability` object is the target of a `targets`, `exploits`, `uses` or
  `related-to` relationship from a campaign, threat actor, intrusion set,
  malware or tool seen within `active_campaign_days` (180). Evidence names the indicators and campaigns.

## Sharing

`POST /tip/export/stix` exports the selected ids and/or types as a STIX 2.1
bundle containing only objects whose TLP is at or below `max_tlp` (default
`green`; by default active indicators only), the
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
POST `/feeds/{id}/discover` · GET `/feeds/{id}/runs` · GET/PUT `/settings` (`PUT` body: only the known setting names, an unknown one is refused with 422) ·
GET `/stats`.

Permissions: `tip:read` (explore, lookup, graph, export, feeds health),
`tip:write` (indicators, objects, relationships, manual sightings, import),
`tip:delete`, `tip:admin` (feeds - they hold credentials - and settings).
Every write is audited; credentials never appear in responses or audit
records. The tag is in `security.scope.REFUSED_TAGS`: team-restricted
principals are refused (the data is estate-wide).

## Console

`tip.js`, under Security operations -> Threat intelligence (Indicators,
Threat objects, Sightings, Feeds): indicator explorer (KPIs, filters, add, STIX import with a dry-run
preview, export by TLP, bulk lookup), indicator page (sources, relationships,
sightings, edit, revoke, record a sighting), threat objects and object page
(relationships, report contents), the object graph (SVG, two steps), sightings,
feeds (health, runs, sync now, TAXII discovery, add/edit with write-only
credentials) and Settings -> Policies & automation -> Threat intelligence
(thresholds, decay, lifetimes).
