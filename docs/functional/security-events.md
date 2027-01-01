---
title: Security events
purpose: Describe the security-event platform the SOC modules build on - the normalized event model, ingestion, parsers, enrichment, the VQL query language, risk-based alerting and source health.
scope: The optional module `events` (feature package backend/veyrs/features/events, API tag "Security events" under /events, the two ingestion units and four jobs). Detection rules, cases, UEBA and the TIP are separate modules that build on this one.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/features/events/__init__.py, backend/veyrs/features/events/config.py, backend/veyrs/features/events/fields.py, backend/veyrs/features/events/models.py, backend/veyrs/features/events/schema.py, backend/veyrs/features/events/normalize.py, backend/veyrs/features/events/pipeline.py, backend/veyrs/features/events/buffer.py, backend/veyrs/features/events/worker.py, backend/veyrs/features/events/syslog_receiver.py, backend/veyrs/features/events/enrich.py, backend/veyrs/features/events/maintenance.py, backend/veyrs/features/events/hooks.py, backend/veyrs/features/events/service.py, backend/veyrs/features/events/health.py, backend/veyrs/features/events/partitions.py, backend/veyrs/features/events/jobs.py, backend/veyrs/features/events/store/postgres.py, backend/veyrs/features/events/store/clickhouse.py, backend/veyrs/features/events/parsers/__init__.py, backend/veyrs/features/events/vql/parser.py, backend/veyrs/features/events/vql/compiler.py, backend/veyrs/features/events/vql/executor.py, backend/veyrs/features/events/rba.py, backend/veyrs/features/events/api.py, backend/veyrs/services/retention.py, backend/veyrs/security/permissions.py, frontend/console/modules/events.js, infrastructure/systemd/veyrs-ingest-syslog.service, infrastructure/systemd/veyrs-ingest-worker.service, tests/test_mod_events_storage.py, tests/test_mod_events_vql.py, tests/test_mod_events_ingest.py, tests/test_mod_events_rba.py, tests/test_mod_events_config.py, tests/test_mod_events_parsers.py, tests/test_mod_events_perf.py]
related: [functional/README.md, functional/threat-hunting.md, functional/ueba.md, functional/threat-intelligence-platform.md, DATABASE_SCHEMA.md]
---

# Security events

The `events` module (name "Security events", domain "Security Operations",
**off by default**) stores normalized security events per tenant, ingests them
over HTTP and syslog, parses the common security log formats, enriches them,
answers queries in the VQL pipe language, rolls risk up per entity (risk-based
alerting) and watches the health of every source. Detection, cases, UEBA,
hunting, XDR and Sentinel build on its public Python API (end of this page).

Switched off, the API answers 404 `module_disabled`, the four jobs do not run,
the two units are stopped by the reconciler (and refuse to start through their
`ExecCondition=`), and the console never loads `events.js`. Stored events stay.

```text
 POST /events/ingest ----+                         +--> post_store hooks (detection, TIP, UEBA)
                         +--> Redis stream ------>  |
 veyrs-ingest-syslog ----+    veyrs:ev:<org>        |
 (UDP/TCP 5514)                  |                  |
                                 v                  |
                    veyrs-ingest-worker: parse -> normalize -> dedupe -> enrich -> EventStore
                                                                                   |
 POST /events/search (VQL) ------------------------------------------------------> +
                         security_events (PostgreSQL, day partitions)  or  ClickHouse
```

## 1. Normalized event model

ECS-aligned subset (names follow the Elastic Common Schema where ECS has the
concept; VEYRS does not claim ECS conformance). The source of truth is
`features/events/fields.py`; `GET /events/fields` returns it. Typed, indexed
("hot") fields are columns of `security_events`; everything else a parser
emits is kept in the `doc` JSONB under its dotted name, and vendor fields under
their namespace (`fortinet.fortiweb.*`, `suricata.*`, `zeek.*`, `wazuh.*`,
`winlog.*`, `cef.*`, `json.*`, `webhook.*`).

| Field (VQL name) | Column | Type | Meaning |
|---|---|---|---|
| `ts` (aliases `_time`, `@timestamp`) | ts | date | When the event happened (UTC). Partition key. |
| `ingested_at` | ingested_at | date | When VEYRS stored it. |
| `id` | id | uuid | Event id. `(id, ts)` is the primary key. |
| `source_id` | source_id | uuid | The event source it arrived through. |
| `event.kind` / `event.category` / `event.type` / `event.action` / `event.outcome` | event_kind ... event_outcome | keyword | ECS categorisation; outcome is success/failure/unknown. |
| `event.severity` (alias `severity`) | severity | long 0-100 | VEYRS severity (0 informational .. 100 critical). |
| `event.dataset` (alias `dataset`) | dataset | keyword | e.g. `fortiweb.attack`, `suricata.alert`, `windows.security`, `unparsed`. |
| `event.count` | event_count | long | Identical events this row stands for (dedupe). |
| `source.ip` / `source.port` / `source.geo.country_iso_code` | src_ip / src_port / src_geo_country | ip / long / keyword | Source. |
| `destination.ip` / `destination.port` | dst_ip / dst_port | ip / long | Destination. |
| `host.name` / `host.ip` | host_name / host_ip | keyword / ip | The host the event is about. |
| `asset.id` | asset_id | uuid | Asset resolved at ingestion. |
| `user.name` / `user.domain` | user_name / user_domain | keyword | User. |
| `process.name` / `process.command_line` / `process.pid` | process_* | keyword / text / long | Process. |
| `process.parent.name` / `process.parent.pid` | parent_process_* | keyword / long | Parent process. |
| `file.path` / `file.hash.sha256` | file_path / file_sha256 | keyword | File. |
| `url.full` / `url.domain` / `url.path` | url_* | keyword | URL. |
| `http.request.method` / `http.response.status_code` / `user_agent.original` | http_method / http_status_code / user_agent | keyword / long / keyword | HTTP. |
| `network.protocol` / `network.bytes` / `network.packets` / `network.direction` | network_* | keyword / long / long / keyword | Network. |
| `rule.id` / `rule.name` | rule_id / rule_name | keyword | Rule or signature that produced the event. |
| `threat.technique.id` | threat_technique_ids | keywords | MITRE ATT&CK technique ids. |
| `observer.vendor` / `observer.product` / `observer.name` / `observer.serial_number` | observer_* | keyword | The device that logged it. |
| `message` | message | text | Free text; bare search terms match here. |
| `labels` | labels | object | Free key/value labels. |
| `veyrs.in_maintenance` / `veyrs.trusted_source` | in_maintenance / trusted_source | bool | Enrichment flags. |
| `fingerprint` | fingerprint | keyword | SHA-256 of source + record (dedupe key). |
| (whole document) | doc | JSONB | The full normalized document. |
| (record as received) | raw | text | Truncated (`VEYRS_EVENTS_RAW_MAX_BYTES`, 8 KiB) and secrets masked. |

Common document-only fields (no column, still queryable): `event.code`,
`event.provider`, `event.reason`, `event.start`, `event.end`, `event.duration`,
`source.domain`, `source.bytes`, `destination.domain`, `destination.bytes`,
`network.transport`, `network.application`, `dns.question.name`,
`dns.question.type`, `dns.response_code`, `dns.answers`, `tls.server.name`,
`tls.version`, `tls.client.ja3`, `user.target.name`, `group.name`,
`service.name`, `winlog.logon.type`, `winlog.event_id`, `file.name`,
`process.executable`, `agent.name`, `rule.category`, `syslog.*`.

**Typing.** The normalizer is the only place that decides types: a value that
does not fit its column (an IP that is not an address, a port above 65535) is
kept, unchanged, as `veyrs.invalid.<field>_invalid` in the document.
**Secrets.** `raw` and every document string pass through a masker
(`password=`, `token:`, bearer/basic credentials, URL user-info, AWS access
keys, private-key blocks); document keys that name a credential are replaced
by `[masked]`. **Clock skew.** A timestamp more than
`VEYRS_EVENTS_MAX_FUTURE_SKEW_SECONDS` (1 day) in the future is clamped to the
receive time and kept as `event.original_ts`; one older than the tenant's
retention is dropped (counted as `dropped`).

## 2. Storage

`EventStore` (`features/events/store/`) has two backends, chosen by
`VEYRS_EVENT_STORE`:

* **`postgres` (default).** `security_events` is `PARTITION BY RANGE (ts)`, one
  partition per UTC day (`security_events_pYYYYMMDD`). It is not an ORM model
  on `Base.metadata` (`create_all` would create an un-partitioned heap); the
  module's schema steps create it, and a guard step refuses to run on a stray
  un-partitioned table. Indexes (partitioned, inherited by every partition):
  BRIN on `ts`; btree `(organization_id, ts)`, `(organization_id, src_ip, ts)`,
  `(organization_id, dst_ip, ts)`, `(organization_id, host_name, ts)`,
  `(organization_id, user_name, ts)`, `(organization_id, dataset, ts)`.
  **RLS**: the parent carries the same FORCEd `veyrs_tenant_isolation` policy as
  every tenant table (`cli.STRICT_POLICY`), and `veyrs_security_events_partition(date)`
  enables + forces RLS and creates the same policy on each partition it creates
  (a partition queried by name is otherwise unprotected); `init-db` re-applies
  it to all existing partitions. Inserts are one `INSERT ... SELECT FROM
  unnest(...)` per batch (`COPY FROM` is refused by PostgreSQL on RLS tables).
  Partitions are created 7 days ahead by the job and on demand for older
  events; whole partitions past `VEYRS_EVENTS_RETENTION_DAYS` are dropped.
* **`clickhouse`.** The same columns in a MergeTree table over the HTTP
  interface (httpx through the trust store and `net_guard`), DDL in
  `schema.CLICKHOUSE_DDL` (`PARTITION BY toYYYYMMDD(ts) ORDER BY
  (organization_id, ts)`, TTL at the retention). ClickHouse has no RLS: the VQL
  compiler injects `organization_id = {__org:UUID}` into every statement and
  the store fills `__org` from the authenticated tenant, refusing a
  caller-supplied one. Settings: `VEYRS_CLICKHOUSE_URL`, `_DATABASE`, `_USER`,
  `_PASSWORD_FILE` (a 0600 file, never the value), `_TIMEOUT`, `_VERIFY_TLS`.
  Cross-batch duplicate counts are not applied there (an UPDATE is an
  asynchronous mutation); in-batch counts and source statistics are.

**Retention.** Per tenant `retention_days` (settings API) up to the
installation cap `VEYRS_EVENTS_RETENTION_DAYS` (default 30). Shorter tenant
retention is enforced by deleting that tenant's rows (job `events.retention`);
the cap by dropping partitions (job `events.partitions`; on ClickHouse the
table TTL does it and the job only reports that). The same `events.retention`
job deletes per-minute source statistics older than 7 days and risk
observations older than the installation cap. These two jobs are the only
expiry for the module's data: the core `veyrs prune` command has no rule for
`security_events`, `event_source_stats` or `risk_observations` (its rules are
in `services/retention.py`).

**Capacity.** A run of `tests/test_mod_events_perf.py` recorded with release
0.45.0 (2026-11-29) stored about 3,700 mixed events/s with one worker (50,000
CEF, FortiGate, JSON and syslog events in 13.5 s; a stats query over them
answered in about 30 ms), so the PostgreSQL backend handles a few million
events per day. The test itself asserts only at least 1,000 events/s and
queries under 5 s. Disk is the limit before CPU: budget about 1-2 KB per event
(doc JSONB + raw + indexes). Beyond that, or for months of retention at volume,
use ClickHouse.

## 3. Ingestion

**HTTP.** `POST /events/ingest?format=json|ndjson|cef|syslog&source=<id or slug>`
with `event:write` (the built-in `service-account` role has it; API keys with
that scope work). Bodies: a JSON array (or one object), NDJSON, CEF lines or
raw syslog lines; `Content-Encoding: gzip|deflate` accepted. Limits:
`VEYRS_EVENTS_INGEST_MAX_BYTES` (10 MiB, decompressed size too) -> 413;
`VEYRS_EVENTS_INGEST_MAX_RECORDS` (20,000) -> 413. Answers **202**
`{accepted, entries, format, source_id}`. **429** with `Retry-After` when the
tenant's stream is full; **503** when Redis is unreachable. Ingestion is
audited once per principal, source and hour (`events.ingest`).

**Syslog.** `python -m veyrs ingest-syslog` (unit `veyrs-ingest-syslog.service`)
listens on `VEYRS_SYSLOG_BIND`:`VEYRS_SYSLOG_PORT` (0.0.0.0:5514) UDP and TCP;
TCP framing per RFC 6587 (octet counting, or newline/NUL). The sender address
is mapped to a tenant and source through the enabled sources' `sender_ips`
(reloaded every 30 s, longest prefix within one tenant). A sender no source
claims, or one claimed by two tenants, is **dropped and counted**
(`veyrs:ev:unknown`, visible to platform administrators in
`GET /events/sources/health`) - never assigned by guess; the API refuses a
sender range that overlaps another tenant's in the first place. The count is
per datagram or TCP connection, not per line: an unknown sender's data is not
read, and an unknown TCP peer is disconnected at once (a sender added to a
source later has to reconnect, which syslog clients do by themselves). One
address may hold a quarter of `VEYRS_SYSLOG_TCP_MAX_CONNECTIONS` (512), and a
TCP connection that completes no message for an hour is closed.

**Buffer and worker.** Both receivers append to the Redis stream
`veyrs:ev:<org>` (entries of up to `VEYRS_EVENTS_ENTRY_RECORDS` records). The
stream is bounded at `VEYRS_EVENTS_STREAM_MAXLEN` entries (20,000) and at
`VEYRS_EVENTS_STREAM_MAX_BYTES` of Redis memory (256 MiB), per tenant: writers
refuse rather than trim (trimming would discard the oldest unprocessed events).
`python -m veyrs ingest-worker` (unit `veyrs-ingest-worker.service`) reads with
the consumer group `ingest` (several workers share the load), then parse ->
normalize -> drop events older than the tenant's retention -> dedupe -> enrich
-> store -> post-store hooks, and acknowledges +
deletes an entry only after its batch is committed. NUL characters and lone
surrogates, which PostgreSQL refuses, are removed from every field first. When a
batch fails, its entries are tried one by one, so one bad entry does not hold back
the others. In the Docker stack Redis writes nothing to disk, so a restart of the
`redis` container (an update of its image, a host reboot) loses the events received
and not stored yet: before a planned one, stop the senders and wait until `backlog`
in `GET /events/sources/health` is 0 in every organization. A dead worker's entries are
reclaimed after `VEYRS_EVENTS_WORKER_RECLAIM_MS`; an entry delivered more than
five times goes to `veyrs:ev:dead:<org>`; `dead_letters` in
`GET /events/sources/health` counts them. Nothing replays them.

**Dedupe.** Fingerprint = SHA-256(source id + record as received). Within a
batch identical records collapse into one row (`event.count`); across batches
a fingerprint seen within the tenant's `dedupe_window_seconds` (default 300)
is not stored again and its copies are added to the stored row's count. 0
disables dedupe.

## 4. Parsers

Pure functions (`features/events/parsers/`, contract in `parsers/base.py`),
each written from the vendor's published format and tested with fixtures.
A source's `kind` selects one; `auto` detects per record. Syslog-wrapped
payloads (CEF, Forti key=value, JSON behind an RFC 3164/5424 header) are
unwrapped. A record no parser understands is stored with dataset `unparsed`
and counted as a parse error for the source.

| Kind | Format | Datasets |
|---|---|---|
| `cef` | ArcSight CEF (header escapes, extension key=value, cs/cn labels) | `cef.<vendor>.<product>` |
| `syslog` | RFC 5424 (structured data) and RFC 3164 | `syslog` |
| `json` | Generic JSON with a per-source field map (JSONPath-lite: `$.a.b`, `a["x.y"]`, `a[0]`, `a[-1]`); canonical/ECS keys pass through | the source's dataset or `json` |
| `fortiweb` | FortiWeb attack / traffic / event (key=value) | `fortiweb.attack`, `fortiweb.traffic`, `fortiweb.event` |
| `fortigate` | FortiGate traffic / utm / event | `fortigate.traffic`, `fortigate.utm`, `fortigate.event` |
| `fortiadc` | FortiADC event / traffic / attack | `fortiadc.event`, `fortiadc.traffic`, `fortiadc.attack` |
| `satom` | Attacks forwarded by a connected SATOM: the appliance fields as JSON, with the product, the device and SATOM's incident number (0.124.0) | `fortiweb.attack`, `fortiadc.attack` |
| `dns` | DNS servers, recognised line by line: BIND (`queries`, `responses`, `rpz`), Unbound (`log-queries`, `log-replies`, `log-local-actions`), dnsmasq / Pi-hole (also `log-queries=extra`), Windows DNS debug log, AdGuard Home `querylog.json` (0.130.0) | `bind.query`, `unbound.query`, `dnsmasq.query`, `windows.dns`, `adguard.query` |
| `suricata` | Suricata EVE JSON (alert, http, dns, tls, flow, others) | `suricata.<event_type>` |
| `zeek` | Zeek JSON (conn, http, dns, ssl, notice, generic) | `zeek.<log>` |
| `wazuh` | Wazuh alerts JSON | `wazuh.alerts` |
| `windows` | Windows Event Log JSON (Winlogbeat and NXLog), mapped: 4624, 4625, 4672, 4688, 4720, 4728, 7045 | `windows.security`, `windows.system`, `windows.<channel>` |
| `webhook` | Generic webhook JSON (alerting tools), field map first, then heuristics | the source's dataset or `webhook` |

`POST /events/sources/test-parse` parses pasted sample lines with a kind or a
source's configuration and returns the normalized documents, storing nothing.

## 5. Enrichment

At ingestion, once per batch: **asset** - host.ip / host.name, then
destination.ip, then source.ip against the asset inventory (address in
`ip_addresses`, or hostname/FQDN/name); **maintenance** - the event time
inside an active maintenance window whose scope (assets, host names, CIDRs;
empty = the whole tenant) matches; **trusted source** - source.ip inside one
of the tenant's trusted networks (CIDR + reason, `/events/trusted-networks`).
**GeoIP** is not looked up: reading a MaxMind database needs a library VEYRS
does not ship; `source.geo.country_iso_code` is kept when the source itself
states a country code. **Indicator matching** is a hook (`hooks.register_indicator_matcher`)
the TIP module fills; matches land in `threat.indicator.matched`.

**Maintenance windows** are owned here (no such concept existed in tickets,
changes, workflow or SLA) and are the shared platform concept:
`one_off` (`starts_at` .. `ends_at`) or `weekly` (`weekdays` 0 = Monday,
`start_time` HH:MM in `timezone`, `duration_minutes` up to 7 days, optionally
bounded by `starts_at`/`ends_at`; may run past midnight). API
`/events/maintenance-windows`; Python `maintenance.in_maintenance(...)`.

## 6. VQL - the query language

A pipe language **inspired by, but not compatible with**, SPL, KQL or ES|QL.
`POST /events/search {query, earliest, latest, limit}` returns
`{kind: events|table|timechart, columns, rows, timechart?, stats, plan}`;
errors are 422 `{error, message, position}` (character offset).

```
query    := [search] { "|" command }
search   := terms joined by AND (implicit), OR, NOT and parentheses
term     := field=value | field!=value | field<value | <= | > | >=
          | field in (v1, v2, ...) | cidrmatch("cidr", field)
          | word | "quoted phrase" | *          (free text matches message)
          | earliest=<time> | latest=<time>   (top level only)
```

* Values: bare words or quoted strings; `*` is a wildcard (`user.name=adm*`,
  case-insensitive). Exact equality is case-sensitive. An address field takes
  an address, a CIDR (`source.ip=192.0.2.0/24`) or a wildcard; numeric fields
  take numbers; `ts` takes a time.
* Fields: the catalogue names, the aliases (`src`, `dst`, `user`, `host`,
  `dataset`, `severity`, `action`, `outcome`, `_time`), `labels.<key>`, and any
  document path (`suricata.alert.signature`, or explicitly
  `doc.suricata.alert.signature`). Paths compare as text; `<`/`>` against a
  number compare numerically.
* Time: `now`, `-15m`, `-24h`, `-7d`, `-2w`, `-1mon`, snapping `-1d@d` / `@h`,
  ISO-8601 or epoch. Default `-24h` .. `now`; the query's `earliest=`/`latest=`
  win over the API parameters.

| Command | Example |
|---|---|
| `search <terms>` | `... \| search user.name=root` |
| `where <expr>` | `... \| where event.severity >= 70 AND isnotnull(url.path)` |
| `fields [+\|-] f, ...` | `... \| fields user.name, source.ip` / `\| fields - message` |
| `rename a as b, ...` | `... \| rename source.ip as attacker` |
| `eval x = <expr>, ...` | `... \| eval kb = round(network.bytes / 1024, 1)` |
| `stats <agg> [as n], ... [by f, ...]` | `... \| stats count() as n, dc(user.name) by host.name` |
| `timechart [span=5m] [limit=10] <agg> [by f]` | `... \| timechart span=1h count() by event.dataset` |
| `sort [-]f, ...` | `... \| sort -n, host.name` |
| `head [N]` / `tail [N]` | `... \| head 20` |
| `dedup f, ...` | `... \| dedup user.name` |
| `top [N] f, ...` / `rare [N] f, ...` | `... \| top 5 destination.port` |
| `join [type=inner\|left] [ <subsearch> ] on f` | `... \| join type=left [ event.dataset=windows.security \| stats count() as logons by user.name ] on user.name` |
| `lookup assets\|indicators on <field>` | `... \| lookup assets on destination.ip` |
| `bin <field> span=<x> [as g]` | `... \| bin ts span=10m \| stats count() by ts` |

Aggregations: `count()`, `count(f)`, `dc(f)`, `sum(f)`, `avg(f)`, `min(f)`,
`max(f)`, `p50(f)`/`median`, `p90`, `p95`, `p99`, `values(f)` (up to 100).
Expressions (`where`, `eval`): `AND OR NOT`, `= != < <= > >=`, `IN (...)`,
`+ - * /` (with spaces around them), literals (`"text"`, numbers,
`true/false/null`), and the functions `lower`, `upper`, `len`, `coalesce`,
`if(cond, a, b)`, `case(c1, v1, ..., [default])`, `round(x[, n])`, `floor`,
`abs`, `now()`, `strftime(ts, "%Y-%m-%d %H:%M")`, `cidrmatch("cidr", f)`,
`isnull`, `isnotnull`, `like(f, "a%")`, `tonumber`, `tostring`,
`substr(f, start[, len])`.

Examples:

```
event.dataset=fortiweb.attack severity>=70 | stats count() as hits by source.ip | sort -hits | head 10
event.dataset=windows.security event.code=4625 earliest=-1h | stats count() as failures, dc(user.name) as users by source.ip | where failures > 20
"sql injection" OR suricata.alert.category="Web Application Attack" | timechart span=15m count() by event.dataset
event.dataset=zeek.conn NOT cidrmatch("192.0.2.0/24", destination.ip) | stats sum(network.bytes) as bytes by source.ip | sort -bytes | head 5
* | lookup assets on host.name | where asset.criticality = "critical" | top 10 event.action
```

**Compilation and limits.** Lexer -> parser -> AST -> compiler per backend
(`vql/dialects.py`). Values only ever reach SQL as parameters; identifiers are
catalogue columns, validated document paths (bound as `doc #>> <param>`) or
names the query created; the tenant predicate and time bounds are added by the
compiler from the executor's arguments. Per tenant: `query_max_days` (31;
`query_max_days_admin` 400 for `event:admin`) applies to the whole range and
every subsearch; `query_max_rows` (10,000, capped by `VEYRS_VQL_HARD_MAX_ROWS`)
with `stats.truncated`; `query_timeout_seconds` (30) as `statement_timeout`;
subsearches return at most `VEYRS_VQL_SUBSEARCH_MAX_ROWS` (10,000) rows.
`lookup indicators` fails cleanly until the TIP module registers it; on
ClickHouse, a lookup must be the last command (resolved in Python).

## 7. Risk-based alerting

Detection sources attribute risk to an entity (`user`, `host`, `ip`, `asset`,
`application`, `service`, `indicator`, `technique`) as **risk observations**
(score 0-1000, reason, source kind + id - `rule`, `detection`, `ueba`,
`sentinel`, `tip`, `hunt`, `xdr`, `analyst`, `external`, `events` - technique
ids and evidence event refs `{id, ts}`). The **entity risk** is the sum of the
contributions `score * 0.5 ** (age_hours / rba_half_life_hours)` (default
half-life 24 h; observations older than 10 half-lives stop counting); **each
contributing source counts once per `rba_window_hours` window** (default 24 h,
highest score in the window), so the stored contribution list explains the
score line by line. Crossing the tenant's threshold for the entity type
(`rba_thresholds`, default 100; ip 80; indicator 60) calls every `on_threshold`
callback once; dropping below re-arms it. The `events.rba_decay` job
recomputes every live entity every 15 minutes. Entity values are canonicalised
(IPs compressed, techniques upper-case, everything else lower-case).

API: `GET /events/risk/entities` (ranking), `GET /events/risk/entities/{type}/{value}`
(contributions + observations), `GET /events/risk/observations`,
`POST /events/risk/observations` (`event:write`).

## 8. Source health

Per source: `last_event_at`, totals (events, parse errors, dropped,
duplicates), and per-minute statistics (`event_source_stats`, kept 7 days) from
which `events_per_min` (last 15 min) and `parse_error_rate` (last hour) are
computed. The `events.source_health` job (every 5 min) folds the receiver's
drop counters in and sets the status: `never`, `silent` (nothing for
`expected_interval_minutes` or the tenant's `silent_after_minutes`, 60;
`silent_since` recorded and logged), `degraded` (>20 % parse errors or drops
in the last hour), `healthy`, `disabled`.

## 9. API, permissions, jobs, units

All routes under `/events`, tag "Security events". `event:read`: search,
fields, event detail, sources, source kinds and health, trusted networks, maintenance windows,
settings, risk reads, test-parse. `event:write`: ingest, add a risk
observation. `event:admin`: create/change/delete sources, trusted networks,
maintenance windows, settings. Every write is audited (`events.*`).

| Job | Interval | Does |
|---|---|---|
| `events.partitions` | 1 h | create partitions for the next `VEYRS_EVENTS_PARTITIONS_AHEAD` (7) days, drop expired ones |
| `events.retention` | 1 h | delete rows of tenants with a shorter retention; prune statistics and old observations |
| `events.rba_decay` | 15 min | recompute entity risk, fire threshold callbacks |
| `events.source_health` | 5 min | fold drop counters, flag silent/degraded sources |

Units (`infrastructure/systemd/`, hardened like `veyrs-api.service`, `User=veyrs`,
`ExecCondition=... veyrs modules is-enabled events`): `veyrs-ingest-syslog.service`,
`veyrs-ingest-worker.service`. Resource impact when on: the receiver ~60 MB,
the worker ~80 MB and one PostgreSQL connection, Redis stream memory bounded per
tenant by `VEYRS_EVENTS_STREAM_MAX_BYTES`; storage as in section 2.

Installation settings (environment): `VEYRS_EVENT_STORE`,
`VEYRS_CLICKHOUSE_*`, `VEYRS_EVENTS_RETENTION_DAYS`,
`VEYRS_EVENTS_PARTITIONS_AHEAD`, `VEYRS_EVENTS_MAX_FUTURE_SKEW_SECONDS`,
`VEYRS_EVENTS_RAW_MAX_BYTES`, `VEYRS_EVENTS_INGEST_MAX_BYTES`,
`VEYRS_EVENTS_INGEST_MAX_RECORDS`, `VEYRS_EVENTS_STREAM_MAXLEN`,
`VEYRS_EVENTS_STREAM_MAX_BYTES`,
`VEYRS_EVENTS_ENTRY_RECORDS`, `VEYRS_EVENTS_RETRY_AFTER_SECONDS`,
`VEYRS_EVENTS_WORKER_BATCH`, `VEYRS_EVENTS_WORKER_BLOCK_MS`,
`VEYRS_EVENTS_WORKER_RECLAIM_MS`, `VEYRS_SYSLOG_PORT`, `VEYRS_SYSLOG_BIND`,
`VEYRS_SYSLOG_MAX_MESSAGE_BYTES`, `VEYRS_SYSLOG_TCP_MAX_CONNECTIONS`,
`VEYRS_SYSLOG_REFRESH_SECONDS`, `VEYRS_VQL_SUBSEARCH_MAX_ROWS`,
`VEYRS_VQL_HARD_MAX_ROWS` (all in `features/events/config.py`). Per-tenant
settings (`GET/PUT /events/settings`): `retention_days`,
`dedupe_window_seconds`, `rba_half_life_hours`, `rba_window_hours`,
`rba_thresholds`, `query_max_days`, `query_max_days_admin`, `query_max_rows`,
`query_timeout_seconds`, `silent_after_minutes`.

## 10. Console

`events.js`, loaded only while the module is on. Under Security operations:
**Event search** (`#/events`: VQL editor with time ranges from 15 minutes to
30 days or a custom range, field catalogue, results as a table or chart, event
detail with the normalized document and the raw record), **Sources health**
(`#/event-sources`) and **Entity risk** (`#/entity-risk`). Under Settings ->
Data intake -> **Security events** (`#/events-config`): the tabs Trusted
networks, Retention and limits, and Maintenance windows. Every page needs
`event:read`. The console shows the add, edit and delete buttons (and the Save button of
Retention and limits) only to holders of `event:admin` (`canAdmin()` in
`events.js`), the permission the API checks for those changes; a principal
with `event:read` or `event:write` alone sees the pages read-only.

## 11. Public Python API (for other modules)

```python
from veyrs.features.events import hooks, rba, maintenance, vql, service
from veyrs.features.events.store import get_store        # EventStore

@hooks.post_store                      # fn(batch: hooks.StoredBatch) after each committed batch
@hooks.enricher                        # fn(ctx: hooks.EnrichContext, rows) before storage
hooks.register_indicator_matcher(fn)   # fn(ctx, rows) -> [hooks.IndicatorMatch]
hooks.register_lookup("indicators", provider)   # VQL `lookup indicators on <field>`

rba.add_observation(session, org_id, entity_type=..., entity_value=..., score=..., reason=...,
                    source_kind=..., source_id=..., technique_ids=(), evidence=(), ts=None)
@rba.on_threshold                      # fn(session, org_id, entity_risk, previous_score)

vql.run(session, org_id, "query", earliest="-24h", latest="now", limit=None, is_admin=False)
maintenance.in_maintenance(session, org_id, at=ts, asset_id=None, host=None, ip=None)
service.is_trusted(session, org_id, ip); service.get_settings(session, org_id)
```

The caller commits. Every function takes the tenant explicitly and binds it.

## Status

Implemented and covered by `tests/test_mod_events_*.py` (storage and RLS on
partitions, ClickHouse against a fake HTTP server, VQL parser/compiler/end-to-end,
ingestion, syslog receiver, RBA, configuration, parsers, performance).
