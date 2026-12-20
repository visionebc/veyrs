---
title: XDR (cross-domain detection and correlation)
purpose: Describe the XDR module - vendor pull connectors, signal extraction, detections, cross-domain chains, unified timelines, connector health and how alerts reach the detection module.
scope: The optional module `xdr` (feature package backend/veyrs/features/xdr, API tag "XDR" under /xdr, events post-store hook, three jobs, console module xdr.js). Depends on `events` and, once installed, `detection`.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/features/xdr/__init__.py, backend/veyrs/features/xdr/models.py, backend/veyrs/features/xdr/connectors.py, backend/veyrs/features/xdr/signals.py, backend/veyrs/features/xdr/hooks.py, backend/veyrs/features/xdr/correlate.py, backend/veyrs/features/xdr/service.py, backend/veyrs/features/xdr/api.py, backend/veyrs/features/xdr/jobs.py, frontend/console/modules/xdr.js, frontend/console/app.js, backend/veyrs/security/scope.py, tests/test_mod_xdr.py]
related: [functional/security-events.md, functional/dashboards.md]
---

# XDR

The `xdr` module (domain "Security Operations", **off by default**) joins
what the endpoint, identity, network and cloud sensors see about the same
user, host or address.

## Connectors

| Vendor | API (from the public documentation) | Credentials (secret storage) |
|---|---|---|
| Microsoft Defender XDR | OAuth2 client credentials on `login.microsoftonline.com/{tenant}`; Graph `GET /v1.0/security/alerts_v2` and `/incidents` filtered on `lastUpdateDateTime`, `@odata.nextLink` paging; evidence -> user/host/IP/process; `serviceSource` -> domain | client secret |
| CrowdStrike Falcon | `POST /oauth2/token`; `GET /alerts/queries/alerts/v2` (FQL on `updated_timestamp`) then `POST /alerts/entities/alerts/v2`; `X-RateLimit-Remaining` kept | client secret |
| Wazuh indexer | `POST /<index>/_search` (range on `timestamp`, `rule.level` >= min) with basic auth; records go through the events `wazuh` parser | password |

Records become ECS documents and enter the events pipeline
(`ingest_batch`, dataset `xdr.<vendor>`), so they are stored, enriched,
searchable in VQL and seen by the signal hook like any other event. Pushing
Wazuh alerts by syslog/HTTP into the events module remains the alternative
that needs no connector.

Health per connector: status (never, ok, error, rate_limited,
not_configured), last pull, last success, last error, consecutive errors,
records pulled (last/total), rate limit remaining, `rate_limited_until`
(from `Retry-After` / `X-RateLimit-RetryAfter`; no request is made before
it), cursor. Without credentials a connector is "not configured" and makes
no request. All HTTP goes through `net_guard.check_url`, the trust store and, since 0.58.0, the outbound proxy setting (`features/xdr/connectors.py:124-130`);
credentials are sealed with `security.secrets` (registered in
`services/secret_storage.COLUMNS`) and never returned.

## Signals

The post-store hook (`hooks.py`, active only while xdr is on) classifies
every stored row into a domain (explicit `labels.xdr_domain` from the
connector, then dataset prefix, then ECS category) and keeps the notable ones
as `xdr_signals`: vendor alerts; suspicious process creation (EDR process
events and Windows 4688: encoded/downloading PowerShell, LOLBins such as
certutil, mshta, rundll32, regsvr32, bitsadmin, WMIC process create, shadow
copy deletion, LSASS dumping, registry hive saving, NTDS copy, scheduled
tasks as SYSTEM, account creation, known tools); network/RDP logons (4624
type 3/10); privilege escalation (4672 for non-machine accounts, privileged
group membership 4728/4732/4756, account creation 4720, ATT&CK privilege
techniques); authentication failures (aggregated per user/source per batch)
and successes from external addresses; abnormal connections (threat
indicator matches, remote-access ports to external addresses, >= 1 GB
outbound); cloud control-plane anomalies (audit trail stopped/deleted, flow
logs deleted, bucket policy/ACL changed, access keys, policy attachment,
role trust changes, key disabling, directory role and consent changes);
anything with severity >= 80. The pattern list is VEYRS' own, written from
public technique descriptions.

## Detections and chains

`correlate.py` (job `xdr.correlate` every 5 min, or `POST /xdr/correlate`)
over the signals of the window (default 6 h):

* single-signal rules per entity and hour: suspicious process, privilege
  escalation, abnormal connection, cloud anomaly;
* lateral movement: one user's network/RDP logons onto >= 3 hosts in 30 min;
* suspicious authentication: >= 10 failures then a success for the same user
  or source within 15 min;
* endpoint compromise: an EDR alert >= 70, or suspicious process plus
  privilege escalation on one host within an hour;
* chains: signals joined by shared user/host/IP (union-find); a component
  covering at least `min_domains` domains (default 2; `other` does not count)
  is a chain with its ordered timeline, ATT&CK
  techniques, score (max severity + 10 per extra domain + 10 when a host
  involved has an open critical/high/KEV finding) and those **related
  vulnerabilities**.

The chain correlator is XDR's own and deliberately not detection's
sequence engine: a chain is unordered and pivots across entity types (user,
host, IP), while a sequence rule is an authored, ordered list of steps on one
entity field (`features/xdr/correlate.py:1-9`). An ordered sequence over XDR
telemetry is a detection `sequence` rule over the `xdr.*` datasets. Alerts go through
`detection.service.raise_alert` with dedupe keys `xdr-det:...` /
`xdr-chain:...` (a no-op while detection is off; detections and chains are
stored regardless) and each entity gets an RBA observation
(`source_kind="xdr"`). Thresholds are tenant settings (`/xdr/settings`:
`window_hours` 1-72, `min_domains` 2-4, `lateral_hosts` 2-50,
`lateral_minutes` 5-720, `auth_failures` 3-1000, `auth_minutes` 1-240;
`features/xdr/service.py:20-21`).

## Retention

The daily job `xdr.retention` deletes signals older than 14 days (fixed, not
a setting; `features/xdr/service.py:152-157`). Detections, chains and
connectors are not pruned, and the core `veyrs prune` rules do not cover XDR
tables. Raw events pulled by the connectors follow the events module's
retention.

## Unified timeline

`GET /xdr/timeline/{user|host|ip}/{value}?hours=&events=` (`features/xdr/api.py:148-156`; `hours` 1-336, default 24; `events=false` leaves out the raw events) merges the entity's
signals with its raw events from the event store (VQL, when the caller has
event:read), each tagged with its domain, plus the chains and detections
that involve it. Values are restricted to a safe character set before they
reach VQL. At most the newest 1,000 signals in the window are returned (`features/xdr/service.py:106-107`; before 0.90.1 the oldest 1,000 were kept).

The finding and asset pages show the same data as context: a **Host
activity** panel lists the signals for the asset's `hostname` over the last
7 days, grouped by alert, with the detections and chains that involve the
host and a link to this timeline (`hostPanel`, `frontend/console/modules/xdr.js:298-324`: timeline call with `hours=168&events=false`, top 10 alert groups by severity then hits). It is registered for the `finding-detail` and `asset-detail` panel slots (`xdr.js:337`; the asset slot was added in 0.90.1, `frontend/console/app.js:5194`) and appears only with `xdr:read` and when
the asset has a hostname. The hostname must equal the SIEM agent name.

## Console

Security operations -> **XDR** (overview, chains; a chain opens its own page),
**XDR detections** and **Entity timeline**; Settings -> Data intake -> **XDR
connectors** (connectors, health, pull now, correlation settings). All need
`xdr:read` (`frontend/console/modules/xdr.js:326-338`).

## XDR and a SIEM (for example Wazuh)

XDR is a correlator, not a sensor. It installs no agent and reads no host
log by itself: everything it knows arrives through a connector or the events
module. A SIEM such as Wazuh is the sensor: an agent on every Linux, Windows
or macOS host, a rule base maintained by its community, its own store,
dashboard and active response. The two do different jobs.

| | SIEM (Wazuh) | VEYRS XDR |
|---|---|---|
| Collects host telemetry | yes, agents | no, needs a source |
| Detection rules | thousands, community-maintained | about 30 VEYRS patterns (Signals) |
| Stores and searches raw events | yes, its indexer | through the VEYRS events module |
| Responds on the host (block an address) | yes, active response | through SOAR / Sentinel |
| Knows which CVEs the host carries | partly (its own detector) | yes: findings, KEV, EPSS, SLA |
| Owner, ticket, SLA, business impact | no | yes |
| Joins several sensors (SIEM + EDR + WAF + cloud) | limited | yes, that is what chains are for |

How to use them together:

* **The SIEM detects.** Host detection, tuning and alerting on host events
  belong in the SIEM; rebuilding its rules in VEYRS only produces a weaker copy.
* **VEYRS adds what the SIEM cannot see.** A chain scores +10 when a host it
  involves has an open critical/high/KEV finding, and lists those
  vulnerabilities: "suspicious activity on a host that still carries an
  exploited CVE" is a VEYRS answer, not a SIEM one. Chains across sensors
  (SIEM plus EDR, WAF or cloud) are the other reason to connect one.
* **Vulnerabilities stay with VEYRS.** Do not feed the SIEM's own
  vulnerability detector in as findings: VEYRS correlates installed software
  against CVEs itself (`services/versions.py`), and two engines on the same
  host produce duplicate, disagreeing findings.
* **The SIEM is a separate product with its own releases.** VEYRS reads it
  over its documented API and does not ship or modify its code; a change of
  its alert layout is caught by the `wazuh` parser tests, not by VEYRS'
  release cadence.
* **XDR is the context view.** With one SIEM as the only source, every
  signal is in one domain, so chains (two domains or more) cannot form;
  the value is the Host activity panel next to the host's findings. Chains
  start to matter when a second kind of source (identity, network, cloud)
  is connected.
* **Tune false positives in the SIEM, not in VEYRS.** A rule silenced at
  the source stops both the SIEM alert and the VEYRS signal. Example:
  rootcheck inside LXC containers reports the runtime files under
  `/dev/.lxc` as hidden files on every scan; a level-0 child of Wazuh rule
  510 matching `^File '/dev/.lxc` removes them.

Connecting Wazuh: create a read-only indexer user limited to
`wazuh-alerts-*` (`read` plus `cluster_monitor`), import the CA that signs
the indexer certificate into Administration > Trust store (the certificate
must name the address VEYRS uses), then add an XDR connector of kind
`wazuh`. `min_level` sets the volume: every alert the connector pulls
becomes a signal, so a level that admits web-server 4xx/5xx alerts floods
the signal table. Level 7 keeps rootcheck, file-integrity and port changes
plus everything more serious.

Known limits:

* Every record a connector pulls (dataset `xdr.<vendor>`) is kept as a
  vendor alert (`edr_alert`) whatever it contains, so a Wazuh authentication
  failure pulled this way never reaches the suspicious-authentication
  detection. Pushing the same alerts into the events module (dataset
  `wazuh.alerts`, event kind `alert`) keeps those of severity 40 or more as
  vendor alerts and classifies the rest by content
  (`features/xdr/signals.py:183-189`).
* Connector health `ok` means the request succeeded, not that new alerts
  exist: a SIEM that stops indexing still pulls "successfully" with zero
  records. Watch `last_pull_count` and `pulled_total`.

## API (prefix /xdr, tag "XDR")

GET /overview · GET /chains · GET /chains/{id} · POST /chains/{id}/status ·
GET /detections · GET /detections/{id} · GET /signals ·
GET /timeline/{type}/{value} · POST /correlate · GET|PUT /settings ·
GET|POST /connectors · PATCH|DELETE /connectors/{id} ·
POST /connectors/{id}/pull. Permissions xdr:read / write / admin / delete;
writes audited (`xdr.*`); team-scoped principals refused (`XDR` is in
`REFUSED_TAGS`, `security/scope.py:128`).

## Status

Implemented and tested with fake vendor HTTP servers (tests/test_mod_xdr.py).
On 2026-12-19 the Wazuh connector was verified live on a reference
installation (certificate verified against an imported CA, alerts pulled and
kept as signals); Defender and CrowdStrike had no credentials there, so their
live pulls were not exercised.
