---
title: XDR (cross-domain detection and correlation)
purpose: Describe the XDR module - vendor pull connectors, signal extraction, detections, cross-domain chains, unified timelines, connector health and how alerts reach the detection module.
scope: The optional module `xdr` (feature package backend/veyrs/features/xdr, API tag "XDR" under /xdr, events post-store hook, three jobs, console module xdr.js). Depends on `events` and, once installed, `detection`.
version: 0.45.0
verified: 2026-11-29
status: Implemented
sources: [backend/veyrs/features/xdr/__init__.py, backend/veyrs/features/xdr/models.py, backend/veyrs/features/xdr/connectors.py, backend/veyrs/features/xdr/signals.py, backend/veyrs/features/xdr/hooks.py, backend/veyrs/features/xdr/correlate.py, backend/veyrs/features/xdr/service.py, backend/veyrs/features/xdr/api.py, frontend/console/modules/xdr.js, tests/test_mod_xdr.py]
related: [ADRs/0020-grc-dashboards-xdr.md, functional/security-events.md, functional/dashboards.md]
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
no request. All HTTP goes through `net_guard.check_url` and the trust store;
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
  covering >= 2 domains is a chain with its ordered timeline, ATT&CK
  techniques, score (max severity + 10 per extra domain + 10 when a host
  involved has an open critical/high/KEV finding) and those **related
  vulnerabilities**.

The chain correlator is XDR's own and deliberately not detection's
sequence engine: a chain is unordered and pivots across entity types (user,
host, IP), while a sequence rule is an authored, ordered list of steps on one
entity field (ADR 0020, integration note). An ordered sequence over XDR
telemetry is a detection `sequence` rule over the `xdr.*` datasets. Alerts go through
`detection.service.raise_alert` with dedupe keys `xdr-det:...` /
`xdr-chain:...` (a no-op while detection is off; detections and chains are
stored regardless) and each entity gets an RBA observation
(`source_kind="xdr"`). Thresholds are tenant settings (`/xdr/settings`).

## Unified timeline

`GET /xdr/timeline/{user|host|ip}/{value}?hours=` merges the entity's
signals with its raw events from the event store (VQL, when the caller has
event:read), each tagged with its domain, plus the chains and detections
that involve it. Values are restricted to a safe character set before they
reach VQL.

## API (prefix /xdr, tag "XDR")

GET /overview · GET /chains · GET /chains/{id} · POST /chains/{id}/status ·
GET /detections · GET /detections/{id} · GET /signals ·
GET /timeline/{type}/{value} · POST /correlate · GET|PUT /settings ·
GET|POST /connectors · PATCH|DELETE /connectors/{id} ·
POST /connectors/{id}/pull. Permissions xdr:read / write / admin / delete;
writes audited (`xdr.*`); team-scoped principals refused.

## Status

Implemented and tested with fake vendor HTTP servers (tests/test_mod_xdr.py).
No vendor credentials exist on the reference installation, so live pulls are
untested by design.
