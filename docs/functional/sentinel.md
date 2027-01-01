---
title: Sentinel
purpose: Describe the Sentinel module - WAF attack correlation across HTTP, host, VM, hypervisor and backend layers with CVE context, deterministic scoring, incidents, the closed action catalog gated by 13 controls, the separated responder, the FortiGate external list and SATOM coexistence.
scope: The optional module `sentinel` (feature package backend/veyrs/features/sentinel, API tag "Sentinel" under /sentinel, four jobs, the unit veyrs-responder.timer, console modules/sentinel.js). Ported from SATOM Sentinel. Depends on the `events` module.
version: 0.124.0
verified: 2026-12-28
status: Verified
sources: [backend/veyrs/features/sentinel/__init__.py, backend/veyrs/features/sentinel/actions.py, backend/veyrs/features/sentinel/pipeline.py, backend/veyrs/features/sentinel/correlate.py, backend/veyrs/features/sentinel/scoring.py, backend/veyrs/features/sentinel/incident.py, backend/veyrs/features/sentinel/responder.py, backend/veyrs/features/sentinel/fortiweb.py, backend/veyrs/features/sentinel/peer.py, backend/veyrs/features/sentinel/feed.py, backend/veyrs/features/sentinel/api.py, backend/veyrs/features/sentinel/jobs.py, backend/veyrs/features/sentinel/modes.py, backend/veyrs/features/sentinel/models.py, backend/veyrs/security/permissions.py, frontend/console/modules/sentinel.js, tests/test_mod_sentinel_controls.py, tests/test_mod_sentinel_pipeline.py, tests/test_mod_sentinel_responder.py, tests/test_mod_sentinel_api.py]
related: [security/sentinel-isolation.md, functional/security-events.md, functional/modules.md]
---

# Sentinel

The `sentinel` module (name "Sentinel", domain "Security Operations", default
OFF, depends on `events`) answers the question the event store alone cannot:
*what is actually happening right now, across every layer at once, and may we
act on it?* It is a port of SATOM Sentinel - same pipeline, same weights, same
13 controls - onto the VEYRS platform (tenants, RLS, RBAC, audit, events
platform, findings).

## 1. Two paths, and why the model is not in the middle

```
security_events (WAF attack + traffic, FortiGate)      metrics endpoint (per-asset queries)
        |  VQL                                                 |  query_range
        v                                                      v
 FAST PATH  sentinel_sweep, every 180 s, deterministic:
   read new WAF events -> normalize -> enrich (trusted networks, maintenance,
   assets) -> incident (equipment, source, family) -> correlate 5 layers in
   [T0-60 s, T0+300 s] -> median/MAD hour-of-week baseline -> score 0..100
   -> evidence -> proposal (closed catalog, 13 controls)
 SLOW PATH  optional AI explanation through the VEYRS AI gateway: JSON,
   closed enum, display only
 RESPONDER  veyrs-responder.timer (60 s), system user veyrs-responder:
   capability checks -> expiry/rollback -> 13 controls again + device
   pre-flight -> apply -> re-read -> judge effectiveness
```

The score gates writes to production firewalls, so it is ordinary arithmetic
that can be recomputed by hand in a post-mortem. What survives an AI outage:
detection, correlation, scoring, evidence, gating, history. What is lost: the
narrative.

## 2. Data sources

| Layer | Source | Unknown when |
|---|---|---|
| WAF | `security_events` datasets `fortiweb.attack`, `fortiadc.attack` (VQL) | the event store cannot be read |
| HTTP | the same events plus `fortiweb.traffic` / `fortiadc.traffic`: status classes, 2xx on a signature (evasion), 5xx surge, 404 enumeration | - |
| host / VM (`box`, `vm`) | metric queries of kind `host`, `vm` on the related assets | no query, or the endpoint does not answer |
| hypervisor (`host`) | metric queries of kind `proxmox`, `esxi` | same |
| backend / traffic | kind `backend`, `traffic`, plus the request rate the WAF itself logged (events, 5-minute bins) | same |
| border | FortiGate events (`fortigate.*`) from the source in the window | no FortiGate event at all in the window ("not evaluated", never "clean") |
| CVE context | CVE ids the WAF attached (`signature_cve_id`) against OPEN findings on the target assets and the CVE catalogue (KEV, EPSS, exploits) | targets have no findings and no software inventory ("could not check") |

FortiWeb and FortiADC attacks arrive in one of two ways: the appliance sends its syslog to
VEYRS, or the connected SATOM forwards what it reads from the appliance (source `SATOM`,
kind `satom`, 0.124.0). The datasets and fields are the same. If an appliance uses both,
each attack is counted twice: keep one.

A layer that could not be measured is `unknown` (`impact.<layer> = null`, an
evidence row with confidence `unknown`), never `0` or "no impact".

Metric queries are per tenant and per asset (Settings -> Sentinel -> Metrics
endpoint): the SATOM collectors (Proxmox, ESXi, host, VM, backend) expressed
as PromQL/MetricsQL against the tenant's VictoriaMetrics or Prometheus,
reached through `net_guard` and the trust store.

## 3. Incidents and evidence

* Identity `(equipment, source, attack family)`; an open incident absorbs
  matching events for `absorb_minutes` (default 15). First/last seen, event,
  blocked and not-blocked counts, severity history (append-only), related
  assets (equipment and targets), CVE context.
* Evidence is rebuilt on every re-score; every row has observed value,
  baseline, timestamp, source, confidence (`confirmed|observed|inferred|unknown`),
  asset and correlation id. The timeline is append-only.
* `false_positive` is a terminal state that needs a reason.
* An incident made of events from SATOM keeps `context.reported_by = "SATOM"` and
  `context.satom_incident` (SATOM's number), shown as *Reported by SATOM INC-…*.
* A SATOM operator's verdict is a timeline row. When SATOM says every detection of its
  incident is a false positive, an open incident here is closed as `false_positive` with
  that reason (`satom_verdict` in `features/sentinel/incident.py`). A closed one stays closed.
* A FortiWeb Machine Learning detection carries the threat only in its message. The parser
  names the rule `Machine Learning: <threat>`, and the family follows the threat.
* Each scored incident adds RBA observations (`events.rba`, source kind
  `sentinel`) for the source address and the target assets, with ATT&CK
  technique by family (T1190, T1595, T1110, T1499).
* Priority factor `active_incident` (module `sentinel`): +15 for a finding on
  an asset with an open incident in the recommend band or above, +8 in the
  investigate band.

## 4. Scoring

`scoring.WEIGHTS` (identical to SATOM): severity 30/24/14/6, volume burst 8,
traffic anomaly 15, HTTP evasion 25, enumeration 6, backend 5xx 10, host 10,
backend 10, VM 10, hypervisor 8, causal chain 8, border corroboration 12,
border multi-target 10, exploit available 15, target vulnerable 15, CVE known 4;
negative: WAF blocked -12, not vulnerable -10, trusted source -35, maintenance
-15, baseline immature -5. Each factor at most once. Bands: < 40 observe,
40-69 investigate, 70-84 recommend, 85+ pre-authorised.

## 5. The closed catalog and the 13 controls

| Action | Max level | Executes? |
|---|---|---|
| `block_ip` | 3 autonomous | yes - FortiWeb IP list `veyrs-sentinel-block` (action block-period) |
| `raise_protection` | 2 one approval | yes - server policy -> approved hardened profile, restored on expiry |
| `block_country` | 1 recommend | never (no transport; a person decides) |
| `tune_signature` | 1 recommend | never (hand-off: an exception proposal for a person) |

Controls, in order: 1 catalog, 2 kill_switch, 3 protected_network, 4
trusted_source, 5 maintenance_window, 6 policy_exists, 7 policy_enabled, 8
executable_mechanism, 9 level, 10 confidence, 11 ttl, 12 circuit_breaker, 13
mechanism_verified. Each is `pass`, `fail` or `unknown`; anything but `pass`
denies. They run at proposal (and approval) and again in the responder
immediately before the device write. Inputs of 13: mechanism captured on a
live appliance, product covered (FortiWeb only), managed device with a
credential reference, the device's configuration verified (capability check,
or the live pre-flight at execution), and - with a SATOM peer - a fresh
read-back that SATOM's responder is not active.

**Who approves.** Only a person: an API key is refused (403), even one with
`sentinel:write`. Whoever proposed an action, themselves or through their API
key, cannot approve it while another active account of the organization holds
`sentinel:write`. Where nobody else does, they may: an installation run by one
person must still be able to contain an attack, and the 13 controls run either
way. The audit entry `sentinel.action.authorized` then says `own_proposal: true`.
Rejecting is open to every holder of `sentinel:write`.

`propose_action(...)` (CONTRACTS.md) is the only write path for other modules;
a proposal without a correlated incident has no measured score, so control 10
is `unknown` and it is recorded but denied.

## 6. The responder

See [security/sentinel-isolation.md](../security/sentinel-isolation.md) for the
user and credential separation. Per tenant and tick: requested capability
checks (read-only), then expiry and operator rollbacks (also while disarmed),
then queued actions (only while armed): pre-flight (list exists, action
block-period, members listable, policy exists, profile bound, profile
references the list), all 13 controls with that pre-flight as input of 13,
apply, re-read (an HTTP 200 that stored nothing is a failure), TTL from the
policy. Effectiveness after `effect_window_minutes` from the events platform:
`effective` / `partial` / `unknown` (no prior events or unreadable) /
`ineffective` -> escalation (incident reopened, alert through the detection
contract when that module is on, in-app notification to org admins and
sentinel approvers, SOAR event `sentinel.action_ineffective`), never a retry. One
attempt per action. It acts only on the primary database node.

## 7. Modes

Alert only / Alert and block / High / Ultra high are presets over real
settings and policy rows (SATOM values); the mode is derived (`Custom` as soon
as one knob differs). Ultra high requires typing the acknowledgement sentence,
recorded with who and when. No mode touches AI, the never-block list, the
hardened profiles or the metrics endpoint, and none can disable a control, the
TTL or the device-side expiry.

## 8. FortiGate external list

`GET /api/v1/sentinel/feed/<org slug>/blocklist.txt` with the token in the
`Authorization` header: HTTP Basic with the token as the **password** (any user
name; the FortiGate external connector's *Username* / *Password* fields) or
`Bearer <token>`. No secret is in the URL, so none reaches an access log. The
older form with the token as a path segment,
`GET /api/v1/sentinel/feed/<org slug>/<token>/blocklist.txt`, keeps working for
FortiGates already configured with it; the shipped nginx vhosts do not write
that path to their access logs (`access_log off` on that location), but a
reverse proxy in front of them may: move such FortiGates to the header form.
No login; a previous organization slug keeps resolving since 0.52.0
(`org_slug.find`, `feed_public` in `features/sentinel/api.py`); the token is the
authentication; only its SHA-256 is stored; rotation has no grace period; every
refusal is 404. `GET /api/v1/sentinel/feed` and `POST /feed/rotate` return both
forms (`header_path`, `path`). Rendered from the database at every request: addresses of `block_ip`
actions currently applied, within TTL, never a protected or non-unicast
address, nothing at all while the never-block list does not parse; header
`generated_at` / `stale_after`; `Cache-Control: no-store`. VEYRS never writes
to a FortiGate.

## 9. SATOM coexistence

Settings -> Sentinel -> SATOM peer (URL + API token, sealed). While VEYRS is
armed it asks SATOM to delegate response and reads it back; arming is refused
while SATOM reports an active responder; control 13 denies without a fresh
"inactive" read-back. "Return response to SATOM" is manual and audited: VEYRS
is disarmed, the peer is marked `reverted`, and a person re-arms SATOM in
SATOM. The SATOM side (`PUT`/`GET /api/v1/sentinel/coordination` on SATOM) is a
patch the integrator applies to SATOM; it is not part of this repository
(`features/sentinel/peer.py:10-20`).

## 10. Console

Security operations -> **Sentinel** (`#/sentinel`: posture, active incidents,
proposals, history) and the incident drill-down (`#/sentinel/<id>`: score,
evidence against baseline, layers, CVE context, the 13 controls, execution,
verification, rollback, audit). Settings -> Policies & automation ->
**Sentinel** (`#/sentinel-config`), tabs Mode and safety, Action policies,
Devices, Metrics endpoint, SATOM peer, FortiGate list, All settings
(`frontend/console/modules/sentinel.js:1-10,367-368`).

## 11. API (`/sentinel`, tag "Sentinel")

Read (`sentinel:read`): `GET /status`, `/metrics/health`, `/incidents`,
`/incidents/{id}` (`q` on the list also finds the inventoried asset of the device by its
names or aliases, returned as `equipment_aliases`), `/actions`, `/actions/{id}`, `/catalog`, `/settings`,
`/devices`, `/metric-queries`, `/peer`, `/feed`.
Write (`sentinel:write`, role sentinel-approver): `POST /incidents/{id}/status`,
`/rescore`, `/explain`, `/propose`, `POST /actions/{id}/approve`, `/reject`,
`/rollback`.
Admin (`sentinel:admin`): `PUT /settings`, `POST /mode`, `PUT /policies/{action}`,
`PUT /metrics-token`, devices CRUD + `POST /devices/{id}/check`, metric
queries CRUD, `PUT|DELETE /peer`, `POST /peer/sync|revert|redelegate`,
`POST /feed/rotate`, `POST /sweep`. Every write is audited (`sentinel.*`).

## 12. Jobs and units

`sentinel_sweep` 180 s, `sentinel_baseline` daily, `sentinel_peer` 120 s,
`sentinel_retention` daily: incidents in `closed`, `false_positive` or
`mitigated` whose `closed_at` is older than 400 days (`RETENTION_DAYS`, not a
setting) are deleted with their evidence and timeline (cascade), and
coordination records older than 400 days; action rows stay, their incident
link set to null (`features/sentinel/jobs.py:41-57`). The core `veyrs prune`
rules do not cover Sentinel tables. Unit `veyrs-responder.timer`
(ModuleSpec.units, started by veyrs-modules-sync).

## 13. Known limits

* Event-derived baselines read at most `query_max_days_admin` days (default 400).
* VEYRS maintenance windows have no "freeze baseline" flag: every active
  window drops its samples from the recompute.
* The FortiWeb transports reuse SATOM's captures (FortiWeb 7.6.8); they were
  not re-run against a live device from VEYRS (tests use a mock HTTP server).
