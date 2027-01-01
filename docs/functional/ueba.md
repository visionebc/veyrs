---
title: User and entity behaviour analytics
purpose: Describe the UEBA module - entities derived from events, hourly features, hour-of-week median/MAD baselines with a minimum history, the seven detectors, robust z-scores and explanations, classification with corroboration, risk attribution, suppression and peer groups.
scope: The optional module `ueba` (feature package backend/veyrs/features/ueba, API tag "UEBA" under /ueba, jobs ueba.hourly and ueba.nightly, console ueba.js). Depends on `events`.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/features/ueba/__init__.py, backend/veyrs/features/ueba/models.py, backend/veyrs/features/ueba/stats.py, backend/veyrs/features/ueba/service.py, backend/veyrs/features/ueba/jobs.py, backend/veyrs/features/ueba/api.py, backend/veyrs/security/scope.py, backend/veyrs/services/retention.py, frontend/console/modules/ueba.js, tests/test_mod_ueba_stats.py, tests/test_mod_ueba_pipeline.py, tests/test_mod_tip_platform.py]
related: [functional/security-events.md, functional/threat-intelligence-platform.md, functional/threat-hunting.md]
---

# User and entity behaviour analytics

The `ueba` module ("User and entity behaviour analytics", domain "Security
Operations", **off by default**, depends on `events`) learns how each entity
normally behaves from the event store and attributes risk when an hour does
not fit. It does not alert by default: anomalies are risk observations
(`source_kind=ueba`) that add up in the RBA entity risk with everything else.
Switched off (or with `events` off) the two jobs stop and the API answers 404.

## Entities and features

| Entity type | Derived from | Hourly features |
|---|---|---|
| `user` | `user.name` of successful authentications, IAM/admin events | `logins`, `src_ips`, `hosts`, `admin_actions`; sets: countries, hosts, source addresses |
| `service_account` | a user whose name matches `service_account_patterns` (`svc_*`, `svc-*`, `*$`, `sa-*`, `sa_*`) | as users |
| `host` | `host.name` (process starts, new services); outbound traffic by `host.name` else `source.ip` | `proc_starts`, `new_services`, `bytes_out`, `dsts`, `ports`; set: destinations |
| `application` | `service.name` | `events`, `users` |
| `network_device` | `observer.name` | `events`, `srcs` |
| `business_service` | hosts mapped through the bizservices contract (`services_for_assets`) while that module is on | summed `bytes_out`, `proc_starts` |

The hourly job (`ueba.hourly`) folds the completed hours not yet processed
(first run: `backfill_days`, 28; then from the last hour minus `late_hours`,
2, to catch late events; at most `max_catchup_hours`, 744, per run) with one VQL `bin ts span=1h | stats ... by ts,
<entity>` query per feature group and day; a result that hits the row limit is
split in halves down to one hour and reported in `last_run.truncated`. A
window without any event costs one count query. Rows are merged per
(entity, hour) in `ueba_hourly`. Detectors run only on hours inside
`detect_window_hours` (48) before now; older back-filled hours feed the
baselines and profiles but raise no anomaly.

## Baselines

For an hour `h` and a feature, the samples are the values at the same **hour
of week** (Monday 00:00 UTC = 0 ... 167) in the previous `baseline_weeks` (8)
weeks - an hour without events is 0, but only hours after the entity was first
seen are samples. The baseline is the **median** and the **MAD** of those
samples; the robust z-score is `(x - median) / max(1.4826 * MAD, floor)` with
`floor = max(abs_floor[feature], rel_floor * |median|)` (e.g. 1 login, 1 MB
out, 10 % of a busy median), so a perfectly regular history does not make
every deviation infinite. Only upward deviations count: an hour is anomalous
when `x > median` and `z >= z_threshold`.

**Minimum history**: an entity with less than `min_history_days` (21) of
history, or fewer than `min_samples` (3) samples at that hour of week, is
`insufficient_baseline` - it is never judged, and never called normal. The
nightly job (`ueba.nightly`) stores the 168 medians / MADs / sample counts per
entity and feature (`ueba_baselines`, used by the charts), refreshes the
baseline state, computes peer-group statistics and prunes old hours (90 days,
at least the baseline window; `hourly_retention_days`) and anomalies (180
days; `anomaly_retention_days`). Entities, baselines and suppressions are not
pruned, and the core `veyrs prune` command has no rule for the UEBA tables.

## Detectors

| Detector | Rule |
|---|---|
| `unusual_auth_time` | logins at this hour of week, z >= `z_threshold` (3.5) |
| `new_geography` | sign-ins from a country never seen for the account (needs `source.geo.country_iso_code` on the events: the events module has no GeoIP, so vendor-stated countries only; without any the detector stays silent and the entity page says so) |
| `unusual_resource` | process starts, new services (hosts); events and distinct users (applications); events (network devices) |
| `abnormal_traffic` | bytes out (hosts, business services) |
| `unexpected_admin` | administrative / IAM actions |
| `communication_change` | distinct destinations and ports (hosts), distinct hosts accessed (users), distinct sources (network devices) |
| `sensitive_access` | first access by an account to a sensitive system: an asset tagged with `sensitive_tags` (`sensitive`, `crown-jewel`, `pci`, `phi`), a critical asset, restricted/secret data, or a host supporting a critical/high business service (bizservices contract) |

Novelty detectors (geography, sensitive access) compare with the entity's
profile as it was before that hour; the profile then absorbs the hour, so a
new country is reported once. Every anomaly stores the observed value, the
baseline median and MAD, the sample count, the robust z-score, a score
(`10 x z` clamped to 1-100, multiplied by 1, 1.5 or 2 for statistical anomaly,
suspicious or confirmed malicious, capped at 100) and an **explanation with
the numbers**, e.g.
"12 successful logins at Sun 03:00 UTC; baseline for this hour of week:
median 0, MAD 0 over 3 week(s); robust z 12.0." For entities with a peer group
(set on the entity) the group's median per hour is appended; the nightly job
computes a group's statistics only when it has at least 3 members.

## Classification, risk and alerts

* `statistical_anomaly` - z above the threshold;
* `suspicious` - z >= `suspicious_z` (6), or two detectors on the same entity
  in the same hour, or a sensitive-system access;
* `confirmed_malicious` - **only** with a corroborating signal: an active TIP
  indicator among the hour's source/destination addresses (`tip.lookup`), or
  a detection / rule / Sentinel / XDR risk observation on the same entity
  between one hour before and two hours after the start of the hour. The API refuses to reclassify an anomaly to confirmed
  without such a signal.

Each open anomaly becomes an RBA observation (entity user/host/application/
service, `source_id=ueba:<detector>`, techniques T1078, T1098, T1543, T1048,
T1021/T1071 by detector). Alerts are opt-in: `alert_on` = `none` (default),
`confirmed` or `suspicious` (detection contract `raise_alert`).

**Suppression** (known-good): an anomaly matching every non-empty field of a
suppression (entity type, name or glob, detector, novel value such as a
country, not expired) is stored as `suppressed`, adds no risk, and counts a hit.

## API (prefix `/ueba`, tag "UEBA")

GET `/entities` · GET/PATCH `/entities/{id}` · GET `/entities/{id}/series` ·
GET `/anomalies` · PATCH `/anomalies/{id}` · GET/POST `/suppressions` ·
DELETE `/suppressions/{id}` · GET/PUT `/settings` (`PUT` body: only the known setting names, an unknown one is refused with 422) · POST `/run?nightly=` ·
GET `/overview`.

Permissions: `ueba:read`, `ueba:write` (review, entity attributes,
suppressions), `ueba:admin` (settings, run now). The entity attributes are
`peer_group`, `sensitive` and `display_name`; the `sensitive` flag is stored
but the sensitive-access detector does not read it (it uses asset tags,
criticality, data classification and business services). Writes are audited. The tag is
in `REFUSED_TAGS`.

## Console

`ueba.js`, under Security operations -> Behaviour analytics (Entities,
Anomalies, Known-good behaviour): entity list by risk (type, baseline state, peer group), the entity
page (profile with known countries, hosts, sources and destinations; anomaly
timeline; baseline chart: observed values, the hour-of-week median and the
anomaly threshold, per feature over 7, 14 or 28 days; anomalies with explanation,
dismiss, reopen and "known good"), the anomaly list, known-good suppressions
and Settings -> Policies & automation -> Behaviour analytics (history, thresholds, detectors, alerting,
run now).
