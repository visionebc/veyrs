---
title: Intelligence+ (sources, history, exploitability timelines, lifecycle, explainable priority)
purpose: Describe the intel_plus module - the additional intelligence sources and their health, the CVE change history, the exploitability timeline of CVEs and findings, the extended finding lifecycle and the explainable prioritization.
scope: The optional module `intel_plus` (default ON; feature package backend/veyrs/features/intel_plus, routes under /intel and /findings, two jobs, the intel-sources CLI) and the core code it extends. The core feeds (NVD, EPSS, KEV, CWE) are in threat-intelligence.md, the base risk engine in risk-engine.md.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/features/intel_plus/__init__.py, backend/veyrs/features/intel_plus/jobs.py, backend/veyrs/features/intel_plus/hooks.py, backend/veyrs/features/intel_plus/priority.py, backend/veyrs/services/retention.py, backend/veyrs/features/intel_plus/sources.py, backend/veyrs/features/intel_plus/parsers.py, backend/veyrs/features/intel_plus/store.py, backend/veyrs/features/intel_plus/http.py, backend/veyrs/features/intel_plus/service.py, backend/veyrs/features/intel_plus/providers.py, backend/veyrs/features/intel_plus/api.py, backend/veyrs/features/intel_plus/cli.py, backend/veyrs/engines/risk.py, backend/veyrs/services/risk.py, backend/veyrs/services/priority_factors.py, backend/veyrs/models/vulnerability.py, backend/veyrs/services/correlation.py, scripts/sync-intel.sh, frontend/console/modules/intel_plus.js, tests/test_mod_intel_plus_feeds.py, tests/test_mod_intel_plus_scoring.py, tests/test_mod_intel_plus_lifecycle.py, tests/test_mod_intel_plus_api.py]
related: [functional/threat-intelligence.md, functional/risk-engine.md, functional/vulnerability-management.md, functional/modules.md]
---

# Intelligence+

Console: **Intelligence → Sources health** (`#/intel_plus`), **Intelligence →
Intelligence changes** (`#/intel_plus-history`), one source with its recent
runs and *Sync now* (`#/intel_plus-source/<key>`), the full exploitability
timeline of a CVE (`#/intel_plus-cve/<CVE>`) and of a finding
(`#/intel_plus-finding/<id>`), plus two panels the module adds to the core
pages: *Exploitability timeline* on the CVE detail and *Priority breakdown* on
the finding detail (`frontend/console/modules/intel_plus.js:446-465`).

The module is **on by default** because it improves the core. Switched off
(Settings → Modules) the core behaves exactly as before: no extra
source is fetched, scoring asks no provider and writes no breakdown (from the
next re-score; `veyrs recompute-risk` does it at once), and no finding can
enter an extended lifecycle state. Stored intelligence is kept.

## Sources

The nine sources are a fixed, installation-wide registry
(`backend/veyrs/features/intel_plus/sources.py:681-748`); a platform administrator can switch
one on or off, change its interval (60 to 43,200 minutes) and its declared options, but
cannot add a source. Their settings live in `installation_settings["intel_plus"]`. This is
not the per-organization threat-news source registry (`/intel/sources`, described in
[knowledge-search.md](knowledge-search.md#threat-news-sources-and-articles)): nothing polls
that registry, while these sources are fetched by the hourly tick.

| Key | Source | What is stored | Default cadence | Credential |
|---|---|---|---|---|
| `ghsa` | GitHub Security Advisories, REST `GET /advisories`, types reviewed + malware, incremental by `updated` | advisory, CVE ids, packages, first patched version, CVSS (v4 > v3) | 6 h | optional token (`VEYRS_GITHUB_ADVISORY_TOKEN` or stored); without it a run stops at the 60/h unauthenticated limit and resumes from its watermark |
| `osv` | OSV per-ecosystem `all.zip` (conditional GET by ETag) | records incl. `MAL-` malicious packages (`kind = malicious`) | 24 h | none |
| `exploitdb` | Exploit-DB `files_exploits.csv` | EDB-ID ↔ CVE, verified, type, platform - references only | 24 h | none |
| `metasploit` | `db/modules_metadata_base.json` | module name, CVE refs, rank, disclosure date - references only | 24 h | none |
| `vulncheck_kev` | VulnCheck KEV | exploitation reports | 24 h | **required** (`VEYRS_VULNCHECK_API_KEY` or stored); shown as *Not configured* without it |
| `fortinet_psirt` | FortiGuard PSIRT RSS | advisory, CVE ids | 6 h | none |
| `msrc` | Microsoft CVRF API v3.0 | per-CVE advisory, KB fix, "Exploited: Yes" | 24 h | none |
| `redhat` | Red Hat Security Data API | severity, RHSA errata (= patch available) | 12 h | none |
| `cisa_ics` | CISA ICS advisories RSS | advisory, CVE ids | 24 h, **off** by default | none |

Every source: source attribution on every row, a schedule (enable switch and
interval, installation-wide), retries with exponential backoff inside a run,
backoff across runs after failures (1 h, 2 h, 4 h ... capped at the interval),
error recording (every run is a `feed_runs` row; failed runs carry the
error), a last-sync status, a freshness indicator (fresh ≤ 1.5 × interval,
aging ≤ 3 ×, stale beyond) and reliability over 30 days (success rate,
consecutive failures, grade good/fair/poor). All HTTP goes through the trust
store, the outbound proxy and the outbound guard (checked for every request, redirects
included; `backend/veyrs/features/intel_plus/http.py:45-58`).
A run still in state running after 6 hours is marked failed as interrupted.
A failure changes nothing but the run row: stored data is never deleted.

**Schedule.** The hourly `veyrs-intel-sync` tick runs `veyrs intel-sources
sync --due` after the core feeds; `--full-run` runs `--all`. A platform
administrator's *Sync now* is run by the `intel_plus.requested` job within a
minute. The tick and the job never run the same source twice at once
(advisory lock per source). While the module is off every `intel-sources`
subcommand except `list` prints why and exits 0, so the tick does nothing.

**Retention.** `feed_runs` rows are pruned by `veyrs prune` (run by the hourly
tick) after `VEYRS_RETENTION_RUNS_DAYS` (default 180); the newest run and the
newest successful run of every source are always kept (`backend/veyrs/services/retention.py:80-85`).
The intel_plus tables `intel_advisories`, `intel_exploit_refs` and
`intel_cve_history` have no retention rule and are kept.

## History and timelines

`intel_cve_history` records, per CVE: CVSS changes (from NVD updates), KEV
inclusion (CISA's `date_added`), exploit publication, exploitation reports,
advisory publication, patch availability and malicious-package advisories,
each with when it happened and when VEYRS learned it. EPSS evolution comes
from `epss_history` (first, last and every move ≥ 0.05). The
`intel_plus.recompute` job (15 min) first records new KEV inclusions in the
history, then re-scores open findings whose CVE gained priority-relevant
history (CVSS change, KEV inclusion, exploit publication, exploitation report).

The **exploitability timeline** of a CVE lists CVE publication, vendor
advisories, patch availability, first public exploit (Exploit-DB, Metasploit),
EPSS points, KEV inclusion, known exploitation (KEV, VulnCheck, MSRC, TIP
sightings when the tip module is on) and CVSS changes, with milestones and
intervals ("first exploit 6 days after publication", "exploit before patch").
The finding variant adds internal detection, the finding's lifecycle moves,
remediation and verification, and the exposure intervals.

Since 0.84.3 the console draws the timeline (CVE and finding intelligence
pages, *Priority breakdown* on the finding page) as a row of ordered steps
instead of a proportional time axis (`timelineSteps`,
`frontend/console/modules/intel_plus.js:86-121`): each step shows the event,
its date and source, the gap to the next step is printed on the line
("+11 days", "+3 yrs"), same-day events share a step and consecutive EPSS
readings collapse into one step.

## Lifecycle

| Phase | States |
|---|---|
| Detected | `new` |
| Confirmed | `confirmed`, `triaged`, `risk_assessed`, `assigned`, `in_progress`, `mitigation`, `deferred` |
| Exploitable | `exploitable` |
| Mitigated | `mitigated` |
| Remediated | `remediated`, `verification` |
| Verified | `verified`, `closed` |
| Accepted risk | `accepted_risk`, `exception` |
| False positive | `false_positive`, `duplicate` |
| Reopened | `reopened` (and a `new` finding a rescan reopened) |

The four new states are open states (SLA, filters, saved views and re-import
closure treat them like any open state), each has an exit to a classic state,
and only the module may move a finding INTO one. Automation never routes
through them. Every transition writes a `finding_events` row; transitions
through the API are also audited (`finding.transition`). Existing rows need no
migration.

## Prioritization

Factors, each counted once: CVSS (v4 > v3 > v2), EPSS, CISA KEV / exploited in
the wild (one slot), active exploitation / weaponized exploit / public exploit
/ exploit available / proof of concept (one slot), asset criticality, data
classification, environment, business impact (service criticality, revenue),
internet exposure, network reachability (attack vector), no-credentials
exploitability, compensating controls, and the context factors other modules
contribute (attack-path participation, existing incidents, ...). A risk profile
scales any factor with `options.factor_weights = {"public_exploit": 1.5, ...}`
(0..5) and caps the context adjustments with `options.provider_points_cap`
(default 25). The finding's `risk_explanation.breakdown` lists every factor
with its raw and effective points, its evidence and confidence, which
providers took part (`ok`/`off`/`failed`), the policy adjustments and the
final score. `GET /findings/{id}/priority` recomputes it live without writing.

Providers registered here: `weaponized_exploit`, `public_exploit` and
`exploited_in_the_wild` (VulnCheck, MSRC). Open Sentinel incidents are the
sentinel module's factor `active_incident`, TIP references the tip module's
`active_exploitation_tip`: one fact is scored by one factor, owned by the
module that owns the data (the registry refuses a second name for the same
concept). A provider that fails is isolated and reported; scoring continues.

## API

| Method | Path | Permission |
|---|---|---|
| GET | `/intel/feed-sources`, `/intel/feed-sources/{key}`, `/intel/due` | `intel:read` |
| PUT | `/intel/feed-sources/{key}` (enabled, interval_minutes, options) | platform administrator, audited |
| PUT | `/intel/feed-sources/{key}/credential` (never returned) | platform administrator, audited |
| POST | `/intel/feed-sources/{key}/sync` (202) | platform administrator, audited |
| GET | `/intel/cves/{id}/timeline`, `/history`, `/exploitability`, `/intel/history` | `cve:read` |
| GET | `/intel/lifecycle` | `finding:read` |
| GET | `/findings/{id}/timeline`, `/findings/{id}/priority` | `finding:read`, team-scoped (404 outside) |

Public Python contract: `veyrs.features.intel_plus.service.exploit_status(session,
cve_ids) -> {cve: {kev, public_exploit, exploit_refs, epss, active_exploitation,
weaponized, exploitation_sources}}` (global, no tenant).

CLI: `veyrs intel-sources list | due | sync [--due|--all|KEY...] [--no-rescore] | recompute`.
