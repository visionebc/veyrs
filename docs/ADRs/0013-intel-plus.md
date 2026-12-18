---
title: ADR 0013: Intelligence+ - more sources as global references, history as an append-only log, slots so a fact counts once
purpose: Record how the intel_plus module adds intelligence sources, the CVE change history, the extended finding lifecycle and explainable prioritization without changing the core's behaviour while it is off.
scope: The intel_plus module (backend/veyrs/features/intel_plus) and the core code it extends (engines/risk.py, services/risk.py, services/priority_factors.py, models/vulnerability.py, services/correlation.py, services/intelligence.py); checked against its code and tests at 0.45.0.
version: 0.45.0
verified: 2026-11-29
status: Implemented
sources: [backend/veyrs/features/intel_plus/sources.py, backend/veyrs/features/intel_plus/store.py, backend/veyrs/features/intel_plus/service.py, backend/veyrs/features/intel_plus/providers.py, backend/veyrs/engines/risk.py, backend/veyrs/models/vulnerability.py, backend/veyrs/services/correlation.py, tests/test_mod_intel_plus_feeds.py, tests/test_mod_intel_plus_scoring.py, tests/test_mod_intel_plus_lifecycle.py]
related: [functional/intel-plus.md, functional/risk-engine.md, functional/threat-intelligence.md, ADRs/0010-optional-modules.md]
---

# ADR 0013 - Intelligence+: global references, an append-only history, slots so a fact counts once

**Status:** Accepted · **Date:** 2026-11-29

## Context

The core already ingests NVD, EPSS (with history), CISA KEV and CWE and
scores findings with a four-group engine (technical, exploitability,
business, exposure). It could not say whether an exploit is public, whether
anybody but CISA reports exploitation, when a vendor shipped a fix, or how a
CVE's intelligence evolved; optional modules (attack paths, Sentinel, EASM,
TIP) had a registry for priority factors that nothing read; the lifecycle had
no state for "confirmed", "exploitable", "mitigated" or "reopened".

## Decision

1. **Sources are global, store references only.** Advisories (GHSA, OSV,
   Fortinet PSIRT, MSRC, Red Hat, CISA ICS) go to `intel_advisories`; exploit
   and exploitation references (Exploit-DB, Metasploit, VulnCheck KEV, MSRC
   "Exploited: Yes") to `intel_exploit_refs`. Both are installation-wide like
   `cve`. No exploit code, module source or advisory body is stored.
2. **One run model for every source**: a `feed_runs` row per run (the table
   the core feeds use), in-run retries with exponential backoff, backoff across
   runs after failures (1 h, 2 h, 4 h ... capped at the interval), an advisory
   lock per source, never a delete on failure. Health, freshness and
   reliability are derived from those rows, not stored twice.
3. **OSV by per-ecosystem `all.zip`, not `querybatch`.** `querybatch` answers
   with ids for packages we name; VEYRS inventories products by CPE, not by
   ecosystem package names, so we could not name them, and every hit needs a
   second request per vulnerability. The archive is one conditional (ETag)
   request per ecosystem, carries complete records including `MAL-` malicious
   package entries, streams to disk and is replayable offline.
4. **History is an append-only, idempotent log** (`intel_cve_history`,
   `dedupe_key` = hash of CVE, kind, source, reference). EPSS is NOT copied:
   `epss_history` already holds it and the API merges it in. CVSS changes come
   from a listener list in `services.intelligence.upsert_cve`; KEV inclusions
   from `kev_entries.date_added`. The recompute job re-scores findings whose
   CVE gained priority-relevant history since its watermark.
5. **Slots, so a fact counts once.** The engine groups factors that state the
   same fact: *known exploitation* (CISA KEV, exploitation in the wild) and
   *exploit* (active exploitation of the estate > weaponized module > public
   exploit > exploit available > proof of concept). Only the strongest member
   of a slot scores; the others appear in the breakdown with `counted: false`.
   Providers whose name is a slot member compete inside the slot; any other
   provider is a capped context adjustment, and one named like a built-in
   factor adds only what exceeds it.
6. **Per-factor weights live in the risk profile** (`options.factor_weights`,
   multiplier 0..5, default 1). With no multiplier set, the engine's numbers
   are unchanged.
7. **Extended lifecycle states are data, entering them is the module's.**
   `confirmed`, `exploitable`, `mitigated`, `reopened` are always valid states
   (open, SLA-counted, closable by a re-import), every one has an exit to a
   classic state, and `correlation.transition` refuses to ENTER them while the
   module is off. Automatic routing (`path_to`) never passes through them, so
   automation behaves exactly as before. No migration: no existing row changes.
8. **Off means the old behaviour.** No provider is asked and no breakdown is
   written while the module is off; the next re-score restores the classic
   explanation.

## Consequences

- One more daily download per OSV ecosystem; npm (the largest archive) is not
  in the default list.
- A provider that raises is isolated in a SAVEPOINT and reported as `failed`
  in the breakdown; scoring never stops for it.
- One fact, one factor (integration of 0.47.0): open Sentinel incidents are
  scored only by the sentinel module's `active_incident` factor and TIP
  references only by the tip module's `active_exploitation_tip`; intel_plus
  registers neither and `exploited_in_the_wild` no longer reads TIP.
  `services.priority_factors.register(..., concept=)` refuses a second factor
  name for a concept that is already registered. The attack-path factor is the
  exposure module's own registration.
