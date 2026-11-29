---
title: ADR 0017: Threat intelligence, hunting and UEBA as three modules on the event platform
purpose: Record how the TIP, threat hunting and UEBA modules are cut, how indicators are stored and matched, what makes an indicator an active threat, how UEBA baselines are computed, and what was deliberately not built.
scope: The feature packages tip, hunting and ueba (backend/veyrs/features/{tip,hunting,ueba}); checked against their code and tests at 0.45.0.
version: 0.45.0
verified: 2026-11-29
status: Implemented
sources: [backend/veyrs/features/tip/service.py, backend/veyrs/features/tip/matcher.py, backend/veyrs/features/tip/normalize.py, backend/veyrs/features/tip/stix.py, backend/veyrs/features/hunting/service.py, backend/veyrs/features/ueba/stats.py, backend/veyrs/features/ueba/service.py, tests/test_mod_tip_perf.py, tests/test_mod_ueba_stats.py]
related: [functional/threat-intelligence-platform.md, functional/threat-hunting.md, functional/ueba.md, ADRs/0010-optional-modules.md, ADRs/0012-event-store.md]
---

# ADR 0017 - Threat intelligence, hunting and UEBA as three modules on the event platform

**Status:** Accepted · **Date:** 2026-11-29 · **Implemented in:** 0.46 (platform branch)

## Context

The owner asked for a threat intelligence platform (MISP/OpenCTI-like), a
threat-hunting workspace and user & entity behaviour analytics, each
switchable off. VEYRS already had a threat-NEWS feed (RSS/advisories scored
against the inventory, `threat_sources` / `threat_articles`) and, since the
events module, a normalized event store, VQL, RBA and an indicator-matcher
seam. GPL/AGPL projects in this space (MISP, OpenCTI, TheHive) may not be
copied.

## Decision

1. **Three modules.** `tip` has no dependency (intelligence is useful without
   events: lookups, the priority factor, sharing); `hunting` and `ueba` depend
   on `events` (they are nothing but queries over it). The news feed stays in
   the core; a TIP report may reference a news article instead of copying it.
2. **One indicator per normalized value, STIX ids as identity.** Feeds merge
   into the same row (`sources` lists them) instead of producing duplicates;
   relationships point at STIX ids so indicators and objects share one table
   of relationships and an imported bundle keeps its references (an existing
   value keeps its id; the import maps the bundle's id to it).
3. **Patterns are imported only when they are value comparisons.** `=`
   comparisons joined by OR become indicators; compound observations (AND,
   FOLLOWEDBY, qualifiers) are counted and skipped - matching them
   value-by-value would assert something the pattern does not say.
4. **"Active" is one predicate, enforced at use.** Not revoked, inside
   validity, confidence (after age decay, weighted by the source's Admiralty
   rating) at or above the tenant minimum. lookup(), the VQL lookup and the
   matcher all evaluate it at the moment of use, so an indicator expiring
   between two lifecycle-job runs is already inactive.
5. **Matcher: in-memory index per tenant, refreshed by deltas.** Exact
   dictionaries per type; addresses and networks bucketed by (version, prefix
   length) so containment costs one dictionary lookup per prefix length
   present. A delete bumps a generation (rebuild); everything else is a delta
   by `updated_at` with a 5-minute overlap for late commits. Redis was not
   needed: the index lives in the ingest worker process that uses it.
   Measured: 100 000 indicators index in 1.35 s; 10 000 events match in 47 ms.
6. **Sightings, risk, then alerts.** A match always becomes a sighting and an
   RBA observation; only a confident indicator (75 by default) raises an alert,
   through the detection contract. UEBA goes further: risk only, alerts are
   opt-in.
7. **UEBA baselines are robust and honest.** Hour-of-week median and MAD over
   up to 8 weeks with zero-filled hours after first sight; a floor on the
   spread; a minimum history (21 days, 3 samples) below which the state is
   `insufficient_baseline` and nothing is judged. `confirmed_malicious` requires
   a corroborating TIP or detection signal and cannot be set by hand without
   one. Features are computed with VQL so the module works on either event
   backend.
8. **Hunting reads detection only through one guarded function** for the
   coverage view, and links to the detection module for Sigma export instead of
   duplicating it. Its ATT&CK list is a minimal shipped catalogue (to be deduped
   with the detection module's).

## Consequences

* A tenant with millions of indicators holds them in the ingest worker's
  memory (about 150 bytes per entry plus the value); very large deployments
  may later move the index to Redis sets - the matcher interface does not
  change.
* Geography needs vendor-stated countries on events until a GeoIP reader
  exists; the detector stays silent without them and the console says so.
* TAXII is a client only (no TAXII server); MISP is pull only.
* The English console catalogs come from `scripts/i18n-extract.py`, which
  does not see `VEYRS.t()` calls nested inside template literals (the same as
  for `events.json`); untranslated strings fall back to English.
