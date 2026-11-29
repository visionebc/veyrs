---
title: ADR 0020: GRC extends compliance, evidence never grades, dashboards and reports on the core engines, a minimal XDR correlator
purpose: Record the design decisions of the wave-2 grc workstream - the GRC module, the posture dashboards with the report catalogue, and the XDR module.
scope: Feature packages backend/veyrs/features/grc, features/dashboards and features/xdr, and the small core changes they needed. Per-feature detail is in functional/grc.md, functional/dashboards.md, functional/reporting.md and functional/xdr.md.
version: 0.45.0
verified: 2026-11-29
status: Implemented
sources: [backend/veyrs/features/grc/service.py, backend/veyrs/features/grc/evidence.py, backend/veyrs/features/grc/catalog/__init__.py, backend/veyrs/services/compliance.py, backend/veyrs/features/dashboards/widgets.py, backend/veyrs/features/dashboards/reports.py, backend/veyrs/features/xdr/correlate.py, backend/veyrs/features/xdr/connectors.py, backend/veyrs/security/scope.py]
related: [functional/grc.md, functional/dashboards.md, functional/reporting.md, functional/xdr.md, ADRs/0010-optional-modules.md, ADRs/0012-event-store.md]
---

# ADR 0020 - GRC, posture dashboards and reports, XDR

**Status:** Accepted · **Date:** 2026-11-29 · **Implemented in:** platform wave 2 (branch feature/grc)

## Context

The platform programme asks for a GRC module (framework library, mapping,
policies, evidence, assessments, SoA, treatment, exceptions, audit packages),
specialised and customisable dashboards, a report catalogue with schedules,
and XDR correlation across identity, endpoint, network and cloud. VEYRS
already had a compliance section (frameworks, controls, implementations,
evidence, assessments), core dashboards and a reporting engine; the events
module provides storage, VQL, hooks and RBA.

## Decisions

1. **GRC extends the compliance tables, it does not fork them.** Frameworks,
   controls, implementations, evidence, links and assessments stay in the
   compliance tables; the grc package adds only what did not exist
   (policies, append-only per-control results, scope, snapshots, treatment
   plans, exceptions, audit packages). Frameworks the core already seeds are
   extended in place and recorded as *adopted* in installation settings, and
   `seed_frameworks` skips adopted frameworks -- otherwise every `init-db`
   would revert titles and ordering to the smaller built-in subset.
2. **Licence first.** Copyrighted standards (ISO/IEC, CIS, PCI DSS) ship
   identifiers with VEYRS-written descriptions and stay flagged partial;
   public-domain and openly licensed catalogues (NIST CSF 2.0, SP 800-53
   Rev. 5, OWASP ASVS) are generated from the publishers' machine-readable
   files by a committed converter that records each input's sha256; EU law
   is reused under Decision 2011/833/EU. ATT&CK is referenced by ID only.
3. **Evidence never grades.** Automatic evidence has four outcomes
   (supporting, contradicting, insufficient_coverage, informational); the
   word "compliant" is refused at the API boundary. A conclusion drawn from
   the absence of findings requires positive scan coverage first, small
   samples are insufficient, and recording evidence never changes a
   control's status. The same rule applies to `record_evidence`, the
   contract other modules call.
4. **Mapping is editorial and labelled.** One curated concept table with a
   stated basis per concept, validated by a test against the catalogues.
5. **Dashboards and reports reuse the core engines.** Widgets reuse the
   core analytics and the security.scope predicates (tag "posture
   dashboards" is SCOPED; estate-only widgets answer `restricted`); reports
   reuse `reporting.render_document` and `provenance_for`, so every format
   keeps the formula guard and the provenance header. The module is on by
   default because it supersedes nothing; reports also require the built-in
   `reports` section.
6. **Other modules only through contracts.** Widgets and reports of modules
   built in parallel (detection, cases, sentinel, attack paths, EASM) call
   their public functions lazily, guarded by `is_enabled`, and report
   `unavailable` otherwise. Functions not in CONTRACTS.md that this work
   would use when present: `cases.service.metrics(session, org_id, days=)`,
   `detection.service.alert_summary(session, org_id, since=)`,
   `easm.service.surface_summary(session, org_id)`.
7. **A minimal chain correlator in XDR.** Detection's generic sequence-rule
   engine does not exist in this base. XDR keeps notable events as signals
   in a post-store hook (pure Python, one insert per batch, nothing while
   off) and correlates them in a job: single- and multi-event detections and
   cross-domain chains by entity (union-find over user/host/IP). Alerts go
   through `raise_alert`; entities get RBA observations.

   *Integration note (0.47.0).* Detection's sequence engine
   (`detection.engine.evaluate_sequence`) now exists and was evaluated as a
   replacement for `correlate.chains()`; the XDR correlator stays, because
   the two answer different questions: (a) a sequence rule is a fixed,
   ordered list of 2-6 VQL steps keyed by ONE entity field (the same
   `user.name` or `host.name` in every step), run per rule from an ingestion
   watermark over `security_events`; an XDR chain is unordered and pivots
   across entity TYPES (a user's logon on host A joins host A's outbound
   connection to IP B), which a single `by` key cannot express; (b) chains
   are discovered, not authored -- any two domains linked by any shared
   entity form one, with no rule to write per combination; (c) XDR
   correlates its own `xdr_signals` (already extracted and normalised by the
   post-store hook, incl. vendor alert severities and techniques), not raw
   events, and must work with the detection module off (it is a declared
   dependency only when installed). Analysts who want an ordered, authored
   sequence over XDR telemetry write a detection `sequence` rule over the
   `xdr.*` datasets, which the connectors already ingest into the event store
   -- both paths raise alerts through the same `raise_alert`.
8. **Vendor connectors feed the event store.** Defender XDR, CrowdStrike
   Falcon and the Wazuh indexer are pulled into `ingest_batch`, not into a
   separate alert table, so vendor alerts are searchable and correlated like
   every other event. `xdr` depends on `events`, and on `detection` once
   that package exists (declared conditionally so the registry loads on
   either side of the merge).

## Consequences

* Switching grc off stops its jobs and API; the extended catalogue stays
  installed and the built-in compliance pages keep working with it.
* A full-suite run after grc has seeded the library sees the 93-identifier
  ISO catalogue; the one core test that asserted "fewer than 93 shipped"
  now accepts either state while still asserting no normative text.
* The console gained `VEYRS.download()` (exports need the bearer token) and
  the i18n extractor now reads `t()` calls inside template interpolations
  (module catalogs were missing most strings).
