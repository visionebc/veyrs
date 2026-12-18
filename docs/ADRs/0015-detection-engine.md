---
title: ADR 0015: Detection rules compile to VQL, run from ingestion watermarks, and go live through immutable reviewed versions
purpose: Record how the detection engine evaluates rules (one VQL path for production, history and pasted samples), how Sigma is supported without pySigma, how the scheduler avoids missed and double-counted events, and why versions are immutable and approved by a second person.
scope: The detection and cases modules (backend/veyrs/features/detection, backend/veyrs/features/cases); checked against their code and tests at 0.45.0.
version: 0.45.0
verified: 2026-11-29
status: Implemented
sources: [backend/veyrs/features/detection/engine.py, backend/veyrs/features/detection/sigma.py, backend/veyrs/features/detection/yamlsafe.py, backend/veyrs/features/detection/scheduler.py, backend/veyrs/features/detection/rules.py, backend/veyrs/features/detection/schema.py, backend/veyrs/features/detection/attack.py, backend/veyrs/data/attack.py, backend/veyrs/features/cases/models.py, tests/test_mod_detection_engine.py, tests/test_mod_detection_sigma.py]
related: [functional/detection.md, functional/cases.md, ADRs/0012-event-store.md]
---

# ADR 0015 - Detection: VQL-compiled rules, ingestion watermarks, immutable reviewed versions

**Status:** Accepted · **Date:** 2026-11-29

## Context

The detection module needs threshold, Sigma, baseline, sequence and
correlation rules over the event store (ADR 0012), a test against history and
against pasted samples, a scheduler that neither misses nor double-counts,
and a detection-engineering process an auditor can follow. Constraints: no
new dependency (no YAML library, no pySigma - LGPL anyway), tenant isolation
through RLS, two stateless app nodes.

## Decision

1. **Every rule becomes VQL.** VQL rules are run as written; Sigma rules are
   compiled to a VQL search (the logsource) plus a `where` expression;
   thresholds are appended as `stats ... by ...`; baselines and sequences are
   a few VQL queries. Execution goes through `events.vql.run`, so the events
   module's compiler, parameterisation, tenant binding and limits apply. The
   only logic outside SQL is the regular-expression leaf of Sigma (VQL has
   none): relaxed in SQL, re-checked in Python on bounded rows.
2. **Samples use the production path.** A sample test parses the pasted events
   with the ingestion parsers into a temporary table inside a savepoint and
   runs the same compiled SQL against it (the store's `FROM security_events`
   is pointed at the temp table); the savepoint is rolled back. The same trick
   (an empty sample table) validates every saved rule against the real compiler.
3. **Own Sigma compiler and YAML reader**, written from the specification,
   accept a documented subset and refuse the rest with a reason - never a
   silently widened rule.
4. **Watermarks on ingestion time.** Event rules read `[watermark, end)` of
   `ingested_at` (late events are seen once), aggregations count by event time
   over the window but only report groups with events ingested since the
   watermark, and continuing groups update their previous hit. The watermark
   moves only on success; catch-up is chunked.
5. **Immutable versions, four eyes.** Each logic change is a new version row
   (an UPDATE is refused by a trigger); `deployed_version` is what runs; a
   version is approved by someone other than its author, and only after a
   successful test of that version.
6. **ATT&CK as a generated data file** from MITRE's public STIX bundle, with
   the attribution: works offline, no TIP dependency, refreshed by a command.
7. **Evidence bytes in PostgreSQL** (cases): the documents service keeps no
   bytes and the database is the only store both app nodes share.

## Consequences

- One query engine to tune and secure; a ClickHouse event store works for
  scheduled and historical runs (sample tests always use the PostgreSQL
  session's temporary table).
- Regex Sigma rules are bounded by `max_scan_rows` per run; a truncated run is
  flagged in the performance record.
- Late events older than an aggregation window are not counted by threshold
  rules; event rules still see them.
- A rule cannot reach production without a recorded test, a second person and
  a deployment; the logic behind any alert is recoverable exactly.
- Evidence volume is capped (20 MB per file, 200 MB per case) to keep the
  database healthy.
