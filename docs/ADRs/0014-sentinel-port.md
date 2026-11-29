---
title: ADR 0014: Sentinel is ported from SATOM, with the responder as a separate user and SATOM delegation
purpose: Record why VEYRS Sentinel is a port of SATOM Sentinel rather than a redesign, how its sources map onto the VEYRS platform, why the responder is a separate process and user, and how coexistence with SATOM works.
scope: The sentinel module (backend/veyrs/features/sentinel), its responder unit and the SATOM delegation patch; checked against the code and tests at 0.45.0.
version: 0.45.0
verified: 2026-11-29
status: Implemented
sources: [backend/veyrs/features/sentinel/actions.py, backend/veyrs/features/sentinel/responder.py, backend/veyrs/features/sentinel/peer.py, backend/veyrs/features/sentinel/credentials.py, tests/test_mod_sentinel_controls.py, tests/test_mod_sentinel_responder.py]
related: [functional/sentinel.md, security/sentinel-isolation.md, ADRs/0010-optional-modules.md, ADRs/0012-event-store.md]
---

# ADR 0014 - Sentinel: a port of SATOM, a separate responder user, delegation with SATOM

**Status:** Accepted · **Date:** 2026-11-29

## Context

SATOM Sentinel (Flask/SQLAlchemy) correlates WAF attacks with HTTP outcomes,
appliance, VM and hypervisor metrics and CVE intelligence, scores them
deterministically and gates responses with an ordered chain of controls. The
owner decided: (1) port it, do not redesign it; (2) when VEYRS and SATOM are
connected, the VEYRS Sentinel responds and SATOM's must not; (3) reverting to
SATOM is a manual, audited act - no automatic failover of a write-capable
responder.

## Decision

* **Same logic.** Normalisation (families, severity, blocked), the five-layer
  window, median/MAD hour-of-week baselines with the learning floor, the
  weights table, incident absorption and rebuilt evidence, the modes as
  derived presets, the AI wall and the responder sequence are SATOM's.
* **The 13 controls exactly.** Names and order of SATOM's chain before its
  2026-11-26 `product` gate; product coverage became an input of control 13
  (`mechanism_verified`) together with the device verification and the SATOM
  peer state. All 13 are always evaluated and recorded (tri-state); any `fail`
  or `unknown` denies. They run at proposal/approval and again in the
  responder right before the write.
* **VEYRS sources.** WAF and HTTP from `security_events` through VQL (no
  appliance log reads), metrics from a per-tenant VictoriaMetrics/Prometheus
  endpoint with per-asset queries, border corroboration from FortiGate events
  instead of a FortiAnalyzer, CVE context from VEYRS findings on the target
  assets instead of a local mirror.
* **Separate responder.** Another process and another system user
  (`veyrs-responder`), the only holder of device credentials, loaded by
  systemd from a root-owned 0600 file. The API only moves rows.
* **Delegation, not failover.** VEYRS asks SATOM (patched API) to delegate and
  reads it back; arming is refused while SATOM reports an active responder;
  reverting is an operator action that disarms VEYRS and leaves re-arming
  SATOM to a person in SATOM.

## Deliberate differences from SATOM

* `raise_protection` requires a TTL in VEYRS (the responder's own rollback is
  its only undo); SATOM did not require one.
* The circuit breaker excludes the action being evaluated and also enforces
  the per-action `max_per_hour` (a column SATOM stored but did not read).
* The sweep never marks an APPLIED action expired without the device rollback
  (SATOM's sweep did a database-only expiry next to the responder's).
* `block_country` has no transport in VEYRS (recommendation only), and the IP
  list is `veyrs-sentinel-block`, never SATOM's `satom-sentinel-block`.
* Target validation rejects loopback, link-local, multicast, reserved and
  unspecified addresses structurally; private ranges come from the
  never-block list (its defaults add CGNAT, link-local and IPv6 ULA).

## Consequences

* Without the SATOM patch a configured peer reads `unsupported`, control 13 is
  `unknown`, and VEYRS executes nothing on shared devices - the safe direction.
* Translating the console module depends on the core i18n extractor, which
  does not yet read `t()` calls nested in template interpolations.
