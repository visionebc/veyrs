---
title: ADR 0019: SOAR playbooks as versioned JSON DAGs with declared step classes; remediation scripts as approved drafts; changes on the shared maintenance windows
purpose: Record why SOAR playbooks are JSON DAGs executed one step at a time by a durable worker, why every step type declares a class and an effect that are enforced at publish and at run, why a Sentinel proposal is the only route to an infrastructure change, why generated remediation scripts are deterministic templates that need a second person's approval, and why change windows reuse the maintenance windows of the events package.
scope: The modules soar, remediation_plus and changes (backend/veyrs/features/{soar,remediation_plus,changes}); checked against their code and tests at 0.45.0.
version: 0.45.0
verified: 2026-11-29
status: Implemented
sources: [backend/veyrs/features/soar/steps.py, backend/veyrs/features/soar/dag.py, backend/veyrs/features/soar/engine.py, backend/veyrs/features/soar/expr.py, backend/veyrs/features/soar/schema.py, backend/veyrs/features/remediation_plus/templates.py, backend/veyrs/features/remediation_plus/service.py, backend/veyrs/features/changes/service.py, tests/test_mod_soar_dag.py, tests/test_mod_soar_engine.py, tests/test_mod_soar_expr.py, tests/test_mod_remediation_plus.py, tests/test_mod_changes.py]
related: [functional/soar.md, functional/remediation-intelligence.md, functional/change-management.md, ADRs/0010-optional-modules.md, ADRs/0012-event-store.md]
---

# ADR 0019 - SOAR playbooks, remediation scripts and change windows

**Status:** Accepted · **Date:** 2026-11-29

## Context

VEYRS gains security orchestration (playbooks reacting to alerts, cases,
Sentinel incidents and KEV findings), remediation intelligence (what fixes a
vulnerability and a draft procedure for it) and change management. All three
sit next to things that MUST NOT happen: a tenant-authored rule executing code
on the platform, an automation touching a firewall without the controls
Sentinel enforces, a generated script run unreviewed, and a change made
outside the window an operator approved. The existing workflow engine already
chose "configuration, not code" (no expression evaluator). Playbooks need
conditions, so that choice had to be extended without opening the RCE door.

## Decision

1. **Playbooks are versioned JSON DAGs.** A draft is edited freely; publishing
   validates it and freezes an immutable version (digest; a database trigger
   refuses UPDATE). Runs pin the version they started with. Repetition is a
   bounded `loop` step (one nested step per item, at most 100), never a back
   edge, so validation can reject cycles outright.
2. **A small expression language, not eval.** Hand-written tokenizer and
   recursive-descent parser to tuples; the evaluator reads JSON dict keys and
   list indices only (no attribute access), calls an allow-list of pure
   functions, and stops on budgets (source length, tokens, depth, steps, size of
   every string and list; `*` multiplies numbers only).
3. **Every step type declares a class and an effect, enforced twice.** Classes:
   read-only, analytical, recommendation, authorized-automated,
   requires-approval. A definition may declare a stricter class, never a weaker
   one. `propose_sentinel_action` is the only type with an infrastructure
   effect (`infrastructure_via_sentinel`), it only calls the Sentinel contract
   `propose_action`, and every path to it must cross the `approved` edge of an
   approval step. Publish refuses unknown types (named refusals for http,
   shell, script, code, block_ip...), non-GET integration operations, weaker
   declared classes and ungated proposals; the engine re-checks the digest,
   re-validates the whole definition and re-checks the gate for each step, so
   a version written behind the API is refused, not run.
4. **A durable executor.** Runs, step runs (input/output truncated), approvals
   and compensations are rows. Workers claim due runs with `FOR UPDATE SKIP
   LOCKED`, advance them one step at a time inside a SAVEPOINT and commit after
   each step; a step that already succeeded in the run is never re-executed.
   Transient failures retry with exponential back-off; `on_error` chooses a
   step, `continue` or `stop`; internal changes are recorded and can be
   compensated. Tenant kill switch, tenant and per-playbook concurrency, an
   hourly run budget and idempotency keys on `trigger()`.
5. **Unit plus job.** The executor runs as `veyrs-soar-worker.service` every
   15 s (triage and resumed approvals should not wait for the 60 s jobs timer);
   `soar.executor` (60 s job) is the safety net where the unit is not
   installed. SKIP LOCKED makes running both safe.
6. **Remediation scripts are deterministic template output.** Values are
   validated against strict patterns before they reach a script (no quoting
   scheme to get wrong). The AI gateway may only rephrase the procedure, with a
   local provider, and the result is discarded if it contains any command not
   already in the template. A script downloads as "approved" only when a
   person other than its author and last editor approved its exact digest.
   VEYRS never executes scripts.
7. **Change windows are the shared maintenance windows.** The `changes` module
   does not depend on `events`: the table and the `maintenance` library exist
   whatever the switch says, and `/changes/windows` manages the same rows.

## Consequences

- A playbook cannot express anything the step registry does not offer; new
  capabilities are reviewed code (and a new step with an infrastructure effect
  fails validation by construction).
- An at-least-once window remains for the step in flight when a worker dies
  (a notification may be sent twice); state-changing owners receive a stable
  `source_id` (`<run>:<step>`) to deduplicate.
- Approvers need the named role; a Sentinel approver may decide SOAR approvals
  with `sentinel:write` alone.
- The CAB authority is the policy listing; an approver role must at least read
  changes.
