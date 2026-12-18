---
title: Change management
purpose: Describe the optional change management module - change requests linked to findings, tickets and remediation scripts, CAB approval for standard, normal and emergency changes, scheduling inside approved change windows (the shared maintenance windows), risk and impact assessment, backout, post-implementation verification and the calendar.
scope: The optional module `changes` (feature package backend/veyrs/features/changes, API tag "Change management" under /changes, the job changes.verification).
version: 0.45.0
verified: 2026-11-29
status: Implemented
sources: [backend/veyrs/features/changes/__init__.py, backend/veyrs/features/changes/models.py, backend/veyrs/features/changes/service.py, backend/veyrs/features/changes/api.py, backend/veyrs/features/changes/jobs.py, backend/veyrs/features/events/maintenance.py, frontend/console/modules/changes.js, tests/test_mod_changes.py]
related: [ADRs/0019-soar-playbooks-step-classes.md, functional/remediation-intelligence.md, functional/security-events.md, functional/ticketing-itsm.md]
---

# Change management

The `changes` module (name "Change management", **off by default**) runs every
change to the estate through a request: scope, risk, plans, CAB approval, a
slot inside an approved change window, implementation, backout, and a
verification that moves the linked findings to `verified`.

## Change windows

Change windows ARE the platform's maintenance windows
(`veyrs.features.events.maintenance`, table `maintenance_windows`; one-off or
weekly with time zone; scoped to assets, host names or CIDRs, or the whole
estate). `/changes/windows` manages the same rows the events module shows, and
works with the events module switched off: the table and the library exist
whatever the switch says, so `changes` has no dependency.

`window_for(session, org_id, asset_ids, after)` (public contract) returns the
next occurrence, within 60 days, of an enabled window covering ALL the assets
(`{window_id, name, starts_at, ends_at, open_now}`), or None.
`GET /changes/next-window` exposes it; SOAR's `schedule` step uses it.

## Lifecycle

draft -> submitted -> approved -> scheduled -> implementing -> implemented ->
verifying -> verified -> closed, plus rejected (back to draft on resubmission),
failed (backed out, or verification failed) and cancelled. Each request drives
an ITIL change ticket (`services.ticketing`, type `change`) through its own
state machine (awaiting_approval, approved, scheduled, implemented, verifying,
resolved, closed), so the ticket queue and ITSM sync see it.

- **Scope**: findings bring their asset in; linked remediation scripts bring
  their finding and asset.
- **Risk and impact** (recomputed on every edit and on submit): most critical
  asset, production, internet-facing, number of assets, emergency, missing
  backout or verification plan, critical business services (bizservices module
  when on), downtime implied by linked scripts. Score 0-100, level
  low/medium/high/critical (an override is recorded as such). Impact lists the
  assets, services, findings and KEV findings.
- **Submit** needs an implementation plan, a backout plan (normal, emergency)
  and a justification (emergency).
- **CAB**: the policy of the change type names approvers (roles or users) and
  how many approvals are needed; a critical-risk change needs at least two;
  one rejection rejects; the requester cannot approve; each person decides
  once. Standard changes may be pre-approved by policy. An approver role must
  hold `change:read`. Approvers are notified.
- **Schedule** only inside one occurrence of a window covering every asset
  (the error names the next window). Emergency changes may be scheduled
  outside with a justification and are flagged for post-implementation review
  (closing then needs a review note). With `require_approved_scripts`, linked
  remediation scripts must be approved (digest-checked).
- **Start** is refused more than 15 minutes before the slot (not for emergency).
- **Verification**: method `rescan` queues a scan job per asset through the
  scanning agents (`services.agents.queue_job`, reason "verification of change
  CHG-...", recorded per asset with the reason when scanning is unavailable);
  the `changes.verification` job (5 min) decides when the scans finished: every
  linked finding fixed -> `verified` and the findings move to `verified`;
  anything still open -> failed; a scan that did not succeed -> inconclusive.
  A manual result (`POST /requests/{id}/verification`) can be recorded by
  anybody but the implementer for a pass; findings move along the legal
  lifecycle (observed fix, then verification, then verified).

## Calendar

`GET /changes/calendar?start&end` (at most 120 days): scheduled changes and
window occurrences. The console shows five weeks.

## Permissions and audit

`change:read`; `change:write` (create, edit, submit, schedule, implement,
verify); deciding needs `change:read` plus being a listed approver;
`change:delete` (cancel); `change:admin` (windows, policies). Audited:
`change.{create,update,submit,approved,rejected,schedule,start,complete,backout,verify_request,verification,close,cancel}`,
`change.window.*`, `change.policy.update`. The router tag is refused for
team-restricted principals.

## API (prefix /changes, tag "Change management")

GET/POST /requests · GET/PATCH /requests/{id} · POST
/requests/{id}/{submit,decide,schedule,start,complete,backout,verify-request,verification,close,cancel}
· GET /calendar · GET /next-window · GET/POST /windows · PATCH/DELETE
/windows/{id} · GET /policies · PUT /policies/{change_type}.

## Console

Work -> **Change requests** (KPIs, filters; detail with plan, risk factors and
impact, CAB approvals, verification, history and the actions of the current
state) and **Change calendar**. Settings -> **Change management** (windows and
policies). Route names are `changes-...` because the core owns `changes`.

## When the module is off

The API answers 404 `module_disabled`, the job stops. Requests stay; windows
are shared and keep serving the events module.
