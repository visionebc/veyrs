---
title: Change management
purpose: Describe the optional change management module - change requests linked to findings, tickets and remediation scripts, CAB approval for standard, normal and emergency changes, scheduling inside approved change windows (the shared maintenance windows), risk and impact assessment, backout, post-implementation verification and the calendar.
scope: The optional module `changes` (feature package backend/veyrs/features/changes, API tag "Change management" under /changes, the job changes.verification).
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/features/changes/__init__.py, backend/veyrs/features/changes/hooks.py, backend/veyrs/features/changes/models.py, backend/veyrs/features/changes/service.py, backend/veyrs/features/changes/api.py, backend/veyrs/features/changes/jobs.py, backend/veyrs/features/events/maintenance.py, frontend/console/modules/changes.js, tests/test_mod_changes.py]
related: [functional/soar.md, functional/remediation-intelligence.md, functional/security-events.md, functional/ticketing-itsm.md]
---

# Change management

The `changes` module (name "Change management", domain "Remediation Intelligence",
**off by default**, `features/changes/__init__.py:15-35`) runs every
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

`window_for(session, org_id, asset_ids, after)` (public contract,
`features/changes/service.py:162-187`) returns the next occurrence, within 60
days, of an enabled window covering ALL the assets (`{window_id, name, kind,
starts_at, ends_at, open_now, source}`), or None.
`GET /changes/next-window` exposes it; SOAR's `schedule` step uses it.

## Lifecycle

draft -> submitted -> approved -> scheduled -> implementing -> implemented ->
verifying -> verified -> closed, plus rejected (back to draft on resubmission),
failed (backed out, or verification failed; it may be closed or sent back to
draft) and cancelled (`TRANSITIONS`, `features/changes/service.py:49-62`). On
submit each request opens an ITIL change ticket (`services.ticketing`, type
`change`, priority from the risk level) and drives it through its own state
machine (open, awaiting_approval, approved, rejected, scheduled, implemented,
verifying, resolved, closed, cancelled; `TICKET_STATE`, `:64-66`), so the
ticket queue and ITSM sync see it. References are `CHG-00001` onwards.

- **Scope**: findings bring their asset in; linked remediation scripts bring
  their finding and asset.
- **Risk and impact** (recomputed on every edit and on submit): most critical
  asset, production, internet-facing, number of assets, emergency, missing
  backout or verification plan, critical business services (bizservices module
  when on), downtime implied by linked scripts. Score 0-100, level
  low/medium/high/critical at 25/50/75 points (an override is recorded as such;
  `assess`, `:218-262`). Impact lists the assets, services, findings and KEV
  findings. Only a draft or rejected change may change its scope, type or
  title; later edits are limited to description, plans, review notes and
  impact.
- **Submit** needs an implementation plan, a backout plan (normal, emergency)
  and a justification (emergency).
- **CAB**: the policy of the change type names approvers (roles or users) and
  how many approvals are needed; a critical-risk change needs at least two;
  one rejection rejects; the requester cannot approve, nor can an API key; each person decides
  once (`decide`, `:467-497`). Only standard changes may be pre-approved by
  policy; normal and emergency policies need at least one approver, and an
  approver role must hold `change:read` (`put_policy`,
  `features/changes/api.py:470-514`).
  Shipped defaults (`DEFAULT_POLICIES`, `features/changes/service.py:67-74`): standard pre-approved; normal and emergency one
  approval by the role `security-manager`. Approvers (minus the requester) get
  the in-app and e-mail notification `change.approval_requested` (template in
  `features/changes/hooks.py`).
- **Schedule** only inside one occurrence of a window covering every asset
  (the error names the next window), for at most 7 days (`schedule`,
  `:522-566`). Emergency changes, and any type whose policy sets
  `require_window` off (emergency by default), may be scheduled outside; an
  emergency change then needs a justification and is flagged for
  post-implementation review (closing then needs a review note; a backout
  sets the same flag). With `require_approved_scripts` and the
  `remediation_plus` module on, linked remediation scripts must be approved.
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
state) and **Change calendar**; Settings -> Policies & automation ->
**Change management** (windows and policies) (`registerModule`,
`frontend/console/modules/changes.js:319-327`). Route names are `changes-...`
because the core owns `changes`. Each page carries the 0.91.0 ⓘ *About this
section* help (`PAGE_HELP` keys `changes-requests`, `changes-calendar`,
`changes-config`). The console never calls `PATCH /changes/windows/{id}`:
changing an existing window is API only (the settings page adds and deletes
windows).

## When the module is off

The API answers 404 `module_disabled`, the job stops. Requests stay; windows
are shared and keep serving the events module.
