---
title: Case management
purpose: Describe security cases - fields, statuses, SLA and escalation, tasks, notes, observables, evidence, links, merging, the timeline, the post-incident review, automatic alert grouping and the vulnerability context.
scope: The optional module `cases` (feature package backend/veyrs/features/cases, API tag "cases" under /cases, the `cases.sla` job, console module cases.js). It depends on `detection`.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/features/cases/__init__.py, backend/veyrs/features/cases/models.py, backend/veyrs/features/cases/service.py, backend/veyrs/features/cases/config.py, backend/veyrs/features/cases/hooks.py, backend/veyrs/features/cases/api.py, backend/veyrs/features/cases/schema.py, frontend/console/modules/cases.js, tests/test_mod_cases.py]
related: [functional/detection.md, functional/security-events.md, functional/ticketing-itsm.md, functional/notifications-digest.md, functional/soar.md]
---

# Case management

The `cases` module (name "Case management", domain "Security Operations",
**off by default**, needs `detection`; `features/cases/__init__.py:14-35`) is where
alerts become investigations.
Its design follows the usual case-management model (cases, tasks, observables,
TLP/PAP); no code of any other product is used.

Switched off: `/cases` answers 404, the SLA job stops, alerts are no longer
grouped (they keep arriving in the detection queue), `open_case` and `link`
return `None`. Stored cases, notes and evidence stay.

## A case

Number (per tenant), title, description, severity, priority (P1-P4, from the
severity by default), status, resolution, owner, assignee, team, TLP
(CLEAR, GREEN, AMBER, AMBER+STRICT, RED), PAP (CLEAR, GREEN, AMBER, RED), tags,
the entities it is about, its source (`manual`, `alert`, or the calling module).

Statuses: new, in progress, on hold, resolved, closed. Resolved and closed need
a resolution (true positive, benign positive, false positive, duplicate,
other); a case of a severity listed in `require_review_for` (critical and high
by default) can only be closed once its **post-incident review** is completed.
Reopening is allowed. Every change is a case event and an audit record. With
the `soar` module on, creating and changing a case also fire the SOAR triggers
`case.created` and `case.updated` (`_soar`, `features/cases/service.py:143-155`).

## SLA and escalation

Deadlines per severity (`sla`: minutes to acknowledge and to resolve) are set
from the creation time and recomputed when the severity changes.
Acknowledgement is the first assignment or the move to "in progress". The
`cases.sla` job (every 5 minutes) flags a case that missed a deadline, raises
its escalation level, moves its priority up one step and notifies the owner,
the assignee and (by default) the team. Manual escalation does the same with a
reason and optionally hands the case to another team.

## Content

- **Tasks:** title, description, status (todo, in progress, done, cancelled),
  assignee (notified), due date.
- **Notes:** Markdown, immutable - an edit is a new note that supersedes the
  previous one; a trigger refuses an UPDATE of `case_notes`; a note can be
  superseded once (the history is a chain, not a tree).
- **Observables:** type (ip, domain, url, fqdn, md5/sha1/sha256, email, user,
  host, file, registry, process, user agent, other), value (normalised), IOC
  flag, sighted flag, TLP, tags. When the `tip` module is on, each new
  observable is looked up (`tip.service.lookup`) and the matches are stored;
  `POST /observables/lookup` refreshes them all.
- **Evidence:** files up to 20 MB (200 MB per case; `MAX_EVIDENCE_BYTES`,
  `features/cases/service.py:47-48`), kept in PostgreSQL with
  their SHA-256 (the documents service keeps no bytes, and the database is the
  only store both app nodes share). A text preview is extracted with the
  documents service when the format allows. Evidence is never deleted, only
  withdrawn with a reason; every upload, download and withdrawal is audited.
  Downloads are served as attachments with `nosniff`.

## Links

`alert`, `finding`, `asset`, `ticket` and `case` links are validated against
the tenant's own records; `sentinel_incident`, `indicator`, `hunt`,
`playbook_run`, `attack_path`, `service` are references to the other SOC
modules, stored as given. Linking an alert records the case on the alert and
merges its entities into the case. `POST /cases/{id}/ticket` opens an
**incident** ticket in the ITSM queue (`ticketing.create_ticket`, refused in
external ticketing mode) and links it.

**Merge:** `POST /cases/{id}/merge` moves the links, alerts, observables,
tasks and evidence of the other cases into this one, closes them as
duplicates (`merged_into_id`), and keeps their notes readable in the target's
timeline.

## Automatic grouping

The module listens to `detection.on_alert`. A new alert at or above
`grouping.min_severity` (medium) joins the most recently active open case that
shares one of its entities (types in `grouping.entity_types`, default user,
host, ip, asset) and was active within `grouping.window_seconds` (1 h);
otherwise a case is opened for it (defaults: `DEFAULTS`,
`features/cases/config.py:14-25`). A
higher-severity alert raises the case's severity. Grouping can be switched off.

## Timeline and vulnerability context

`GET /cases/{id}/timeline` merges, in time order: the case's events (status,
assignment, links, escalation, SLA breaches, evidence, merges), notes (with
their edit history), completed tasks, the linked alerts (first and last seen,
triage and comments) and up to 30 of the security events behind them (read
from the event store).

`GET /cases/{id}/vulnerabilities` (also in the case detail) resolves the
involved assets - asset links, finding links, alert entities (asset ids, host
names, IP addresses) and the assets the detection engine attached - and lists
their open findings: "db01 also has 3 KEV findings".

## Notifications

Through the notification service (in-app and e-mail): `case.assigned`,
`case.task_assigned`, `case.escalated`, `case.sla_breached`, `case.created`
(a high or critical case opened by grouping, to the default team). English
templates are registered by the module; other languages fall back to English.

## API (prefix `/cases`, tag `cases`)

`GET/POST /cases`, `GET /cases/summary`, `GET/PUT /cases/settings` (`PUT` body: only the known setting names, an unknown one is refused with 422),
`GET /cases/meta`, `GET/PATCH /cases/{id}`, `POST /cases/{id}/status|assign|escalate|merge|ticket`,
`GET /cases/{id}/timeline|related|vulnerabilities`, `POST /cases/{id}/links`,
`DELETE /cases/{id}/links/{link_id}`, `GET/POST /cases/{id}/tasks`,
`PATCH /cases/{id}/tasks/{task_id}`, `GET/POST /cases/{id}/notes`,
`GET/POST /cases/{id}/observables`, `PATCH/DELETE /cases/{id}/observables/{obs_id}`,
`POST /cases/{id}/observables/lookup`, `GET/POST /cases/{id}/evidence`,
`GET /cases/{id}/evidence/{ev_id}`, `GET /cases/{id}/evidence/{ev_id}/download`
(`format=raw|base64`), `POST /cases/{id}/evidence/{ev_id}/withdraw`,
`GET/PUT /cases/{id}/review`.

Permissions: `case:read`, `case:write`, `case:delete` (unlink, withdraw
evidence, remove an observable), `case:admin` (settings); opening a ticket also
needs `ticket:write`. The tag is in `REFUSED_TAGS` (estate-wide).

## Console

`cases.js` adds *Security operations → Cases* (list, `#/cases-case/<id>` detail
with timeline, tasks, notes, observables, evidence, links, related cases and
the review) and *Settings → Policies & automation → Cases* (grouping, response
deadlines, review policy) (`registerModule`,
`frontend/console/modules/cases.js:537-547`). Both pages carry the 0.91.0 ⓘ
*About this section* help (`PAGE_HELP` keys `cases`, `cases-config`). The console
never calls `GET /cases/meta`, `GET /cases/{id}/vulnerabilities` (the case
detail already carries the vulnerability context) or
`GET /cases/{id}/evidence/{ev_id}`: those are API only.

## Public Python API (`veyrs.features.cases.service`)

- `open_case(session, org_id, *, title, severity, source_kind, source_id, entities, evidence) -> case_id | None`
- `link(session, org_id, case_id, kind, ref_id, note="") -> link_id | None`

## Tables

`cases`, `case_tasks`, `case_notes` (immutable), `case_observables`,
`case_evidence`, `case_links`, `case_events`, `case_reviews`, `case_settings` -
all tenant tables (RLS).
