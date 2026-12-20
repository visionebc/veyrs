---
title: Ticketing, automation and workflows
purpose: Document the internal ticket system, external ITSM mode, automatic ticket creation and the workflow engine.
scope: Tickets, ticket automation, ticket metrics and workflows; ITSM connector internals are in integrations.md, notifications in notifications-digest.md.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/api/v1/tickets.py, backend/veyrs/api/v1/admin.py, backend/veyrs/services/ticketing.py, backend/veyrs/services/ticketing_mode.py, backend/veyrs/services/autoticket.py, backend/veyrs/services/workflow.py, backend/veyrs/services/correlation.py, backend/veyrs/services/risk.py, backend/veyrs/services/sla.py, backend/veyrs/services/retention.py, backend/veyrs/models/workflow.py, backend/veyrs/cli.py, frontend/console/app.js]
related: [functional/integrations.md, functional/notifications-digest.md, functional/sla-escalation.md, api/reference/ticketing.md]
---

# Ticketing, automation and workflows

## Tickets

- Types and reference prefixes: INC, PRB, CHG, REQ, REM, EXC (`services/ticketing.py`).
- Each type has its own transition graph. `change` tickets require approval; a requester cannot approve their own change without `ticket:admin` (`api/v1/tickets.py:629-634`).
- Resolving a remediation (REM) ticket advances its finding to `remediated`.
- **Groups and sub-tickets (0.80.0):** a finding's remediation ticket is a sub-ticket of one parent per (vulnerability, team) (`attributes.group = true`, no finding of its own; `ticketing.attach_to_group`). The parent's title counts the assets, its priority is the highest and its deadline the nearest of its open sub-tickets. Resolving or cancelling the parent does the same to its open sub-tickets; the last sub-ticket closing resolves the parent (cancelled if none was resolved); a sub-ticket reopened reopens a resolved parent.
- **Automatic closure (0.80.0):** when the finding closes, its open sub-ticket closes with the reason, logged as `closed_by_finding`. Evidence of a fix (`correlation.observe_fix`: a re-import that no longer sees it, the installed version leaving the CVE's range, a verified change) and the finding moving to `verified`/`closed` resolve it; `false_positive`, `duplicate`, `accepted_risk`/`exception` (also through a risk acceptance) cancel it. The reason names the new version, or the scanner and the number of scans without the finding.
- **Board (0.80.0; default view since 0.82.0):** `#/tickets` opens the board; the table is *List* (`#/tickets?view=list`) and old `#/ticket-board` links still open the board (`frontend/console/app.js:5884-5898`, `:5718`). One column per state (Open, In progress, On hold, Verifying, Done, Cancelled; Change has its own approval columns) with each state's meaning, quick filters (search, type tabs, priority, team, *Show sub-tickets*), groups only unless *Show sub-tickets*. A card moves only to a column its `allowed_transitions` permit.
- **Remembered picks (0.84.0):** Board/List, type, priority, team, *Show sub-tickets* and, in the List, state and sort are saved on the account the moment they are picked in the console (a followed link is not saved) (`TICKET_PICKS`, `frontend/console/app.js:5586-5605`, stored in `preferences.list_defaults.tickets` through `PATCH /auth/me/preferences`). Search text is not kept; *Clear filters* in the List clears them. The ticket List has no *Save as my default* button (other lists keep the 0.83.0 button).
- **Comments (0.80.0, conversation since 0.87.0):** a Comments card with a + button and the count (`frontend/console/app.js:5810-5811`), replacing the page-header *Comment…* action. The rich editor (`commentModal`, `frontend/console/app.js:5481`) offers bold, italic, strikethrough, code, lists and links (Ctrl+B / Ctrl+I, Ctrl+Enter sends); the body is stored as a Markdown subset and the console escapes it before formatting (`richText`, `:5427`). **Replies:** `POST /tickets/{id}/comments` takes `parent_id`; a reply to a reply joins the root's thread, one level deep (`services/ticketing.py:555-584`). **@mentions:** `GET /tickets/mentionable` (`ticket:write`, `api/v1/tickets.py:513`) lists active users; a mention is stored as `@[Name](user:<uuid>)`, each newly mentioned person gets one `ticket.mentioned` notification (an edit notifies only people newly mentioned), a mention of someone outside the organization is refused with 422, and the history records a `mentioned` event (`notify_mentions`, `services/ticketing.py:614-642`). Comments are editable and deletable (`PATCH`/`DELETE /tickets/{id}/comments/{comment_id}`). Your own always; someone else's per the tenant setting `ticket_comments.edit_others` = `own` (default) \| `admins` (`ticket:admin`) \| `everyone` (`GET`/`PUT /tickets/comment-policy`). A deleted comment keeps its row (`deleted_at`); the previous text is in the `comment_edited`/`comment_deleted` ticket events, and every add/edit/delete is in the audit log.
- **Detail card (0.85.0):** the ticket on the left, the device on the right: the asset and every field its sources synced (`loadTicketDevice`, `frontend/console/app.js:4928`, called at `:5822`); a group ticket lists its devices as folds loaded when opened. The *External links* card is gone: Jira/ServiceNow links appear folded under *Next states* only when the ticket was pushed (`:5788-5793`).
- `python -m veyrs group-tickets [--org SLUG] [--backfill] [--apply]` groups the open finding tickets created before 0.80.0 and, with `--backfill`, tickets every finding the policy covers (dry run by default).
- **Ticketing mode** (`organizations.settings["ticketing"]`, `services/ticketing_mode.py`): `internal` or `external`. In external mode `POST /tickets` returns 409 and `POST /findings/{id}/remediation` pushes to the configured ITSM connector (502 on `ItsmError`). The mode is read with `GET /ticketing` (`settings:read`) and switched with `PUT /ticketing` (`settings:admin`, `api/v1/admin.py:325,342`), console `#/admin?tab=ticketing` (see [administration-platform.md](administration-platform.md)). In external mode the console's *Issues* page links its *Configure the connector* step, and the ticketing settings page links its hint, to `#/integrations?tab=itsm` (`frontend/console/app.js:5264,13745`); `itsm` is not one of the Data sources tab keys (`import`, `scanners`, `runs`, `connectors`, `docs`, `:7553`), so the page falls through to its last branch, the ITSM connectors list (`:7813`), with no tab marked active.

| Feature | Endpoint | Permission | Source | Status |
|---|---|---|---|---|
| Create ticket | `POST /tickets` | `ticket:write` | `tickets.py:175` | Implemented |
| Remediation ticket for a finding | `POST /findings/{finding_id}/remediation` | `ticket:write` | `:245` | Implemented |
| List | `GET /tickets` | `ticket:read` | `:290` | Verified |
| Detail | `GET /tickets/{ticket_id}` | `ticket:read` | `:563` | Implemented |
| Transition | `POST /tickets/{ticket_id}/transition` | `ticket:write` | `:619` | Implemented |
| Comment (optional `parent_id` = reply) | `POST /tickets/{ticket_id}/comments` | `ticket:write` | `:656` | Implemented |
| Edit / delete a comment | `PATCH`/`DELETE /tickets/{ticket_id}/comments/{comment_id}` | `ticket:write` + comment policy | `:695`, `:719` | Implemented |
| Comment policy | `GET`/`PUT /tickets/comment-policy` | `ticket:read` / `ticket:admin` | `:531`, `:539` | Implemented |
| People a comment can mention | `GET /tickets/mentionable` | `ticket:write` | `:513` | Implemented |
| Metrics | `GET /tickets-metrics` | `ticket:read` | `:739` | Verified |

Data: `tickets`, `ticket_comments` (with `parent_id` since 0.87.0), `ticket_events`, `ticket_counters`, external links (`integration` models). Tickets, comments and ticket events have no retention rule; `veyrs prune` does not touch them (`services/retention.py:53-96`). Errors: 404; 403 self-approval of a change (`api/v1/tickets.py:629-635`) or comment policy; 409 illegal transition or external mode; 502 connector failure; 422 invalid body, an unknown mention or a bad comment policy value.

## Ticket automation

Creates remediation tickets automatically for qualifying findings (`services/autoticket.py`).

| Feature | Endpoint | Permission | Source | Status |
|---|---|---|---|---|
| Read policy | `GET /tickets/automation` | `ticket:read` | `tickets.py:388` | Implemented |
| Update policy | `PUT /tickets/automation` | `ticket:admin` | `:409` | Implemented |
| Preview | `POST /tickets/automation/preview` | `ticket:read` | `:453` | Implemented |
| Backfill | `POST /tickets/automation/backfill` | `ticket:admin` | `:476` | Implemented |

Defaults: off; minimum risk 70; `require_owner` true. A policy with no threshold, severity or KEV requirement is refused (422). **Since 0.80.0 there is no cap**: no per-hour budget and no backfill ceiling (`limit` is an optional slice); a stored `max_per_run` is ignored and dropped on the next save. Backfill defaults to `dry_run`.

## Workflows

A rule engine: trigger + conditions + ordered steps. Steps have the shape `{"action", "config"}`; there is no free-form code (`services/workflow.py`). Actions: `create_ticket`, `notify`, `transition_finding`, `tag_asset`, `set_priority`, `comment`. Four built-in workflows are installed by `POST /workflows/seed`.

| Feature | Endpoint | Permission | Source | Status |
|---|---|---|---|---|
| List | `GET /workflows` | `workflow:read` | `tickets.py:759` | Verified |
| Action catalogue | `GET /workflows/actions` | `workflow:read` | `:772` | Implemented |
| Create | `POST /workflows` | `workflow:write` | `:788` | Implemented |
| Update | `PATCH /workflows/{workflow_id}` | `workflow:write` | `:813` | Implemented |
| Run history | `GET /workflows/runs` | `workflow:read` | `:835` | Verified |
| Seed built-ins | `POST /workflows/seed` | `workflow:admin` | `:868` | Implemented |

Console: Settings → Policies & automation → **Automation** (`#/automation`, tabs *Automatic tickets*, *Workflows*, *Workflow runs*; `frontend/console/app.js:7160`). The guided builder renders its fields from `GET /workflows/actions` (`describe()`, `services/workflow.py:428`).

### Triggers

`TriggerType` has nine values (`models/workflow.py:24-33`) and each one has an emitter:

| Trigger | Fired by |
|---|---|
| `finding.created` | A new finding (`services/correlation.py:798`) |
| `finding.state_changed` | Any finding transition except moves made by a workflow or by automatic assignment, so a rule cannot re-trigger itself (`services/correlation.py:409-419`) |
| `finding.risk_changed` | A re-score that changes the risk level; score moves inside one level do not fire it (`services/risk.py:175-192`) |
| `intel.kev_added` | A re-score in which the finding's KEV flag turns on (`services/risk.py:177-178`) |
| `sla.warned`, `sla.breached`, `sla.escalated` | The SLA sweep, after it has settled (`services/sla.py:708-713`) |
| `ticket.created` | `POST /tickets` only (`api/v1/tickets.py:239`) |
| `ticket.state_changed` | `POST /tickets/{id}/transition` only (`api/v1/tickets.py:647`) |

`finding.risk_changed` and `intel.kev_added` fire only on a re-score of an existing finding (`fire_workflows and previous is not None`), never on the first score. The two ticket triggers fire only from those two routes: tickets opened by automatic ticketing, by `POST /findings/{id}/remediation` or by a workflow's `create_ticket` step, and moves made by automatic closure or by a group, fire nothing, although the builder's help text for `ticket.created` mentions auto-ticketing and workflows (`TRIGGER_HELP`, `services/workflow.py:298-315`). `manual` and `schedule` are not triggers: there is no run-now route and no per-workflow schedule; rows that already carry them are left untouched and never run (`models/workflow.py:34-37`). The `trigger` field of `WorkflowWrite` is a free string (`api/v1/tickets.py:146`) and create/update validate the steps only (`validate_steps`, `services/workflow.py:443-459`), so a workflow saved with any other trigger name is stored and never runs. Each emitter also calls the registered listeners first (SOAR's `finding.kev` uses this; `services/workflow.py:530-554`).

### Steps and runs

Unknown actions and a `transition_finding` state that is not a `FindingState` are refused with 422 at save time; the state options are derived from `FindingState` (`services/workflow.py:377-380`). Steps run in order; with `stop_on_error` (default true) the first error ends the run. Each execution writes a `workflow_runs` row with the per-step results; `veyrs prune` deletes runs older than `retention_runs_days` (default 180, `services/retention.py:68`).

The `notify` action offers the channels `in_app` and `email` and recipients `assignee`, `asset_owner`, `team:<slug>` or an e-mail address; a step that resolves nobody reports a warning. The `{link}` placeholder of a workflow notification is a relative path, `/findings/<id>` or `/tickets/<id>` (`services/workflow.py:113,121`), not an absolute console address (console routes are `#/findings/...`, `#/tickets/...`).

The built-in set (`BUILTIN_WORKFLOWS`, `services/workflow.py:591`): `kev-internet-immediate` and `critical-risk-ticket` on `finding.created`, `sla-breach-notify` on `sla.breached`, `escalation-notify` (the assignee; the ladder's own targets are notified by the SLA sweep) on `sla.escalated`. Seeding skips slugs that exist.
