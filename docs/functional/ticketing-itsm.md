---
title: Ticketing, automation and workflows
purpose: Document the internal ticket system, external ITSM mode, automatic ticket creation and the workflow engine.
scope: Tickets, ticket automation, ticket metrics and workflows; ITSM connector internals are in integrations.md, notifications in notifications-digest.md.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/api/v1/tickets.py, backend/veyrs/api/v1/admin.py, backend/veyrs/services/ticketing.py, backend/veyrs/services/ticketing_mode.py, backend/veyrs/services/autoticket.py, backend/veyrs/services/workflow.py, backend/veyrs/services/correlation.py, backend/veyrs/services/risk.py, backend/veyrs/services/sla.py, backend/veyrs/services/retention.py, backend/veyrs/models/workflow.py, backend/veyrs/cli.py, frontend/console/app.js]
related: [functional/integrations.md, functional/notifications-digest.md, functional/sla-escalation.md, api/reference/ticketing.md]
---

# Ticketing, automation and workflows

## Tickets

- Types and reference prefixes: INC, PRB, CHG, REQ, REM, EXC (`services/ticketing.py`).
- Each type has its own transition graph. `change` tickets require approval; a requester cannot approve their own change without `ticket:admin` (`api/v1/tickets.py:692-697`).
- Resolving a remediation (REM) ticket advances its finding to `remediated`.
- **Groups and sub-tickets (0.80.0):** a finding's remediation ticket is a sub-ticket of one parent per (vulnerability, team) (`attributes.group = true`, no finding of its own; `ticketing.attach_to_group`). The parent's title counts the assets, its priority is the highest and its deadline the nearest of its open sub-tickets. Resolving or cancelling the parent does the same to its open sub-tickets; the last sub-ticket closing resolves the parent (cancelled if none was resolved); a sub-ticket reopened reopens a resolved parent.
- **Automatic closure (0.80.0):** when the finding closes, its open sub-ticket closes with the reason, logged as `closed_by_finding`. Evidence of a fix (`correlation.observe_fix`: a re-import that no longer sees it, the installed version leaving the CVE's range, a verified change) and the finding moving to `verified`/`closed` resolve it; `false_positive` and `duplicate` cancel it. The reason names the new version, or the scanner and the number of scans without the finding.
- **Risk accepted (0.108.0):** when the risk of the finding is accepted, its sub-ticket moves to `risk_accepted` with the reason and stops its deadline; the parent moves there when no sub-ticket is open (`close_for_finding`, `_after_transition`, `services/ticketing.py`). An upgrade or the removal of the asset resolves it; the end or the withdrawal of the acceptance reopens it (`resume_for_finding`). Only the finding moves a ticket in or out of the state: by hand it can be resolved, nothing else (409). `GET /tickets` adds `children_accepted`, `accepted_controls` and `accepted_until`.
- **Board (0.80.0; default view since 0.82.0):** `#/tickets` opens the board; the table is *List* (`#/tickets?view=list`) and old `#/ticket-board` links still open the board (`frontend/console/app.js:6871-6885`, `:5920`). One column per state (Open, In progress, On hold, Verifying, Risk accepted, Done, Cancelled; Change has its own approval columns) with each state's meaning, quick filters (search, type tabs, priority, team, device, *Show sub-tickets*, *Hide accepted risk*), groups only unless *Show sub-tickets*. A card moves only to a column its `allowed_transitions` permit.
- **Remembered picks (0.84.0):** Board/List, type, priority, team, device, *Show sub-tickets* and, in the List, state and sort are saved on the account the moment they are picked in the console (a followed link is not saved) (`TICKET_PICKS`, `frontend/console/app.js:6453-6473`, stored in `preferences.list_defaults.tickets` through `PATCH /auth/me/preferences`). Search text is not kept; *Clear filters* in the List clears them. The ticket List has no *Save as my default* button (other lists keep the 0.83.0 button).
- **Search (0.113.0):** `q` on `GET /tickets` matches the reference, the title or the device (name, hostname, FQDN, address, alias), and each ticket returns `asset_aliases`. With `top_level` (the board, or *Hide sub-tickets*) a device finds the group that holds its sub-ticket.
- **Device filter (0.114.0):** a search box on the board and the List (`deviceBox`, `wireDeviceBox`, `frontend/console/app.js`; `asset:read`) that lists 20 devices of `GET /assets?q=&team_id=` at a time: with a team chosen, only the devices that team owns. The choice is `asset_id` on `GET /tickets`, applied together with `assigned_team_id` and every other filter. A group has no device of its own, so with `asset_id` the sub-tickets are returned even with `top_level`, and the board hides *Show sub-tickets*. Choosing a team that does not own the device clears the device. A ticket reassigned by hand to a team that does not own its device is found with *Any team*. Tests: `tests/test_ticket_device_filter_01140.py`.
- **Comments (0.80.0, conversation since 0.87.0):** a Comments card with a + button and the count (`frontend/console/app.js:6796-6797`), replacing the page-header *Comment…* action. The rich editor (`commentModal`, `frontend/console/app.js:6348`) offers bold, italic, strikethrough, code, lists and links (Ctrl+B / Ctrl+I, Ctrl+Enter sends); the body is stored as a Markdown subset and the console escapes it before formatting (`richText`, `:5615`). **Replies:** `POST /tickets/{id}/comments` takes `parent_id`; a reply to a reply joins the root's thread, one level deep (`services/ticketing.py:594-623`). **@mentions:** `GET /tickets/mentionable` (`ticket:write`, `api/v1/tickets.py:574`) lists active users; a mention is stored as `@[Name](user:<uuid>)`, each newly mentioned person gets one `ticket.mentioned` notification (an edit notifies only people newly mentioned), a mention of someone outside the organization is refused with 422, and the history records a `mentioned` event (`notify_mentions`, `services/ticketing.py:653-681`). Comments are editable and deletable (`PATCH`/`DELETE /tickets/{id}/comments/{comment_id}`). Your own always; someone else's per the tenant setting `ticket_comments.edit_others` = `own` (default) \| `admins` (`ticket:admin`) \| `everyone` (`GET`/`PUT /tickets/comment-policy`). A deleted comment keeps its row (`deleted_at`); the previous text is in the `comment_edited`/`comment_deleted` ticket events, and every add/edit/delete is in the audit log.
- **Detail card (0.85.0):** the ticket on the left, the device on the right: the asset and every field its sources synced (`loadTicketDevice`, `frontend/console/app.js:5622`, called at `:6026`); a group ticket lists its devices as folds loaded when opened. The *External links* card is gone: Jira/ServiceNow links appear folded under *Next states* only when the ticket was pushed (`:5990-5995`).
- `python -m veyrs group-tickets [--org SLUG] [--backfill] [--apply]` groups the open finding tickets created before 0.80.0 and, with `--backfill`, tickets every finding the policy covers (dry run by default).
- **Ticketing mode** (`organizations.settings["ticketing"]`, `services/ticketing_mode.py`): `internal` or `external`. In external mode `POST /tickets` returns 409 and `POST /findings/{id}/remediation` pushes to the configured ITSM connector (502 on `ItsmError`). The mode is read with `GET /ticketing` (`settings:read`) and switched with `PUT /ticketing` (`settings:admin`, `api/v1/admin.py:328,345`), console `#/admin?tab=ticketing` (see [administration-platform.md](administration-platform.md)). In external mode the console's *Issues* page links its *Configure the connector* step, and the ticketing settings page links its hint, to `#/integrations?tab=connectors`, the ITSM connectors tab of Data sources (tab keys `import`, `scanners`, `runs`, `connectors`, `docs`), which opens with that tab marked active.

| Feature | Endpoint | Permission | Source | Status |
|---|---|---|---|---|
| Create ticket | `POST /tickets` | `ticket:write` | `tickets.py:215` | Implemented |
| Remediation ticket for a finding | `POST /findings/{finding_id}/remediation` | `ticket:write` | `:263` | Implemented |
| List | `GET /tickets` | `ticket:read` | `:313` | Verified |
| Detail | `GET /tickets/{ticket_id}` | `ticket:read` | `:591` | Implemented |
| Transition | `POST /tickets/{ticket_id}/transition` | `ticket:write` | `:647` | Implemented |
| Comment (optional `parent_id` = reply) | `POST /tickets/{ticket_id}/comments` | `ticket:write` | `:684` | Implemented |
| Edit / delete a comment | `PATCH`/`DELETE /tickets/{ticket_id}/comments/{comment_id}` | `ticket:write` + comment policy | `:723`, `:747` | Implemented |
| Comment policy | `GET`/`PUT /tickets/comment-policy` | `ticket:read` / `ticket:admin` | `:559`, `:567` | Implemented |
| People a comment can mention | `GET /tickets/mentionable` | `ticket:write` | `:538` | Implemented |
| Metrics | `GET /tickets-metrics` | `ticket:read` | `:767` | Verified |

Data: `tickets`, `ticket_comments` (with `parent_id` since 0.87.0), `ticket_events`, `ticket_counters`, external links (`integration` models). Tickets, comments and ticket events have no retention rule; `veyrs prune` does not touch them (`services/retention.py:57-100`). Errors: 404; 403 self-approval of a change (`api/v1/tickets.py:673-679`) or comment policy; 409 illegal transition or external mode; 502 connector failure; 422 invalid body, an unknown mention or a bad comment policy value. Since 0.93.0 `POST /tickets` accepts only the `TicketType` values (`incident`, `problem`, `change`, `service_request`, `remediation`, `exception`) as `ticket_type` and `critical`, `high`, `medium`, `low` as `priority` (422 otherwise; a longer string used to be a 500), and `POST /tickets` and `POST /tickets/{id}/transition` answer with the same derived fields as a list row (`allowed_transitions`, `is_group`, `children_total`, `children_open`) instead of their defaults.

## Ticket automation

Creates remediation tickets automatically for qualifying findings (`services/autoticket.py`).

| Feature | Endpoint | Permission | Source | Status |
|---|---|---|---|---|
| Read policy | `GET /tickets/automation` | `ticket:read` | `tickets.py:446` | Implemented |
| Update policy | `PUT /tickets/automation` | `ticket:admin` | `:434` | Implemented |
| Preview | `POST /tickets/automation/preview` | `ticket:read` | `:478` | Implemented |
| Backfill | `POST /tickets/automation/backfill` | `ticket:admin` | `:501` | Implemented |

Defaults (0.112.0): on for every open finding (minimum risk 0, `require_owner` false); off while an external system owns the tickets (`ticketing_mode`). A policy somebody saved keeps its values. A policy with no threshold, severity or KEV requirement is refused (422). **Since 0.80.0 there is no cap**: no per-hour budget and no backfill ceiling (`limit` is an optional slice); a stored `max_per_run` is ignored and dropped on the next save. Backfill defaults to `dry_run`; it works in transactions of 500 findings, one run at a time per organization.

**Sync with CVE (0.112.0):** button on the board and the list of *Tickets*, and on *Threat intel feeds → Schedule* (`ticket:admin`, internal mode). It counts the open findings without a ticket and those the saved rules leave out, asks, then calls the backfill; the ticked box also saves the policy that covers every finding.

**Ticket and CVE (0.112.0):** `GET /tickets` and `GET /tickets/{id}` return `cve_id`, and `vulnerability_id` filters the list. The list has a *CVE* column, and the pages of a vulnerability and of a CVE list their tickets.

**Scheduled pass (0.108.0):** the hourly tick runs `autoticket.sweep` as its last step (`auto-tickets`, `services/tick.py`), after the feeds, the asset sources and the SLA. With the policy on it opens a ticket for each qualifying finding that has none; `consider` still opens one the moment a finding is processed. It never opens a second ticket for a finding, nor one again that a person cancelled. Since 0.112.0 the pass also runs at the end of a refresh asked for in the console (`tick.after_feeds`). The result is in `last_sweep` of `GET /tickets/automation` and on the *Automatic tickets* tab.

## Workflows

A rule engine: trigger + conditions + ordered steps. Steps have the shape `{"action", "config"}`; there is no free-form code (`services/workflow.py`). Actions: `create_ticket`, `notify`, `transition_finding`, `tag_asset`, `set_priority`, `comment`. Four built-in workflows are installed by `POST /workflows/seed`.

| Feature | Endpoint | Permission | Source | Status |
|---|---|---|---|---|
| List | `GET /workflows` | `workflow:read` | `tickets.py:827` | Verified |
| Action catalogue | `GET /workflows/actions` | `workflow:read` | `:800` | Implemented |
| Create | `POST /workflows` | `workflow:write` | `:816` | Implemented |
| Update | `PATCH /workflows/{workflow_id}` | `workflow:write` | `:841` | Implemented |
| Run history | `GET /workflows/runs` | `workflow:read` | `:863` | Verified |
| Seed built-ins | `POST /workflows/seed` | `workflow:admin` | `:896` | Implemented |

Console: Settings → Policies & automation → **Automation** (`#/automation`, tabs *Automatic tickets*, *Workflows*, *Workflow runs*; `frontend/console/app.js:8227`). The guided builder renders its fields from `GET /workflows/actions` (`describe()`, `services/workflow.py:440`).

### Triggers

`TriggerType` has nine values (`models/workflow.py:24-33`) and each one has an emitter:

| Trigger | Fired by |
|---|---|
| `finding.created` | A new finding (`services/correlation.py:861`) |
| `finding.state_changed` | Any finding transition except moves made by a workflow or by automatic assignment, so a rule cannot re-trigger itself (`services/correlation.py:427-437`) |
| `finding.risk_changed` | A re-score that changes the risk level; score moves inside one level do not fire it (`services/risk.py:175-192`) |
| `intel.kev_added` | A re-score in which the finding's KEV flag turns on (`services/risk.py:177-178`) |
| `sla.warned`, `sla.breached`, `sla.escalated` | The SLA sweep, after it has settled (`services/sla.py:723-728`) |
| `ticket.created` | A person (`POST /tickets`, `POST /findings/{id}/remediation`) or automatic ticketing (the live hook and the backfill, `_fire_ticket_created` in `services/autoticket.py`), internal mode only; not a workflow's own `create_ticket` step |
| `ticket.state_changed` | `POST /tickets/{id}/transition` only (`api/v1/tickets.py`) |

`finding.risk_changed` and `intel.kev_added` fire only on a re-score of an existing finding (`fire_workflows and previous is not None`), never on the first score. The ticket triggers follow the rule of `finding.state_changed` (since 0.93.0): what a person or automatic ticketing does fires them, what a workflow does does not, so a rule cannot re-trigger itself. Tickets opened by a workflow's `create_ticket` step, and ticket moves made by automatic closure (with the finding, with the group) or by an ITSM sync, fire nothing; the builder's help text (`TRIGGER_HELP`, `services/workflow.py`) says so. `manual` and `schedule` are not triggers: there is no run-now route and no per-workflow schedule; rows that already carry them are left untouched, still listed, and never run (`models/workflow.py:34-37`). Since 0.93.0 the `trigger` field of `WorkflowWrite` must be one of the nine `TriggerType` values; any other name is refused with 422 on create and update, so a workflow can no longer be saved with a trigger nothing fires. Each emitter also calls the registered listeners first (SOAR's `finding.kev` uses this; `services/workflow.py:554-573`).

### Steps and runs

Unknown actions and a `transition_finding` state that is not a `FindingState` are refused with 422 at save time; the state options are derived from `FindingState` (`services/workflow.py:386-392`). Steps run in order; with `stop_on_error` (default true) the first error ends the run. Each execution writes a `workflow_runs` row with the per-step results; `veyrs prune` deletes runs older than `retention_runs_days` (default 180, `services/retention.py:72`).

The `notify` action offers the channels `in_app`, `email` and (since 0.93.0) `webhook` -- one signed POST to every enabled outbound webhook subscribed to the step's event ([notifications-digest.md](notifications-digest.md#outbound-webhooks)) -- and recipients `assignee`, `asset_owner`, `team:<slug>` or an e-mail address; a step that resolves nobody reports a warning. The `{link}` placeholder of a workflow notification (and of the `ticket.mentioned` notice) is the console address of the finding or ticket (`notifications.console_link`): `<VEYRS_PUBLIC_BASE_URL>/#/findings/<id>` or `/#/tickets/<id>` when the public base URL is set, otherwise the relative `/#/findings/<id>` / `/#/tickets/<id>` (since 0.93.0; before, the bare `/findings/<id>` that the console does not route).

The built-in set (`BUILTIN_WORKFLOWS`, `services/workflow.py:608`): `kev-internet-immediate` and `critical-risk-ticket` on `finding.created`, `sla-breach-notify` on `sla.breached`, `escalation-notify` (the assignee; the ladder's own targets are notified by the SLA sweep) on `sla.escalated`. Seeding skips slugs that exist.
