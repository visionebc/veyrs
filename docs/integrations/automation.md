---
title: Automation, scheduled jobs and rules
purpose: List every scheduled task and CLI job, and document how the SLA engine, escalation, auto-ticketing and the workflow engine decide and act, including what is and is not wired.
scope: Covers systemd timers, container ticks, the SLA engine's condition grammar and sweep, assignment rules, autoticket and workflow triggers, conditions and actions. The CLI reference is in SYSTEM_MANUAL.md, SLA and escalation behaviour and routes in functional/sla-escalation.md; backup timers are listed only, their procedures are in the recovery docs.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/cli.py, scripts/sync-intel.sh, scripts/send-digest.sh, integrations/systemd/veyrs-intel-sync.timer, infrastructure/systemd/veyrs-digest.timer, infrastructure/systemd/veyrs-updater.path, infrastructure/backup/, docker/tick.sh, docker/compose.yaml, backend/veyrs/services/sla.py, backend/veyrs/services/workflow.py, backend/veyrs/services/autoticket.py, backend/veyrs/services/correlation.py, backend/veyrs/services/ticketing_mode.py, backend/veyrs/api/v1/policies.py, backend/veyrs/api/v1/tickets.py]
related: [functional/sla-escalation.md, integrations/README.md, integrations/threat-intel.md, integrations/notifications.md, integrations/agent.md, SYSTEM_MANUAL.md, DISASTER_RECOVERY.md]
---

# Automation, scheduled jobs and rules

VEYRS has very little scheduled work. The intelligence tick (every minute, its hourly work gated) and the digest tick do almost everything; the optional modules add their own jobs; the rest is event-driven (a finding is created, an import runs) or manual.

## Scheduled tasks

The table is read from the unit files at 0.93.0 (`integrations/systemd/`, `infrastructure/systemd/`, `infrastructure/backup/`). (On 2026-11-17, at 0.39.1, `systemctl list-timers` on the reference application node showed the intel and digest timers only; the other ticks were added later.)

| Unit | Trigger | Runs | What it does | Where |
|---|---|---|---|---|
| `veyrs-intel-sync.timer` | `OnCalendar=minutely` since 0.59.0 (was `hourly` with 600 s jitter), `Persistent=true` | `veyrs-intel-sync.service` (oneshot, no timeout, `User=veyrs` since 0.93.0) then `scripts/sync-intel.sh` | a console refresh if one is queued (`veyrs intel-refresh run-requested`); otherwise the script exits at once unless `veyrs intel-refresh hourly-due` says the last tick started 55+ minutes ago; then `intel-due`, then whichever of `sync-cwe`, `sync-nvd`, `sync-epss`, `sync-kev` are due, then **`run-sla` on every tick**, then **`maintenance`** (dispatch queued notifications, reap agent leases, expire risk acceptances, prune by retention), bracketed by `tick start` / `tick finish` that record the result for `GET /intel/health` | `integrations/systemd/`, installed by `install.sh` |
| `veyrs-digest.timer` | `OnCalendar=hourly`, `RandomizedDelaySec=300`, `Persistent=true` | `veyrs-digest.service` (oneshot, 600 s, `User=veyrs` since 0.93.0) then `scripts/send-digest.sh` | `veyrs digest`: per organization, only if enabled and this is its hour | `infrastructure/systemd/`, installed by `install.sh` |
| `veyrs-updater.path` | `PathExistsGlob=/var/lib/veyrs/update-requests/*.json` | `veyrs-updater.service` | Starts the root updater when the console queues a software update | `infrastructure/systemd/` |
| `veyrs-docker-updater.path` | an update request file | `veyrs-docker-updater.service` | Docker installs: applies an update queued by the console (0.56.0) | `infrastructure/systemd/` |
| `veyrs-jobs.timer` | boot + 45 s, then every 60 s | `veyrs-jobs.service` | `veyrs jobs run-due`: the due jobs of every enabled module (0.47.0) | `infrastructure/systemd/`, installed and enabled by `install.sh` |
| `veyrs-modules-sync.timer` | boot + 30 s, then every 60 s | `veyrs-modules-sync.service` | `veyrs modules sync-units`: starts the workers of enabled modules, stops the others (0.47.0) | same |
| `veyrs-diagnose.timer` | boot + 30 s, then every 60 s | `veyrs-diagnose.service` | `veyrs diagnose collect`: records which units run on this node for Diagnostics (0.50.0) | same |
| `veyrs-tls-sync.timer` | boot + 20 s, then every 30 s | `veyrs-tls-sync.service` | `veyrs tls-sync`: installs the web certificate chosen in the console on this node's nginx | same |
| `veyrs-responder.timer` | boot + 60 s, then every 60 s | `veyrs-responder.service` | `veyrs sentinel-responder`, the only process that writes to a WAF; started only while the `sentinel` module is on | same |
| `veyrs-pgdump.timer` | daily 02:15, 300 s jitter | `veyrs-pgdump.service` | Nightly logical database backup | `infrastructure/backup/`, installed and enabled on the database node only by `install.sh --with-backup-timers` ([Backup and DR](../operations/backup-dr.md#scheduled-logical-backups)) |
| `veyrs-pgverify.timer` | Sundays 04:30, 600 s jitter | `veyrs-pgverify.service` | Weekly proof the backup restores | same |
| `veyrs-replcheck.timer` | boot + 5 min, then every 15 min | `veyrs-replcheck.service` | Checks the standby is replicating | same |

Since 0.93.0 the intel and digest services run as the `veyrs` service account with the systemd hardening of `veyrs-api.service` (they ran as `root`); systemd hands them the settings of `.env` and `.env.api`, and they need nothing on disk but `/opt/veyrs/var` (`integrations/systemd/veyrs-intel-sync.service`, `infrastructure/systemd/veyrs-digest.service`). CLI commands, timers and workers log the API's JSON format on stderr (`setup_cli_logging`, `observability.py:86-94`); stdout stays the command's answer.

The first two are **ticks, not schedules**: the cadence lives in the database (`organizations.settings.intel_schedule` and `.digest`), so changing it in the console takes effect without editing systemd. `install.sh --skip-timers` leaves both out; `install.sh` leaves a timer that an operator disabled switched off on re-run.

`run-sla` and `maintenance` have no unit of their own. They are the last steps of `sync-intel.sh`, so they run hourly **even when no feed is due**, because SLA deadlines elapse with the wall clock, not with intelligence. If the intel timer is disabled on a node, so is the SLA sweep. On a multi-node install the intel timer is meant to run on **one** node and sit installed-but-disabled on the others (`install.sh` preserves that choice on re-run).

On 2026-11-17 the reference node's sweep printed lines such as `checked 1972 · warned 10 · breached 4 · escalated 0` per tick.

### Containers

Container stacks replace each timer with a loop, `docker/tick.sh <label> <interval seconds> <max jitter seconds> <command>`: compose service `intel` (`60 5` since 0.59.0, runs `scripts/sync-intel.sh`) and `digest` (`3600 300`, runs `scripts/send-digest.sh`), both in compose profile `workers`, plus `jobs` (`60 5`, `veyrs jobs run-due`, profile `workers`) and `tls` (`30 0`, `veyrs tls-sync --container`) (`docker/compose.yaml:462-614`). The loop never exits on a failed run (a restart storm would hammer NVD's rate limit); it logs `FAILED` and takes the next tick. The container runs **the same script** as the host timer; the feed order is defined once.

### Settings → Sync schedule (0.107.0)

*Settings → Platform → Sync schedule* (`#/admin?tab=schedule`) lists everything VEYRS
reads on its own; `GET /api/v1/system/schedule` answers the same. The service is
`services/sync_schedule.py`: it only reads the interval each connection stores, so
an interval is changed in one place, the page that *Edit* opens.

| Rows | Interval | Read by | Shown to |
|---|---|---|---|
| Asset sources (not uploads) | *Sync automatically*, hours | hourly tick, `veyrs asset-sources sync-due` | `importer:read` |
| CWE, NVD, EPSS, KEV | the one in force: the tightest of all organizations | hourly tick, `veyrs sync-<feed>` | `intel:read` |
| Scanner connectors | *Sync automatically*, hours | hourly tick, `veyrs connectors sync-due` | `importer:read` |
| ITSM connectors (Jira, ServiceNow) | *Sync automatically*, hours | hourly tick, `veyrs connectors sync-due` | `ticket:read` |
| Intelligence sources (`intel_plus`) | minutes | hourly tick, `veyrs intel-sources sync --due` | `intel:read` |
| Threat intelligence feeds, XDR, identity directories, cloud clusters | each its own | module jobs, every minute to every 15 minutes | the module's `:read` |
| RSS and CERT sources | none: nothing reads them, articles arrive through `POST /intel/articles` | nothing | `intel:read` |

Status, decided by the server: *Failed* (the last attempt; the reason is under
it), *Late* (two hours overdue: the worker is not running), *Not configured* (no
template, no allowed scans or no credential), *Running*, *Not read yet*, *On
time*, *Only by hand*, *Off*. Problems come first. A switched-off module adds no
rows. A team-scoped identity gets 403: the list covers the whole organization.
A notice appears when the hourly tick itself has stopped.

Tests: `tests/test_sync_schedule_01070.py`.

### What runs only when called

`recompute-risk`, `import-inventory`, an upload to a `file` asset source, the refresh of one ticket (`POST /integrations/links/{id}/refresh`) and any connection set to *Only by hand*. Agent lease reaping, notification dispatch, risk-acceptance expiry, late-CVE relinking and retention pruning run from the hourly tick (`veyrs maintenance`); their routes remain for on-demand use. See the warnings in [Agent](agent.md#job-lifecycle) and [Notifications](notifications.md#how-a-notification-is-produced-and-delivered).

## The `veyrs` CLI

Every command, its options and its use are documented once, in the [System manual's command-line reference](../SYSTEM_MANUAL.md#3-command-line-reference). The ones the ticks call are named in the table above.

## SLA engine

An SLA policy is data (`sla_policies`), evaluated by `services/sla.py`. How the deadline, the warning, policy selection, business hours, tenant seeding and the `/policies/sla` routes behave is documented in [SLA, escalation and assignment policies](../functional/sla-escalation.md); this section keeps the engine's condition grammar and the sweep.

- **Conditions** are a flat AND map over this context: `severity, kev, cvss, epss, risk, exposure, asset_criticality, environment, asset_type`. List values match any (case-insensitive), booleans match exactly, `min_<field>` and `max_<field>` are numeric gates where a **missing value does not match** (an unscored finding falls through to a looser policy instead of inheriting a 4-hour deadline).

Built-in policies as defined in `BUILTIN_SLA_POLICIES`:

| Slug | Priority | Conditions | Remediate within |
|---|---|---|---|
| `critical-kev-internet` | 10 | `kev` true and `exposure` internet | 4 h (warn at 50 %) |
| `critical` | 20 | severity critical | 24 h |
| `high` | 30 | severity high | 7 days |
| `medium` | 40 | severity medium | 30 days |
| `low` | 50 | severity low | 90 days |
| `default` | 1000 | none, default | 90 days |

### The sweep

`evaluate_findings` (run by `run-sla`, and on demand by `POST /policies/sla/evaluate`, `sla:write`, narrowed to the caller's team scope) visits every open finding (`OPEN_STATES`, which includes `remediated` and `verification`, so a finding keeps its clock until it is verified). For each it: applies a policy if none is set; marks **breached** once `now > due` (event `breached`, workflow `sla.breached`); otherwise at `warn_at_percent` records **warned** once (workflow `sla.warned`); then raises the **escalation level**, notifying the level's resolved recipients. `SlaEvent` rows record `set`, `warned`, `breached`, `escalated`, `escalation_recomputed`, `met`. Workflows fire after the whole sweep has settled. The sweep is idempotent.

### Escalation ladders

Ladder semantics (absolute offsets from the SLA deadline), the recipients each `notify` target resolves to and the org-admin fallback are documented in [SLA and escalation](../functional/sla-escalation.md#who-is-notified-at-each-escalation-level). The built-in `standard` ladder: level 1 after 4 h (`team`), 2 after 8 h (`team_manager`), 3 after 24 h (`security_manager`), 4 after 48 h (`ciso`); levels must be unique. The sweep queues `sla.escalated` when a level is first reached; the built-in `escalation-notify` workflow notifies the assignee, who is excluded from the ladder notice (`services/sla.py`, `resolve_escalation_recipients`).

## Assignment rules

`POST`/`GET /policies/assignment` (`finding:read`/`finding:write`) define first-match rules (`assignment_rules`, ascending `priority`) that route a new finding to a team or user. Conditions use the same flat grammar as workflows (below); an unknown field never matches. `POST /policies/assignment/test` evaluates a context without saving. Assignment runs inside `process_finding`, before the SLA and ticket policy.

## Auto-ticketing

`services/autoticket.py` opens remediation tickets without a human. **On by default for every open finding since 0.112.0**; off while an external system owns the tickets. A saved policy keeps its values. The pass after every CVE refresh covers the findings that already exist; *Tickets → Sync with CVE* runs it on demand.

| Setting (`organizations.settings.auto_ticket`) | Default | Meaning |
|---|---|---|
| `enabled` | true (false in external mode) | The switch. |
| `min_risk_score` | 0 | Floor (0 to 100). `null` means no threshold, refused unless a severity list or `require_kev` exists, or you send `0`. |
| `severities` | `[]` | Empty means "do not filter", not "match nothing". |
| `require_kev` | false | |
| `internet_exposed_only` | false | |
| `require_owner` | false | Owner means the explicit assignment **or** the asset's owning team. |
| ~~`max_per_run`~~ | removed in 0.80.0 | There is no cap: every qualifying finding gets its sub-ticket, grouped under one parent per vulnerability and team. `GET /tickets/automation` still reports `recent_created` over the last `window_minutes` (60) as information. |

One predicate, `matches()`, serves the live hook, the preview and the backfill. The live hook runs at the end of `process_finding` (after scoring, assignment and SLA). A finding earns a ticket only if it is open and meets every condition set. Type is always `remediation` (the only type that de-duplicates per finding, uses the `REM` prefix and advances the finding when resolved), an existing open ticket is reused, and errors never propagate into correlation.

| Route | Permission |
|---|---|
| `GET /tickets/automation` | `ticket:read` |
| `PUT /tickets/automation` | `ticket:admin` |
| `POST /tickets/automation/preview` | `ticket:read`: how many tickets this would create, with a sample |
| `POST /tickets/automation/backfill` | `ticket:admin`: `dry_run` defaults true; no ceiling (optional `limit` slice); reports `eligible`, `capped` and `remaining` |

In external ticketing mode the same code creates issues in the external system ([ITSM](itsm-and-webhooks.md#external-ticketing-mode)). Since 0.80.0 the policy covers every open finding (no threshold, no severity filter, no owner requirement; cap removed). (On 2026-11-17 the reference node had it enabled with threshold 70, the 0.39.1 rule.)

## Workflow engine

A workflow is configuration, not code: a **trigger**, a flat **condition** map and an ordered list of **steps** drawn from a fixed registry. There is no expression evaluator and no tenant-authored code path. Routes (`/workflows`, `workflow:read|write|admin`): list, create, patch, `GET /workflows/actions` (the vocabulary the console builder renders), `GET /workflows/runs`, `POST /workflows/seed`. Steps are validated at save time: an unknown action is refused then, not at 3 a.m.

```json
{"slug": "kev-internet-immediate", "trigger": "finding.created",
 "conditions": {"kev": true, "exposure": ["internet"]},
 "steps": [{"action": "create_ticket", "config": {"ticket_type": "remediation"}},
           {"action": "notify", "config": {"event": "finding.created", "to": ["assignee", "asset_owner"]}}],
 "stop_on_error": true}
```

Step parameters live under `config` (never `params`: an old console example used the wrong key and ran every step with empty configuration).

### Triggers

`trigger` is stored as free text and the console builder offers exactly the triggers below, all of which fire. (A workflow saved with any other string, for example the former `manual` and `schedule`, is accepted and never runs.)

| Trigger | Fired by | Status |
|---|---|---|
| `finding.created` | `correlation.process_finding` for a newly created finding | Implemented (on 2026-11-17 the reference node showed 9 runs each for the two `finding.created` built-ins) |
| `sla.warned`, `sla.breached`, `sla.escalated` | the SLA sweep | Implemented (on 2026-11-17 the reference node showed 1,529 and 6,741 runs for the built-ins) |
| `ticket.created` | `POST /tickets` (`api/v1/tickets.py:279`), `POST /findings/{id}/remediation` when it opens a ticket (`:330`) and auto-ticketing (`services/autoticket.py:305`); a ticket a workflow opens does not fire it, so a rule cannot trigger itself | Implemented (an enum member since 0.41.0, so the builder offers it) |
| `ticket.state_changed` | `POST /tickets/{id}/transition` (`api/v1/tickets.py:715`); automatic moves (closed with its finding or its group, synced from an ITSM) do not fire it | Implemented |
| `finding.state_changed` | `correlation.transition`, for every move except those made by a workflow or by automatic assignment (so a rule cannot trigger itself). `extra`: `previous_state`, `state` | Implemented in 0.41.0 |
| `finding.risk_changed` | `risk.score_finding` when a re-score changes the risk **level**; not for a finding's first score. `extra`: `previous_level`, `level`, `previous_score`, `score` | Implemented in 0.41.0 |
| `intel.kev_added` | `risk.score_finding` when an already scored finding's KEV flag turns on. `extra`: `previous_level` | Implemented in 0.41.0 |

`manual` and `schedule` were listed in the builder but nothing ever fired them (there is no run-now route and no per-workflow schedule), so they were **removed from the builder in 0.41.0** rather than half-implemented. Existing rows that carry them are untouched and still never run.

### Conditions

`correlation.rule_matches`: every key must match (AND). A key absent from the context makes the rule **not** match, so a typo cannot silently widen scope. A list value means "any of"; a list in the context (`asset_tags`) intersects; strings compare case-insensitively; booleans compare exactly. Available fields for a finding trigger: `trigger, severity, risk_level, risk_score, kev, epss, cvss, state, sla_breached, escalation_level, exposure, asset_criticality, environment, asset_type, asset_tags`; for a ticket: `ticket_type, ticket_state, ticket_priority`; plus anything in the trigger's `extra` (`overdue_hours`, `percent_used`, `level`, `notify`, `previous_state`, `state`).

### Actions

Registered in `workflow.ACTIONS`; the same file describes them for the builder (`ACTION_SCHEMA`) and asserts the two registries agree at import.

| Action | `config` | Behaviour |
|---|---|---|
| `create_ticket` | `ticket_type` (default `remediation`) | Opens or reuses the remediation ticket; in external mode raises the external issue and leaves the later ticket steps skipped. Only `remediation` de-duplicates and advances the finding. |
| `notify` | `to` (`assignee`, `asset_owner`, `team:<slug>`, an e-mail address; default `["assignee"]`), `channels` (`in_app`, `email`, `webhook`; default in_app and email), `event` (template; default the trigger name) | Queues notifications. No recipients resolved is a **warning** step, not silence. `webhook` (0.93.0) queues one row per enabled endpoint subscribed to the event, once per step whatever the recipients ([outbound webhooks](../functional/notifications-digest.md#outbound-webhooks)). |
| `transition_finding` | `state` (required) | Advances the finding through its state machine; an illegal move is a step error, not forced. |
| `tag_asset` | `tags` | Adds tags to the asset; never removes. |
| `set_priority` | `priority` (`critical`, `high`, `medium`, `low`) | On the ticket in context; skipped if none. Put after `create_ticket`. |
| `comment` | `body` (placeholders in braces), `internal` (default true) | Adds a ticket comment. Unknown placeholders render empty. |

Each trigger evaluation fires every enabled matching definition in creation order, each with a fresh context. A run is recorded in `workflow_runs` with per-step results and status `succeeded` or `failed`; `stop_on_error` (default true) halts at the first error. The built-in set (`POST /workflows/seed`, idempotent): `kev-internet-immediate`, `critical-risk-ticket`, `sla-breach-notify`, `escalation-notify`.

### Plugins and extension points

There is no plugin loader: no entry points, no dynamic import. Extension is by adding code to a registry, listed in [Extending](extending.md). Workflow actions in particular are reviewed Python functions on purpose.

## Sources

- Timers: `integrations/systemd/`, `infrastructure/systemd/`, `infrastructure/backup/`, `docker/tick.sh`; live `systemctl list-timers`, `journalctl -u veyrs-intel-sync`.
- CLI: `cli.py` (`main`, `:857`).
- SLA: `services/sla.py` (`evaluate_findings`, `resolve_escalation_recipients`, `recompute_escalation`); retention `services/retention.py`; tick `services/tick.py`; policies API `api/v1/policies.py`.
- Autoticket: `services/autoticket.py`; workflows `services/workflow.py`; trigger call sites `services/sla.py` (`sla.*`), `services/correlation.py` (`finding.created`, `finding.state_changed`), `services/risk.py` (`finding.risk_changed`, `intel.kev_added`), `api/v1/tickets.py` (`ticket.*`).
