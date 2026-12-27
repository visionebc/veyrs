---
title: SLA, escalation and assignment policies
purpose: Document how remediation deadlines, warnings, escalation levels and automatic assignment are defined and evaluated.
scope: The `/policies/*` API and `services/sla.py`; ticketing and notifications are in their own documents.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/api/v1/policies.py, backend/veyrs/api/v1/vuln_schemas.py, backend/veyrs/services/sla.py, backend/veyrs/services/tenant_defaults.py, backend/veyrs/services/notifications.py, backend/veyrs/services/retention.py, backend/veyrs/models/sla.py, backend/veyrs/cli.py, scripts/sync-intel.sh, frontend/console/app.js]
related: [functional/vulnerability-management.md, functional/notifications-digest.md, functional/remediation-fix-plans.md, api/reference/policies.md]
---

# SLA, escalation and assignment policies

Console: Settings → Policies & automation → **SLA & Policies** (`#/policies`, tabs *SLA policies*, *Escalation*, *Assignment rules*, *Risk profiles*, *SLA events*, *Upgrade paths*; `frontend/console/app.js:2276-2283`). SLA policies are created, edited and deleted there (`slaPolicyForm`, since 0.97.2; `PATCH /policies/sla/{id}` takes the whole policy).

## How SLA works

- The clock starts at detection. Enabled policies are tried in `priority` order, then `created_at`; the first whose conditions match, or the first flagged default, wins; with neither, the last one (the loosest) applies (`resolve_policy`, `services/sla.py:240-258`).
- Built-in policies (`BUILTIN_SLA_POLICIES`, `services/sla.py:67-96`): 4 h for KEV on an internet-facing asset, then critical 24 h, high 7 d, medium 30 d, low 90 d and the default 90 d.
- Business-hours mode counts Mon-Fri 09:00-17:00 UTC.
- A warning fires once at `warn_at_percent` of the window (default 75; 50 for the built-in KEV policy).
- **The deadline is counted from detection; escalation is counted from the deadline.** Escalation levels are absolute offsets from `sla_due_at` (defaults 4, 8, 24, 48 h *after the deadline*): level 0 until the deadline passes, level N once the `after_hours` of N have elapsed past it. Before 0.41.0 they were counted from detection, so every finding with a ladder reached level 4 within 48 h of being seen, whatever its deadline. A finding is never escalated while it is on time.
- Each level's `notify` target is resolved to people and notified when the level is first reached (see "Who is notified"). The finding's assigned user is notified by the built-in `escalation-notify` workflow, not twice.
- **Defaults for a new tenant:** `veyrs bootstrap` (the only code path that creates an organization) seeds the built-in SLA policies, the `standard` ladder and the built-in risk profiles when the tenant has none of the built-in SLA policies (`cli.py:449-460`, `services/tenant_defaults.py:32-38`). A tenant that already has policies keeps exactly what it has; `veyrs seed-defaults --org <slug>` lists what is missing and `--apply` adds it, matched by slug, never editing a row.
- `PATCH /policies/sla/{id}` re-applies deadlines to all open findings unless `reapply=false`. A `set` SLA event is written only for a finding whose policy or deadline changed (since 0.98.4; before, every save wrote one per open finding). When the new deadline is in the future, the breach flag and the escalation level are cleared (since 0.98.6), so the finding is on time again and breaches and escalates against the new deadline; past `breached` and `escalated` events stay in the log.
- The periodic sweep is the CLI command `veyrs run-sla` over every active organization, called on every hourly tick from `scripts/sync-intel.sh:161`; `POST /policies/sla/evaluate` sweeps the caller's own scope only.
- Since 0.80.0 the sweep also moves ticket deadlines with their finding's SLA (`ticketing.sync_due_dates`, called from `services/sla.py:891`); before, `sync_due_dates` existed but nothing called it.
- Policy writes are refused for team-scoped principals.
- `triage_within_hours` and `verify_within_hours` are columns of `sla_policies` (`models/sla.py:45-46`), writable through the policy API (`api/v1/vuln_schemas.py:632-633`) and set on some built-ins, but no deadline, warning or escalation reads them; only `remediate_within_hours` drives the deadline (`apply_sla`, `services/sla.py:313-348`).

## Who is notified at each escalation level

`notify` on a ladder level is a target name (or a list of names). They resolve from the existing models (`resolve_escalation_recipients`, `services/sla.py:456-538`):

| Target | People |
|---|---|
| `team` | Active members of the finding's assigned team |
| `team_manager` | `Team.manager_id` of the assigned team |
| `security_manager` | Users holding the `security-manager` role |
| `ciso` | Users holding a role with slug `ciso` (define it as a custom role; there is no built-in one) |
| `org_admin` | Users holding `org-admin` |
| `asset_owner`, `assignee` | The asset's owner; the finding's assigned user and team |
| `role:<slug>`, `team:<slug>`, `user:<email>`, a bare e-mail | That role's holders, that team's members, that person or address |

Role grants count only when organization-wide (a grant narrowed to one team does not make someone *the* security manager). `EscalationPolicy.targets` overrides a name with an explicit list of user ids or e-mails (`{"ciso": ["ciso@example.com"]}`).

Names that resolve to nobody are recorded as `unresolved` on the `escalated` SLA event and logged as a warning. When the whole level resolves to nobody, the notice goes to the organization's `org-admin` users and the event records `fallback: true`. Notices are `sla.escalated` notifications (in-app and e-mail; `sla.breached` and `sla.escalated` cannot be muted, `UNMUTABLE_EVENTS`, `services/notifications.py:43`) through the normal pipeline; the hourly tick dispatches the e-mail. The `{link}` in the notice is the console address of the finding (`notifications.console_link`): `<VEYRS_PUBLIC_BASE_URL>/#/findings/<id>` when the public base URL is set, else the relative `/#/findings/<id>` (since 0.93.0; it was the bare `/findings/<id>`, which the console does not route).

## Upgrading to 0.41.0: the one-off recompute

The sweep only moves levels up, so findings stored at level 4 under the old rule would never notify at their real breach. After deploying, run once per installation:

```
veyrs recompute-escalation            # dry run: how many levels would change
veyrs recompute-escalation --apply    # set every open finding to the level its deadline gives, silently
```

It writes one `escalation_recomputed` SLA event per finding that moved, sends nothing, and fires no workflow (`--notify` additionally sends the level notice for findings left above level 0). Without it nothing is wrongly notified either: the new rule never gives a higher level than the old one, and the sweep ignores a stored level that is higher than the computed one.

## When another organization shares these policies (0.101.0)

A platform administrator can make an organization use the SLA policies and
ladders of the main one ([administration](administration-platform.md#feature-settings-shared-by-the-main-organization-01010)).
It then holds a read-only copy: changing a deadline in the main organization
re-dates the open findings of every organization that shares it. The people and
teams a step names are not copied; the security managers of the organization
are notified instead.

## Endpoints

| Feature | Endpoint | Permission | Source | Status |
|---|---|---|---|---|
| List SLA policies | `GET /policies/sla` | `sla:read` | `policies.py:76` | Verified |
| Create | `POST /policies/sla` | `sla:write` | `:88` | Implemented |
| Update (re-apply) | `PATCH /policies/sla/{policy_id}` | `sla:write` | `:114` | Implemented |
| Delete | `DELETE /policies/sla/{policy_id}` | `sla:admin` | `:149` | Implemented |
| Evaluate now | `POST /policies/sla/evaluate` | `sla:write` | `:292` | Implemented |
| Summary | `GET /policies/sla/summary` | `sla:read` | `:310` | Verified |
| Events | `GET /policies/sla/events` | `sla:read` | `:331` | Verified |
| List escalation policies | `GET /policies/escalation` | `escalation:read` | `:170` | Verified |
| Create escalation policy | `POST /policies/escalation` | `escalation:write` | `:184` | Implemented |
| List assignment rules | `GET /policies/assignment` | `finding:read` | `:217` | Verified |
| Create assignment rule | `POST /policies/assignment` | `finding:write` | `:231` | Implemented |
| Test assignment | `POST /policies/assignment/test` | `finding:read` | `:260` | Implemented |

Upgrade-path rules (`/upgrade-path-rules`) are in [remediation-fix-plans.md](remediation-fix-plans.md).

Data: SLA, escalation and assignment policy tables, SLA events, and `findings` (`sla_due_at`, `sla_breached`, `escalation_level`). Errors: 404 unknown policy; 403 team-scoped principal or missing permission; 422 invalid conditions or thresholds. The test body (`AssignmentContext`) is a flat object: any field name, each value a string, number, boolean, null or a list of those; a nested object is refused with 422.

## Data, retention and limits

Escalation policies and assignment rules have create and list routes only (no update or delete; `site/devref/data/routes.json`). Workflow triggers `sla.warned`, `sla.breached`, `sla.escalated` are emitted after the sweep has settled (`trigger` calls, `services/sla.py:723-728`). `veyrs prune` deletes `sla_events` of findings that are no longer open once they are older than `retention_events_days` (default 730; `services/retention.py:88-89`); events of open findings are kept.
