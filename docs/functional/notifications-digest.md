---
title: Notifications and digest
purpose: Document in-app and e-mail notifications, per-user preferences and the periodic digest.
scope: The `/notifications` routes and the notification and digest services; workflow `notify` actions are in ticketing-itsm.md.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/api/v1/tickets.py, backend/veyrs/services/notifications.py, backend/veyrs/services/digest.py, backend/veyrs/services/retention.py, backend/veyrs/models/workflow.py, backend/veyrs/config.py, infrastructure/systemd/veyrs-digest.timer, frontend/console/app.js]
related: [functional/ticketing-itsm.md, functional/sla-escalation.md, api/reference/ticketing.md]
---

# Notifications and digest

## Notifications

Every message is a `Notification` row before any transport runs. Transports are `in_app`, `email` and, since 0.93.0, `webhook` (`TRANSPORTS`, `services/notifications.py`). Locales: en, es, de, fr, it are accepted; built-in templates exist in all five only for `finding.created`; `report.scheduled` has en only and every other built-in event (including `ticket.state_changed` and the 0.87.0 `ticket.mentioned`) has en and es (`BUILTIN_TEMPLATES`, `services/notifications.py:53`). Delivery retries up to 5 attempts; e-mail is held while `notify_email_enabled` is false. **Expiry (0.50.7):** every dispatch marks pending e-mail older than `VEYRS_NOTIFY_EMAIL_MAX_AGE_HOURS` (default 48, `config.py:190`; 0 disables) as `expired`, whether e-mail is held or not, so a held queue no longer grows without bound; in-app notifications never expire (`services/notifications.py:526-544`). The batch is selected `FOR UPDATE SKIP LOCKED`, so the tick, the digest run and the admin dispatch route can overlap without sending a row twice. Without an SMTP relay the tick holds e-mail (`hold_email`): the rows stay `pending` with their attempts untouched. Scheduled-report e-mail attaches the file up to 10 MB (`MAX_ATTACHMENT_BYTES`, `:369`). `UNMUTABLE_EVENTS` (`sla.breached`, `sla.escalated`, `finding.kev_detected`) ignore user mute preferences.

| Feature | Endpoint | Permission | Source | Status |
|---|---|---|---|---|
| My notifications | `GET /notifications` (in-app only, the caller's own; `unread_only`, `page`, `size` 1-200) | authenticated | `tickets.py:951` | Verified |
| Mark read | `POST /notifications/{notification_id}/read` (204) | authenticated | `:948` | Verified |
| Dispatch pending | `POST /notifications/dispatch` | `notification:admin` | `:962` | Verified |
| Read preferences | `GET /notifications/preferences` (every mutable event, plus the `unmutable` list) | authenticated | `:1011` | Verified |
| Write preferences | `PUT /notifications/preferences` (`event`, `email`, `in_app`) | authenticated | `:1035` | Verified |

Data: `notifications`, `notification_preferences`. Errors: 404 unknown notification or another user's; 403 on `PUT /notifications/preferences` for a principal that is not a user; 422 for an unknown event or an event in `UNMUTABLE_EVENTS`.

Console: the bell in the top bar and the **Notifications** page (`#/notifications`) with the tabs Inbox, Preferences and Digest (`NOTIF_TABS`, `frontend/console/app.js:16753`).

Retention: `veyrs prune`, run by the hourly tick, deletes read in-app notifications and sent or failed e-mail rows older than `VEYRS_RETENTION_NOTIFICATIONS_DAYS` (default 90; 0 keeps them) (`services/retention.py:68-71`, `config.py:139`). Unread in-app notifications and pending rows are kept.

### Templates

`render` takes a tenant override from `notification_templates` (same organization, event slug and locale) before the built-in text, then falls back to the English built-in, then to a generic subject with the JSON context (`services/notifications.py`).

Since 0.93.0 an administrator sets overrides through the API (`api/v1/notification_admin.py`, tag *administration*; there is no console editor):

| Operation | Endpoint | Permission |
|---|---|---|
| Events, their variables, the English built-in, this organization's overrides | `GET /notifications/templates` | `notification:read` |
| Set (create or replace) the override of one event in one locale | `PUT /notifications/templates/{event}/{locale}` with `{subject, body}` | `notification:admin` |
| Remove it (the built-in applies again) | `DELETE /notifications/templates/{event}/{locale}` | `notification:admin` |

Validation: `event` must have a built-in template or be a workflow trigger (404 otherwise); `locale` one of en, es, de, fr, it (422); every `{placeholder}` in subject and body must be one of that event's variables -- the placeholders of its built-in templates, or for a trigger without one the workflow context keys (`title`, `asset`, `risk_score`, `risk_level`, `severity`, `due_at`, `percent_used`, `link`, `reference`, `priority`, `state`, `previous_state`, `trigger`) -- and attribute or index access (`{title.x}`, `{title[0]}`), conversions and format specifications (`{title!r}`, `{title:>20}`), positional `{0}`/`{}` and unbalanced braces are refused with 422 naming the available variables (write a literal brace as `{{` or `}}`). The comment body of a workflow step is checked for the same syntax when the workflow is saved. A template saved before this check keeps working; its format specifications are ignored. Each change is audited (`notification_template.put` / `.delete`).

### Outbound webhooks

Since 0.93.0 VEYRS sends outbound webhooks (the `webhook_endpoints` table existed before with no writer and no sender).

- **Management** (`api/v1/notification_admin.py`; console *Settings → Data sources → Webhooks*, `#/integrations?tab=webhooks`, buttons for `notification:admin` only): `GET /notifications/webhooks` (`notification:read`); `POST /notifications/webhooks` with `{slug, name, url, is_enabled, events}`, `PATCH /notifications/webhooks/{id}` (`name`, `url`, `is_enabled`, `events`), `POST /notifications/webhooks/{id}/secret` (new secret) and `DELETE /notifications/webhooks/{id}` (all `notification:admin`, audited as `webhook.*`). `url` must be http(s) with a host; `events` must be known notification events or workflow triggers, empty = every event. Create and rotate generate the signing secret and answer it **once** (`secret`, plus `signature_header` and `algorithm`); it is stored encrypted (`secret_enc`, registered in `secret_storage.COLUMNS`) and the list shows only `signed: true`.
- **What is sent:** a workflow `notify` step whose channels include `webhook` queues one `webhook` notification row per enabled endpoint subscribed to the step's event (`queue_webhooks`), once per step whatever the recipients. Nothing else sends to webhooks.
- **Delivery** (`_send_webhook`): the dispatcher (hourly tick, digest run, `POST /notifications/dispatch`) POSTs JSON `{id, event, created_at, subject, body, finding_id, ticket_id, data}` (`data` = the template context, including `link`) with headers `X-VEYRS-Event`, `X-VEYRS-Delivery` (the notification id, for de-duplication) and `X-VEYRS-Signature: t=<unix time>,v1=<hex HMAC-SHA256 of "<t>." + body>` (`sign_webhook`). The URL passes `net_guard` on every attempt (metadata and link-local addresses always refused, loopback and private ranges per the outbound settings), the outbound proxy and trust store apply, redirects are not followed, timeout 15 s. A non-2xx answer, a transport error or a refused URL leaves the row `pending` with the error and the next dispatch retries it, up to 5 attempts, then `failed`. The endpoint records `last_status`, `last_error` and `last_sent_at`.
- The SOAR module's `/soar/webhooks` are inbound triggers ([soar.md](soar.md)), and the ITSM webhook adapter posts tickets with an optional bearer token ([integrations.md](integrations.md)); neither uses this table.

## Digest

A periodic summary per recipient, built under that recipient's own team scope (`services/digest.py`). Recipients are the active users of the organization who hold `finding:read` or are superusers (`recipients`, `:295`). Off by default; default hour 07 UTC, window 24 h (1-168), minimum severity high, channels `in_app` and `email` (`:55-63`); the policy lives in `organizations.settings["digest"]`; empty digests are not sent. `veyrs-digest.timer` fires hourly (`OnCalendar=hourly`) and `veyrs digest` asks `due_now`, with a 12 h double-fire guard that is backed by a lock: `veyrs digest` takes a PostgreSQL advisory lock per organization (`pg_try_advisory_xact_lock`), re-reads `last_run_at` under it and skips the organization if another run holds the lock or has just sent, so two nodes running the timer cannot both send. Queued e-mail of every kind is dispatched by the hourly tick, not only by the digest (see [Notifications](../integrations/notifications.md)).

| Feature | Endpoint | Permission | Source | Status |
|---|---|---|---|---|
| Read config | `GET /notifications/digest` (policy plus recipient count) | `notification:read` | `tickets.py:1112` | Verified |
| Update config | `PUT /notifications/digest` | `notification:admin` | `:1083` | Verified |
| Preview | `POST /notifications/digest/preview` (built by the same function that sends, under the caller's scope) | `finding:read` | `:1111` | Verified |
| Send | `POST /notifications/digest/send` | `notification:admin` | `:1128` | Verified |

`PUT` and `send` are refused to team-scoped principals (`refuse_if_restricted`); `PUT` answers 422 for an hour outside 0-23, an unknown severity or a channel with no transport, and audits `digest.policy`. `send` defaults to `dry_run=true`; a real send skips the hour and empty-digest checks, dispatches at once and audits `digest.send`.

The digest links to the never-triaged findings, highest risk first (`console_url` + `#/findings?state=new&order=risk`, `services/digest.py:286`). `run` passes the public base URL setting as `console_url` (`:363`), so the link is absolute when `VEYRS_PUBLIC_BASE_URL` is set. Since 0.93.0 the `{link}` of SLA escalation, workflow and mention notifications follows the same rule (`notifications.console_link`): absolute `<base>/#/findings/<id>` or `<base>/#/tickets/<id>` with the setting, the relative `/#/...` address without it.
