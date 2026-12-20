---
title: Notifications and digest
purpose: Document in-app and e-mail notifications, per-user preferences and the periodic digest.
scope: The `/notifications` routes and the notification and digest services; workflow `notify` actions are in ticketing-itsm.md.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/api/v1/tickets.py, backend/veyrs/services/notifications.py, backend/veyrs/services/digest.py, backend/veyrs/services/retention.py, backend/veyrs/models/workflow.py, backend/veyrs/config.py, infrastructure/systemd/veyrs-digest.timer, frontend/console/app.js]
related: [functional/ticketing-itsm.md, functional/sla-escalation.md, api/reference/ticketing.md]
---

# Notifications and digest

## Notifications

Every message is a `Notification` row before any transport runs. Transports are `in_app` and `email` only (`services/notifications.py`). Locales: en, es, de, fr, it are accepted; built-in templates exist in all five only for `finding.created`; `report.scheduled` has en only and every other built-in event (including `ticket.state_changed` and the 0.87.0 `ticket.mentioned`) has en and es (`BUILTIN_TEMPLATES`, `services/notifications.py:48`). Delivery retries up to 5 attempts; e-mail is held while `notify_email_enabled` is false. **Expiry (0.50.7):** every dispatch marks pending e-mail older than `VEYRS_NOTIFY_EMAIL_MAX_AGE_HOURS` (default 48, `config.py:190`; 0 disables) as `expired`, whether e-mail is held or not, so a held queue no longer grows without bound; in-app notifications never expire (`services/notifications.py:352-369`). The batch is selected `FOR UPDATE SKIP LOCKED`, so the tick, the digest run and the admin dispatch route can overlap without sending a row twice. Without an SMTP relay the tick holds e-mail (`hold_email`): the rows stay `pending` with their attempts untouched. Scheduled-report e-mail attaches the file up to 10 MB (`MAX_ATTACHMENT_BYTES`, `:298`). `UNMUTABLE_EVENTS` (`sla.breached`, `sla.escalated`, `finding.kev_detected`) ignore user mute preferences.

| Feature | Endpoint | Permission | Source | Status |
|---|---|---|---|---|
| My notifications | `GET /notifications` (in-app only, the caller's own; `unread_only`, `page`, `size` 1-200) | authenticated | `tickets.py:883` | Verified |
| Mark read | `POST /notifications/{notification_id}/read` (204) | authenticated | `:920` | Verified |
| Dispatch pending | `POST /notifications/dispatch` | `notification:admin` | `:934` | Verified |
| Read preferences | `GET /notifications/preferences` (every mutable event, plus the `unmutable` list) | authenticated | `:983` | Verified |
| Write preferences | `PUT /notifications/preferences` (`event`, `email`, `in_app`) | authenticated | `:1007` | Verified |

Data: `notifications`, `notification_preferences`. Errors: 404 unknown notification or another user's; 403 on `PUT /notifications/preferences` for a principal that is not a user; 422 for an unknown event or an event in `UNMUTABLE_EVENTS`.

Console: the bell in the top bar and the **Notifications** page (`#/notifications`) with the tabs Inbox, Preferences and Digest (`NOTIF_TABS`, `frontend/console/app.js:14974`).

Retention: `veyrs prune`, run by the hourly tick, deletes read in-app notifications and sent or failed e-mail rows older than `VEYRS_RETENTION_NOTIFICATIONS_DAYS` (default 90; 0 keeps them) (`services/retention.py:64-67`, `config.py:139`). Unread in-app notifications and pending rows are kept.

### Templates

`render` takes a tenant override from `notification_templates` (same organization, event slug and locale) before the built-in text, then falls back to the English built-in, then to a generic subject with the JSON context (`services/notifications.py:149-172`). No route, service or CLI command writes `notification_templates`, so on every installation the table is empty and the built-in templates are what users receive; tenant overrides can only be inserted directly in the database.

### Outbound webhooks

The `WebhookEndpoint` model (`models/workflow.py:155-170`; table `webhook_endpoints`: URL, event filter, encrypted signing secret, last status) and two helpers exist: `sign_webhook` (HMAC-SHA256 over `timestamp.body`, `t=<ts>,v1=<hex>`) and `webhook_targets` (enabled endpoints subscribed to an event) (`services/notifications.py:415-431`). Nothing calls the helpers, no route or command creates an endpoint, and `TRANSPORTS` has no webhook transport, so VEYRS sends no outbound webhooks. The workflow `notify` action offers only `in_app` and `email` (`services/workflow.py:345-357`). The SOAR module's `/soar/webhooks` are inbound triggers ([soar.md](soar.md)), and the ITSM webhook adapter posts tickets with an optional bearer token ([integrations.md](integrations.md)); neither uses this model.

## Digest

A periodic summary per recipient, built under that recipient's own team scope (`services/digest.py`). Recipients are the active users of the organization who hold `finding:read` or are superusers (`recipients`, `:295`). Off by default; default hour 07 UTC, window 24 h (1-168), minimum severity high, channels `in_app` and `email` (`:55-63`); the policy lives in `organizations.settings["digest"]`; empty digests are not sent. `veyrs-digest.timer` fires hourly (`OnCalendar=hourly`) and `veyrs digest` asks `due_now`, with a 12 h double-fire guard that is backed by a lock: `veyrs digest` takes a PostgreSQL advisory lock per organization (`pg_try_advisory_xact_lock`), re-reads `last_run_at` under it and skips the organization if another run holds the lock or has just sent, so two nodes running the timer cannot both send. Queued e-mail of every kind is dispatched by the hourly tick, not only by the digest (see [Notifications](../integrations/notifications.md)).

| Feature | Endpoint | Permission | Source | Status |
|---|---|---|---|---|
| Read config | `GET /notifications/digest` (policy plus recipient count) | `notification:read` | `tickets.py:1044` | Verified |
| Update config | `PUT /notifications/digest` | `notification:admin` | `:1055` | Verified |
| Preview | `POST /notifications/digest/preview` (built by the same function that sends, under the caller's scope) | `finding:read` | `:1083` | Verified |
| Send | `POST /notifications/digest/send` | `notification:admin` | `:1100` | Verified |

`PUT` and `send` are refused to team-scoped principals (`refuse_if_restricted`); `PUT` answers 422 for an hour outside 0-23, an unknown severity or a channel with no transport, and audits `digest.policy`. `send` defaults to `dry_run=true`; a real send skips the hour and empty-digest checks, dispatches at once and audits `digest.send`.

The digest links to the never-triaged findings, highest risk first (`console_url` + `#/findings?state=new&order=risk`, `services/digest.py:286`). `run` passes the public base URL setting as `console_url` (`:363`), so the link is absolute when `VEYRS_PUBLIC_BASE_URL` is set.
