---
title: Notifications, digest and AI providers
purpose: Document how VEYRS tells people things (in-app, e-mail, digest, Telegram codes), which locales exist, how delivery actually happens, and how AI providers and the AI gateway are configured.
scope: Covers how notifications are produced and delivered (transports, queue, retries, e-mail, Telegram codes), template locale coverage, the digest's settings and timer, and the AI provider kinds VEYRS calls. The /notifications routes, template overrides, outbound-webhook management and payload, and the digest routes are in functional/notifications-digest.md; the AI gateway, policy and provider routes in functional/ai.md; AI threat modelling in AI_SECURITY.md.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/services/notifications.py, backend/veyrs/api/v1/notification_admin.py, backend/veyrs/services/workflow.py, backend/veyrs/services/digest.py, backend/veyrs/security/mfa_delivery.py, backend/veyrs/api/v1/tickets.py, backend/veyrs/models/workflow.py, backend/veyrs/services/ai/gateway.py, backend/veyrs/services/ai/providers.py, backend/veyrs/models/ai.py, backend/veyrs/api/v1/ai.py, backend/veyrs/services/ai/token_auth.py, backend/veyrs/config.py, infrastructure/systemd/veyrs-digest.timer, infrastructure/systemd/veyrs-digest.service, scripts/send-digest.sh]
related: [functional/notifications-digest.md, functional/ai.md, integrations/README.md, integrations/automation.md, AI_SECURITY.md, reference/configuration.md]
---

# Notifications, digest and AI providers

## Channels

| Channel | Transport | Status |
|---|---|---|
| `in_app` | The `notifications` row is the message; "delivered" the moment it exists | Verified |
| `email` | SMTP, `smtplib`, 15 s timeout, optional STARTTLS and login | Implemented |
| `webhook` | Signed JSON `POST` to each enabled endpoint subscribed to the event (`_send_webhook`, since 0.93.0); management, payload, signature and retries are in [Notifications and digest](../functional/notifications-digest.md#outbound-webhooks) | Implemented |
| `slack` | **None.** `TRANSPORTS` is `in_app`, `email` and `webhook`; the workflow builder does not offer `slack`, and a rule stored before 0.41.0 that still names it queues rows that `dispatch` marks `failed` | Planned |
| Telegram | Only for MFA sign-in codes (see [Telegram](#telegram)); not a notification channel | Partial |

### How a notification is produced and delivered

Nothing is fire-and-forget: every message is a `Notification` row (`status` `pending`, then `sent` or `failed`) before any transport is tried.

1. **Produced** by `notifications.queue(event, context, users|team|addresses, channels)`. Callers are the workflow `notify` action ([Automation](automation.md#actions)), the SLA escalation ladder (`sla.escalated`, `services/sla.py:561`), ticket @mentions (`services/ticketing.py:674`), risk-acceptance expiry warnings (`risk_acceptance.expiring`, `services/engagements.py:666`), scheduled reports, the digest, and the optional modules (cases, changes, SOAR `notify` steps, Sentinel). Recipients are de-duplicated (a user on two notified teams gets one message). For a team, e-mail also goes to the team's mailboxes and its members' extra addresses (0.71.0, `team_addresses`), minus addresses already reached as accounts. A team with no active members is logged as a routing hole. Webhook rows are queued separately by `notifications.queue_webhooks`, once per workflow step and not per recipient (`services/workflow.py`, `_action_notify`).
2. **Template** resolved per recipient: a tenant override row in `notification_templates` (`slug` = event, `locale`; managed through the API since 0.93.0, see [Templates](../functional/notifications-digest.md#templates)), else the built-in template for the user's locale, else the English built-in, else a generic `[VEYRS] <event>` plus the JSON context. Placeholders are plain names filled by `notifications.fill`; format specifications are ignored and a missing key renders empty so a template typo never stops a breach notice.
3. **Muting**: per-user preferences (`PUT /notifications/preferences`, per event and channel) apply to routine events. `sla.breached`, `sla.escalated` and `finding.kev_detected` are in `UNMUTABLE_EVENTS` and ignore them.
4. **Delivered** by `notifications.dispatch(session, organization_id, limit=200, max_attempts=5)`: for each pending row the transport is called; success sets `sent`; failure records `error`, keeps `pending` until the fifth attempt, then `failed`. A channel with no transport is marked `failed` immediately (`no transport for channel slack`).

**Dispatch runs on the hourly tick** (since 0.41.0). `scripts/sync-intel.sh` ends with `veyrs maintenance`, whose first step calls `dispatch` for every active organization, so SLA breach, escalation and workflow e-mails leave within about an hour whether or not the digest is enabled. Other callers: `veyrs digest` (right after queuing its own rows) and the two operator routes `POST /notifications/dispatch` and `POST /notifications/digest/send`.

- **No double send.** The batch is selected `FOR UPDATE SKIP LOCKED`, so a tick and a digest run (or two nodes) that overlap never pick the same row; the lock lasts until the caller commits, by which time the row is `sent`.
- **E-mail is held, not burned, while it cannot go out.** The tick passes `hold_email` when `VEYRS_SMTP_HOST` is empty, and `VEYRS_NOTIFY_EMAIL_ENABLED=false` holds e-mail everywhere: the rows stay `pending` with `attempts` untouched, instead of failing five times in five hours. Set the relay (or re-enable) and the backlog drains on the next tick, up to 200 rows per organization per tick.
- **Stale e-mail expires, held or not (0.50.7).** E-mail still `pending` after `VEYRS_NOTIFY_EMAIL_MAX_AGE_HOURS` (48; 0 = never) is marked `expired` on every dispatch, also while e-mail is held, so a held queue holds at most that window instead of growing without bound. Before 0.50.7 expiry ran only while e-mail was enabled.
- In-app notifications are readable immediately (the list route reads rows regardless of `status`); dispatch marks them `sent`.
- Delivery is at-least-once: a process that dies after the relay accepted a message and before the commit sends it again on the next tick.

`VEYRS_NOTIFY_EMAIL_ENABLED=false` holds all e-mail **notifications** (the tick respects it) in the queue (they stay `pending`, attempts untouched) while SMTP still carries sign-in codes. The `{link}` of SLA, workflow and mention notifications is a console hash route built by `notifications.console_link` (0.93.0): `<VEYRS_PUBLIC_BASE_URL>/#/findings/<id>` (or `/#/tickets/<id>`) when that setting is non-empty, the relative `/#/...` address otherwise, which an e-mail reader cannot follow. The digest builds its link the same way (`<VEYRS_PUBLIC_BASE_URL>/#/findings?state=new&order=risk`, `services/digest.py`, `render_body`).

### E-mail

Settings (see [Configuration reference](../reference/configuration.md)): `VEYRS_SMTP_HOST` (empty means e-mail is not configured and every send raises), `VEYRS_SMTP_PORT` (25), `VEYRS_SMTP_USER`, `VEYRS_SMTP_PASSWORD`, `VEYRS_SMTP_FROM`, `VEYRS_SMTP_STARTTLS` (true). The transport is plain `smtplib.SMTP` with `STARTTLS`; implicit TLS on port 465 (`SMTP_SSL`) is not supported. The relay is shared with MFA code delivery. A `report.scheduled` e-mail carries the generated report file as an attachment (0.86.0) when it is at most 10 MiB and in a known format (pdf, csv, json, xlsx, docx); a larger one goes as the link only (`MAX_ATTACHMENT_BYTES`, `_attach_report`).

```bash
# Flush the pending notification queue now (also the way to test the SMTP relay end to end).
# Prerequisite: a token holding notification:admin. Returns {attempted, sent, failed, skipped, expired}.
curl -sS -X POST "https://veyrs.example.com/api/v1/notifications/dispatch" -H "Authorization: Bearer $TOKEN"
```

### Telegram

`VEYRS_TELEGRAM_BOT_TOKEN`, `VEYRS_TELEGRAM_API_URL` (default `https://api.telegram.org`) and `VEYRS_TELEGRAM_BOT_USERNAME` configure a bot that sends **MFA sign-in codes** to a chat id the user registered and proved at enrolment (`security/mfa_delivery.py`: `POST {api}/bot<token>/sendMessage`, 10 s timeout). The code is sent only after the password verified, is single-use, lives in Redis for `VEYRS_MFA_CODE_TTL` seconds (default 300, 60 to 900), and sending is throttled to one message per 30 s and six per 15 minutes per account. There is no Telegram transport for notifications or the digest. Detail belongs to the security documentation.

### Outbound webhooks and Slack

Since 0.93.0 VEYRS sends outbound webhooks: a workflow `notify` step with the `webhook` channel queues one row per subscribed endpoint, and the dispatcher above posts it, signed `X-VEYRS-Signature: t=<ts>,v1=<HMAC-SHA256>`, retried like any other row. Endpoint management, the payload, the headers and the URL checks are documented once, in [Notifications and digest](../functional/notifications-digest.md#outbound-webhooks). Slack has no transport (see [Channels](#channels)). Not to be confused with the generic ITSM `webhook` connector, which pushes tickets with an optional bearer token ([ITSM](itsm-and-webhooks.md)), or the SOAR module's inbound `/soar/webhooks` triggers.

## Locales

Five locales: `en`, `es`, `de`, `fr`, `it` (`SUPPORTED_LOCALES`; `VEYRS_DEFAULT_LOCALE`, organization `default_locale`, per-user `locale`). The locale is chosen per recipient, and the AI gateway adds a matching "answer in ..." instruction.

Built-in **template coverage is not five-locale across the board**:

| Event | Locales with a built-in template |
|---|---|
| `finding.created` | en, es, de, fr, it |
| `finding.assigned`, `sla.warned`, `sla.breached`, `sla.escalated`, `ticket.created`, `ticket.state_changed`, `ticket.mentioned`, `digest.daily` | en, es |
| `report.scheduled` | en |

A recipient whose locale has no template for an event receives the English one. A tenant can override any (event, locale) pair, and since 0.93.0 through the API (`PUT`/`DELETE /notifications/templates/{event}/{locale}`, `notification:admin`; validation and variables in [Templates](../functional/notifications-digest.md#templates)); there is no console editor. The digest body itself (`render_body`) is English only; only its subject line is localised, and only for `en` and `es`.

Built-in event keys: `finding.created`, `finding.assigned`, `sla.warned`, `sla.breached`, `sla.escalated`, `ticket.created`, `ticket.state_changed`, `ticket.mentioned` (an @mention in a ticket comment, 0.87.0, queued by `services/ticketing.py:682`), `report.scheduled` (a scheduled report, `features/dashboards/reports.py:632`), `digest.daily`. `finding.assigned` and `finding.kev_detected` are defined for templates and muting but no code emits them; a workflow `notify` step can name them as its `event`. Events with no built-in template (for example `risk_acceptance.expiring`, `change.approval_requested`, `soar.notify`, `sentinel.action_ineffective`) render as the generic `[VEYRS] <event>` subject with the JSON context as body, unless a tenant override row exists.

## Daily digest

`services/digest.py`: VEYRS goes and finds the operator. **Off by default, per organization.**

| Setting (`organizations.settings.digest`) | Default | Range |
|---|---|---|
| `enabled` | false | |
| `hour` | 7 | 0 to 23, **UTC** |
| `window_hours` | 24 | 1 to 168 |
| `min_severity` | `high` | `critical`, `high`, `medium`, `low`, `info`, `none` |
| `channels` | `["in_app","email"]` | each must have a transport; not empty |
| `include_sla`, `include_unassigned` | true | |

Content: counts of new findings at or above `min_severity` in the window, past-SLA, open KEV, never-triaged and open tickets, plus the top 8 new and top 8 breached findings, in plain text; the restricted variant says "These figures cover your teams only". Recipients, team scope, the empty-digest rule, the due logic with its 12-hour guard and advisory lock, and the routes are documented once, in [Notifications and digest](../functional/notifications-digest.md#digest).

```text
veyrs-digest.timer (OnCalendar=hourly, RandomizedDelaySec=300, Persistent=true)
  -> veyrs-digest.service (oneshot, User=veyrs, TimeoutStartSec=600, OOMPolicy=continue, systemd sandboxing)
    -> scripts/send-digest.sh -> python -m veyrs digest
```

The timer is a tick, not a schedule: pinning `OnCalendar` to one hour would make the console setting decorative. The service exits 0 when nothing was due. Since 0.93.0 it runs as the `veyrs` service account with the same systemd hardening as `veyrs-api.service` (it was `root`), with its settings handed over by systemd (`EnvironmentFile=`, `infrastructure/systemd/veyrs-digest.service`). Containers run it as service `digest` (`docker/tick.sh digest 3600 300`, profile `workers`).

```bash
# On an app node, as root. Build every digest and report; send nothing.
cd /opt/veyrs/backend && set -a && . ../.env && set +a
PYTHONPATH=. ../venv/bin/python -m veyrs digest --dry-run
# --force ignores the enabled flag and the hour (an operator asking now). Per-user mutes still apply.
```

On 2026-11-17 the reference node had the digest enabled, hour 7, channel `in_app` only, last run `2026-11-16T07:02Z`, 2 recipients.

## AI providers

All model use passes through one door, `services/ai/gateway.invoke()`, so the guardrails, the capability permission check and the AI audit row cannot be skipped by a caller. No other code calls a provider.

### Provider kinds

| `kind` | Endpoint | Auth | External? |
|---|---|---|---|
| `deterministic` | none; re-presents the VEYRS facts block, no model | none | never; the fallback for every failure |
| `ollama` | `POST {base}/api/chat`, `stream:false`, **`think:false`**, `temperature`, `num_predict` | none | operator's choice (`is_external`); default base `http://127.0.0.1:11434` |
| `openai_compatible` | `POST {base}/v1/chat/completions`, or `{base}` itself when it ends in `/chat/completions`; `model`, `messages` and `stream:true` only | `Authorization: Bearer` | operator's choice (a self-hosted gateway may be internal) |
| `openai` | same, default base `https://api.openai.com` | Bearer | always external |
| `anthropic` | `POST {base}/v1/messages`, header `anthropic-version: 2023-06-01`, `x-api-key` | key | always external |
| `gemini` | `POST {base}/v1beta/models/{model}:generateContent`, `x-goog-api-key` | key | always external |

`think:false` matters: reasoning models otherwise return their thinking in a separate field and an empty `content`, which reads as "the model returned nothing". Reasoning blocks (`<think>`, `<thinking>`, `<reasoning>`) are also stripped from replies. The gateway treats `openai`, `anthropic` and `gemini` as external whatever `is_external` says (`INHERENTLY_EXTERNAL`); the create route requires `is_external` explicitly. API keys are stored encrypted (`api_key_enc`) and the list route returns only a masked form.

Per-row provider settings (`timeout_seconds`, `direct`, `temperature`, `max_output_tokens`, `capabilities`, the `api_key`, `session` and `oauth2` authentication modes and the sign-in test), the gateway order and the per-organization policy are documented once, in [AI gateway and assistant](../functional/ai.md#the-gateway-pipeline) and [AI security](../AI_SECURITY.md).

On 2026-11-17 the reference node had four `ollama` providers, all internal, one default; external providers disallowed by the deployment setting.

## Sources

- Queue, templates, dispatch: `services/notifications.py` (`BUILTIN_TEMPLATES`, `UNMUTABLE_EVENTS`, `dispatch`).
- Digest: `services/digest.py`; routes `api/v1/tickets.py:1112-1189`.
- Webhooks: `queue_webhooks`, `_send_webhook`, `sign_webhook`, `webhook_targets` in `services/notifications.py:418-607`; routes `api/v1/notification_admin.py`; models `models/workflow.py:97` (`NotificationTemplate`) and `:155` (`WebhookEndpoint`).
- AI: `services/ai/gateway.py`, `services/ai/providers.py:387-446`, `services/ai/token_auth.py`, `models/ai.py`.
