"""Notification dispatch: in-app, email, webhook (spec section 30).

Two rules shape this module:

1. **Nothing is fire-and-forget.** Every message is a `Notification` row before
   any transport is attempted, so "was the CISO actually told about the breach?"
   has an answer during the post-incident review.
2. **Escalation notices cannot be muted.** Per-user preferences apply to routine
   traffic; an SLA breach or an escalation step ignores them. A product whose
   alerts can be silently switched off is worse than no product.
3. **The bell follows teams** (0.92.1). A person in a team sees in-app
   notifications of that team only; a person in no team sees every team's;
   team-less notices reach whoever they were addressed to (`_bell_audience`).
   Email delivery does not change.

Transport is pluggable and defaults to a recording no-op ("queued") so tests and
air-gapped installs never depend on an SMTP server being reachable.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import logging
import smtplib
import string
import uuid
from email.message import EmailMessage
from typing import Any, Callable, Iterable

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from ..config import settings
from ..models import (
    Notification, NotificationPreference, NotificationTemplate, Team, TeamMember, User,
    WebhookEndpoint,
)

log = logging.getLogger("veyrs.notifications")

# Romansh (`rm`) was offered from 0.46 to 0.47 and withdrawn in 0.48 at the
# owner's request; an account still stored as `rm` reads as English.
SUPPORTED_LOCALES = ("en", "es", "de", "fr", "it")

#: Events that ignore per-user opt-outs.
UNMUTABLE_EVENTS = {"sla.breached", "sla.escalated", "finding.kev_detected"}

#: Built-in templates. `{placeholders}` are filled from the event context; a
#: missing key renders as an empty string rather than raising, because a
#: template typo must never stop a breach notice from going out.
BUILTIN_TEMPLATES: dict[str, dict[str, dict[str, str]]] = {
    "finding.created": {
        "en": {"subject": "[VEYRS] New {risk_level} finding: {title}",
               "body": "A new finding was detected.\n\n{title}\nAsset: {asset}\n"
                       "Risk: {risk_score} ({risk_level})\nDue: {due_at}\n\n{link}"},
        "es": {"subject": "[VEYRS] Nuevo hallazgo {risk_level}: {title}",
               "body": "Se ha detectado un nuevo hallazgo.\n\n{title}\nActivo: {asset}\n"
                       "Riesgo: {risk_score} ({risk_level})\nVence: {due_at}\n\n{link}"},
        "de": {"subject": "[VEYRS] Neuer Befund ({risk_level}): {title}",
               "body": "Ein neuer Befund wurde erkannt.\n\n{title}\nAsset: {asset}\n"
                       "Risiko: {risk_score} ({risk_level})\nFaellig: {due_at}\n\n{link}"},
        "fr": {"subject": "[VEYRS] Nouvelle vulnerabilite ({risk_level}) : {title}",
               "body": "Une nouvelle vulnerabilite a ete detectee.\n\n{title}\n"
                       "Actif : {asset}\nRisque : {risk_score} ({risk_level})\n"
                       "Echeance : {due_at}\n\n{link}"},
        "it": {"subject": "[VEYRS] Nuova vulnerabilita ({risk_level}): {title}",
               "body": "Rilevata una nuova vulnerabilita.\n\n{title}\nAsset: {asset}\n"
                       "Rischio: {risk_score} ({risk_level})\nScadenza: {due_at}\n\n{link}"},
    },
    "finding.assigned": {
        "en": {"subject": "[VEYRS] Assigned to you: {title}",
               "body": "You have been assigned a finding.\n\n{title}\nAsset: {asset}\n"
                       "Risk: {risk_score} ({risk_level})\nDue: {due_at}\n\n{link}"},
        "es": {"subject": "[VEYRS] Asignado a ti: {title}",
               "body": "Se te ha asignado un hallazgo.\n\n{title}\nActivo: {asset}\n"
                       "Riesgo: {risk_score} ({risk_level})\nVence: {due_at}\n\n{link}"},
    },
    "sla.warned": {
        "en": {"subject": "[VEYRS] SLA warning ({percent_used}% used): {title}",
               "body": "This finding is approaching its SLA deadline.\n\n{title}\n"
                       "Asset: {asset}\nDue: {due_at}\n\n{link}"},
        "es": {"subject": "[VEYRS] Aviso de SLA ({percent_used}% consumido): {title}",
               "body": "Este hallazgo se acerca a su fecha limite.\n\n{title}\n"
                       "Activo: {asset}\nVence: {due_at}\n\n{link}"},
    },
    "sla.breached": {
        "en": {"subject": "[VEYRS] SLA BREACHED: {title}",
               "body": "The remediation deadline has passed.\n\n{title}\nAsset: {asset}\n"
                       "Was due: {due_at}\nOverdue: {overdue_hours} h\n\n{link}"},
        "es": {"subject": "[VEYRS] SLA INCUMPLIDO: {title}",
               "body": "La fecha limite de remediacion ha pasado.\n\n{title}\n"
                       "Activo: {asset}\nVencia: {due_at}\nRetraso: {overdue_hours} h\n\n{link}"},
    },
    "sla.escalated": {
        "en": {"subject": "[VEYRS] Escalation level {level}: {title}",
               "body": "This finding has escalated to level {level} ({notify}).\n\n"
                       "{title}\nAsset: {asset}\nDue: {due_at}\n\n{link}"},
        "es": {"subject": "[VEYRS] Escalado a nivel {level}: {title}",
               "body": "Este hallazgo ha escalado al nivel {level} ({notify}).\n\n"
                       "{title}\nActivo: {asset}\nVence: {due_at}\n\n{link}"},
    },
    "ticket.created": {
        "en": {"subject": "[VEYRS] {reference}: {title}",
               "body": "A ticket has been created.\n\n{reference} - {title}\n"
                       "Priority: {priority}\nDue: {due_at}\n\n{link}"},
        "es": {"subject": "[VEYRS] {reference}: {title}",
               "body": "Se ha creado un ticket.\n\n{reference} - {title}\n"
                       "Prioridad: {priority}\nVence: {due_at}\n\n{link}"},
    },
    # The digest arrives pre-rendered: `services/digest.render_body` builds
    # the whole message so that the preview endpoint and the sent mail come
    # from one function. The template exists so a tenant can still put its own
    # wrapper around it, not so it can reassemble the content.
    "digest.daily": {
        "en": {"subject": "[VEYRS] Daily digest - {subject_counts}",
               "body": "{body}"},
        "es": {"subject": "[VEYRS] Resumen diario - {subject_counts}",
               "body": "{body}"},
    },
    # Scheduled reports (dashboards module). The file stays in VEYRS; the
    # message carries the link and the sha256 of what was generated.
    "report.scheduled": {
        "en": {"subject": "[VEYRS] Scheduled report: {title}",
               "body": "The scheduled report \"{schedule}\" was generated at {generated_at} "
                       "({format}).\nsha256 {sha256}\n\nThe file is attached when it is "
                       "under 10 MB. It is also kept in VEYRS: {link}"},
    },
    "ticket.state_changed": {
        "en": {"subject": "[VEYRS] {reference} is now {state}",
               "body": "{reference} - {title}\nState: {previous_state} -> {state}\n\n{link}"},
        "es": {"subject": "[VEYRS] {reference} ahora esta en {state}",
               "body": "{reference} - {title}\nEstado: {previous_state} -> {state}\n\n{link}"},
    },
    "ticket.mentioned": {
        "en": {"subject": "[VEYRS] {author} mentioned you on {reference}",
               "body": "{author} mentioned you in a comment on {reference} - {title}:\n\n"
                       "{excerpt}\n\n{link}"},
        "es": {"subject": "[VEYRS] {author} te ha mencionado en {reference}",
               "body": "{author} te ha mencionado en un comentario de {reference} - {title}:\n\n"
                       "{excerpt}\n\n{link}"},
    },
}


def console_link(path: str) -> str:
    """The `{link}` of a notification: the console page of `path` (`/findings/<id>`).

    Absolute (`https://veyrs.example.com/#/findings/<id>`) when `public_base_url`
    is set, which an e-mail needs; otherwise the relative console address
    `/#/findings/<id>`. The console routes by fragment, so the bare `/findings/<id>`
    sent before 0.93.0 opened nothing.
    """
    return f"{(settings.public_base_url or '').rstrip('/')}/#{path}"


def placeholders(text: str) -> set[str]:
    """The `{names}` a template uses. ValueError on anything that is not a plain
    name: `{a.b}`, `{a[0]}`, `{a!r}` and `{a:>9}` reach into objects or can ask
    for gigabytes of padding (audit B-L3)."""
    names: set[str] = set()
    for _, name, spec, conversion in string.Formatter().parse(text):
        if name is None:
            continue
        if spec or conversion or not name.isidentifier():
            raise ValueError(f"'{{{name}}}' must be a plain name, without '.', '[', '!' or ':'")
        names.add(name)
    return names


def fill(text: str, context: dict[str, Any]) -> str:
    """Put the context into `{placeholders}`; an unknown one renders empty.

    Not `str.format`: a template stored before `placeholders()` was checked may
    still hold a format specification, which is ignored here.
    """
    return "".join(literal + ("" if name is None else str(context.get(name, "")))
                   for literal, name, _, _ in string.Formatter().parse(text))


def render(event: str, locale: str, context: dict[str, Any],
           session: Session | None = None,
           organization_id: uuid.UUID | None = None) -> tuple[str, str]:
    """Resolve a template (tenant override first, then built-in, then fallback)."""
    locale = (locale or settings.default_locale or "en")[:2].lower()
    if session is not None and organization_id is not None:
        row = session.execute(
            select(NotificationTemplate).where(
                NotificationTemplate.organization_id == organization_id,
                NotificationTemplate.slug == event,
                NotificationTemplate.locale == locale,
            )
        ).scalars().first()
        if row is not None:
            return fill(row.subject, context), fill(row.body, context)

    per_locale = BUILTIN_TEMPLATES.get(event, {})
    template = per_locale.get(locale) or per_locale.get("en")
    if template is None:
        # Unknown event: still deliver something actionable rather than nothing.
        return (f"[VEYRS] {event}", json.dumps(context, default=str, indent=2))
    return fill(template["subject"], context), fill(template["body"], context)


def _muted(session: Session, user: User, event: str, channel: str) -> bool:
    if event in UNMUTABLE_EVENTS:
        return False
    pref = session.execute(
        select(NotificationPreference).where(
            NotificationPreference.user_id == user.id,
            NotificationPreference.event == event,
        )
    ).scalars().first()
    if pref is None:
        return False
    return not (pref.email if channel == "email" else pref.in_app)


def team_members(session: Session, team_id: uuid.UUID) -> list[User]:
    return session.execute(
        select(User).join(TeamMember, TeamMember.user_id == User.id)
        .where(TeamMember.team_id == team_id, User.is_active.is_(True))
    ).scalars().all()


def team_addresses(session: Session, team_id: uuid.UUID, event: str) -> list[str]:
    """Team mailboxes plus every active member's extra addresses for this team.
    A member who muted `event` on email is muted on their extra addresses too."""
    team = session.get(Team, team_id)
    out = team.all_emails if team is not None else []
    for member, user in session.execute(
        select(TeamMember, User).join(User, User.id == TeamMember.user_id)
        .where(TeamMember.team_id == team_id, User.is_active.is_(True))
    ).all():
        if member.emails and not _muted(session, user, event, "email"):
            out.extend(member.emails)
    return list(dict.fromkeys(out))


def _bell_audience(
    session: Session, organization_id: uuid.UUID, event: str, users: Iterable[User],
    team_id: uuid.UUID | None, finding_id: uuid.UUID | None, ticket_id: uuid.UUID | None,
) -> tuple[set[uuid.UUID], list[User]]:
    """Who gets the in-app (bell) copy (0.92.1, owner rule). Email is unaffected.

    The notification's team is the notified team, else the finding's or the
    ticket's assigned team. A person in at least one team sees only that team's
    notifications; one with no team sees every team's. Notifications with no
    team (approvals, mentions, digests, admin notices) reach only the people they
    were addressed to -- administrators by their role.

    Returns (addressed user ids kept, team-less users added).
    """
    from ..models import Finding, Ticket, UserRole

    team, about_work = team_id, team_id is not None
    for model, oid in ((Finding, finding_id), (Ticket, ticket_id)):
        row = session.get(model, oid) if oid is not None and team is None else None
        if row is not None and row.organization_id == organization_id:
            about_work, team = True, row.assigned_team_id
    memberships: dict[uuid.UUID, set[uuid.UUID]] = {}
    for uid, tid in session.execute(select(TeamMember.user_id, TeamMember.team_id)
                                    .where(TeamMember.organization_id == organization_id)):
        memberships.setdefault(uid, set()).add(tid)
    keep = {u.id for u in users if team is None or team in memberships.get(u.id, {team})}
    if not about_work or not memberships:
        # An organization that uses no teams keeps addressed delivery only.
        return keep, []
    # Team-less people see every team's work, if they hold an org-wide role.
    teamless = session.execute(
        select(User).where(
            User.organization_id == organization_id, User.is_active.is_(True),
            User.deleted_at.is_(None), User.id.not_in([*memberships, *keep]),
            User.is_superuser.is_(True) | select(UserRole.id).where(
                UserRole.user_id == User.id, UserRole.team_id.is_(None)).exists(),
        )).scalars().all()
    if not teamless:
        return keep, []
    # One event often queues twice (assignee + team, sweep + workflow): one copy.
    told = set(session.execute(select(Notification.recipient_user_id).where(
        Notification.organization_id == organization_id, Notification.channel == "in_app",
        Notification.event == event,
        Notification.finding_id.is_not_distinct_from(finding_id),
        Notification.ticket_id.is_not_distinct_from(ticket_id),
        Notification.created_at >= dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=10),
        Notification.recipient_user_id.in_([u.id for u in teamless]),
    )).scalars())
    return keep, [u for u in teamless if u.id not in told]


def queue(
    session: Session,
    organization_id: uuid.UUID,
    event: str,
    context: dict[str, Any],
    *,
    users: Iterable[User] | None = None,
    team_id: uuid.UUID | None = None,
    addresses: Iterable[str] | None = None,
    channels: tuple[str, ...] = ("in_app", "email"),
    finding_id: uuid.UUID | None = None,
    ticket_id: uuid.UUID | None = None,
) -> list[Notification]:
    """Create Notification rows for every resolved recipient/channel pair."""
    recipients: list[User] = list(users or [])
    if team_id is not None:
        recipients.extend(team_members(session, team_id))
    # De-duplicate: a user on two notified teams gets one message, not two.
    unique: dict[uuid.UUID, User] = {u.id: u for u in recipients}
    if team_id is not None and "email" in channels:
        # 0.71.0: the team's mailboxes and its members' extra addresses, minus
        # what a person already receives as an account.
        have = {(u.email or "").lower() for u in unique.values()}
        extra = [x for x in team_addresses(session, team_id, event) if x.lower() not in have]
        addresses = list(dict.fromkeys([*(addresses or []), *extra]))

    bell_keep, bell_extra = (_bell_audience(session, organization_id, event, unique.values(),
                                            team_id, finding_id, ticket_id)
                             if "in_app" in channels else (set(), []))
    created: list[Notification] = []
    for user in [*unique.values(), *bell_extra]:
        locale = getattr(user, "locale", None) or settings.default_locale
        subject, body = render(event, locale, context, session, organization_id)
        for channel in channels if user.id in unique else ("in_app",):
            if channel == "in_app" and user.id in unique and user.id not in bell_keep:
                continue
            if _muted(session, user, event, channel):
                continue
            row = Notification(
                organization_id=organization_id, channel=channel, event=event,
                subject=subject[:300], body=body, locale=locale[:5],
                recipient_user_id=user.id,
                recipient_address=user.email if channel == "email" else None,
                finding_id=finding_id, ticket_id=ticket_id, payload=context,
            )
            session.add(row)
            created.append(row)

    for address in addresses or []:
        subject, body = render(event, settings.default_locale, context,
                               session, organization_id)
        row = Notification(
            organization_id=organization_id, channel="email", event=event,
            subject=subject[:300], body=body, recipient_address=address,
            finding_id=finding_id, ticket_id=ticket_id, payload=context,
        )
        session.add(row)
        created.append(row)

    if team_id is not None and not unique:
        # A team with no members is a routing hole, not a silent success.
        log.warning("notification %s targeted team %s which has no active members",
                    event, team_id)
    session.flush()
    return created


# --------------------------------------------------------------------------
# Transports
# --------------------------------------------------------------------------


def _send_email(notification: Notification) -> None:
    if not settings.smtp_host:
        raise RuntimeError("SMTP is not configured (VEYRS_SMTP_HOST)")
    message = EmailMessage()
    message["From"] = settings.smtp_from
    message["To"] = notification.recipient_address
    message["Subject"] = notification.subject
    message.set_content(notification.body)
    _attach_report(notification, message)
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=15) as smtp:
        if settings.smtp_starttls:
            from . import trust_store

            smtp.starttls(context=trust_store.ssl_context())
        if settings.smtp_user:
            smtp.login(settings.smtp_user, settings.smtp_password or "")
        smtp.send_message(message)


#: Above this a scheduled report goes as a link only: many relays refuse
#: larger messages, and a refused message would also lose the link.
MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024
ATTACHMENT_TYPES = {
    "pdf": ("application", "pdf"), "csv": ("text", "csv"), "json": ("application", "json"),
    "xlsx": ("application", "vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
    "docx": ("application", "vnd.openxmlformats-officedocument.wordprocessingml.document"),
}


def _attach_report(notification: Notification, message: EmailMessage) -> None:
    """A `report.scheduled` e-mail carries the generated file (0.86.0)."""
    snapshot_id = (notification.payload or {}).get("snapshot_id")
    if notification.event != "report.scheduled" or not snapshot_id:
        return
    from sqlalchemy.orm import object_session

    from ..features.dashboards.models import ReportSnapshot

    session = object_session(notification)
    snap = session.get(ReportSnapshot, uuid.UUID(snapshot_id)) if session else None
    # Same organization only: the row's tenant is the one this message is for.
    if (snap is None or snap.content is None or snap.organization_id != notification.organization_id
            or len(snap.content) > MAX_ATTACHMENT_BYTES or snap.format not in ATTACHMENT_TYPES):
        return
    maintype, subtype = ATTACHMENT_TYPES[snap.format]
    stamp = snap.generated_at.strftime("%Y%m%d-%H%M")
    message.add_attachment(snap.content, maintype=maintype, subtype=subtype,
                           filename=f"veyrs-{snap.report_type}-{stamp}.{snap.format}")


#: Key, inside a webhook row's `payload`, of the endpoint it is addressed to.
WEBHOOK_ENDPOINT_KEY = "_webhook_endpoint"


def queue_webhooks(
    session: Session,
    organization_id: uuid.UUID,
    event: str,
    context: dict[str, Any],
    *,
    finding_id: uuid.UUID | None = None,
    ticket_id: uuid.UUID | None = None,
) -> list[Notification]:
    """One `webhook` row per enabled endpoint subscribed to `event` (0.93.0).

    Rows, like every other channel: the dispatcher sends them, retries a failure
    on the next pass (up to `max_attempts`) and keeps the outcome on the row.
    """
    created: list[Notification] = []
    targets = webhook_targets(session, organization_id, event)
    if targets:
        subject, body = render(event, settings.default_locale, context, session,
                               organization_id)
    for endpoint in targets:
        row = Notification(
            organization_id=organization_id, channel="webhook", event=event,
            subject=subject[:300], body=body, finding_id=finding_id, ticket_id=ticket_id,
            payload={**context, WEBHOOK_ENDPOINT_KEY: str(endpoint.id)},
        )
        session.add(row)
        created.append(row)
    session.flush()
    return created


def _send_webhook(notification: Notification) -> None:
    """POST the notification as JSON, signed with the endpoint's secret.

    `X-VEYRS-Signature: t=<unix time>,v1=<hex HMAC-SHA256 of "<t>." + body>`
    (`sign_webhook`). The URL passes `net_guard` on every attempt (it is resolved
    again each time) and redirects are not followed. Anything but a 2xx raises,
    so the dispatcher keeps the row pending and retries it.
    """
    import time

    from sqlalchemy.orm import object_session

    from ..security.secrets import decrypt
    from . import net_guard, outbound_proxy, trust_store

    session = object_session(notification)
    payload = dict(notification.payload or {})
    endpoint_id = payload.pop(WEBHOOK_ENDPOINT_KEY, None)
    endpoint = session.get(WebhookEndpoint, uuid.UUID(endpoint_id)) \
        if session is not None and endpoint_id else None
    if (endpoint is None or endpoint.organization_id != notification.organization_id
            or not endpoint.is_enabled):
        raise RuntimeError("webhook endpoint deleted or disabled")
    body = json.dumps({
        "id": str(notification.id), "event": notification.event,
        "created_at": notification.created_at.isoformat() if notification.created_at else None,
        "subject": notification.subject, "body": notification.body,
        "finding_id": str(notification.finding_id) if notification.finding_id else None,
        "ticket_id": str(notification.ticket_id) if notification.ticket_id else None,
        "data": payload,
    }, default=str).encode("utf-8")
    headers = {"Content-Type": "application/json", "User-Agent": "VEYRS-Webhook",
               "X-VEYRS-Event": notification.event, "X-VEYRS-Delivery": str(notification.id)}
    if endpoint.secret_enc:
        headers["X-VEYRS-Signature"] = sign_webhook(decrypt(endpoint.secret_enc) or "", body,
                                                    str(int(time.time())))
    endpoint.last_sent_at = dt.datetime.now(dt.timezone.utc)
    try:
        net_guard.check_url(endpoint.url)
        with outbound_proxy.guarded_client(trust_store.httpx_verify()) as client:
            response = client.post(endpoint.url, content=body, headers=headers, timeout=15.0,
                                   follow_redirects=False)
    except Exception as exc:
        endpoint.last_status, endpoint.last_error = None, f"{type(exc).__name__}: {exc}"[:2000]
        raise
    endpoint.last_status = response.status_code
    if not 200 <= response.status_code < 300:
        endpoint.last_error = f"HTTP {response.status_code}"
        raise RuntimeError(f"webhook answered HTTP {response.status_code}")
    endpoint.last_error = None


TRANSPORTS: dict[str, Callable[[Notification], None]] = {
    # In-app messages are "delivered" the moment the row exists.
    "in_app": lambda notification: None,
    "email": _send_email,
    "webhook": _send_webhook,
}


def dispatch(
    session: Session,
    organization_id: uuid.UUID,
    *,
    limit: int = 200,
    max_attempts: int = 5,
    hold_email: bool = False,
) -> dict[str, int]:
    """Attempt delivery of pending notifications. Safe to call repeatedly.

    Callers: the hourly tick (`veyrs maintenance`), the digest run and two admin
    routes. They can overlap, so the batch is selected `FOR UPDATE SKIP LOCKED`:
    a row one dispatcher is sending is invisible to the other until that
    transaction commits, and by then its status is `sent`. Without it two
    overlapping runs both read the same `pending` rows and e-mail them twice.
    The caller must commit (or roll back) promptly: the locks live until then.
    """
    stats = {"attempted": 0, "sent": 0, "failed": 0, "skipped": 0, "expired": 0}
    max_age = settings.notify_email_max_age_hours
    if max_age > 0:
        # Stale e-mail is expired, never sent: news that is days old arriving
        # in one burst after an outage is noise, and it buries what is current.
        # This runs while e-mail is held too (0.50.7): a held row older than
        # the limit would be expired the moment e-mail is switched on anyway,
        # so keeping it pending only made the queue grow without bound.
        cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=max_age)
        stats["expired"] = session.execute(
            update(Notification)
            .where(Notification.organization_id == organization_id,
                   Notification.channel == "email",
                   Notification.status == "pending",
                   Notification.created_at < cutoff)
            .values(status="expired",
                    error=f"not sent: still queued {max_age} h after it was created")
            .execution_options(synchronize_session=False)
        ).rowcount or 0

    query = select(Notification).where(
        Notification.organization_id == organization_id,
        Notification.status == "pending",
        Notification.attempts < max_attempts,
    )
    if not settings.notify_email_enabled or hold_email:
        # `hold_email` is the tick's way of saying "no SMTP relay configured":
        # attempting would burn all five attempts in five hours and park every
        # message as `failed` for a reason an administrator can still fix.
        # Held, not failed: the rows stay `pending` with their attempts
        # untouched, and are filtered out of the query rather than skipped in
        # the loop -- skipped rows would fill every batch and starve in-app.
        query = query.where(Notification.channel != "email")
    rows = session.execute(
        query.order_by(Notification.created_at).limit(limit)
        .with_for_update(skip_locked=True)
    ).scalars().all()

    for row in rows:
        transport = TRANSPORTS.get(row.channel)
        if transport is None:
            row.status = "failed"
            row.error = f"no transport for channel {row.channel}"
            stats["skipped"] += 1
            continue
        stats["attempted"] += 1
        row.attempts += 1
        try:
            transport(row)
        except Exception as exc:  # noqa: BLE001 - recorded on the row, not raised
            row.error = f"{type(exc).__name__}: {exc}"[:2000]
            # Give up permanently only after max_attempts, so a transient SMTP
            # outage does not silently drop a breach notice.
            row.status = "failed" if row.attempts >= max_attempts else "pending"
            stats["failed"] += 1
            continue
        row.status = "sent"
        row.sent_at = dt.datetime.now(dt.timezone.utc)
        row.error = None
        stats["sent"] += 1
    session.flush()
    return stats


def sign_webhook(secret: str, body: bytes, timestamp: str) -> str:
    """HMAC-SHA256 over `timestamp.body`, the standard replay-safe scheme."""
    mac = hmac.new(secret.encode("utf-8"), f"{timestamp}.".encode() + body, hashlib.sha256)
    return f"t={timestamp},v1={mac.hexdigest()}"


def webhook_targets(
    session: Session, organization_id: uuid.UUID, event: str
) -> list[WebhookEndpoint]:
    rows = session.execute(
        select(WebhookEndpoint).where(
            WebhookEndpoint.organization_id == organization_id,
            WebhookEndpoint.is_enabled.is_(True),
        )
    ).scalars().all()
    # An endpoint with an empty event list subscribes to everything.
    return [r for r in rows if not r.events or event in r.events]


def unread_count(session: Session, user_id: uuid.UUID) -> int:
    rows = session.execute(
        select(Notification).where(
            Notification.recipient_user_id == user_id,
            Notification.channel == "in_app",
            Notification.read_at.is_(None),
        )
    ).scalars().all()
    return len(rows)


__all__ = [
    "BUILTIN_TEMPLATES", "SUPPORTED_LOCALES", "UNMUTABLE_EVENTS", "console_link", "render", "queue",
    "dispatch", "queue_webhooks", "sign_webhook", "webhook_targets", "team_members", "unread_count",
    "TRANSPORTS",
]
