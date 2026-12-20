"""Outbound webhooks and tenant notification-template overrides (0.93.0).

Both tables existed with no writer: `webhook_endpoints` (the model, the
signature helper and the subscription filter were there, nothing created an
endpoint or sent to one) and `notification_templates` (`render` reads a tenant
override first, nobody could store one). Organization configuration, no
finding-level rows: tagged `administration`.

Delivery is the notification pipeline's: a workflow `notify` step with the
`webhook` channel queues one row per subscribed endpoint, and the dispatcher
(the hourly tick, or `POST /notifications/dispatch`) sends and retries it.
"""
from __future__ import annotations

import datetime as dt
import secrets
import string
import uuid
from typing import Annotated, Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select

from ...models import NotificationTemplate, WebhookEndpoint
from ...models.workflow import TriggerType
from ...security.deps import Principal, TenantSession, audit_actor as _actor, require
from ...security.secrets import encrypt
from ...services import audit, notifications as notify_service

router = APIRouter(prefix="/notifications", tags=["administration"])


def _known_events() -> set[str]:
    """What a webhook may subscribe to / a template may override: every event
    with a built-in template plus every workflow trigger (a `notify` step
    defaults its event to the trigger name)."""
    return set(notify_service.BUILTIN_TEMPLATES) | {t.value for t in TriggerType}


# ---------------------------------------------------------------------------
# Webhooks
# ---------------------------------------------------------------------------
def _check_url(value: str | None) -> str | None:
    if value is None:
        return None
    parts = urlsplit(value.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("url must be http(s) with a host name")
    return value.strip()


def _check_events(value: list[str] | None) -> list[str] | None:
    if value is None:
        return None
    unknown = sorted(set(value) - _known_events())
    if unknown:
        raise ValueError(f"unknown events {unknown}")
    return list(dict.fromkeys(value))


class WebhookWrite(BaseModel):
    slug: str = Field(min_length=1, max_length=80, pattern=r"^[a-z0-9][a-z0-9-]*$")
    name: str = Field(min_length=1, max_length=200)
    #: Checked by `net_guard` on every delivery, not here: a name that does not
    #: resolve from the API host today may resolve from the worker tomorrow.
    url: str = Field(min_length=1, max_length=1000)
    is_enabled: bool = True
    #: Empty = every event.
    events: list[str] = Field(default_factory=list, max_length=100)

    _url = field_validator("url")(lambda v: _check_url(v))
    _ev = field_validator("events")(lambda v: _check_events(v))


class WebhookUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    url: str | None = Field(default=None, min_length=1, max_length=1000)
    is_enabled: bool | None = None
    events: list[str] | None = Field(default=None, max_length=100)

    _url = field_validator("url")(lambda v: _check_url(v))
    _ev = field_validator("events")(lambda v: _check_events(v))


class WebhookOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    slug: str
    name: str
    url: str
    is_enabled: bool
    events: list[str]
    last_status: int | None
    last_error: str | None
    last_sent_at: dt.datetime | None
    created_at: dt.datetime
    #: Whether a signing secret is set; the secret itself is shown once only.
    signed: bool = False


def _out(row: WebhookEndpoint) -> WebhookOut:
    out = WebhookOut.model_validate(row)
    out.signed = bool(row.secret_enc)
    return out


def _webhook(session, principal: Principal, webhook_id: uuid.UUID) -> WebhookEndpoint:
    row = session.get(WebhookEndpoint, webhook_id)
    if row is None or row.organization_id != principal.organization_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "webhook not found")
    return row


def _secret_reply(row: WebhookEndpoint, secret: str) -> dict[str, Any]:
    return {**_out(row).model_dump(mode="json"), "secret": secret,
            "signature_header": "X-VEYRS-Signature",
            "algorithm": "t=<unix time>,v1=<hex HMAC-SHA256 of '<t>.' + raw body>"}


@router.get("/webhooks", response_model=list[WebhookOut], summary="Outbound webhooks")
def list_webhooks(
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("notification:read"))],
) -> list[WebhookOut]:
    rows = session.execute(
        select(WebhookEndpoint).where(WebhookEndpoint.organization_id == principal.organization_id)
        .order_by(WebhookEndpoint.name)
    ).scalars().all()
    return [_out(r) for r in rows]


@router.post("/webhooks", status_code=status.HTTP_201_CREATED,
             summary="Add an outbound webhook; answers its signing secret once")
def create_webhook(
    payload: WebhookWrite,
    request: Request,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("notification:admin"))],
) -> dict[str, Any]:
    if session.execute(select(WebhookEndpoint.id).where(
            WebhookEndpoint.organization_id == principal.organization_id,
            WebhookEndpoint.slug == payload.slug)).first() is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "slug already exists")
    secret = secrets.token_urlsafe(32)
    row = WebhookEndpoint(organization_id=principal.organization_id, **payload.model_dump(),
                          secret_enc=encrypt(secret))
    session.add(row)
    session.flush()
    audit.record(session, action="webhook.create", object_type="webhook_endpoint",
                 object_id=row.id, object_label=row.slug,
                 changes={"url": row.url, "events": row.events}, **_actor(request, principal))
    session.commit()
    session.refresh(row)
    return _secret_reply(row, secret)


@router.patch("/webhooks/{webhook_id}", response_model=WebhookOut, summary="Change a webhook")
def update_webhook(
    webhook_id: uuid.UUID,
    payload: WebhookUpdate,
    request: Request,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("notification:admin"))],
) -> WebhookOut:
    row = _webhook(session, principal, webhook_id)
    changes = {k: v for k, v in payload.model_dump(exclude_unset=True).items() if v is not None}
    before = {k: getattr(row, k) for k in changes}
    for key, value in changes.items():
        setattr(row, key, value)
    audit.record(session, action="webhook.update", object_type="webhook_endpoint",
                 object_id=row.id, object_label=row.slug,
                 changes=audit.diff(before, changes), **_actor(request, principal))
    session.commit()
    session.refresh(row)
    return _out(row)


@router.post("/webhooks/{webhook_id}/secret",
             summary="Mint a new signing secret for a webhook; shown once")
def rotate_webhook_secret(
    webhook_id: uuid.UUID,
    request: Request,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("notification:admin"))],
) -> dict[str, Any]:
    row = _webhook(session, principal, webhook_id)
    secret = secrets.token_urlsafe(32)
    row.secret_enc = encrypt(secret)
    audit.record(session, action="webhook.secret_rotated", object_type="webhook_endpoint",
                 object_id=row.id, object_label=row.slug, **_actor(request, principal))
    session.commit()
    session.refresh(row)
    return _secret_reply(row, secret)


@router.delete("/webhooks/{webhook_id}", status_code=204, response_class=Response,
               response_model=None, summary="Delete a webhook")
def delete_webhook(
    webhook_id: uuid.UUID,
    request: Request,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("notification:admin"))],
) -> Response:
    row = _webhook(session, principal, webhook_id)
    audit.record(session, action="webhook.delete", object_type="webhook_endpoint",
                 object_id=row.id, object_label=row.slug, **_actor(request, principal))
    session.delete(row)
    session.commit()
    return Response(status_code=204)


# ---------------------------------------------------------------------------
# Template overrides
# ---------------------------------------------------------------------------
def template_variables(event: str) -> set[str]:
    """The placeholders an override of `event` may use: those of its built-in
    templates. An event without a built-in template (a workflow trigger used as
    the `notify` event) gets the workflow context's keys."""
    fields: set[str] = set()
    for template in notify_service.BUILTIN_TEMPLATES.get(event, {}).values():
        for text in template.values():
            fields |= {f for _, f, _, _ in string.Formatter().parse(text) if f}
    return fields or set(WORKFLOW_VARIABLES)


#: `WorkflowContext.as_template` keys (services/workflow.py).
WORKFLOW_VARIABLES = ("trigger", "title", "asset", "risk_score", "risk_level", "severity",
                      "due_at", "percent_used", "link", "reference", "priority", "state",
                      "previous_state")


class TemplateWrite(BaseModel):
    subject: str = Field(min_length=1, max_length=300)
    body: str = Field(min_length=1, max_length=20000)


class TemplateOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    slug: str
    locale: str
    subject: str
    body: str


def _check_template(event: str, locale: str, payload: TemplateWrite) -> None:
    if event not in _known_events():
        raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown notification event")
    if locale not in notify_service.SUPPORTED_LOCALES:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                            f"locale must be one of {list(notify_service.SUPPORTED_LOCALES)}")
    allowed = template_variables(event)
    for label, text in (("subject", payload.subject), ("body", payload.body)):
        try:
            used = {f for _, f, _, _ in string.Formatter().parse(text) if f is not None}
        except ValueError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                                f"{label}: {exc}; write a literal brace as {{{{ or }}}}") from None
        # `{0}`, `{a.b}`, `{a[0]}` and empty `{}` are not variables of any template.
        unknown = sorted(f or "{}" for f in used if f not in allowed)
        if unknown:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                                f"{label}: unknown placeholders {unknown}; "
                                f"available: {sorted(allowed)}")


@router.get("/templates", summary="Notification templates: variables and this organization's overrides")
def list_templates(
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("notification:read"))],
) -> dict[str, Any]:
    rows = session.execute(
        select(NotificationTemplate).where(
            NotificationTemplate.organization_id == principal.organization_id)
        .order_by(NotificationTemplate.slug, NotificationTemplate.locale)
    ).scalars().all()
    return {
        "events": [{"event": e, "variables": sorted(template_variables(e)),
                    "builtin": notify_service.BUILTIN_TEMPLATES.get(e, {}).get("en")}
                   for e in sorted(_known_events())],
        "locales": list(notify_service.SUPPORTED_LOCALES),
        "overrides": [TemplateOut.model_validate(r).model_dump(mode="json") for r in rows],
    }


@router.put("/templates/{event}/{locale}", response_model=TemplateOut,
            summary="Override one notification template for this organization")
def put_template(
    event: str,
    locale: str,
    payload: TemplateWrite,
    request: Request,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("notification:admin"))],
) -> TemplateOut:
    _check_template(event, locale, payload)
    row = session.execute(select(NotificationTemplate).where(
        NotificationTemplate.organization_id == principal.organization_id,
        NotificationTemplate.slug == event, NotificationTemplate.locale == locale,
    )).scalars().first()
    if row is None:
        row = NotificationTemplate(organization_id=principal.organization_id, slug=event,
                                   locale=locale, subject="", body="")
        session.add(row)
    row.subject, row.body = payload.subject, payload.body
    session.flush()
    audit.record(session, action="notification_template.put", object_type="notification_template",
                 object_id=row.id, object_label=f"{event}/{locale}", **_actor(request, principal))
    session.commit()
    session.refresh(row)
    return TemplateOut.model_validate(row)


@router.delete("/templates/{event}/{locale}", status_code=204, response_class=Response,
               response_model=None, summary="Remove an override; the built-in template applies again")
def delete_template(
    event: str,
    locale: str,
    request: Request,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("notification:admin"))],
) -> Response:
    row = session.execute(select(NotificationTemplate).where(
        NotificationTemplate.organization_id == principal.organization_id,
        NotificationTemplate.slug == event, NotificationTemplate.locale == locale,
    )).scalars().first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no override for this event and locale")
    audit.record(session, action="notification_template.delete", object_type="notification_template",
                 object_id=row.id, object_label=f"{event}/{locale}", **_actor(request, principal))
    session.delete(row)
    session.commit()
    return Response(status_code=204)
