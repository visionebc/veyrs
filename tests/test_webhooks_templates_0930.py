"""0.92: outbound webhooks and tenant notification-template overrides.

Both tables (`webhook_endpoints`, `notification_templates`) existed with
readers and no writer: no endpoint could be created or sent to, and `render`
looked for an override nobody could store.
"""
from __future__ import annotations

import hashlib
import hmac
import uuid

import httpx
import pytest
from sqlalchemy import select

from conftest import ADMIN_PASSWORD, auth_headers, through_httpx
from veyrs.db import SessionLocal, set_tenant
from veyrs.models import Notification, WebhookEndpoint
from veyrs.services import notifications

API = "/api/v1/notifications"


def _hook(client, headers, **body):
    body = {"slug": f"hook-{uuid.uuid4().hex[:6]}", "name": "SIEM",
            "url": "https://203.0.113.10/veyrs", "events": ["sla.breached"], **body}
    r = client.post(f"{API}/webhooks", headers=headers, json=body)
    assert r.status_code == 201, r.text
    return r.json()


def test_webhook_crud_shows_the_secret_once(client, admin_a, admin_b):
    made = _hook(client, admin_a)
    assert made["secret"] and made["signed"] is True
    listed = client.get(f"{API}/webhooks", headers=admin_a).json()
    row = next(w for w in listed if w["id"] == made["id"])
    assert "secret" not in row and "secret_enc" not in row
    assert client.get(f"{API}/webhooks", headers=admin_b).json() == [] or all(
        w["id"] != made["id"] for w in client.get(f"{API}/webhooks", headers=admin_b).json())

    r = client.patch(f"{API}/webhooks/{made['id']}", headers=admin_a,
                     json={"is_enabled": False, "events": []})
    assert r.status_code == 200 and r.json()["is_enabled"] is False and r.json()["events"] == []
    rotated = client.post(f"{API}/webhooks/{made['id']}/secret", headers=admin_a).json()
    assert rotated["secret"] and rotated["secret"] != made["secret"]
    assert client.delete(f"{API}/webhooks/{made['id']}", headers=admin_b).status_code == 404
    assert client.delete(f"{API}/webhooks/{made['id']}", headers=admin_a).status_code == 204


@pytest.mark.parametrize("body", [
    {"url": "ftp://203.0.113.10/x"}, {"url": "not a url"}, {"events": ["no.such.event"]},
    {"slug": "Has Spaces"},
])
def test_webhook_create_validates(client, admin_a, body):
    payload = {"slug": f"hook-{uuid.uuid4().hex[:6]}", "name": "x",
               "url": "https://203.0.113.10/x", **body}
    assert client.post(f"{API}/webhooks", headers=admin_a, json=payload).status_code == 422


def test_webhook_admin_needs_notification_admin(client, admin_a, org_a):
    email = f"ro-{uuid.uuid4().hex[:8]}@example.net"
    assert client.post("/api/v1/users", headers=admin_a, json={
        "email": email, "full_name": "Read Only", "password": ADMIN_PASSWORD,
        "role_slugs": ["read-only"]}).status_code == 201
    ro = auth_headers(client, email, org_a[1])
    assert client.post(f"{API}/webhooks", headers=ro, json={
        "slug": "nope", "name": "x", "url": "https://203.0.113.10/x"}).status_code == 403


class _Recorder:
    def __init__(self, status_code: int = 200):
        self.calls, self.status_code = [], status_code

    def __call__(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return httpx.Response(self.status_code, request=httpx.Request("POST", url))


def test_a_queued_webhook_is_signed_sent_and_retried(client, admin_a, org_a, monkeypatch):
    org_id = org_a[0]
    made = _hook(client, admin_a)
    other = _hook(client, admin_a, events=["ticket.created"])   # not subscribed
    ok = _Recorder(200)
    through_httpx(monkeypatch)
    monkeypatch.setattr(httpx, "post", ok)
    with SessionLocal() as session:
        set_tenant(session, org_id)
        rows = notifications.queue_webhooks(session, org_id, "sla.breached",
                                            {"title": "CVE on web-01", "link": "/#/findings/x"})
        assert len(rows) == 1
        stats = notifications.dispatch(session, org_id)
        session.commit()
        assert stats["sent"] >= 1
        url, kwargs = ok.calls[-1]
        assert url == "https://203.0.113.10/veyrs" and kwargs["follow_redirects"] is False
        sig = kwargs["headers"]["X-VEYRS-Signature"]
        ts, mac = sig.split(",")[0][2:], sig.split(",v1=")[1]
        expected = hmac.new(made["secret"].encode(), f"{ts}.".encode() + kwargs["content"],
                            hashlib.sha256).hexdigest()
        assert hmac.compare_digest(mac, expected)
        assert b'"event": "sla.breached"' in kwargs["content"]
        assert b"_webhook_endpoint" not in kwargs["content"]
        endpoint = session.get(WebhookEndpoint, uuid.UUID(made["id"]))
        assert endpoint.last_status == 200 and endpoint.last_error is None
        assert session.get(WebhookEndpoint, uuid.UUID(other["id"])).last_sent_at is None

    failing = _Recorder(503)
    monkeypatch.setattr(httpx, "post", failing)
    with SessionLocal() as session:
        set_tenant(session, org_id)
        row = notifications.queue_webhooks(session, org_id, "sla.breached", {"title": "x"})[0]
        notifications.dispatch(session, org_id)
        session.commit()
        session.refresh(row)
        assert row.status == "pending" and row.attempts == 1 and "503" in row.error
        assert session.get(WebhookEndpoint, uuid.UUID(made["id"])).last_status == 503


def test_a_webhook_to_a_metadata_address_is_never_called(client, admin_a, org_a, monkeypatch):
    org_id = org_a[0]
    _hook(client, admin_a, url="http://169.254.169.254/latest/meta-data", events=["sla.warned"])
    rec = _Recorder()
    through_httpx(monkeypatch)
    monkeypatch.setattr(httpx, "post", rec)
    with SessionLocal() as session:
        set_tenant(session, org_id)
        row = notifications.queue_webhooks(session, org_id, "sla.warned", {"title": "x"})[0]
        notifications.dispatch(session, org_id)
        session.commit()
        session.refresh(row)
        assert row.status == "pending" and "OutboundBlocked" in row.error
    assert rec.calls == []


def test_workflow_notify_webhook_channel_queues_once_per_endpoint(client, admin_a, org_a):
    from veyrs.services import workflow

    org_id = org_a[0]
    _hook(client, admin_a, events=["sla.escalated"])
    with SessionLocal() as session:
        set_tenant(session, org_id)
        ctx = workflow.WorkflowContext(org_id, trigger="sla.escalated")
        out = workflow.ACTIONS["notify"](session, ctx, {
            "channels": ["webhook"], "to": ["team:a", "team:b"], "event": "sla.escalated"})
        assert out["status"] == "ok" and out["detail"]["queued"] == 1
        rows = session.execute(select(Notification).where(
            Notification.organization_id == org_id, Notification.channel == "webhook")).scalars().all()
        assert len(rows) == 1
        session.rollback()
    channels = {o["value"] for f in workflow.ACTION_SCHEMA["notify"]["fields"]
                if f["name"] == "channels" for o in f["options"]}
    assert "webhook" in channels and "webhook" in notifications.TRANSPORTS


# --- template overrides ---------------------------------------------------------------
def test_template_override_roundtrip_and_render(client, admin_a, org_a):
    org_id = org_a[0]
    listed = client.get(f"{API}/templates", headers=admin_a).json()
    sla = next(e for e in listed["events"] if e["event"] == "sla.breached")
    assert {"title", "link"} <= set(sla["variables"])

    r = client.put(f"{API}/templates/sla.breached/de", headers=admin_a,
                   json={"subject": "SLA verletzt: {title}", "body": "Siehe {link}"})
    assert r.status_code == 200, r.text
    with SessionLocal() as session:
        set_tenant(session, org_id)
        subject, body = notifications.render("sla.breached", "de",
                                             {"title": "web-01", "link": "L"}, session, org_id)
        assert (subject, body) == ("SLA verletzt: web-01", "Siehe L")
    assert client.delete(f"{API}/templates/sla.breached/de", headers=admin_a).status_code == 204
    with SessionLocal() as session:
        set_tenant(session, org_id)
        subject, _ = notifications.render("sla.breached", "de", {"title": "web-01"}, session, org_id)
        assert subject != "SLA verletzt: web-01"


@pytest.mark.parametrize("path,body,code", [
    ("sla.breached/en", {"subject": "{not_a_variable}", "body": "x"}, 422),
    ("sla.breached/en", {"subject": "x", "body": "unbalanced {title"}, 422),
    ("sla.breached/en", {"subject": "{title.__class__}", "body": "x"}, 422),
    ("sla.breached/rm", {"subject": "x", "body": "x"}, 422),
    ("no.such.event/en", {"subject": "x", "body": "x"}, 404),
])
def test_template_override_is_validated(client, admin_a, path, body, code):
    assert client.put(f"{API}/templates/{path}", headers=admin_a, json=body).status_code == code
