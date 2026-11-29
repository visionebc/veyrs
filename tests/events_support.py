"""Shared helpers for the security-events module tests (tests/test_mod_events_*.py)."""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import select, text

from conftest import ADMIN_PASSWORD, auth_headers
from veyrs import modules
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.events import buffer, service
from veyrs.features.events.pipeline import SourceConfig, ingest_batch
from veyrs.features.events.store import set_store

UTC = dt.timezone.utc
API = "/api/v1/events"


def enable_events(on: bool = True) -> None:
    with SessionLocal() as session:
        modules.set_state(session, {"events": on})


def flush_event_keys() -> None:
    r = buffer.redis_client()
    keys = list(r.scan_iter(buffer.PREFIX + "*"))
    if keys:
        r.delete(*keys)


def reset() -> None:
    flush_event_keys()
    service.invalidate_settings()
    set_store(None)


def ingest(org_id: uuid.UUID, records: list, *, kind: str = "auto", source_id=None,  # noqa: ANN001
           received_at: dt.datetime | None = None, field_map: dict | None = None,
           dataset: str | None = None):
    with SessionLocal() as session:
        src = SourceConfig(id=source_id, kind=kind, field_map=field_map or {}, dataset=dataset)
        return ingest_batch(session, org_id, src, records, received_at=received_at)


def count_events(org_id: uuid.UUID, where: str = "TRUE", params: dict | None = None) -> int:
    with SessionLocal() as session:
        set_tenant(session, org_id)
        return session.execute(text(f"SELECT count(*) FROM security_events WHERE {where}"),
                               params or {}).scalar_one()


def user_headers(client, admin_headers: dict, slug: str, roles: list[str]) -> dict:  # noqa: ANN001
    email = f"ops-{uuid.uuid4().hex[:8]}@example.net"
    r = client.post("/api/v1/users", headers=admin_headers,
                    json={"email": email, "full_name": "Events Operator", "password": ADMIN_PASSWORD,
                          "role_slugs": roles})
    assert r.status_code in (200, 201), r.text
    return auth_headers(client, email, slug)


def api_key_headers(client, admin_headers: dict, scopes: list[str]) -> dict:  # noqa: ANN001
    r = client.post("/api/v1/api-keys", headers=admin_headers,
                    json={"name": f"shipper-{uuid.uuid4().hex[:6]}", "scopes": scopes})
    assert r.status_code == 201, r.text
    return {"X-API-Key": r.json()["api_key"]}


def make_source(org_id: uuid.UUID, **values):  # noqa: ANN003
    from veyrs.features.events.models import EventSource

    values.setdefault("name", f"src-{uuid.uuid4().hex[:6]}")
    values.setdefault("slug", values["name"].lower())
    with SessionLocal() as session:
        set_tenant(session, org_id)
        src = EventSource(organization_id=org_id, **values)
        session.add(src)
        session.commit()
        return src.id


def audit_actions(org_id: uuid.UUID, prefix: str = "events.") -> list[str]:
    from veyrs.models.audit import AuditLog

    with SessionLocal() as session:
        set_tenant(session, org_id)
        return list(session.execute(select(AuditLog.action).where(
            AuditLog.organization_id == org_id, AuditLog.action.like(prefix + "%"))
            .order_by(AuditLog.created_at)).scalars())
