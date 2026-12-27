"""Shared helpers for the detection and cases module tests (tests/test_mod_detection_*.py,
tests/test_mod_cases_*.py)."""
from __future__ import annotations

import datetime as dt
import itertools
import uuid

from sqlalchemy import select

from conftest import ADMIN_PASSWORD, auth_headers
from veyrs import modules
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.events import service as ev_service
from veyrs.features.events.pipeline import SourceConfig, ingest_batch
from veyrs.features.events.store import set_store

UTC = dt.timezone.utc
API = "/api/v1/detection"
CASES = "/api/v1/cases"
_seq = itertools.count(1)


def switch(**state: bool) -> None:
    with SessionLocal() as session:
        modules.set_state(session, state)


def enable(detection: bool = True, cases: bool = False) -> None:
    switch(events=True, detection=detection, cases=cases)


def reset() -> None:
    from veyrs.features.events import buffer

    r = buffer.redis_client()
    keys = list(r.scan_iter(buffer.PREFIX + "*"))
    if keys:
        r.delete(*keys)
    ev_service.invalidate_settings()
    set_store(None)


def no_starter(org_id: uuid.UUID) -> None:
    """Mark the starter pack installed so scheduler tests see only their own rules."""
    from veyrs.features.detection import starter
    from veyrs.features.detection.models import DetectionSettings

    with SessionLocal() as s:
        set_tenant(s, org_id)
        row = s.execute(select(DetectionSettings).where(
            DetectionSettings.organization_id == org_id)).scalar_one_or_none()
        if row is None:
            row = DetectionSettings(organization_id=org_id, values={})
            s.add(row)
        row.values = {**(row.values or {}), "_starter_version": starter.STARTER_VERSION}
        s.commit()


def win(eid: int, ts: dt.datetime, *, user: str = "alice", ip: str | None = "198.51.100.7",
        host: str = "ws01", channel: str | None = None, **data) -> dict:  # noqa: ANN003
    """An NXLog-style Windows event (flat EventData)."""
    rec = {"EventID": eid, "Hostname": host, "EventTime": ts.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S"),
           "Channel": channel or ("System" if eid == 7045 else "Security"),
           "TargetUserName": user, "RecordNumber": next(_seq), "Nonce": uuid.uuid4().hex}
    if ip:
        rec["IpAddress"] = ip
    rec.update(data)
    return rec


def ingest(org_id: uuid.UUID, records: list, *, kind: str = "windows",
           received_at: dt.datetime | None = None):  # noqa: ANN201
    with SessionLocal() as session:
        return ingest_batch(session, org_id, SourceConfig(kind=kind), records,
                            received_at=received_at)


def make_rule(org_id: uuid.UUID, data: dict, *, deploy_at: dt.datetime | None = None,
              key: str | None = None, author: uuid.UUID | None = None):  # noqa: ANN201
    """Create a rule through the service and (optionally) put it live from ``deploy_at``."""
    from veyrs.features.detection import rules

    with SessionLocal() as s:
        set_tenant(s, org_id)
        rule = rules.create(s, org_id, data, actor_id=author, actor_label="test", key=key)
        if deploy_at is not None:
            rule.status = "deployed"
            rule.tested_version = rule.approved_version = rule.deployed_version = rule.current_version
            rule.enabled = True
            rule.watermark = deploy_at
            rule.next_run_at = deploy_at
        s.commit()
        return rule.id


def run(org_id: uuid.UUID, rule_id: uuid.UUID, now: dt.datetime):  # noqa: ANN201
    from veyrs.features.detection import scheduler
    from veyrs.features.detection.models import DetectionRule

    with SessionLocal() as s:
        set_tenant(s, org_id)
        rule = s.get(DetectionRule, rule_id)
        out = scheduler.run_rule(s, rule, now=now)
        s.commit()
        return {"status": out.status, "hits": out.hits, "alerts": out.alerts, "error": out.error,
                "rows": out.rows_scanned, "suppressed": out.suppressed}


def alerts(org_id: uuid.UUID, **filters) -> list:  # noqa: ANN003
    from veyrs.features.detection.models import Alert

    with SessionLocal() as s:
        set_tenant(s, org_id)
        stmt = select(Alert).where(Alert.organization_id == org_id)
        for k, v in filters.items():
            stmt = stmt.where(getattr(Alert, k) == v)
        return list(s.execute(stmt.order_by(Alert.number)).scalars())


def hits(org_id: uuid.UUID, rule_id: uuid.UUID) -> list:
    from veyrs.features.detection.models import DetectionHit

    with SessionLocal() as s:
        set_tenant(s, org_id)
        return list(s.execute(select(DetectionHit).where(DetectionHit.rule_id == rule_id)
                              .order_by(DetectionHit.created_at)).scalars())


def user_headers(client, admin_headers: dict, slug: str, roles: list[str]) -> tuple[dict, uuid.UUID]:  # noqa: ANN001
    email = f"soc-{uuid.uuid4().hex[:8]}@example.net"
    r = client.post("/api/v1/users", headers=admin_headers,
                    json={"email": email, "full_name": f"Analyst {email[:8]}", "password": ADMIN_PASSWORD,
                          "role_slugs": roles})
    assert r.status_code in (200, 201), r.text
    return auth_headers(client, email, slug), uuid.UUID(r.json()["id"])


def audit_actions(org_id: uuid.UUID, prefix: str) -> list[str]:
    from veyrs.models.audit import AuditLog

    with SessionLocal() as session:
        set_tenant(session, org_id)
        return list(session.execute(select(AuditLog.action).where(
            AuditLog.organization_id == org_id, AuditLog.action.like(prefix + "%"))
            .order_by(AuditLog.created_at)).scalars())


def minute(t: dt.datetime) -> dt.datetime:
    return t.replace(second=0, microsecond=0)
