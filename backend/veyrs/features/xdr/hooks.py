"""Registrations with the events module (imported once per process by load_hooks)."""
from __future__ import annotations

import logging

from ... import modules
from ..events import hooks as event_hooks

log = logging.getLogger("veyrs.xdr.hooks")


@event_hooks.post_store
def extract_signals(batch: event_hooks.StoredBatch) -> None:
    """Keep the notable events of a stored batch as XDR signals.

    Pure-Python classification of the batch (no per-row query); one INSERT
    batch in a short own transaction, only when there is something to keep.
    """
    if not modules.is_enabled("xdr"):
        return
    from . import signals as sig

    found = [s for s in (sig.extract(r) for r in batch.rows) if s is not None]
    if not found:
        return
    from ...db import SessionLocal, set_tenant
    from .models import XdrSignal

    rows = sig.aggregate(found)
    with SessionLocal() as session:
        set_tenant(session, batch.organization_id)
        for s in rows:
            session.add(XdrSignal(organization_id=batch.organization_id, ts=s["ts"],
                                  event_id=s["event_id"], event_ts=s["event_ts"],
                                  dataset=s["dataset"], domain=s["domain"], kind=s["kind"],
                                  severity=min(100, max(0, int(s["severity"]))),
                                  user_name=s["user_name"], host_name=s["host_name"],
                                  source_ip=s["source_ip"], destination_ip=s["destination_ip"],
                                  technique_ids=s["technique_ids"], count=s.get("count", 1),
                                  summary=s["summary"], detail=s.get("detail") or {}))
        session.commit()
