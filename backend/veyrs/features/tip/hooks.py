"""TIP registrations with other modules (imported once per process by `modules.load_hooks`).

* events indicator matcher (``matcher.match_rows``) -- matches every ingested
  batch against the tenant's active indicators;
* events post-store hook (``on_stored``) -- turns the batch's matches into
  sightings, risk observations and (for confident indicators) alerts;
* VQL lookup ``indicators`` (``| lookup indicators on destination.ip``);
* finding-priority factor ``active_exploitation_tip``.

Every registered function checks ``modules.is_enabled("tip")`` when it runs:
the switch changes without a restart.
"""
from __future__ import annotations

import datetime as dt
import logging
import uuid
from typing import Any

from sqlalchemy import select

from ... import modules
from ...db import SessionLocal, set_tenant
from ...services import priority_factors
from ..events import hooks as ev_hooks
from . import matcher
from . import service as svc
from .models import TipIndicator
from .settings import get_settings

log = logging.getLogger("veyrs.tip.hooks")
UTC = dt.timezone.utc

LOOKUP_COLUMNS = [("indicator.id", "keyword"), ("indicator.type", "keyword"),
                  ("indicator.confidence", "long"), ("indicator.tlp", "keyword"),
                  ("indicator.source", "keyword"), ("indicator.labels", "keyword")]


def _where(row: dict, field: str, source_id: Any) -> tuple[str, str]:
    if row.get("host_name"):
        return "host", str(row["host_name"]).lower()
    if field == "destination.ip" and row.get("src_ip"):
        return "ip", str(row["src_ip"])
    if field == "source.ip" and row.get("dst_ip"):
        return "ip", str(row["dst_ip"])
    for col in ("host_ip", "src_ip", "dst_ip"):
        if row.get(col):
            return "ip", str(row[col])
    return "source", str(source_id or "unknown")


def _ts(v: Any) -> dt.datetime:
    a = svc.aware(v)
    return a or dt.datetime.now(UTC)


def on_stored(batch: Any) -> None:
    """events post_store hook: matches -> sightings (+ RBA, + alert)."""
    matches = list(getattr(batch, "indicator_matches", None) or [])
    if not matches or not modules.is_enabled("tip"):
        return
    ids = set()
    for m in matches:
        try:
            ids.add(uuid.UUID(str(m.indicator_id)))
        except ValueError:
            continue
    if not ids:
        return
    groups: dict[tuple, dict] = {}
    for m in matches:
        if m.row_index >= len(batch.rows):
            continue
        row = batch.rows[m.row_index]
        kind, where = _where(row, m.field, batch.source_id)
        key = (m.indicator_id, kind, where)
        g = groups.setdefault(key, {"count": 0, "first": None, "last": None, "field": m.field, "refs": []})
        ts = _ts(row.get("ts"))
        g["count"] += int(row.get("event_count") or 1)
        g["first"] = ts if g["first"] is None or ts < g["first"] else g["first"]
        g["last"] = ts if g["last"] is None or ts > g["last"] else g["last"]
        if row.get("id") and len(g["refs"]) < 10:
            g["refs"].append({"id": str(row["id"]), "ts": ts.isoformat()})
    org_id = batch.organization_id
    with SessionLocal() as session:
        set_tenant(session, org_id)
        cfg = get_settings(session, org_id)
        inds = {str(i.id): i for i in session.execute(select(TipIndicator).where(
            TipIndicator.organization_id == org_id, TipIndicator.id.in_(ids))).scalars()}
        for (ind_id, kind, where), g in groups.items():
            ind = inds.get(str(ind_id))
            if ind is None:
                continue   # another matcher's indicator, or deleted meanwhile
            sighting, _created = svc.upsert_sighting(
                session, org_id, ind, origin="auto", where_kind=kind, where_value=where,
                count=g["count"], first_seen=g["first"], last_seen=g["last"], field=g["field"],
                event_refs=g["refs"])
            svc.report_sighting(session, org_id, ind, sighting, g["count"], cfg)
        session.commit()


class IndicatorLookup:
    """VQL ``lookup indicators on <field>``: the best active indicator for the value."""

    columns = LOOKUP_COLUMNS

    @staticmethod
    def _off_error():
        from ..events.vql import VQLError

        return VQLError("lookup table 'indicators' is not available on this installation "
                        "(the threat intelligence platform module is off)", None, kind="vql_lookup")

    def sql(self, dialect, value_expr: str, value_type: str, org_id: uuid.UUID):  # noqa: ANN001
        if not modules.is_enabled("tip"):
            raise self._off_error()
        if dialect.name != "postgres":
            return None
        with SessionLocal() as s:
            min_conf = int(get_settings(s, org_id)["min_active_confidence"])
        org = dialect.param(org_id, "uuid")
        conf = dialect.param(min_conf, "int")
        if value_type == "ip":
            cond = "i.net >>= {value}"
        else:
            cond = ("i.value_norm IN (lower(CAST({value} AS text)), upper(CAST({value} AS text)), "
                    "rtrim(lower(CAST({value} AS text)), '.'))")
        join = (
            "LEFT JOIN LATERAL (SELECT CAST(i.id AS text) AS \"indicator.id\", i.type AS \"indicator.type\", "
            "i.confidence AS \"indicator.confidence\", i.tlp AS \"indicator.tlp\", "
            "i.source AS \"indicator.source\", "
            "(SELECT string_agg(x, ',') FROM jsonb_array_elements_text(i.labels) AS x) AS \"indicator.labels\" "
            f"FROM tip_indicators i WHERE i.organization_id = {org} AND NOT i.revoked "
            "AND i.valid_from <= now() AND (i.valid_until IS NULL OR i.valid_until > now()) "
            f"AND i.confidence >= {conf} AND ({cond}) ORDER BY i.confidence DESC LIMIT 1) AS {{alias}} ON TRUE")
        return join, LOOKUP_COLUMNS

    def resolve(self, session, org_id: uuid.UUID, values: list[str]) -> dict[str, dict]:  # noqa: ANN001
        if not modules.is_enabled("tip"):
            raise self._off_error()
        out: dict[str, dict] = {}
        for value, hits in svc.lookup(session, org_id, [str(v) for v in values if v not in (None, "")]).items():
            best = max(hits, key=lambda h: h["confidence"])
            out[value] = {"indicator.id": best["id"], "indicator.type": best["type"],
                          "indicator.confidence": best["confidence"], "indicator.tlp": best["tlp"],
                          "indicator.source": best["source"], "indicator.labels": ",".join(best["labels"])}
        return out


LOOKUP = IndicatorLookup()


def register() -> None:
    """Idempotent: (re-)register every TIP hook (tests call it after `hooks.unregister`)."""
    ev_hooks.register_indicator_matcher(matcher.match_rows)
    ev_hooks.post_store(on_stored)
    ev_hooks.register_lookup("indicators", LOOKUP)
    priority_factors.register("active_exploitation_tip", "tip", svc.priority_provider,
                              concept="threat_intel_exploitation")


register()
