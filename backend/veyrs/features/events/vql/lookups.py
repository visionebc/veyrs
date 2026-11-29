"""VQL lookup tables (``| lookup <table> on <field>``).

A provider is any object with:

* ``columns: list[tuple[str, str]]`` - output columns (name, VQL type);
* ``resolve(session, org_id, values: list[str]) -> dict[str, dict]`` - Python
  resolution, value -> {column: value}; used on backends without a SQL join
  (ClickHouse), where the lookup must be the last command;
* optionally ``sql(dialect, value_expr, value_type, org_id) -> (join_sql,
  columns) | None`` - a ``LEFT JOIN LATERAL (...) AS {alias} ON TRUE``
  fragment for PostgreSQL; ``{value}`` and ``{alias}`` are substituted by the
  compiler; every value inside must be a ``dialect.param``. The fragment MUST
  filter on the tenant (``org_id``) itself, in addition to RLS.

``assets`` is built in. Other modules register theirs with
``hooks.register_lookup(name, provider)`` (``indicators`` is reserved for the
TIP module).
"""
from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.dialects.postgresql import array as pg_array

ASSET_COLUMNS = [("asset.lookup_id", "keyword"), ("asset.name", "keyword"),
                 ("asset.criticality", "keyword"), ("asset.environment", "keyword"),
                 ("asset.exposure", "keyword")]


class AssetLookup:
    """Match a field value against the asset inventory: an address in
    ``ip_addresses``, or hostname / FQDN / name (case-insensitive), or the
    asset id. First match by creation date wins."""

    columns = ASSET_COLUMNS

    def sql(self, dialect, value_expr: str, value_type: str, org_id: uuid.UUID):  # noqa: ANN001
        if dialect.name != "postgres":
            return None
        v = "host({value})" if value_type == "ip" else "CAST({value} AS text)"
        org = dialect.param(org_id, "uuid")
        join = (
            "LEFT JOIN LATERAL (SELECT CAST(a.id AS text) AS \"asset.lookup_id\", "
            "a.name AS \"asset.name\", a.criticality AS \"asset.criticality\", "
            "a.environment AS \"asset.environment\", a.exposure AS \"asset.exposure\" "
            f"FROM assets a WHERE a.organization_id = {org} AND a.deleted_at IS NULL AND ("
            f"a.ip_addresses ? {v} OR lower(a.hostname) = lower({v}) "
            f"OR lower(a.fqdn) = lower({v}) OR lower(a.name) = lower({v}) "
            f"OR CAST(a.id AS text) = {v}) ORDER BY a.created_at LIMIT 1) AS {{alias}} ON TRUE")
        return join, ASSET_COLUMNS

    def resolve(self, session, org_id: uuid.UUID, values: list[str]) -> dict[str, dict]:  # noqa: ANN001
        from ....db import set_tenant
        from ....models.assets import Asset

        wanted = sorted({str(v) for v in values if v not in (None, "")})
        if not wanted:
            return {}
        set_tenant(session, org_id)
        lowered = [w.lower() for w in wanted]
        rows = session.execute(
            select(Asset).where(Asset.organization_id == org_id, Asset.deleted_at.is_(None), or_(
                Asset.ip_addresses.has_any(pg_array(wanted)), func.lower(Asset.hostname).in_(lowered),
                func.lower(Asset.fqdn).in_(lowered), func.lower(Asset.name).in_(lowered)))
            .order_by(Asset.created_at)).scalars().all()
        out: dict[str, dict] = {}
        for a in rows:
            record = {"asset.lookup_id": str(a.id), "asset.name": a.name,
                      "asset.criticality": a.criticality, "asset.environment": a.environment,
                      "asset.exposure": a.exposure}
            keys = {str(ip) for ip in (a.ip_addresses or [])} | {
                (x or "").lower() for x in (a.hostname, a.fqdn, a.name)}
            for w in wanted:
                if w in keys or w.lower() in keys:
                    out.setdefault(w, record)
        return out


_BUILTIN: dict[str, Any] = {"assets": AssetLookup()}


def builtin_provider(name: str) -> Any | None:
    return _BUILTIN.get(name)
