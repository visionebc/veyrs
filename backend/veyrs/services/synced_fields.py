"""What the asset sources said about each asset, as columns (0.75.0).

A sync stages each record in `asset_source_records` and promotes only the
fields the register has columns for. Everything else a source carried -- the
template's `extra.*` targets, the team/owner/status labels -- stayed in
staging, visible nowhere on the Assets screen. This module reads it back per
asset, by a key the console can name: `extra.<name>` or a record column.

It also matches assets to teams by one of those keys (the owner's "a synced
field could pair a device with its team"): a value maps to a team by an
explicit choice, else by the team's name or slug. A rule saved on the source
is re-applied after every sync, so devices that arrive later get their team.
"""
from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import String, cast, func, select, text, update
from sqlalchemy.orm import Session

from ..db import id_in, note_owner_change
from ..models import Asset, Team
from ..models.cmdb import AssetSource, AssetSourceRecord
from . import audit

R = AssetSourceRecord

#: Record columns that read as one text value.
TEXT_COLUMNS: tuple[str, ...] = (
    "serial", "location", "team_label", "owner_label", "status_label",
    "operating_system", "os_version", "fqdn", "hostname", "asset_type",
    "environment", "criticality", "exposure", "data_classification",
)
#: Record columns holding a JSON list; shown and filtered comma-joined.
LIST_COLUMNS: tuple[str, ...] = ("tags", "ip_addresses", "mac_addresses")
#: `extra` keys that are bookkeeping, not data the source carried.
HIDDEN_EXTRA = frozenset({"unmapped"})
#: Distinct values a team match reports back (the counts cover all of them).
MATCH_VALUES_MAX = 500


class SyncedFieldError(ValueError):
    """The key names no synced field (422)."""


def _extra_name(key: str) -> str | None:
    if key.startswith("extra."):
        name = key[len("extra."):]
        if name and name not in HIDDEN_EXTRA:
            return name
    return None


def check_key(key: str, *, text_only: bool = False) -> str:
    if _extra_name(key) or key in TEXT_COLUMNS or (key in LIST_COLUMNS and not text_only):
        return key
    raise SyncedFieldError(f"unknown synced field: {key!r}")


def expr(key: str):
    """The SQL text of one key on a staged record."""
    check_key(key)
    name = _extra_name(key)
    if name:
        return R.extra[name].astext
    column = getattr(R, key)
    return cast(column, String) if key in LIST_COLUMNS else column


def value_of(record_values: dict[str, Any], key: str) -> str:
    """One key of one record as display text ('' when absent)."""
    name = _extra_name(key)
    value = (record_values.get("extra") or {}).get(name) if name else record_values.get(key)
    if isinstance(value, list):
        return ", ".join(str(v) for v in value if v not in (None, ""))
    if isinstance(value, dict):
        return ", ".join(f"{k}={v}" for k, v in value.items())
    return "" if value is None else str(value).strip()


def available(session: Session, organization_id: uuid.UUID,
              source_id: uuid.UUID | None = None) -> list[dict[str, Any]]:
    """Every key some record linked to an asset carries, with how many do."""
    conds = [R.organization_id == organization_id, R.asset_id.isnot(None)]
    if source_id is not None:
        conds.append(R.source_id == source_id)
    out: list[dict[str, Any]] = []
    counts = session.execute(
        select(*[func.count(getattr(R, c)) for c in TEXT_COLUMNS],
               *[func.count(func.nullif(func.jsonb_array_length(getattr(R, c)), 0))
                 for c in LIST_COLUMNS]).where(*conds)
    ).one()
    for column, n in zip(TEXT_COLUMNS + LIST_COLUMNS, counts):
        if n:
            out.append({"key": column, "label": column.replace("_", " "), "count": n})
    key = func.jsonb_object_keys(R.extra).label("k")
    for name, n in session.execute(
        select(key, func.count()).where(*conds).group_by(text("k")).order_by(text("k"))
    ).all():
        if name not in HIDDEN_EXTRA:
            out.append({"key": f"extra.{name}", "label": name, "count": n})
    return out


def values_for(session: Session, organization_id: uuid.UUID,
               asset_ids: list[uuid.UUID], keys: list[str]) -> dict[uuid.UUID, dict[str, str]]:
    """{asset_id: {key: text}} -- distinct values of every source, joined."""
    if not asset_ids or not keys:
        return {}
    columns = sorted({k for k in keys if not _extra_name(k)})
    rows = session.execute(
        select(R.asset_id, R.extra, *[getattr(R, c) for c in columns])
        .where(R.organization_id == organization_id, R.asset_id.in_(asset_ids))
        .order_by(R.last_seen_at.desc().nullslast())
    ).all()
    found: dict[uuid.UUID, dict[str, list[str]]] = {}
    for row in rows:
        record = {"extra": row[1], **dict(zip(columns, row[2:]))}
        per = found.setdefault(row[0], {})
        for key in keys:
            v = value_of(record, key)
            if v and v not in per.setdefault(key, []):
                per[key].append(v)
    return {aid: {k: " · ".join(v) for k, v in per.items()} for aid, per in found.items()}


def asset_filter(organization_id: uuid.UUID, key: str, needle: str):
    """`Asset.id IN (records whose <key> contains <needle>)`."""
    return Asset.id.in_(
        select(R.asset_id).where(R.organization_id == organization_id,
                                 R.asset_id.isnot(None),
                                 expr(key).ilike(f"%{needle.strip()}%")))


# ---------------------------------------------------------------------------
# Matching assets to teams by a synced field
# ---------------------------------------------------------------------------
def match_teams(session: Session, organization_id: uuid.UUID, source: AssetSource, *,
                field: str, value_map: dict[str, str] | None = None,
                overwrite: bool = False, dry_run: bool = True,
                actor_id: uuid.UUID | None = None,
                actor_label: str = "system") -> dict[str, Any]:
    """Point every asset of `source` at the team its `field` value names.

    `value_map` {value: team_id | ""} wins; "" means "leave these alone".
    Otherwise a value pairs with the team whose name (case-insensitive) or slug
    equals it. An asset that already has another team keeps it unless
    `overwrite` -- an assignment made by hand is not undone by a sync.
    """
    from .team_import import slugify

    check_key(field, text_only=True)
    value_map = {str(k): str(v or "") for k, v in (value_map or {}).items()}
    teams = list(session.execute(
        select(Team).where(Team.organization_id == organization_id)).scalars())
    by_id = {str(t.id): t for t in teams}
    by_name = {t.name.strip().lower(): t for t in teams}
    by_slug = {t.slug: t for t in teams}

    groups: dict[str, set[uuid.UUID]] = {}
    for asset_id, raw in session.execute(
        select(R.asset_id, expr(field)).where(
            R.organization_id == organization_id, R.source_id == source.id,
            R.asset_id.isnot(None))
    ).all():
        value = (raw or "").strip()
        if value:
            groups.setdefault(value, set()).add(asset_id)
    all_ids = set().union(*groups.values()) if groups else set()
    # {asset: its team}: two columns, not 20,000 whole assets in memory (0.110.1).
    session.flush()   # autoflush is off: read what this session already changed
    assets = dict(session.execute(
        select(Asset.id, Asset.team_id).where(
            Asset.organization_id == organization_id,
            id_in(Asset.id, all_ids), Asset.deleted_at.is_(None))
    ).tuples().all()) if all_ids else {}
    moved: dict[uuid.UUID, uuid.UUID] = {}

    rows: list[dict[str, Any]] = []
    totals = {"assigned": 0, "already": 0, "kept": 0}
    # An asset two records point at (one VM listed twice) is counted once.
    unmatched: set[uuid.UUID] = set()
    for value in sorted(groups, key=lambda v: (-len(groups[v]), v.lower())):
        if value in value_map:
            team = by_id.get(value_map[value]) if value_map[value] else None
            how = "chosen" if team else "skipped"
        else:
            team = by_name.get(value.lower()) or by_slug.get(slugify(value))
            how = "name" if team else None
        row = {"value": value, "assets": len(groups[value]), "how": how,
               "team_id": str(team.id) if team else None,
               "team_name": team.name if team else None,
               "assign": 0, "already": 0, "kept": 0}
        for asset_id in groups[value]:
            if asset_id not in assets:
                continue
            current = assets[asset_id]
            if team is None:
                if how is None:
                    unmatched.add(asset_id)
                continue
            if current == team.id:
                row["already"] += 1
            elif current is not None and not overwrite:
                row["kept"] += 1
            else:
                row["assign"] += 1
                if not dry_run:
                    assets[asset_id] = moved[asset_id] = team.id
        for k in ("already", "kept"):
            totals[k] += row[k]
        totals["assigned"] += row["assign"]
        rows.append(row)

    result = {"field": field, "dry_run": dry_run, "overwrite": overwrite,
              "assets": len(assets), "values_total": len(rows),
              "values": rows[:MATCH_VALUES_MAX], **totals,
              "unmatched_assets": len(unmatched)}
    if moved:
        for team_id in set(moved.values()):
            session.execute(update(Asset).where(
                Asset.organization_id == organization_id,
                id_in(Asset.id, [a for a, t in moved.items() if t == team_id]),
            ).values(team_id=team_id))
        note_owner_change(session, moved)   # their open findings follow at commit
        audit.record(
            session, action="teams.assets_matched", object_type="asset_source",
            object_id=source.id, object_label=source.slug,
            organization_id=organization_id, actor_id=actor_id, actor_label=actor_label,
            changes={k: v for k, v in result.items() if k != "values"},
        )
    return result


def reapply(session: Session, source: AssetSource, *, actor_id: uuid.UUID | None = None) -> dict | None:
    """After a sync: run the source's saved rule, if it has one."""
    rule = source.team_match or None
    if not rule or not rule.get("field"):
        return None
    try:
        return match_teams(session, source.organization_id, source, field=rule["field"],
                           value_map=rule.get("value_map") or {},
                           overwrite=bool(rule.get("overwrite")), dry_run=False,
                           actor_id=actor_id, actor_label="sync")
    except SyncedFieldError:
        return None
