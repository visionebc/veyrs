"""Settings the main organization shares with others (0.101.0).

A platform administrator decides, per organization and per section, whether it
uses its OWN settings or those of the home organization. Sharing gives the
other organization a COPY that follows the original: every reader (SLA sweep,
risk engine, AI gateway, module jobs) keeps reading its own tenant's rows under
RLS and knows nothing about sharing.

  * While shared, the section is read-only there. One guard in `before_flush`
    enforces it for every write path, present and future (`SharedSettingsLocked`
    -> HTTP 409), instead of a check in each route.
  * The organization's own values are SET ASIDE, never overwritten: they come
    back when sharing stops, and the copies are deleted. That also matters for
    AI providers: a copy carries the home organization's sealed API key, and an
    administrator who could edit it could point it at a server of theirs.
  * A change in the home organization is carried over right after its commit;
    the hourly maintenance repeats it, so a failed copy heals by itself.

Never shared, by decision of the owner: findings, inventory, intake, users and
roles, the audit trail. Nor anything that names a person, a team or an asset of
the home organization (`LOCAL`, `_KEEP`, `_ladder`).
"""
from __future__ import annotations

import copy
import datetime as dt
import logging
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

from sqlalchemy import event, inspect, select, true
from sqlalchemy.orm import Session

from ..models import (
    AiPolicy, AiProvider, EscalationPolicy, Finding, OPEN_STATES, RiskProfile, SlaPolicy,
    UpgradePathRule, Vulnerability,
)
from ..models.tenancy import Organization, settings_block
from ..security import platform
from . import audit, autoticket, identity, risk, risk_register_mode, sla

log = logging.getLogger("veyrs.shared_settings")

SETTINGS_KEY = "shared_settings"
_SYNCING, _CHANGED = "veyrs.shared_sync", "veyrs.shared_changed"

#: Columns that belong to the row or to its organization, never to the setting.
LOCAL = frozenset({"id", "organization_id", "created_at", "updated_at", "shared_from_id",
                   "created_by_id", "last_error", "last_used_at", "index_generation",
                   "updated_by_label", "targets"})


class SharedSettingsLocked(RuntimeError):
    """An organization tried to change a section the main organization manages."""


class SharedSettingsError(ValueError):
    pass


def _ladder(row: dict[str, Any]) -> dict[str, Any]:
    """A ladder that names a person or an address would tell them about another
    organization's findings: that step goes to the local security manager."""
    levels = []
    for step in row["levels"] or []:
        wanted = step.get("notify")
        names = wanted if isinstance(wanted, list) else [wanted]
        kept = [n for n in names if n and not str(n).startswith("user:") and "@" not in str(n)]
        kept = kept or ["security_manager"]
        levels.append({**step, "notify": kept if isinstance(wanted, list) else kept[0]})
    return {**row, "levels": levels}


@dataclass(frozen=True)
class Table:
    model: Any
    single: bool = False                      # one row per organization
    adapt: Callable[[dict[str, Any]], dict[str, Any]] | None = None

    @property
    def name(self) -> str:
        return self.model.__tablename__

    @property
    def fields(self) -> list[str]:
        return [c.key for c in inspect(self.model).column_attrs if c.key not in LOCAL]


def _module_tables() -> tuple[Table, ...]:
    from ..features.attack_paths.models import ApSettings
    from ..features.cases.models import CaseSettings
    from ..features.detection.models import DetectionSettings
    from ..features.easm.models import EasmSettings
    from ..features.events.models import EventSettings
    from ..features.sbom.models import SbomSettings
    from ..features.tip.models import TipSettings

    return tuple(Table(m, single=True) for m in (
        ApSettings, CaseSettings, DetectionSettings, EasmSettings, EventSettings, SbomSettings,
        TipSettings))


#: section -> its tables, parents first (a policy points at its ladder).
TABLES: dict[str, tuple[Table, ...]] = {
    "sla": (Table(EscalationPolicy, adapt=_ladder), Table(SlaPolicy)),
    "risk": (Table(RiskProfile),),
    "upgrade_paths": (Table(UpgradePathRule),),
    "ai": (Table(AiProvider), Table(AiPolicy, single=True)),
    "modules": _module_tables(),
}
#: section -> its key in `organizations.settings`.
JSON_KEYS = {"asset_catalog": "asset_catalog", "auto_ticket": autoticket.SETTINGS_KEY,
             "risk_register": risk_register_mode.SETTINGS_KEY}
SECTIONS = (*TABLES, *JSON_KEYS)
_BY_MODEL = {t.model: (section, t) for section, tables in TABLES.items() for t in tables}
#: Module settings that name something of one organization: (setting, member or None).
_KEEP = {"ap_settings": ("crown_jewels", "asset_ids"), "case_settings": ("default_team_id", None)}


def state(org: Organization | None) -> dict[str, Any]:
    return settings_block(org, SETTINGS_KEY)


def shared_sections(org: Organization | None) -> list[str]:
    return [s for s in SECTIONS if s in state(org)]


def in_use(session: Session, organization_id: uuid.UUID, model: Any) -> Any:
    """Filter for the list of a section: without the rows set aside while it is shared."""
    shared = _BY_MODEL[model][0] in shared_sections(session.get(Organization, organization_id))
    return model.shared_from_id.is_not(None) if shared else true()


def followers(session: Session) -> dict[str, int]:
    """section -> how many organizations use the home organization's settings."""
    out: dict[str, int] = {}
    for org in session.execute(select(Organization).where(Organization.deleted_at.is_(None))).scalars():
        for section in shared_sections(org):
            out[section] = out.get(section, 0) + 1
    return out


# --- the guard -------------------------------------------------------------


def _split_local(table: str, values: dict[str, Any] | None) -> tuple[dict[str, Any], Any]:
    """Module settings without the part that is always the organization's own."""
    values = copy.deepcopy(values or {})
    if table not in _KEEP:
        return values, None
    key, member = _KEEP[table]
    if member is None:
        return values, values.pop(key, None)
    block = values.get(key)
    return values, (block.pop(member, None) if isinstance(block, dict) else None)


def _with_local(table: str, values: dict[str, Any], local: Any) -> dict[str, Any]:
    values, _ = _split_local(table, values)
    if local is not None:
        key, member = _KEEP[table]
        if member is None:
            values[key] = local
        else:
            values[key] = {**(values.get(key) or {}), member: local}
    return values


def _touched(session: Session) -> Iterator[tuple[uuid.UUID, str]]:
    """(organization, section) of every shareable setting this flush changes."""
    for obj in [*session.new, *session.deleted]:
        if type(obj) in _BY_MODEL:
            yield obj.organization_id, _BY_MODEL[type(obj)][0]
    for obj in session.dirty:
        if type(obj) in _BY_MODEL:
            section, table = _BY_MODEL[type(obj)]
            attrs = inspect(obj).attrs
            for field in table.fields:
                history = attrs[field].history
                if not history.has_changes():
                    continue
                if field == "values" and history.deleted and (
                        _split_local(table.name, history.deleted[0])[0]
                        == _split_local(table.name, history.added[0] if history.added else None)[0]):
                    continue
                yield obj.organization_id, section
                break
        elif isinstance(obj, Organization):
            history = inspect(obj).attrs.settings.history
            if history.has_changes():
                before = (history.deleted[0] if history.deleted else None) or {}
                after = obj.settings or {}
                for section, key in JSON_KEYS.items():
                    if before.get(key) != after.get(key):
                        yield obj.id, section


@event.listens_for(Session, "before_flush")
def _guard(session: Session, _context, _instances) -> None:  # noqa: ANN001
    if session.info.get(_SYNCING):
        return
    touched = set(_touched(session))
    if not touched:
        return
    home = platform.home_organization_id()
    for org_id, section in touched:
        if org_id == home:
            session.info.setdefault(_CHANGED, set()).add(section)
        elif section in state(session.get(Organization, org_id)):
            raise SharedSettingsLocked(
                "These settings are shared by the platform's main organization and cannot be changed "
                "here. A platform administrator can give this organization its own under Settings, "
                "Organizations.")


@event.listens_for(Session, "after_commit")
def _carry_over(session: Session) -> None:
    if session.in_nested_transaction():       # a savepoint (every audit row is one), not the commit
        return
    changed = session.info.pop(_CHANGED, None)
    if changed:
        sync_all(changed)


@event.listens_for(Session, "after_soft_rollback")
def _forget(session: Session, previous) -> None:  # noqa: ANN001
    if not previous.nested:
        session.info.pop(_CHANGED, None)


@contextmanager
def _syncing(session: Session) -> Iterator[None]:
    session.info[_SYNCING] = True
    try:
        yield
        session.flush()
    finally:
        session.info.pop(_SYNCING, None)


# --- copying ---------------------------------------------------------------


def _source(session: Session, section: str) -> dict[str, Any]:
    """The home organization's values, as plain data."""
    home = platform.home_organization_id()
    if section in JSON_KEYS:
        org = session.get(Organization, home, populate_existing=True)
        return {"json": copy.deepcopy((org.settings or {}).get(JSON_KEYS[section]))}
    out: dict[str, Any] = {}
    with identity.bound(session, home):
        for table in TABLES[section]:
            rows = session.execute(select(table.model).where(
                table.model.organization_id == home)).scalars().all()
            data = [(r.id, {f: copy.deepcopy(getattr(r, f)) for f in table.fields}) for r in rows]
            out[table.name] = [(i, table.adapt(d) if table.adapt else d) for i, d in data]
    return out


def _rows(session: Session, table: Table, org: Organization) -> list[Any]:
    return list(session.execute(select(table.model).where(
        table.model.organization_id == org.id)).scalars())


def _assign(row: Any, values: dict[str, Any]) -> bool:
    changed = False
    for field, value in values.items():
        if getattr(row, field) != value:
            setattr(row, field, value)
            changed = True
    return changed


def _copy_single(session: Session, table: Table, org: Organization, source: list) -> list[str]:
    row = next(iter(_rows(session, table, org)), None)
    values = source[0][1] if source else None
    if "values" in table.fields:              # module settings: an absent row means defaults
        local = _split_local(table.name, row.values if row else None)[1]
        values = {"values": _with_local(table.name, (values or {}).get("values") or {}, local)}
    if values is None:
        if row is None:
            return []
        session.delete(row)
        return [table.name]
    if row is None:
        session.add(table.model(organization_id=org.id, **values))
        return [table.name]
    return [table.name] if _assign(row, values) else []


def _copy_rows(session: Session, table: Table, org: Organization, source: list,
               ids: dict[uuid.UUID, uuid.UUID]) -> list[str]:
    copies = {r.shared_from_id: r for r in _rows(session, table, org) if r.shared_from_id}
    changed: list[str] = []
    for source_id, values in source:
        if "escalation_policy_id" in values:
            values = {**values, "escalation_policy_id": ids.get(values["escalation_policy_id"])}
        row = copies.pop(source_id, None)
        if row is None:
            row = table.model(id=uuid.uuid4(), organization_id=org.id, shared_from_id=source_id, **values)
            session.add(row)
            changed.append(str(values.get("slug") or values.get("product")))
        elif _assign(row, values):
            changed.append(str(values.get("slug") or values.get("product")))
        ids[source_id] = row.id
    for row in copies.values():               # deleted in the home organization
        changed.append(str(getattr(row, "slug", None) or row.product))
        session.delete(row)
    session.flush()
    return changed


def _apply(session: Session, org: Organization, section: str) -> list[str]:
    """Bring one organization's copy of a section up to date. Names what moved."""
    source = _source(session, section)
    if section in JSON_KEYS:
        key, value = JSON_KEYS[section], source["json"]
        if (org.settings or {}).get(key) == value:
            return []
        stored = {k: v for k, v in (org.settings or {}).items() if k != key}
        org.settings = stored if value is None else {**stored, key: value}
        return [key]
    changed: list[str] = []
    ids: dict[uuid.UUID, uuid.UUID] = {}
    for table in TABLES[section]:
        data = source[table.name]
        changed += (_copy_single(session, table, org, data) if table.single
                    else _copy_rows(session, table, org, data, ids))
        session.flush()
    return changed


def _recompute(session: Session, org: Organization, section: str) -> None:
    """Open findings follow the policy they are judged by, as they do for a local edit."""
    if section not in ("sla", "risk"):
        return
    findings = list(session.execute(select(Finding).where(
        Finding.organization_id == org.id, Finding.state.in_(tuple(OPEN_STATES)))).scalars())
    if section == "sla":
        for finding in findings:
            sla.apply_sla(session, finding, force=True)
        return
    risk.rescore_findings(session, org.id, findings, reason="shared risk profile")
    for vulnerability in session.execute(select(Vulnerability).where(
            Vulnerability.organization_id == org.id)).scalars():
        risk.rollup_vulnerability(session, vulnerability)


# --- set aside / give back -------------------------------------------------


def _set_aside(session: Session, org: Organization, section: str) -> dict[str, Any]:
    if section in JSON_KEYS:
        return {"json": copy.deepcopy((org.settings or {}).get(JSON_KEYS[section]))}
    kept: dict[str, Any] = {}
    for table in TABLES[section]:
        rows = _rows(session, table, org)
        if table.single:
            kept[table.name] = {f: copy.deepcopy(getattr(rows[0], f)) for f in table.fields} if rows else None
            continue
        kept[table.name] = {}
        slugs = {r.slug for r in rows} if "slug" in table.fields else set()
        for row in rows:
            was = {f: getattr(row, f) for f in ("slug", "is_enabled", "is_default") if f in table.fields}
            kept[table.name][str(row.id)] = was
            if "slug" in was:                 # unique per organization: the copy needs it
                size = table.model.slug.type.length
                new, n = f"{row.slug[:size - 4]}-own", 2
                while new in slugs:
                    new, n = f"{row.slug[:size - 7]}-own-{n}", n + 1
                slugs.add(new)
                row.slug = new
            if "is_enabled" in was:
                row.is_enabled = False
            if "is_default" in was:
                row.is_default = False
        session.flush()
    return kept


def _give_back(session: Session, org: Organization, section: str, kept: dict[str, Any]) -> None:
    if section in JSON_KEYS:
        key, value = JSON_KEYS[section], kept.get("json")
        stored = {k: v for k, v in (org.settings or {}).items() if k != key}
        org.settings = stored if value is None else {**stored, key: value}
        return
    for table in reversed(TABLES[section]):
        rows, was = _rows(session, table, org), kept.get(table.name)
        if table.single:
            row = rows[0] if rows else None
            if row is not None and "values" in table.fields:
                local = _split_local(table.name, row.values)[1]
                row.values = _with_local(table.name, (was or {}).get("values") or {}, local)
            elif row is not None and was is None:
                session.delete(row)
            elif row is not None:
                _assign(row, was)
            elif was is not None:
                session.add(table.model(organization_id=org.id, **was))
            continue
        for row in rows:
            if row.shared_from_id:
                session.delete(row)
        session.flush()                       # the slugs are free again
        for row in rows:
            if not row.shared_from_id:
                _assign(row, (was or {}).get(str(row.id), {}))
        session.flush()


def set_sections(session: Session, org: Organization, wanted: set[str]) -> dict[str, Any]:
    """Share exactly these sections with `org`. Returns {} when nothing changes."""
    unknown = wanted - set(SECTIONS)
    if unknown:
        raise SharedSettingsError(f"unknown sections: {', '.join(sorted(unknown))}")
    if org.id == platform.home_organization_id():
        raise SharedSettingsError("the main organization is the one that shares its settings")
    now = shared_sections(org)
    if set(now) == wanted:
        return {}
    with identity.bound(session, org.id), _syncing(session):
        for section in SECTIONS:
            if (section in wanted) == (section in now):
                continue
            block = state(org)
            if section in wanted:
                kept = _set_aside(session, org, section)
                block[section] = {"since": dt.datetime.now(dt.timezone.utc).isoformat(), "own": kept}
                org.settings = {**(org.settings or {}), SETTINGS_KEY: block}
                _apply(session, org, section)
            else:
                _give_back(session, org, section, block.pop(section).get("own") or {})
                org.settings = {**(org.settings or {}), SETTINGS_KEY: block}
            session.flush()
            _recompute(session, org, section)
    return {"shared": {"from": now, "to": shared_sections(org)}}


def sync(session: Session, org: Organization, sections: set[str] | None = None) -> dict[str, list[str]]:
    """Refresh the copies of one organization. The caller commits."""
    out: dict[str, list[str]] = {}
    with identity.bound(session, org.id), _syncing(session):
        for section in shared_sections(org):
            if sections is not None and section not in sections:
                continue
            changed = _apply(session, org, section)
            if changed:
                session.flush()
                _recompute(session, org, section)
                out[section] = changed
                audit.record(session, action="settings.shared_updated", object_type="organization",
                             object_id=org.id, object_label=org.slug, organization_id=org.id,
                             actor_label="main organization",
                             changes={"section": {"to": section}, "changed": {"to": changed[:40]}})
    return out


def sync_all(sections: set[str]) -> None:
    """After a commit in the home organization: every organization that follows it.

    Its own session per organization: one that fails neither stops the others
    nor undoes the change that was already saved; the maintenance retries it.
    shortcut: runs in the request that saved, with one pass over each
    organization's open findings for SLA and risk; make it a background job if
    an installation reaches tens of organizations.
    """
    from ..db import SessionLocal

    with SessionLocal() as session:
        ids = [o.id for o in session.execute(select(Organization).where(
            Organization.deleted_at.is_(None))).scalars() if set(shared_sections(o)) & sections]
    for org_id in ids:
        try:
            with SessionLocal() as session:
                # Two nodes may carry the same change: one at a time per organization.
                org = session.execute(select(Organization).where(Organization.id == org_id)
                                      .with_for_update()).scalar_one()
                sync(session, org, sections)
                session.commit()
        except Exception:  # noqa: BLE001 - the original is saved; maintenance retries
            log.exception("shared settings not carried over to organization %s", org_id)
