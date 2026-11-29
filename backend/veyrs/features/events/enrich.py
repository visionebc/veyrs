"""Ingest-time enrichment of a normalized batch (one tenant, one session).

In order: asset resolution, maintenance-window flag, trusted-source flag,
then the registered enrichers and indicator matchers (``hooks``).

* **Asset** - matched against the asset inventory by host.ip / host.name, then
  destination.ip, then source.ip (first hit wins): an address in
  ``assets.ip_addresses``, or a name equal (case-insensitive) to the asset's
  hostname, FQDN or name. One query per batch for all candidates.
* **Maintenance** - ``maintenance.in_maintenance`` at the EVENT's time, with
  the tenant's windows loaded once per batch.
* **Trusted source** - source.ip inside one of the tenant's trusted networks.
* **GeoIP** - not done here: a MaxMind database reader would be a new
  dependency. ``source.geo.country_iso_code`` is kept when the source itself
  states it (FortiGate/FortiWeb ``srccountry`` codes, CEF, JSON field maps).
"""
from __future__ import annotations

import uuid

from sqlalchemy import func, or_, select
from sqlalchemy.dialects.postgresql import array as pg_array
from sqlalchemy.orm import Session

from ...models.assets import Asset
from . import hooks, maintenance
from .normalize import set_system
from .service import ip_in, trusted_set


def _asset_index(session: Session, org_id: uuid.UUID, ips: set[str], names: set[str]
                 ) -> tuple[dict[str, uuid.UUID], dict[str, uuid.UUID]]:
    by_ip: dict[str, uuid.UUID] = {}
    by_name: dict[str, uuid.UUID] = {}
    if not ips and not names:
        return by_ip, by_name
    conds = []
    if ips:
        conds.append(Asset.ip_addresses.has_any(pg_array(sorted(ips))))
    if names:
        lowered = sorted(names)
        conds.extend([func.lower(Asset.hostname).in_(lowered), func.lower(Asset.fqdn).in_(lowered),
                      func.lower(Asset.name).in_(lowered)])
    rows = session.execute(
        select(Asset.id, Asset.hostname, Asset.fqdn, Asset.name, Asset.ip_addresses)
        .where(Asset.organization_id == org_id, Asset.deleted_at.is_(None), or_(*conds))
        .order_by(Asset.created_at)
    ).all()
    for aid, hostname, fqdn, name, addrs in rows:
        for ip in addrs or []:
            if str(ip) in ips:
                by_ip.setdefault(str(ip), aid)
        for n in (hostname, fqdn, name):
            if n and n.lower() in names:
                by_name.setdefault(n.lower(), aid)
    return by_ip, by_name


def enrich(session: Session, org_id: uuid.UUID, rows: list[dict],
           source_id: uuid.UUID | None = None) -> list[hooks.IndicatorMatch]:
    if not rows:
        return []
    ips: set[str] = set()
    names: set[str] = set()
    for r in rows:
        for col in ("host_ip", "dst_ip", "src_ip"):
            if r.get(col):
                ips.add(str(r[col]))
        if r.get("host_name"):
            names.add(r["host_name"].lower())
    by_ip, by_name = _asset_index(session, org_id, ips, names)
    windows = maintenance.windows(session, org_id)
    trusted = trusted_set(session, org_id)
    for r in rows:
        asset_id = None
        for key in ("host_ip", "host_name", "dst_ip", "src_ip"):
            value = r.get(key)
            if not value:
                continue
            asset_id = by_name.get(value.lower()) if key == "host_name" else by_ip.get(str(value))
            if asset_id:
                break
        in_mw = bool(windows) and any(
            maintenance.is_active(w, r["ts"]) and maintenance.matches_scope(
                w, asset_id=asset_id, host=r.get("host_name"),
                ips=[r.get("host_ip"), r.get("dst_ip"), r.get("src_ip")])
            for w in windows)
        set_system(r, asset_id=asset_id, in_maintenance=in_mw,
                   trusted_source=ip_in(trusted, r.get("src_ip")))
    return hooks.run_enrichers(hooks.EnrichContext(org_id, session, source_id), rows)
