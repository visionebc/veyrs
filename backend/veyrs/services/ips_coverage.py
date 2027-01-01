"""Is a finding already stopped by the IPS of a FortiGate?

SATOM reads the FortiGates every hour, FORGE keeps what each one blocks (`GET /api/v1/ips/coverage`,
FORGE 0.35.0) and this reads it on the tick. A finding is

    covered   every address of its asset is inside a network whose IPS blocks its CVE, and nothing
              gets past (encrypted traffic nobody opens, another policy without that protection)
    partial   the IPS blocks it, but something gets past or an address is somewhere else

Only `covered` counts as the `ips` control in the risk engine, as long as it stays true; `partial`
is shown and lowers nothing. The finding stays open: a block is not a patch.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from ..models import OPEN_STATES, Asset, Finding, Organization, Vulnerability
from . import correlation, forge_client
from . import risk as risk_service

#: `organization.settings` block: when it was read, until when it may be believed, and the last error.
SETTINGS_KEY = "forge_ips"
EVERY = dt.timedelta(minutes=15)
#: SATOM reads each FortiGate every hour; an older reading proves nothing.
BELIEVED = dt.timedelta(hours=26)


def _time(value: Any) -> dt.datetime | None:
    try:
        t = dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def _addresses(raw: Any) -> set:
    out = set()
    for value in raw or []:
        try:
            ip = ipaddress.ip_address(str(value).split("/")[0].strip())
        except ValueError:
            continue
        if not (ip.is_loopback or ip.is_link_local):
            out.add(ip)
    return out


def judge(addresses: Any, cve: str | None, devices: list[dict]) -> dict | None:
    """What the FortiGates do for one CVE on one asset; None = nothing proven."""
    ips, inside, networks = _addresses(addresses), set(), []
    for device in devices:
        hit = device["cves"].get(cve)
        zones = device["zones"]
        if not hit or not isinstance(hit.get("zone"), int) or not 0 <= hit["zone"] < len(zones):
            continue
        for zone in zones[hit["zone"]]:
            try:
                net = ipaddress.ip_network(str(zone.get("network")), strict=False)
            except ValueError:
                continue
            here = {ip for ip in ips if ip.version == net.version and ip in net}
            if here:
                inside |= here
                networks.append({"device": device["device"], "network": str(net),
                                 "gaps": [str(g)[:300] for g in zone.get("gaps") or []][:10],
                                 "signatures": [str(s)[:200] for s in hit.get("signatures") or []][:10]})
    if not networks:
        return None
    outside = sorted(str(ip) for ip in ips - inside)
    whole = not outside and not any(n["gaps"] for n in networks)
    return {"state": "covered" if whole else "partial", "networks": networks, "outside": outside}


def refresh(session: Session, org: Organization, *, force: bool = False,
            now: dt.datetime | None = None) -> str:
    """Read FORGE when due and re-score what changed. Returns the line the tick prints. Caller commits."""
    now = now or dt.datetime.now(dt.timezone.utc)
    link = forge_client.connection_for(org)
    block = dict((org.settings or {}).get(SETTINGS_KEY) or {})
    last = _time(block.get("tried_at"))
    if link is None and not block:
        return "IPS coverage: FORGE is not connected"
    if link is not None and not force and last and now - last < EVERY:
        return "IPS coverage: not due"

    devices: list[dict] = []
    error = ""
    if link is not None:
        try:
            devices = forge_client.ips_coverage(link)
        except forge_client.ForgeError as exc:
            error = str(exc)[:300]
            until = _time(block.get("until"))
            if until and now < until:      # the last answer still holds
                org.settings = {**(org.settings or {}), SETTINGS_KEY: {**block, "tried_at": now.isoformat(), "error": error}}
                return f"IPS coverage: kept, {error}"
    read = [t for t in (_time(d["read_at"]) for d in devices if d["cves"]) if t]
    devices = [d for d in devices if d["cves"] and (t := _time(d["read_at"])) and now - t < BELIEVED]
    cves = {c for d in devices for c in d["cves"]}

    rows = session.execute(
        select(Finding, Vulnerability.cve_id, Asset.ip_addresses)
        .join(Vulnerability, Vulnerability.id == Finding.vulnerability_id)
        .join(Asset, Asset.id == Finding.asset_id)
        .where(Finding.organization_id == org.id,
               or_(Finding.ips_coverage.is_not(None),
                   Finding.state.in_(OPEN_STATES) & Vulnerability.cve_id.in_(cves)))
    ).all()
    moved: list[Finding] = []
    for finding, cve, addresses in rows:
        new = judge(addresses, cve, devices) if finding.state in OPEN_STATES else None
        old = finding.ips_coverage
        if new == old:
            continue
        finding.ips_coverage = new
        if finding.state not in OPEN_STATES:
            continue
        was, is_ = (old or {}).get("state", "none"), (new or {}).get("state", "none")
        if was != is_:
            correlation.record_event(
                session, finding, "ips_coverage_changed", actor_label="FORGE",
                details={"from": was, "to": is_, "networks": (new or old or {}).get("networks", [])[:5]})
        if "covered" in (was, is_) and was != is_:
            moved.append(finding)
    session.flush()
    if moved:
        risk_service.rescore_findings(session, org.id, moved, reason="IPS coverage changed")
        for vulnerability_id in {f.vulnerability_id for f in moved}:
            risk_service.rollup_vulnerability(session, session.get(Vulnerability, vulnerability_id))
    settings = {k: v for k, v in (org.settings or {}).items() if k != SETTINGS_KEY}
    if link is not None:
        settings[SETTINGS_KEY] = {"tried_at": now.isoformat(), "read_at": block.get("read_at") if error else now.isoformat(),
                                  "until": (min(read) + BELIEVED).isoformat() if read else None, "error": error,
                                  "devices": len(devices)}
    org.settings = settings
    session.flush()
    return f"IPS coverage: {len(devices)} FortiGates, {len(moved)} findings re-scored" + (f", {error}" if error else "")
