"""CVE context from VEYRS itself - the native advantage over SATOM's mirror.

SATOM kept a local CVE mirror and cross-checked a CVE against the product a
person typed onto a topology row. VEYRS already knows, per asset, which
vulnerabilities were FOUND on it (open findings) and holds the CVE catalogue
with KEV, EPSS and exploit references. So:

* ``target_vulnerable`` - a CVE the WAF attached to the attack is an OPEN
  finding on a target asset: the exploit is aimed at something we know is
  vulnerable;
* ``not_vulnerable`` (via ``cpe_known``) - the targets are assessed (they have
  findings or a recorded software inventory) and none of the attack's CVEs is
  open on them. With no assessment the answer is "could not check", never
  "not affected";
* ``exploit_available`` - KEV or a known public exploit, which outrank CVSS.

Read-only, local tables only: nothing here opens a socket.
"""
from __future__ import annotations

import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ...models.assets import AssetProduct
from ...models.intelligence import Cve
from ...models.vulnerability import OPEN_STATES, Finding, Vulnerability


def _uuids(values) -> list[uuid.UUID]:  # noqa: ANN001
    out = []
    for v in values or []:
        try:
            out.append(v if isinstance(v, uuid.UUID) else uuid.UUID(str(v)))
        except (TypeError, ValueError):
            continue
    return out


def asset_findings(session: Session, org_id: uuid.UUID, asset_ids, limit: int = 20) -> list[dict]:  # noqa: ANN001
    """Open findings on the assets, worst first (KEV, then risk score)."""
    ids = _uuids(asset_ids)
    if not ids:
        return []
    rows = session.execute(
        select(Finding.id, Finding.asset_id, Finding.title, Finding.severity, Finding.kev,
               Finding.epss_score, Finding.risk_score, Finding.state, Vulnerability.cve_id)
        .join(Vulnerability, Vulnerability.id == Finding.vulnerability_id)
        .where(Finding.organization_id == org_id, Finding.asset_id.in_(ids),
               Finding.state.in_(sorted(OPEN_STATES)))
        .order_by(Finding.kev.desc(), Finding.risk_score.desc().nullslast())
        .limit(limit)).all()
    return [{"finding_id": str(r.id), "asset_id": str(r.asset_id), "title": r.title,
             "severity": r.severity, "kev": bool(r.kev), "epss": r.epss_score,
             "risk_score": r.risk_score, "state": r.state, "cve": r.cve_id} for r in rows]


def assessed(session: Session, org_id: uuid.UUID, asset_ids) -> bool:  # noqa: ANN001
    ids = _uuids(asset_ids)
    if not ids:
        return False
    n = session.execute(select(func.count()).select_from(Finding).where(
        Finding.organization_id == org_id, Finding.asset_id.in_(ids))).scalar_one()
    if n:
        return True
    m = session.execute(select(func.count()).select_from(AssetProduct).where(
        AssetProduct.organization_id == org_id, AssetProduct.asset_id.in_(ids))).scalar_one()
    return bool(m)


def enrich_cves(session: Session, org_id: uuid.UUID, cve_ids: list[str], asset_ids,  # noqa: ANN001
                *, enabled: bool = True) -> dict:
    if not enabled:
        return {"enabled": False, "cves": [], "worst": None, "exploit_available": False,
                "target_vulnerable": False, "cpe_known": False, "stale": False, "missing": [],
                "asset_findings": []}
    ids = _uuids(asset_ids)
    findings = asset_findings(session, org_id, ids)
    known = assessed(session, org_id, ids)
    open_cves: set[str] = set()
    if ids and cve_ids:
        open_cves = {c for (c,) in session.execute(
            select(Vulnerability.cve_id).join(Finding, Finding.vulnerability_id == Vulnerability.id)
            .where(Finding.organization_id == org_id, Finding.asset_id.in_(ids),
                   Finding.state.in_(sorted(OPEN_STATES)),
                   Vulnerability.cve_id.in_([c.upper() for c in cve_ids]))).all() if c}
    out, missing = [], []
    for cve in cve_ids or []:
        row = session.get(Cve, cve.upper())
        if row is None:
            missing.append(cve)
            item = {"cve": cve, "cvss": None, "epss": None, "kev": False,
                    "exploit_available": False, "in_catalogue": False}
        else:
            item = {"cve": row.id, "cvss": row.cvss3_base_score or row.cvss4_score,
                    "epss": row.epss_score, "kev": bool(row.kev),
                    "exploit_available": bool(row.kev or row.exploit_known),
                    "in_catalogue": True}
        item["on_asset"] = item["cve"] in open_cves
        out.append(item)
    worst = max(out, key=lambda i: (i["kev"], i["exploit_available"], i["on_asset"],
                                    i.get("epss") or 0.0, i.get("cvss") or 0.0), default=None)
    return {"enabled": True, "cves": out, "worst": worst,
            "exploit_available": any(i["exploit_available"] for i in out),
            "target_vulnerable": any(i["on_asset"] for i in out),
            "cpe_known": known, "stale": False, "missing": missing,
            "asset_findings": findings}
