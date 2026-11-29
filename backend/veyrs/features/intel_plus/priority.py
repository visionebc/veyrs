"""Live priority breakdown of one finding (read-only; nothing is written)."""
from __future__ import annotations

from sqlalchemy.orm import Session

from ...engines import risk as engine
from ...models import Asset, BusinessService, Cve, Finding, Vulnerability
from ...services import risk as risk_service


def live_breakdown(session: Session, finding: Finding) -> dict:
    asset = session.get(Asset, finding.asset_id)
    vulnerability = session.get(Vulnerability, finding.vulnerability_id)
    cve = session.get(Cve, vulnerability.cve_id) if vulnerability and vulnerability.cve_id else None
    service = (session.get(BusinessService, asset.business_service_id)
               if asset is not None and asset.business_service_id else None)
    profile = risk_service.resolve_profile(session, finding.organization_id)
    factors = risk_service.factor_contributions(session, finding.organization_id, [finding])
    contributions, status = ({}, {}) if factors is None else (
        factors[0].get(finding.id) or {}, factors[1])
    result = engine.evaluate(
        engine.input_from_rows(finding, asset, cve, service),
        weights=profile.weights if profile else None,
        options=profile.options if profile else None,
        profile_slug=profile.slug if profile else "balanced",
        contributions=contributions, breakdown=True, provider_status=status)
    breakdown = result.explanation["breakdown"]
    return {"finding_id": str(finding.id), "profile": result.profile_slug,
            "factor_weights": (profile.options or {}).get("factor_weights", {}) if profile else {},
            "live": {"risk_score": result.score, "risk_level": result.level, **breakdown},
            "stored": {"risk_score": finding.risk_score, "risk_level": finding.risk_level,
                       "breakdown": (finding.risk_explanation or {}).get("breakdown")},
            "stale": finding.risk_score is None or abs((finding.risk_score or 0) - result.score) >= 0.1}
