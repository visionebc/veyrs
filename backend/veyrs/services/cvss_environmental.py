"""Environmental CVSS re-score of one finding.

The base vector says how bad a flaw is anywhere; the environmental metrics say
how bad it is HERE: reachable only from a segment (MAV:A), behind a login
(MPR:L), on a box whose data is public (CR:L). An analyst sets them in the
calculator of the finding; the risk engine then scores the environmental number
instead of the base one (`engines.risk.input_from_rows`).

Rules this module keeps:

* **The base is never edited here.** The submitted vector must carry exactly
  the base metrics of the finding's own vector, in the same CVSS version; only
  the Environmental group may differ. v3 and v4 are never converted into each
  other (FIRST defines no mapping): the calculator works in the version the
  finding or its CVE was published with.
* **The score is computed by `engines.cvss`**, never taken from a caller or a
  model.
* **A reason is mandatory**: this record is what the compensating-controls
  report prints for a server that cannot be patched.
* **The KEV floor moves only under a dated exception** with its own reason. It
  lapses on its date (`expire_floor_exceptions`, maintenance tick) and the
  floor applies again.
* **The AI proposes, the analyst decides.** The proposal is stored next to the
  decision, so the report shows where the analyst disagreed.
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..engines import cvss
from ..engines.risk import CONTROL_CREDIT, control_catalogue
from ..models import Asset, Cve, Finding, Vulnerability
from . import cvss_assist
from .ai.gateway import AiRequest, invoke

#: Longest a KEV-floor exception may run before somebody has to look again.
MAX_EXCEPTION_DAYS = 366
MIN_REASON = 10

PROMPT = """You are helping a security analyst set the CVSS {version} ENVIRONMENTAL
metrics of one vulnerability on one asset. The base vector is fixed and correct.
Use only the facts given (asset exposure, compensating controls, data
classification, criticality, and the deterministic suggestion). Propose a value
only for environmental metrics the facts support; leave the rest out. Never lower
a metric without a control or fact that justifies it.
Allowed metrics: {allowed}.
Answer with JSON only:
{{"metrics": {{"MAV": "A"}}, "rationale": {{"MAV": "one sentence"}},
  "summary": "two sentences a report can quote about why this server's risk is
  lower or not, and what keeps it that way"}}"""


def _parse(vector: str) -> dict[str, str]:
    return dict(p.split(":", 1) for p in vector.split("/") if ":" in p and not p.startswith("CVSS"))


def _version_of(vector: str) -> str:
    if vector.startswith("CVSS:4"):
        return "4.0"
    if vector.startswith("CVSS:3.0"):
        return "3.0"
    if vector.startswith("CVSS:3"):
        return "3.1"
    return "2.0"


def env_metrics(version: str) -> list[str]:
    for group in cvss.metric_catalogue(version)["groups"]:
        if group["group"] == "Environmental":
            return [m["abbrev"] for m in group["metrics"]]
    return []


def _cve(session: Session, finding: Finding) -> Cve | None:
    vuln = session.get(Vulnerability, finding.vulnerability_id)
    return session.get(Cve, vuln.cve_id) if vuln is not None and vuln.cve_id else None


def bases(finding: Finding, cve: Cve | None) -> list[dict[str, Any]]:
    """Every base vector this finding can be re-scored on, preferred first.

    The finding's own vector (what the engine scores today) leads; the CVE's
    v4 and v3 follow when they differ. v2 is not offered: it has no modified
    base metrics worth a calculator.
    """
    out: list[dict[str, Any]] = []
    for vector in (finding.cvss_vector,
                   cve.cvss4_vector if cve is not None else None,
                   cve.cvss3_vector if cve is not None else None):
        if not vector or not str(vector).startswith("CVSS:"):
            continue
        version = _version_of(vector)
        base = {k: v for k, v in _parse(vector).items() if k not in env_metrics(version)}
        try:
            clean = cvss.generate(base, version)
            score = cvss.score(clean, version).base_score
        except (cvss.CVSSError, KeyError):
            continue
        if any(b["vector"] == clean for b in out):
            continue
        out.append({"version": version, "vector": clean, "score": score})
    return out


def suggest(asset: Asset | None, controls: list[str], version: str,
            base_vector: str) -> tuple[dict[str, str], dict[str, str]]:
    """Deterministic environmental values from the asset and its controls.

    Only what the inventory states; everything else is left to the analyst
    (or the model). Returns (metrics, why).
    """
    base = _parse(base_vector)
    allowed = set(env_metrics(version))
    metrics: dict[str, str] = {}
    why: dict[str, str] = {}

    def put(metric: str, value: str, reason: str) -> None:
        if metric in allowed and metric not in metrics:
            metrics[metric], why[metric] = value, reason

    keys = {str(c).strip().lower() for c in controls}
    exposure = getattr(asset, "exposure", None)
    if "not_reachable" in keys or exposure == "isolated":
        put("MAV", "L", "the vulnerable service is not reachable from the network")
    elif "network_segmentation" in keys and base.get("AV") == "N":
        put("MAV", "A", "network segmentation: reachable only from its own segment")
    if keys & {"waf", "ips"} and base.get("AC") == "L":
        if version.startswith("3"):
            put("MAC", "H", "a WAF/IPS in front must be evaded first")
        else:
            put("MAT", "P", "a WAF/IPS in front must be evaded first")
    if "mfa" in keys and base.get("PR") == "N":
        put("MPR", "L", "the service is reachable only after an MFA login")
    level = {"restricted": "H", "confidential": "H", "internal": "M", "public": "L"}
    data = getattr(asset, "data_classification", None)
    if data in level:
        put("CR", level[data], f"data classification {data}")
        put("IR", level[data], f"data classification {data}")
    crit = {"critical": "H", "high": "H", "medium": "M", "low": "L"}
    criticality = getattr(asset, "criticality", None)
    if criticality in crit:
        put("AR", crit[criticality], f"asset criticality {criticality}")
    return metrics, why


def context(session: Session, finding: Finding) -> dict[str, Any]:
    """What the calculator dialog needs to open."""
    asset = session.get(Asset, finding.asset_id)
    cve = _cve(session, finding)
    env = finding.environmental or {}
    options = bases(finding, cve)
    asset_controls = list(getattr(asset, "compensating_controls", []) or [])
    controls = sorted(set(asset_controls) | set(env.get("controls") or []))
    for b in options:
        b["environmental_metrics"] = env_metrics(b["version"])
        b["suggested"], b["suggested_why"] = suggest(asset, controls, b["version"], b["vector"])
    return {
        "finding_id": str(finding.id),
        "kev": bool(finding.kev),
        "exposure": getattr(asset, "exposure", None),
        "asset_controls": asset_controls,
        "control_catalogue": control_catalogue(),
        "bases": options,
        "current": env or None,
        "risk_score": finding.risk_score,
        "max_exception_days": MAX_EXCEPTION_DAYS,
    }


def _metrics_for(base_vector: str, version: str, metrics: dict[str, Any]) -> str:
    allowed = set(env_metrics(version))
    kept, rejected = cvss_assist.sanitize_metrics(metrics or {}, version)
    stray = [k for k in kept if k not in allowed]
    if rejected or stray:
        raise ValueError("only environmental metrics can be set here: "
                         + "; ".join(rejected + [f"{k} is not environmental" for k in stray]))
    full = _parse(base_vector)
    full.update({k: v for k, v in kept.items() if v != "X"})
    return cvss.generate(full, version)


def preview(base_vector: str, metrics: dict[str, Any]) -> dict[str, Any]:
    version = _version_of(base_vector)
    vector = _metrics_for(base_vector, version, metrics)
    result = cvss.score(vector, version)
    return {"version": version, "vector": vector, "score": result.score,
            "severity": result.severity, "base_score": cvss.score(base_vector, version).base_score}


def apply(session: Session, finding: Finding, *, base_vector: str, metrics: dict[str, Any],
          controls: list[str], reason: str, user_id: uuid.UUID | None, user_label: str,
          ai: dict[str, Any] | None = None, exception: dict[str, Any] | None = None,
          today: dt.date | None = None) -> dict[str, Any]:
    """Validate and store the re-score. The caller re-scores and audits."""
    today = today or dt.date.today()
    reason = (reason or "").strip()
    if len(reason) < MIN_REASON:
        raise ValueError(f"explain the re-score in at least {MIN_REASON} characters")
    offered = {b["vector"] for b in bases(finding, _cve(session, finding))}
    if base_vector not in offered:
        raise ValueError("the base vector must be one of this finding's own vectors")
    unknown = [c for c in controls if c not in CONTROL_CREDIT]
    if unknown:
        raise ValueError(f"unknown compensating control: {', '.join(unknown)}")
    calc = preview(base_vector, metrics)
    record: dict[str, Any] = {
        "version": calc["version"], "base_vector": base_vector,
        "base_score": calc["base_score"], "vector": calc["vector"], "score": calc["score"],
        "controls": sorted(set(controls)), "reason": reason,
        "set_by": str(user_id) if user_id else None, "set_by_label": user_label,
        "set_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "ai": None, "floor_exception": None,
    }
    if ai and ai.get("metrics"):
        proposed = {k: v for k, v in (ai.get("metrics") or {}).items()}
        chosen = _parse(calc["vector"])
        record["ai"] = {
            "metrics": proposed, "rationale": ai.get("rationale") or {},
            "summary": ai.get("summary"), "provider": ai.get("provider"),
            "model": ai.get("model"),
            # where the analyst did not take the model's value
            "overridden": {k: {"ai": v, "analyst": chosen.get(k, "X")}
                           for k, v in proposed.items() if chosen.get(k, "X") != v},
        }
    if exception:
        ex_reason = (exception.get("reason") or "").strip()
        try:
            until = dt.date.fromisoformat(str(exception.get("until") or ""))
        except ValueError as exc:
            raise ValueError("the exception needs an end date (YYYY-MM-DD)") from exc
        if len(ex_reason) < MIN_REASON:
            raise ValueError(f"explain the KEV-floor exception in at least {MIN_REASON} characters")
        if until < today or until > today + dt.timedelta(days=MAX_EXCEPTION_DAYS):
            raise ValueError(f"the exception must end between today and {MAX_EXCEPTION_DAYS} days ahead")
        record["floor_exception"] = {
            "reason": ex_reason, "until": until.isoformat(),
            "approved_by": str(user_id) if user_id else None, "approved_by_label": user_label,
            "approved_at": record["set_at"],
        }
    finding.environmental = record
    return record


def propose(session: Session, finding: Finding, *, base_vector: str, controls: list[str],
            permissions: frozenset[str], is_superuser: bool, user_id: uuid.UUID | None,
            locale: str = "en") -> dict[str, Any]:
    """Deterministic suggestion first, then the model for what is left."""
    asset = session.get(Asset, finding.asset_id)
    cve = _cve(session, finding)
    version = _version_of(base_vector)
    allowed = env_metrics(version)
    metrics, why = suggest(asset, controls, version, base_vector)
    source = {k: "inventory" for k in metrics}
    facts = "\n".join([
        f"CVE: {getattr(cve, 'id', None) or '-'}",
        f"Description: {(getattr(cve, 'description', None) or finding.title or '')[:1500]}",
        f"Base vector: {base_vector}",
        f"Known exploited (KEV): {bool(finding.kev)}; EPSS: {finding.epss_score}",
        f"Asset exposure: {getattr(asset, 'exposure', None)}; environment: "
        f"{getattr(asset, 'environment', None)}; criticality: {getattr(asset, 'criticality', None)}; "
        f"data classification: {getattr(asset, 'data_classification', None)}",
        f"Compensating controls: {', '.join(controls) or 'none'}",
        f"Deterministic suggestion: {metrics or 'none'}",
    ])
    result = invoke(
        session, organization_id=finding.organization_id,
        request=AiRequest(capability="risk_explanation",
                          prompt=PROMPT.format(version=version, allowed=", ".join(allowed)),
                          facts=facts, classification="internal", locale=locale),
        permissions=permissions, is_superuser=is_superuser, user_id=user_id,
    )
    ai: dict[str, Any] = {"decision": result.decision, "allowed": result.allowed,
                          "provider": result.provider, "model": result.model,
                          "degraded": result.degraded, "block_reason": result.block_reason,
                          "rejected": [], "summary": None}
    rationale = dict(why)
    if result.allowed and not result.degraded:
        parsed = cvss_assist._parse_model_json(result.text)
        kept, rejected = cvss_assist.sanitize_metrics(parsed.get("metrics") or {}, version)
        ai["rejected"] = rejected + [f"{k}: not environmental" for k in kept if k not in allowed]
        for key, value in kept.items():
            if key in allowed and key not in metrics:
                metrics[key], source[key] = value, "model"
                rationale[key] = str((parsed.get("rationale") or {}).get(key) or "")
        ai["summary"] = parsed.get("summary")
    out = {"base_vector": base_vector, "metrics": metrics, "metric_source": source,
           "rationale": rationale, "ai": ai}
    try:
        out["preview"] = preview(base_vector, metrics)
    except (cvss.CVSSError, ValueError, KeyError):
        out["preview"] = None
    return out


def lapsed_exceptions(session: Session, organization_id: uuid.UUID,
                      today: dt.date | None = None) -> list[Finding]:
    """Findings whose KEV-floor exception ended before today and is not marked."""
    today = today or dt.date.today()
    rows = session.execute(select(Finding).where(
        Finding.organization_id == organization_id,
        Finding.environmental.is_not(None),
        Finding.environmental["floor_exception"]["until"].astext < today.isoformat(),
    )).scalars().all()
    return [f for f in rows if not ((f.environmental or {}).get("floor_exception") or {}).get("lapsed")]


def expire_floor_exceptions(session: Session, organization_id: uuid.UUID,
                            today: dt.date | None = None) -> dict[str, int]:
    """Maintenance tick: mark lapsed exceptions and re-score, so the floor is back."""
    from . import audit
    from . import risk as risk_service

    due = lapsed_exceptions(session, organization_id, today)
    for finding in due:
        env = dict(finding.environmental)
        env["floor_exception"] = {**env["floor_exception"], "lapsed": True}
        finding.environmental = env
        risk_service.score_finding(session, finding,
                                   profile=risk_service.resolve_profile(session, organization_id),
                                   reason="KEV-floor exception lapsed")
        audit.record(session, action="finding.environmental_exception_lapsed",
                     object_type="finding", object_id=str(finding.id),
                     object_label=finding.title, organization_id=organization_id,
                     changes={"until": env["floor_exception"]["until"]})
    session.flush()
    return {"lapsed": len(due)}


def report_rows(session: Session, organization_id: uuid.UUID, scope=None) -> list[dict[str, Any]]:
    """Every finding with an environmental re-score, for the controls report."""
    from ..security import scope as team_scope

    stmt = select(Finding, Asset).join(Asset, Asset.id == Finding.asset_id).where(
        Finding.organization_id == organization_id, Finding.environmental.is_not(None))
    if scope is not None:
        stmt = team_scope.findings(stmt, scope)
    out = []
    for finding, asset in session.execute(stmt.order_by(Finding.risk_score.desc())).all():
        env = finding.environmental or {}
        ex = env.get("floor_exception") or {}
        ai = env.get("ai") or {}
        cve = _cve(session, finding)
        out.append({
            "finding_id": str(finding.id), "title": finding.title, "state": finding.state,
            "cve": getattr(cve, "id", None), "asset": asset.name,
            "exposure": asset.exposure, "kev": bool(finding.kev),
            "cvss_version": env.get("version"), "base_vector": env.get("base_vector"),
            "base_score": env.get("base_score"), "environmental_vector": env.get("vector"),
            "environmental_score": env.get("score"), "risk_score": finding.risk_score,
            "risk_level": finding.risk_level,
            "asset_controls": list(asset.compensating_controls or []),
            "finding_controls": env.get("controls") or [], "reason": env.get("reason"),
            "set_by": env.get("set_by_label"), "set_at": env.get("set_at"),
            "ai_summary": ai.get("summary"),
            "ai_overridden": ai.get("overridden") or {},
            "exception_reason": ex.get("reason"), "exception_until": ex.get("until"),
            "exception_approved_by": ex.get("approved_by_label"),
            "exception_lapsed": bool(ex.get("lapsed")),
        })
    return out
