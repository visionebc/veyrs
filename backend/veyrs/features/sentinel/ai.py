"""The slow path: an optional AI explanation of a FINISHED incident (SATOM port).

``explain(incident) -> opinion``. The model gets an incident that already has
its score and evidence and returns a JSON object whose recommendation is drawn
from a CLOSED enum. It goes through the VEYRS AI gateway (capability
``risk_explanation``: policy, budget, redaction, audit), with the payload
classified ``confidential`` so only a local provider is eligible; an answer
that came from an external provider anyway is discarded. No tools, no
credentials (none exist in an incident), and no writer to the score, the
evidence or an action: the opinion lands in ``incident.ai`` only.

Every failure - gateway refusal, degraded deterministic answer, no JSON, out of
enum - is ``{"ok": False, "error": ...}`` and the incident carries on intact.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import uuid

from sqlalchemy.orm import Session

from .models import SentinelEvidence, SentinelIncident

ALLOWED_RECOMMENDATIONS = ("observe", "investigate", "block_ip", "raise_protection",
                           "block_country", "tune_signature", "close_false_positive")
ALLOWED_ASSESSMENTS = ("normal_traffic", "anomaly", "false_positive", "real_attack",
                       "real_attack_appliance_impact", "real_attack_infrastructure_impact")

SYSTEM = (
    "You are a security analyst reviewing ONE already-correlated web attack incident. You are "
    "given measured evidence: WAF events, HTTP outcomes, host / VM / hypervisor / backend "
    "metrics against their baselines, border corroboration and CVE context. Reason ONLY from "
    "that evidence; a layer marked unknown is unknown, not healthy. The numeric score was "
    "computed deterministically: you may disagree in prose, never restate it as yours. Answer "
    "with ONE JSON object and nothing else, with the keys: assessment (one of "
    f"{list(ALLOWED_ASSESSMENTS)}), summary, reasoning (list), recommended_action (one of "
    f"{list(ALLOWED_RECOMMENDATIONS)}), confidence_opinion (0..1), unknowns (list).")


def build_facts(inc: SentinelIncident, evidence: list[SentinelEvidence]) -> str:
    """Deterministic serialisation: same incident, same prompt, same hash."""
    payload = {
        "incident": {"ref": inc.ref, "first_seen": inc.first_seen.isoformat(),
                     "last_seen": inc.last_seen.isoformat(), "equipment": inc.equipment,
                     "policy": inc.policy, "source_ip": inc.src_ip,
                     "source_country": inc.src_country, "attack_family": inc.attack_family,
                     "severity": inc.severity, "events": inc.event_count,
                     "blocked": inc.blocked_count, "not_blocked": inc.passed_count,
                     "score": inc.score, "band": inc.band, "impact": inc.impact,
                     "layers_unknown": inc.layers_unknown, "trusted_source": inc.src_trusted},
        "score_factors": inc.score_factors,
        "evidence": [{"layer": e.layer, "claim": e.claim, "observed": e.observed,
                      "baseline": e.baseline, "confidence": e.confidence}
                     for e in sorted(evidence, key=lambda e: (e.layer, e.claim))][:60],
    }
    return json.dumps(payload, sort_keys=True, default=str)


def _extract_json(text: str) -> dict | None:
    text = (text or "").strip()
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        parsed = json.loads(text[start:end + 1])
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def validate(raw: dict) -> dict:
    out = {"assessment": "", "summary": "", "reasoning": [], "recommended_action": "observe",
           "confidence_opinion": None, "unknowns": [], "rejected": {}}
    a_raw = str(raw.get("assessment") or "").strip()
    a = a_raw.lower().replace(" ", "_")
    if a in ALLOWED_ASSESSMENTS:
        out["assessment"] = a
    elif a_raw:
        out["rejected"]["assessment"] = a_raw[:200]
    r_raw = str(raw.get("recommended_action") or "").strip()
    r = r_raw.lower().replace(" ", "_")
    if r in ALLOWED_RECOMMENDATIONS:
        out["recommended_action"] = r
    elif r_raw:
        out["rejected"]["recommended_action"] = r_raw[:200]
    out["summary"] = str(raw.get("summary") or "")[:2000]
    reasoning = raw.get("reasoning")
    if isinstance(reasoning, list):
        out["reasoning"] = [str(x)[:500] for x in reasoning[:12]]
    elif reasoning:
        out["reasoning"] = [str(reasoning)[:500]]
    if isinstance(raw.get("unknowns"), list):
        out["unknowns"] = [str(x)[:300] for x in raw["unknowns"][:8]]
    try:
        out["confidence_opinion"] = max(0.0, min(1.0, float(raw.get("confidence_opinion"))))
    except (TypeError, ValueError):
        out["confidence_opinion"] = None
    return out


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def explain(session: Session, org_id: uuid.UUID, inc: SentinelIncident,
            evidence: list[SentinelEvidence]) -> dict:
    """Never raises. The opinion is display-only."""
    facts = build_facts(inc, evidence)
    prompt_hash = hashlib.sha256((SYSTEM + facts).encode()).hexdigest()[:16]
    try:
        from ...services.ai.gateway import AiRequest, invoke

        res = invoke(session, organization_id=org_id,
                     request=AiRequest(capability="risk_explanation", prompt=SYSTEM, facts=facts,
                                       classification="confidential"),
                     permissions=frozenset({"risk:read"}))
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:300],
                "prompt_hash": prompt_hash, "at": _now()}
    if not res.allowed or res.decision != "allowed":
        return {"ok": False, "error": res.block_reason or f"gateway decision: {res.decision}",
                "prompt_hash": prompt_hash, "model": res.model, "at": _now()}
    if res.external:
        return {"ok": False, "error": "the answer came from an external provider and was discarded",
                "prompt_hash": prompt_hash, "model": res.model, "at": _now()}
    parsed = _extract_json(res.text)
    if parsed is None:
        return {"ok": False, "error": "model reply contained no JSON object",
                "raw": (res.text or "")[:1000], "prompt_hash": prompt_hash, "model": res.model,
                "at": _now()}
    opinion = validate(parsed)
    opinion.update({"ok": True, "model": res.model, "provider": res.provider,
                    "prompt_hash": prompt_hash, "at": _now()})
    return opinion


def disagreement(inc: SentinelIncident) -> dict:
    ai = inc.ai or {}
    model = ai.get("recommended_action") or ""
    policy = inc.recommendation or ""
    if not ai.get("ok") or not model:
        return {"differs": False, "model": "", "policy": policy}
    return {"differs": model != policy, "model": model, "policy": policy}
