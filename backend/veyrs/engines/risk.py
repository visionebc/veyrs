"""VEYRS Risk Engine.

The product thesis in one module: CVSS is *severity*, not *risk*. This engine
combines severity with exploitation likelihood, business context and exposure to
produce a number you can defend in a steering committee.

Four sub-scores, each 0-100, then a weighted overall score:

  Technical Risk      - how bad is the flaw itself (CVSS, latest revision wins)
  Exploitability Risk - how likely is it to be used (EPSS, KEV, exploit maturity,
                        exposure duration)
  Business Risk       - what does it threaten (asset criticality, data
                        classification, business-service revenue, environment)
  Exposure Risk       - how reachable is it (internet exposure, attack vector,
                        privileges/UI required, compensating controls)

Overall = weighted mean of the four, then policy adjustments:
  * `kev_floor`  - a CISA KEV vulnerability can never score below this. Known
                   exploitation is a fact, not a probability.
  * `internet_kev_floor` - internet-facing AND KEV: higher floor still.
  * `age_penalty` - a finding that has sat open past its SLA accrues risk;
                    ignoring something does not make it safer.
  * `control_credit` - documented compensating controls reduce Exposure Risk
                    only, never Technical Risk. A WAF does not unpatch a bug.

Every score carries an `explanation` dict listing each contributing factor with
its raw value, weight and points, so the UI can answer "why is this critical?"
without re-implementing the maths.
"""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Any

from ..models.assets import (
    CLASSIFICATION_WEIGHT, CRITICALITY_WEIGHT, ENVIRONMENT_WEIGHT, EXPOSURE_WEIGHT,
)

# --- risk levels -----------------------------------------------------------

LEVEL_BANDS = (
    (90.0, "critical"),
    (70.0, "high"),
    (40.0, "medium"),
    (10.0, "low"),
    (0.0, "informational"),
)


def level_for(score: float) -> str:
    for threshold, label in LEVEL_BANDS:
        if score >= threshold:
            return label
    return "informational"


# --- default profile -------------------------------------------------------

DEFAULT_WEIGHTS: dict[str, float] = {
    "technical": 0.30,
    "exploitability": 0.30,
    "business": 0.25,
    "exposure": 0.15,
}

DEFAULT_OPTIONS: dict[str, Any] = {
    "kev_floor": 75.0,
    "internet_kev_floor": 90.0,
    "active_exploitation_floor": 80.0,
    "age_penalty_per_30d": 3.0,
    "age_penalty_cap": 15.0,
    "epss_high_threshold": 0.5,
    "control_credit_cap": 0.5,
    "zero_cvss_is_informational": True,
}

# --- explainable factors (intel_plus) -----------------------------
#
# Every factor has a stable key. A risk profile may scale any of them through
# `options["factor_weights"] = {key: multiplier}` (default 1.0, 0..5): with no
# multiplier set the engine produces exactly the scores it always did.
#
# "Counted once": factors that describe the SAME fact share a slot and only
# the strongest one in a slot scores; the others are kept in the breakdown
# with `counted: false`. A provider (services/priority_factors) whose name is a
# slot member competes inside that slot; any other provider is a context
# adjustment on the overall score, and one named like a built-in factor only
# adds what exceeds the built-in.

FACTOR_LABELS: dict[str, str] = {
    "cvss": "CVSS (v4 > v3 > v2)",
    "epss": "EPSS exploit probability",
    "cisa_kev": "CISA KEV",
    "exploited_in_the_wild": "Exploited in the wild",
    "active_exploitation": "Active exploitation against this estate",
    "weaponized_exploit": "Weaponized exploit (framework module)",
    "public_exploit": "Public exploit",
    "exploit_available": "Exploit available",
    "exploit_proof_of_concept": "Proof of concept",
    "asset_criticality": "Asset criticality",
    "data_classification": "Data classification",
    "environment": "Environment",
    "business_service_criticality": "Business impact (service criticality)",
    "revenue_per_hour": "Business impact (revenue)",
    "exposure": "Internet exposure",
    "attack_vector": "Network reachability",
    "unauthenticated_no_interaction": "No credentials or user action needed",
    "compensating_controls": "Compensating controls",
    "controls_in_vector": "Controls already in the environmental CVSS",
    "attack_path": "Attack-path participation",
    "active_incident": "Open Sentinel incident on the asset",
    "active_exploitation_tip": "Referenced by active threat intelligence (TIP)",
}

#: Slots of the exploitability group, strongest member first for ties.
SLOTS: dict[str, tuple[str, ...]] = {
    "known_exploitation": ("cisa_kev", "exploited_in_the_wild"),
    "exploit": ("active_exploitation", "weaponized_exploit", "public_exploit",
                "exploit_available", "exploit_proof_of_concept"),
}
SLOT_OF: dict[str, str] = {m: s for s, members in SLOTS.items() for m in members}

FACTOR_WEIGHT_MAX = 5.0
#: Total the provider context adjustments may move the score, either way
#: (`options["provider_points_cap"]` overrides it). Not in DEFAULT_OPTIONS on
#: purpose: the seeded built-in profiles stay byte-identical.
PROVIDER_POINTS_CAP = 25.0


def factor_weight(options: dict | None, key: str) -> float:
    """The profile's multiplier for one factor (1.0 when unset or invalid)."""
    weights = (options or {}).get("factor_weights") or {}
    try:
        value = float(weights.get(key, 1.0))
    except (TypeError, ValueError):
        return 1.0
    return max(0.0, min(FACTOR_WEIGHT_MAX, value))


def _as_contribution(value: Any) -> dict[str, Any]:
    """A provider Contribution (dataclass) or an equivalent dict -> plain dict."""
    if isinstance(value, dict):
        get = value.get
    else:
        def get(name, default=None):  # noqa: ANN001, ANN202
            return getattr(value, name, default)
    try:
        points = float(get("points", 0.0) or 0.0)
    except (TypeError, ValueError):
        points = 0.0
    return {"points": points, "label": str(get("label", "") or ""),
            "evidence": get("evidence", {}) or {},
            "confidence": str(get("confidence", "observed") or "observed")}

#: How much each documented compensating control reduces Exposure Risk.
#: Conservative on purpose - controls mitigate, they do not remediate.
CONTROL_CREDIT: dict[str, float] = {
    "waf": 0.20,
    "ips": 0.15,
    "edr": 0.15,
    "network_segmentation": 0.25,
    "mfa": 0.10,
    "not_reachable": 0.40,
    "vendor_mitigation_applied": 0.30,
    "config_workaround": 0.25,
}

#: (0.98.3, owner request) What each control is, when it counts and examples:
#: the (i) of the asset editor, the asset catalog and the Re-score dialog.
CONTROL_NOTES: dict[str, tuple[str, str, str]] = {
    "waf": (
        "A web application firewall inspects the web traffic to this device and blocks attacks.",
        "It is in blocking mode and all web traffic to the device goes through it. It does nothing for services that are not web.",
        "FortiWeb or ModSecurity in front of the web server.",
    ),
    "ips": (
        "An intrusion prevention system inspects the traffic and drops known attacks.",
        "It is inline, in blocking mode and up to date. Detection only (IDS) does not count, nor does a firewall that only opens or closes ports.",
        "Firewall policy with an IPS profile; Suricata inline.",
    ),
    "edr": (
        "An agent on the device detects and stops malicious activity.",
        "The agent is installed, reporting and set to block. Alert-only mode does not count.",
        "Microsoft Defender for Endpoint, CrowdStrike Falcon, SentinelOne.",
    ),
    "network_segmentation": (
        "Firewall rules or a separate network let only chosen sources reach this device.",
        "Firewall rules count when they limit who can connect to the service. Being on the internal network does not: that is Exposure = Internal. If any PC on the LAN can connect, it is not segmented.",
        "Own VLAN with an allow list; admin port open only to the jump host.",
    ),
    "mfa": (
        "The service can only be reached after signing in with a second factor.",
        "Every way in asks for it, API and SSH included. MFA on a login page does not stop a flaw that works without signing in.",
        "Application behind an SSO proxy with MFA; VPN with MFA as the only way in.",
    ),
    "not_reachable": (
        "Nobody can connect to the vulnerable service over the network.",
        "It must be true for the whole device; for a single flaw, set it with Re-score on that finding. Do not add it to Exposure = Isolated: it is the same fact.",
        "Firewall rule that blocks the port for every source; service listening only on 127.0.0.1.",
    ),
    "vendor_mitigation_applied": (
        "The vendor's published mitigation is in place while the patch is pending.",
        "The steps of the advisory were applied and checked. It belongs to one flaw: set it with Re-score on that finding.",
        "Feature disabled as the advisory says; vendor registry key set.",
    ),
    "config_workaround": (
        "A configuration change of your own makes the flaw harder to exploit.",
        "The change was tested against this flaw. It belongs to one flaw: set it with Re-score on that finding.",
        "Vulnerable module unloaded; old protocol version disabled.",
    ),
}


def control_catalogue() -> list[dict[str, Any]]:
    return [{"value": k, "credit": v, "metric": CONTROL_METRIC.get(k),
             **dict(zip(("description", "applies", "example"), CONTROL_NOTES[k]))}
            for k, v in CONTROL_CREDIT.items()]


#: The environmental metric a control is normally expressed through. When the
#: analyst's environmental vector modifies that metric, the control earns no
#: second credit in the exposure group: one fact, counted once.
CONTROL_METRIC: dict[str, str] = {
    "network_segmentation": "MAV",
    "not_reachable": "MAV",
    "waf": "MAC",
    "ips": "MAC",
    "mfa": "MPR",
}

#: Built-in profiles from spec section 6. Tenants may add their own; these are
#: seeded so a fresh install produces sensible numbers immediately.
BUILTIN_PROFILES: dict[str, dict] = {
    "balanced": {
        "name": "Balanced (default)",
        "description": "Even weighting across technical severity, exploitation "
                       "likelihood, business impact and exposure.",
        "weights": DEFAULT_WEIGHTS,
        "options": DEFAULT_OPTIONS,
        "is_default": True,
    },
    "technical-security": {
        "name": "Technical Security",
        "description": "Prioritises CVSS severity and exploitability. For engineering "
                       "queues where business context is handled elsewhere.",
        "weights": {"technical": 0.45, "exploitability": 0.35, "business": 0.10,
                    "exposure": 0.10},
        "options": {**DEFAULT_OPTIONS, "kev_floor": 70.0},
    },
    "executive-risk": {
        "name": "Executive Risk",
        "description": "Prioritises business criticality, exposure, KEV and EPSS. "
                       "The view a CISO reports upward.",
        "weights": {"technical": 0.15, "exploitability": 0.25, "business": 0.40,
                    "exposure": 0.20},
        "options": {**DEFAULT_OPTIONS, "kev_floor": 80.0, "internet_kev_floor": 95.0},
    },
    "internet-exposure": {
        "name": "Internet Exposure",
        "description": "Ruthlessly favours internet-facing assets with known "
                       "exploitation or high EPSS.",
        "weights": {"technical": 0.20, "exploitability": 0.35, "business": 0.15,
                    "exposure": 0.30},
        "options": {**DEFAULT_OPTIONS, "internet_kev_floor": 98.0,
                    "epss_high_threshold": 0.3},
    },
    "compliance": {
        "name": "Compliance",
        "description": "Weights regulatory exposure: data classification, SLA age "
                       "and KEV due dates dominate.",
        "weights": {"technical": 0.20, "exploitability": 0.20, "business": 0.45,
                    "exposure": 0.15},
        "options": {**DEFAULT_OPTIONS, "age_penalty_per_30d": 6.0,
                    "age_penalty_cap": 30.0},
    },
}


# --- inputs ----------------------------------------------------------------


@dataclass
class RiskInput:
    """Everything the engine is allowed to look at. No DB access in here.

    Keeping this a plain dataclass means the engine is trivially testable and
    can be reused by the "what if" simulator in the UI without touching rows.
    """

    # technical
    cvss_score: float | None = None
    cvss_version: str | None = None
    cvss_vector: str | None = None
    cvss_attack_vector: str | None = None       # N | A | L | P
    cvss_privileges_required: str | None = None  # N | L | H
    cvss_user_interaction: str | None = None     # N | R | P | A
    # exploitation likelihood
    epss_score: float | None = None
    epss_percentile: float | None = None
    kev: bool = False
    kev_due_date: dt.date | None = None
    exploit_known: bool = False
    exploit_maturity: str | None = None          # A | P | U (CVSS v4 E metric)
    active_exploitation: bool = False
    # business context
    asset_criticality: str = "medium"
    data_classification: str = "internal"
    environment: str = "production"
    business_service_criticality: str | None = None
    revenue_per_hour: int | None = None
    # exposure
    exposure: str = "internal"
    compensating_controls: list[str] = field(default_factory=list)
    # an analyst's environmental CVSS (findings.environmental): its score replaces
    # the base score in the technical group, its modified metrics replace the
    # base ones in the exposure group, and a dated exception may waive KEV floors
    cvss_environmental: float | None = None
    cvss_modified: dict[str, str] = field(default_factory=dict)
    floor_exception_until: dt.date | None = None
    # temporal
    detected_at: dt.datetime | None = None
    sla_due_at: dt.datetime | None = None
    vulnerability_age_days: int | None = None
    now: dt.datetime | None = None

    def clock(self) -> dt.datetime:
        return self.now or dt.datetime.now(dt.timezone.utc)


@dataclass
class RiskResult:
    score: float
    level: str
    technical: float
    exploitability: float
    business: float
    exposure: float
    profile_slug: str
    explanation: dict[str, Any]

    def as_dict(self) -> dict[str, Any]:
        return {
            "risk_score": self.score,
            "risk_level": self.level,
            "technical_risk": self.technical,
            "exploitability_risk": self.exploitability,
            "business_risk": self.business,
            "exposure_risk": self.exposure,
            "risk_profile": self.profile_slug,
            "explanation": self.explanation,
        }


def _clamp(value: float, low: float = 0.0, high: float = 100.0) -> float:
    return max(low, min(high, value))


# --- sub-scores ------------------------------------------------------------


def _slot_pick(slot: str, candidates: list[dict], factors: list[dict],
               shadow: list[dict] | None) -> float:
    """Keep the strongest candidate of a slot in `factors`; the rest go to `shadow`."""
    if not candidates:
        return 0.0
    order = SLOTS[slot]
    ranked = sorted(
        enumerate(candidates),
        key=lambda item: (-float(item[1].get("points") or 0.0),
                          order.index(item[1]["factor"]) if item[1]["factor"] in order else 99,
                          item[0]),
    )
    chosen = ranked[0][1]
    factors.append(chosen)
    if shadow is not None:
        for _, other in ranked[1:]:
            shadow.append({**other, "slot": slot, "counted": False,
                           "counted_under": chosen["factor"]})
    return float(chosen.get("points") or 0.0)


def _provider_factor(name: str, contribution: dict, options: dict) -> dict:
    points = round(contribution["points"] * factor_weight(options, name), 2)
    factor: dict[str, Any] = {"factor": name, "value": True, "points": points,
                              "source": "provider", "confidence": contribution["confidence"],
                              "evidence": contribution["evidence"]}
    if contribution["label"]:
        factor["note"] = contribution["label"]
    return factor


def technical_risk(data: RiskInput, factors: list[dict], options: dict | None = None) -> float:
    """CVSS severity, normalized to 0-100. Absent CVSS is NOT treated as zero."""
    weight = factor_weight(options, "cvss")
    if data.cvss_environmental is not None:
        points = data.cvss_environmental * 10.0 * weight
        factors.append({"factor": "cvss", "value": data.cvss_environmental,
                        "version": data.cvss_version, "base": data.cvss_score,
                        "points": round(points, 2),
                        "note": f"environmental CVSS set by an analyst (base {data.cvss_score})"})
        return _clamp(points)
    if data.cvss_score is None:
        # An unscored finding is unknown, not harmless. 40 = medium, so it
        # surfaces for triage instead of sinking to the bottom of the queue.
        factors.append({"factor": "cvss", "value": None, "points": 40.0 * weight,
                        "note": "no CVSS available - defaulted to medium pending triage"})
        return _clamp(40.0 * weight)
    points = data.cvss_score * 10.0 * weight
    factors.append({"factor": "cvss", "value": data.cvss_score,
                    "version": data.cvss_version, "points": round(points, 2)})
    return _clamp(points)


def exploitability_risk(data: RiskInput, options: dict, factors: list[dict],
                        extra: dict[str, dict] | None = None,
                        shadow: list[dict] | None = None) -> float:
    """How likely is this to actually be exploited.

    Two slots, each counted once: *known exploitation* (CISA KEV, or another
    source reporting exploitation in the wild) and *exploit* (active
    exploitation of this estate > weaponized module > public exploit >
    exploit available > proof of concept). `extra` carries provider
    contributions whose name is a slot member.
    """
    score = 0.0
    extra = extra or {}

    if data.epss_score is not None:
        # EPSS is a probability over the next 30 days. Its distribution is
        # extremely skewed (most CVEs < 0.01), so a linear map would make almost
        # everything look safe. sqrt spreads the low end without inventing risk.
        epss_points = (data.epss_score ** 0.5) * 60.0 * factor_weight(options, "epss")
        score += epss_points
        factors.append({"factor": "epss", "value": data.epss_score,
                        "percentile": data.epss_percentile,
                        "points": round(epss_points, 2),
                        "note": "sqrt-scaled: EPSS is heavily skewed toward zero"})
    else:
        factors.append({"factor": "epss", "value": None, "points": 0.0,
                        "note": "no EPSS record (CVE too new, or not a CVE)"})

    known: list[dict] = []
    if data.kev:
        note = "listed in the CISA KEV catalogue - exploitation is observed, not predicted"
        if data.kev_due_date:
            days = (data.kev_due_date - dt.date.today()).days
            note += f"; remediation due in {days} days" if days >= 0 else \
                    f"; CISA due date passed {abs(days)} days ago"
        known.append({"factor": "cisa_kev", "value": True,
                      "points": 30.0 * factor_weight(options, "cisa_kev"), "note": note})
    exploit: list[dict] = []
    if data.active_exploitation:
        exploit.append({"factor": "active_exploitation", "value": True,
                        "points": 15.0 * factor_weight(options, "active_exploitation")})
    elif data.exploit_known or data.exploit_maturity == "A":
        exploit.append({"factor": "exploit_available", "value": True,
                        "points": 10.0 * factor_weight(options, "exploit_available"),
                        "maturity": data.exploit_maturity})
    elif data.exploit_maturity == "P":
        exploit.append({"factor": "exploit_proof_of_concept", "value": True,
                        "points": 5.0 * factor_weight(options, "exploit_proof_of_concept")})
    for name in sorted(extra):
        slot = SLOT_OF.get(name)
        if slot is None:
            continue
        (known if slot == "known_exploitation" else exploit).append(
            _provider_factor(name, extra[name], options))

    score += _slot_pick("known_exploitation", known, factors, shadow)
    score += _slot_pick("exploit", exploit, factors, shadow)
    return _clamp(score)


def business_risk(data: RiskInput, factors: list[dict], options: dict | None = None) -> float:
    """What the vulnerability threatens, in the organization's own terms."""
    criticality = CRITICALITY_WEIGHT.get(data.asset_criticality, 0.5)
    classification = CLASSIFICATION_WEIGHT.get(data.data_classification, 0.5)
    environment = ENVIRONMENT_WEIGHT.get(data.environment, 0.5)
    w_crit = factor_weight(options, "asset_criticality")
    w_class = factor_weight(options, "data_classification")
    w_env = factor_weight(options, "environment")

    # asset criticality dominates; classification and environment modulate it
    score = (criticality * 55.0 * w_crit) + (classification * 25.0 * w_class) \
        + (environment * 10.0 * w_env)
    factors.append({"factor": "asset_criticality", "value": data.asset_criticality,
                    "weight": criticality, "points": round(criticality * 55.0 * w_crit, 2)})
    factors.append({"factor": "data_classification", "value": data.data_classification,
                    "weight": classification,
                    "points": round(classification * 25.0 * w_class, 2)})
    factors.append({"factor": "environment", "value": data.environment,
                    "weight": environment, "points": round(environment * 10.0 * w_env, 2)})

    if data.business_service_criticality:
        service = CRITICALITY_WEIGHT.get(data.business_service_criticality, 0.5)
        # take the more severe of asset vs service criticality, then add a bonus
        bonus = max(0.0, (service - criticality)) * 10.0 \
            * factor_weight(options, "business_service_criticality")
        score += bonus
        factors.append({"factor": "business_service_criticality",
                        "value": data.business_service_criticality,
                        "points": round(bonus, 2),
                        "note": "service criticality exceeds the asset's own rating"})

    if data.revenue_per_hour:
        # log-ish bands rather than a linear scale: 10k/h and 100k/h are both
        # "very expensive", and a linear map would let one asset dwarf the estate
        bands = [(100_000, 10.0), (10_000, 7.0), (1_000, 4.0), (100, 2.0)]
        bonus = next((points for limit, points in bands if data.revenue_per_hour >= limit), 0.0)
        bonus *= factor_weight(options, "revenue_per_hour")
        score += bonus
        factors.append({"factor": "revenue_per_hour", "value": data.revenue_per_hour,
                        "points": bonus})

    return _clamp(score)


def exposure_risk(data: RiskInput, options: dict, factors: list[dict]) -> float:
    """How reachable the flaw is, net of documented compensating controls."""
    exposure_weight = EXPOSURE_WEIGHT.get(data.exposure, 0.4)
    score = exposure_weight * 60.0 * factor_weight(options, "exposure")
    factors.append({"factor": "exposure", "value": data.exposure,
                    "weight": exposure_weight, "points": round(score, 2)})

    modified = data.cvss_modified or {}
    attack_vector = modified.get("MAV") or data.cvss_attack_vector
    privileges = modified.get("MPR") or data.cvss_privileges_required
    interaction = modified.get("MUI") or data.cvss_user_interaction

    vector_points = {"N": 25.0, "A": 15.0, "L": 8.0, "P": 2.0}
    if attack_vector in vector_points:
        points = vector_points[attack_vector] * factor_weight(options, "attack_vector")
        score += points
        factors.append({"factor": "attack_vector", "value": attack_vector, "points": points,
                        **({"note": "modified attack vector (environmental CVSS)"}
                           if "MAV" in modified else {})})

    # no privileges and no interaction required = a scanner-driven mass exploit
    if privileges == "N" and interaction in ("N", None):
        points = 15.0 * factor_weight(options, "unauthenticated_no_interaction")
        score += points
        factors.append({"factor": "unauthenticated_no_interaction", "value": True,
                        "points": points,
                        "note": "exploitable without credentials or a victim action"})

    score = _clamp(score)

    credit = 0.0
    applied: list[str] = []
    in_vector: list[str] = []
    for control in data.compensating_controls or []:
        key = str(control).strip().lower().replace("-", "_").replace(" ", "_")
        if key in applied or key in in_vector:
            continue
        if CONTROL_METRIC.get(key) in modified:
            in_vector.append(key)
            continue
        if key in CONTROL_CREDIT:
            credit += CONTROL_CREDIT[key]
            applied.append(key)
    if credit:
        credit *= factor_weight(options, "compensating_controls")
        credit = min(credit, float(options.get("control_credit_cap", 0.5)))
        reduction = score * credit
        score -= reduction
        factors.append({"factor": "compensating_controls", "value": applied,
                        "credit": round(credit, 3), "points": -round(reduction, 2),
                        "note": "reduces exposure only - the flaw itself is unchanged"})
    if in_vector:
        factors.append({"factor": "controls_in_vector", "value": in_vector, "points": 0.0,
                        "note": "already counted through the environmental CVSS metrics"})

    return _clamp(score)


# --- overall ---------------------------------------------------------------

GROUPS = ("technical", "exploitability", "business", "exposure")


def _context_factors(
    contributions: dict[str, dict], options: dict, explanation: dict, shares: dict[str, float],
) -> float:
    """Provider factors that are not slot members: one adjustment on the score.

    A provider named like a built-in factor (say `exposure`, from an EASM
    module that observed the asset on the internet) only adds what exceeds the
    built-in factor's own effect, so the same fact is never counted twice.
    """
    builtin: dict[str, float] = {}
    for group in GROUPS:
        for factor in explanation[group]:
            builtin[factor["factor"]] = float(factor.get("points") or 0.0) * shares[group]
    rows: list[dict] = []
    total = 0.0
    for name in sorted(contributions):
        if name in SLOT_OF:
            continue
        factor = _provider_factor(name, contributions[name], options)
        points = float(factor["points"])
        if name in builtin:
            already = builtin[name]
            factor["raw_points"] = points
            points = max(0.0, points - already) if points > 0 else points
            factor["points"] = round(points, 2)
            factor["note"] = (factor.get("note", "") + "; " if factor.get("note") else "") + \
                f"counted once with the built-in {name} factor ({round(already, 2)} points)"
        total += points
        rows.append(factor)
    if not rows:
        return 0.0
    cap = float(options.get("provider_points_cap", PROVIDER_POINTS_CAP))
    capped = max(-cap, min(cap, total))
    explanation["context"] = rows
    explanation["context_points"] = round(capped, 2)
    if capped != total:
        explanation["context_capped_from"] = round(total, 2)
    return capped


def _breakdown(explanation: dict, shares: dict[str, float], subs: dict[str, float],
               shadow: list[dict], provider_status: dict | None) -> dict:
    """The complete, ordered list of factors and what each did to the score."""
    rows: list[dict] = []
    groups: dict[str, dict] = {}
    for group in GROUPS:
        raw = 0.0
        for factor in explanation[group]:
            points = float(factor.get("points") or 0.0)
            raw += points
            rows.append({
                "key": factor["factor"], "label": FACTOR_LABELS.get(factor["factor"],
                                                                    factor["factor"]),
                "group": group, "value": factor.get("value"), "counted": True,
                "slot": SLOT_OF.get(factor["factor"]),
                "raw_points": round(points, 2),
                "points": round(points * shares[group], 2),
                "source": factor.get("source", "engine"),
                "confidence": factor.get("confidence", "confirmed"),
                "evidence": factor.get("evidence", {}), "note": factor.get("note"),
            })
        groups[group] = {"share": round(shares[group], 4), "raw": round(raw, 2),
                         "score": round(subs[group], 2),
                         "points": round(subs[group] * shares[group], 2),
                         "clamped": round(raw, 2) != round(subs[group], 2)}
    for factor in shadow:
        rows.append({
            "key": factor["factor"], "label": FACTOR_LABELS.get(factor["factor"], factor["factor"]),
            "group": "exploitability", "value": factor.get("value"), "counted": False,
            "slot": factor.get("slot"), "counted_under": factor.get("counted_under"),
            "raw_points": round(float(factor.get("points") or 0.0), 2), "points": 0.0,
            "source": factor.get("source", "engine"),
            "confidence": factor.get("confidence", "confirmed"),
            "evidence": factor.get("evidence", {}), "note": factor.get("note"),
        })
    for factor in explanation.get("context", []):
        rows.append({
            "key": factor["factor"], "label": FACTOR_LABELS.get(factor["factor"], factor["factor"]),
            "group": "context", "value": factor.get("value"), "counted": True, "slot": None,
            "raw_points": factor.get("raw_points", factor.get("points")),
            "points": factor.get("points"), "source": "provider",
            "confidence": factor.get("confidence"), "evidence": factor.get("evidence", {}),
            "note": factor.get("note"),
        })
    return {
        "version": 1,
        "factors": rows,
        "groups": groups,
        "base_score": explanation["base_score"],
        "context_points": explanation.get("context_points", 0.0),
        "adjustments": explanation["adjustments"],
        "final_score": explanation["final_score"],
        "level": explanation["level"],
        "providers": dict(sorted((provider_status or {}).items())),
    }


def evaluate(
    data: RiskInput,
    *,
    weights: dict[str, float] | None = None,
    options: dict[str, Any] | None = None,
    profile_slug: str = "balanced",
    contributions: dict[str, Any] | None = None,
    breakdown: bool = False,
    provider_status: dict[str, str] | None = None,
) -> RiskResult:
    """Score one finding. Pure function - safe to call from anywhere.

    `contributions` = `{factor name: Contribution}` from
    `services.priority_factors` (slot members compete inside the
    exploitability group, the rest are context adjustments). `breakdown=True`
    adds `explanation["breakdown"]`. With neither, the result is exactly what
    the engine produced before both existed.
    """
    weights = {**DEFAULT_WEIGHTS, **(weights or {})}
    options = {**DEFAULT_OPTIONS, **(options or {})}
    extra = {name: _as_contribution(value) for name, value in (contributions or {}).items()}

    explanation: dict[str, Any] = {
        "profile": profile_slug,
        "weights": weights,
        "technical": [], "exploitability": [], "business": [], "exposure": [],
        "adjustments": [], "summary": "",
    }
    shadow: list[dict] = []

    technical = technical_risk(data, explanation["technical"], options)
    exploitability = exploitability_risk(data, options, explanation["exploitability"],
                                         extra, shadow)
    business = business_risk(data, explanation["business"], options)
    exposure = exposure_risk(data, options, explanation["exposure"])

    total_weight = sum(weights.get(k, 0.0) for k in GROUPS) or 1.0
    shares = {k: weights.get(k, 0.0) / total_weight for k in GROUPS}
    score = (
        technical * weights.get("technical", 0.0)
        + exploitability * weights.get("exploitability", 0.0)
        + business * weights.get("business", 0.0)
        + exposure * weights.get("exposure", 0.0)
    ) / total_weight

    base_score = score
    if extra:
        score += _context_factors(extra, options, explanation, shares)

    # --- policy floors: facts override arithmetic
    if data.kev:
        floor = float(
            options["internet_kev_floor"] if data.exposure == "internet"
            else options["kev_floor"]
        )
        waived = (data.floor_exception_until is not None
                  and data.floor_exception_until >= data.clock().date())
        if score < floor and waived:
            explanation["adjustments"].append({
                "rule": "kev_floor_waived", "from": round(score, 2), "to": round(score, 2),
                "until": data.floor_exception_until.isoformat(),
                "note": (f"approved exception: the KEV floor of {floor:g} does not apply "
                         f"until {data.floor_exception_until.isoformat()}"),
            })
        elif score < floor:
            explanation["adjustments"].append({
                "rule": "internet_kev_floor" if data.exposure == "internet" else "kev_floor",
                "from": round(score, 2), "to": floor,
                "note": ("known-exploited vulnerability on an internet-facing asset"
                         if data.exposure == "internet"
                         else "known-exploited vulnerability (CISA KEV)"),
            })
            score = floor

    if data.active_exploitation:
        floor = float(options["active_exploitation_floor"])
        if score < floor:
            explanation["adjustments"].append({
                "rule": "active_exploitation_floor",
                "from": round(score, 2), "to": floor,
                "note": "active exploitation reported against this organization's estate",
            })
            score = floor

    # --- age penalty: an ignored finding is a growing risk
    age_days = None
    if data.detected_at is not None:
        age_days = max(0, (data.clock() - data.detected_at).days)
    elif data.vulnerability_age_days is not None:
        age_days = data.vulnerability_age_days
    if age_days:
        overdue = data.sla_due_at is not None and data.clock() > data.sla_due_at
        # only penalise beyond 30 days, and double the rate once SLA is breached
        blocks = age_days // 30
        if blocks:
            rate = float(options["age_penalty_per_30d"]) * (2.0 if overdue else 1.0)
            penalty = min(blocks * rate, float(options["age_penalty_cap"]))
            if penalty:
                explanation["adjustments"].append({
                    "rule": "age_penalty", "age_days": age_days,
                    "sla_breached": overdue, "points": round(penalty, 2),
                    "note": ("open past its SLA deadline - penalty doubled" if overdue
                             else "open longer than 30 days"),
                })
                score += penalty

    # --- informational shortcut
    if options.get("zero_cvss_is_informational") and data.cvss_score == 0.0 \
            and not data.kev and not data.active_exploitation:
        explanation["adjustments"].append({
            "rule": "zero_cvss_is_informational", "from": round(score, 2), "to": 0.0,
            "note": "CVSS 0.0 with no exploitation signal",
        })
        score = 0.0

    score = round(_clamp(score), 1)
    result_level = level_for(score)

    drivers = _top_drivers(explanation)
    explanation["base_score"] = round(base_score, 2)
    explanation["final_score"] = score
    explanation["level"] = result_level
    explanation["summary"] = _summarize(data, score, result_level, drivers)
    explanation["drivers"] = drivers
    if breakdown:
        subs = {"technical": technical, "exploitability": exploitability,
                "business": business, "exposure": exposure}
        explanation["breakdown"] = _breakdown(explanation, shares, subs, shadow,
                                              provider_status)

    return RiskResult(
        score=score, level=result_level,
        technical=round(technical, 1), exploitability=round(exploitability, 1),
        business=round(business, 1), exposure=round(exposure, 1),
        profile_slug=profile_slug, explanation=explanation,
    )


def _top_drivers(explanation: dict, limit: int = 4) -> list[str]:
    scored: list[tuple[float, str]] = []
    for group in ("technical", "exploitability", "business", "exposure"):
        for factor in explanation[group]:
            points = factor.get("points") or 0.0
            if points > 0:
                scored.append((points, f"{factor['factor']}={factor.get('value')}"))
    for factor in explanation.get("context", []):
        points = factor.get("points") or 0.0
        if points > 0:
            scored.append((points, f"{factor['factor']}={factor.get('value')}"))
    for adjustment in explanation["adjustments"]:
        scored.append((100.0, adjustment["rule"]))  # floors always lead
    scored.sort(key=lambda item: item[0], reverse=True)
    return [label for _, label in scored[:limit]]


def _summarize(data: RiskInput, score: float, level: str, drivers: list[str]) -> str:
    parts = [f"VEYRS risk {score} ({level})."]
    if data.cvss_score is not None:
        parts.append(f"CVSS {data.cvss_score}")
    if data.epss_score is not None:
        parts.append(f"EPSS {data.epss_score:.1%}")
    if data.kev:
        parts.append("CISA KEV")
    if data.exposure == "internet":
        parts.append("internet-facing")
    parts.append(f"asset criticality {data.asset_criticality}")
    head = " · ".join(parts)
    return f"{head}. Leading factors: {', '.join(drivers)}." if drivers else head


# --- persistence-facing helpers -------------------------------------------


def input_from_rows(finding, asset, cve=None, business_service=None, now=None) -> RiskInput:
    """Build a RiskInput from ORM rows without importing the ORM into the maths."""
    vector_metrics: dict[str, str] = {}
    vector = (finding.cvss_vector if finding is not None else None) or (
        cve.cvss4_vector or cve.cvss3_vector if cve is not None else None
    )
    if vector:
        for part in str(vector).split("/"):
            if ":" in part:
                key, _, value = part.partition(":")
                vector_metrics[key] = value

    env = (getattr(finding, "environmental", None) or {}) if finding is not None else {}
    modified: dict[str, str] = {}
    for part in str(env.get("vector") or "").split("/"):
        key, _, value = part.partition(":")
        if key.startswith("M") and value and value != "X":
            modified[key] = value
    exception = env.get("floor_exception") or {}
    floor_until = None
    if exception.get("until") and not exception.get("lapsed"):
        try:
            floor_until = dt.date.fromisoformat(str(exception["until"]))
        except ValueError:
            floor_until = None

    return RiskInput(
        cvss_score=(finding.cvss_score if finding is not None and finding.cvss_score is not None
                    else (cve.best_cvss_score if cve is not None else None)),
        # The CVE table has no `cvss4_version` column -- a v4 vector is v4 by
        # definition. Referencing a non-existent attribute here used to raise
        # AttributeError for every finding that had a CVE attached, i.e. the
        # entire correlation path.
        cvss_version=(
            (finding.cvss_version if finding is not None
             and getattr(finding, "cvss_version", None) else None)
            or ("4.0" if cve is not None and getattr(cve, "cvss4_score", None) is not None
                else (getattr(cve, "cvss3_version", None) if cve is not None else None))
        ),
        cvss_vector=vector,
        cvss_environmental=env.get("score") if env.get("vector") else None,
        cvss_modified=modified,
        floor_exception_until=floor_until,
        cvss_attack_vector=vector_metrics.get("AV"),
        cvss_privileges_required=vector_metrics.get("PR"),
        cvss_user_interaction=vector_metrics.get("UI"),
        epss_score=(finding.epss_score if finding is not None and finding.epss_score is not None
                    else (cve.epss_score if cve is not None else None)),
        epss_percentile=(cve.epss_percentile if cve is not None else None),
        kev=bool((finding.kev if finding is not None else False) or (cve.kev if cve else False)),
        kev_due_date=(cve.kev_due_date if cve is not None else None),
        exploit_known=bool(cve.exploit_known) if cve is not None else False,
        exploit_maturity=(cve.exploit_maturity if cve is not None else None),
        asset_criticality=getattr(asset, "criticality", "medium"),
        data_classification=getattr(asset, "data_classification", "internal"),
        environment=getattr(asset, "environment", "production"),
        exposure=getattr(asset, "exposure", "internal"),
        # The controls named when the risk was accepted count while it is accepted.
        compensating_controls=list(getattr(asset, "compensating_controls", []) or []) + (
            list(getattr(finding, "accepted_controls", None) or [])
            if getattr(finding, "state", None) == "accepted_risk" else []) + (
            # Proven today by the FortiGates in front of it (services/ips_coverage).
            ["ips"] if (getattr(finding, "ips_coverage", None) or {}).get("state") == "covered" else []),
        business_service_criticality=(getattr(business_service, "criticality", None)
                                      if business_service is not None else None),
        revenue_per_hour=(getattr(business_service, "revenue_per_hour", None)
                          if business_service is not None else None),
        detected_at=getattr(finding, "detected_at", None),
        sla_due_at=getattr(finding, "sla_due_at", None),
        now=now,
    )


def run_cli(org_slug: str | None = None) -> int:
    """`python -m veyrs recompute-risk` - re-score every open finding."""
    from sqlalchemy import select

    from ..db import SessionLocal, set_tenant
    from ..models import Asset, BusinessService, Cve, Finding, Organization, OPEN_STATES
    from ..services import risk as risk_service

    with SessionLocal() as session:
        orgs = session.execute(
            select(Organization).where(
                Organization.slug == org_slug if org_slug else Organization.is_active.is_(True)
            )
        ).scalars().all()
        if not orgs:
            print(f"no organization matched {org_slug!r}")
            return 1
        grand_total = 0
        for org in orgs:
            set_tenant(session, org.id)
            findings = session.execute(
                select(Finding).where(
                    Finding.organization_id == org.id, Finding.state.in_(OPEN_STATES)
                )
            ).scalars().all()
            changed = risk_service.rescore_findings(session, org.id, findings)
            session.commit()
            print(f"{org.slug}: {len(findings)} findings scored, {changed} changed")
            grand_total += changed
        print(f"total changed: {grand_total}")
    return 0
