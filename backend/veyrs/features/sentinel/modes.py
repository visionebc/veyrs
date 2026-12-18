"""Operating modes - named presets over the knobs that already exist (SATOM port).

There is no mode engine: no control, scorer or responder asks which mode is
active. A mode WRITES values of existing settings and policy rows, through the
same validation a typed form goes through, so it can never produce a
configuration an operator could not have typed.

The mode is DERIVED, never stored: :func:`current` compares the live values
with each preset and returns the first exact match, or ``custom``. Edit one
knob and the posture reads Custom immediately, with the differing keys named.

No mode touches consent (AI) or containment (never-block list, hardened
profiles), and no mode can disable a control, the TTL or the device-side
expiry. Ultra high needs an explicit risk acknowledgement.
"""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import actions
from . import config as cfgmod
from .models import SentinelPolicy

L = SentinelPolicy

MODES: list[dict] = [
    {"key": "alert_only", "label": "Alert only",
     "summary": "Detects, correlates, scores and explains - and executes nothing.",
     "risk": "None to traffic. An incident nobody reads changes nothing on its own.",
     "settings": {"enabled": True, "response_enabled": False, "min_severity": "low",
                  "baseline_k": 6.0, "ai_min_score": 40, "absorb_minutes": 15,
                  "window_pre_s": 60, "window_post_s": 300, "max_actions_per_hour": 6,
                  "device_block_period_s": 600},
     "levels": {"block_ip": 0, "raise_protection": 0, "block_country": 0, "tune_signature": 0},
     "enabled_actions": False, "requires_ack": False},
    {"key": "alert_block", "label": "Alert and block",
     "summary": "Response armed; source blocking semi-automatic (one approval); everything "
                "with a wider blast radius stays a recommendation.",
     "risk": "A wrong correlation can block one source on one policy for one TTL, and the "
             "appliance lifts it by itself. Never a protected network.",
     "settings": {"enabled": True, "response_enabled": True, "min_severity": "low",
                  "baseline_k": 6.0, "ai_min_score": 40, "absorb_minutes": 15,
                  "window_pre_s": 60, "window_post_s": 300, "max_actions_per_hour": 6,
                  "device_block_period_s": 600},
     "levels": {"block_ip": L.LEVEL_SEMI_AUTO, "raise_protection": L.LEVEL_RECOMMEND,
                "block_country": L.LEVEL_RECOMMEND, "tune_signature": L.LEVEL_RECOMMEND},
     "enabled_actions": True, "requires_ack": False},
    {"key": "high", "label": "High",
     "summary": "Sees more and judges sooner: tighter baseline band, wider window, profile "
                "hardening semi-automatic.",
     "risk": "More incidents, not more bad blocks; raise_protection changes the posture of "
             "every client of a policy.",
     "settings": {"enabled": True, "response_enabled": True, "min_severity": "low",
                  "baseline_k": 4.0, "ai_min_score": 25, "absorb_minutes": 30,
                  "window_pre_s": 90, "window_post_s": 600, "max_actions_per_hour": 12,
                  "device_block_period_s": 1200},
     "levels": {"block_ip": L.LEVEL_SEMI_AUTO, "raise_protection": L.LEVEL_SEMI_AUTO,
                "block_country": L.LEVEL_RECOMMEND, "tune_signature": L.LEVEL_RECOMMEND},
     "enabled_actions": True, "requires_ack": False},
    {"key": "ultra_high", "label": "Ultra high",
     "summary": "Escalates on informational signatures and lets source blocking run "
                "autonomously - no human in the loop for that one action.",
     "risk": "THIS ONE CAN CUT GOOD TRAFFIC. The containment is not the mode: it is the "
             "never-block list, the TTL and the device-side expiry, none of which it changes.",
     "settings": {"enabled": True, "response_enabled": True, "min_severity": "info",
                  "baseline_k": 3.0, "ai_min_score": 20, "absorb_minutes": 60,
                  "window_pre_s": 120, "window_post_s": 900, "max_actions_per_hour": 24,
                  "device_block_period_s": 1800},
     "levels": {"block_ip": L.LEVEL_AUTONOMOUS, "raise_protection": L.LEVEL_SEMI_AUTO,
                "block_country": L.LEVEL_RECOMMEND, "tune_signature": L.LEVEL_RECOMMEND},
     "enabled_actions": True, "requires_ack": True},
]
CUSTOM = {"key": "custom", "label": "Custom",
          "summary": "The live values match no preset - what hand-tuning produces.",
          "risk": "Read the knobs; a name applied last week does not describe an edited setup."}

WRITABLE = sorted({k for m in MODES for k in m["settings"]})
FORBIDDEN = ("ai_enabled", "vuln_enabled", "protect_cidrs", "hardened_profiles", "metrics_url",
             "feed_enabled", "capability_max_age_hours")
ACK_TEXT = "I understand Ultra high can block legitimate traffic without an approval"


def by_key(key: str) -> dict | None:
    return next((m for m in MODES if m["key"] == key), None)


def _effective_level(action_type: str, want: int) -> int:
    spec = actions.CATALOG.get(action_type)
    return min(int(want), spec.max_level if spec else 0)


def _policy_state(session: Session, org_id: uuid.UUID) -> dict:
    out = {}
    for row in session.execute(select(SentinelPolicy).where(
            SentinelPolicy.organization_id == org_id)).scalars():
        if row.action_type in actions.CATALOG:
            out[row.action_type] = (int(row.level or 0), bool(row.enabled))
    return out


def matches(mode: dict, vals: dict, policies: dict) -> list:
    off = []
    for key, want in mode["settings"].items():
        got = vals.get(key)
        same = (abs(float(got) - float(want)) < 1e-9) if isinstance(want, float) or \
            isinstance(got, float) else got == want
        if not same:
            off.append(key)
    for action_type, want in mode["levels"].items():
        got = policies.get(action_type)
        if got is None or got[0] != _effective_level(action_type, want) or \
                got[1] != bool(mode["enabled_actions"]):
            off.append(action_type)
    return off


def current(session: Session, org_id: uuid.UUID) -> dict:
    vals, pols = cfgmod.values(session, org_id), _policy_state(session, org_id)
    for mode in MODES:
        if not matches(mode, vals, pols):
            return mode
    return CUSTOM


def drift(session: Session, org_id: uuid.UUID) -> dict:
    vals, pols = cfgmod.values(session, org_id), _policy_state(session, org_id)
    return {m["key"]: matches(m, vals, pols) for m in MODES}


def apply(session: Session, org_id: uuid.UUID, key: str, *, actor: str,
          acknowledge: str | None = None) -> dict:
    """Write one preset through the normal validation. Returns before -> after per key."""
    mode = by_key(key)
    if mode is None:
        raise KeyError(f"unknown sentinel mode {key!r}")
    if mode["requires_ack"] and (acknowledge or "").strip() != ACK_TEXT:
        raise PermissionError("Ultra high requires the explicit risk acknowledgement")
    patch = {k: v for k, v in mode["settings"].items() if k not in FORBIDDEN}
    before, after = cfgmod.put(session, org_id, patch)
    changed = [{"key": k, "before": before[k], "after": after[k]} for k in after]
    actions.ensure_policies(session, org_id)
    for action_type, want in mode["levels"].items():
        row = actions.policy(session, org_id, action_type)
        if row is None:
            continue
        level = _effective_level(action_type, want)
        was = (int(row.level or 0), bool(row.enabled))
        row.level, row.enabled = level, bool(mode["enabled_actions"])
        if was != (level, row.enabled):
            changed.append({"key": action_type,
                            "before": f"level {was[0]}, {'enabled' if was[1] else 'disabled'}",
                            "after": f"level {level}, {'enabled' if row.enabled else 'disabled'}"})
    if mode["requires_ack"]:
        row = cfgmod.ensure_row(session, org_id)
        row.risk_ack_label = actor[:200]
        row.risk_ack_at = dt.datetime.now(dt.timezone.utc)
    session.flush()
    return {"mode": mode["key"], "label": mode["label"], "changed": changed}


def rows(session: Session, org_id: uuid.UUID) -> list:
    live = current(session, org_id)
    off = drift(session, org_id)
    labels = {s["key"]: s["label"] for s in cfgmod.SPEC}
    return [{"key": m["key"], "label": m["label"], "summary": m["summary"], "risk": m["risk"],
             "active": live["key"] == m["key"], "differs": off.get(m["key"], []),
             "requires_ack": m["requires_ack"],
             "settings": [{"key": k, "label": labels.get(k, k), "value": v}
                          for k, v in m["settings"].items()],
             "levels": [{"action_type": a, "level": _effective_level(a, v),
                         "capped": _effective_level(a, v) != v} for a, v in m["levels"].items()],
             "enabled_actions": m["enabled_actions"]} for m in MODES]
