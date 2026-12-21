"""Sentinel settings - every operator-tunable knob, in one catalog (ported from SATOM).

The console renders :data:`SPEC` generically, so a knob added here cannot end
up half-wired (in the form but unread, or read but absent from the form).

Every default makes a fresh tenant **observant but inert**: detection on,
response disarmed, no third party contacted. Enabling the module must never be
the same act as authorising it to change a firewall.

Settings are per tenant (``sentinel_settings.values``; absent key = default).
Secrets (the metrics bearer token, the SATOM peer token) are NOT settings:
they are sealed columns and are never returned by the API.
"""
from __future__ import annotations

import ipaddress
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...db import set_tenant

SPEC: list[dict] = [
    # -- detection ----------------------------------------------------------------
    {"key": "enabled", "kind": "bool", "default": True, "group": "detection",
     "label": "Sentinel enabled",
     "help": "Master switch for the correlation sweep. Off: no incident is created or updated; "
             "everything already recorded stays."},
    {"key": "ingest_limit", "kind": "int", "default": 2000, "min": 10, "max": 20000,
     "group": "detection", "label": "WAF events read per sweep",
     "help": "Upper bound on WAF events one sweep reads from the event store for this tenant."},
    {"key": "window_pre_s", "kind": "int", "default": 60, "min": 10, "max": 3600,
     "group": "detection", "label": "Correlation window before T0 (seconds)",
     "help": "Context collected before the first event: what was already happening."},
    {"key": "window_post_s", "kind": "int", "default": 300, "min": 30, "max": 7200,
     "group": "detection", "label": "Correlation window after T0 (seconds)",
     "help": "Effect collected after the first event. Too short reads as 'no impact'."},
    {"key": "absorb_minutes", "kind": "int", "default": 15, "min": 1, "max": 240,
     "group": "detection", "label": "Incident absorption window (minutes)",
     "help": "How long an open incident keeps absorbing events with the same equipment, "
             "source and attack family instead of opening a new one."},
    {"key": "min_severity", "kind": "choice", "default": "low", "group": "detection",
     "choices": ["info", "low", "medium", "high", "critical"],
     "label": "Minimum severity that may open an incident",
     "help": "A floor for escalation, not retention: lower events stay in the event store."},
    # -- baseline -----------------------------------------------------------------
    {"key": "baseline_days", "kind": "int", "default": 21, "min": 3, "max": 396,
     "group": "baseline", "label": "Baseline learning window (days)",
     "help": "How far back the nightly recompute reads from the metrics endpoint."},
    {"key": "baseline_k", "kind": "float", "default": 6.0, "min": 1.0, "max": 50.0,
     "group": "baseline", "label": "Deviation threshold (robust z, k x MAD)",
     "help": "A sample is anomalous when |value - median| / MAD exceeds k."},
    {"key": "baseline_min_samples", "kind": "int", "default": 12, "min": 3, "max": 500,
     "group": "baseline", "label": "Minimum samples before a bucket may fire",
     "help": "Below this a bucket stays 'learning' and never produces a deviation."},
    # -- metrics endpoint ---------------------------------------------------------
    {"key": "metrics_url", "kind": "str", "default": "", "group": "metrics",
     "label": "Metrics endpoint (VictoriaMetrics / Prometheus base URL)",
     "help": "Host, VM, hypervisor and backend series are read from here (query_range). "
             "Empty: those layers are 'unknown', never 0."},
    {"key": "metrics_verify_tls", "kind": "bool", "default": True, "group": "metrics",
     "label": "Verify the metrics endpoint certificate",
     "help": "Private CAs come from the VEYRS trust store."},
    {"key": "metrics_timeout_s", "kind": "float", "default": 10.0, "min": 1.0, "max": 120.0,
     "group": "metrics", "label": "Metrics query timeout (seconds)",
     "help": "A slow endpoint degrades the layer to unknown; it never holds the sweep."},
    # -- vulnerability context ----------------------------------------------------
    {"key": "vuln_enabled", "kind": "bool", "default": True, "group": "vuln",
     "label": "Use VEYRS findings as CVE context",
     "help": "CVE ids the WAF attached are matched against the open findings of the target "
             "assets and the local CVE catalogue (KEV, EPSS, exploits). Never an outbound call."},
    # -- border corroboration (from the events platform) --------------------------
    {"key": "edge_enabled", "kind": "bool", "default": True, "group": "edge",
     "label": "Border corroboration from FortiGate events",
     "help": "Ask the event store whether a FortiGate logged the source in the window. "
             "No FortiGate events in the window: 'not evaluated', never 'clean'."},
    {"key": "edge_scan_dst", "kind": "int", "default": 10, "min": 2, "max": 1000,
     "group": "edge", "label": "Distinct border destinations that count as scanning",
     "help": "Above this the incident gains edge_multi_target."},
    # -- AI -----------------------------------------------------------------------
    {"key": "ai_enabled", "kind": "bool", "default": False, "group": "ai",
     "label": "AI explanation on incidents",
     "help": "A local model (through the VEYRS AI gateway) explains a finished incident. "
             "It cannot change a score, evidence or action. Off: incidents lose prose only."},
    {"key": "ai_min_score", "kind": "int", "default": 40, "min": 0, "max": 100,
     "group": "ai", "label": "Only explain incidents scoring at least",
     "help": "Below the investigate band the evidence table already says everything."},
    # -- response -----------------------------------------------------------------
    {"key": "response_enabled", "kind": "bool", "default": False, "group": "response",
     "label": "Response engine armed (kill switch)",
     "help": "Off: Sentinel may PROPOSE and executes nothing, whatever a policy says. "
             "Expiry and rollback keep running while it is off."},
    {"key": "max_actions_per_hour", "kind": "int", "default": 6, "min": 1, "max": 100,
     "group": "response", "label": "Circuit breaker - max actions per hour",
     "help": "Tenant-wide ceiling across all actions and devices."},
    {"key": "effect_window_minutes", "kind": "int", "default": 5, "min": 1, "max": 120,
     "group": "response", "label": "Wait before judging effectiveness (minutes)",
     "help": "Attack volume from the source after the action is compared with the same span "
             "before it. Applied is not effective."},
    {"key": "device_block_period_s", "kind": "int", "default": 600, "min": 30, "max": 3600,
     "group": "response", "label": "Expected device-side block period (seconds)",
     "help": "The Sentinel IP list on the appliance must carry action=block-period: the "
             "APPLIANCE lifts the block by itself, even when VEYRS is down. Checked by the "
             "capability check."},
    {"key": "hardened_profiles", "kind": "text", "default": "", "group": "response",
     "label": "Hardened web protection profiles (one per line)",
     "help": "The only profiles raise_protection may move a policy onto. Empty: never runs."},
    {"key": "protect_cidrs", "kind": "text",
     "default": ("10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16\n127.0.0.0/8\n100.64.0.0/10\n"
                 "169.254.0.0/16\n::1/128\nfc00::/7\nfe80::/10"),
     "group": "response", "label": "Never-block networks (one CIDR per line)",
     "help": "A source inside any of these can never be the target of a blocking action. A "
             "line that does not parse makes the whole list unknown, and every block is denied."},
    {"key": "capability_max_age_hours", "kind": "int", "default": 24, "min": 1, "max": 720,
     "group": "response", "label": "Capability check is stale after (hours)",
     "help": "An older device verification is 'unknown' for control 13."},
    # -- FortiGate external list --------------------------------------------------
    {"key": "feed_enabled", "kind": "bool", "default": False, "group": "feed",
     "label": "Publish the FortiGate external block list",
     "help": "A read-only, tokenised URL listing the addresses Sentinel currently blocks. "
             "VEYRS never writes a FortiGate: the operator points an external connector at it."},
    {"key": "feed_max_entries", "kind": "int", "default": 500, "min": 1, "max": 10000,
     "group": "feed", "label": "Maximum entries in the list",
     "help": "Newest blocks first; nothing is ever evicted from a device by this cap."},
    {"key": "feed_stale_minutes", "kind": "int", "default": 30, "min": 1, "max": 1440,
     "group": "feed", "label": "A fetched copy is stale after (minutes)",
     "help": "Stamped into the list header next to generated_at."},
]

GROUPS = [
    ("detection", "Detection and correlation"),
    ("baseline", "Behavioural baseline"),
    ("metrics", "Metrics endpoint"),
    ("vuln", "Vulnerability context"),
    ("edge", "Border corroboration"),
    ("ai", "AI explanation"),
    ("response", "Response and safety"),
    ("feed", "FortiGate external list"),
]

BY_KEY = {s["key"]: s for s in SPEC}
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class ConfigError(ValueError):
    pass


def _clamp(v, spec):  # noqa: ANN001, ANN202
    lo, hi = spec.get("min"), spec.get("max")
    if lo is not None and v < lo:
        return lo
    if hi is not None and v > hi:
        return hi
    return v


def coerce(spec: dict, raw: Any) -> Any:
    """Coerce and clamp one value; anything unusable falls back to the default."""
    if raw is None or raw == "":
        return spec["default"] if spec["kind"] not in ("str", "text") or raw is None else ""
    kind = spec["kind"]
    try:
        if kind == "bool":
            if isinstance(raw, bool):
                return raw
            return str(raw).strip().lower() in ("1", "true", "on", "yes")
        if kind == "int":
            return _clamp(int(float(raw)), spec)
        if kind == "float":
            return _clamp(float(raw), spec)
        if kind == "choice":
            return raw if raw in spec["choices"] else spec["default"]
    except (TypeError, ValueError):
        return spec["default"]
    return str(raw)


def _row(session: Session, org_id: uuid.UUID):  # noqa: ANN202
    from .models import SentinelSettings

    set_tenant(session, org_id)
    return session.execute(select(SentinelSettings).where(
        SentinelSettings.organization_id == org_id)).scalar_one_or_none()


def ensure_row(session: Session, org_id: uuid.UUID):  # noqa: ANN201
    from .models import SentinelSettings

    row = _row(session, org_id)
    if row is None:
        row = SentinelSettings(organization_id=org_id, values={})
        session.add(row)
        session.flush()
    return row


def values(session: Session, org_id: uuid.UUID) -> dict:
    """Every setting of the tenant, coerced (stored value else default)."""
    row = _row(session, org_id)
    stored = dict(row.values or {}) if row is not None else {}
    return {s["key"]: coerce(s, stored[s["key"]]) if s["key"] in stored else s["default"]
            for s in SPEC}


def get(session: Session, org_id: uuid.UUID, key: str) -> Any:
    if key not in BY_KEY:
        raise KeyError(f"unknown sentinel setting {key!r}")
    return values(session, org_id)[key]


def validate(patch: dict) -> dict:
    out = {}
    for key, value in (patch or {}).items():
        spec = BY_KEY.get(key)
        if spec is None:
            raise ConfigError(f"unknown setting {key!r}")
        if spec["kind"] in ("int", "float") and value is not None:
            try:
                number = float(value)
            except (TypeError, ValueError):
                raise ConfigError(f"{key} must be a number") from None
            if (spec.get("min") is not None and number < spec["min"]) or \
                    (spec.get("max") is not None and number > spec["max"]):
                raise ConfigError(f"{key} must be between {spec['min']} and {spec['max']}")
        if spec["kind"] == "choice" and value not in spec["choices"]:
            raise ConfigError(f"{key} must be one of {', '.join(spec['choices'])}")
        if key == "metrics_url" and value:
            from ...services import net_guard

            try:
                net_guard.check_url(str(value))
            except net_guard.OutboundBlocked as exc:
                raise ConfigError(f"metrics_url refused by the outbound policy: {exc}") from None
        out[key] = coerce(spec, value)
    return out


def put(session: Session, org_id: uuid.UUID, patch: dict) -> tuple[dict, dict]:
    """Store a validated patch. Returns (before, after) of the changed keys."""
    clean = validate(patch)
    row = ensure_row(session, org_id)
    current = values(session, org_id)
    stored = dict(row.values or {})
    before, after = {}, {}
    for key, value in clean.items():
        if current.get(key) != value:
            before[key], after[key] = current.get(key), value
        if value == BY_KEY[key]["default"]:
            stored.pop(key, None)
        else:
            stored[key] = value
    row.values = stored
    session.flush()
    return before, after


def protected_networks(raw: str) -> tuple[list, list]:
    """(networks, unparseable lines) of the never-block list."""
    nets, bad = [], []
    for line in str(raw or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            nets.append(ipaddress.ip_network(line, strict=False))
        except ValueError:
            bad.append(line)
    return nets, bad


def hardened_profiles(raw: str) -> list[str]:
    return [p.strip() for p in str(raw or "").replace(",", "\n").splitlines() if p.strip()]


def form_groups(vals: dict) -> list[dict]:
    """The Configure render model."""
    out = []
    for gkey, glabel in GROUPS:
        rows = [dict(s, value=vals[s["key"]]) for s in SPEC if s["group"] == gkey]
        if rows:
            out.append({"key": gkey, "label": glabel, "settings": rows})
    return out
