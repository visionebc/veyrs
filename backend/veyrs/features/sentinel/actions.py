"""The closed action catalog and the 13 controls that gate it (SATOM port).

This module DECIDES; it never executes. Nothing here opens a connection to a
device (asserted by a test). Execution lives in ``responder.py``, a separate
process run as a separate system user.

The 13 controls
---------------
:data:`CONTROLS` is the order :func:`evaluate` applies, unchanged from SATOM
(``actions.GATE_ORDER`` before its 2026-11-26 ``product`` gate; product
coverage is now one of the inputs of control 13). They run TWICE: when a
proposal is recorded, and again in the responder immediately before the
device write, under that moment's state. Each returns ``pass``, ``fail`` or
``unknown``; anything but ``pass`` denies. All 13 are always evaluated and
recorded, so the audit trail shows every verdict, and the reason given is the
first control that did not pass.

Inputs of control 13 (``mechanism_verified``) in VEYRS: the mechanism was
captured on a live appliance AND the incident's product is one it was
captured on AND the device is managed and has a credential reference AND the
device's own configuration was verified (capability check, or the live
pre-flight at execution) AND - when a SATOM peer is configured - the peer
reports that ITS responder is not active.
"""
from __future__ import annotations

import dataclasses
import datetime as dt
import ipaddress
import uuid
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import config as cfgmod
from .models import SentinelAction, SentinelDevice, SentinelIncident, SentinelPolicy

UTC = dt.timezone.utc
PASS, FAIL, UNKNOWN = "pass", "fail", "unknown"


@dataclasses.dataclass(frozen=True)
class ActionSpec:
    key: str
    label: str
    summary: str
    mechanism: str
    reversible: bool
    requires_ttl: bool
    max_level: int
    blast: str
    verified: bool = False
    provenance: str = ""
    handoff: bool = False
    products: tuple = ("fortiweb",)
    target_kind: str = "ip"


PROVENANCE_IP = ("SATOM capture on FortiWeb 7.6.8 (2026-08-20): POST waf/ip-list/members "
                 "{type: black-ip, ip}, re-read present, DELETE &sub_mkey, re-read absent")
PROVENANCE_WPP = ("SATOM capture on FortiWeb 7.6.8 (2026-08-20): PUT server-policy/policy "
                  "{web-protection-profile}, re-read matched, original PUT back, re-read matched")

CATALOG: dict[str, ActionSpec] = {
    "block_ip": ActionSpec(
        "block_ip", "Block source IP",
        "Add the source to the VEYRS Sentinel IP list referenced by the policy's profile.",
        mechanism="POST cmdb/waf/ip-list/members?mkey=veyrs-sentinel-block {type: black-ip, "
                  "ip}; the list carries action=block-period so THE APPLIANCE lifts the block "
                  "by itself. Precondition re-read from the device before every apply: the "
                  "policy's web protection profile references the list. VEYRS never binds its "
                  "own enforcement point.",
        reversible=True, requires_ttl=True, max_level=SentinelPolicy.LEVEL_AUTONOMOUS,
        blast="one source address on one policy", verified=True, provenance=PROVENANCE_IP),
    "raise_protection": ActionSpec(
        "raise_protection", "Raise protection profile",
        "Move the policy to an approved hardened web protection profile.",
        mechanism="PUT cmdb/server-policy/policy?mkey=<policy> {web-protection-profile: "
                  "<approved>}; the previous value is read off the device first and restored "
                  "on expiry. An empty binding is never written.",
        reversible=True, requires_ttl=True, max_level=SentinelPolicy.LEVEL_SEMI_AUTO,
        blast="EVERY client of the affected policy", verified=True, provenance=PROVENANCE_WPP,
        target_kind="policy"),
    "block_country": ActionSpec(
        "block_country", "Block source country",
        "Recommend a geo block for the source's country. Never executed by VEYRS.",
        mechanism="Recommendation only: no transport exists in VEYRS for it, and the catalog "
                  "caps it at recommend. A person decides and applies it on the appliance.",
        reversible=True, requires_ttl=True, max_level=SentinelPolicy.LEVEL_RECOMMEND,
        blast="EVERY client in an entire country", verified=False,
        provenance="no VEYRS transport, by design", target_kind="country"),
    "tune_signature": ActionSpec(
        "tune_signature", "Propose a signature exception",
        "Draft an exception proposal for a person; writes nothing.",
        mechanism="Hand-off: the proposal carries the signature, policy and URL as the device "
                  "reported them. Nothing is written to any appliance; a person reviews it.",
        reversible=True, requires_ttl=False, max_level=SentinelPolicy.LEVEL_RECOMMEND,
        blast="one signature on one profile", verified=True, handoff=True,
        provenance="no device write", target_kind="signature"),
}

#: The 13 controls, in order: (key, label, why).
CONTROLS: tuple = (
    ("catalog", "Known action",
     "An action outside the catalog has no blast radius, no ceiling and no undo."),
    ("kill_switch", "Response armed",
     "One switch disables every execution; checked early so disarming is felt immediately."),
    ("protected_network", "Not our own network",
     "Before trust: our own address space stays unblockable even with an empty trust list. "
     "An unparseable address, or an unparseable never-block list, cannot be proved safe."),
    ("trusted_source", "Source not trusted",
     "An authorised scanner produces a log byte-for-byte identical to an intruder's."),
    ("maintenance_window", "Not inside a window",
     "Work we scheduled must not be answered by a firewall rule."),
    ("policy_exists", "A policy covers this action",
     "No row means nobody decided anything about this action here."),
    ("policy_enabled", "That policy is enabled",
     "Disabling a policy has to stop the thing, not merely hide it."),
    ("executable_mechanism", "Not a hand-off",
     "Hand-offs are drafted here and applied by a person; refusing here names where."),
    ("level", "Autonomy reaches semi-automatic",
     "Below it the action is a proposal for a person - a valid outcome, not a failure."),
    ("confidence", "Score meets this action's floor",
     "The floor belongs to the action: a country block does not borrow an address block's."),
    ("ttl", "It expires on its own",
     "The primary rollback is expiry; an undo that must succeed later is not a rollback."),
    ("circuit_breaker", "Hourly budget remains",
     "A correlation bug during a flood must exhaust a budget rather than a firewall."),
    ("mechanism_verified", "Mechanism verified on this device",
     "Captured on a live appliance of this product, the device's configuration verified, and "
     "no other responder (SATOM peer) active on it."),
)
CONTROL_KEYS = tuple(c[0] for c in CONTROLS)

BAND_RECOMMENDATION = {"observe": "observe", "investigate": "investigate",
                       "recommend": "investigate", "semi_auto": "block_ip"}


def ensure_policies(session: Session, org_id: uuid.UUID) -> int:
    """A disabled, observe-only row per catalog entry (the safe end of every knob)."""
    have = {p for (p,) in session.execute(select(SentinelPolicy.action_type).where(
        SentinelPolicy.organization_id == org_id)).all()}
    created = 0
    for key in CATALOG:
        if key in have:
            continue
        session.add(SentinelPolicy(organization_id=org_id, action_type=key, level=0,
                                   min_confidence=85, ttl_minutes=30, max_ttl_minutes=240,
                                   max_per_hour=3, enabled=False, note="default"))
        created += 1
    if created:
        session.flush()
    return created


def policy(session: Session, org_id: uuid.UUID, action_type: str) -> SentinelPolicy | None:
    return session.execute(select(SentinelPolicy).where(
        SentinelPolicy.organization_id == org_id,
        SentinelPolicy.action_type == action_type)).scalar_one_or_none()


def recent_action_count(session: Session, org_id: uuid.UUID, *, minutes: int = 60,
                        action_type: str | None = None,
                        exclude: uuid.UUID | None = None) -> int:
    since = dt.datetime.now(UTC) - dt.timedelta(minutes=minutes)
    q = select(func.count()).select_from(SentinelAction).where(
        SentinelAction.organization_id == org_id,
        func.coalesce(SentinelAction.applied_at, SentinelAction.approved_at,
                      SentinelAction.created_at) >= since,
        SentinelAction.status.in_([SentinelAction.STATUS_APPLIED, SentinelAction.STATUS_QUEUED,
                                   SentinelAction.STATUS_EXPIRED, SentinelAction.STATUS_ROLLED_BACK]))
    if action_type:
        q = q.where(SentinelAction.action_type == action_type)
    if exclude is not None:
        q = q.where(SentinelAction.id != exclude)
    return int(session.execute(q).scalar_one())


def target_ip_verdict(value: str, protect_raw: str) -> tuple[str, str]:
    """Control 3 for an address: public unicast host, outside the never-block list."""
    nets, bad = cfgmod.protected_networks(protect_raw)
    if bad:
        return UNKNOWN, ("the never-block list has line(s) that do not parse ("
                         + ", ".join(bad[:3]) + "): an unreadable protection list is not an "
                         "empty one")
    try:
        ip = ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        return FAIL, f"'{value}' is not an address - cannot prove it is safe to block"
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or \
            ip.is_unspecified:
        return FAIL, f"{ip} is not a unicast host address"
    if any(ip.version == n.version and ip in n for n in nets):
        return FAIL, f"{ip} is inside a protected network"
    return PASS, f"{ip} is outside every protected network"


def _device(session: Session, org_id: uuid.UUID, device_id: Any) -> SentinelDevice | None:
    if not device_id:
        return None
    try:
        did = device_id if isinstance(device_id, uuid.UUID) else uuid.UUID(str(device_id))
    except ValueError:
        return None
    row = session.get(SentinelDevice, did)
    return row if row is not None and row.organization_id == org_id else None


def device_for(session: Session, org_id: uuid.UUID, incident: SentinelIncident | None,
               params: dict | None = None) -> SentinelDevice | None:
    """The managed device of an incident (by id, else by the equipment's event name)."""
    d = _device(session, org_id, (incident.device_id if incident else None)
                or (params or {}).get("device_id"))
    if d is None and incident is not None and incident.equipment:
        d = session.execute(select(SentinelDevice).where(
            SentinelDevice.organization_id == org_id,
            SentinelDevice.observer_name == incident.equipment)).scalars().first()
    return d


def capability_verdict(device: SentinelDevice, action_type: str, policy_name: str,
                       max_age_hours: int) -> tuple[str, str]:
    """The stored capability check of one mechanism on one policy of one device."""
    if device.capability_checked_at is None:
        return UNKNOWN, (f"device '{device.name}' has never been verified (run the capability "
                         "check from Settings -> Sentinel)")
    age = dt.datetime.now(UTC) - device.capability_checked_at
    if age > dt.timedelta(hours=max_age_hours):
        return UNKNOWN, (f"the capability check of '{device.name}' is {int(age.total_seconds() // 3600)} "
                         f"h old (limit {max_age_hours} h)")
    pol = ((device.capability or {}).get("policies") or {}).get(policy_name or "")
    if not pol:
        return UNKNOWN, f"policy '{policy_name}' was not part of the capability check"
    mech = pol.get(action_type)
    if not mech:
        return UNKNOWN, f"'{action_type}' was not checked on policy '{policy_name}'"
    return (PASS if mech.get("ok") else FAIL), mech.get("reason") or ""


def evaluate(session: Session, org_id: uuid.UUID, *, action_type: str,
             incident: SentinelIncident | None, target: str, params: dict | None = None,
             phase: str = "proposal", device_check: dict | None = None,
             exclude_action_id: uuid.UUID | None = None, cfg: dict | None = None,
             now: dt.datetime | None = None) -> dict:
    """May this action be executed now? Every one of the 13 controls, recorded.

    ``device_check`` (execution only) is the responder's live pre-flight:
    ``{"ok": bool, "reason": str}``; it replaces the stored capability check
    as the device input of control 13.
    """
    now = now or dt.datetime.now(UTC)
    params = dict(params or {})
    checks: list = []

    def put(key: str, status: str, detail: str) -> None:
        label = next(c[1] for c in CONTROLS if c[0] == key)
        checks.append({"control": key, "label": label, "status": status, "detail": detail,
                       "phase": phase})

    try:
        cfg = cfg if cfg is not None else cfgmod.values(session, org_id)
        cfg_ok = True
    except Exception:  # noqa: BLE001 - unreadable settings: every control depending on them is unknown
        cfg, cfg_ok = {}, False
    spec = CATALOG.get(action_type)
    # 1 catalog
    put("catalog", PASS if spec else FAIL,
        spec.label if spec else f"'{action_type}' is not in the action catalog")
    # 2 kill switch
    if not cfg_ok:
        put("kill_switch", UNKNOWN, "settings could not be read")
    else:
        armed = bool(cfg.get("response_enabled"))
        put("kill_switch", PASS if armed else FAIL,
            "response engine armed" if armed else
            "the response engine is disarmed: Sentinel may propose and executes nothing")
    # 3 protected network
    src = (incident.src_ip if incident is not None else "") or (
        target if spec and spec.target_kind == "ip" else "")
    if not cfg_ok:
        put("protected_network", UNKNOWN, "settings could not be read")
    elif spec is not None and spec.target_kind == "ip":
        st, why = target_ip_verdict(target, cfg.get("protect_cidrs", ""))
        if st == PASS and incident is not None and incident.src_ip and incident.src_ip != target:
            st, why = target_ip_verdict(incident.src_ip, cfg.get("protect_cidrs", ""))
        put("protected_network", st, why)
    elif src:
        put("protected_network", *target_ip_verdict(src, cfg.get("protect_cidrs", "")))
    else:
        put("protected_network", UNKNOWN, "no source address to check")
    # 4 trusted source
    if not src:
        put("trusted_source", UNKNOWN, "no source address to check")
    else:
        try:
            from ..events import service as ev_service

            trusted = bool(incident.src_trusted if incident is not None else False) or \
                ev_service.is_trusted(session, org_id, src)
            put("trusted_source", FAIL if trusted else PASS,
                f"{src} is inside a trusted network" if trusted else f"{src} is not trusted")
        except Exception:  # noqa: BLE001
            put("trusted_source", UNKNOWN, "the trusted networks could not be read")
    # 5 maintenance window
    try:
        from ..events import maintenance

        device = device_for(session, org_id, incident, params)
        windows = maintenance.windows(session, org_id)
        scopes = []
        if device is not None and device.asset_id:
            scopes.append({"asset_id": device.asset_id})
        if incident is not None:
            scopes.append({"host": incident.equipment})
            for a in incident.related_assets or []:
                scopes.append({"asset_id": a.get("id")})
        if not scopes:
            scopes.append({})
        hit = any(maintenance.in_maintenance(session, org_id, at=now, cached=windows, **s)
                  for s in scopes)
        put("maintenance_window", FAIL if hit else PASS,
            "a maintenance window is active on the equipment or a target" if hit
            else "no active maintenance window")
    except Exception:  # noqa: BLE001
        put("maintenance_window", UNKNOWN, "the maintenance windows could not be read")
    # 6 / 7 policy
    pol = policy(session, org_id, action_type) if spec else None
    put("policy_exists", PASS if pol else FAIL,
        f"policy level {pol.level}" if pol else "no policy row for this action")
    if pol is None:
        put("policy_enabled", UNKNOWN, "no policy to read")
    else:
        put("policy_enabled", PASS if pol.enabled else FAIL,
            "policy enabled" if pol.enabled else "policy is disabled")
    # 8 executable mechanism
    if spec is None:
        put("executable_mechanism", UNKNOWN, "unknown action")
    else:
        put("executable_mechanism", FAIL if spec.handoff else PASS,
            "a hand-off: drafted here, a person reviews and applies it" if spec.handoff
            else "the mechanism is a device write")
    # 9 level
    level = min(int(pol.level or 0), spec.max_level) if (pol and spec) else 0
    if pol is None or spec is None:
        put("level", UNKNOWN, "no policy to read")
    else:
        ok = level >= SentinelPolicy.LEVEL_SEMI_AUTO
        put("level", PASS if ok else FAIL,
            f"effective level {level}" if ok else
            f"effective level {level} (catalog ceiling {spec.max_level}) - proposal only")
    # 10 confidence
    if pol is None:
        put("confidence", UNKNOWN, "no policy to read")
    elif incident is None:
        put("confidence", UNKNOWN, "no correlated incident - there is no measured score")
    else:
        score = int(incident.score or 0)
        ok = score >= int(pol.min_confidence or 0)
        put("confidence", PASS if ok else FAIL,
            f"score {score} meets the floor of {pol.min_confidence}" if ok else
            f"score {score} is below this action's floor of {pol.min_confidence}")
    # 11 ttl
    if pol is None or spec is None:
        put("ttl", UNKNOWN, "no policy to read")
    else:
        ttl_ok = (not spec.requires_ttl) or (0 < int(pol.ttl_minutes or 0)
                                             <= int(pol.max_ttl_minutes or 0))
        put("ttl", PASS if ttl_ok else FAIL,
            f"expires after {pol.ttl_minutes} min" if ttl_ok and spec.requires_ttl else
            ("no expiry needed: nothing is written" if ttl_ok else
             "this action must expire on its own and has no valid TTL"))
    # 12 circuit breaker
    if not cfg_ok or pol is None:
        put("circuit_breaker", UNKNOWN, "budget could not be read")
    else:
        used = recent_action_count(session, org_id, exclude=exclude_action_id)
        ceiling = int(cfg.get("max_actions_per_hour") or 0)
        mine = recent_action_count(session, org_id, action_type=action_type,
                                   exclude=exclude_action_id)
        ok = used < ceiling and mine < int(pol.max_per_hour or 0)
        put("circuit_breaker", PASS if ok else FAIL,
            f"{used}/{ceiling} actions this hour, {mine}/{pol.max_per_hour} of this type")
    # 13 mechanism verified
    put("mechanism_verified", *_mechanism(session, org_id, spec, incident, params, phase,
                                          device_check, cfg))

    denied = [c["control"] for c in checks if c["status"] != PASS]
    first = next((c for c in checks if c["status"] != PASS), None)
    ttl = int(pol.ttl_minutes or 0) if (pol and spec and spec.requires_ttl) else 0
    return {"allowed": not denied, "level": level, "checks": checks, "denied_controls": denied,
            "reason": "all 13 controls passed" if first is None
            else f"{first['control']}: {first['detail']}",
            "ttl_minutes": ttl,
            "policy": ({"level": pol.level, "enabled": pol.enabled,
                        "min_confidence": pol.min_confidence, "ttl_minutes": pol.ttl_minutes,
                        "max_ttl_minutes": pol.max_ttl_minutes,
                        "max_per_hour": pol.max_per_hour} if pol else {})}


def _mechanism(session: Session, org_id: uuid.UUID, spec: ActionSpec | None,
               incident: SentinelIncident | None, params: dict, phase: str,
               device_check: dict | None, cfg: dict) -> tuple[str, str]:
    if spec is None:
        return UNKNOWN, "unknown action"
    if not spec.verified:
        return FAIL, ("the mechanism has not been verified against a live appliance of this "
                      "product - it is a specification, not a transport")
    if spec.handoff:
        return PASS, spec.provenance
    product = (incident.product if incident is not None else "") or params.get("product") or ""
    device = device_for(session, org_id, incident, params)
    if device is None:
        return UNKNOWN, "no managed Sentinel device for this equipment"
    product = product or device.product
    if product not in spec.products:
        return FAIL, (f"the mechanism was captured on {', '.join(spec.products)} only; this "
                      f"incident came from {product or 'an unknown product'}")
    if not device.enabled:
        return FAIL, f"device '{device.name}' is disabled in Sentinel"
    if not device.base_url or not device.credential_ref:
        return UNKNOWN, f"device '{device.name}' has no management URL or credential reference"
    from . import peer

    peer_status, peer_detail = peer.clearance(session, org_id)
    if peer_status != PASS:
        return peer_status, peer_detail
    pol_name = (incident.policy if incident is not None else None) or params.get("policy") or ""
    if phase == "execution":
        if device_check is None:
            return UNKNOWN, "the device was not verified before execution"
        return (PASS if device_check.get("ok") else FAIL), str(device_check.get("reason") or "")
    status, why = capability_verdict(device, spec.key, pol_name,
                                     int(cfg.get("capability_max_age_hours") or 24))
    return status, why


def recommend(incident: SentinelIncident) -> str:
    """What the DETERMINISTIC engine proposes (never the model)."""
    if incident.src_trusted:
        return "investigate"
    if incident.waf_blocked and not incident.passed_count:
        return "observe"
    choice = BAND_RECOMMENDATION.get(incident.band, "observe")
    spec = CATALOG.get(choice)
    if spec is not None and incident.product and spec.products and \
            incident.product not in spec.products:
        return "investigate"
    return choice


def existing_live(session: Session, org_id: uuid.UUID, *, action_type: str, target: str,
                  incident_id: uuid.UUID | None) -> SentinelAction | None:
    q = select(SentinelAction).where(
        SentinelAction.organization_id == org_id, SentinelAction.action_type == action_type,
        SentinelAction.target == target, SentinelAction.status.in_(SentinelAction.LIVE))
    if incident_id is not None:
        q = q.where(SentinelAction.incident_id == incident_id)
    return session.execute(q.order_by(SentinelAction.created_at.desc())).scalars().first()


def target_for(incident: SentinelIncident, action_type: str) -> str:
    if action_type == "block_ip":
        return incident.src_ip
    if action_type == "block_country":
        return incident.src_country or ""
    if action_type == "raise_protection":
        return incident.policy or ""
    if action_type == "tune_signature":
        sig = ((incident.context or {}).get("signature_id")) or ""
        return f"{incident.policy or ''}:{sig}"
    return ""


def catalog_rows() -> list:
    return [{"key": s.key, "label": s.label, "summary": s.summary, "mechanism": s.mechanism,
             "reversible": s.reversible, "requires_ttl": s.requires_ttl,
             "max_level": s.max_level, "blast": s.blast, "verified": s.verified,
             "handoff": s.handoff, "products": list(s.products), "provenance": s.provenance}
            for s in CATALOG.values()]


def control_rows() -> list:
    return [{"n": i + 1, "key": k, "label": label, "why": why}
            for i, (k, label, why) in enumerate(CONTROLS)]
