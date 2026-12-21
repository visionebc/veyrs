"""FortiWeb REST transports - the only code in VEYRS that writes to a WAF.

Imported and run by the responder process only. Ported from SATOM
``services/sentinel/transports.py``, whose mechanisms were captured from a live
FortiWeb 7.6.8 by running them, not read from the manual.

The chain the precondition rests on::

    server-policy/policy .web-protection-profile
        -> waf/web-protection-profile.inline-protection .ip-list-policy
            -> waf/ip-list (action=block-period)
                -> waf/ip-list/members?mkey=<list>

**Adding a member to a list no profile references blocks nothing**: the POST
answers 200 and the attacker carries on. So :meth:`BlockIpTransport.preflight`
re-reads the policy, the profile and the list before EVERY apply, and VEYRS
never creates or binds them: the operator arms a policy on the appliance.

**HTTP 200 is a receipt, not an outcome**: every write is followed by a read of
the object it claimed to change; a device that accepts a member and stores
nothing is a FAILURE.

**TTL twice**: the list carries ``action=block-period``, so the APPLIANCE
lifts the block by itself even when VEYRS is dead; the responder also removes
the member when its own TTL comes due.

The list names are VEYRS' own (``veyrs-sentinel-block``), never SATOM's
(``satom-sentinel-block``) or an operator's: a product deleting its own
expired members must never look like another's entries vanishing.
"""
from __future__ import annotations

import base64
import dataclasses
import json
from typing import Any
from urllib.parse import quote

import httpx

from ...services import net_guard, trust_store
from ...services import outbound_proxy

SENTINEL_LIST = "veyrs-sentinel-block"
_CMDB = "/api/v2.0/cmdb"
_IPLIST = _CMDB + "/waf/ip-list"
_WPP = _CMDB + "/waf/web-protection-profile.inline-protection"
_POLICY = _CMDB + "/server-policy/policy"

#: Test seam: a transport used instead of the network.
_transport: httpx.BaseTransport | None = None


def set_transport(transport: httpx.BaseTransport | None) -> None:
    global _transport
    _transport = transport


class DeviceError(RuntimeError):
    pass


@dataclasses.dataclass
class TransportResult:
    ok: bool
    detail: str = ""
    handle: dict = dataclasses.field(default_factory=dict)
    evidence: dict = dataclasses.field(default_factory=dict)


@dataclasses.dataclass
class Resp:
    status: int
    body: Any


class FortiWebClient:
    """Minimal FortiWeb REST client (documented ``Authorization`` header form)."""

    def __init__(self, base_url: str, secret: dict, *, verify: bool = True,
                 timeout: float = 15.0) -> None:
        self.base = (base_url or "").rstrip("/")
        if not self.base:
            raise DeviceError("the device has no management URL")
        if secret.get("authorization"):
            auth = str(secret["authorization"])
        else:
            blob = {"username": secret.get("username", ""), "password": secret.get("password", "")}
            if secret.get("vdom"):
                blob["vdom"] = secret["vdom"]
            auth = base64.b64encode(json.dumps(blob).encode()).decode()
        self._headers = {"Authorization": auth, "Accept": "application/json"}
        self._verify, self._timeout = verify, timeout
        if _transport is None:
            try:
                net_guard.check_url(self.base)
            except net_guard.OutboundBlocked as exc:
                raise DeviceError(f"refused by the outbound policy: {exc}") from None

    def request(self, method: str, path: str, body: dict | None = None) -> Resp:
        try:
            with httpx.Client(timeout=self._timeout, headers=self._headers,
                              **outbound_proxy.client_kwargs(trust_store.httpx_verify(self._verify), _transport,
                                                            guard=True)) as c:
                r = c.request(method, self.base + path, json=body)
        except httpx.HTTPError as exc:
            raise DeviceError(f"{exc.__class__.__name__}") from None
        try:
            data = r.json()
        except ValueError:
            data = None
        return Resp(r.status_code, data)

    def get(self, path: str) -> Resp:
        return self.request("GET", path)

    def post(self, path: str, body: dict) -> Resp:
        return self.request("POST", path, body)

    def put(self, path: str, body: dict) -> Resp:
        return self.request("PUT", path, body)

    def delete(self, path: str) -> Resp:
        return self.request("DELETE", path)


def _results(resp: Resp) -> Any:
    return (resp.body or {}).get("results") if isinstance(resp.body, dict) else None


def _err(resp: Resp) -> str:
    """A refusal in words, or ''. The envelope is inspected too: 200 is not success."""
    res = _results(resp)
    if isinstance(res, dict) and res.get("errcode") not in (None, 0, "0"):
        return f"errcode {res.get('errcode')}: {res.get('message') or ''}".strip()
    if resp.status >= 400:
        return f"HTTP {resp.status}"
    return ""


def _mkey(v: str) -> str:
    return quote(str(v), safe="")


def list_state(client: FortiWebClient, block_period: int) -> tuple[bool, str]:
    """The VEYRS list exists, expires on the device, and its members are listable."""
    lst = _results(client.get(f"{_IPLIST}?mkey={SENTINEL_LIST}"))
    if not isinstance(lst, dict) or not lst.get("name"):
        return False, (f"the IP list '{SENTINEL_LIST}' does not exist on the appliance - create it "
                       f"with action block-period (VEYRS never creates its own enforcement point)")
    if (lst.get("action") or "").lower() != "block-period":
        return False, (f"'{SENTINEL_LIST}' has action '{lst.get('action') or 'none'}', not "
                       "block-period: the appliance would not lift a block by itself")
    try:
        period = int(lst.get("block-period") or 0)
    except (TypeError, ValueError):
        period = 0
    if period <= 0:
        return False, f"'{SENTINEL_LIST}' has no block-period"
    members = _results(client.get(f"{_IPLIST}/members?mkey={SENTINEL_LIST}"))
    if not isinstance(members, list):
        return False, ("the member collection did not answer a list - the operation is not "
                       "supported on this firmware")
    note = "" if period == int(block_period) else f" (configured {block_period} s expected)"
    return True, f"'{SENTINEL_LIST}' expires on the device after {period} s{note}"


class BlockIpTransport:
    key = "block_ip"

    def __init__(self, block_period: int = 600) -> None:
        self.block_period = block_period

    def preflight(self, client: FortiWebClient, params: dict) -> tuple[bool, str]:
        policy = (params.get("policy") or "").strip()
        if not policy:
            return False, "no server policy on the incident - nothing to bind a block to"
        ok, why = list_state(client, self.block_period)
        if not ok:
            return False, why
        pol = _results(client.get(f"{_POLICY}?mkey={_mkey(policy)}"))
        if not isinstance(pol, dict) or not pol.get("name"):
            return False, f"server policy '{policy}' does not exist on this appliance"
        wpp = (pol.get("web-protection-profile") or "").strip()
        if not wpp:
            return False, f"policy '{policy}' has no web protection profile bound"
        prof = _results(client.get(f"{_WPP}?mkey={_mkey(wpp)}"))
        if not isinstance(prof, dict) or not prof.get("name"):
            return False, f"web protection profile '{wpp}' could not be read back"
        bound = (prof.get("ip-list-policy") or "").strip()
        if bound != SENTINEL_LIST:
            return False, (f"profile '{wpp}' does not reference '{SENTINEL_LIST}' (ip-list-policy="
                           f"{bound or 'empty'}). A member of an unreferenced list blocks nothing.")
        return True, f"policy '{policy}' -> profile '{wpp}' -> '{SENTINEL_LIST}'; {why}"

    @staticmethod
    def _members(client: FortiWebClient) -> list:
        res = _results(client.get(f"{_IPLIST}/members?mkey={SENTINEL_LIST}"))
        return res if isinstance(res, list) else []

    def _member_for(self, client: FortiWebClient, ip: str) -> dict:
        return next((r for r in self._members(client) if (r.get("ip") or "").strip() == ip), {})

    def apply(self, client: FortiWebClient, params: dict) -> TransportResult:
        ip = (params.get("ip") or params.get("src_ip") or "").strip()
        if not ip:
            return TransportResult(False, "no source address")
        before = self._member_for(client, ip)
        if before:
            return TransportResult(True, f"{ip} was already listed",
                                   handle={"list": SENTINEL_LIST, "member_id": before.get("id"),
                                           "ip": ip}, evidence={"already_present": True})
        resp = client.post(f"{_IPLIST}/members?mkey={SENTINEL_LIST}",
                           {"data": {"type": "black-ip", "ip": ip}})
        err = _err(resp)
        if err:
            return TransportResult(False, f"appliance refused the member: {err}")
        row = self._member_for(client, ip)
        if not row:
            return TransportResult(False, f"appliance answered HTTP {resp.status} but {ip} is not "
                                          f"in {SENTINEL_LIST} on re-read")
        return TransportResult(True, f"{ip} added to {SENTINEL_LIST}",
                               handle={"list": SENTINEL_LIST, "member_id": row.get("id"), "ip": ip},
                               evidence={"member_id": row.get("id"), "http_status": resp.status})

    def verify_applied(self, client: FortiWebClient, handle: dict) -> tuple[bool, str]:
        ip = (handle or {}).get("ip") or ""
        row = self._member_for(client, ip)
        return bool(row), (f"{ip} present in {SENTINEL_LIST}" if row
                           else f"{ip} is NOT in {SENTINEL_LIST}")

    def rollback(self, client: FortiWebClient, handle: dict) -> TransportResult:
        ip = (handle or {}).get("ip") or ""
        row = self._member_for(client, ip)
        if not row:
            return TransportResult(True, f"{ip} is already absent (the appliance's block-period "
                                         "may have lifted it) - nothing to undo")
        resp = client.delete(f"{_IPLIST}/members?mkey={SENTINEL_LIST}&sub_mkey={_mkey(row.get('id'))}")
        err = _err(resp)
        if err:
            return TransportResult(False, f"delete refused: {err}")
        still, _ = self.verify_applied(client, handle)
        if still:
            return TransportResult(False, f"{ip} is STILL listed after delete")
        return TransportResult(True, f"{ip} removed from {SENTINEL_LIST}")


class RaiseProtectionTransport:
    """Move a policy onto an approved hardened profile; undo restores the read value."""

    key = "raise_protection"

    def __init__(self, approved: list[str]) -> None:
        self.approved = list(approved)

    def _target(self, params: dict) -> str:
        return (params.get("profile") or "").strip() or (self.approved[0] if self.approved else "")

    @staticmethod
    def _current(client: FortiWebClient, policy: str) -> str:
        pol = _results(client.get(f"{_POLICY}?mkey={_mkey(policy)}"))
        return (pol.get("web-protection-profile") or "").strip() if isinstance(pol, dict) else ""

    def preflight(self, client: FortiWebClient, params: dict) -> tuple[bool, str]:
        policy = (params.get("policy") or "").strip()
        if not policy:
            return False, "no server policy on the incident - nothing to raise"
        if not self.approved:
            return False, "no hardened profile has been approved (Settings -> Sentinel)"
        target = self._target(params)
        if target not in self.approved:
            return False, f"'{target}' is not an approved hardened profile"
        pol = _results(client.get(f"{_POLICY}?mkey={_mkey(policy)}"))
        if not isinstance(pol, dict) or not pol.get("name"):
            return False, f"server policy '{policy}' does not exist on this appliance"
        current = (pol.get("web-protection-profile") or "").strip()
        if not current:
            return False, f"policy '{policy}' has no profile bound - nothing to restore afterwards"
        if current == target:
            return False, f"policy '{policy}' is already on '{target}'"
        prof = _results(client.get(f"{_WPP}?mkey={_mkey(target)}"))
        if not isinstance(prof, dict) or not prof.get("name"):
            return False, f"approved profile '{target}' does not exist on this appliance"
        return True, f"policy '{policy}': '{current}' -> '{target}' (approved)"

    def apply(self, client: FortiWebClient, params: dict) -> TransportResult:
        policy = (params.get("policy") or "").strip()
        target = self._target(params)
        previous = self._current(client, policy)
        if not previous:
            return TransportResult(False, "the current profile could not be read - the undo "
                                          "would have nothing to restore")
        resp = client.put(f"{_POLICY}?mkey={_mkey(policy)}",
                          {"data": {"web-protection-profile": target}})
        err = _err(resp)
        if err:
            return TransportResult(False, f"appliance refused the change: {err}")
        now = self._current(client, policy)
        if now != target:
            return TransportResult(False, f"appliance answered HTTP {resp.status} but policy "
                                          f"'{policy}' reads back '{now}'")
        return TransportResult(True, f"policy '{policy}' moved '{previous}' -> '{target}'",
                               handle={"policy": policy, "profile": target, "previous": previous})

    def verify_applied(self, client: FortiWebClient, handle: dict) -> tuple[bool, str]:
        policy, target = (handle or {}).get("policy") or "", (handle or {}).get("profile") or ""
        now = self._current(client, policy)
        return bool(target) and now == target, f"policy '{policy}' is on '{now or '?'}'"

    def rollback(self, client: FortiWebClient, handle: dict) -> TransportResult:
        policy, previous = (handle or {}).get("policy") or "", (handle or {}).get("previous") or ""
        if not policy or not previous:
            return TransportResult(False, "the handle carries no previous profile - refusing to "
                                          "write an empty binding; restore it by hand")
        if self._current(client, policy) == previous:
            return TransportResult(True, f"policy '{policy}' is already back on '{previous}'")
        resp = client.put(f"{_POLICY}?mkey={_mkey(policy)}",
                          {"data": {"web-protection-profile": previous}})
        err = _err(resp)
        if err:
            return TransportResult(False, f"restore refused: {err}")
        if self._current(client, policy) != previous:
            return TransportResult(False, f"restore accepted but policy '{policy}' did not change")
        return TransportResult(True, f"policy '{policy}' restored to '{previous}'")


def transport_for(action_type: str, cfg: dict):  # noqa: ANN201
    """Only transports that have been RUN against a device exist. block_country and
    tune_signature have none: one is recommendation-only, the other a hand-off."""
    from .config import hardened_profiles

    if action_type == "block_ip":
        return BlockIpTransport(int(cfg.get("device_block_period_s") or 600))
    if action_type == "raise_protection":
        return RaiseProtectionTransport(hardened_profiles(cfg.get("hardened_profiles", "")))
    return None


def capability_check(client: FortiWebClient, policies: list[str], cfg: dict) -> dict:
    """Read-only verification of every mechanism on every configured policy."""
    out: dict = {"list": {}, "policies": {}}
    ok, why = list_state(client, int(cfg.get("device_block_period_s") or 600))
    out["list"] = {"name": SENTINEL_LIST, "ok": ok, "reason": why}
    for pol in policies or []:
        entry = {}
        for action_type in ("block_ip", "raise_protection"):
            t = transport_for(action_type, cfg)
            try:
                good, reason = t.preflight(client, {"policy": pol, "ip": "198.51.100.1"})
            except DeviceError as exc:
                good, reason = False, str(exc)
            entry[action_type] = {"ok": good, "reason": reason}
        out["policies"][pol] = entry
    return out
