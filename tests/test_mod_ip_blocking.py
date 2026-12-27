"""IP blocking: who may block what, and that a block counts only once read back."""
from __future__ import annotations

import base64
import datetime as dt
import ipaddress
import json
import re
import shutil
import subprocess
import uuid
from pathlib import Path

import httpx
import pytest
from sqlalchemy import inspect, select, text

from _module_helpers import restore_module_state
from extended_support import API, audit_actions, enable, user_headers
from veyrs.cli import sync_columns
from veyrs.db import SessionLocal, engine, set_tenant
from veyrs.features.ip_blocking import places, service
from veyrs.features.ip_blocking.models import IpBlock, IpBlockPoint
from veyrs.security.permissions import BUILTIN_ROLES, expand

URL = f"{API}/ip-blocking"
GROUP = places.GROUP
SOURCES, DESTINATIONS = (places.ALIASES[d][0] for d in ("source", "destination"))
TOKEN = {"opnsense": "key-1:tok-secret-1"}
IP, IP2 = "1.2.3.4", "1.2.3.5"
ACCOUNT = "0123456789abcdef" * 2
WHO = {"name": "Campaign", "requested_by": "The SOC"}
IP6 = str(ipaddress.IPv6Address((0x20014860 << 96) + 1))    # public; built here, the release guard refuses the literal


class Devices:
    """A FortiGate, an OPNsense, a Cloudflare zone and public DNS, as far as VEYRS uses them."""

    def __init__(self) -> None:
        self.banned: dict[str, dict] = {}
        self.objects: dict[str, dict] = {"address": {}, "address6": {}}
        self.groups: dict[str, list[str]] = {}
        self.policies: list[dict] = []
        self.rules: list[dict] | None = None
        self.aliases: dict[str, list[str]] = {}
        self.pf: list[str] = []
        self.dns = {"blog.example.com": "1.1.1.1", "vpn.example.com": IP}     # 1.1.1.1: goes through Cloudflare
        self.dns_down = False
        self.writes: list[tuple[str, str]] = []
        self.down = self.deaf = False       # deaf: says 200 and does nothing
        self.policies_cf: list[dict] | None = None      # the firewall policies of the account
        self.hits: dict[str, int] | None = None         # None: the token may not read analytics

    def deny(self) -> None:
        self.groups = {"addrgrp": ["none"], "addrgrp6": ["none"]}
        self.policies = [{"policyid": 9, "status": "enable", "action": "deny",
                          "dstaddr": [{"name": GROUP}], "dstaddr6": [{"name": GROUP}]}]

    def block_rules(self) -> None:
        self.aliases = {SOURCES: [], DESTINATIONS: ["1.2.3.64/26"]}
        self.pf = ["@1 pass in quick on lo0 all", *(
            f'@{i} block drop in log quick inet from {a} to {b} label "x"' for i, (a, b) in enumerate(
                [(f"<{SOURCES}:0>", "any"), ("any", f"<{DESTINATIONS}:1>")], 2))]

    def __call__(self, r: httpx.Request) -> httpx.Response:
        if self.down:
            raise httpx.ConnectError("down")
        if r.url.host == "cloudflare-dns.com":
            assert "authorization" not in r.headers and r.headers["accept"] == "application/dns-json"
            if self.dns_down:
                raise httpx.ConnectError("down")
            ip = self.dns.get(r.url.params["name"])
            return httpx.Response(200, json={"Status": 0, "Answer": [{"type": 1, "data": ip}]} if ip else {"Status": 3})
        if r.url.path.startswith("/api/v2/") or r.url.host == "api.cloudflare.com":
            assert r.headers["authorization"] == "Bearer tok-secret-1"
        else:
            assert r.headers["authorization"] == "Basic " + base64.b64encode(TOKEN["opnsense"].encode()).decode()
        body = json.loads(r.content) if r.content else {}
        if r.url.path.endswith("/graphql"):
            return self.graphql(body)
        if r.method != "GET":
            self.writes.append((r.method, r.url.path))
            if self.deaf:
                return httpx.Response(200, json={"status": "success", "success": True})
        if r.url.path.startswith("/api/v2/"):
            return self.fortigate(r, body)
        return (self.cloudflare if r.url.host == "api.cloudflare.com" else self.opnsense)(r, body)

    def opnsense(self, r: httpx.Request, body: dict) -> httpx.Response:
        path = r.url.path.removeprefix("/api/")
        if path == "diagnostics/firewall/pf_statistics/rules":
            return httpx.Response(200, json={"rules": {"filter rules": {x: {} for x in self.pf}, "nat rules": []}})
        if path == "firewall/alias_util/aliases":
            return httpx.Response(200, json=["bogons", *self.aliases])
        what, alias = path.removeprefix("firewall/alias_util/").split("/")
        if what == "list":
            return httpx.Response(200, json={"rows": [{"ip": x} for x in self.aliases[alias]]})
        assert r.method == "POST"
        if what == "add":
            self.aliases[alias].append(body["address"])
        elif body["address"] in self.aliases[alias]:
            self.aliases[alias].remove(body["address"])
        return httpx.Response(200, json={"status": "done"})

    def fortigate(self, r: httpx.Request, body: dict) -> httpx.Response:
        path = r.url.path.removeprefix("/api/v2/")

        def ok(results=None):  # noqa: ANN001, ANN202
            return httpx.Response(200, json={"status": "success", "results": results})

        if path == "monitor/user/banned":
            return ok([{"ip_address": ip, **row} for ip, row in self.banned.items()])
        if path == "monitor/user/banned/add_users":
            for ip in body["ip_addresses"]:
                self.banned[ip] = {"source": "Administrative",
                                   "expires": body["expiry"] and int(service.now().timestamp()) + body["expiry"]}
            return ok()
        if path == "monitor/user/banned/clear_users":
            for ip in body["ip_addresses"]:
                self.banned.pop(ip, None)
            return ok()
        if path == "cmdb/firewall/policy":
            return ok(self.policies)
        table, *name = path.split("/")[2:]
        if table.startswith("addrgrp"):
            if table not in self.groups:
                return httpx.Response(404, json={"status": "error"})
            if r.method == "PUT":
                assert body["member"], "FortiOS refuses an empty group"
                self.groups[table] = [m["name"] for m in body["member"]]
            return ok([{"name": GROUP, "member": [{"name": m} for m in self.groups[table]]}])
        if r.method == "POST":
            self.objects[table][body["name"]] = body
            return ok()
        if name[0] not in self.objects[table]:
            return httpx.Response(404, json={"status": "error"})
        if r.method == "DELETE":
            del self.objects[table][name[0]]
        return ok([])

    def cloudflare(self, r: httpx.Request, body: dict) -> httpx.Response:
        path = r.url.path.removeprefix("/client/v4")

        def ok(result):  # noqa: ANN001, ANN202
            return httpx.Response(200, json={"success": True, "errors": [], "result": result})

        if path == "/ips":
            return ok({"ipv4_cidrs": ["1.1.1.1/32"], "ipv6_cidrs": []})
        if path.startswith(f"/accounts/{ACCOUNT}/rulesets"):
            return self.account(r, path.removeprefix(f"/accounts/{ACCOUNT}/rulesets"), body, ok)
        if path == "/zones":
            return ok([{"id": "z1"}] if r.url.params["name"] == "example.com" else [])
        if path.endswith("/entrypoint"):
            if r.method == "PUT":
                self.rules = [{**x, "id": "r1"} for x in body["rules"]]
            if self.rules is None:
                return httpx.Response(404, json={"success": False, "errors": [{"message": "none"}]})
        elif r.method == "POST" and "(" in body["expression"][-1:]:
            return httpx.Response(400, json={"success": False, "errors": [{"message": "could not parse the expression"}]})
        elif r.method == "POST" and "position" not in body:         # last
            self.rules.append({**body, "id": f"w{len(self.rules)}"})
        elif r.method == "POST":
            self.rules.insert(0, {**body, "id": "r1"})
        else:
            at = next(i for i, x in enumerate(self.rules) if x["id"] == path.rsplit("/", 1)[1])
            if r.method == "DELETE":
                del self.rules[at]
            else:
                self.rules[at].update(body)
        return ok({"id": "rs1", "rules": self.rules})

    def account(self, r: httpx.Request, path: str, body: dict, ok) -> httpx.Response:  # noqa: ANN001
        if path == "/phases/magic_transit/entrypoint":
            if self.policies_cf is None:
                return httpx.Response(404, json={"success": False, "errors": [{"message": "could not find entrypoint"}]})
        elif path == "":
            assert (r.method, body["kind"], body["phase"], self.policies_cf) == ("POST", "root", "magic_transit", None)
            self.policies_cf = [{**x, "id": x["ref"][-6:]} for x in body["rules"]]
        elif r.method == "POST":
            assert path == "/rs2/rules" and body.pop("position") == {"index": 1}
            self.policies_cf.insert(0, {**body, "id": body["ref"][-6:]})
        else:
            at = next(i for i, x in enumerate(self.policies_cf) if x["id"] == path.rsplit("/", 1)[1])
            if r.method == "DELETE":
                del self.policies_cf[at]
            else:
                self.policies_cf[at].update(body)
        return ok({"id": "rs2", "rules": self.policies_cf})

    def graphql(self, body: dict) -> httpx.Response:
        if self.hits is None:
            return httpx.Response(200, json={"data": None, "errors": [{"message": "no", "extensions": {"code": "authz"}}]})
        v, network = body["variables"], "magicFirewallSamplesAdaptiveGroups" in body["query"]
        since = dt.datetime.fromisoformat(v["since"])
        assert since.minute == 0 and dt.timedelta(hours=23) <= dt.datetime.now(dt.timezone.utc) - since < dt.timedelta(days=1)
        # all of it but one in the first hour of the range, and one in the last
        hours = [(f"{since + dt.timedelta(hours=h):%Y-%m-%dT%H:00:00Z}", h) for h in (0, 23)]

        def groups(name, k, n):  # noqa: ANN001, ANN202
            return [{"dimensions": {name: k, "datetimeHour": at}, **({"sum": {"packets": some}} if network else {"count": some})}
                    for at, h in hours if (some := 1 if h else n - 1)]
        out = {"rules": [g for k, n in self.hits.items() if "." not in k for g in groups("ruleId", k, n)]}
        for alias, field in (("ips", "clientIP"), ("sites", "clientRequestHTTPHost")):
            if alias in v:
                out[alias] = [g for k, n in self.hits.items() if k in v[alias] for g in groups(field, k, n)]
        return httpx.Response(200, json={"data": {"viewer": {"x": [out]}}, "errors": None})


@pytest.fixture()
def dev(monkeypatch):  # noqa: ANN001, ANN201
    d = Devices()
    monkeypatch.setattr(places, "_transport", httpx.MockTransport(d))
    with restore_module_state():
        enable("ip_blocking")
        yield d


@pytest.fixture()
def adm(client, admin_a, org_a, dev):  # noqa: ANN001, ANN201
    yield admin_a
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        for table in ("ip_block_pushes", "ip_blocks", "ip_block_points"):
            s.execute(text(f"DELETE FROM {table} WHERE organization_id = :o"), {"o": org_a[0]})  # noqa: S608
        s.commit()


def _point(client, h, kind="fortigate", **more) -> str:  # noqa: ANN001, ANN003
    where = {"zone": "example.com"} if kind == "cloudflare" else {"account_id": ACCOUNT} if kind == "cf_network" else {
        "base_url": "https://192.0.2.10" if kind == "fortigate" else "https://192.0.2.20"}
    r = client.post(f"{URL}/points", headers=h,
                    json={"name": kind, "kind": kind, "api_token": TOKEN.get(kind, "tok-secret-1"), **where, **more})
    assert r.status_code == 201, r.text
    assert "tok-secret-1" not in r.text
    return r.json()["id"]


def _block(client, h, points, ip=IP, direction="source", hours=4, **more):  # noqa: ANN001, ANN003, ANN202
    return client.post(f"{URL}/blocks", headers=h, json=WHO | {
        "ip": ip, "direction": direction, "hours": hours, "reason": "brute force", "point_ids": points} | more)


def _list(client, h, **params):  # noqa: ANN001, ANN003, ANN202
    r = client.get(f"{URL}/blocks", headers=h, params=params)
    assert r.status_code == 200, r.text
    return r.json()["items"]


def _release(client, h, block_id):  # noqa: ANN001, ANN202
    return client.post(f"{URL}/blocks/{block_id}/release", headers=h, json={"reason": "false alarm"})


def _aged(org) -> None:  # noqa: ANN001
    """The last read of every device was a while ago."""
    with SessionLocal() as s:
        set_tenant(s, org[0])
        for p in s.scalars(select(IpBlockPoint)):
            p.checked_at = service.now() - 2 * service.RECHECK
        s.commit()


# --------------------------------------------------------------------------
# who
# --------------------------------------------------------------------------
def test_only_the_new_role_and_the_administrator_hold_it():
    holders = {slug for slug, r in BUILTIN_ROLES.items()
               if any(p.startswith("ipblock:") for p in expand(r["permissions"]))}
    assert holders == {"org-admin", "ip-blocker"}
    assert expand(BUILTIN_ROLES["ip-blocker"]["permissions"]) == {"ipblock:read", "ipblock:write"}


def test_the_role_blocks_and_unblocks_but_does_not_configure(client, adm, org_a, dev):
    point = _point(client, adm)
    op = user_headers(client, adm, org_a[1], ["ip-blocker"])
    r = _block(client, op, [point])
    assert r.status_code == 201, r.text
    assert _release(client, op, r.json()["id"]).status_code == 200
    assert client.put(f"{URL}/settings", headers=op, json={"never_block": []}).status_code == 403
    assert client.delete(f"{URL}/points/{point}", headers=op).status_code == 403
    for role in ("security-manager", "read-only"):
        other = user_headers(client, adm, org_a[1], [role])
        assert client.get(f"{URL}/blocks", headers=other).status_code == 403
        assert _block(client, other, [point]).status_code == 403


def test_another_organization_sees_nothing_and_a_switched_off_module_is_404(client, adm, admin_b, dev):
    point = _point(client, adm)
    block = _block(client, adm, [point]).json()["id"]
    assert _list(client, admin_b) == []
    assert _release(client, admin_b, block).status_code == 404
    assert _block(client, admin_b, [point]).status_code == 422
    enable("ip_blocking", False)
    assert client.get(f"{URL}/blocks", headers=adm).status_code == 404


def test_it_needs_no_other_module(client, adm, dev):
    for key in ("ai", "sentinel", "events", "soar"):
        enable(key, False)
    _block(client, adm, [_point(client, adm)])
    service.run_all()
    assert _list(client, adm)[0]["places"][0]["status"] == "applied"


# --------------------------------------------------------------------------
# what may not be blocked
# --------------------------------------------------------------------------
@pytest.mark.parametrize(("ip", "why"), [
    ("192.0.2.7", "not a public address"), ("127.0.0.1", "not a public address"),
    ("1.2.3.0/24", "not an IP address"), ("1.1.1.1", "belongs to Cloudflare"), (IP2, "never-block list"),
])
def test_refused_addresses(client, adm, dev, ip, why):
    points = [_point(client, adm), _point(client, adm, "cloudflare")]
    assert client.post(f"{URL}/points/{points[1]}/check", headers=adm).json()["last_error"] is None
    assert client.put(f"{URL}/settings", headers=adm, json={"never_block": [IP2 + "/32"]}).status_code == 200
    r = _block(client, adm, points, ip=ip)
    client.put(f"{URL}/settings", headers=adm, json={"never_block": []})
    assert r.status_code == 422 and why in r.text, r.text
    assert dev.writes == []


def test_your_own_and_the_management_address_are_refused():
    assert "connected from" in service.refusal(IP, protected=[], points=[], caller=IP)
    point = IpBlockPoint(name="edge", kind="fortigate", base_url=f"https://{IP}:8443", state={})
    assert "management address" in service.refusal(IP, protected=[], points=[point], caller=None)
    assert service.refusal(IP2, protected=[], points=[point], caller=None) == ""


def test_every_block_ends_and_cloudflare_takes_no_destination_address(client, adm, dev):
    cf = _point(client, adm, "cloudflare")
    assert _block(client, adm, [cf], hours=0).status_code == 422
    assert _block(client, adm, [cf], hours=721).status_code == 422
    assert "block the site" in _block(client, adm, [cf], direction="destination").text


# --------------------------------------------------------------------------
# source
# --------------------------------------------------------------------------
def test_source_round_trip_on_both(client, adm, org_a, dev):
    dev.rules = [{"id": "r0", "ref": "theirs", "expression": "true", "action": "skip"}]
    points = [_point(client, adm), _point(client, adm, "cloudflare")]
    block = _block(client, adm, points).json()
    assert {p["status"] for p in block["places"]} == {"queued"} and dev.writes == []    # the API writes no device
    service.run_all()
    assert {p["status"] for p in _list(client, adm)[0]["places"]} == {"applied"}
    assert abs(dev.banned[IP]["expires"] - dt.datetime.fromisoformat(block["expires_at"]).timestamp()) < 120
    assert dev.rules[0]["ref"] == places.RULE_REF and IP in dev.rules[0]["expression"]
    assert _release(client, adm, block["id"]).status_code == 200
    assert {p["status"] for p in _list(client, adm)[0]["places"]} == {"removing"}
    service.run_all()
    assert dev.banned == {} and [r["id"] for r in dev.rules] == ["r0"]
    assert _list(client, adm) == []
    assert _list(client, adm, state="past")[0]["release_reason"] == "false alarm"
    assert {"ip_blocking.block", "ip_blocking.applied", "ip_blocking.release", "ip_blocking.removed"} \
        <= set(audit_actions(org_a[0], "ip_blocking."))


def test_accepted_is_not_applied(client, adm, dev):
    dev.deaf = True
    _block(client, adm, [_point(client, adm)])
    service.run_all()
    place = _list(client, adm)[0]["places"][0]
    assert place["status"] == "failed" and "does not list it" in place["detail"]


def test_a_device_that_is_down_is_tried_again(client, adm, dev, org_a):
    dev.down = True
    block = _block(client, adm, [_point(client, adm)]).json()["id"]
    service.run_all()
    assert _list(client, adm)[0]["places"][0]["status"] == "failed"
    dev.down = False
    _aged(org_a)
    service.run_all()
    assert _list(client, adm)[0]["places"][0]["status"] == "applied"
    dev.down = True                                     # an unblock that could not be done stays visible
    _release(client, adm, block)
    service.run_all()
    place = _list(client, adm)[0]["places"][0]
    assert place["status"] == "removing" and "not lifted yet" in place["detail"]
    dev.down = False
    service.run_all()
    assert dev.banned == {} and _list(client, adm) == []


def test_a_ban_lost_by_the_device_is_put_back_and_a_longer_one_is_kept(client, adm, dev, org_a):
    point = _point(client, adm)
    _block(client, adm, [point])
    service.run_all()
    dev.banned.clear()
    _aged(org_a)
    service.run_all()
    assert IP in dev.banned
    dev.banned[IP2] = {"source": "IPS", "expires": None}
    _block(client, adm, [point], ip=IP2, hours=1)
    service.run_all()
    assert dev.banned[IP2]["expires"] is None


def test_blocking_again_extends_and_never_shortens(client, adm, dev):
    point = _point(client, adm)
    first = _block(client, adm, [point], hours=24).json()
    second = _block(client, adm, [point], hours=1).json()
    assert second["id"] == first["id"] and second["expires_at"] == first["expires_at"]
    assert _block(client, adm, [point], hours=48).json()["expires_at"] > first["expires_at"]


def test_update_does_the_work_of_the_job_at_once(client, adm, org_a, dev):  # noqa: ANN001
    op = user_headers(client, adm, org_a[1], ["ip-blocker"])
    fg = _point(client, adm)
    assert _block(client, op, [fg]).status_code == 201
    dev.banned["1.2.3.9"] = {"source": "IPS", "expires": None}
    seen = client.post(f"{URL}/refresh", headers=op)
    assert seen.status_code == 200, seen.text
    assert seen.json()["items"][0]["checked_at"] and IP in dev.banned
    row = client.get(f"{URL}/blocks", headers=op).json()["items"][0]
    assert row["places"][0]["status"] == "applied"
    assert [r["ip"] for r in client.get(f"{URL}/quarantine", headers=op).json()["items"]] == ["1.2.3.9"]
    # Read a moment ago: pressed again it leaves the device alone. The job would too.
    dev.down = True
    assert client.post(f"{URL}/refresh", headers=op).json()["items"][0]["last_error"] is None
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        s.get(IpBlockPoint, uuid.UUID(fg)).checked_at = service.now() - dt.timedelta(seconds=30)
        s.commit()
    service.run_all()
    assert client.get(f"{URL}/points", headers=op).json()["items"][0]["last_error"] is None
    assert client.post(f"{URL}/refresh", headers=op).json()["items"][0]["last_error"]


def test_what_the_fortigate_quarantined_is_seen_and_lifted(client, adm, dev):
    dev.banned[IP] = {"source": "IPS", "expires": None}
    point = _point(client, adm)
    service.run_all()
    rows = client.get(f"{URL}/quarantine", headers=adm).json()["items"]
    assert [(r["ip"], r["by"], r["expires_at"]) for r in rows] == [(IP, "IPS", None)]
    send = {"point_id": point, "ip": IP, "reason": "a customer"}
    assert client.post(f"{URL}/quarantine/release", headers=adm, json={**send, "ip": IP2}).status_code == 422
    assert client.post(f"{URL}/quarantine/release", headers=adm, json=send).status_code == 200
    service.run_all()
    assert dev.banned == {}
    assert client.get(f"{URL}/quarantine", headers=adm).json()["items"] == []


# --------------------------------------------------------------------------
# destination
# --------------------------------------------------------------------------
def test_destination_round_trip_v4_and_v6(client, adm, dev, org_a):
    dev.deny()
    dev.groups["addrgrp"] = ["added-by-hand"]
    point = _point(client, adm)
    ids = [_block(client, adm, [point], ip=ip, direction="destination").json()["id"] for ip in (IP, IP6)]
    service.run_all()
    assert {r["places"][0]["status"] for r in _list(client, adm)} == {"applied"}
    assert dev.groups["addrgrp"] == ["added-by-hand", f"VEYRS-{IP}"]
    assert dev.objects["address"][f"VEYRS-{IP}"]["subnet"] == f"{IP}/32"
    assert dev.groups["addrgrp6"] == ["VEYRS-" + IP6.replace(":", ".")] and dev.banned == {}
    dev.writes.clear()
    _aged(org_a)
    service.run_all()
    assert dev.writes == []                             # nothing to change: nothing written
    _release(client, adm, ids[0])
    with SessionLocal() as s:                           # the other one expires: VEYRS has to take it out
        set_tenant(s, org_a[0])
        s.get(IpBlock, ids[1]).expires_at = service.now() - dt.timedelta(minutes=1)
        s.commit()
    service.run_all()
    assert dev.groups == {"addrgrp": ["added-by-hand"], "addrgrp6": ["none"]}
    assert dev.objects == {"address": {}, "address6": {}} and _list(client, adm) == []


def test_addresses_added_before_a_device_go_into_force_when_it_is_connected(client, adm, dev):  # noqa: ANN001
    dev.deny()
    assert _block(client, adm, [], direction="destination").json()["places"] == []
    assert _block(client, adm, [], ip=IP2, direction="destination").status_code == 201
    cf = _point(client, adm, "cloudflare")                          # cannot enforce a destination
    assert _block(client, adm, [], ip=IP2).status_code == 422       # a source has a place now: choose it
    assert [r["places"] for r in _list(client, adm)] == [[], []]
    gone = next(r for r in _list(client, adm) if r["ip"] == IP2)
    assert _release(client, adm, gone["id"]).status_code == 200
    fg = _point(client, adm)
    service.run_all()
    row, = _list(client, adm)
    assert (row["ip"], [(p["name"], p["status"]) for p in row["places"]]) == (IP, [("fortigate", "applied")])
    assert dev.groups["addrgrp"] == [places.PREFIX + IP]
    # A second connection does not take what another one already enforces.
    r = client.post(f"{URL}/points", headers=adm, json={"name": "second", "kind": "fortigate", "api_token": "tok-secret-1",
                                                        "base_url": "https://192.0.2.11"})
    assert r.status_code == 201 and len(_list(client, adm)[0]["places"]) == 1 and cf != fg


def _edit(client, h, block_id, **changes):  # noqa: ANN001, ANN003, ANN202
    return client.patch(f"{URL}/blocks/{block_id}", headers=h, json=changes)


def test_a_block_with_no_end_stays_until_it_is_removed(client, adm, dev, org_a):  # noqa: ANN001
    points = [_point(client, adm), _point(client, adm, "cloudflare")]
    assert "hours" in client.post(f"{URL}/blocks", headers=adm, json=WHO | {
        "ip": IP, "direction": "source", "reason": "brute force", "point_ids": points}).text     # never by omission
    block = _block(client, adm, points, hours=None).json()
    assert block["expires_at"] is None
    assert _block(client, adm, points, hours=1).json()["expires_at"] is None                     # never shortened
    service.run_all()
    assert not dev.banned[IP]["expires"] and dev.rules[0]["expression"] == "(ip.src in {%s})" % IP
    writes = len(dev.writes)
    _aged(org_a)
    service.run_all()
    assert len(dev.writes) == writes                    # it is as it should be: nothing to write
    assert {p["status"] for p in _list(client, adm)[0]["places"]} == {"applied"}
    _release(client, adm, block["id"])
    service.run_all()
    assert dev.banned == {} and dev.rules == [] and _list(client, adm) == []


def test_a_block_ends_on_a_custom_date(client, adm, dev):  # noqa: ANN001
    body = WHO | {"ip": IP, "direction": "source", "reason": "brute force", "point_ids": [_point(client, adm)]}
    day = (service.now() + dt.timedelta(days=90)).replace(microsecond=0)       # further than any duration
    for wrong, why in ({"until": "2020-01-01T00:00:00Z"}, "in the future"), ({"until": "2090-01-01T00:00:00"}, "timezone"), \
                      ({"until": day.isoformat(), "hours": 4}, "not both"):
        r = client.post(f"{URL}/blocks", headers=adm, json=body | wrong)
        assert r.status_code == 422 and why in r.text, r.text
    row = client.post(f"{URL}/blocks", headers=adm, json=body | {"until": day.isoformat()}).json()
    assert dt.datetime.fromisoformat(row["expires_at"]) == day
    service.run_all()
    assert abs(dev.banned[IP]["expires"] - day.timestamp()) < 120
    sooner = day - dt.timedelta(days=80)
    row = _edit(client, adm, row["id"], until=sooner.isoformat()).json()
    assert dt.datetime.fromisoformat(row["expires_at"]) == sooner and row["reason"] == "brute force"
    service.run_all()
    assert abs(dev.banned[IP]["expires"] - sooner.timestamp()) < 120


def test_init_db_lets_an_existing_table_hold_a_block_with_no_end(adm):  # noqa: ANN001
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE ip_blocks ALTER COLUMN expires_at SET NOT NULL"))
    assert sync_columns(verbose=False)["relaxed"] == 1
    assert next(c for c in inspect(engine).get_columns("ip_blocks") if c["name"] == "expires_at")["nullable"]
    assert sync_columns(verbose=False)["relaxed"] == 0


def test_edit_sets_a_shorter_end_on_the_device(client, adm, org_a, dev):  # noqa: ANN001
    op = user_headers(client, adm, org_a[1], ["ip-blocker"])
    points = [_point(client, adm), _point(client, adm, "cloudflare")]
    block = _block(client, adm, points, hours=None).json()
    service.run_all()
    row = _edit(client, op, block["id"], reason="known scanner").json()
    assert (row["reason"], row["expires_at"], row["created_by"]) == ("known scanner", None, block["created_by"])
    assert row["edited_by"] and row["edited_by"] != row["created_by"]
    assert {p["status"] for p in row["places"]} == {"applied"}
    dev.down = True                                     # the change is still due when the device is back
    row = _edit(client, op, block["id"], hours=2).json()
    assert {p["status"] for p in row["places"]} == {"queued"} and row["reason"] == "known scanner"
    service.run_all()
    assert not dev.banned[IP]["expires"]
    dev.down = False
    service.run_all()
    end = dt.datetime.fromisoformat(row["expires_at"]).timestamp()
    assert abs(dev.banned[IP]["expires"] - end) < 120 and "timestamp.sec lt" in dev.rules[0]["expression"]
    assert {p["status"] for p in _list(client, adm)[0]["places"]} == {"applied"}
    assert _edit(client, op, block["id"], hours=None).json()["expires_at"] is None
    service.run_all()
    assert not dev.banned[IP]["expires"]
    assert _edit(client, op, block["id"], hours=0).status_code == 422
    assert _edit(client, op, block["id"], reason="x").status_code == 422
    _release(client, op, block["id"])
    assert _edit(client, op, block["id"], hours=2).status_code == 409
    assert "ip_blocking.edit" in audit_actions(org_a[0], "ip_blocking.")


def test_an_edited_block_that_ends_unseen_is_lifted(client, adm, org_a, dev):  # noqa: ANN001
    """The device never got the shorter end, so it does not lift it by itself."""
    block = _block(client, adm, [_point(client, adm)], hours=None).json()
    service.run_all()
    dev.down = True
    _edit(client, adm, block["id"], hours=1)
    service.run_all()
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        s.get(IpBlock, uuid.UUID(block["id"])).expires_at = service.now() - dt.timedelta(minutes=1)
        s.commit()
    dev.down = False
    service.run_all()
    assert dev.banned == {} and _list(client, adm) == []


def test_an_address_is_found_by_who_added_it(client, adm, org_a, dev):  # noqa: ANN001
    op = user_headers(client, adm, org_a[1], ["ip-blocker"])
    _block(client, adm, [])
    who = _block(client, op, [], ip=IP2).json()["created_by"]
    assert who and [r["ip"] for r in _list(client, adm, q=who)] == [IP2]


def test_a_destination_without_group_or_policy_is_not_called_blocked(client, adm, dev, org_a):
    _block(client, adm, [_point(client, adm)], direction="destination")
    service.run_all()
    place = _list(client, adm)[0]["places"][0]
    assert place["status"] == "failed" and "does not exist" in place["detail"]
    dev.groups = {"addrgrp": ["none"]}
    _aged(org_a)
    service.run_all()
    place = _list(client, adm)[0]["places"][0]
    assert place["status"] == "failed" and "no enabled deny policy" in place["detail"]
    dev.deny()
    dev.policies.insert(0, {"policyid": 1, "status": "enable", "action": "accept", "dstaddr": [{"name": "all"}]})
    _aged(org_a)
    service.run_all()
    place = _list(client, adm)[0]["places"][0]
    assert place["status"] == "applied" and "may let the traffic through: 1" in place["detail"]
    ready = client.get(f"{URL}/points", headers=adm).json()["items"][0]["destination"]
    assert ready["ok"] is False


# --------------------------------------------------------------------------
# destination: a site at Cloudflare, an address at an OPNsense
# --------------------------------------------------------------------------
@pytest.mark.parametrize(("text", "stored"), [
    ("Blog.Example.com.", "blog.example.com"), ("https://blog.example.com/", "blog.example.com"),
    ("ma\u00f1ana.example.com", "xn--maana-pta.example.com"), (" 1.2.3.4 ", IP),
    ("https://blog.example.com/login", None), ("*.example.com", None), ("example", None), ("1.2.3.0/24", None),
    ('a"b.example.com', None), ("1.2.3.999", None), ("", None),
])
def test_what_counts_as_a_target(text, stored):  # noqa: ANN001
    if stored:
        assert places.parse_target(text) == stored
    else:
        with pytest.raises(ValueError):
            places.parse_target(text)


def test_a_site_is_blocked_at_cloudflare_and_the_others_stay_open(client, adm, dev, org_a):  # noqa: ANN001
    cf, fg = _point(client, adm, "cloudflare"), _point(client, adm)
    assert _block(client, adm, [cf]).status_code == 201                         # a source, in the same rule
    # The console sends every place that is ticked: only the zone of the site counts.
    block = _block(client, adm, [cf, fg], ip="https://Blog.example.com/", direction="destination")
    assert block.status_code == 201, block.text
    assert (block.json()["ip"], [p["name"] for p in block.json()["places"]]) == ("blog.example.com", ["cloudflare"])
    service.run_all()
    assert len(dev.rules) == 1 and re.fullmatch(
        r'\(ip\.src in \{1\.2\.3\.4\} and http\.request\.timestamp\.sec lt \d+\) or '
        r'\(lower\(http\.host\) in \{"blog\.example\.com"\} and http\.request\.timestamp\.sec lt \d+\)',
        dev.rules[0]["expression"])
    assert {p["status"] for r in _list(client, adm) for p in r["places"]} == {"applied"}
    with SessionLocal() as s:                           # it ends: VEYRS takes it out of the rule
        set_tenant(s, org_a[0])
        s.get(IpBlock, uuid.UUID(block.json()["id"])).expires_at = service.now() - dt.timedelta(minutes=1)
        s.commit()
    service.run_all()
    assert "http.host" not in dev.rules[0]["expression"] and [r["ip"] for r in _list(client, adm)] == [IP]


def test_a_site_that_cloudflare_does_not_see_is_not_called_blocked(client, adm, dev, org_a):  # noqa: ANN001
    cf = _point(client, adm, "cloudflare")
    for site in ("vpn.example.com", "tpyo.example.com", "blog.example.com"):
        assert _block(client, adm, [cf], ip=site, direction="destination").status_code == 201
    service.run_all()
    seen = {r["ip"]: r["places"][0] for r in _list(client, adm)}
    assert {k: v["status"] for k, v in seen.items()} == {
        "vpn.example.com": "failed", "tpyo.example.com": "failed", "blog.example.com": "applied"}
    assert "DNS only" in seen["vpn.example.com"]["detail"] and "check the name" in seen["tpyo.example.com"]["detail"]
    dev.dns_down = True                                 # the rule holds; say what is not known
    _aged(org_a)
    service.run_all()
    place = next(r for r in _list(client, adm) if r["ip"] == "blog.example.com")["places"][0]
    assert place["status"] == "applied" and "not checked" in place["detail"]


def test_which_sites_are_refused(client, adm, dev, monkeypatch):  # noqa: ANN001
    kept = _block(client, adm, [], ip="blog.example.com", direction="destination")
    assert kept.status_code == 201 and kept.json()["places"] == []              # nothing connected yet: kept
    fg = _point(client, adm)
    assert "none is connected" in _block(client, adm, [fg], ip="blog.example.com", direction="destination").text
    cf = _point(client, adm, "cloudflare")
    assert _list(client, adm)[0]["places"][0]["name"] == "cloudflare"           # and taken up by its zone, not before
    monkeypatch.setattr(service.settings, "public_base_url", "https://veyrs.example.com")
    client.put(f"{URL}/settings", headers=adm, json={"never_block": ["https://shop.example.com/", IP2]})
    try:
        for site, why in (("veyrs.example.com", "VEYRS itself"), ("shop.example.com", "never-block list"),
                          ("eu.shop.example.com", "never-block list"), ("blog.example.net", "zone it belongs to"),
                          ("badexample.com", "zone it belongs to")):
            r = _block(client, adm, [cf], ip=site, direction="destination")
            assert r.status_code == 422 and why in r.text, r.text
        assert "never-block list" in _block(client, adm, [cf], ip=IP2).text     # a site in the list breaks no address
    finally:
        client.put(f"{URL}/settings", headers=adm, json={"never_block": []})
    assert "only be blocked as a destination" in _block(client, adm, [cf], ip="blog.example.com").text
    assert "VEYRS itself" in service.refusal("a.example.com", protected=[], points=[], caller=None, host="a.example.com")


def test_opnsense_round_trip_in_both_directions(client, adm, dev, org_a):  # noqa: ANN001
    dev.block_rules()
    point = _point(client, adm, "opnsense")
    ids = [_block(client, adm, [point], ip=ip, direction=d).json()["id"]
           for ip, d in ((IP, "source"), (IP, "destination"), ("1.2.3.70", "destination"))]
    service.run_all()
    assert dev.aliases == {SOURCES: [IP], DESTINATIONS: ["1.2.3.64/26", IP]}     # 1.2.3.70: its network is there already
    rows = _list(client, adm)
    assert {r["places"][0]["status"] for r in rows} == {"applied"} and "block drop in log quick" in rows[0]["places"][0]["detail"]
    dev.writes.clear()
    _aged(org_a)
    service.run_all()
    assert dev.writes == []
    seen = client.get(f"{URL}/points", headers=adm).json()["items"][0]
    assert seen["source"]["ok"] and seen["destination"]["ok"] and seen["last_error"] is None
    dev.aliases[SOURCES].clear()                        # lost by the firewall: put back
    _aged(org_a)
    service.run_all()
    assert dev.aliases[SOURCES] == [IP]
    with SessionLocal() as s:                           # an alias has no expiry: VEYRS takes the source out
        set_tenant(s, org_a[0])
        s.get(IpBlock, uuid.UUID(ids[0])).expires_at = service.now() - dt.timedelta(minutes=1)
        s.commit()
    _release(client, adm, ids[1])
    _release(client, adm, ids[2])
    service.run_all()
    assert dev.aliases == {SOURCES: [], DESTINATIONS: ["1.2.3.64/26"]}
    row, = _list(client, adm)                           # still covered by a network of the administrator
    assert row["ip"] == "1.2.3.70" and "part of a network" in row["places"][0]["detail"]


def test_an_opnsense_without_alias_or_rule_is_not_called_blocked(client, adm, dev, org_a):  # noqa: ANN001
    _block(client, adm, [_point(client, adm, "opnsense")], direction="destination")

    def place():  # noqa: ANN202
        _aged(org_a)
        service.run_all()
        return _list(client, adm)[0]["places"][0]

    assert (p := place())["status"] == "failed" and "does not exist" in p["detail"]
    dev.block_rules()
    rule = dev.pf.pop()
    for useless in (rule.replace(" quick", ""), rule.replace("inet ", "inet6 "), rule.replace("block drop", "pass"),
                    rule.replace(DESTINATIONS, SOURCES)):
        dev.pf = [useless]
        assert (p := place())["status"] == "failed" and "nothing is blocked" in p["detail"], useless
    dev.pf = [rule]
    assert place()["status"] == "applied"
    dev.deaf = True
    dev.aliases[DESTINATIONS].clear()
    assert (p := place())["status"] == "failed" or "could not be checked" in p["detail"]


# --------------------------------------------------------------------------
# connections
# --------------------------------------------------------------------------
def test_a_token_never_follows_the_connection_and_a_busy_one_stays(client, adm, dev):
    point = _point(client, adm)
    moved = {"name": "fortigate", "kind": "fortigate", "base_url": "https://192.0.2.11"}
    assert "enter the API token again" in client.put(f"{URL}/points/{point}", headers=adm, json=moved).text
    assert client.put(f"{URL}/points/{point}", headers=adm,
                      json={**moved, "base_url": "https://192.0.2.10", "name": "edge"}).status_code == 200
    _block(client, adm, [point])
    service.run_all()
    assert client.put(f"{URL}/points/{point}", headers=adm,
                      json={**moved, "api_token": "tok-secret-1"}).status_code == 409
    assert client.delete(f"{URL}/points/{point}", headers=adm).status_code == 409
    assert client.delete(f"{URL}/points/{point}", headers=adm, params={"force": True}).status_code == 204
    assert _list(client, adm)[0]["places"][0]["name"] == "edge"         # the history keeps where it was


def test_an_opnsense_needs_a_key_and_a_secret_and_a_token_stays_with_its_kind(client, adm, dev):  # noqa: ANN001
    send = {"name": "edge", "kind": "opnsense", "base_url": "https://192.0.2.10"}
    for half in ("key-1", "key-1:", ":tok-secret-1"):
        r = client.post(f"{URL}/points", headers=adm, json={**send, "api_token": half})
        assert r.status_code == 422 and "both required" in r.text, r.text
    point = _point(client, adm)
    for other in (send, {"name": "edge", "kind": "cloudflare", "zone": "example.com"}):
        assert "enter the API token again" in client.put(f"{URL}/points/{point}", headers=adm, json=other).text


def test_a_renamed_connection_is_renamed_in_the_list(client, adm, dev):  # noqa: ANN001
    point = _point(client, adm, "cloudflare")
    assert _block(client, adm, [point]).status_code == 201
    row = client.get(f"{URL}/points", headers=adm).json()["items"][0]
    send = {k: row[k] for k in ("kind", "zone", "verify_tls")}
    assert client.put(f"{URL}/points/{point}", headers=adm, json={**send, "name": "Renamed"}).status_code == 200
    assert [p["name"] for p in _list(client, adm)[0]["places"]] == ["Renamed"]


def test_the_token_is_sealed_and_the_connection_is_listed(client, adm, org_a, dev):
    from veyrs.services import network_requirements, secret_storage

    assert any(c.label == "ip_block_points.credentials_enc" for c in secret_storage.COLUMNS)
    _point(client, adm)
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        assert s.scalar(select(IpBlockPoint.credentials_enc)) not in (None, "tok-secret-1")
        rows = network_requirements.configured_endpoints(s, org_a[0])
    assert any("192.0.2.10" in json.dumps(r, default=str) for r in rows)


def test_init_db_makes_room_for_a_site(adm):  # noqa: ANN001
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE ip_blocks ALTER COLUMN ip TYPE VARCHAR(45)"))
    sync_columns(verbose=False)
    assert next(c for c in inspect(engine).get_columns("ip_blocks") if c["name"] == "ip")["type"].length == 253


def test_the_cloudflare_rule_stays_inside_its_limit():
    t = dt.datetime(2030, 1, 1, 0, 30, tzinfo=dt.timezone.utc)
    expression, left = places.render([(f"1.2.3.{i % 250}", t) for i in range(600)])
    assert len(expression) <= places.MAX_EXPR and left
    assert int(re.search(r"lt (\d+)", expression)[1]) == int(t.timestamp()) + 1800      # up to the hour


# --------------------------------------------------------------------------
# the firewall policies of a Cloudflare account (no zone)
# --------------------------------------------------------------------------
def _expressions(dev) -> dict:  # noqa: ANN001
    return {r["description"]: (r["enabled"], r["expression"]) for r in dev.policies_cf or []}


def test_a_policy_per_name_in_a_cloudflare_account(client, adm, dev, org_a):  # noqa: ANN001
    point = _point(client, adm, "cf_network", condition='cf.colo.name ne "test"')
    ids = [_block(client, adm, [point], ip=ip, direction="destination", name=name).json()["id"]
           for ip, name in ((IP, "One"), (IP2, "One"), ("1.2.3.6", "Two"))]
    assert "only takes IPv4" in _block(client, adm, [point], ip=IP6).text
    service.run_all()                                   # the account had no policy: the first one creates the list
    assert _expressions(dev) == {
        "VEYRS: One": (True, '(cf.colo.name ne "test" and ip.dst in {1.2.3.4/32 1.2.3.5/32})'),
        "VEYRS: Two": (True, '(cf.colo.name ne "test" and ip.dst in {1.2.3.6/32})')}
    dev.policies_cf.append({"id": "theirs", "ref": "theirs", "action": "skip", "expression": "ip.src eq 1.2.3.9"})
    rows = {r["ip"]: r["places"][0] for r in _list(client, adm)}
    assert {p["status"] for p in rows.values()} == {"applied"}
    assert rows[IP]["rule_id"] == rows[IP2]["rule_id"] != rows["1.2.3.6"]["rule_id"]
    dev.writes.clear()
    _aged(org_a)
    service.run_all()
    assert dev.writes == []
    # Renamed: it moves to the other policy. Ended: there is no clock there, VEYRS takes it out.
    assert _edit(client, adm, ids[1], name="Two").status_code == 200
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        s.get(IpBlock, uuid.UUID(ids[2])).expires_at = service.now() - dt.timedelta(minutes=1)
        s.commit()
    service.run_all()
    now_there = {r.get("description"): r["expression"] for r in dev.policies_cf}
    assert now_there["VEYRS: One"].endswith("ip.dst in {1.2.3.4/32})") and now_there["VEYRS: Two"].endswith("{1.2.3.5/32})")
    for i in ids[:2]:
        assert _release(client, adm, i).status_code == 200
    service.run_all()
    assert [r["id"] for r in dev.policies_cf] == ["theirs"] and _list(client, adm) == []


def test_an_account_needs_its_id_and_a_condition_that_cannot_widen_the_policy(client, adm, dev):  # noqa: ANN001
    send = {"name": "net", "kind": "cf_network", "api_token": "tok-secret-1"}
    assert "account ID is required" in client.post(f"{URL}/points", headers=adm, json=send).text
    for wrong in ('ip.src eq 1.2.3.4 or cf.colo.name ne "a"', '(cf.colo.name ne "a")', 'cf.colo.name ne "a" or true',
                  'cf.colo.name ne "a\\" or ip.src ne \\"b"'):
        r = client.post(f"{URL}/points", headers=adm, json=send | {"account_id": ACCOUNT, "condition": wrong})
        assert r.status_code == 422 and "extra condition" in r.text, wrong
    assert _point(client, adm, "cf_network", condition='cf.colo.name ne "a" and cf.colo.region eq "WEUR"')


def test_an_inactive_entry_stays_in_the_list_and_nothing_enforces_it(client, adm, org_a, dev):  # noqa: ANN001
    points = [_point(client, adm), _point(client, adm, "cloudflare"), _point(client, adm, "cf_network")]
    block = _block(client, adm, points, hours=None).json()["id"]
    service.run_all()
    assert IP in dev.banned and dev.rules and _expressions(dev)["VEYRS: Campaign"][0] is True
    assert _edit(client, adm, block, enabled=False).json()["enabled"] is False
    service.run_all()
    row, = _list(client, adm)
    assert (row["status"], row["enabled"], {p["status"] for p in row["places"]}) == ("active", False, {"removed"})
    assert dev.banned == {} and dev.rules == [] and _expressions(dev)["VEYRS: Campaign"][0] is False     # switched off
    dev.banned[IP] = {"source": "IPS", "expires": None}         # somebody else's ban is left alone
    _aged(org_a)
    service.run_all()
    assert IP in dev.banned
    assert "inactive: activate it" in _block(client, adm, points).text
    dev.banned.clear()
    assert _edit(client, adm, block, enabled=True).status_code == 200
    service.run_all()
    assert {p["status"] for p in _list(client, adm)[0]["places"]} == {"applied"}
    assert IP in dev.banned and dev.rules and _expressions(dev)["VEYRS: Campaign"][0] is True
    assert {"ip_blocking.disable", "ip_blocking.enable"} <= set(audit_actions(org_a[0], "ip_blocking."))


def test_an_entry_activated_after_its_device_was_connected_goes_into_force(client, adm, dev):  # noqa: ANN001
    block = _block(client, adm, []).json()["id"]
    _edit(client, adm, block, enabled=False)
    _point(client, adm)
    service.run_all()
    assert dev.banned == {} and _list(client, adm)[0]["places"] == []
    _edit(client, adm, block, enabled=True)
    service.run_all()
    assert IP in dev.banned


@pytest.mark.parametrize("kind", ["fortigate", "cloudflare", "cf_network"])
def test_a_connection_for_queries_is_never_written(client, adm, dev, kind):  # noqa: ANN001
    dev.rules, dev.policies_cf = [], []
    point = _point(client, adm, kind, read_only=True)
    assert "only allows queries" in _block(client, adm, [point]).text
    assert _block(client, adm, []).json()["places"] == []       # kept until something may take it
    service.run_all()
    seen = client.post(f"{URL}/points/{point}/check", headers=adm).json()
    assert seen["last_error"] is None and seen["read_only"] and dev.writes == []
    row = client.get(f"{URL}/points", headers=adm).json()["items"][0]
    send = {k: row[k] for k in ("name", "kind", "zone", "base_url", "account_id")}
    assert client.put(f"{URL}/points/{point}", headers=adm, json=send | {"read_only": False}).status_code == 200
    service.run_all()
    assert _list(client, adm)[0]["places"][0]["status"] == "applied" and dev.writes
    client.put(f"{URL}/points/{point}", headers=adm, json=send | {"read_only": True})      # it holds one now
    dev.writes.clear()
    _release(client, adm, _list(client, adm)[0]["id"])
    service.run_all()
    place = _list(client, adm)[0]["places"][0]
    assert dev.writes == [] and place["status"] == "removing" and "only allows queries" in place["detail"]


def test_a_device_client_for_queries_refuses_a_write():
    for device in (places.FortiGate("https://192.0.2.10", "t"), places.OPNsense("https://192.0.2.10", "k:s"),
                   places.Cloudflare("example.com", "t"), places.CloudflareNetwork(ACCOUNT, "t")):
        device.read_only = True
        with pytest.raises(places.PlaceError, match="only allows queries"):
            device.call("POST", "/x")


def test_the_check_says_what_it_saw_and_is_recorded(client, adm, org_a, dev):  # noqa: ANN001
    dev.rules = [{"id": "r0", "ref": "theirs", "description": "Theirs", "expression": "true", "action": "skip"}]
    point = _point(client, adm, "cloudflare")
    seen = client.post(f"{URL}/points/{point}/check", headers=adm).json()
    assert [(r["id"], r["name"], r["ours"], r["hits"]) for r in seen["rules"]] == [("r0", "Theirs", False, None)]
    assert seen["last_error"] is None and "no permission to read analytics" in seen["activity"]["detail"]
    dev.down = True
    assert client.post(f"{URL}/points/{point}/check", headers=adm).json()["last_error"]
    log = client.get(f"{URL}/log", headers=adm, params={"q": "point.check"}).json()["items"]
    assert log[0]["changes"]["result"] != "ok" and log[1]["changes"]["result"] == "ok"


def test_the_activity_of_the_last_day(client, adm, dev, org_a):  # noqa: ANN001
    zone, account = _point(client, adm, "cloudflare"), _point(client, adm, "cf_network")
    _block(client, adm, [zone, account])
    _block(client, adm, [zone], ip="blog.example.com", direction="destination")
    service.run_all()
    assert {p["hits"] for r in _list(client, adm) for p in r["places"]} == {None}      # not known is not zero
    dev.hits = {"r1": 9, dev.policies_cf[0]["id"]: 40, IP: 7, "blog.example.com": 2}
    _aged(org_a)
    service.run_all()
    seen = {(r["ip"], p["name"]): p["hits"] for r in _list(client, adm) for p in r["places"]}
    assert seen == {(IP, "cloudflare"): 7, (IP, "cf_network"): 40, ("blog.example.com", "cloudflare"): 2}
    at = {p["kind"]: p["activity"] for p in client.get(f"{URL}/points", headers=adm).json()["items"]}
    assert at["cloudflare"]["series"] == {"r1": [8, *[0] * 22, 1], IP: [6, *[0] * 22, 1],
                                          "blog.example.com": [1, *[0] * 22, 1], dev.policies_cf[0]["id"]: [39, *[0] * 22, 1]}
    assert at["cf_network"]["series"][dev.policies_cf[0]["id"]] == [39, *[0] * 22, 1]
    assert dt.datetime.fromisoformat(at["cloudflare"]["since"]).minute == 0
    dev.hits = {}
    _aged(org_a)
    service.run_all()
    assert {p["hits"] for r in _list(client, adm) for p in r["places"]} == {0}


# --------------------------------------------------------------------------
# the console: a rule of Cloudflare as conditions, and the menu
# --------------------------------------------------------------------------
MODULE_JS = (Path(__file__).resolve().parents[1] / "frontend/console/modules/ip_blocking.js").read_text(encoding="utf-8")


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_a_rule_is_read_as_conditions_and_written_back_the_same():
    """What the form cannot show exactly has to stay text: a guess would change the rule."""
    code = MODULE_JS[MODULE_JS.index("  const OPS = () =>"):MODULE_JS.index("  function conditionsHtml(")]
    same = ['http.request.uri.path eq "/wp-login.php"', "not cf.client.bot", "ip.src in $office",
            '(http.host eq "a.example.com" and not ip.src in {192.0.2.0/24})',
            r'(ip.src.country in {"CH" "MX"} and ip.src.asnum ne 64500) or (ssl and http.user_agent contains "a \"b\" \\ c")',
            'not starts_with(http.request.uri.path, "/api, v1")', "(ip.src in {2001:db8::/32 192.0.2.7/32})"]
    other = {'(ip.src in {1.2.3.7} and http.request.timestamp.sec lt 1798048800)': None,
             'not (http.host eq "a")': 'http.host ne "a"', 'http.host == "a" && ssl': '(http.host eq "a" and ssl)',
             '((ssl) or lower(http.host) in {"a"})': '(ssl) or (lower(http.host) in {"a"})'}
    text = ['ssl and (ip.src eq 192.0.2.1 or http.host eq "a")', "true", 'http.host eq "a" xor ssl', 'http.host eq r"a"',
            'any(http.request.headers["x"][*] eq "1")', "not (ssl and cf.client.bot)", 'http.host eq "a', "ip.src in {}",
            r'http.user_agent matches "\d+"', "ssl ssl", "", 'http.host strict wildcard "*.a"', 'ip.src in {192.0.2.1 "a"}', "(ssl"]
    out = subprocess.run(["node", "-e", "const t = x => x;" + code + """
      const all = JSON.parse(require('fs').readFileSync(0));
      console.log(JSON.stringify(all.map(x => { const g = parseExpr(x); return g && toExpr(g); })));"""],
                         input=json.dumps([*same, *other, *text]), capture_output=True, text=True, timeout=30, check=True)
    got = json.loads(out.stdout)
    strip = [x.strip("()") if x.startswith("(ip.src in") else x for x in same]
    assert got[:len(same)] == strip
    assert got[len(same):len(same) + len(other)] == [v or k for k, v in other.items()]
    assert got[len(same) + len(other):] == [None] * len(text)


def test_the_lists_are_in_the_menu_only_while_something_can_take_a_block():
    for path in ("'ip_blocking'", "'ip_blocking-destination'"):
        line = next(x for x in MODULE_JS.splitlines() if f"path: {path}" in x)
        assert "when: () => lists" in line
    assert "menuFor(pts.items.some(p => !(p.read_only && isCloud(p)))" in MODULE_JS


# --------------------------------------------------------------------------
# the expression, and the log
# --------------------------------------------------------------------------
def test_the_preview_is_what_cloudflare_gets(client, adm, dev):  # noqa: ANN001
    def preview(points, ips, **more):  # noqa: ANN001, ANN003, ANN202
        r = client.post(f"{URL}/preview", headers=adm, json={
            "ips": ips, "direction": "destination", "name": "One", "point_ids": points} | more)
        assert r.status_code == 200, r.text
        return r.json()

    seen = preview([], [IP, "nonsense!"])               # nothing connected: still shows the shape
    assert seen["invalid"] == ["nonsense!"] and seen["items"][0]["connected"] is False
    assert seen["items"][0]["expression"] == "(ip.dst in {1.2.3.4/32})"
    fg, point = _point(client, adm), _point(client, adm, "cf_network", condition='cf.colo.name ne "test"')
    _block(client, adm, [point], ip=IP, direction="destination", name="One")
    _block(client, adm, [point], ip="1.2.3.9", direction="destination", name="Two")
    item, = preview([fg, point], [IP2, IP])["items"]    # with what the policy already has, once
    assert item["length"] == len(item["expression"]) and item["left_out"] == []
    _block(client, adm, [point], ip=IP2, direction="destination", name="One")
    service.run_all()
    assert {x["expression"].count("/32") for x in dev.policies_cf} == {1, 2}
    assert sorted(re.findall(r"[\d.]+/32", item["expression"])) == sorted(
        re.findall(r"[\d.]+/32", _expressions(dev)["VEYRS: One"][1]))
    assert _expressions(dev)["VEYRS: One"][1].startswith('(cf.colo.name ne "test" and ip.dst in {')


def test_the_same_address_under_another_name_is_refused(client, adm, dev):  # noqa: ANN001
    _block(client, adm, [])
    r = _block(client, adm, [], name="Another")
    assert r.status_code == 422 and "in the list as 'Campaign'" in r.text


def test_an_entry_that_does_not_fit_in_4000_characters_is_refused(client, adm, dev, monkeypatch):  # noqa: ANN001
    assert places.MAX_EXPR == 4000
    monkeypatch.setattr(places, "MAX_EXPR", 40)         # room for two addresses
    point = _point(client, adm, "cf_network")
    for ip, code in ((IP, 201), (IP2, 201), ("1.2.3.6", 422)):
        r = _block(client, adm, [point], ip=ip)
        assert r.status_code == code, r.text
    assert "more than 40 characters" in r.text and "another name" in r.text
    assert len(_list(client, adm)) == 2                 # refused means not saved
    seen = client.post(f"{URL}/preview", headers=adm, json={
        "ips": ["1.2.3.6"], "direction": "source", "name": "Campaign", "point_ids": [point]}).json()["items"][0]
    assert seen["left_out"] == ["1.2.3.6"]
    other = _block(client, adm, [point], ip="1.2.3.6", name="Other").json()["id"]
    assert _edit(client, adm, other, name="Campaign").status_code == 409
    assert next(r for r in _list(client, adm) if r["id"] == other)["name"] == "Other"


def test_who_asked_for_it_and_who_added_it_are_both_kept(client, adm, org_a, dev):  # noqa: ANN001
    op = user_headers(client, adm, org_a[1], ["ip-blocker"])
    assert client.post(f"{URL}/blocks", headers=op, json={"ip": IP, "direction": "source", "hours": 1, "reason": "abc",
                                                          "point_ids": []}).status_code == 422
    row = _block(client, op, [_point(client, adm)], requested_by="Ana, network team").json()
    assert (row["name"], row["requested_by"]) == ("Campaign", "Ana, network team") and row["created_by"]
    assert [r["ip"] for r in _list(client, op, q="network team")] == [IP]
    _edit(client, op, row["id"], requested_by="Luis", name="Campaign 2")
    service.run_all()
    log = client.get(f"{URL}/log", headers=op).json()
    by = {x["action"]: x for x in log["items"]}
    assert {"block", "edit", "applied", "point.create"} <= set(by) and log["total"] == len(log["items"])
    assert (by["block"]["requested_by"], by["block"]["name"]) == ("Ana, network team", "Campaign")
    assert (by["edit"]["requested_by"], by["edit"]["name"], by["edit"]["by"]) == ("Luis", "Campaign 2", row["created_by"])
    assert by["applied"]["requested_by"] == "Luis" and by["applied"]["by"] == service.ACTOR and by["block"]["at"]
    assert _edit(client, op, row["id"], requested_by="Luis").status_code == 200     # nothing changed: nothing recorded
    assert client.get(f"{URL}/log", headers=op).json()["total"] == log["total"]


def test_another_organization_does_not_see_the_log(client, adm, admin_b, dev):  # noqa: ANN001
    _block(client, adm, [])
    items = client.get(f"{URL}/log", headers=admin_b).json()["items"]
    assert not [x for x in items if IP in (x["what"] or "")]


# --------------------------------------------------------------------------
# the WAF rules of a zone
# --------------------------------------------------------------------------
RULE = {"name": "Login", "expression": 'http.request.uri.path eq "/login"', "action": "managed_challenge"}


def _waf(client, h) -> dict:  # noqa: ANN001
    r = client.get(f"{URL}/waf", headers=h)
    assert r.status_code == 200, r.text
    return r.json()


def test_a_waf_rule_is_added_changed_and_deleted_and_the_others_stay(client, adm, org_a, dev):  # noqa: ANN001
    theirs = {"id": "r0", "ref": "theirs", "description": "Theirs", "expression": "true", "action": "skip", "enabled": True}
    dev.rules = [dict(theirs)]
    assert _waf(client, adm) == {"items": []}                   # nothing connected: nothing to show
    zone = _point(client, adm, "cloudflare")
    _block(client, adm, [zone])
    service.run_all()
    seen = client.post(f"{URL}/waf/{zone}/rules", headers=adm, json=RULE)
    assert seen.status_code == 201, seen.text
    assert [(r["name"], r["ours"], r["editable"]) for r in seen.json()["rules"]] == [
        (places.RULE_NAME, True, False), ("Theirs", False, False), ("Login", True, True)]
    rule = seen.json()["rules"][2]["id"]
    assert client.put(f"{URL}/waf/{zone}/rules/{rule}", headers=adm, json=RULE | {"enabled": False}).status_code == 200
    assert (dev.rules[2]["enabled"], dev.rules[2]["ref"][:10]) == (False, places.WAF_REF)
    _aged(org_a)
    service.run_all()                                           # the job of the lists leaves it alone
    assert _waf(client, adm)["items"][0]["rules"][2]["enabled"] is False
    for other in ("r0", "r1", "nope"):                          # made elsewhere, made from the lists, not there
        assert client.put(f"{URL}/waf/{zone}/rules/{other}", headers=adm, json=RULE).status_code == 404
        assert client.delete(f"{URL}/waf/{zone}/rules/{other}", headers=adm).status_code == 404
    assert client.delete(f"{URL}/waf/{zone}/rules/{rule}", headers=adm).status_code == 200
    assert [r["id"] for r in dev.rules] == ["r1", "r0"] and dev.rules[1] == theirs
    log = client.get(f"{URL}/log", headers=adm, params={"q": "waf."}).json()["items"]
    assert [r["action"] for r in log if r["changes"]["result"] == "ok"] == ["waf.delete", "waf.update", "waf.create"]
    assert next(r for r in log if r["action"] == "waf.update" and r["changes"]["result"] == "ok")["changes"]["enabled"] \
        == {"from": True, "to": False}


def test_the_first_waf_rule_of_a_zone(client, adm, dev):  # noqa: ANN001
    zone = _point(client, adm, "cloudflare")
    assert client.post(f"{URL}/waf/{zone}/rules", headers=adm, json=RULE).status_code == 201
    assert [r["ref"].startswith(places.WAF_REF) for r in dev.rules] == [True]


def test_who_reads_and_who_writes_the_waf_rules(client, adm, admin_b, org_a, dev):  # noqa: ANN001
    zone = _point(client, adm, "cloudflare")
    op = user_headers(client, adm, org_a[1], ["ip-blocker"])
    assert [z["zone"] for z in _waf(client, op)["items"]] == ["example.com"]
    # An expression can stop everybody, also what is in the never-block list.
    assert client.post(f"{URL}/waf/{zone}/rules", headers=op, json=RULE).status_code == 403
    assert _waf(client, admin_b) == {"items": []}
    assert client.post(f"{URL}/waf/{zone}/rules", headers=admin_b, json=RULE).status_code == 404
    firewall = _point(client, adm)
    assert client.post(f"{URL}/waf/{firewall}/rules", headers=adm, json=RULE).status_code == 404
    assert dev.writes == []


def test_a_waf_connected_for_queries_is_only_read(client, adm, dev):  # noqa: ANN001
    dev.rules = [{"id": "w0", "ref": places.WAF_REF + "x", "description": "Old", "expression": "true", "action": "block"}]
    zone = _point(client, adm, "cloudflare", read_only=True)
    client.post(f"{URL}/points/{zone}/check", headers=adm)
    assert [r["name"] for r in _waf(client, adm)["items"][0]["rules"]] == ["Old"]
    for answer in (client.post(f"{URL}/waf/{zone}/rules", headers=adm, json=RULE),
                   client.put(f"{URL}/waf/{zone}/rules/w0", headers=adm, json=RULE),
                   client.delete(f"{URL}/waf/{zone}/rules/w0", headers=adm)):
        assert answer.status_code == 409 and places.READ_ONLY in answer.text
    assert dev.writes == []


def test_a_waf_rule_that_cloudflare_refuses_says_why_and_is_recorded(client, adm, dev):  # noqa: ANN001
    dev.rules = []
    zone = _point(client, adm, "cloudflare")
    refused = client.post(f"{URL}/waf/{zone}/rules", headers=adm, json=RULE | {"expression": "ip.src eq ("})
    assert refused.status_code == 422 and "could not parse" in refused.text
    dev.deaf = True                                             # says yes and does nothing
    unseen = client.post(f"{URL}/waf/{zone}/rules", headers=adm, json=RULE)
    assert unseen.status_code == 502 and "does not show it" in unseen.text
    log = client.get(f"{URL}/log", headers=adm, params={"q": "waf.create"}).json()["items"]
    assert len(log) == 2 and all(r["changes"]["result"] != "ok" for r in log)


def test_the_policies_of_an_account_are_listed_whoever_made_them(client, adm, org_a, dev):  # noqa: ANN001
    dev.policies_cf = [{"id": "p1", "ref": "theirs", "description": "Theirs", "expression": "(ip.dst in {1.2.3.9})",
                        "action": "block", "enabled": True}]
    account = _point(client, adm, "cf_network", read_only=True)
    assert client.post(f"{URL}/points/{account}/check", headers=adm).json()["last_error"] is None
    op = user_headers(client, adm, org_a[1], ["ip-blocker"])
    seen = client.get(f"{URL}/waf", headers=op, params={"kind": "cf_network"}).json()["items"]
    assert [(z["account_id"], [r["name"] for r in z["rules"]]) for z in seen] == [(ACCOUNT, ["Theirs"])]
    assert _waf(client, op) == {"items": []}                    # the zones are the other page
    assert client.post(f"{URL}/waf/{account}/rules", headers=adm, json=RULE).status_code == 404
    assert dev.writes == []
