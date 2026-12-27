"""The devices that enforce a block. Ported from SATOM's IP blocking.

**FortiGate, source**: the FortiOS quarantine (``monitor/user/banned``). The
address is dropped at once, nothing changes in the configuration, and the
FortiGate lifts it at the expiry even if VEYRS is down.

**FortiGate, destination**: the quarantine only looks at the source, so a
destination goes into an address group, :data:`GROUP`, that a deny policy uses.
The administrator creates both once (VEYRS never creates its own enforcement
point); VEYRS keeps the members. FortiOS has no expiry for a group member:
VEYRS removes it.

**OPNsense**: one alias per direction, :data:`ALIASES`, that a block rule uses. As
above, the administrator creates both once and VEYRS keeps the members and
removes them at the expiry.

**Cloudflare zone**: ONE custom WAF rule per zone (:data:`RULE_REF`), whose expression
stops matching each entry at its expiry. No other rule is touched. Cloudflare
knows the visitor's address and the name of the site, never the address of the
server: a source is an address, a destination is a site. The administrator can also
write whole rules of the zone from VEYRS (:data:`WAF_REF`, one per rule); the rules made
anywhere else are only read.

**Cloudflare account** (Network Firewall, "Firewall policies" in its dashboard; paid):
packet rules for the whole account, with no zone. One policy per direction and name of
the entries, :func:`policy_ref`; no other policy is touched. It has no clock, so VEYRS
removes an address at its expiry, and it takes IPv4 only.

HTTP 200 is a receipt, not an outcome: every write is read back.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import ipaddress
import re
import uuid
from collections.abc import Iterable
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from ...services import net_guard, outbound_proxy, trust_store

GROUP = "VEYRS-blocked-destinations"
PREFIX = "VEYRS-"
#: Clock difference tolerated between VEYRS and a FortiGate, seconds.
SKEW = 120

#: OPNsense: direction -> (alias, how the pf rule that uses it says so)
ALIASES = {"source": ("VEYRS_blocked_sources", "from"), "destination": ("VEYRS_blocked_destinations", "to")}

CF_API = "https://api.cloudflare.com/client/v4"
RULE_REF = "veyrs_ip_blocking"
RULE_NAME = "VEYRS IP blocking - managed by VEYRS, do not edit"
#: Public DNS: the resolver of the host may give an internal answer.
DNS_API = "https://cloudflare-dns.com/dns-query"
PHASE = "http_request_firewall_custom"
NET_PHASE = "magic_transit"
NET_REF = "veyrs_ip_"
#: The WAF rules an administrator writes in VEYRS, and what they may do with a request.
WAF_REF = "veyrs_waf_"
WAF_ACTIONS = ("block", "managed_challenge", "js_challenge", "challenge")
# shortcut: Cloudflare allows 4,096 characters per rule, about 200 IPv4
# addresses; move to a Cloudflare List when a zone needs more.
MAX_EXPR = 4000
READ_ONLY = "this connection only allows queries"
#: `cf.colo.name ne "test"`, more than one joined with "and". No "or" and no brackets:
#: they would make the policy match traffic that goes to none of the addresses.
CONDITION = re.compile(r'[a-z][a-z0-9_.]* (eq|ne) ("[\w .:-]*"|\d+)( and [a-z][a-z0-9_.]* (eq|ne) ("[\w .:-]*"|\d+))*')

#: Test seam: a transport used instead of the network.
_transport: httpx.BaseTransport | None = None


class PlaceError(RuntimeError):
    """A refusal in the device's own words. Never carries the token."""

    def __init__(self, message: str, status: int = 0) -> None:
        super().__init__(message[:500])
        self.status = status


def _send(method: str, url: str, auth: str | None, *, verify: bool = True, params: dict | None = None,
          body: Any = None, accept: str = "application/json") -> tuple[int, Any]:
    if _transport is None:
        try:
            net_guard.check_url(url)
        except net_guard.OutboundBlocked as exc:
            raise PlaceError(f"refused by the outbound policy: {exc}") from None
    try:
        with httpx.Client(timeout=httpx.Timeout(15.0, connect=5.0),
                          headers={"Accept": accept} | ({"Authorization": auth} if auth else {}),
                          **outbound_proxy.client_kwargs(trust_store.httpx_verify(verify), _transport,
                                                         guard=True)) as c:
            r = c.request(method, url, params=params, json=body)
    except httpx.HTTPError as exc:
        raise PlaceError(f"no answer ({exc.__class__.__name__})") from None
    try:
        return r.status_code, r.json()
    except ValueError:
        return r.status_code, None


def _may(device: Any, method: str) -> None:
    if device.read_only and method != "GET":
        raise PlaceError(READ_ONLY)


def norm(ip: Any) -> str:
    return str(ipaddress.ip_address(str(ip)))


#: The last label starts with a letter, so an address is never a site.
_SITE = re.compile(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]")


def is_site(target: str) -> bool:
    return bool(_SITE.fullmatch(target))


def parse_target(text: str) -> str:
    """An address or the name of a site, as it is stored. ``https://a.example/`` is
    accepted for a site; one page of it is not. ValueError when it is neither."""
    text = text.strip()
    try:
        return norm(text)
    except ValueError:
        pass
    url = urlsplit(text if "://" in text else f"//{text}")
    host = (url.hostname or "").rstrip(".").encode("idna").decode()
    if not is_site(host) or url.path not in ("", "/") or url.query:
        raise ValueError("neither an address nor a site")
    return host


def can(point: Any, direction: str, target: str) -> bool:
    """Whether VEYRS is able to block it on this device."""
    if point.read_only:
        return False
    if is_site(target):
        return point.kind == "cloudflare" and direction == "destination" and f".{target}".endswith(f".{point.zone}")
    if point.kind == "cf_network":
        return ":" not in target
    return point.kind != "cloudflare" or direction == "source"


# ---------------------------------------------------------------------------
# FortiGate
# ---------------------------------------------------------------------------
class FortiGate:
    """REST API administrator token, ``Authorization: Bearer``."""

    read_only = False

    #: IP version -> (address table, group table, address field, policy field)
    TABLES = {4: ("address", "addrgrp", "subnet", "dstaddr"),
              6: ("address6", "addrgrp6", "ip6", "dstaddr6")}

    def __init__(self, base_url: str, token: str, *, vdom: str | None = None, verify: bool = True) -> None:
        self.base, self.token, self.vdom, self.verify = base_url.rstrip("/"), token, vdom, verify

    def call(self, method: str, path: str, body: Any = None, **params: str) -> Any:
        _may(self, method)
        if self.vdom:
            params["vdom"] = self.vdom
        status, data = _send(method, f"{self.base}/api/v2/{path}", f"Bearer {self.token}", verify=self.verify,
                             params=params or None, body=body)
        if status in (401, 403):
            raise PlaceError(f"HTTP {status}: the token is not valid here, its admin profile does not "
                             "allow this, or VEYRS is not one of its trusted hosts", status)
        if status >= 400 or not isinstance(data, dict) or data.get("status") == "error":
            why = data.get("cli_error") or data.get("error") if isinstance(data, dict) else ""
            raise PlaceError(f"HTTP {status} on {path.split('?')[0]}" + (f": {why}" if why else ""), status)
        return data.get("results")

    # --- source: quarantine -------------------------------------------------
    def banned(self) -> dict[str, dict]:
        """{address: {"expires": epoch or None for a permanent ban, "by": source}}"""
        rows = self.call("GET", "monitor/user/banned")
        if not isinstance(rows, list):
            raise PlaceError("the quarantine list has an unknown shape")
        return {norm(r["ip_address"]): {"expires": r.get("expires") or None, "by": str(r.get("source") or "")}
                for r in rows if r.get("ip_address")}

    def ban(self, ip: str, seconds: float | None) -> None:
        # 0 seconds is a PERMANENT ban on FortiOS: only on purpose (None).
        self.call("POST", "monitor/user/banned/add_users",
                  {"ip_addresses": [ip], "expiry": 0 if seconds is None else max(60, int(seconds))})

    def unban(self, ip: str) -> None:
        self.call("POST", "monitor/user/banned/clear_users", {"ip_addresses": [ip]})

    # --- destination: the group a deny policy uses ----------------------------
    def members(self, version: int) -> list[str] | None:
        """The group's members, or None when the group does not exist."""
        try:
            rows = self.call("GET", f"cmdb/firewall/{self.TABLES[version][1]}/{GROUP}")
        except PlaceError as exc:
            if exc.status == 404:
                return None
            raise
        return [m["name"] for m in rows[0].get("member") or []]

    def deny_policy(self, version: int) -> dict:
        """{"id": the enabled deny policy that uses the group or None, "above": enabled
        allow policies that are evaluated before it}"""
        field, above = self.TABLES[version][3], 0
        for p in self.call("GET", "cmdb/firewall/policy",
                           format=f"policyid|status|action|{field}") or []:
            if p.get("status") != "enable":
                continue
            if p.get("action") == "deny" and any(a.get("name") == GROUP for a in p.get(field) or []):
                return {"id": p["policyid"], "above": above}
            above += p.get("action") == "accept"
        return {"id": None, "above": above}

    def set_destinations(self, version: int, ips: list[str]) -> None:
        """Make VEYRS's members of the group exactly *ips*. Members an administrator
        added by hand are kept. Zero writes when it already holds them."""
        table, group, field, _policy = self.TABLES[version]
        have = self.members(version)
        if have is None:
            if not ips:
                return
            raise PlaceError(f"the address group '{GROUP}' does not exist on this FortiGate"
                             + (" for IPv6" if version == 6 else "") + ": see Settings > IP blocking")
        want = {PREFIX + ip.replace(":", "."): ip for ip in ips}
        ours = {m for m in have if m.startswith(PREFIX)}
        if ours == set(want):
            return
        for name in sorted(set(want) - ours):
            value = {"name": name, field: f"{want[name]}/{32 if version == 4 else 128}",
                     "comment": "Managed by VEYRS IP blocking"}
            try:
                self.call("GET", f"cmdb/firewall/{table}/{quote(name, safe='')}")
            except PlaceError as exc:
                if exc.status != 404:
                    raise
                self.call("POST", f"cmdb/firewall/{table}", value)
        # FortiOS refuses an empty group: its built-in 'none' object matches nothing.
        keep = [m for m in have if m not in ours and m != "none"] + sorted(want)
        self.call("PUT", f"cmdb/firewall/{group}/{GROUP}", {"member": [{"name": m} for m in keep or ["none"]]})
        if {m for m in self.members(version) or [] if m.startswith(PREFIX)} != set(want):
            raise PlaceError(f"the FortiGate accepted the change but '{GROUP}' does not show it")
        for name in ours - set(want):
            try:
                self.call("DELETE", f"cmdb/firewall/{table}/{quote(name, safe='')}")
            except PlaceError:
                pass            # out of the group: the leftover object blocks nothing


# ---------------------------------------------------------------------------
# OPNsense
# ---------------------------------------------------------------------------
class OPNsense:
    """``token`` is ``key:secret``, as OPNsense issues them."""

    read_only = False

    def __init__(self, base_url: str, token: str, *, verify: bool = True) -> None:
        self.base, self.verify = base_url.rstrip("/"), verify
        self.auth = "Basic " + base64.b64encode(token.encode()).decode()

    def call(self, method: str, path: str, body: Any = None) -> Any:
        _may(self, method)
        status, data = _send(method, f"{self.base}/api/{path}", self.auth, verify=self.verify, body=body)
        if status in (401, 403):
            raise PlaceError(f"HTTP {status}: the API key is not valid here, or its user lacks the privileges "
                             "'Diagnostics: PF Table IP addresses' and 'Diagnostics: Firewall statistics'", status)
        if status >= 400 or not isinstance(data, (dict, list)):
            raise PlaceError(f"HTTP {status} on {path}", status)
        return data

    def members(self, direction: str) -> list[Any] | None:
        """The networks in the alias now, or None when the alias does not exist."""
        alias = ALIASES[direction][0]
        if alias not in self.call("GET", "firewall/alias_util/aliases"):
            return None
        out = []
        for row in self.call("GET", f"firewall/alias_util/list/{alias}").get("rows") or []:
            try:
                out.append(ipaddress.ip_network(row["ip"]))
            except ValueError:
                pass            # "!network", an exception somebody added
        return out

    def rule(self, direction: str, version: int) -> str | None:
        """The loaded block rule that uses the alias, as pf prints it. Without "quick" a
        later rule could still let the traffic through, so it does not count."""
        alias, word = ALIASES[direction]
        data = self.call("GET", "diagnostics/firewall/pf_statistics/rules")
        rules = data.get("rules") if isinstance(data, dict) else None
        for line in (rules or {}).get("filter rules") or []:
            text = line.partition(" label ")[0].partition(" ")[2]
            if re.match(rf"block\b.*\bquick\b.*\b{word} <{alias}(:\d+)?>", text) \
                    and (" inet6 " if version == 4 else " inet ") not in text:
                return text[:200]
        return None

    def sync(self, direction: str, want: set[str], drop: set[str]) -> set[str]:
        """Put *want* in the alias and take *drop* out. Returns which of them it holds
        afterwards. Every other member stays. Zero writes when there is nothing to change."""
        alias = ALIASES[direction][0]

        def held() -> set[str] | None:
            nets = self.members(direction)
            return None if nets is None else {
                ip for ip in want | drop if any(ipaddress.ip_address(ip) in n for n in nets)}

        have = held()
        if have is None:
            if want:
                raise PlaceError(f"the alias '{alias}' does not exist on this OPNsense: see Settings > IP blocking")
            return set()
        # shortcut: one request per address, OPNsense has no bulk call that leaves the
        # rest of the alias alone.
        todo = [("add", ip) for ip in sorted(want - have)] + [("delete", ip) for ip in sorted((drop - want) & have)]
        for what, ip in todo:
            answer = self.call("POST", f"firewall/alias_util/{what}/{alias}", {"address": ip})
            if answer.get("status") != "done":
                raise PlaceError(f"OPNsense did not {what} {ip}: {answer.get('status_msg') or answer.get('status')}")
        return (held() or set()) if todo else have


# ---------------------------------------------------------------------------
# Cloudflare
# ---------------------------------------------------------------------------
def _z(at: dt.datetime) -> str:
    return at.strftime("%Y-%m-%dT%H:%M:%SZ")


def _hourly(since: dt.datetime, groups: Iterable[tuple[str, dict, int]]) -> dict[str, list[int]]:
    """``{key: 24 numbers, one per hour from since}`` of ``(key, dimensions, n)``."""
    out: dict[str, list[int]] = {}
    for key, dimensions, n in groups:
        hour = (dt.datetime.fromisoformat(dimensions["datetimeHour"]) - since) // dt.timedelta(hours=1)
        if 0 <= hour < 24:
            out.setdefault(key, [0] * 24)[hour] += n
    return out


class Cloudflare:
    """The custom rules of one zone."""

    read_only = False
    phase = PHASE

    def __init__(self, zone: str, token: str) -> None:
        self.zone, self.token = zone, token
        self._id: str | None = None

    def scope(self) -> str:
        return f"/zones/{self.zone_id()}"

    def call(self, method: str, path: str, body: Any = None, **params: str) -> Any:
        _may(self, method)
        status, data = _send(method, CF_API + path, f"Bearer {self.token}", params=params or None, body=body)
        if status >= 400 or not isinstance(data, dict) or data.get("errors"):
            errors = data.get("errors") if isinstance(data, dict) else None
            raise PlaceError(f"HTTP {status}: " + ("; ".join(
                str(e.get("message", "")) for e in errors or [] if isinstance(e, dict)) or "no detail"), status)
        return data.get("result")

    def zone_id(self) -> str:
        if self._id is None:
            rows = self.call("GET", "/zones", name=self.zone)
            if not rows:
                raise PlaceError(f"the token cannot see a zone named '{self.zone}'")
            self._id = rows[0]["id"]
        return self._id

    def ranges(self) -> list[str]:
        """Cloudflare's own networks: blocking one cuts everybody who comes through it."""
        nets = self.call("GET", "/ips") or {}
        return (nets.get("ipv4_cidrs") or []) + (nets.get("ipv6_cidrs") or [])

    def _ruleset(self) -> dict | None:
        try:
            return self.call("GET", f"{self.scope()}/rulesets/phases/{self.phase}/entrypoint")
        except PlaceError as exc:
            if exc.status == 404:           # it has no rule yet
                return None
            raise

    def rules(self) -> list[dict]:
        """Every rule there, whoever wrote it, for a person to read."""
        return [{"id": r["id"], "name": r.get("description") or "", "action": r.get("action") or "",
                 "enabled": r.get("enabled", True), "expression": r.get("expression") or "",
                 "ours": str(r.get("ref") or "").startswith((RULE_REF, NET_REF, WAF_REF)),
                 "editable": str(r.get("ref") or "").startswith(WAF_REF)}
                for r in (self._ruleset() or {}).get("rules") or []]

    def _graphql(self, scope: str, fields: str, **variables: Any) -> dict:
        """Analytics. A POST that changes nothing, so a connection for queries may send it."""
        kinds = {"since": "Time!", "tag": "string!", "rule": "string", "ips": "[string!]", "sites": "[string!]"}
        query = "query(%s){viewer{x:%s{%s}}}" % (", ".join(f"${k}:{kinds[k]}" for k in variables), scope, fields)
        status, data = _send("POST", f"{CF_API}/graphql", f"Bearer {self.token}",
                             body={"query": query, "variables": variables})
        found = ((data.get("data") or {}).get("viewer") or {}).get("x") if isinstance(data, dict) else None
        if not found:
            errors = (data.get("errors") if isinstance(data, dict) else None) or [{}]
            why = str(errors[0].get("message") or f"HTTP {status}")
            raise PlaceError("the token has no permission to read analytics"
                             if (errors[0].get("extensions") or {}).get("code") == "authz" else why, status)
        return found[0]

    def activity(self, since: dt.datetime, rule: str | None, targets: list[str]
                 ) -> tuple[dict[str, list[int]], dict[str, list[int]]]:
        """Requests in each hour from *since* to now, 24 numbers:
        ``({rule: [n, …]}, {address or site: [n, …]})``. What stopped nothing is absent."""
        events = "firewallEventsAdaptiveGroups(limit:9999,filter:{datetime_geq:$since%s}){count dimensions{datetimeHour %s}}"
        ask, values = "rules:" + events % ("", "ruleId"), {}
        for alias, field, some in (("ips", "clientIP", [x for x in targets if not is_site(x)]),
                                   ("sites", "clientRequestHTTPHost", [x for x in targets if is_site(x)])):
            if rule and some:
                ask += f" {alias}:" + events % (f",ruleId:$rule,{field}_in:${alias}", field)
                values |= {alias: some, "rule": rule}
        data = self._graphql("zones(filter:{zoneTag:$tag})", ask, since=_z(since), tag=self.zone_id(), **values)

        def of(name: str, field: str, key: Any = str) -> dict[str, list[int]]:
            return _hourly(since, ((key(g["dimensions"][field]), g["dimensions"], g["count"]) for g in data.get(name) or []))
        return of("rules", "ruleId"), of("ips", "clientIP", norm) | of("sites", "clientRequestHTTPHost", str.lower)

    def write_rule(self, rule_id: str | None, want: dict | None) -> dict | None:
        """Add a WAF rule (no *rule_id*), change one, or delete it (no *want*), and read it
        back. Returns the rule as it was. Only a rule with :data:`WAF_REF` is touched."""
        ruleset = self._ruleset()
        path = f"{self.scope()}/rulesets"
        old = next((r for r in (ruleset or {}).get("rules") or [] if r["id"] == rule_id), None)
        if rule_id and not (old and str(old.get("ref") or "").startswith(WAF_REF)):
            raise PlaceError("VEYRS has no such rule there: it only changes the rules made in VEYRS", 404)
        ref = old["ref"] if old else WAF_REF + uuid.uuid4().hex[:24]
        if want is None:
            self.call("DELETE", f"{path}/{ruleset['id']}/rules/{rule_id}")
        elif old:
            self.call("PATCH", f"{path}/{ruleset['id']}/rules/{rule_id}", {**want, "ref": ref})
        elif ruleset:
            self.call("POST", f"{path}/{ruleset['id']}/rules", {**want, "ref": ref})
        else:
            self.call("PUT", f"{path}/phases/{self.phase}/entrypoint", {"rules": [{**want, "ref": ref}]})
        now = next((r for r in (self._ruleset() or {}).get("rules") or [] if r.get("ref") == ref), None)
        if (now is not None) if want is None else (now is None or any(now.get(k) != v for k, v in want.items())):
            raise PlaceError("Cloudflare accepted the change but does not show it")
        return old

    @staticmethod
    def _mine(ruleset: dict | None) -> dict | None:
        return next((r for r in (ruleset or {}).get("rules") or [] if r.get("ref") == RULE_REF), None)

    def sync(self, entries: list[tuple[str, dt.datetime | None]]) -> tuple[str | None, list[str]]:
        """Make VEYRS's rule hold exactly *entries* and read it back. Returns its id and
        the ones that did not fit. Zero writes when it already does."""
        expression, left_out = render(entries)
        ruleset = self._ruleset()
        rule = self._mine(ruleset)
        path = f"/zones/{self.zone_id()}/rulesets"
        want = {"action": "block", "ref": RULE_REF, "description": RULE_NAME, "enabled": True,
                "expression": expression}
        if (rule and all(rule.get(k) == v for k, v in want.items())) or not (rule or expression):
            return rule and rule["id"], left_out
        if not expression:
            self.call("DELETE", f"{path}/{ruleset['id']}/rules/{rule['id']}")
        elif rule:
            self.call("PATCH", f"{path}/{ruleset['id']}/rules/{rule['id']}", want)
        elif ruleset:
            # First: a later "skip" rule of the zone must not let the address in.
            self.call("POST", f"{path}/{ruleset['id']}/rules", {**want, "position": {"index": 1}})
        else:
            self.call("PUT", f"{path}/phases/{PHASE}/entrypoint", {"rules": [want]})
        rule = self._mine(self._ruleset()) or {}
        if (rule.get("expression") or "") != expression:
            raise PlaceError("the rule read back from Cloudflare is not the one VEYRS sent")
        return rule.get("id"), left_out


def policy_ref(direction: str, name: str) -> str:
    return NET_REF + hashlib.sha256(f"{direction}|{name}".encode()).hexdigest()[:24]


class CloudflareNetwork(Cloudflare):
    """The firewall policies of an account. *condition*: see ``IpBlockPoint``."""

    phase = NET_PHASE

    def __init__(self, account_id: str, token: str, *, condition: str | None = None) -> None:
        super().__init__("", token)
        self.account_id, self.condition = account_id, condition

    def scope(self) -> str:
        return f"/accounts/{self.account_id}"

    def activity(self, since: dt.datetime, rule: str | None, targets: list[str]
                 ) -> tuple[dict[str, list[int]], dict[str, list[int]]]:
        """Packets in each hour, by policy only."""
        data = self._graphql("accounts(filter:{accountTag:$tag})", "rules:magicFirewallSamplesAdaptiveGroups("
                             "limit:9999,filter:{datetime_geq:$since}){sum{packets} dimensions{datetimeHour ruleId}}",
                             since=_z(since), tag=self.account_id)
        return _hourly(since, ((g["dimensions"]["ruleId"], g["dimensions"], g["sum"]["packets"])
                               for g in data["rules"])), {}

    def sync_policies(self, groups: dict[tuple[str, str], tuple[bool, list[str]]]
                      ) -> tuple[dict[tuple[str, str], str], set[tuple[str, str, str]]]:
        """Make VEYRS's policies exactly *groups*, ``{(direction, name): (is it on, addresses)}``,
        and read them back. Returns the id of each, and ``(direction, name, address)`` of
        what did not fit. Zero writes when there is nothing to change."""
        want, left_out = {}, set()
        for (direction, name), (on, ips) in groups.items():
            expression, left = render_policy(ips, direction, self.condition)
            left_out |= {(direction, name, ip) for ip in left}
            ref = policy_ref(direction, name)
            want[ref] = {"action": "block", "ref": ref, "description": f"VEYRS: {name}", "enabled": on,
                         "expression": expression}

        def held(ruleset: dict | None) -> dict[str, dict]:
            return {r["ref"]: r for r in (ruleset or {}).get("rules") or []
                    if str(r.get("ref") or "").startswith(NET_REF)}

        def differ(have: dict[str, dict]) -> list[str]:
            return [ref for ref, w in want.items() if any((have.get(ref) or {}).get(k) != v for k, v in w.items())]

        ruleset = self._ruleset()
        have, path = held(ruleset), f"{self.scope()}/rulesets"
        todo, extra = differ(have), have.keys() - want.keys()
        for ref in todo:
            if ref in have:
                self.call("PATCH", f"{path}/{ruleset['id']}/rules/{have[ref]['id']}", want[ref])
            elif ruleset:
                # First: an earlier policy that lets the traffic through would win.
                self.call("POST", f"{path}/{ruleset['id']}/rules", {**want[ref], "position": {"index": 1}})
            else:
                ruleset = self.call("POST", path, {"name": "Firewall policies", "kind": "root", "phase": self.phase,
                                                   "rules": [want[ref]]})
        for ref in extra:
            self.call("DELETE", f"{path}/{ruleset['id']}/rules/{have[ref]['id']}")
        if todo or extra:
            have = held(self._ruleset())
            if differ(have) or have.keys() - want.keys():
                raise PlaceError("the policies read back from Cloudflare are not the ones VEYRS sent")
        return {key: have[policy_ref(*key)]["id"] for key in groups}, left_out


def bypassed(site: str, ranges: list[str]) -> str:
    """Why Cloudflare never sees the visitors of this site, or ''. The token cannot read
    the zone's DNS, so this asks public DNS.
    shortcut: a "DNS only" name that points to another customer of Cloudflare looks
    proxied; read the record itself when the token gets DNS read."""
    status, data = _send("GET", DNS_API, None, params={"name": site, "type": "A"}, accept="application/dns-json")
    if status != 200 or not isinstance(data, dict) or data.get("Status") not in (0, 3):
        raise PlaceError(f"public DNS did not answer (HTTP {status})")
    ips = [ipaddress.ip_address(a["data"]) for a in data.get("Answer") or [] if a.get("type") == 1]
    if not ips:
        return "it does not exist in public DNS, check the name"
    if any(ip in ipaddress.ip_network(n) for ip in ips for n in ranges):
        return ""
    return "its DNS record does not go through Cloudflare ('DNS only'), so its visitors never reach the rule"


def render(entries: list[tuple[str, dt.datetime | None]]) -> tuple[str, list[str]]:
    """``(expression, entries that did not fit)``. Expiries are rounded UP to the
    hour to share one clause; the job removes the address at its own minute. None
    has no end.
    Earlier entries win the space, so a new block never pushes a live one out."""
    buckets: dict[tuple[bool, int], list[str]] = {}       # (is it a site, end; 0: no end)
    left_out = []

    def expr() -> str:
        return " or ".join("(%s in {%s}%s)" % (
            "lower(http.host)" if site else "ip.src", " ".join(f'"{x}"' if site else x for x in targets),
            f" and http.request.timestamp.sec lt {exp}" if exp else "")
                           for (site, exp), targets in sorted(buckets.items()))

    for target, expires in entries:
        key = is_site(target), int(-(-expires.timestamp() // 3600) * 3600) if expires else 0
        buckets.setdefault(key, []).append(target)
        if len(expr()) > MAX_EXPR:
            buckets[key].pop()
            if not buckets[key]:
                del buckets[key]
            left_out.append(target)
    return expr(), left_out


def render_policy(ips: list[str], direction: str, condition: str | None) -> tuple[str, list[str]]:
    """``(expression, addresses that did not fit)`` of one firewall policy of an account."""
    field = "ip.src" if direction == "source" else "ip.dst"

    def expr(some: list[str]) -> str:
        return "(%s%s in {%s})" % (f"{condition} and " if condition else "", field, " ".join(f"{ip}/32" for ip in some))

    fit, left_out = [], []
    for ip in ips:
        (fit if len(expr([*fit, ip])) <= MAX_EXPR else left_out).append(ip)
    return expr(fit), left_out
