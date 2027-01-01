"""The judgement itself: DNS questions and connections in, findings with reasons out.

Pure (no database, no network), so the hourly job, the one-time file and the
tests run the very same code. Three steps: ``Fold`` sums the day per device
and name, the caller looks up what ``Fold`` asks for (threat lists, address
ranges, names already known), ``analyze`` turns it into findings.

Every finding is one device and one subject with a list of reasons. A reason
has points and a sentence with its numbers; the score is their sum (0-100) and
nothing else, so a person can redo it. Nothing here is a verdict.
"""
from __future__ import annotations

import collections
import dataclasses
import functools
import ipaddress
import math
import statistics
from typing import Any, Iterable

from ...i18n import N_, gettext
from .catalogue import COMMON_PAIRS, ORDINARY, PRIVATE_SUFFIXES, RESOLVERS, SERVICE_OF

HIGH, MEDIUM, LOW = 70, 40, 20

#: code -> the sentence. The API translates it and fills in the numbers.
REASONS: dict[str, str] = {
    "threat": N_("The name or address is on a threat list: {source}."),
    "vendor_threat": N_("The DNS server or firewall itself calls it dangerous: {what}."),
    "denied": N_("Your organization never allows it: {why}."),
    "tor": N_("It belongs to {service}, which hides who is talking to whom."),
    "vpn": N_("It belongs to {service}, a VPN: what goes through it, no company control can see."),
    "proxy": N_("It belongs to {service}, a proxy or anonymizer."),
    "remote": N_("It belongs to {service}: somebody outside can control the computer with it."),
    "tunnel": N_("It belongs to {service}, which opens a way from the Internet into the network."),
    "dyndns": N_("It is a dynamic name of {service}: anybody can create one in a minute and move it every day."),
    "mining": N_("It belongs to {service}, a crypto mining pool."),
    "doh": N_("It belongs to {service}, a DNS service outside the company: names asked there do not appear in your DNS logs."),
    "doh_use": N_("It connected to {service} directly ({how}): names asked there do not appear in your DNS logs."),
    "outside_dns": N_("It asked DNS servers on the Internet directly (port 53) instead of the company's: {service}."),
    "tunnelling": N_("{names} different names below one domain, {length} characters long on average: DNS can carry hidden data this way."),
    "txt": N_("{percent} % of these questions ask for free text (TXT or NULL records), which normal programs seldom do."),
    "dga": N_("{names} names that look made by a machine, not by a person, for example {example}. Malware tries many of them until one answers."),
    "dga_failed": N_("{percent} % of them do not exist."),
    "nxdomain": N_("{count} questions for names that do not exist, in {domains} different domains ({percent} % of all it asked)."),
    "beacon": N_("Very regular: every {every}, {count} times, day and night the same. People do not work like that; programs do."),
    "new": N_("Nobody in your organization asked for this domain before {day}."),
    "country": N_("The address is registered in {country}, which your organization marked: {why}."),
    "ip_tor": N_("The address is a Tor exit: whoever uses it hides where they are."),
    "ip_vpn": N_("The address belongs to a provider that rents its network to VPN services."),
    "vpn_port": N_("Port {port}, which VPN programs use."),
    "ip_hosting": N_("The address belongs to a hosting provider, not to a company or a home."),
    "inbound": N_("{count} connections from {addresses} addresses like this were let in."),
    "signin": N_("Somebody signed in successfully from there: {users}."),
    "answer_country": N_("The name leads to an address registered in {country}, which your organization marked: {why}."),
    "answer_tor": N_("The name leads to an address that is a Tor exit."),
    "blocked": N_("Every attempt was blocked, so nothing got through."),
    "few": N_("Only {count} times: maybe somebody just opened its web page."),
    "common": N_("{devices} devices do the same: probably something your organization uses."),
    "common_threat": N_("{devices} devices ask for it: perhaps the list is wrong, perhaps many are affected. Look at one of them."),
}


def reason_text(reason: dict, locale: str | None = None) -> str:
    return gettext(REASONS[reason["code"]], locale, **reason.get("params") or {})


def severity_of(score: int) -> str:
    return "high" if score >= HIGH else "medium" if score >= MEDIUM else "low" if score >= LOW else "info"


# --------------------------------------------------------------------------
# names
# --------------------------------------------------------------------------
#: shortcut: a rule of thumb instead of the Public Suffix List (300 kB to ship and renew): `co.uk`, `com.mx`
#: and the like are known by shape. Load the real list if names below rarer suffixes get grouped wrongly.
_SECOND_LEVEL = frozenset("ac co com edu gob gov go gouv gub ltd mil net ne nom or org plc sch".split())


def suffixes(name: str) -> Iterable[str]:
    """The name and every domain above it: a.b.c -> a.b.c, b.c, c."""
    while name:
        yield name
        _, _, name = name.partition(".")


def registrable(name: str) -> str:
    """What somebody registered: www.shop.example.co.uk -> example.co.uk."""
    labels = name.split(".")
    if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL:
        return ".".join(labels[-3:])
    # below a dynamic-DNS service every name is somebody else's
    if len(labels) > 2 and SERVICE_OF.get(".".join(labels[-2:]), ("",))[0] == "dyndns":
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def is_local(name: str) -> bool:
    return "." not in name or name.rsplit(".", 1)[1] in PRIVATE_SUFFIXES or name.endswith("fritz.box")


def is_ordinary(name: str) -> bool:
    return any(s in ORDINARY for s in suffixes(name))


def service_of(name: str) -> tuple[str, str, str] | None:
    """(category, label, matched domain) of a known service."""
    for s in suffixes(name):
        hit = SERVICE_OF.get(s)
        if hit:
            return hit[0], hit[1], s
    return None


def machine_like(domain: str) -> int:
    """0-100: how little the registered name looks like something a person chose.

    Counted, not learned: letter pairs that words do not have, few vowels, letters
    and digits mixed, length. 50 or more is "looks made by a machine".
    """
    label = domain.split(".")[0]
    if len(label) < 8 or label.startswith("xn--") or "-" in label:
        return 0
    letters = [c for c in label if c.isalpha()]
    digits = len(label) - len(letters)
    pairs = [a + b for a, b in zip(label, label[1:]) if a.isalpha() and b.isalpha()]
    odd = sum(p not in COMMON_PAIRS for p in pairs) / len(pairs) if pairs else 1.0
    vowels = sum(c in "aeiouy" for c in letters) / len(letters) if letters else 0.0
    points = min(60, int(odd * 120))
    points += 20 if vowels < 0.22 else 10 if vowels < 0.28 else 0
    changes = sum(a.isdigit() != b.isdigit() for a, b in zip(label, label[1:]))
    points += 20 if digits and changes >= 3 else 0
    points += 10 if len(label) >= 14 else 0
    return min(points, 100)


def entropy(text: str) -> float:
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in collections.Counter(text).values()) if n else 0.0


@functools.lru_cache(maxsize=65536)
def is_public(ip: str | None) -> bool:
    try:
        return bool(ip) and ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


# --------------------------------------------------------------------------
# folding a day
# --------------------------------------------------------------------------
_MAX_TIMES = 1500


class Pair:
    """One device asking for one name."""

    __slots__ = ("asked", "answered", "blocked", "failed", "text", "first", "last", "times", "answers", "threat")

    def __init__(self) -> None:
        self.asked = self.answered = self.blocked = self.failed = self.text = 0
        self.first = math.inf
        self.last = -math.inf
        self.times: list[int] = []
        self.answers: set[str] = set()
        self.threat: str | None = None

    @property
    def count(self) -> int:
        """Many logs write the question and the answer as two lines: that is one request."""
        return max(self.asked, self.answered, self.blocked)


class Fold:
    """The day so far. ``query`` per DNS line, ``connection`` per group of connections."""

    def __init__(self) -> None:
        self.pairs: dict[tuple[str, str], Pair] = {}
        #: what a line without a device said about a name (the answers of dnsmasq)
        self.names: dict[str, Pair] = {}
        self.servers: dict[str, set[str]] = collections.defaultdict(set)
        #: (device, server on the Internet) -> [count, first, last, blocked], from logs of the network
        self.outside: dict[tuple[str, str], list] = {}
        self.conns: list[dict] = []
        self.queries = 0

    def query(self, *, ts: float, device: str | None, name: str | None, qtype: str | None = None,
              answer: bool = False, rcode: str | None = None, blocked: bool = False,
              answers: Iterable[str] = (), threat: str | None = None, server: str | None = None,
              on_the_wire: bool = False) -> None:
        name = (name or "").strip().rstrip(".").lower()
        if not name or len(name) > 255:
            return
        self.queries += 1
        if device:
            p = self.pairs.setdefault((device, name), Pair())
            if server and server != device and not answer:
                self.servers[server].add(device)
                if on_the_wire and is_public(server):
                    o = self.outside.setdefault((device, server), [0, ts, ts, 0])
                    o[0], o[1], o[2], o[3] = o[0] + 1, min(o[1], ts), max(o[2], ts), o[3] + blocked
        else:
            p = self.names.setdefault(name, Pair())
        p.first, p.last = min(p.first, ts), max(p.last, ts)
        if answer:
            p.answered += 1
        else:
            p.asked += 1
        if len(p.times) < _MAX_TIMES:       # some logs have only the answers; the pair of one request is one beat
            p.times.append(int(ts))
        p.blocked += blocked
        p.failed += (rcode or "").upper() == "NXDOMAIN"
        p.text += (qtype or "").upper() in ("TXT", "NULL")
        if threat and not p.threat:
            p.threat = threat
        for a in answers:
            if len(p.answers) >= 8:
                break
            p.answers.add(a)

    def connection(self, *, first: float, last: float, count: int, src: str | None, dst: str | None,
                   port: int | None = None, allowed: bool = True, signin: bool = False,
                   user: str | None = None, host: str | None = None) -> None:
        self.conns.append({"first": first, "last": last, "count": count, "src": src, "dst": dst, "port": port,
                           "allowed": allowed, "signin": signin, "user": user, "host": host})

    def finish(self) -> None:
        """Give every device's pair what the lines without a device said about the name."""
        known = {(c["src"], c["dst"]) for c in self.conns if c["port"] == 53}
        for (device, server), (n, first, last, blocked) in self.outside.items():
            if (device, server) not in known:       # a traffic log already counted it
                self.connection(first=first, last=last, count=n, src=device, dst=server, port=53, allowed=blocked < n)
        self.outside.clear()
        for c in self.conns:
            if c["port"] == 53 and c["src"] and c["dst"]:
                self.servers[c["dst"]].add(c["src"])
        for (_, name), p in self.pairs.items():
            o = self.names.get(name)
            if o:
                p.answers |= set(list(o.answers)[:8])
                p.threat = p.threat or o.threat
                if o.blocked and not p.blocked:
                    p.blocked = p.count
                if o.failed and not p.failed:
                    p.failed = p.count

    def lookups(self) -> tuple[list[str], list[str], list[str]]:
        """(names, addresses of connections, addresses in answers) the caller has to look up."""
        names = list(dict.fromkeys(n for _, n in self.pairs if not is_local(n)))
        ends = collections.Counter()
        for c in self.conns:
            ends.update({ip: c["count"] for ip in (c["src"], c["dst"]) if is_public(ip)})
        answers = {a for (_, n), p in self.pairs.items() if not is_ordinary(n) for a in p.answers if is_public(a)}
        return names, [ip for ip, _ in ends.most_common()], sorted(answers)


# --------------------------------------------------------------------------
# judging
# --------------------------------------------------------------------------
@dataclasses.dataclass
class Rule:
    """One line of the organization's own list."""

    kind: str                       # allow | deny
    value: str                      # a domain, an address, a network, or a subject such as `out:vpn`
    device: str | None = None
    reason: str = ""

    def __post_init__(self) -> None:
        try:
            self.net = ipaddress.ip_network(self.value, strict=False)
        except ValueError:
            self.net = None

    def covers(self, subject: str, device: str | None) -> bool:
        if self.device and self.device != device:
            return False
        if self.net is None:
            return subject == self.value or subject.endswith("." + self.value)
        try:
            ip = ipaddress.ip_address(subject)
        except ValueError:
            return False
        return ip.version == self.net.version and ip in self.net


@dataclasses.dataclass
class Context:
    """What the caller found out about the names and addresses of the day."""

    day: str = ""
    rules: list[Rule] = dataclasses.field(default_factory=list)
    #: company DNS servers, by hand; the busy ones are recognized by themselves
    resolvers: set[str] = dataclasses.field(default_factory=set)
    #: ISO code -> the organization's reason
    countries: dict[str, str] = dataclasses.field(default_factory=dict)
    #: name or address -> [(indicator value, source)]
    threats: dict[str, tuple[str, str]] = dataclasses.field(default_factory=dict)
    #: address -> {"tor": True, "vpn": True, "hosting": True, "country": "XX"}
    addresses: dict[str, dict] = dataclasses.field(default_factory=dict)
    #: registrable domains never seen before the day; empty while still learning
    new_domains: set[str] = dataclasses.field(default_factory=set)


@dataclasses.dataclass
class Finding:
    device: str
    kind: str            # domain | pattern | network
    subject: str
    reasons: list[dict]
    count: int = 0
    blocked: int = 0
    first: float = math.inf
    last: float = -math.inf
    examples: list[dict] = dataclasses.field(default_factory=list)
    direction: str = "out"

    @property
    def score(self) -> int:
        return max(0, min(100, sum(r["points"] for r in self.reasons)))

    @property
    def severity(self) -> str:
        return severity_of(self.score)

    @property
    def answered(self) -> int:
        return max(0, self.count - self.blocked)


def _reason(code: str, points: int, **params: Any) -> dict:
    return {"code": code, "points": points, "params": params}


#: What a known service is worth on its own.
_SERVICE_POINTS = {"tor": 60, "mining": 60, "vpn": 40, "proxy": 45, "remote": 40, "tunnel": 45, "dyndns": 20, "doh": 25}
#: A program that is really used asks many times.
_FEW = {"vpn", "proxy", "remote", "tunnel"}
#: OpenVPN and WireGuard. Not IPsec: every mobile phone calls over WiFi with it.
_VPN_PORTS = {1194, 51820}
#: Reasons that say "somebody does something the company may not want": a block settles them.
_POLICY = {"vpn_port", "denied", *_SERVICE_POINTS, "country", "answer_country", "ip_vpn", "outside_dns", "doh_use"}


def _every(seconds: float) -> str:
    return f"{seconds:.0f} s" if seconds < 120 else f"{seconds / 60:.0f} min"


def _rhythm(times: list[int]) -> tuple[float, int] | None:
    """(seconds between questions, how many) when a machine keeps the beat for at least six hours."""
    beats: list[int] = []
    for t in sorted(times):
        if not beats or t - beats[-1] > 2:          # A and AAAA of one lookup are one beat
            beats.append(t)
    if len(beats) < 24 or beats[-1] - beats[0] < 6 * 3600:
        return None
    gaps = [b - a for a, b in zip(beats, beats[1:])]
    middle = statistics.median(gaps)
    if middle < 30 or sum(abs(g - middle) <= 0.1 * middle for g in gaps) < 0.85 * len(gaps):
        return None
    return middle, len(beats)


def _close(finding: Finding, devices: int, everybody: int) -> Finding:
    """The reasons that take points away."""
    if finding.count < 3 and len(finding.reasons) == 1 and finding.reasons[0]["code"] in _FEW:
        finding.reasons.append(_reason("few", -15, count=finding.count))
    policy = sum(r["points"] for r in finding.reasons if r["code"] in _POLICY)
    if finding.count and finding.blocked >= finding.count:
        rest = sum(r["points"] for r in finding.reasons) - policy
        finding.reasons.append(_reason("blocked", -round(policy * 0.5 + rest * 0.25)))
    codes = {r["code"] for r in finding.reasons}
    if devices >= 5 and devices >= 0.3 * everybody and "denied" not in codes:
        # Free lists hold about 0.2 % of the most used names (whole hosting companies): such a hit
        # goes from high to medium, never lower, because a real wave also touches many devices.
        if "threat" in codes:
            finding.reasons.append(_reason("common_threat", -20, devices=devices))
        elif policy:
            finding.reasons.append(_reason("common", -min(20, policy), devices=devices))
    return finding


def _example(name: str, p: Pair) -> dict:
    return {"value": name, "count": p.count, "blocked": p.blocked}


def analyze(fold: Fold, ctx: Context) -> list[Finding]:
    """Every finding of the day, the most serious first. Allowed subjects are left out."""
    fold.finish()
    resolvers = ctx.resolvers | {s for s, asked_by in fold.servers.items() if len(asked_by) >= 3 and not is_public(s)}
    allow = [r for r in ctx.rules if r.kind == "allow"]
    deny = [r for r in ctx.rules if r.kind == "deny"]
    out: list[Finding] = []
    by_device: dict[str, dict[str, Pair]] = collections.defaultdict(dict)
    askers: dict[str, set[str]] = collections.defaultdict(set)       # registrable -> devices
    for (device, name), p in fold.pairs.items():
        by_device[device][name] = p
        askers[registrable(name)].add(device)
    everybody = len(by_device)

    def allowed(subject: str, device: str) -> bool:
        return any(r.covers(subject, device) for r in allow)

    for device, names in by_device.items():
        out += _domains(device, names, ctx, allowed, deny, askers, everybody, device in resolvers)
        if device not in resolvers:
            # a server that asks for everybody would look like all of them together
            out += _patterns(device, names, allowed, askers, everybody)
    out += _connections(fold.conns, ctx, allowed, deny, resolvers)
    return sorted(out, key=lambda f: (-f.score, -f.count, f.device, f.subject))


def _domains(device, names, ctx, allowed, deny, askers, everybody, is_resolver) -> list[Finding]:  # noqa: ANN001
    found: dict[str, Finding] = {}
    for name, p in names.items():
        if allowed(name, device):
            continue
        local, ordinary, base = is_local(name), is_ordinary(name), registrable(name)
        subject, reasons = base, []
        rule = next((r for r in deny if r.covers(name, device)), None)
        hit = ctx.threats.get(name)
        service = None if local and not name.endswith(".onion") else service_of(name)
        if service and service[0] == "dyndns" and name.removeprefix("www.") == service[2]:
            service = None          # the web page of the provider, not a name somebody made there
        if hit:
            subject = hit[0]
            reasons.append(_reason("threat", 80, source=hit[1]))
        elif p.threat:
            subject = name
            reasons.append(_reason("vendor_threat", 70, what=p.threat))
        if rule:
            subject = subject if hit or p.threat else rule.value
            reasons.append(_reason("denied", 70, why=rule.reason))
        if service and not (service[0] == "doh" and is_resolver):
            if not reasons:
                subject = base if service[0] == "dyndns" else service[2]
            reasons.append(_reason(service[0], _SERVICE_POINTS[service[0]], service=service[1]))
        if not local and not ordinary:
            for ip in p.answers:
                info = ctx.addresses.get(ip) or {}
                if info.get("tor"):
                    reasons.append(_reason("answer_tor", 25))
                    break
            country = next((c for ip in sorted(p.answers) if (c := (ctx.addresses.get(ip) or {}).get("country"))
                            in ctx.countries), None)
            if country:
                reasons.append(_reason("answer_country", 25, country=country, why=ctx.countries[country]))
            beat = None if is_resolver or len(askers[base]) > 2 else _rhythm(p.times)
            if beat:
                reasons.append(_reason("beacon", 20, every=_every(beat[0]), count=beat[1]))
            if reasons and base in ctx.new_domains:
                reasons.append(_reason("new", 20, day=ctx.day))
        if not reasons:
            continue
        f = found.setdefault(subject, Finding(device, "domain", subject, []))
        have = {r["code"] for r in f.reasons}
        f.reasons += [r for r in reasons if r["code"] not in have]
        f.count += p.count
        f.blocked += min(p.blocked, p.count)
        f.first, f.last = min(f.first, p.first), max(f.last, p.last)
        f.examples.append(_example(name, p))
    for f in found.values():
        f.examples = sorted(f.examples, key=lambda e: -e["count"])[:10]
        _close(f, len(askers.get(registrable(f.subject), ())), everybody)
    return list(found.values())


def _patterns(device, names, allowed, askers, everybody) -> list[Finding]:  # noqa: ANN001
    """What only shows when all the names of one device are looked at together."""
    out: list[Finding] = []
    odd: dict[str, tuple[str, Pair]] = {}
    below: dict[str, list[tuple[str, Pair]]] = collections.defaultdict(list)
    failed = total = 0
    domains: set[str] = set()
    failed_domains: set[str] = set()
    for name, p in names.items():
        total += p.count
        if is_local(name) or allowed(name, device):
            continue
        base = registrable(name)
        ordinary = is_ordinary(name)
        if p.failed and not ordinary:
            failed += p.count
            failed_domains.add(base)
        if ordinary:
            continue
        domains.add(base)
        if name != base:
            below[base].append((name, p))
        # a name half the company asks for is not one malware invented this morning
        if len(askers[base]) <= 3 and machine_like(base) >= 50:
            odd.setdefault(base, (name, p))

    for base, items in below.items():
        if len(items) < 100 or (len(askers[base]) >= 5 and len(askers[base]) > 0.2 * everybody):
            continue        # the odd service every computer uses is a service, not a leak
        lengths = [len(n) - len(base) - 1 for n, _ in items]
        length = statistics.fmean(lengths)
        text = sum(p.text > 0 for _, p in items) / len(items)
        random_like = statistics.fmean(entropy(n[: -len(base) - 1]) for n, _ in items[:500])
        if not ((length >= 20 and random_like >= 3.3) or text >= 0.5):
            continue
        reasons = [_reason("tunnelling", 45 + (15 if length >= 40 else 0) + (10 if len(items) >= 500 else 0),
                           names=len(items), length=round(length))]
        if text >= 0.3:
            reasons.append(_reason("txt", 20, percent=round(text * 100)))
        out.append(_pattern(device, "tunnel:" + base, reasons, items, everybody))

    worst = list(odd.values())
    share = sum(p.failed > 0 for _, p in worst) / len(worst) if worst else 0.0
    odd_failed = sum(b in failed_domains for b in odd)
    # About 2 % of the names people really use look machine-made, so a mail server or a proxy meets some every day:
    # they must stand out among its failures or, when the log has no answers, among all its names.
    if (len(worst) >= 5 and share >= 0.6 and odd_failed >= 0.3 * len(failed_domains)) or (
            len(worst) >= 15 and len(worst) >= 0.2 * len(domains)):
        reasons = [_reason("dga", 40 + min(30, len(worst)), names=len(worst), example=worst[0][0])]
        if share >= 0.6:
            reasons.append(_reason("dga_failed", 15, percent=round(share * 100)))
        out.append(_pattern(device, "dga", reasons, worst, everybody))
    elif failed >= 100 and len(failed_domains) >= 50 and failed >= 0.3 * total:
        items = [(n, p) for n, p in names.items() if p.failed and not is_local(n)]
        out.append(_pattern(device, "nxdomain", [_reason(
            "nxdomain", 40, count=failed, domains=len(failed_domains), percent=round(100 * failed / total))],
            items, everybody))
    return [f for f in out if not allowed(f.subject, device)]


def _pattern(device, subject, reasons, items, everybody) -> Finding:  # noqa: ANN001
    f = Finding(device, "pattern", subject, reasons, count=sum(p.count for _, p in items),
                blocked=sum(min(p.blocked, p.count) for _, p in items), first=min(p.first for _, p in items),
                last=max(p.last for _, p in items),
                examples=[_example(n, p) for n, p in sorted(items, key=lambda i: -i[1].count)[:10]])
    return _close(f, 1, everybody)


def _connections(conns, ctx, allowed, deny, resolvers) -> list[Finding]:  # noqa: ANN001
    groups: dict[tuple[str, str], list[dict]] = collections.defaultdict(list)
    why: dict[tuple[str, str], dict[str, dict]] = collections.defaultdict(dict)

    def put(device: str, subject: str, c: dict, ip: str, *reasons: dict) -> None:
        groups[device, subject].append({**c, "ip": ip, "in": ip == c["src"]})
        for r in reasons:
            why[device, subject].setdefault(r["code"], r)

    everybody = {c["src"] for c in conns if c["src"] and not is_public(c["src"])}
    for c in conns:
        src, dst, port = c["src"], c["dst"], c["port"]
        if is_public(dst) and not is_public(src):
            device = src or c["host"]
            if not device or allowed(dst, device):
                continue
            info = ctx.addresses.get(dst) or {}
            rule = next((r for r in deny if r.covers(dst, device)), None)
            if rule:
                put(device, dst, c, dst, _reason("denied", 70, why=rule.reason))
            if dst in ctx.threats:
                put(device, dst, c, dst, _reason("threat", 80, source=ctx.threats[dst][1]))
            if port == 53 and device not in resolvers and dst not in resolvers:
                put(device, "out:dns", c, dst, _reason("outside_dns", 40, service=RESOLVERS.get(dst, dst)))
            elif port in (443, 853) and dst in RESOLVERS and device not in resolvers:
                put(device, "out:doh", c, dst, _reason("doh_use", 45, service=RESOLVERS[dst],
                                                       how="DNS over " + ("TLS" if port == 853 else "HTTPS")))
            if info.get("tor"):
                put(device, "out:tor", c, dst, _reason("ip_tor", 70))
            else:
                vpn = [_reason("ip_vpn", 20)] if info.get("vpn") else []
                vpn += [_reason("vpn_port", 25, port=port)] if port in _VPN_PORTS else []
                if vpn:
                    put(device, "out:vpn", c, dst, *vpn)
            country = info.get("country")
            if country in ctx.countries:
                put(device, "out:" + country, c, dst,
                    _reason("country", 40, country=country, why=ctx.countries[country]))
        elif is_public(src) and c["allowed"]:
            device = c["host"] or dst
            if not device or is_public(device) or allowed(src, device):
                continue
            info = ctx.addresses.get(src) or {}
            country = info.get("country") if info.get("country") in ctx.countries else None
            kind = "tor" if info.get("tor") else "vpn" if info.get("vpn") else country
            if src in ctx.threats:
                put(device, src, c, src, _reason("threat", 60, source=ctx.threats[src][1]))
            if not kind:
                continue
            # The whole Internet knocks on a public web server: alone that is worth a line, not an alarm.
            first = (_reason("ip_tor", 20) if kind == "tor" else _reason("ip_vpn", 10) if kind == "vpn"
                     else _reason("country", 20, country=country, why=ctx.countries[country]))
            put(device, ("signin:" if c["signin"] else "in:") + kind, c, src, first)
            if country and kind != country:
                put(device, ("signin:" if c["signin"] else "in:") + kind, {**c, "count": 0}, src,
                    _reason("country", 20, country=country, why=ctx.countries[country]))

    same = collections.Counter(subject for _, subject in groups)
    out = []
    for (device, subject), items in groups.items():
        if allowed(subject, device):
            continue
        reasons = list(why[device, subject].values())
        per_ip = collections.Counter()
        for c in items:
            per_ip[c["ip"], c["port"]] += c["count"]
        count = sum(per_ip.values())
        if subject.startswith("signin:"):
            users = sorted({c["user"] for c in items if c["user"]})
            reasons.append(_reason("signin", 50, users=", ".join(users[:5]) or "?"))
        elif subject.startswith("in:"):
            reasons.append(_reason("inbound", 0, count=count, addresses=len({c["ip"] for c in items})))
        elif any((ctx.addresses.get(c["ip"]) or {}).get("hosting") for c in items) and not subject.startswith(
                ("out:dns", "out:doh", "out:vpn")):
            reasons.append(_reason("ip_hosting", 5))
        f = Finding(device, "network", subject, reasons, count=count,
                    blocked=sum(c["count"] for c in items if not c["allowed"]),
                    first=min(c["first"] for c in items), last=max(c["last"] for c in items),
                    examples=[{"value": ip, "port": port, "count": n, **{k: v for k, v in (
                        ctx.addresses.get(ip) or {}).items() if k == "country"}}
                        for (ip, port), n in per_ip.most_common(10)],
                    direction="in" if items[0]["in"] else "out")
        devices = same[subject] if subject.startswith("out:") else 1
        out.append(_close(f, devices, len(everybody)))
    return out
