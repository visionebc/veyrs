"""security_events row -> :class:`WafEvent`. One shape, whatever the WAF product.

SATOM parsed the FortiWeb attack log itself; in VEYRS the events platform
already did (``features/events/parsers/fortinet.py``: datasets
``fortiweb.attack`` / ``fortiadc.attack``, the original key=value pairs kept
under ``fortinet.<product>.*`` in the document). This module keeps SATOM's
derivations on top of that: attack family, severity word, and the single most
valuable bit - whether the appliance STOPPED the request.
"""
from __future__ import annotations

import dataclasses
import datetime as dt
import re
from typing import Any

UTC = dt.timezone.utc

#: Attack family from the device's own type/subclass text. First match wins.
FAMILY_PATTERNS: list[tuple[str, str]] = [
    ("sqli", r"sql\s*injection|sqli"),
    ("xss", r"cross[\s-]*site\s*scripting|\bxss\b"),
    ("rce", r"remote\s*(code|command)\s*exec|\brce\b|command\s*injection|os\s*command|"
            r"shell\s*injection|code\s*injection|template\s*injection|\bssti\b"),
    ("traversal", r"path\s*traversal|directory\s*traversal|local\s*file\s*inclusion|\blfi\b|"
                  r"remote\s*file\s*inclusion|\brfi\b"),
    ("scanner", r"scanner|vulnerability\s*scan|crawler|spider|known\s*attack\s*tool"),
    ("bot", r"\bbot\b|bot\s*detection|bot\s*mitigation|robot"),
    ("dos", r"\bdos\b|\bddos\b|flood|rate\s*limit|http\s*flood|tcp\s*flood|access\s*limit"),
    ("bruteforce", r"brute\s*force|credential\s*stuffing|password\s*guess|login\s*attempt"),
    ("auth", r"authentic|authoriz|session\s*(hijack|fixation)|cookie\s*(poison|tamper)|csrf"),
    ("protocol", r"protocol\s*constraint|http\s*(protocol|method)|malformed|"
                 r"illegal\s*(byte|method|request)|url\s*access|parameter\s*validation"),
    ("deserialization", r"deserializ|object\s*injection|xxe|xml\s*external"),
    ("infoleak", r"information\s*(leak|disclosure)|data\s*leak|credit\s*card|"
                 r"server\s*information"),
]

SEVERITY_WORDS = {
    "info": "info", "informational": "info", "informative": "info", "low": "low",
    "note": "low", "medium": "medium", "moderate": "medium", "warning": "medium",
    "high": "high", "severe": "high", "error": "high", "substantial": "high",
    "critical": "critical", "alert": "critical", "emergency": "critical",
}
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

#: Actions that mean the request was STOPPED; ``alert``/``monitor`` let it through.
_BLOCKING_RE = re.compile(r"deny|block|drop|reset|redirect|period|captcha|challenge|erase|"
                          r"send_403|remove|denied", re.I)
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)

ATTACK_DATASETS = ("fortiweb.attack", "fortiadc.attack")
TRAFFIC_DATASETS = ("fortiweb.traffic", "fortiadc.traffic")


@dataclasses.dataclass
class WafEvent:
    id: str
    ts: dt.datetime
    equipment: str
    product: str
    dataset: str
    policy: str
    src_ip: str
    dst_ip: str
    country: str
    http_method: str
    uri: str
    http_status: int | None
    signature_id: str
    signature: str
    attack_family: str
    severity: str
    action: str
    blocked: bool
    count: int
    cves: list
    asset_id: str | None
    trusted_source: bool
    in_maintenance: bool
    is_attack: bool = True
    #: SATOM's incident reference when SATOM reported the event, else "".
    satom_incident: str = ""
    reported_by: str = ""

    @property
    def severity_rank(self) -> int:
        return SEVERITY_RANK.get(self.severity, 0)

    def ref(self) -> dict:
        return {"id": self.id, "ts": self.ts.isoformat()}


def _s(v: Any) -> str:
    if v is None:
        return ""
    s = str(v).strip()
    return "" if s in ("N/A", "none", "-") else s


def _ts(v: Any) -> dt.datetime:
    if isinstance(v, dt.datetime):
        return v if v.tzinfo else v.replace(tzinfo=UTC)
    try:
        out = dt.datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        return out if out.tzinfo else out.replace(tzinfo=UTC)
    except (TypeError, ValueError):
        return dt.datetime.now(UTC)


def attack_family(*texts: str) -> str:
    """One of the families the scoring speaks; ``other`` rather than a guess."""
    blob = " ".join(t for t in texts if t).lower()
    if not blob:
        return "other"
    for family, pattern in FAMILY_PATTERNS:
        if re.search(pattern, blob):
            return family
    return "other"


def severity(numeric: Any, word: Any = None) -> str:
    """Worst of the numeric event severity (0..100) and the device's threat word."""
    best = "info"
    try:
        n = float(numeric)
        best = ("info" if n < 10 else "low" if n < 30 else "medium" if n < 60 else
                "high" if n < 90 else "critical")
    except (TypeError, ValueError):
        pass
    mapped = SEVERITY_WORDS.get(_s(word).lower())
    if mapped and SEVERITY_RANK[mapped] > SEVERITY_RANK[best]:
        best = mapped
    return best


def blocked(action: str, event_type: str = "") -> bool:
    if (event_type or "").lower() == "denied":
        return True
    if (event_type or "").lower() == "allowed":
        return False
    return bool(_BLOCKING_RE.search(action or ""))


def cve_ids(*texts: str) -> list[str]:
    seen: list[str] = []
    for t in texts:
        for c in CVE_RE.findall(t or ""):
            c = c.upper()
            if c not in seen:
                seen.append(c)
    return seen


#: VQL ``fields`` list the sources module asks for; the names come back as columns.
FIELDS = (
    "id", "ts", "ingested_at", "observer.name", "observer.product", "event.dataset",
    "source.ip", "destination.ip", "source.geo.country_iso_code", "source.geo.country_name",
    "http.request.method", "url.path", "url.full", "http.response.status_code", "rule.id",
    "rule.name", "rule.category", "rule.ruleset", "event.action", "event.type",
    "event.severity", "event.count", "message", "asset.id", "veyrs.trusted_source",
    "veyrs.in_maintenance", "threat.level", "fortinet.fortiweb.signature_cve_id",
    "fortinet.fortiweb.signature_subclass", "fortinet.fortiweb.owasp_top10",
    "fortinet.fortiweb.srccountry", "fortinet.fortiweb.reported_by",
    "fortinet.fortiweb.satom_incident",
)


def from_row(row: dict) -> WafEvent:
    """Build a :class:`WafEvent` from one VQL result row (column name -> value)."""
    dataset = _s(row.get("event.dataset"))
    action = _s(row.get("event.action"))
    msg = _s(row.get("message"))
    name = _s(row.get("rule.name"))
    category = _s(row.get("rule.category"))
    try:
        status = int(row.get("http.response.status_code")) if row.get(
            "http.response.status_code") not in (None, "") else None
    except (TypeError, ValueError):
        status = None
    try:
        count = max(1, int(row.get("event.count") or 1))
    except (TypeError, ValueError):
        count = 1
    country = (_s(row.get("fortinet.fortiweb.srccountry")) or _s(row.get("source.geo.country_name"))
               or _s(row.get("source.geo.country_iso_code")))
    is_attack = dataset in ATTACK_DATASETS
    return WafEvent(
        id=_s(row.get("id")), ts=_ts(row.get("ts")),
        equipment=_s(row.get("observer.name")),
        product=_s(row.get("observer.product")).lower().replace(" ", ""),
        dataset=dataset, policy=_s(row.get("rule.ruleset")),
        src_ip=_s(row.get("source.ip")), dst_ip=_s(row.get("destination.ip")),
        country=country[:64], http_method=_s(row.get("http.request.method"))[:16],
        uri=_s(row.get("url.path")) or _s(row.get("url.full")), http_status=status,
        signature_id=_s(row.get("rule.id"))[:64], signature=(name or msg)[:300],
        attack_family=attack_family(name, category,
                                    _s(row.get("fortinet.fortiweb.signature_subclass")),
                                    _s(row.get("fortinet.fortiweb.owasp_top10")), msg)
        if is_attack else "other",
        severity=severity(row.get("event.severity"), row.get("threat.level")),
        action=action[:32], blocked=blocked(action, _s(row.get("event.type"))),
        count=count,
        cves=cve_ids(_s(row.get("fortinet.fortiweb.signature_cve_id")), msg),
        asset_id=_s(row.get("asset.id")) or None,
        trusted_source=str(row.get("veyrs.trusted_source")).lower() == "true",
        in_maintenance=str(row.get("veyrs.in_maintenance")).lower() == "true",
        is_attack=is_attack,
        satom_incident=_s(row.get("fortinet.fortiweb.satom_incident"))[:32],
        reported_by=_s(row.get("fortinet.fortiweb.reported_by"))[:32],
    )
