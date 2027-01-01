"""Sigma rule compiler (own implementation, written from the public Sigma
specification; no pySigma code).

``compile_text(yaml_text)`` -> list of :class:`SigmaRule`, one per YAML
document. A rule becomes:

* a VQL **search** that selects the logsource's events (``fieldmap``),
* a **logic tree** (``logic``) of the detection's condition, rendered as a VQL
  ``| where`` expression,
* an optional **threshold** from a Sigma v1 aggregation
  (``| count() by X > N`` with ``timeframe``),
* the rule's metadata (title, level -> severity, ATT&CK tags, false
  positives, references, author, status).

Supported:

* search identifiers as maps (AND), lists of maps (OR), keyword lists (OR,
  matched as "contains" on ``message``), ``null`` values, numbers, booleans;
* modifiers ``contains startswith endswith all cased re`` (with the ``i``,
  ``m``, ``s`` sub-modifiers) ``cidr lt lte gt gte exists fieldref base64
  base64offset utf16le utf16be utf16 wide windash``;
* conditions with ``and or not``, parentheses, ``1 of``/``any of``/``all
  of``/``N of`` over names, name wildcards and ``them``; a list of conditions
  (OR);
* aggregations ``count() count(field) sum(f) min(f) max(f) avg(f)`` with an
  optional ``by`` list and a comparison, bounded by ``timeframe``.

Refused with a clear message: ``near``, ``|expand`` placeholders, correlation
meta-rules (``correlation:``), rule collections (``action: global``),
wildcards inside base64-encoded values, unknown modifiers, unmapped
logsources and fields, aggregations in a list of conditions.
"""
from __future__ import annotations

import base64
import dataclasses
import fnmatch
import ipaddress
import re
from typing import Any

from . import fieldmap, logic, regex_guard, yamlsafe
from .logic import And, AtLeast, Const, Match, Not, Or, Pattern

LEVELS = {"informational": "informational", "info": "informational", "low": "low",
          "medium": "medium", "high": "high", "critical": "critical"}
MATCH_MODS = ("contains", "startswith", "endswith")
TRANSFORM_MODS = ("base64", "base64offset", "utf16le", "utf16be", "utf16", "wide", "windash")
OTHER_MODS = ("all", "cased", "re", "i", "m", "s", "cidr", "lt", "lte", "gt", "gte", "exists",
              "fieldref")
SUPPORTED_MODS = MATCH_MODS + TRANSFORM_MODS + OTHER_MODS
UNSUPPORTED = {
    "expand": "placeholders (|expand) need a placeholder catalogue VEYRS does not have",
    "near": "the 'near' operator is not supported",
}
_TIMEFRAME = re.compile(r"^(\d+)\s*(s|m|h|d|w)$", re.I)
_UNIT = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
_TECHNIQUE = re.compile(r"^t\d{4}(\.\d{3})?$", re.I)
WINDASH = ("-", "/", "–", "—", "―")


class SigmaError(ValueError):
    pass


@dataclasses.dataclass
class SigmaRule:
    title: str
    sigma_id: str | None
    status: str | None
    description: str
    author: str | None
    references: list[str]
    level: str
    severity: str
    technique_ids: list[str]
    tactics: list[str]
    falsepositives: list[str]
    logsource: dict
    search: str
    logic: Any
    where: str
    needs_python: bool
    threshold: dict | None
    group_by: list[str]
    evals: list[str]
    window_seconds: int | None
    fields: list[str]
    mapping: dict[str, list[str]]
    warnings: list[str]

    @property
    def vql(self) -> str:
        pipes = "".join(f" | eval {e}" for e in self.evals)
        return f"{self.search}{pipes} | where {self.where}"

    def compiled(self) -> dict:
        """The JSON stored in the rule definition (and so in the immutable version)."""
        return {
            "search": self.search, "where": self.where, "evals": self.evals,
            "logic": logic.to_json(self.logic), "needs_python": self.needs_python,
            "threshold": self.threshold, "group_by": self.group_by,
            "window_seconds": self.window_seconds, "fields": self.fields,
            "mapping": self.mapping, "logsource": self.logsource, "warnings": self.warnings,
            "vql": self.vql,
        }

    def summary(self) -> dict:
        return {"title": self.title, "sigma_id": self.sigma_id, "status": self.status,
                "description": self.description, "author": self.author,
                "references": self.references, "level": self.level, "severity": self.severity,
                "technique_ids": self.technique_ids, "tactics": self.tactics,
                "falsepositives": self.falsepositives, "compiled": self.compiled()}


# --------------------------------------------------------------------------
# value transforms
# --------------------------------------------------------------------------
def _encode(value: str, encoding: str) -> bytes:
    if encoding == "utf16le":
        return value.encode("utf-16-le")
    if encoding == "utf16be":
        return value.encode("utf-16-be")
    if encoding == "utf16":
        return b"\xff\xfe" + value.encode("utf-16-le")
    return value.encode("utf-8")


def _b64offsets(data: bytes) -> list[str]:
    """The three base64 renderings of ``data`` at byte offsets 0, 1, 2, trimmed
    to the characters that do not depend on the surrounding bytes."""
    out = []
    starts = (0, 2, 3)
    ends = (None, -3, -2)
    for i in range(3):
        enc = base64.b64encode(b"\x00" * i + data).decode("ascii")
        end = ends[(len(data) + i) % 3]
        out.append(enc[starts[i]:end])
    return [x for x in out if x]


def _windash(value: str) -> list[str]:
    if not re.search(r"(^|\s)-", value):
        return [value]
    return [re.sub(r"(^|\s)-", lambda m: m.group(1) + d, value) for d in WINDASH]


def _has_wildcard(value: str) -> bool:
    return Pattern.parse(value).has_wildcards


# --------------------------------------------------------------------------
# field conditions
# --------------------------------------------------------------------------
class _Builder:
    def __init__(self, spec: dict) -> None:
        self.spec = spec
        self.mapping: dict[str, list[str]] = {}
        self.warnings: list[str] = []

    def fields(self, sigma_field: str) -> tuple[str, ...]:
        if sigma_field in self.mapping:
            return tuple(self.mapping[sigma_field])
        try:
            targets = fieldmap.map_field(self.spec, sigma_field)
        except fieldmap.MappingError as exc:
            raise SigmaError(str(exc)) from None
        self.mapping[sigma_field] = targets
        return tuple(targets)

    def field_condition(self, key: str, value: Any) -> Any:
        parts = str(key).split("|")
        name, mods = parts[0].strip(), [m.strip().lower() for m in parts[1:] if m.strip()]
        for m in mods:
            if m in UNSUPPORTED:
                raise SigmaError(f"{key}: {UNSUPPORTED[m]}")
            if m not in SUPPORTED_MODS:
                raise SigmaError(f"{key}: unknown modifier {m!r}; supported: " + ", ".join(SUPPORTED_MODS))
        fields = self.fields(name) if name else ("message",)
        values = value if isinstance(value, list) else [value]
        if not values:
            raise SigmaError(f"{key}: an empty value list matches nothing; remove the condition")
        combine_all = "all" in mods
        match_mods = [m for m in mods if m in MATCH_MODS]
        if len(match_mods) > 1:
            raise SigmaError(f"{key}: only one of contains/startswith/endswith may be used")
        cased = "cased" in mods
        if "exists" in mods:
            if len(mods) > 1 or len(values) != 1 or not isinstance(values[0], bool):
                raise SigmaError(f"{key}: |exists takes a single true or false and no other modifier")
            return Match(fields, "exists", values[0])
        if "fieldref" in mods:
            if set(mods) - {"fieldref", "cased", "all"}:
                raise SigmaError(f"{key}: |fieldref cannot be combined with other match modifiers")
            nodes = []
            for v in values:
                if not isinstance(v, str) or not v.strip():
                    raise SigmaError(f"{key}: |fieldref needs field names")
                nodes.append(Match(fields, "fieldref", self.fields(v.strip()), flags="c" if cased else ""))
            return self._combine(nodes, combine_all)
        if "re" in mods:
            extra = set(mods) - {"re", "i", "m", "s", "all"}
            if extra:
                raise SigmaError(f"{key}: |re cannot be combined with {', '.join(sorted(extra))}")
            flags = "".join(f for f in ("i", "m", "s") if f in mods)
            nodes = []
            for v in values:
                if not isinstance(v, (str, int, float)) or isinstance(v, bool):
                    raise SigmaError(f"{key}: |re needs a regular expression string")
                try:
                    logic.compile_regex(str(v), flags)
                    regex_guard.check(str(v))
                except (re.error, ValueError) as exc:
                    raise SigmaError(f"{key}: invalid regular expression: {exc}") from None
                nodes.append(Match(fields, "re", str(v), flags=flags))
            return self._combine(nodes, combine_all)
        if any(f in mods for f in ("i", "m", "s")):
            raise SigmaError(f"{key}: the i/m/s modifiers only apply to |re")
        if "cidr" in mods:
            if set(mods) - {"cidr", "all"}:
                raise SigmaError(f"{key}: |cidr cannot be combined with other modifiers")
            nodes = []
            for v in values:
                try:
                    net = str(ipaddress.ip_network(str(v).strip(), strict=False))
                except ValueError:
                    raise SigmaError(f"{key}: {v!r} is not a CIDR network") from None
                nodes.append(Match(fields, "cidr", net))
            return self._combine(nodes, combine_all)
        cmp = [m for m in mods if m in ("lt", "lte", "gt", "gte")]
        if cmp:
            if len(cmp) > 1 or set(mods) - {cmp[0]}:
                raise SigmaError(f"{key}: |{cmp[0]} cannot be combined with other modifiers")
            nodes = []
            for v in values:
                if isinstance(v, bool) or not isinstance(v, (int, float)):
                    try:
                        v = float(str(v))
                    except ValueError:
                        raise SigmaError(f"{key}: |{cmp[0]} needs a number") from None
                nodes.append(Match(fields, "cmp", v, cmp=cmp[0]))
            return self._combine(nodes, combine_all)

        transforms = [m for m in mods if m in TRANSFORM_MODS]
        encoding = "utf8"
        for t in transforms:
            if t in ("utf16le", "utf16be", "utf16", "wide"):
                encoding = "utf16le" if t == "wide" else t
        b64 = [t for t in transforms if t in ("base64", "base64offset")]
        if encoding != "utf8" and not b64:
            raise SigmaError(f"{key}: utf16/wide modifiers only make sense before base64/base64offset")
        if len(b64) > 1:
            raise SigmaError(f"{key}: use either base64 or base64offset")
        nodes: list = []
        for v in values:
            if v is None:
                if mods and set(mods) - {"all"}:
                    raise SigmaError(f"{key}: null cannot be combined with modifiers")
                nodes.append(Match(fields, "null"))
                continue
            if isinstance(v, (dict, list)):
                raise SigmaError(f"{key}: values must be scalars")
            text = "true" if v is True else "false" if v is False else str(v)
            variants = [text]
            if "windash" in transforms:
                variants = [w for x in variants for w in _windash(x)]
            patterns: list[Pattern] = []
            if b64:
                if _has_wildcard(text):
                    raise SigmaError(f"{key}: wildcards inside a base64-encoded value are not supported")
                for x in variants:
                    lit = Pattern.parse(x).text()
                    data = _encode(lit, encoding)
                    encoded = [base64.b64encode(data).decode("ascii")] if b64[0] == "base64" \
                        else _b64offsets(data)
                    patterns.extend(Pattern.literal(e, cased=True) for e in encoded)
            else:
                patterns = [Pattern.parse(x, cased=cased) for x in variants]
            mm = match_mods[0] if match_mods else None
            alts = []
            for p in patterns:
                if mm == "contains":
                    p = p.wrap(True, True)
                elif mm == "startswith":
                    p = p.wrap(False, True)
                elif mm == "endswith":
                    p = p.wrap(True, False)
                alts.append(Match(fields, "pattern", p))
            nodes.append(alts[0] if len(alts) == 1 else Or(alts))
        return self._combine(nodes, combine_all)

    @staticmethod
    def _combine(nodes: list, combine_all: bool) -> Any:
        if len(nodes) == 1:
            return nodes[0]
        return And(nodes) if combine_all else Or(nodes)

    def identifier(self, name: str, body: Any) -> Any:
        if isinstance(body, dict):
            if not body:
                raise SigmaError(f"search identifier {name!r} is an empty map")
            return And([self.field_condition(k, v) for k, v in body.items()])
        if isinstance(body, list):
            if not body:
                raise SigmaError(f"search identifier {name!r} is an empty list")
            if all(isinstance(x, dict) for x in body):
                return Or([self.identifier(name, x) for x in body])
            if any(isinstance(x, (dict, list)) for x in body):
                raise SigmaError(f"search identifier {name!r} mixes maps and keywords")
            return Or([self.keyword(x) for x in body])
        if isinstance(body, (str, int, float)) and not isinstance(body, bool):
            return self.keyword(body)
        raise SigmaError(f"search identifier {name!r} must be a map, a list or a keyword")

    @staticmethod
    def keyword(value: Any) -> Any:
        if value is None:
            raise SigmaError("a keyword cannot be null")
        return Match(("message",), "pattern", Pattern.parse(str(value)).wrap(True, True))


# --------------------------------------------------------------------------
# conditions
# --------------------------------------------------------------------------
_TOKEN = re.compile(r"\s*(\(|\)|\||[A-Za-z0-9_*.\-]+|>=|<=|==|!=|>|<|=|,)")


def _tokenize(text: str) -> list[str]:
    out, pos = [], 0
    text = text.strip()
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m:
            raise SigmaError(f"condition: unexpected character {text[pos]!r} at {pos}")
        out.append(m.group(1))
        pos = m.end()
        while pos < len(text) and text[pos].isspace():
            pos += 1
    return out


class _Cond:
    def __init__(self, tokens: list[str], idents: dict[str, Any]) -> None:
        self.t = tokens
        self.i = 0
        self.idents = idents
        self.used: set[str] = set()

    def peek(self) -> str | None:
        return self.t[self.i] if self.i < len(self.t) else None

    def take(self) -> str:
        tok = self.peek()
        if tok is None:
            raise SigmaError("condition: unexpected end")
        self.i += 1
        return tok

    def parse(self) -> Any:
        node = self.or_()
        if self.peek() is not None:
            raise SigmaError(f"condition: unexpected {self.peek()!r}")
        return node

    def or_(self) -> Any:
        items = [self.and_()]
        while (self.peek() or "").lower() == "or":
            self.take()
            items.append(self.and_())
        return items[0] if len(items) == 1 else Or(items)

    def and_(self) -> Any:
        items = [self.not_()]
        while (self.peek() or "").lower() == "and":
            self.take()
            items.append(self.not_())
        return items[0] if len(items) == 1 else And(items)

    def not_(self) -> Any:
        if (self.peek() or "").lower() == "not":
            self.take()
            return Not(self.not_())
        return self.primary()

    def names(self, target: str) -> list[str]:
        if target.lower() == "them":
            names = [n for n in self.idents if not n.startswith("_")]
        else:
            names = [n for n in self.idents if fnmatch.fnmatchcase(n, target)]
        if not names:
            raise SigmaError(f"condition: {target!r} matches no search identifier")
        return names

    def primary(self) -> Any:
        tok = self.take()
        low = tok.lower()
        if tok == "(":
            node = self.or_()
            if self.take() != ")":
                raise SigmaError("condition: missing ')'")
            return node
        if low in ("near",):
            raise SigmaError(f"condition: {UNSUPPORTED['near']}")
        if (low in ("all", "any") or low.isdigit()) and (self.peek() or "").lower() == "of":
            self.take()
            target = self.take()
            names = self.names(target)
            self.used.update(names)
            nodes = [self.idents[n] for n in names]
            if low == "all":
                return And(nodes)
            n = 1 if low == "any" else int(low)
            if n < 1:
                raise SigmaError("condition: 'N of' needs N >= 1")
            return AtLeast(n, nodes) if n > 1 else Or(nodes)
        if low in ("and", "or", "not", "of", "them", ")", "|"):
            raise SigmaError(f"condition: unexpected {tok!r}")
        if "*" in tok:
            raise SigmaError(f"condition: a wildcard name ({tok}) needs '1 of' or 'all of'")
        if tok not in self.idents:
            raise SigmaError(f"condition: unknown search identifier {tok!r}")
        self.used.add(tok)
        return self.idents[tok]


_AGG = re.compile(r"^\s*(count|sum|min|max|avg)\s*\(\s*([^)\s]*)\s*\)\s*(?:by\s+(.+?))?\s*"
                  r"(<=|>=|==|=|<|>)\s*(-?\d+(?:\.\d+)?)\s*$", re.I)


def _split_aggregation(condition: str) -> tuple[str, str | None]:
    depth = 0
    for i, c in enumerate(condition):
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif c == "|" and depth == 0:
            return condition[:i], condition[i + 1:]
    return condition, None


def _timeframe(value: Any) -> int:
    m = _TIMEFRAME.match(str(value or "").strip())
    if not m:
        raise SigmaError(f"timeframe {value!r} is not a duration such as 30s, 5m, 1h, 1d")
    seconds = int(m.group(1)) * _UNIT[m.group(2).lower()]
    if not 1 <= seconds <= 7 * 86400:
        raise SigmaError("timeframe must be between 1 second and 7 days")
    return seconds


# --------------------------------------------------------------------------
# whole rule
# --------------------------------------------------------------------------
def _strs(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(x) for x in value if x is not None]
    return [str(value)]


def compile_doc(doc: Any) -> SigmaRule:
    if not isinstance(doc, dict):
        raise SigmaError("a Sigma rule is a YAML mapping")
    if "correlation" in doc:
        raise SigmaError("Sigma correlation meta-rules are not supported; use a VEYRS "
                         "threshold, sequence or correlation rule instead")
    if doc.get("action"):
        raise SigmaError("Sigma rule collections (action: global/reset/repeat) are not supported; "
                         "import each rule as its own document")
    title = str(doc.get("title") or "").strip()
    if not title:
        raise SigmaError("the rule has no title")
    detection = doc.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise SigmaError("the rule has no detection with a condition")
    try:
        spec = fieldmap.resolve_logsource(doc.get("logsource"))
    except fieldmap.MappingError as exc:
        raise SigmaError(str(exc)) from None
    builder = _Builder(spec)
    idents: dict[str, Any] = {}
    for name, body in detection.items():
        if name in ("condition", "timeframe"):
            continue
        if not re.match(r"^[A-Za-z0-9_.\-]+$", str(name)):
            raise SigmaError(f"search identifier {name!r} has characters a condition cannot name")
        idents[str(name)] = builder.identifier(str(name), body)
    if not idents:
        raise SigmaError("the detection defines no search identifier")

    conditions = detection["condition"]
    conditions = conditions if isinstance(conditions, list) else [conditions]
    if not conditions or not all(isinstance(c, str) and c.strip() for c in conditions):
        raise SigmaError("condition must be a non-empty string (or a list of strings)")
    nodes = []
    threshold = None
    group_sigma: list[str] = []
    used: set[str] = set()
    for cond in conditions:
        expr, agg = _split_aggregation(cond)
        p = _Cond(_tokenize(expr), idents)
        nodes.append(p.parse())
        used |= p.used
        if agg is not None:
            if len(conditions) > 1:
                raise SigmaError("an aggregation cannot be used in a list of conditions")
            m = _AGG.match(agg)
            if not m:
                if re.search(r"\bnear\b", agg, re.I):
                    raise SigmaError(f"condition: {UNSUPPORTED['near']}")
                raise SigmaError(f"aggregation {agg.strip()!r} is not understood; use e.g. "
                                 "count() by SourceIp > 10")
            func, field, by, op, num = m.groups()
            func = func.lower()
            if func == "count" and field:
                func = "dc"
            if func != "count" and not field:
                raise SigmaError(f"{func}() needs a field")
            group_sigma = [g.strip() for g in by.split(",")] if by else []
            op = "=" if op == "==" else op
            threshold = {"func": func, "sigma_field": field or None, "op": op,
                         "value": float(num) if "." in num else int(num)}
    root = logic.simplify(nodes[0] if len(nodes) == 1 else Or(nodes))
    unused = sorted(set(idents) - used)
    warnings = []
    if unused:
        warnings.append("search identifiers not used by the condition: " + ", ".join(unused))
    if isinstance(root, Const):
        raise SigmaError("the condition is constant; it would match everything or nothing")

    window = None
    if "timeframe" in detection:
        window = _timeframe(detection["timeframe"])
    elif doc.get("timeframe"):
        window = _timeframe(doc["timeframe"])
    evals: list[str] = []
    group_by: list[str] = []
    if threshold is not None:
        if window is None:
            raise SigmaError("an aggregation needs a timeframe")
        for g in group_sigma:
            targets = builder.fields(g)
            if len(targets) == 1:
                group_by.append(targets[0])
            else:
                alias = "sigma_" + re.sub(r"[^A-Za-z0-9_]", "_", g)[:50]
                evals.append(f"{alias} = coalesce({', '.join(targets)})")
                group_by.append(alias)
        sf = threshold.pop("sigma_field")
        if sf:
            targets = builder.fields(sf)
            if len(targets) == 1:
                threshold["field"] = targets[0]
            else:
                alias = "sigma_" + re.sub(r"[^A-Za-z0-9_]", "_", sf)[:50]
                evals.append(f"{alias} = coalesce({', '.join(targets)})")
                threshold["field"] = alias
        else:
            threshold["field"] = None

    level = str(doc.get("level") or "medium").strip().lower()
    if level not in LEVELS:
        raise SigmaError(f"level {level!r} is not one of {', '.join(sorted(set(LEVELS.values())))}")
    techniques, tactics = [], []
    for tag in _strs(doc.get("tags")):
        t = tag.strip().lower()
        if not t.startswith("attack."):
            continue
        rest = t[len("attack."):]
        if _TECHNIQUE.match(rest):
            tid = rest.upper()
            if tid not in techniques:
                techniques.append(tid)
        elif re.match(r"^[a-z_\-]+$", rest) and not re.match(r"^(g|s|ta)\d{4}$", rest):
            name = rest.replace("_", "-")
            if name not in tactics:
                tactics.append(name)
    status = str(doc.get("status") or "").strip().lower() or None
    if status in ("deprecated", "unsupported"):
        warnings.append(f"the Sigma status is {status}")
    needs_py = logic.needs_python(root)
    if needs_py:
        warnings.append("uses regular expressions: the SQL pre-selects events and VEYRS re-checks "
                        "each row (bounded by the tenant's scan limit)")
    sid = doc.get("id")
    return SigmaRule(
        title=title[:300], sigma_id=str(sid)[:80] if sid else None, status=status,
        description=str(doc.get("description") or "").strip()[:5000],
        author=str(doc.get("author") or "").strip()[:300] or None,
        references=[r[:500] for r in _strs(doc.get("references"))][:50],
        level=level, severity=LEVELS[level], technique_ids=techniques, tactics=tactics,
        falsepositives=[f[:500] for f in _strs(doc.get("falsepositives"))][:50],
        logsource={k: doc["logsource"][k] for k in ("product", "category", "service")
                   if isinstance(doc.get("logsource"), dict) and doc["logsource"].get(k)},
        search=spec["search"], logic=root, where=logic.to_vql(root), needs_python=needs_py,
        threshold=threshold, group_by=group_by, evals=evals, window_seconds=window,
        fields=logic.fields_of(root), mapping=builder.mapping, warnings=warnings,
    )


def compile_text(text: str) -> list[SigmaRule]:
    try:
        docs = yamlsafe.load_all(text)
    except yamlsafe.YamlError as exc:
        raise SigmaError(f"YAML: {exc}") from None
    if not docs:
        raise SigmaError("no rule in the document")
    if len(docs) > 50:
        raise SigmaError("at most 50 rules per import")
    out = []
    for n, doc in enumerate(docs, start=1):
        try:
            out.append(compile_doc(doc))
        except SigmaError as exc:
            if len(docs) == 1:
                raise
            raise SigmaError(f"document {n}: {exc}") from None
    return out


def compile_one(text: str) -> SigmaRule:
    rules = compile_text(text)
    if len(rules) != 1:
        raise SigmaError("expected exactly one Sigma rule")
    return rules[0]
