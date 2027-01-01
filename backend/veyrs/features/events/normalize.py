"""Parser output -> one storable row of `security_events`.

The normalizer is the only place that decides types: a parser says
``"source.port": "443"`` or ``"source.ip": "not-an-ip"`` and this module
either coerces the value into the typed column or moves it, unchanged, into
the document as ``<field>_invalid`` (nothing a source sent is silently lost,
nothing mistyped reaches a typed column).

Secrets: ``raw`` is truncated and passed through :func:`mask_secrets`
(``password=...``, bearer/basic credentials, URL userinfo, AWS access keys,
private-key blocks); document keys whose NAME looks like a credential are
replaced by ``[masked]`` (:func:`mask_doc`).
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import uuid
from typing import Any

from .fields import BY_NAME, FIELDS
from .models import security_events
from .parsers.base import valid_ip

UTC = dt.timezone.utc
MASK = "[masked]"
MESSAGE_MAX = 32 * 1024

#: varchar lengths of the table, so an over-long value is truncated, not rejected.
_LENGTHS: dict[str, int] = {c.name: getattr(c.type, "length", None) or 0
                            for c in security_events.columns}

_SECRET_KEY_RE = re.compile(
    r"(pass(word|wd|phrase)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|"
    r"authorization|auth[_-]?header|cookie|session[_-]?id|credential)", re.I)

_SECRET_PATTERNS: tuple[tuple[re.Pattern, str], ...] = (
    # key=value / key: value / "key":"value" with a credential-looking key
    (re.compile(r"""(?i)(\b(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|access[_-]?key|"""
                r"""client[_-]?secret|auth(?:orization)?)\b["']?\s*[=:]\s*["']?)([^\s"'&,;}]{1,512})"""),
     r"\1" + MASK),
    (re.compile(r"(?i)\b(bearer|basic|digest|negotiate)\s+[A-Za-z0-9._~+/=\-]{8,}"), r"\1 " + MASK),
    (re.compile(r"(?i)\b([a-z][a-z0-9+.\-]{1,20}://)([^/\s:@]{1,128}):([^/\s@]{1,256})@"),
     r"\1\2:" + MASK + "@"),
    (re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), MASK),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)", re.S),
     "-----BEGIN PRIVATE KEY-----" + MASK),
)


def mask_secrets(text: str) -> str:
    for pattern, repl in _SECRET_PATTERNS:
        text = pattern.sub(repl, text)
    return text


def mask_doc(value: Any, depth: int = 0) -> Any:
    """Replace values under credential-looking keys; recurse into containers."""
    if depth > 20:
        return None
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            key = str(k)
            low = key.lower()
            harmless = low.endswith(("_type", "type", "count", "_name", "label", "_policy")) or (
                low.endswith("id") and "session" not in low)
            if _SECRET_KEY_RE.search(key) and v not in (None, "", [], {}) \
                    and not isinstance(v, bool) and not harmless:
                out[key] = MASK
            else:
                out[key] = mask_doc(v, depth + 1)
        return out
    if isinstance(value, list):
        return [mask_doc(v, depth + 1) for v in value[:1000]]
    if isinstance(value, str):
        return mask_secrets(value) if len(value) < 65536 else mask_secrets(value[:65536])
    return value


def truncate_utf8(text: str, max_bytes: int) -> str:
    data = text.encode("utf-8", "replace")
    if len(data) <= max_bytes:
        return text
    return data[:max_bytes].decode("utf-8", "ignore") + "…[truncated]"


def fingerprint(source_id: uuid.UUID | str | None, payload: Any) -> str:
    """SHA-256 over the source and the record exactly as received."""
    if isinstance(payload, (dict, list)):
        body = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    elif isinstance(payload, (bytes, bytearray)):
        body = bytes(payload).decode("utf-8", "replace")
    else:
        body = str(payload)
    h = hashlib.sha256()
    h.update(str(source_id or "-").encode())
    h.update(b"\x00")
    h.update(body.encode("utf-8", "replace"))
    return h.hexdigest()


def _json_safe(value: Any) -> Any:
    if isinstance(value, str):
        # PostgreSQL rejects NUL (\u0000) and lone surrogates in jsonb; one such
        # character in any field would roll back the whole event batch, which an
        # attacker can trigger to hide activity (audit B-H3). Strip them here,
        # the one gate every field and dict key of the stored doc passes through.
        if "\x00" in value:
            value = value.replace("\x00", "")
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            value = value.encode("utf-8", "replace").decode("utf-8")
        return value
    if isinstance(value, (dt.datetime, dt.date)):
        return value.isoformat()
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, dict):
        return {_json_safe(str(k)): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(v) for v in value]
    if isinstance(value, float) and (value != value or value in (float("inf"), float("-inf"))):
        return None
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return _json_safe(str(value))


def _set_path(doc: dict, dotted: str, value: Any) -> None:
    parts = dotted.split(".")
    node = doc
    for p in parts[:-1]:
        nxt = node.get(p)
        if not isinstance(nxt, dict):
            if nxt is not None:
                node[p + "_value"] = nxt
            nxt = {}
            node[p] = nxt
        node = nxt
    leaf = parts[-1]
    if isinstance(node.get(leaf), dict) and not isinstance(value, dict):
        node[leaf + "_value"] = value
    else:
        node[leaf] = value


def get_path(doc: dict, dotted: str) -> Any:
    node: Any = doc
    for p in dotted.split("."):
        if not isinstance(node, dict) or p not in node:
            return None
        node = node[p]
    return node


def _coerce(field, value: Any) -> tuple[bool, Any]:
    """(ok, value) for a typed field."""
    t = field.type
    if value is None:
        return True, None
    if t == "ip":
        ip = valid_ip(value)
        return (ip is not None), ip
    if t == "long":
        if isinstance(value, bool):
            return False, None
        try:
            n = int(float(value)) if isinstance(value, (str, float)) else int(value)
        except (TypeError, ValueError, OverflowError):
            return False, None
        if field.min_value is not None and n < field.min_value:
            return False, None
        if field.max_value is not None and n > field.max_value:
            return False, None
        if abs(n) > 2**63 - 1:
            return False, None
        return True, n
    if t == "bool":
        if isinstance(value, bool):
            return True, value
        s = str(value).strip().lower()
        if s in ("true", "1", "yes"):
            return True, True
        if s in ("false", "0", "no"):
            return True, False
        return False, None
    if t == "keywords":
        items = value if isinstance(value, (list, tuple, set)) else [value]
        out = [str(v).strip()[:120] for v in items if v not in (None, "")]
        return True, sorted(set(out))[:64] or None
    if t == "object":
        if not isinstance(value, dict):
            return False, None
        return True, {str(k)[:120]: (v if isinstance(v, (str, int, float, bool)) or v is None
                                     else json.dumps(_json_safe(v)))
                      for k, v in list(value.items())[:200]}
    # keyword / text
    if isinstance(value, (dict, list)):
        return False, None
    s = str(value)
    if "\x00" in s:
        s = s.replace("\x00", "")
    return True, s


def _keyword_fit(column: str, value: str | None, *, lower: bool = False) -> str | None:
    if value is None:
        return None
    v = value.strip()
    if not v:
        return None
    if lower:
        v = v.lower()
    n = _LENGTHS.get(column) or 0
    return v[:n] if n else v


def normalize(parsed: dict, *, organization_id: uuid.UUID, source_id: uuid.UUID | None,
              raw: Any, received_at: dt.datetime, raw_max_bytes: int = 8192,
              max_future_skew: int = 86400, fp: str | None = None) -> dict:
    """One row (column -> value) ready for `EventStore.insert`."""
    received_at = received_at.astimezone(UTC)
    row: dict[str, Any] = {c.column: None for c in FIELDS}
    doc: dict[str, Any] = {}
    flat: dict[str, Any] = {}
    invalid: dict[str, Any] = {}

    for key, value in parsed.items():
        if key in ("_ns", "_original", "ts") or value is None:
            continue
        field = BY_NAME.get(key)
        if field is None or field.system:
            if field is None:
                flat[key] = value
            continue
        ok, coerced = _coerce(field, value)
        if not ok:
            invalid[key + "_invalid"] = value
            continue
        if coerced is None:
            continue
        if field.type in ("keyword", "text"):
            if field.column == "message":
                coerced = coerced[:MESSAGE_MAX]
            elif field.column in ("http_method",):
                coerced = _keyword_fit(field.column, coerced).upper() if coerced.strip() else None
            elif field.column in ("network_protocol", "network_direction", "event_outcome",
                                  "file_sha256"):
                coerced = _keyword_fit(field.column, coerced, lower=True)
            elif field.column == "src_geo_country":
                c = coerced.strip().upper()
                if len(c) != 2 or not c.isalpha():
                    invalid[key + "_invalid"] = value
                    continue
                coerced = c
            else:
                coerced = _keyword_fit(field.column, coerced) if _LENGTHS.get(field.column) \
                    else coerced.strip() or None
        if coerced is None:
            continue
        if isinstance(coerced, (str, list, dict)):
            coerced = _json_safe(coerced)       # text and array columns refuse NUL and surrogates too
        row[field.column] = coerced
        flat[key] = coerced

    # --- time
    ts = parsed.get("ts")
    if isinstance(ts, dt.datetime) and ts.tzinfo is not None:
        ts = ts.astimezone(UTC)
        if (ts - received_at).total_seconds() > max_future_skew:
            flat["event.original_ts"] = ts.isoformat()
            ts = received_at
    else:
        if ts is not None:
            flat["event.original_ts"] = str(ts)
        ts = received_at
    row["ts"] = ts
    row["ingested_at"] = received_at

    # --- defaults and system fields
    row["dataset"] = (row.get("dataset") or "unparsed")[:120]
    if row.get("severity") is None:
        row["severity"] = 0
    row["event_count"] = 1
    row["id"] = uuid.uuid4()
    row["organization_id"] = organization_id
    row["source_id"] = source_id
    row["asset_id"] = None
    row["in_maintenance"] = False
    row["trusted_source"] = False
    row["fingerprint"] = fp or fingerprint(source_id, raw)
    flat["event.dataset"] = row["dataset"]
    flat["event.severity"] = row["severity"]

    # --- the normalized document
    doc["@timestamp"] = ts.isoformat()
    for key in sorted(flat):
        _set_path(doc, key, _json_safe(flat[key]))
    if invalid:
        doc.setdefault("veyrs", {})["invalid"] = _json_safe(invalid)
    ns = parsed.get("_ns")
    original = parsed.get("_original")
    if ns and isinstance(original, dict) and isinstance(ns, str):
        existing = get_path(doc, ns)
        payload = _json_safe(original)
        if isinstance(existing, dict):
            existing.update({k: v for k, v in payload.items() if k not in existing})
        else:
            _set_path(doc, ns, payload)
    row["doc"] = mask_doc(doc)

    # --- raw, truncated and masked
    if raw is None:
        row["raw"] = None
    else:
        text = raw if isinstance(raw, str) else json.dumps(_json_safe(raw), separators=(",", ":"))
        row["raw"] = mask_secrets(truncate_utf8(_json_safe(text), raw_max_bytes))
    return row


def set_system(row: dict, *, asset_id: uuid.UUID | None = None, in_maintenance: bool | None = None,
               trusted_source: bool | None = None) -> None:
    """Enrichment writes its results to both the columns and the document."""
    doc = row["doc"]
    if asset_id is not None:
        row["asset_id"] = asset_id
        doc.setdefault("asset", {})["id"] = str(asset_id)
    if in_maintenance is not None:
        row["in_maintenance"] = bool(in_maintenance)
        doc.setdefault("veyrs", {})["in_maintenance"] = bool(in_maintenance)
    if trusted_source is not None:
        row["trusted_source"] = bool(trusted_source)
        doc.setdefault("veyrs", {})["trusted_source"] = bool(trusted_source)


def unparsed(parsed_error: str, record: Any) -> dict:
    """Parser output stand-in for a record no parser understood."""
    msg = record if isinstance(record, str) else json.dumps(_json_safe(record))[:MESSAGE_MAX]
    return {"event.dataset": "unparsed", "event.kind": "pipeline_error",
            "message": msg[:MESSAGE_MAX], "error.message": parsed_error[:500]}
