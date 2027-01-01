"""CSV and plain-list feeds (abuse.ch-style block lists, vendor CSV exports).

Feed options:

* ``format``: ``csv`` or ``plain`` (one value per line; default: the feed kind);
* ``delimiter`` (csv, default ``,``), ``quotechar`` (default ``"``);
* ``comment_prefixes`` (default ``["#", "//", ";"]``) -- lines starting with
  one are skipped; ``header_in_comment`` (abuse.ch puts the header in the last
  comment line before the data, e.g. ``# id,dateadded,url,...``);
* ``has_header`` (csv): the first data line names the columns;
* ``columns``: where each field is, by 0-based index or header name:
  ``{"value": "url", "type": "ioc_type", "first_seen": "dateadded",
  "last_seen": "last_online", "labels": "tags", "confidence": "confidence",
  "description": "threat"}`` (only ``value`` is required; default index 0);
* ``type_map``: feed type names -> TIP types (``{"ip:port": "ip"}``);
* ``labels_separator`` (default ``,``), ``strip_port`` (default true:
  ``192.0.2.1:443`` -> ``192.0.2.1``), ``max_lines`` (default 500000).

The item type is the type column (through ``type_map``), else the feed's
``default_type`` (``auto`` = detected per value).
"""
from __future__ import annotations

import csv
import io
import re
from typing import Any

_IP_PORT = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$")


def _col(spec: Any, header: list[str] | None) -> int | None:
    if spec is None or spec == "":
        return None
    if isinstance(spec, int):
        return spec
    s = str(spec).strip()
    if s.isdigit():
        return int(s)
    if header:
        low = [h.strip().lower() for h in header]
        if s.lower() in low:
            return low.index(s.lower())
    return None


def parse(text: str, options: dict, *, kind: str = "csv", default_type: str = "auto") -> dict:
    """{"items": [item dicts], "lines": n, "skipped": n}."""
    o = options or {}
    fmt = o.get("format") or ("plain" if kind == "plain" else "csv")
    prefixes = tuple(o.get("comment_prefixes") or ("#", "//", ";"))
    max_lines = int(o.get("max_lines") or 500000)
    strip_port = o.get("strip_port", True) is not False
    type_map = {str(k).lower(): str(v) for k, v in (o.get("type_map") or {}).items()}
    sep = str(o.get("labels_separator") or ",")
    items: list[dict] = []
    skipped = 0
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    header: list[str] | None = None
    data: list[str] = []
    last_comment = None
    for ln in lines[: max_lines + 1000]:
        s = ln.strip()
        if not s:
            continue
        if s.startswith(prefixes):
            last_comment = s.lstrip("#/; ").strip()
            continue
        data.append(ln)
    if len(data) > max_lines:
        skipped += len(data) - max_lines
        data = data[:max_lines]

    def clean(value: str) -> str:
        v = value.strip().strip('"').strip()
        if strip_port:
            m = _IP_PORT.match(v)
            if m:
                v = m.group(1)
        return v

    if fmt == "plain":
        for ln in data:
            v = clean(ln.split()[0]) if ln.split() else ""
            if v:
                items.append({"type": default_type, "value": v})
            else:
                skipped += 1
        return {"items": items, "lines": len(data), "skipped": skipped}

    delim = str(o.get("delimiter") or ",")
    reader = csv.reader(io.StringIO("\n".join(data)), delimiter=delim[0],
                        quotechar=str(o.get("quotechar") or '"')[0], skipinitialspace=True)
    rows = list(reader)
    if o.get("header_in_comment") and last_comment:
        header = next(csv.reader([last_comment], delimiter=delim[0]))
    if o.get("has_header") and rows:
        header, rows = rows[0], rows[1:]
    cols = o.get("columns") or {}
    idx = {k: _col(v, header) for k, v in cols.items()}
    vi = idx.get("value")
    if vi is None:
        vi = 0
    for row in rows:
        if vi >= len(row):
            skipped += 1
            continue
        value = clean(row[vi])
        if not value:
            skipped += 1
            continue

        def get(name: str) -> str | None:
            i = idx.get(name)
            return row[i].strip() if i is not None and i < len(row) and row[i].strip() else None

        t = get("type")
        t = type_map.get(t.lower(), t) if t else default_type
        item: dict[str, Any] = {"type": t or default_type, "value": value}
        if get("first_seen"):
            item["first_seen"] = get("first_seen")
        if get("last_seen"):
            item["last_seen"] = get("last_seen")
        if get("labels"):
            item["labels"] = [x.strip() for x in str(get("labels")).split(sep) if x.strip()][:20]
        if get("description"):
            item["description"] = get("description")
        c = get("confidence")
        if c is not None:
            try:
                item["confidence"] = max(0, min(100, int(float(c))))
            except ValueError:
                pass
        items.append(item)
    return {"items": items, "lines": len(rows), "skipped": skipped}
