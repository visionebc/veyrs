"""Numeric column filters typed as a short expression (0.78.0, SI-0043).

One grammar for every list that filters a number, so "CVSS >= 7" reads the
same on every screen:

    7        equal (to one decimal: the precision the console shows)
    =7  >7  >=7  <7  <=7   (also the signs ≥ and ≤)
    7-9      inclusive range (also 7..9)

A comma works as the decimal mark (7,5) and a trailing % is ignored, so a
percentage column can be filtered with what the reader sees. `scale` maps the
typed number to the stored one (EPSS is stored 0-1 and shown as a percent:
scale 0.01). NULL never matches a comparison: a finding with no CVSS is not
"below 7".
"""
from __future__ import annotations

import re

_NUM = r"(\d+(?:[.,]\d+)?)\s*%?"
_CMP = re.compile(rf"^\s*(>=|<=|>|<|=|≥|≤)?\s*{_NUM}\s*$")
_RANGE = re.compile(rf"^\s*{_NUM}\s*(?:-|–|\.\.)\s*{_NUM}\s*$")
#: Half of the console's last shown digit: "=9.8" matches 9.75-9.85.
TOLERANCE = 0.05
EXAMPLES = ">=7, <5, 7-9, =9.8"


def _f(text: str) -> float:
    return float(text.replace(",", "."))


def condition(column, expr: str, *, scale: float = 1.0, label: str = "value"):
    """A SQL condition on `column` for `expr`; ValueError when it does not parse."""
    m = _RANGE.match(expr)
    if m:
        lo, hi = sorted((_f(m.group(1)), _f(m.group(2))))
        return column.between((lo - TOLERANCE) * scale, (hi + TOLERANCE) * scale)
    m = _CMP.match(expr)
    if not m:
        raise ValueError(f"{label}: {expr!r} is not a number or a comparison (examples: {EXAMPLES})")
    op, v = m.group(1) or "=", _f(m.group(2)) * scale
    if op == "=":
        return column.between(v - TOLERANCE * scale, v + TOLERANCE * scale)
    return {">": column > v, ">=": column >= v, "≥": column >= v,
            "<": column < v, "<=": column <= v, "≤": column <= v}[op]
