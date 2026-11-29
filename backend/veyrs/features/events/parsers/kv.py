"""FortiOS-style ``key=value`` tokenizer (FortiGate, FortiWeb, FortiADC, ...).

Grammar, as the Fortinet log references describe it::

    date=2024-01-15 time=10:20:30 devname="FGT-HQ" msg="a \\"quoted\\" word" empty= also=""

* pairs are separated by whitespace; a key runs up to ``=``;
* a value is either bare (up to the next whitespace) or double-quoted, in
  which case ``\\"`` and ``\\\\`` are unescaped and spaces are kept;
* ``key=`` and ``key=""`` give the empty string;
* tokens without ``=`` (garbage) are skipped; an unterminated quote takes the
  value up to the next whitespace instead (so one bad quote does not swallow
  the rest of the line).

Linear time: every character is visited a bounded number of times (an
unterminated quote is remembered so later quotes are not re-scanned to the end).
The first occurrence of a duplicated key wins. Keys are capped at 128
characters and the dict at ``max_pairs`` entries.
"""
from __future__ import annotations

from .base import MAX_LINE, clip

_WS = " \t\r\n\f\v"


def parse_kv(text: str, max_pairs: int = 1024) -> dict[str, str]:
    """``key=value`` pairs of ``text`` in order (see the module docstring)."""
    if not isinstance(text, str):
        return {}
    s = clip(text, MAX_LINE)
    n = len(s)
    out: dict[str, str] = {}
    i = 0
    no_close_from = n + 1  # an unterminated quote was seen at/after this index
    while i < n and len(out) < max_pairs:
        while i < n and s[i] in _WS:
            i += 1
        if i >= n:
            break
        start = i
        while i < n and s[i] != "=" and s[i] not in _WS:
            i += 1
        if i >= n or s[i] != "=":
            continue  # bare token: skip it
        key = s[start:i]
        i += 1  # past '='
        if i < n and s[i] == '"' and i + 1 < no_close_from:
            j = i + 1
            buf: list[str] = []
            closed = False
            while j < n:
                c = s[j]
                if c == "\\" and j + 1 < n and s[j + 1] in '"\\':
                    buf.append(s[j + 1])
                    j += 2
                    continue
                if c == '"':
                    closed = True
                    break
                buf.append(c)
                j += 1
            if closed:
                value = "".join(buf)
                i = j + 1
            else:
                no_close_from = i
                value, i = _bare(s, i + 1, n)
        elif i < n and s[i] == '"':
            value, i = _bare(s, i + 1, n)
        else:
            value, i = _bare(s, i, n)
        if key and len(key) <= 128 and key not in out:
            out[key] = value
    return out


def _bare(s: str, i: int, n: int) -> tuple[str, int]:
    j = i
    while j < n and s[j] not in _WS:
        j += 1
    return s[i:j], j


def looks_like_kv(text: str, minimum: int = 3) -> bool:
    """At least ``minimum`` pairs in the first 4 KiB (cheap detection probe)."""
    return isinstance(text, str) and "=" in text[:4096] and len(parse_kv(text[:4096], minimum)) >= minimum
