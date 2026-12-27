"""A small, safe YAML subset reader for Sigma rules (stdlib only).

The installation has no YAML library, and Sigma rules are YAML. Sigma uses a
narrow part of the language, so this reader implements exactly that part and
refuses everything else with a line number:

* block mappings (``key: value``), block sequences (``- item``, including a
  mapping or a sequence inside an item), any indentation width (spaces only);
* scalars: plain (multi-line plain scalars are folded), ``'single'``
  (``''`` escapes a quote), ``"double"`` (backslash escapes ``\\n \\t \\" \\\\
  \\/ \\xHH \\uHHHH``), literal ``|`` and folded ``>`` block scalars with the
  ``-``/``+`` chomping indicators;
* flow collections on one or several lines: ``[a, 'b', 3]``, ``{a: 1}``;
* comments, ``---`` document separators (``load_all``) and ``...``.

Plain scalars resolve like YAML 1.2's core schema, except that hexadecimal
and octal forms stay strings (Sigma values such as ``0xc000006d`` are status
codes, not numbers): ``null``/``~``/empty, ``true``/``false``, decimal integers
and floats, everything else a string.

Not supported (rejected, never guessed): anchors and aliases (``&`` ``*``),
tags (``!``), complex keys (``?``), tabs used for indentation, duplicate keys.
"""
from __future__ import annotations

import re
from typing import Any

MAX_BYTES = 256 * 1024
MAX_DEPTH = 40

_INT = re.compile(r"^[-+]?(0|[1-9][0-9]*)$")
_FLOAT = re.compile(r"^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$")


class YamlError(ValueError):
    def __init__(self, message: str, line: int | None = None) -> None:
        super().__init__(message if line is None else f"line {line}: {message}")
        self.line = line


def _resolve_plain(text: str) -> Any:
    s = text.strip()
    low = s.lower()
    if low in ("", "~", "null"):
        return None
    if low == "true":
        return True
    if low == "false":
        return False
    if _INT.match(s):
        return int(s)
    if _FLOAT.match(s) and any(c.isdigit() for c in s):
        try:
            return float(s)
        except ValueError:
            return s
    return s


def _strip_comment(text: str) -> str:
    """Remove a trailing ``# comment`` outside quotes."""
    quote = None
    i = 0
    while i < len(text):
        c = text[i]
        if quote:
            if quote == '"' and c == "\\":
                i += 2
                continue
            if c == quote:
                if quote == "'" and i + 1 < len(text) and text[i + 1] == "'":
                    i += 2
                    continue
                quote = None
        elif c in "'\"" and (i == 0 or text[i - 1] in " \t[{,:"):
            quote = c
        elif c == "#" and (i == 0 or text[i - 1] in " \t"):
            return text[:i].rstrip()
        i += 1
    return text.rstrip()


def _double(text: str, line: int) -> str:
    out: list[str] = []
    i = 0
    simple = {"n": "\n", "t": "\t", "r": "\r", "\"": "\"", "\\": "\\", "/": "/", "0": "\0",
              " ": " ", "b": "\b", "e": "\x1b", "a": "\x07"}
    while i < len(text):
        c = text[i]
        if c == "\\" and i + 1 < len(text):
            n = text[i + 1]
            if n in simple:
                out.append(simple[n])
                i += 2
                continue
            width = {"x": 2, "u": 4, "U": 8}.get(n)
            if width:
                hexpart = text[i + 2:i + 2 + width]
                if len(hexpart) != width or not all(h in "0123456789abcdefABCDEF" for h in hexpart):
                    raise YamlError("bad escape in double-quoted string", line)
                out.append(chr(int(hexpart, 16)))
                i += 2 + width
                continue
            raise YamlError(f"unknown escape \\{n} in double-quoted string", line)
        out.append(c)
        i += 1
    return "".join(out)


class _Parser:
    def __init__(self, lines: list[str], first_line: int) -> None:
        self.lines = lines
        self.base = first_line
        self.i = 0
        self.depth = 0

    # --- line helpers ---------------------------------------------------------
    def lineno(self, i: int | None = None) -> int:
        return self.base + (self.i if i is None else i)

    @staticmethod
    def indent_of(line: str) -> int:
        return len(line) - len(line.lstrip(" "))

    def is_blank(self, i: int) -> bool:
        s = self.lines[i].strip()
        return not s or s.startswith("#")

    def skip_blank(self) -> None:
        while self.i < len(self.lines) and self.is_blank(self.i):
            self.i += 1

    def check_line(self, i: int) -> None:
        raw = self.lines[i]
        lead = raw[:len(raw) - len(raw.lstrip(" \t"))]
        if "\t" in lead:
            raise YamlError("tabs are not allowed for indentation", self.lineno(i))

    # --- nodes ----------------------------------------------------------------
    def node(self, min_indent: int) -> Any:
        self.skip_blank()
        if self.i >= len(self.lines):
            return None
        self.check_line(self.i)
        line = self.lines[self.i]
        ind = self.indent_of(line)
        if ind < min_indent:
            return None
        content = _strip_comment(line.strip())
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise YamlError("nesting too deep", self.lineno())
        try:
            if content == "-" or content.startswith("- "):
                return self.sequence(ind)
            if self.key_split(content) is not None:
                return self.mapping(ind)
            return self.scalar_lines(ind, content)
        finally:
            self.depth -= 1

    def key_split(self, content: str) -> tuple[str, str] | None:
        """(key, rest) when ``content`` is a ``key: value`` line, else None."""
        if not content or content[0] in "[{#|>" or content == "-" or content.startswith("- "):
            return None
        if content[0] in "&*!?%@`":
            raise YamlError(f"unsupported YAML construct {content[0]!r}", self.lineno())
        if content[0] in "'\"":
            q = content[0]
            j = 1
            while j < len(content):
                if content[j] == "\\" and q == '"':
                    j += 2
                    continue
                if content[j] == q:
                    if q == "'" and j + 1 < len(content) and content[j + 1] == "'":
                        j += 2
                        continue
                    break
                j += 1
            rest = content[j + 1:]
            if not (rest.startswith(":") and (len(rest) == 1 or rest[1] == " ")):
                return None
            raw = content[1:j]
            key = _double(raw, self.lineno()) if q == '"' else raw.replace("''", "'")
            return key, rest[1:].strip()
        m = re.search(r":(\s|$)", content)
        if not m:
            return None
        key = content[:m.start()].strip()
        if not key:
            raise YamlError("empty mapping key", self.lineno())
        return key, content[m.end():].strip()

    def sequence(self, ind: int) -> list:
        items: list = []
        while True:
            self.skip_blank()
            if self.i >= len(self.lines):
                break
            self.check_line(self.i)
            line = self.lines[self.i]
            if self.indent_of(line) != ind:
                if self.indent_of(line) > ind:
                    raise YamlError("bad indentation in a sequence", self.lineno())
                break
            content = line.strip()
            if not (content == "-" or content.startswith("- ")):
                break
            rest = content[1:].lstrip(" ")
            if not _strip_comment(rest):
                self.i += 1
                items.append(self.node(ind + 1))
                continue
            # Re-indent the item's content and parse it as a node in place.
            offset = len(line) - len(content) + (len(content) - len(rest))
            self.lines[self.i] = " " * offset + rest
            items.append(self.node(ind + 1))
        return items

    def mapping(self, ind: int) -> dict:
        out: dict = {}
        while True:
            self.skip_blank()
            if self.i >= len(self.lines):
                break
            self.check_line(self.i)
            line = self.lines[self.i]
            cur = self.indent_of(line)
            if cur < ind:
                break
            if cur > ind:
                raise YamlError("bad indentation in a mapping", self.lineno())
            content = _strip_comment(line.strip())
            if content.startswith("- ") or content == "-":
                break
            split = self.key_split(content)
            if split is None:
                raise YamlError(f"expected 'key: value', got {content[:40]!r}", self.lineno())
            key, rest = split
            if key in out:
                raise YamlError(f"duplicate key {key!r}", self.lineno())
            self.i += 1
            out[key] = self.value(ind, rest)
        return out

    def value(self, ind: int, rest: str) -> Any:
        """The value of a mapping entry whose key line had indentation ``ind``."""
        if not rest:
            self.skip_blank()
            if self.i < len(self.lines):
                nxt = self.lines[self.i]
                c = nxt.strip()
                if self.indent_of(nxt) == ind and (c == "-" or c.startswith("- ")):
                    return self.sequence(ind)
            return self.node(ind + 1)
        if rest[0] in "|>":
            return self.block_scalar(ind, rest)
        if rest[0] in "[{":
            return self.flow_from(rest, ind)
        if rest[0] in "&*!":
            raise YamlError(f"unsupported YAML construct {rest[0]!r}", self.lineno(self.i - 1))
        if rest[0] in "'\"":
            return self.quoted_from(rest, ind)
        return self.plain_continued(ind, rest)

    def plain_continued(self, ind: int, first: str) -> Any:
        parts = [first]
        while self.i < len(self.lines):
            if self.is_blank(self.i):
                j = self.i
                while j < len(self.lines) and self.is_blank(j):
                    j += 1
                if j < len(self.lines) and self.indent_of(self.lines[j]) > ind \
                        and not self.lines[j].strip().startswith("#"):
                    parts.append("\n")
                    self.i = j
                    continue
                break
            line = self.lines[self.i]
            if self.indent_of(line) <= ind:
                break
            parts.append(_strip_comment(line.strip()))
            self.i += 1
        if len(parts) == 1:
            return _resolve_plain(first)
        text = ""
        for p in parts:
            if p == "\n":
                text = text.rstrip(" ") + "\n"
            else:
                text += ("" if not text or text.endswith("\n") else " ") + p
        return text.strip()

    def scalar_lines(self, ind: int, content: str) -> Any:
        self.i += 1
        if content[0] in "[{":
            return self.flow_from(content, ind - 1)
        if content[0] in "'\"":
            return self.quoted_from(content, ind - 1)
        if content[0] in "|>":
            return self.block_scalar(ind - 1, content)
        if content[0] in "&*!?":
            raise YamlError(f"unsupported YAML construct {content[0]!r}", self.lineno(self.i - 1))
        return self.plain_continued(ind - 1, content)

    def quoted_from(self, text: str, ind: int) -> str:
        q = text[0]
        buf = text
        start = self.i - 1
        while True:
            j = 1
            closed = None
            while j < len(buf):
                if q == '"' and buf[j] == "\\":
                    j += 2
                    continue
                if buf[j] == q:
                    if q == "'" and j + 1 < len(buf) and buf[j + 1] == "'":
                        j += 2
                        continue
                    closed = j
                    break
                j += 1
            if closed is not None:
                tail = _strip_comment(buf[closed + 1:]).strip()
                if tail:
                    raise YamlError(f"unexpected text after a quoted string: {tail[:30]!r}",
                                    self.lineno(start))
                inner = buf[1:closed]
                if "\n" in inner:
                    inner = re.sub(r"[ \t]*\n[ \t]*", " ", inner)
                return _double(inner, self.lineno(start)) if q == '"' else inner.replace("''", "'")
            if self.i >= len(self.lines):
                raise YamlError("unterminated quoted string", self.lineno(start))
            buf += "\n" + self.lines[self.i].strip()
            self.i += 1

    def block_scalar(self, ind: int, header: str) -> str:
        header = _strip_comment(header)
        m = re.match(r"^([|>])([-+]?)([1-9]?)([-+]?)$", header)
        if not m:
            raise YamlError(f"bad block scalar header {header!r}", self.lineno(self.i - 1))
        style = m.group(1)
        chomp = m.group(2) or m.group(4)
        explicit = int(m.group(3)) if m.group(3) else None
        raw: list[str] = []
        block_indent = ind + explicit if explicit else None
        while self.i < len(self.lines):
            line = self.lines[self.i]
            if not line.strip():
                raw.append("")
                self.i += 1
                continue
            cur = self.indent_of(line)
            if block_indent is None:
                if cur <= ind:
                    break
                block_indent = cur
            if cur < block_indent:
                break
            raw.append(line[block_indent:])
            self.i += 1
        # trailing empty lines belong to chomping
        trailing = 0
        while raw and raw[-1] == "":
            raw.pop()
            trailing += 1
        if style == "|":
            text = "\n".join(raw)
        else:
            text = ""
            prev_more = False
            for k, ln in enumerate(raw):
                more = ln.startswith(" ") or ln == ""
                if k == 0:
                    text = ln
                elif ln == "":
                    text += "\n"
                elif more or prev_more or text.endswith("\n"):
                    text += ("\n" if not text.endswith("\n") else "") + ln
                else:
                    text += " " + ln
                prev_more = ln.startswith(" ")
        if chomp == "-":
            return text
        if chomp == "+":
            return text + "\n" * (1 + trailing) if raw else "\n" * trailing
        return text + "\n" if raw else ""

    # --- flow collections -----------------------------------------------------
    def flow_from(self, text: str, ind: int) -> Any:
        buf = _strip_comment(text)
        start = self.i - 1
        while True:
            try:
                value, pos = _Flow(buf, self.lineno(start)).parse()
            except _Incomplete:
                if self.i >= len(self.lines):
                    raise YamlError("unterminated flow collection", self.lineno(start)) from None
                buf += " " + _strip_comment(self.lines[self.i].strip())
                self.i += 1
                continue
            if buf[pos:].strip():
                raise YamlError(f"unexpected text after a flow collection: {buf[pos:][:30]!r}",
                                self.lineno(start))
            return value


class _Incomplete(Exception):
    pass


class _Flow:
    def __init__(self, text: str, line: int) -> None:
        self.t = text
        self.p = 0
        self.line = line

    def ws(self) -> None:
        while self.p < len(self.t) and self.t[self.p] in " \t":
            self.p += 1

    def parse(self) -> tuple[Any, int]:
        v = self.value()
        self.ws()
        return v, self.p

    def value(self) -> Any:
        self.ws()
        if self.p >= len(self.t):
            raise _Incomplete
        c = self.t[self.p]
        if c == "[":
            self.p += 1
            out = []
            while True:
                self.ws()
                if self.p >= len(self.t):
                    raise _Incomplete
                if self.t[self.p] == "]":
                    self.p += 1
                    return out
                out.append(self.value())
                self.ws()
                if self.p >= len(self.t):
                    raise _Incomplete
                if self.t[self.p] == ",":
                    self.p += 1
                    continue
                if self.t[self.p] != "]":
                    raise YamlError("expected ',' or ']' in a flow sequence", self.line)
        if c == "{":
            self.p += 1
            out: dict = {}
            while True:
                self.ws()
                if self.p >= len(self.t):
                    raise _Incomplete
                if self.t[self.p] == "}":
                    self.p += 1
                    return out
                key = self.value()
                self.ws()
                if self.p >= len(self.t):
                    raise _Incomplete
                if self.t[self.p] != ":":
                    raise YamlError("expected ':' in a flow mapping", self.line)
                self.p += 1
                if not isinstance(key, (str, int, float, bool)) and key is not None:
                    raise YamlError("flow mapping keys must be scalars", self.line)
                if key in out:
                    raise YamlError(f"duplicate key {key!r}", self.line)
                out[key] = self.value()
                self.ws()
                if self.p >= len(self.t):
                    raise _Incomplete
                if self.t[self.p] == ",":
                    self.p += 1
                    continue
                if self.t[self.p] != "}":
                    raise YamlError("expected ',' or '}' in a flow mapping", self.line)
        if c in "'\"":
            q = c
            j = self.p + 1
            while j < len(self.t):
                if q == '"' and self.t[j] == "\\":
                    j += 2
                    continue
                if self.t[j] == q:
                    if q == "'" and j + 1 < len(self.t) and self.t[j + 1] == "'":
                        j += 2
                        continue
                    break
                j += 1
            if j >= len(self.t):
                raise _Incomplete
            raw = self.t[self.p + 1:j]
            self.p = j + 1
            return _double(raw, self.line) if q == '"' else raw.replace("''", "'")
        if c in "&*!":
            raise YamlError(f"unsupported YAML construct {c!r}", self.line)
        j = self.p
        while j < len(self.t) and self.t[j] not in ",]}" and not (
                self.t[j] == ":" and (j + 1 >= len(self.t) or self.t[j + 1] in " ,]}")):
            j += 1
        raw = self.t[self.p:j]
        self.p = j
        return _resolve_plain(raw)


def load_all(text: str) -> list[Any]:
    """Every document of ``text`` (``---`` separated)."""
    if text is None:
        raise YamlError("empty input")
    if len(text.encode("utf-8", "replace")) > MAX_BYTES:
        raise YamlError(f"input larger than {MAX_BYTES // 1024} KB")
    text = text.replace("\r\n", "\n").replace("\r", "\n").lstrip("﻿")
    docs: list[list[str]] = [[]]
    starts = [1]
    for n, line in enumerate(text.split("\n"), start=1):
        s = line.rstrip()
        if s.startswith("%"):
            raise YamlError("YAML directives are not supported", n)
        if s == "---" or s.startswith("--- "):
            if any(x.strip() and not x.strip().startswith("#") for x in docs[-1]) or len(docs) > 1:
                docs.append([])
                starts.append(n + 1)
            else:
                docs[-1] = []
                starts[-1] = n + 1
            rest = s[3:].strip()
            if rest:
                docs[-1].append(rest)
            continue
        if s == "...":
            docs.append([])
            starts.append(n + 1)
            continue
        docs[-1].append(line)
    out = []
    for lines, first in zip(docs, starts):
        if not any(x.strip() and not x.strip().startswith("#") for x in lines):
            continue
        p = _Parser(lines, first)
        value = p.node(0)
        p.skip_blank()
        if p.i < len(p.lines):
            raise YamlError("unexpected content (check the indentation)", p.lineno())
        out.append(value)
    return out


def load(text: str) -> Any:
    docs = load_all(text)
    if not docs:
        raise YamlError("the document is empty")
    if len(docs) > 1:
        raise YamlError("expected one YAML document, found several")
    return docs[0]
