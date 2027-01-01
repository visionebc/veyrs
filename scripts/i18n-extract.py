#!/usr/bin/env python3
"""Build the English console catalogs from the console sources.

    python3 scripts/i18n-extract.py            # (re)write the en catalogs
    python3 scripts/i18n-extract.py --check    # exit 1 if an en catalog is stale

Writes ``frontend/console/i18n/en/core.json`` from ``app.js`` and
``index.html``, and ``frontend/console/i18n/en/<module>.json`` from every
``frontend/console/modules/<module>.js`` (its ``t('...')`` /
``VEYRS.t('...')`` calls). Each catalog maps a source string to itself, sorted,
so the output is deterministic and a diff shows exactly which strings changed.

The console translates by EXACT (whitespace-normalised) source text after
every render (docs/functional/i18n.md). What is extracted therefore mirrors
what ends up in the DOM as one text node or one attribute value:

* text between tags in template literals and HTML-bearing strings; an
  interpolation inside the text becomes a ``{name}`` placeholder (the console
  matches it as a pattern), an interpolation that produces markup splits the
  text, exactly as it does in the browser;
* a single lower-case word set in ``<em>``, ``<strong>``, ``<b>`` or ``<i>``
  (``is <em>not</em> undone``): its own text node in the DOM, so its own key
  (never inside ``<code>``, ``<kbd>``, ``<pre>``, ``<samp>``);
* the attributes ``title``, ``placeholder``, ``aria-label`` and ``alt``;
* string literals in UI positions: ``label:``, ``title:``, ``group:``,
  ``blurb:``, hint/note/empty-state keys, arguments of ``toast/ok/err/t/tr``,
  ``.textContent =`` / ``.title =`` assignments, ternary branches that read
  as words, and the values of the Configure/Administration blurb tables;
* the text and those attributes of ``index.html``.

The script is a small purpose-built JavaScript lexer (strings, templates with
nested ``${}``, comments, regular-expression literals) -- no dependency.
"""
from __future__ import annotations

import argparse
import html
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONSOLE = ROOT / "frontend" / "console"
OUT = CONSOLE / "i18n" / "en"

ATTRS = ("title", "placeholder", "aria-label", "alt")
UI_KEYS = {
    "label", "title", "group", "blurb", "hint", "note", "emptyTitle", "emptyHint", "dismiss",
    "what", "who", "effect", "warn", "text", "placeholder", "help", "desc", "description",
    "heading", "message", "confirm", "subtitle", "sec", "tip", "caption", "legend", "unit",
    "empty", "kind",
}
UI_CALLS = {"toast", "ok", "err", "t", "tr", "confirm", "alert", "notConfigured"}
#: Tables whose every word-like string value is UI text.
UI_TABLES = ("CONFIGURE_BLURB", "CONFIGURE_SECTION", "ADMIN_BLURB", "PAGE_HELP", "MFA_LABEL", "THEME_LABEL",
             "JOB_LABEL", "SHARED_SECTIONS", "INTAKE_KIND")
#: An interpolation whose source matches this produces markup: it splits text.
MARKUP_EXPR = re.compile(
    r"<|\bicon\(|\.map\(|\.join\(|Pill\(|\btable\(|\bkpi\w*\(|\bbars\(|\bdonut\(|\bring\(|"
    r"\bmeter\(|\bsparkline\(|\btrendChart\(|\bexplainer\(|\bnotConfigured\(|\bhistogram\(|"
    r"\brankedBars\(|\bsplitBars\(|\bstackBar\(|\bchips?\(|Html\(|\blazy\(|\bmoduleOffState\(|"
    r"\bjobPill\(|\bladderSteps\(|\bmatchChips\(|\bdelta\(|\bfmtDate\(|\bfmtDay\(|PLATFORM_HINT|"
    r"\bscopeBanner\(|\blink\(|\bhead\(")
WORDY = re.compile(r"[A-Za-z]{2,}")
IDENTISH = re.compile(r"^[a-z0-9_.:/#?=&%-]+$")       # 'st-ok', 'veyrs.theme', '/api/x'


# --------------------------------------------------------------------------
# Lexer
# --------------------------------------------------------------------------
class Tok:
    __slots__ = ("kind", "value", "parts", "pos")

    def __init__(self, kind, value, pos, parts=None):
        self.kind, self.value, self.pos, self.parts = kind, value, pos, parts

    def __repr__(self):  # pragma: no cover - debugging aid
        return f"Tok({self.kind},{self.value!r})"


_PUNCT_BEFORE_REGEX = set("(,=:[!&|?{};+-*%<>~^")
_KEYWORDS_BEFORE_REGEX = {"return", "typeof", "case", "do", "else", "in", "of", "new", "delete",
                          "void", "throw", "instanceof", "yield", "await"}


def _read_string(src: str, i: int) -> tuple[str, int]:
    q = src[i]
    j, out = i + 1, []
    while j < len(src):
        c = src[j]
        if c == "\\":
            nxt = src[j + 1] if j + 1 < len(src) else ""
            out.append({"n": "\n", "t": "\t", "'": "'", '"': '"', "\\": "\\", "`": "`"}.get(nxt, nxt))
            j += 2
            continue
        if c == q:
            return "".join(out), j + 1
        if c == "\n":
            break
        out.append(c)
        j += 1
    return "".join(out), j


def _read_template(src: str, i: int) -> tuple[list, int]:
    """`...` starting at src[i] == '`' -> ([('text', s) | ('expr', src)], end)."""
    parts, buf, j = [], [], i + 1
    while j < len(src):
        c = src[j]
        if c == "\\":
            nxt = src[j + 1] if j + 1 < len(src) else ""
            buf.append({"n": "\n", "t": "\t", "`": "`", "$": "$", "\\": "\\"}.get(nxt, "\\" + nxt))
            j += 2
            continue
        if c == "`":
            if buf:
                parts.append(("text", "".join(buf)))
            return parts, j + 1
        if c == "$" and src[j + 1:j + 2] == "{":
            if buf:
                parts.append(("text", "".join(buf)))
                buf = []
            k = _skip_expr(src, j + 2)
            parts.append(("expr", src[j + 2:k]))
            j = k + 1
            continue
        buf.append(c)
        j += 1
    return parts, j


def _skip_expr(src: str, i: int) -> int:
    """Index of the `}` closing a `${` expression that starts at src[i]."""
    depth, j = 0, i
    while j < len(src):
        c = src[j]
        if c in "'\"":
            _, j = _read_string(src, j)
            continue
        if c == "`":
            _, j = _read_template(src, j)
            continue
        if c == "/" and src[j + 1:j + 2] == "/":
            j = src.find("\n", j)
            j = len(src) if j < 0 else j
            continue
        if c == "/" and src[j + 1:j + 2] == "*":
            j = src.find("*/", j + 2) + 2
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            if depth == 0:
                return j
            depth -= 1
        j += 1
    return j


def _read_regex(src: str, i: int) -> int:
    j, in_class = i + 1, False
    while j < len(src):
        c = src[j]
        if c == "\\":
            j += 2
            continue
        if c == "\n":
            return j
        if in_class:
            if c == "]":
                in_class = False
        elif c == "[":
            in_class = True
        elif c == "/":
            j += 1
            while j < len(src) and src[j].isalpha():
                j += 1
            return j
        j += 1
    return j


def lex(src: str) -> list[Tok]:
    toks: list[Tok] = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c in " \t\r\n":
            i += 1
            continue
        if c == "/" and src[i + 1:i + 2] == "/":
            k = src.find("\n", i)
            i = n if k < 0 else k
            continue
        if c == "/" and src[i + 1:i + 2] == "*":
            k = src.find("*/", i + 2)
            i = n if k < 0 else k + 2
            continue
        if c in "'\"":
            s, j = _read_string(src, i)
            toks.append(Tok("str", s, i))
            i = j
            continue
        if c == "`":
            parts, j = _read_template(src, i)
            toks.append(Tok("tpl", None, i, parts))
            i = j
            continue
        if c == "/":
            prev = toks[-1] if toks else None
            if prev is None or (prev.kind == "punct" and prev.value[-1] in _PUNCT_BEFORE_REGEX) \
                    or (prev.kind == "ident" and prev.value in _KEYWORDS_BEFORE_REGEX):
                i = _read_regex(src, i)
                toks.append(Tok("regex", "", i))
                continue
        if c.isalpha() or c in "_$":
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] in "_$"):
                j += 1
            toks.append(Tok("ident", src[i:j], i))
            i = j
            continue
        if c.isdigit():
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] in "._"):
                j += 1
            toks.append(Tok("num", src[i:j], i))
            i = j
            continue
        # multi-char punctuators we care about
        for p in ("=>", "===", "!==", "==", "!=", "&&", "||", "??", "?.", "..."):
            if src.startswith(p, i):
                toks.append(Tok("punct", p, i))
                i += len(p)
                break
        else:
            toks.append(Tok("punct", c, i))
            i += 1
    # one sentence  + split over lines is one string at runtime, so it is
    # one key: a key per piece would never match what the console shows.
    merged: list[Tok] = []
    for t in toks:
        if t.kind == "str" and len(merged) >= 2 and merged[-1].kind == "punct" \
                and merged[-1].value == "+" and merged[-2].kind == "str":
            merged.pop()
            merged[-1] = Tok("str", merged[-1].value + t.value, merged[-1].pos)
            continue
        merged.append(t)
    return merged


# --------------------------------------------------------------------------
# Extraction
# --------------------------------------------------------------------------
def norm(s: str) -> str:
    return re.sub(r"\s+", " ", s.replace(" ", " ")).strip()


def keep(s: str) -> bool:
    s = norm(s)
    if not s or len(s) > 600 or not WORDY.search(s):
        return False
    bare = re.sub(r"\{[A-Za-z_]\w*\}", "", s)
    if not WORDY.search(bare):
        return False
    if IDENTISH.match(s):                  # class names, keys, paths
        return False
    if s.startswith(("http://", "https://", "#/", "/api", "./")):
        return False
    return True


def keep_call(s: str) -> bool:
    """An explicit ``t('...')`` / ``tr('...')`` argument.

    The author declared it UI text, so the identifier heuristics of ``keep``
    (lower-case single words such as ``'closed'``, short units such as
    ``'{n} h'``) do not apply: the console looks the exact string up in the
    catalog, and a translation of a key missing from the English catalog is
    rejected as unknown by i18n-check. Only strings with no letter at all
    (``'{p}%'``) and URLs are left out.
    """
    s = norm(s)
    if not s or len(s) > 600 or s.startswith(("http://", "https://", "#/", "/api", "./")):
        return False
    return re.search(r"[A-Za-z]", re.sub(r"\{[A-Za-z_]\w*\}", "", s)) is not None


def _ph_name(expr: str, used: dict[str, int]) -> str:
    e = expr.strip()
    m = re.fullmatch(r"(?:esc|fmtNum|fmtPct|fmtScore|String|Number|titleCase|nbsp)\((.+)\)", e, re.S)
    inner = (m.group(1) if m else e).strip()
    name = "v"
    if re.fullmatch(r"[\w$.?]+\.length", inner):
        name = "count"
    else:
        mm = re.fullmatch(r"[\w$]+(?:\??\.[\w$]+)*", inner)
        if mm:
            name = re.split(r"\??\.", inner)[-1]
    name = re.sub(r"\W", "", name) or "v"
    if not re.match(r"[A-Za-z_]", name):
        name = "v"
    used[name] = used.get(name, 0) + 1
    return name if used[name] == 1 else f"{name}{used[name]}"


SENT = "\x00"


def _flatten(parts) -> tuple[str, list[str]]:
    """Template parts -> text with sentinels \\x00<i>\\x00 for expressions."""
    out, exprs = [], []
    for kind, val in parts:
        if kind == "text":
            out.append(val)
        else:
            out.append(f"{SENT}{len(exprs)}{SENT}")
            exprs.append(val)
    return "".join(out), exprs


_TAG = re.compile(r"<[^<>]*>")
_CODE_EL = re.compile(r"<(code|kbd|pre|samp|textarea)\b[^>]*>.*?</\1>"
                      r"|<(span|td|div|dd)\b[^>]*class=\"[^\"]*\bmono\b[^\"]*\"[^>]*>[^<]*</\2>", re.S)
_SENT_RE = re.compile(SENT + r"(\d+)" + SENT)
#: One lower-case word set in emphasis ("This is <em>not</em> undone"): the
#: browser makes it its own text node, so it is its own key -- even though it
#: looks like an identifier to ``keep``. <code>/<kbd>/... never (removed first).
_EMPH_WORD = re.compile(r"<(em|strong|b|i)\b([^>]*)>\s*([a-z][a-z'-]*)\s*</\1>")


def _emphasis_words(text: str, out: set[str]) -> None:
    for m in _EMPH_WORD.finditer(text):
        if "data-no-i18n" not in m.group(2) and len(m.group(3)) > 1:
            out.add(m.group(3))


def _segments_to_keys(text: str, exprs: list[str], out: set[str]) -> None:
    """Text between tags -> keys, splitting at markup-producing expressions."""
    pieces, buf = [], []
    pos = 0
    for m in _SENT_RE.finditer(text):
        buf.append(("lit", text[pos:m.start()]))
        expr = exprs[int(m.group(1))]
        if MARKUP_EXPR.search(expr) or "`" in expr:
            pieces.append(buf)
            buf = []
        else:
            buf.append(("expr", expr))
        pos = m.end()
    buf.append(("lit", text[pos:]))
    pieces.append(buf)
    for piece in pieces:
        used: dict[str, int] = {}
        s = "".join(html.unescape(v) if k == "lit" else "{" + _ph_name(v, used) + "}"
                    for k, v in piece)
        if keep(s):
            out.add(norm(s))
        for k, v in piece:                 # 'Yes' / 'No' branches of a text interpolation
            if k == "expr":
                _ternary_words(v, out)


def _ternary_words(expr: str, out: set[str]) -> None:
    for t in lex(expr):
        if t.kind == "str" and _wordlike(t.value):
            out.add(norm(t.value))
        elif t.kind == "str" and "<" in t.value:
            _html_keys(t.value, [], out)
        elif t.kind == "tpl":
            _template_keys(t.parts, out)


def _wordlike(s: str) -> bool:
    s2 = norm(s)
    return keep(s2) and (s2[:1].isupper() or " " in s2) and not re.search(r"[<>=]|\b\w+\(", s2)


def _html_keys(text: str, exprs: list[str], out: set[str]) -> None:
    # Never translated at runtime (code, keys, monospace values): not extracted.
    text = _CODE_EL.sub("<x>", text)
    _emphasis_words(text, out)
    # attributes first, then text between tags
    for tag in _TAG.findall(text):
        for name in ATTRS:
            for m in re.finditer(rf'(?<![\w-]){re.escape(name)}="([^"]*)"', tag):
                val = m.group(1)
                used: dict[str, int] = {}
                s = _SENT_RE.sub(lambda mm: "{" + _ph_name(exprs[int(mm.group(1))], used) + "}"
                                 if not MARKUP_EXPR.search(exprs[int(mm.group(1))]) else " ", val)
                s = html.unescape(s)
                if keep(s):
                    out.add(norm(s))
                for mm in _SENT_RE.finditer(val):
                    _ternary_words(exprs[int(mm.group(1))], out)
        # expressions inside tags (class names, ids) contribute nothing as text,
        # but their own nested templates and strings are visited by the caller.
    for seg in _TAG.split(text):
        if seg.strip():
            _segments_to_keys(seg, exprs, out)


def _template_keys(parts, out: set[str]) -> None:
    text, exprs = _flatten(parts)
    is_html = "<" in text and ">" in text
    if is_html:
        _html_keys(text, exprs, out)
    for e in exprs:                        # nested templates and strings inside ${...}
        for t in lex(e):
            if t.kind == "tpl":
                _template_keys(t.parts, out)
            elif t.kind == "str" and "<" in t.value and ">" in t.value:
                _html_keys(t.value, [], out)
    return None


def _ui_template_value(parts, out: set[str]) -> None:
    """A template used as plain UI text (toast(`Saved ${n} rows`))."""
    text, exprs = _flatten(parts)
    if "<" in text and ">" in text:
        _html_keys(text, exprs, out)
    else:
        _segments_to_keys(text, exprs, out)


def extract_js(src: str, *, calls_only: bool = False) -> set[str]:
    toks = lex(src)
    out: set[str] = set()
    table_ranges = []
    if not calls_only:
        for name in UI_TABLES:
            m = re.search(rf"const {name} = \{{", src)
            if m:
                end = src.find("\n};", m.end())
                table_ranges.append((m.end(), end if end > 0 else m.end()))

    def in_table(pos: int) -> bool:
        return any(a <= pos <= b for a, b in table_ranges)

    assign_until = -1
    for idx, t in enumerate(toks):
        prev = toks[idx - 1] if idx else None
        prev2 = toks[idx - 2] if idx > 1 else None
        if t.kind not in ("str", "tpl"):
            if t.kind == "punct" and t.value == "=" and prev is not None and prev.kind == "ident" \
                    and prev.value in ("textContent", "title", "innerText", "placeholder") \
                    and prev2 is not None and prev2.value == ".":
                assign_until = t.pos + 400
            if t.kind == "punct" and t.value == ";":
                assign_until = -1
            continue
        # call argument: f('...') / VEYRS.t('...')
        is_call = (prev is not None and prev.value == "(" and prev2 is not None
                   and prev2.kind == "ident" and prev2.value in UI_CALLS)
        if calls_only:
            if is_call and prev2.value in ("t", "tr"):
                if t.kind == "str" and keep_call(t.value):
                    out.add(norm(t.value))
                elif t.kind == "tpl":
                    _ui_template_value(t.parts, out)
            if t.kind == "tpl":
                # Module pages build their markup in template literals: the
                # t() calls inside ${...} are UI strings too (0.46 missed them).
                for kind, value in t.parts or []:
                    if kind == "expr":
                        out |= extract_js(value, calls_only=True)
                # ... and so is a literal emphasised word in that markup.
                _emphasis_words(_CODE_EL.sub("<x>", _flatten(t.parts or [])[0]), out)
            continue
        if t.kind == "tpl":
            if is_call or assign_until >= t.pos or (prev is not None and prev.value == ":" and prev2 is not None
                           and prev2.kind == "ident" and prev2.value in UI_KEYS):
                _ui_template_value(t.parts, out)
            else:
                _template_keys(t.parts, out)
            continue
        s = t.value
        if "<" in s and ">" in s and re.search(r"<[a-zA-Z/][^>]*>", s):
            _html_keys(s, [], out)
            continue
        ui = False
        if is_call:
            ui = True
        elif prev is not None and prev.value == ":" and prev2 is not None and \
                ((prev2.kind == "ident" and prev2.value in UI_KEYS)):
            ui = True
        elif assign_until >= t.pos:
            ui = _wordlike(s)
        elif in_table(t.pos):
            ui = _wordlike(s)
        elif prev is not None and prev.value in ("?", ":") and _wordlike(s):
            nxt = toks[idx + 1] if idx + 1 < len(toks) else None
            ui = nxt is not None and nxt.value in (":", ",", ")", "}", ";", "]")
        elif prev is not None and prev.value in ("||", "??") and _wordlike(s):
            ui = True
        if ui and (keep_call(s) if is_call and prev2.value in ("t", "tr") else keep(s)):
            out.add(norm(s))
    return out


def extract_html(src: str) -> set[str]:
    out: set[str] = set()
    body = re.sub(r"<!--.*?-->", "", src, flags=re.S)
    body = re.sub(r"<(script|style)\b.*?</\1>", "", body, flags=re.S | re.I)
    body = re.sub(r"<head>.*?</head>", lambda m: re.sub(r"<title>.*?</title>", "", m.group(0)),
                  body, flags=re.S)
    _html_keys(body, [], out)
    return out


def build() -> dict[str, dict[str, str]]:
    app = (CONSOLE / "app.js").read_text(encoding="utf-8")
    index = (CONSOLE / "index.html").read_text(encoding="utf-8")
    core = extract_js(app) | extract_html(index)
    catalogs = {"core": core}
    mod_dir = CONSOLE / "modules"
    if mod_dir.is_dir():
        for path in sorted(mod_dir.glob("*.js")):
            catalogs[path.stem] = extract_js(path.read_text(encoding="utf-8"), calls_only=True)
    return {name: {k: k for k in sorted(keys)} for name, keys in catalogs.items()}


def render(catalog: dict[str, str]) -> str:
    return json.dumps(catalog, ensure_ascii=False, indent=1, sort_keys=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true", help="exit 1 if an en catalog is stale")
    args = ap.parse_args(argv)
    stale = []
    for name, catalog in build().items():
        path = OUT / f"{name}.json"
        text = render(catalog)
        current = path.read_text(encoding="utf-8") if path.exists() else None
        if current == text:
            continue
        if args.check:
            stale.append(f"{path.relative_to(ROOT)} ({len(catalog)} strings)")
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
            print(f"wrote {path.relative_to(ROOT)}: {len(catalog)} strings")
    if stale:
        print("stale English catalogs (run python3 scripts/i18n-extract.py):\n  " + "\n  ".join(stale))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
