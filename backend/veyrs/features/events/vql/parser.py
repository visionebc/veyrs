"""VQL parser: tokens -> :class:`ast.Query`.

Grammar (informal; the reference is docs/functional/security-events.md):

    query    := [search] { "|" command }
    search   := or ;  or := and { OR and } ;  and := not { [AND] not }
    not      := NOT not | "(" or ")" | term
    term     := field op value | field IN "(" value {"," value} ")"
              | cidrmatch "(" "cidr" "," field ")" | "*" | word | "string"
    command  := search s | where e | fields [+|-] f {,f} | rename f as g {, f as g}
              | eval f = e {, f = e} | stats agg {[,] agg} [by f {,f}]
              | timechart [span=N(s|m|h|d|w)] [limit=N] agg {[,] agg} [by f]
              | sort [-|+]f {, [-|+]f} | head [N] | tail [N] | dedup f {,f}
              | top [N] f {,f} | rare [N] f {,f}
              | join [type=inner|left] [ "[" query "]" ] [on] f {,f}
              | lookup table on f | bin f span=X [as g]
    agg      := fn [ "(" [field] ")" ] [as name]
    e        := eval expression: OR/AND/NOT, comparisons (= != < <= > >= IN),
                + - * / (space-separated), function calls, fields, literals
"""
from __future__ import annotations

import re

from ..fields import DOC_PATH_RE, resolve_name
from . import ast
from .errors import VQLError
from .lexer import Token, tokenize

AGG_FUNCS = {"count": "count", "c": "count", "dc": "dc", "distinct_count": "dc", "sum": "sum",
             "avg": "avg", "mean": "avg", "min": "min", "max": "max", "p50": "p50",
             "median": "p50", "p90": "p90", "p95": "p95", "p99": "p99", "values": "values"}
EVAL_FUNCS = {"lower", "upper", "len", "coalesce", "if", "round", "floor", "now", "strftime",
              "case", "cidrmatch", "isnull", "isnotnull", "like", "tonumber", "tostring", "abs",
              "substr"}
COMMANDS = ("search", "where", "fields", "rename", "eval", "stats", "timechart", "sort", "head",
            "tail", "dedup", "top", "rare", "join", "lookup", "bin")
_SPAN = re.compile(r"^(\d+)(s|sec|m|min|h|hr|d|day|w|wk)$", re.I)
_UNIT = {"s": 1, "sec": 1, "m": 60, "min": 60, "h": 3600, "hr": 3600, "d": 86400, "day": 86400,
         "w": 604800, "wk": 604800}
_NUMBER = re.compile(r"^-?(\d+(\.\d*)?|\.\d+)([eE][-+]?\d+)?$")
_ALIAS = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]{0,63}$")
MAX_DEPTH = 3
MAX_HEAD = 100000


def parse_span(value: str, pos: int) -> int:
    m = _SPAN.match(value or "")
    if not m:
        raise VQLError(f"bad span {value!r} (use e.g. 30s, 5m, 1h, 1d, 1w)", pos)
    seconds = int(m.group(1)) * _UNIT[m.group(2).lower()]
    if seconds <= 0:
        raise VQLError("span must be positive", pos)
    return seconds


def is_number(text: str) -> bool:
    return bool(_NUMBER.match(text))


class _Time:
    def __init__(self, field: str, value: str, pos: int) -> None:
        self.field, self.value, self.pos = field, value, pos


class Parser:
    def __init__(self, tokens: list[Token], text: str, depth: int = 0) -> None:
        self.t = tokens
        self.i = 0
        self.text = text
        self.depth = depth

    # --- token helpers ---------------------------------------------------------
    @property
    def tok(self) -> Token:
        return self.t[self.i]

    def peek(self, k: int = 1) -> Token:
        return self.t[min(self.i + k, len(self.t) - 1)]

    def next(self) -> Token:
        tok = self.t[self.i]
        if self.i < len(self.t) - 1:
            self.i += 1
        return tok

    def expect(self, kind: str, what: str) -> Token:
        if self.tok.kind != kind:
            raise VQLError(f"expected {what}", self.tok.pos)
        return self.next()

    def at_end(self) -> bool:
        return self.tok.kind in ("EOF", "PIPE", "RBRACK")

    def field_name(self, what: str = "a field name") -> tuple[str, int]:
        tok = self.tok
        if tok.kind != "WORD" or tok.quoted:
            raise VQLError(f"expected {what}", tok.pos)
        self.next()
        return check_field(tok.value, tok.pos), tok.pos

    def field_list(self) -> list[str]:
        names = [self.field_name()[0]]
        while self.tok.kind == "COMMA":
            self.next()
            names.append(self.field_name()[0])
        return names

    def int_arg(self, default: int, *, lo: int = 1, hi: int = MAX_HEAD) -> int:
        tok = self.tok
        if tok.kind == "WORD" and tok.value.isdigit():
            self.next()
            n = int(tok.value)
            if not lo <= n <= hi:
                raise VQLError(f"must be between {lo} and {hi}", tok.pos)
            return n
        return default

    def option(self, name: str) -> tuple[str, int] | None:
        """``name=value`` at the cursor (consumed) or None."""
        tok = self.tok
        if tok.is_word(name) and self.peek().kind == "OP" and self.peek().value == "=":
            self.next()
            self.next()
            val = self.tok
            if val.kind not in ("WORD", "STRING"):
                raise VQLError(f"{name}= needs a value", val.pos)
            self.next()
            return val.value, val.pos
        return None

    # --- query ---------------------------------------------------------------------
    def query(self) -> ast.Query:
        search = None
        earliest = latest = None
        if self.tok.is_word("search"):
            self.next()
        if not self.at_end():
            search, times = self.search_with_times()
            for t in times:
                if t.field == "earliest":
                    earliest = (t.value, t.pos)
                else:
                    latest = (t.value, t.pos)
        commands = []
        while self.tok.kind == "PIPE":
            self.next()
            commands.append(self.command())
        if self.tok.kind not in ("EOF", "RBRACK"):
            raise VQLError(f"unexpected {self.tok.value!r}", self.tok.pos)
        return ast.Query(search=search, earliest=earliest, latest=latest, commands=commands,
                         text=self.text)

    # --- search expression -------------------------------------------------------
    def search_with_times(self):
        expr = self.s_or()
        times: list[_Time] = []

        def strip(node, top: bool):
            if isinstance(node, _Time):
                if not top:
                    raise VQLError(f"{node.field}= may only appear at the top level of the search",
                                   node.pos)
                times.append(node)
                return None
            if isinstance(node, ast.SAnd):
                items = [strip(x, top) for x in node.items]
                items = [x for x in items if x is not None]
                if not items:
                    return None
                return items[0] if len(items) == 1 else ast.SAnd(items)
            if isinstance(node, ast.SOr):
                return ast.SOr([strip(x, False) for x in node.items])
            if isinstance(node, ast.SNot):
                return ast.SNot(strip(node.item, False), node.pos)
            return node

        return strip(expr, True), times

    def s_or(self):
        items = [self.s_and()]
        while self.tok.is_word("or"):
            self.next()
            items.append(self.s_and())
        return items[0] if len(items) == 1 else ast.SOr(items)

    def s_and(self):
        items = [self.s_not()]
        while not self.at_end() and self.tok.kind != "RPAREN" and not self.tok.is_word("or"):
            if self.tok.is_word("and"):
                self.next()
            items.append(self.s_not())
        return items[0] if len(items) == 1 else ast.SAnd(items)

    def s_not(self):
        tok = self.tok
        if tok.is_word("not"):
            self.next()
            return ast.SNot(self.s_not(), tok.pos)
        if tok.kind == "LPAREN":
            self.next()
            inner = self.s_or()
            self.expect("RPAREN", "')'")
            return inner
        return self.s_term()

    def s_term(self):
        tok = self.tok
        if tok.kind == "ARITH" and tok.value == "*":
            self.next()
            return ast.SAll(tok.pos)
        if tok.kind == "WORD" and not tok.quoted and tok.value.lower() == "cidrmatch" \
                and self.peek().kind == "LPAREN":
            self.next()
            self.next()
            cidr = self.tok
            if cidr.kind not in ("STRING", "WORD"):
                raise VQLError("cidrmatch needs a CIDR as its first argument", cidr.pos)
            self.next()
            self.expect("COMMA", "',' in cidrmatch(cidr, field)")
            field, _ = self.field_name()
            self.expect("RPAREN", "')'")
            return ast.SCidr(cidr.value, field, tok.pos)
        if tok.kind == "WORD" and not tok.quoted and self.peek().kind == "OP":
            self.next()
            op = self.next()
            val = self.tok
            if val.kind not in ("WORD", "STRING"):
                raise VQLError(f"expected a value after {tok.value}{op.value}", val.pos)
            self.next()
            name = tok.value.lower()
            if name in ("earliest", "latest"):
                if op.value != "=":
                    raise VQLError(f"{name} only takes '='", op.pos)
                return _Time(name, val.value, val.pos)
            return ast.SCompare(check_field(tok.value, tok.pos), op.value, val.value, val.quoted,
                                tok.pos)
        if tok.kind == "WORD" and not tok.quoted and self.peek().is_word("in") \
                and self.peek(2).kind == "LPAREN":
            self.next()
            self.next()
            self.next()
            values = []
            while True:
                v = self.tok
                if v.kind not in ("WORD", "STRING"):
                    raise VQLError("expected a value in the IN list", v.pos)
                values.append(v.value)
                self.next()
                if self.tok.kind == "COMMA":
                    self.next()
                    continue
                self.expect("RPAREN", "')' closing the IN list")
                break
            if len(values) > 1000:
                raise VQLError("IN list longer than 1000 values", tok.pos)
            return ast.SIn(check_field(tok.value, tok.pos), values, tok.pos)
        if tok.kind in ("WORD", "STRING"):
            self.next()
            if tok.kind == "WORD" and tok.value == "*":
                return ast.SAll(tok.pos)
            return ast.SText(tok.value, tok.pos)
        raise VQLError(f"unexpected {tok.value or 'end of query'!r}", tok.pos)

    # --- eval expression -------------------------------------------------------
    def e_or(self):
        left = self.e_and()
        while self.tok.is_word("or"):
            pos = self.next().pos
            left = ast.EBin("OR", left, self.e_and(), pos)
        return left

    def e_and(self):
        left = self.e_not()
        while self.tok.is_word("and"):
            pos = self.next().pos
            left = ast.EBin("AND", left, self.e_not(), pos)
        return left

    def e_not(self):
        if self.tok.is_word("not"):
            pos = self.next().pos
            return ast.ENot(self.e_not(), pos)
        return self.e_cmp()

    def e_cmp(self):
        left = self.e_add()
        if self.tok.kind == "OP":
            op = self.next()
            return ast.EBin(op.value, left, self.e_add(), op.pos)
        if self.tok.is_word("in") and self.peek().kind == "LPAREN":
            pos = self.next().pos
            self.next()
            values = [self.e_or()]
            while self.tok.kind == "COMMA":
                self.next()
                values.append(self.e_or())
            self.expect("RPAREN", "')' closing the IN list")
            return ast.EIn(left, values, pos)
        return left

    def e_add(self):
        left = self.e_mul()
        while self.tok.kind == "ARITH" and self.tok.value in "+-":
            op = self.next()
            left = ast.EBin(op.value, left, self.e_mul(), op.pos)
        return left

    def e_mul(self):
        left = self.e_unary()
        while self.tok.kind == "ARITH" and self.tok.value in "*/":
            op = self.next()
            left = ast.EBin(op.value, left, self.e_unary(), op.pos)
        return left

    def e_unary(self):
        if self.tok.kind == "ARITH" and self.tok.value == "-":
            pos = self.next().pos
            return ast.EBin("-", ast.ELit(0, pos), self.e_unary(), pos)
        return self.e_atom()

    def e_atom(self):
        tok = self.tok
        if tok.kind == "LPAREN":
            self.next()
            inner = self.e_or()
            self.expect("RPAREN", "')'")
            return inner
        if tok.kind == "STRING":
            self.next()
            return ast.ELit(tok.value, tok.pos)
        if tok.kind != "WORD":
            raise VQLError(f"expected a value, field or function, got {tok.value or 'end'!r}", tok.pos)
        self.next()
        word = tok.value
        low = word.lower()
        if self.tok.kind == "LPAREN":
            if low not in EVAL_FUNCS:
                raise VQLError(f"unknown function {word!r}", tok.pos)
            self.next()
            args = []
            if self.tok.kind != "RPAREN":
                args.append(self.e_or())
                while self.tok.kind == "COMMA":
                    self.next()
                    args.append(self.e_or())
            self.expect("RPAREN", f"')' closing {word}(")
            return ast.EFunc(low, args, tok.pos)
        if low in ("true", "false"):
            return ast.ELit(low == "true", tok.pos)
        if low == "null":
            return ast.ELit(None, tok.pos)
        if is_number(word):
            return ast.ELit(float(word) if any(c in word for c in ".eE") else int(word), tok.pos)
        return ast.EField(check_field(word, tok.pos), tok.pos)

    # --- commands -------------------------------------------------------------------
    def command(self) -> ast.Command:
        tok = self.tok
        if tok.kind != "WORD" or tok.quoted or tok.value.lower() not in COMMANDS:
            raise VQLError(f"unknown command {tok.value or '(empty)'!r}; commands: "
                           + ", ".join(COMMANDS), tok.pos)
        name = tok.value.lower()
        self.next()
        return getattr(self, "c_" + name)(tok.pos)

    def c_search(self, pos):
        expr, times = self.search_with_times()
        if times:
            raise VQLError("earliest/latest belong in the initial search, not in | search",
                           times[0].pos)
        if expr is None:
            raise VQLError("| search needs an expression", pos)
        return ast.CSearch("search", pos, expr)

    def c_where(self, pos):
        if self.at_end():
            raise VQLError("| where needs an expression", pos)
        return ast.CWhere("where", pos, self.e_or())

    def c_fields(self, pos):
        mode = "keep"
        if self.tok.kind == "ARITH" and self.tok.value in "+-":
            mode = "remove" if self.next().value == "-" else "keep"
        elif self.tok.kind == "WORD" and self.tok.value.startswith("-") and len(self.tok.value) > 1:
            mode = "remove"
            t = self.next()
            names = [check_field(t.value[1:], t.pos + 1)]
            while self.tok.kind == "COMMA":
                self.next()
                names.append(self.field_name()[0])
            return ast.CFields("fields", pos, mode, names)
        return ast.CFields("fields", pos, mode, self.field_list())

    def c_rename(self, pos):
        pairs = []
        while True:
            src, _ = self.field_name()
            if not self.tok.is_word("as"):
                raise VQLError("expected AS in rename", self.tok.pos)
            self.next()
            dst = self.alias_name()
            pairs.append((src, dst))
            if self.tok.kind != "COMMA":
                break
            self.next()
        return ast.CRename("rename", pos, pairs)

    def alias_name(self) -> str:
        tok = self.tok
        if tok.kind not in ("WORD", "STRING") or not _ALIAS.match(tok.value):
            raise VQLError("expected a name (letters, digits, _ and .)", tok.pos)
        self.next()
        return tok.value

    def c_eval(self, pos):
        assignments = []
        while True:
            target = self.alias_name()
            if not (self.tok.kind == "OP" and self.tok.value == "="):
                raise VQLError("expected '=' in eval", self.tok.pos)
            self.next()
            assignments.append((target, self.e_or()))
            if self.tok.kind != "COMMA":
                break
            self.next()
        return ast.CEval("eval", pos, assignments)

    def aggs(self, *, stop_words=("by",)) -> list[ast.Agg]:
        out: list[ast.Agg] = []
        while not self.at_end() and not any(self.tok.is_word(w) for w in stop_words):
            tok = self.tok
            if tok.kind == "COMMA":
                self.next()
                continue
            if tok.kind != "WORD" or tok.value.lower() not in AGG_FUNCS:
                raise VQLError(f"unknown aggregation {tok.value!r}; use "
                               + ", ".join(sorted(set(AGG_FUNCS.values()))), tok.pos)
            self.next()
            fn = AGG_FUNCS[tok.value.lower()]
            field = None
            if self.tok.kind == "LPAREN":
                self.next()
                if self.tok.kind != "RPAREN":
                    field, _ = self.field_name()
                self.expect("RPAREN", "')'")
            if fn != "count" and field is None:
                raise VQLError(f"{fn}() needs a field", tok.pos)
            alias = f"{fn}({field})" if field else "count"
            if self.tok.is_word("as"):
                self.next()
                alias = self.alias_name()
            out.append(ast.Agg(fn, field, alias, tok.pos))
        if not out:
            raise VQLError("expected at least one aggregation, e.g. count()", self.tok.pos)
        names = [a.alias for a in out]
        if len(set(names)) != len(names):
            raise VQLError("two aggregations have the same name; use AS", out[-1].pos)
        return out

    def c_stats(self, pos):
        aggs = self.aggs()
        by: list[str] = []
        if self.tok.is_word("by"):
            self.next()
            by = self.field_list()
        if len(by) > 8:
            raise VQLError("stats takes at most 8 BY fields", pos)
        return ast.CStats("stats", pos, aggs, by)

    def c_timechart(self, pos):
        span = None
        limit = 10
        while True:
            opt = self.option("span")
            if opt:
                span = parse_span(opt[0], opt[1])
                continue
            opt = self.option("limit")
            if opt:
                if not opt[0].isdigit() or not 1 <= int(opt[0]) <= 50:
                    raise VQLError("limit must be 1..50", opt[1])
                limit = int(opt[0])
                continue
            break
        aggs = self.aggs()
        by = None
        if self.tok.is_word("by"):
            self.next()
            by, _ = self.field_name()
        if by and len(aggs) > 1:
            raise VQLError("timechart BY takes a single aggregation", pos)
        return ast.CTimechart("timechart", pos, span, aggs, by, limit)

    def c_sort(self, pos):
        keys = []
        while True:
            desc = False
            if self.tok.kind == "ARITH" and self.tok.value in "+-":
                desc = self.next().value == "-"
                name, _ = self.field_name()
            elif self.tok.kind == "WORD" and self.tok.value[:1] in "+-" and len(self.tok.value) > 1:
                t = self.next()
                desc = t.value[0] == "-"
                name = check_field(t.value[1:], t.pos + 1)
            else:
                name, _ = self.field_name()
            keys.append((name, desc))
            if self.tok.kind != "COMMA":
                break
            self.next()
        return ast.CSort("sort", pos, keys)

    def c_head(self, pos):
        return ast.CHead("head", pos, self.int_arg(10))

    def c_tail(self, pos):
        return ast.CTail("tail", pos, self.int_arg(10))

    def c_dedup(self, pos):
        return ast.CDedup("dedup", pos, self.field_list())

    def _top(self, pos, rare: bool):
        n = 10
        opt = self.option("limit")
        if opt:
            if not opt[0].isdigit():
                raise VQLError("limit must be a number", opt[1])
            n = int(opt[0])
        else:
            n = self.int_arg(10, hi=10000)
        fields = self.field_list()
        return ast.CTop("rare" if rare else "top", pos, n, fields, rare)

    def c_top(self, pos):
        return self._top(pos, False)

    def c_rare(self, pos):
        return self._top(pos, True)

    def c_join(self, pos):
        if self.depth >= MAX_DEPTH:
            raise VQLError("subsearches nest too deeply", pos)
        jtype = "inner"
        on: list[str] = []
        sub = None
        while not self.at_end() or self.tok.kind == "RBRACK":
            if self.tok.kind == "RBRACK":
                break
            opt = self.option("type")
            if opt:
                if opt[0].lower() not in ("inner", "left"):
                    raise VQLError("join type must be inner or left", opt[1])
                jtype = opt[0].lower()
                continue
            if self.tok.kind == "LBRACK":
                if sub is not None:
                    raise VQLError("join takes one subsearch", self.tok.pos)
                self.next()
                inner = Parser(self.t, self.text, self.depth + 1)
                inner.i = self.i
                sub = inner.query()
                self.i = inner.i
                self.expect("RBRACK", "']' closing the subsearch")
                continue
            if self.tok.is_word("on"):
                self.next()
            on.extend(self.field_list())
        if sub is None:
            raise VQLError("join needs a [ subsearch ]", pos)
        if not on:
            raise VQLError("join needs ON <field>", pos)
        return ast.CJoin("join", pos, jtype, on, sub)

    def c_lookup(self, pos):
        tok = self.tok
        if tok.kind != "WORD" or not tok.value.isidentifier():
            raise VQLError("expected a lookup table name (assets, indicators)", tok.pos)
        self.next()
        if self.tok.is_word("on"):
            self.next()
        field, _ = self.field_name()
        return ast.CLookup("lookup", pos, tok.value.lower(), field)

    def c_bin(self, pos):
        field = None
        span_text = None
        alias = None
        span_pos = pos
        while not self.at_end():
            opt = self.option("span")
            if opt:
                span_text, span_pos = opt
                continue
            if self.tok.is_word("as"):
                self.next()
                alias = self.alias_name()
                continue
            if field is None:
                field, _ = self.field_name()
                continue
            raise VQLError(f"unexpected {self.tok.value!r} in bin", self.tok.pos)
        if field is None:
            raise VQLError("bin needs a field", pos)
        if span_text is None:
            raise VQLError("bin needs span=", pos)
        is_time = field == "ts"
        if is_time:
            span = float(parse_span(span_text, span_pos))
        else:
            if not is_number(span_text) or float(span_text) <= 0:
                raise VQLError("span for a numeric field must be a positive number", span_pos)
            span = float(span_text)
        return ast.CBin("bin", pos, field, span, alias or field, is_time)


def check_field(name: str, pos: int) -> str:
    """Canonical field name, or VQLError when it is not an acceptable name."""
    if name.startswith("doc.") and len(name) > 4:
        name = name[4:]
    canonical = resolve_name(name)
    if not DOC_PATH_RE.match(canonical) or "*" in canonical:
        raise VQLError(f"{name!r} is not a valid field name", pos)
    return canonical


def parse(text: str) -> ast.Query:
    tokens = tokenize(text or "")
    return Parser(tokens, text or "").query()
