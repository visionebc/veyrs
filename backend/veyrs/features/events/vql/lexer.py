"""VQL tokenizer.

Token kinds: ``WORD`` (bare words: field names, values, numbers, relative
times, wildcards - letters, digits and ``_ . @ * / : - + ? ~ $ #``),
``STRING`` (``"..."`` or ``'...'`` with backslash escapes), ``OP``
(``= == != < <= > >=``), ``PIPE``, ``LPAREN``, ``RPAREN``, ``LBRACK``,
``RBRACK``, ``COMMA``, ``ARITH`` (a lone ``+ - * /`` surrounded by
whitespace, i.e. arithmetic in ``eval``/``where``) and ``EOF``.

Every token carries its character offset, so every error can point at it.
"""
from __future__ import annotations

import dataclasses

from .errors import VQLError

WORD_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
                       "_.@*/:-+?~$#")
MAX_QUERY = 20000
MAX_TOKENS = 4000


@dataclasses.dataclass(frozen=True)
class Token:
    kind: str
    value: str
    pos: int
    #: The token was a quoted string (a literal, never a field or keyword).
    quoted: bool = False

    def is_word(self, *values: str) -> bool:
        return self.kind == "WORD" and not self.quoted and self.value.lower() in values


def tokenize(text: str) -> list[Token]:
    if len(text) > MAX_QUERY:
        raise VQLError(f"query longer than {MAX_QUERY} characters", 0)
    out: list[Token] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c.isspace():
            i += 1
            continue
        start = i
        if c in "\"'":
            quote = c
            i += 1
            buf = []
            while True:
                if i >= n:
                    raise VQLError("unterminated string", start)
                ch = text[i]
                if ch == "\\" and i + 1 < n:
                    nxt = text[i + 1]
                    buf.append({"n": "\n", "t": "\t", "r": "\r"}.get(nxt, nxt))
                    i += 2
                    continue
                if ch == quote:
                    i += 1
                    break
                buf.append(ch)
                i += 1
            out.append(Token("STRING", "".join(buf), start, quoted=True))
        elif c == "|":
            out.append(Token("PIPE", "|", start))
            i += 1
        elif c == "(":
            out.append(Token("LPAREN", "(", start))
            i += 1
        elif c == ")":
            out.append(Token("RPAREN", ")", start))
            i += 1
        elif c == "[":
            out.append(Token("LBRACK", "[", start))
            i += 1
        elif c == "]":
            out.append(Token("RBRACK", "]", start))
            i += 1
        elif c == ",":
            out.append(Token("COMMA", ",", start))
            i += 1
        elif c in "=!<>":
            two = text[i:i + 2]
            if two in ("==", "!=", "<=", ">="):
                out.append(Token("OP", "=" if two == "==" else two, start))
                i += 2
            elif c == "!":
                raise VQLError("'!' must be followed by '=' (use NOT for negation)", start)
            else:
                out.append(Token("OP", c, start))
                i += 1
        elif c in "+-*/" and (i + 1 >= n or text[i + 1].isspace()) and (
                i == 0 or text[i - 1].isspace() or text[i - 1] in "(,"):
            # A lone operator: arithmetic (eval/where) or `fields - x` / `sort - x`.
            out.append(Token("ARITH", c, start))
            i += 1
        elif c in WORD_CHARS:
            while i < n and text[i] in WORD_CHARS:
                i += 1
            out.append(Token("WORD", text[start:i], start))
        else:
            raise VQLError(f"unexpected character {c!r}", start)
        if len(out) > MAX_TOKENS:
            raise VQLError(f"query has more than {MAX_TOKENS} tokens", start)
    out.append(Token("EOF", "", n))
    return out
