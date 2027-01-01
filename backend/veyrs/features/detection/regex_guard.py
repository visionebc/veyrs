"""Refuse regular expressions that backtrack exponentially (audit B-M6).

Checked when a rule is saved or imported. The parser of ``re`` gives the tree;
a pattern is refused when a repeat of more than ``MANY`` rounds holds something
that can split the same text in several ways: ``(a+)+``, ``(\\w+\\s?)*``,
``(.|\\s)*``. A body whose parts cannot be confused (``(\\w+\\s)+``,
``(?:\\\\[^\\\\]+)+``) passes.

shortcut: patterns that are only polynomially slow (``.*a.*b.*c``) and a few
ambiguous ones built from small bounded repeats pass; the time limit in
``logic.evaluate_rows`` is what stops those, and rules stored before this check.
"""
from __future__ import annotations

import re
from re import _constants as C, _parser

MANY = 10
_REPEATS = (C.MAX_REPEAT, C.MIN_REPEAT)
_CATEGORIES = {C.CATEGORY_DIGIT: r"\d", C.CATEGORY_NOT_DIGIT: r"\D", C.CATEGORY_SPACE: r"\s",
               C.CATEGORY_NOT_SPACE: r"\S", C.CATEGORY_WORD: r"\w", C.CATEGORY_NOT_WORD: r"\W"}


def check(pattern: str) -> None:
    """Raise ValueError when ``pattern`` (already known to compile) is refused."""
    # Latin-1, a few others, and every character the pattern itself names.
    sample = frozenset(range(256)) | {0x416, 0x4E2D, 0x2003} | {ord(c) for c in pattern}
    _walk(_parser.parse(pattern), sample)


def _walk(seq, sample: frozenset) -> None:  # noqa: ANN001
    for op, arg in seq:
        if op in _REPEATS and arg[1] > MANY and _ambiguous(arg[2], sample):
            raise ValueError("a repeat inside a repeat can take exponential time, for example "
                             "(a+)+ or (\\w+\\s?)*; put a separator that the inner part cannot "
                             "match between the rounds, or remove one of the repeats")
        for child in _children(op, arg):
            _walk(child, sample)


def _children(op, arg) -> list:  # noqa: ANN001
    if op in _REPEATS or op is C.POSSESSIVE_REPEAT:
        return [arg[2]]
    if op is C.SUBPATTERN:
        return [arg[3]]
    if op is C.BRANCH:
        return list(arg[1])
    if op in (C.ASSERT, C.ASSERT_NOT):
        return [arg[1]]
    if op is C.ATOMIC_GROUP:
        return [arg]
    if op is C.GROUPREF_EXISTS:
        return [x for x in arg[1:] if x is not None]
    return []


def _ambiguous(body, sample: frozenset) -> bool:  # noqa: ANN001
    """Can rounds of ``body`` share out the same text in more than one way?"""
    items = _flat(body, sample)
    if items is None:
        return _has_long_repeat(body) or _branches_overlap(body, sample)
    for i, (chars, low, high) in enumerate(items):
        if low == high:
            continue
        # What may come right after this part, going round into the next round.
        for follower, follower_low, _ in items[i + 1:] + items[:i + 1]:
            if chars & follower:
                return True
            if follower_low:
                break
    return False


def _flat(seq, sample: frozenset) -> list | None:  # noqa: ANN001
    """[(characters, min, max)] of a sequence of single characters, else None."""
    out: list = []
    for op, arg in seq:
        if op is C.AT:
            continue
        if op is C.SUBPATTERN:
            inner = _flat(arg[3], sample)
            if inner is None:
                return None
            out += inner
        elif op in _REPEATS:
            inner = _flat(arg[2], sample)
            if inner is None or len(inner) != 1 or inner[0][1:] != (1, 1):
                return None
            out.append((inner[0][0], int(arg[0]), int(arg[1])))
        else:
            chars = _chars(op, arg, sample)
            if chars is None:
                return None
            out.append((chars, 1, 1))
    return out


def _has_long_repeat(seq) -> bool:  # noqa: ANN001
    return any((op in _REPEATS and arg[1] > MANY)
               or (op is not C.ATOMIC_GROUP and op is not C.POSSESSIVE_REPEAT
                   and any(_has_long_repeat(c) for c in _children(op, arg)))
               for op, arg in seq)


def _branches_overlap(seq, sample: frozenset) -> bool:  # noqa: ANN001
    for op, arg in seq:
        if op is C.BRANCH:
            flats = [f for f in (_flat(b, sample) for b in arg[1]) if f is not None]
            for i, a in enumerate(flats):
                if any(all(x[0] & y[0] for x, y in zip(a, b)) for b in flats[i + 1:]):
                    return True
        if any(_branches_overlap(c, sample) for c in _children(op, arg)):
            return True
    return False


def _chars(op, arg, sample: frozenset) -> frozenset | None:  # noqa: ANN001
    if op is C.ANY:
        return sample
    if op is C.LITERAL:
        return _any_case({arg})
    if op is C.NOT_LITERAL:
        return sample - _any_case({arg})
    if op is C.CATEGORY:
        rx = re.compile(_CATEGORIES[arg])
        return frozenset(c for c in sample if rx.match(chr(c)))
    if op is C.RANGE:
        return _any_case({c for c in sample if arg[0] <= c <= arg[1]})
    if op is C.IN:
        items = [i for i in arg if i[0] is not C.NEGATE]
        chars = frozenset().union(*(_chars(o, a, sample) for o, a in items))
        return sample - chars if len(items) != len(arg) else chars
    return None


def _any_case(codes: set) -> frozenset:
    """Both cases: rules are mostly case-insensitive, and it only errs on the safe side."""
    return frozenset(ord(x) for c in codes for x in (chr(c), chr(c).swapcase()) if len(x) == 1)
