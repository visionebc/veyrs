"""VQL abstract syntax tree (plain dataclasses; the compiler walks them)."""
from __future__ import annotations

import dataclasses
from typing import Any, Optional, Union


# --- search expressions (the part before the first pipe, and `| search`) ----
@dataclasses.dataclass
class SCompare:
    field: str
    op: str            # = != < <= > >=
    value: str
    quoted: bool
    pos: int


@dataclasses.dataclass
class SIn:
    field: str
    values: list[str]
    pos: int


@dataclasses.dataclass
class SCidr:
    cidr: str
    field: str
    pos: int


@dataclasses.dataclass
class SText:
    text: str
    pos: int


@dataclasses.dataclass
class SAll:
    pos: int


@dataclasses.dataclass
class SAnd:
    items: list


@dataclasses.dataclass
class SOr:
    items: list


@dataclasses.dataclass
class SNot:
    item: Any
    pos: int


SearchExpr = Union[SCompare, SIn, SCidr, SText, SAll, SAnd, SOr, SNot]


# --- eval / where expressions --------------------------------------------------
@dataclasses.dataclass
class EField:
    name: str
    pos: int


@dataclasses.dataclass
class ELit:
    value: Any          # str | int | float | bool | None
    pos: int


@dataclasses.dataclass
class EFunc:
    name: str
    args: list
    pos: int


@dataclasses.dataclass
class EBin:
    op: str             # + - * / = != < <= > >= AND OR
    left: Any
    right: Any
    pos: int


@dataclasses.dataclass
class ENot:
    item: Any
    pos: int


@dataclasses.dataclass
class EIn:
    item: Any
    values: list
    pos: int


# --- commands -------------------------------------------------------------------
@dataclasses.dataclass
class Agg:
    func: str                 # count dc sum avg min max p50 p90 p95 p99 values
    field: Optional[str]
    alias: str
    pos: int


@dataclasses.dataclass
class Command:
    name: str
    pos: int


@dataclasses.dataclass
class CSearch(Command):
    expr: Any


@dataclasses.dataclass
class CWhere(Command):
    expr: Any


@dataclasses.dataclass
class CFields(Command):
    mode: str                 # keep | remove
    fields: list[str]


@dataclasses.dataclass
class CRename(Command):
    pairs: list[tuple[str, str]]


@dataclasses.dataclass
class CEval(Command):
    assignments: list[tuple[str, Any]]


@dataclasses.dataclass
class CStats(Command):
    aggs: list[Agg]
    by: list[str]


@dataclasses.dataclass
class CTimechart(Command):
    span_seconds: Optional[int]
    aggs: list[Agg]
    by: Optional[str]
    limit: int


@dataclasses.dataclass
class CSort(Command):
    keys: list[tuple[str, bool]]   # (field, descending)


@dataclasses.dataclass
class CHead(Command):
    n: int


@dataclasses.dataclass
class CTail(Command):
    n: int


@dataclasses.dataclass
class CDedup(Command):
    fields: list[str]


@dataclasses.dataclass
class CTop(Command):
    n: int
    fields: list[str]
    rare: bool


@dataclasses.dataclass
class CJoin(Command):
    type: str                      # inner | left
    on: list[str]
    sub: "Query"


@dataclasses.dataclass
class CLookup(Command):
    table: str
    field: str


@dataclasses.dataclass
class CBin(Command):
    field: str
    span: float                    # seconds for `ts`, a number otherwise
    alias: str
    is_time: bool


@dataclasses.dataclass
class Query:
    search: Optional[Any]
    earliest: Optional[tuple[str, int]]
    latest: Optional[tuple[str, int]]
    commands: list
    text: str = ""
