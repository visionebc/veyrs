"""The normalized result of one directory collection (pure data, no database)."""
from __future__ import annotations

import dataclasses
import datetime as dt
from typing import Any


class IdentityCollectError(RuntimeError):
    """The directory could not be read. The message never carries the credential."""


@dataclasses.dataclass
class PrincipalRec:
    external_id: str
    kind: str                       # user | group | computer | service_principal | application | role | foreign
    name: str
    upn: str | None = None
    sam: str | None = None
    display_name: str | None = None
    dn: str | None = None
    sid: str | None = None
    enabled: bool = True
    user_type: str | None = None
    uac: int | None = None
    flags: list[str] = dataclasses.field(default_factory=list)
    last_logon_at: dt.datetime | None = None
    pwd_last_set_at: dt.datetime | None = None
    created_at: dt.datetime | None = None
    admin_count: bool = False
    spns: list[str] = dataclasses.field(default_factory=list)
    delegation: dict[str, Any] = dataclasses.field(default_factory=dict)
    attributes: dict[str, Any] = dataclasses.field(default_factory=dict)
    credentials: list[dict[str, Any]] = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class Snapshot:
    kind: str
    principals: dict[str, PrincipalRec] = dataclasses.field(default_factory=dict)
    #: (group external id, member external id, "member" | "eligible")
    edges: set[tuple[str, str, str]] = dataclasses.field(default_factory=set)
    #: {"kind": ..., "name": ..., "data": {...}}
    policies: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    availability: dict[str, bool] = dataclasses.field(default_factory=dict)
    warnings: list[str] = dataclasses.field(default_factory=list)

    def add(self, rec: PrincipalRec) -> PrincipalRec:
        existing = self.principals.get(rec.external_id)
        if existing is not None:
            return existing
        self.principals[rec.external_id] = rec
        return rec

    def edge(self, group: str, member: str, kind: str = "member") -> None:
        if group and member and group != member:
            self.edges.add((group, member, kind))

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for rec in self.principals.values():
            out[rec.kind] = out.get(rec.kind, 0) + 1
        out["memberships"] = len(self.edges)
        out["policies"] = len(self.policies)
        return out
