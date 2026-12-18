"""Application-security configuration tables (ADR 0018)."""
from __future__ import annotations

import uuid

from sqlalchemy import ForeignKey, Index, Integer, String, Text
from sqlalchemy.dialects.postgresql import UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from .base import Base, TenantMixin, TimestampMixin, uuid_pk


class CodeOwnershipRule(Base, TenantMixin, TimestampMixin):
    """"Code under this path of this repository is fixed by this team."

    CODEOWNERS semantics (services/appsec.resolve_owner): rules naming the
    repository outrank `*` rules, and within a tier the last matching rule
    wins. `team_id` NULL is an explicit "no owner" line, which is how
    CODEOWNERS un-assigns a subtree.
    """

    __tablename__ = "code_ownership_rules"
    __table_args__ = (
        Index("ix_code_ownership_rules_org_position", "organization_id", "position"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    #: Repository pattern (`acme/web`, `acme/*`, a clone URL) or `*` for any.
    repository: Mapped[str] = mapped_column(String(400), default="*", nullable=False)
    path_pattern: Mapped[str] = mapped_column(String(500), nullable=False)
    team_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("teams.id", ondelete="CASCADE"), default=None
    )
    position: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    #: manual | codeowners
    source: Mapped[str] = mapped_column(String(20), default="manual", nullable=False)
    note: Mapped[str | None] = mapped_column(Text, default=None)
