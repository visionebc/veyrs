"""What each app node last said about itself (Administration > Diagnostics).

Installation-wide (``GLOBAL_TABLES``): a node is part of the installation, not
of one organization. One row per node, rewritten every minute by that node's
``veyrs-diagnose.timer`` (`veyrs diagnose collect`, as the service account).
The API never inspects a node itself -- it runs sandboxed, sees only the node
it happens to run on, and a failover pair must be judged as a pair -- so the
Diagnostics page reads these rows and judges them (`services/diagnostics`).

A row that stops being rewritten is itself the finding: the node is down, or
its collector is. Rows are never deleted automatically; a platform
administrator forgets a decommissioned node from the page (audited).
"""
from __future__ import annotations

import datetime as dt

from sqlalchemy import DateTime, String
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from .base import Base


class DiagnosticNode(Base):
    __tablename__ = "diagnostic_nodes"

    #: The node's host name (``socket.gethostname()``), as job runs record it.
    node: Mapped[str] = mapped_column(String(255), primary_key=True)
    #: ``VEYRS_NODE_ROLE`` of that node: primary | secondary.
    role: Mapped[str] = mapped_column(String(16), nullable=False, default="primary")
    version: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    #: Commit of the node's checkout, when it is a git checkout ("" otherwise).
    commit: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    collected_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    #: Units, host facts and local probes: `services.diagnostics.collect()`.
    report: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
