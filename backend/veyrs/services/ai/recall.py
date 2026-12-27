"""What people wrote in VEYRS, for the assistant: how it was solved, why it was decided.

Read from the tables themselves at every question, not from a copy: a comment counts from
the moment it is saved, a deleted one is gone at once, and the permissions are those of today.

It matches words, not meaning. The model that picks the reports (`lookup`) also gives the
words, in English and in the language of the question, so a runbook in English answers a
question in Spanish without an embedding model or a second database.
"""
from __future__ import annotations

import dataclasses
import logging
import re
import uuid
from typing import Any, Callable, Iterable

from sqlalchemy import Text, cast, func, literal, literal_column, select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from ... import modules
from ...models import (
    Asset, Document, DocumentChunk, Finding, FindingEvent, KnowledgeArticle, Ticket, TicketComment, Vulnerability,
)
from ...models.risk_register import RiskEntry
from .. import report_builder as builder
from ..threatintel import visible_to
from . import guardrails

log = logging.getLogger("veyrs.ai.recall")

MAX_WORDS = 16
PER_SOURCE = 4
MAX_NOTES = 10
MAX_CHARS = 600
#: Rows read of each source, so that one reason written on 30 findings does not hide the rest.
CANDIDATES = 40

SIMPLE = literal_column("'simple'::regconfig")  # no stemming: the texts are in any language
HEADLINE = "MaxFragments=2, MaxWords=45, MinWords=15, StartSel=\"\", StopSel=\"\", FragmentDelimiter=\" ... \""


@dataclasses.dataclass(frozen=True)
class Source:
    kind: str
    label: str
    permission: str
    #: organization -> SELECT id, about, body, at, who
    rows: Callable[[uuid.UUID], Any]
    module: str | None = None


def _columns(id_, about, body, at, who=None):
    return select(cast(id_, Text).label("id"), about.label("about"), body.label("body"), at.label("at"),
                  (literal(None, Text) if who is None else who).label("who"))


def _about_ticket(stmt, org: uuid.UUID):
    return builder.without_restricted(stmt.where(Ticket.organization_id == org), Ticket, org)


def _about_finding(stmt, org: uuid.UUID):
    return builder.without_restricted(stmt.where(Finding.organization_id == org), Finding, org)


def _shared_document(stmt, org: uuid.UUID):
    # The assistant sends `confidential` at most (gateway.ASSISTANT_CLASSIFICATION).
    return stmt.where(Document.organization_id == org, Document.data_classification != "restricted")


_TICKET = func.concat_ws(" ", Ticket.reference, Ticket.title)
_DOCUMENT = func.coalesce(Document.title, Document.filename)

#: A new place where people write is one more entry here, or the assistant does not know it.
SOURCES: tuple[Source, ...] = (
    Source("ticket_comment", "Comment on ticket", "ticket:read", lambda org: _about_ticket(
        _columns(TicketComment.id, _TICKET, TicketComment.body, TicketComment.created_at, TicketComment.author_label)
        .join(Ticket, Ticket.id == TicketComment.ticket_id).where(TicketComment.deleted_at.is_(None)), org)),
    Source("ticket", "Resolution of ticket", "ticket:read", lambda org: _about_ticket(
        _columns(Ticket.id, _TICKET, Ticket.resolution, func.coalesce(Ticket.resolved_at, Ticket.updated_at)), org)),
    # The reason of an accepted risk, of a false positive, of a new score. A note without a person is ours.
    Source("finding", "Decision on finding", "finding:read", lambda org: _about_finding(
        _columns(Finding.id, func.concat_ws(" ", Finding.title, "on", Asset.name, FindingEvent.to_state),
                 FindingEvent.note, FindingEvent.created_at, FindingEvent.actor_label)
        .join(Finding, Finding.id == FindingEvent.finding_id).join(Asset, Asset.id == Finding.asset_id)
        .where(FindingEvent.actor_id.is_not(None)), org)),
    Source("vulnerability", "Triage notes of", "vulnerability:read", lambda org: builder.without_restricted(
        _columns(Vulnerability.id, func.concat_ws(" ", Vulnerability.cve_id, Vulnerability.title),
                 Vulnerability.triage_notes, Vulnerability.updated_at)
        .where(Vulnerability.organization_id == org), Vulnerability, org)),
    Source("risk", "Risk register", "riskregister:read", lambda org: _columns(
        RiskEntry.id, func.concat_ws(" ", RiskEntry.code, RiskEntry.title),
        func.concat_ws("\n", RiskEntry.description, RiskEntry.treatment_plan, RiskEntry.closure_note), RiskEntry.updated_at)
        .where(RiskEntry.organization_id == org, RiskEntry.deleted_at.is_(None)), "risk_register"),
    Source("knowledge", "Knowledge base", "knowledge:read", lambda org: _columns(
        KnowledgeArticle.id, KnowledgeArticle.title, func.concat_ws("\n", KnowledgeArticle.summary, KnowledgeArticle.body),
        KnowledgeArticle.updated_at)
        .where(KnowledgeArticle.organization_id == org, KnowledgeArticle.is_published.is_(True)), "knowledge"),
    Source("document", "Document", "document:read", lambda org: _shared_document(
        _columns(Document.id, _DOCUMENT, DocumentChunk.text, Document.created_at)
        .join(Document, Document.id == DocumentChunk.document_id), org), "knowledge"),
    Source("document", "Notes on document", "document:read", lambda org: _shared_document(
        _columns(Document.id, _DOCUMENT, Document.notes, Document.updated_at), org), "knowledge"),
)


def _query(words: Iterable[str]):
    """Any of ``words``, as one tsquery; a word also matches longer ones that start with it."""
    query = None
    for word in list(dict.fromkeys(w.strip().lower()[:80] for w in words if w.strip()))[:MAX_WORDS]:
        one = (func.to_tsquery(SIMPLE, word + ":*") if word.isalpha() and len(word) >= 4
               else func.phraseto_tsquery(SIMPLE, word))
        query = one if query is None else query.op("||")(one)
    return query


def search(
    session: Session, words: Iterable[str], *, organization_id: uuid.UUID,
    permissions: frozenset[str] | set[str], is_superuser: bool, scope: Any,
) -> list[dict[str, Any]]:
    """The texts that contain ``words``, the closest first. Only what the caller may read."""
    query = _query(words)
    if query is None or scope.restricted:  # these statements do not know the teams of the caller
        return []
    found: list[dict[str, Any]] = []
    try:
        with session.begin_nested():
            session.execute(text("SELECT set_config('statement_timeout', :v, true)"), {"v": builder.STATEMENT_TIMEOUT})
            for source in SOURCES:
                if not (is_superuser or source.permission in permissions):
                    continue
                if source.module and not modules.is_enabled(source.module):
                    continue
                # shortcut: the words are read on the fly, no index: 100,000 comments take
                # about 4 s. Add a GIN index when a source passes that.
                rows = source.rows(organization_id).subquery()
                # PostgreSQL refuses a text whose words pass 1 MB, and that would end the whole answer.
                vector = func.to_tsvector(SIMPLE, func.left(func.concat_ws(" ", rows.c.about, rows.c.body), 200_000))
                best = (select(rows, func.ts_rank(vector, query, 1).label("rank"))
                        .where(func.length(func.btrim(rows.c.body)) > 0, vector.op("@@")(query))
                        .order_by(literal_column("rank").desc(), rows.c.at.desc()).limit(CANDIDATES)).subquery()
                seen: dict[str, dict[str, Any]] = {}
                for row in session.execute(select(
                        best.c.id, best.c.about, best.c.at, best.c.who, best.c.rank, func.left(best.c.body, MAX_CHARS + 1),
                        func.ts_headline(SIMPLE, best.c.body, query, HEADLINE)).order_by(best.c.rank.desc(), best.c.at.desc())):
                    key, about, at, who, rank, start, headline = row
                    body = re.sub(r"\s+", " ", start if len(start) <= MAX_CHARS else headline).strip()[:MAX_CHARS]
                    if body in seen:
                        seen[body]["times"] += 1
                    elif len(seen) < PER_SOURCE and _may_read(session, source, key, permissions, is_superuser):
                        seen[body] = {"type": source.kind, "id": key, "label": source.label, "about": about, "at": at,
                                      "who": who, "rank": rank, "text": body, "times": 1}
                found += seen.values()
    except OperationalError as exc:
        if getattr(exc.orig, "sqlstate", None) != "57014":  # query_canceled
            raise
        log.warning("the search in written texts ran longer than %s and was stopped", builder.STATEMENT_TIMEOUT)
    kept: list[dict[str, Any]] = []
    for note in sorted(found, key=lambda n: -n["rank"]):
        # A text that gives orders to a model would make the gateway refuse the whole question. It
        # scores all the texts together, so they are read together here too.
        if guardrails.scan_injection(render([*kept, note])).injection_detected:
            log.warning("a text of %s %s is left out of an answer: it gives orders to a model", note["type"], note["id"])
        elif len(kept) < MAX_NOTES:
            kept.append(note)
    return kept


def _may_read(session: Session, source: Source, key: str, permissions, is_superuser: bool) -> bool:
    if source.kind != "knowledge":
        return True
    return visible_to(session.get(KnowledgeArticle, uuid.UUID(key)), set(permissions), is_superuser)


def render(notes: list[dict[str, Any]]) -> str:
    return "\n".join(
        f"- {n['label']} {n['about']} ({', '.join(filter(None, [n['at'].date().isoformat(), n['who']]))}"
        f"{'; the same text on ' + str(n['times']) if n['times'] > 1 else ''}): {n['text']}" for n in notes)


__all__ = ["SOURCES", "render", "search"]
