"""What the assistant reads before it answers: reports that the model picks.

"Which devices have the most CVEs?" is a count over the whole estate. A search for the
words of the question cannot give it, so the model is asked first which reports hold the
answer. It names them from the catalog of the report builder and never writes a query:
`report_builder` validates each one and runs it with the permissions of the caller.
"""
from __future__ import annotations

import datetime as dt
import json
import logging
import uuid
from typing import Any

from sqlalchemy.orm import Session

from ...models.ai import AiCapability
from .. import report_builder as builder
from .gateway import ASSISTANT_CLASSIFICATION, AiRequest, invoke
from .providers import ProviderError, parse_json_object

log = logging.getLogger("veyrs.ai.lookup")

MAX_REPORTS = 3
MAX_ROWS = 25
#: Characters of one report: three of them, the texts of `recall` and the question stay under `max_prompt_chars`.
MAX_CHARS = 4000

PROMPT = """Choose the reports that hold the answer to the question of a security analyst.
VEYRS runs them on its database and shows you the rows afterwards; do not answer yet.

Reply with ONE JSON object and nothing else: {{"search":[...],"reports":[...]}}
"search" finds what people wrote in VEYRS: comments, how a ticket was solved, why a risk was accepted,
runbooks, documents. Give up to 10 single words or names that such a text would contain, in English AND in
the language of the question, with synonyms: ["upgrade","patched","actualizar","parche"]. Leave out words
that are everywhere, like ticket or vulnerability. Leave it empty for a question about figures only.
"reports" has up to {most} reports, and none when no table below can hold the answer.
A report that lists records:
{{"entity":"assets","columns":["name","exposure"],"filters":[{{"field":"exposure","op":"eq","value":"internet"}}],"sort":[{{"field":"name","dir":"asc"}}],"limit":25}}
A report that counts, here the devices with the most CVEs:
{{"entity":"findings","group_by":["asset.name"],"aggregates":[{{"fn":"count_distinct","field":"vulnerability.cve_id"}}],"filters":[{{"field":"is_open","op":"eq","value":true}}],"sort":[{{"field":"count_distinct:vulnerability.cve_id","dir":"desc"}}],"limit":10}}

Tables and fields:
{catalog}

Operators by type of field:
{operators}
Aggregates: {{"fn":"count"}} without a field; count_distinct of any field; avg, sum, min, max of a number.

Rules:
- Use only these tables, fields, values and operators. A field marked * cannot be in group_by.
- A device, server, host, appliance or system is an asset of any asset_type: do not filter on asset_type for these
  words. A finding is one CVE on one asset.
- A team is people: owning_team.name of findings, assigned_team.name of tickets, team.name of assets.
- Count CVEs with count_distinct of vulnerability.cve_id, and work to do with count.
- Filter on is_open = true unless the question is about closed work or about everything.
- For a total, use aggregates and an empty group_by. Never count the rows of a list.
- A report that counts has no "columns"; it sorts by a group_by field, by "count" or by "fn:field".
- Filter on every name in the question, with the operator contains: "on web-01" is
  {{"field":"asset.name","op":"contains","value":"web-01"}}. Add no filter that the question does not ask for.
- A maker or brand, like Fortinet, is product.vendor of findings; a program is product.name.
- "The worst" or "the most urgent" is a list with its names, sorted by risk_score desc, not a count.
- The question can be in any language and can have spelling mistakes.

Today is {today}.
Question: {question}"""

#: What is looked up when no model could choose: the questions asked most.
OVERVIEW: tuple[dict[str, Any], ...] = (
    {"entity": "findings", "group_by": ["asset.name"], "limit": 10,
     "aggregates": [{"fn": "count_distinct", "field": "vulnerability.cve_id"}],
     "filters": [{"field": "is_open", "op": "eq", "value": True}]},
    {"entity": "findings", "group_by": ["severity"], "aggregates": [{"fn": "count"}],
     "filters": [{"field": "is_open", "op": "eq", "value": True}]},
    {"entity": "vulnerabilities", "columns": ["cve_id", "title", "severity", "kev", "risk_score", "open_findings"],
     "filters": [{"field": "open_findings", "op": "gt", "value": 0}],
     "sort": [{"field": "risk_score", "dir": "desc"}], "limit": 10},
    {"entity": "tickets", "group_by": ["state"], "aggregates": [{"fn": "count"}]},
)


def _entities(permissions: frozenset[str] | set[str], is_superuser: bool) -> list[builder.Entity]:
    return [e for e in builder.CATALOG.values() if is_superuser or e.permission in permissions]


def _catalog(entities: list[builder.Entity]) -> str:
    def shown(field: builder.Field) -> str:
        kind = "|".join(field.values) if field.values else field.type
        return f"{field.key}{'' if field.groupable else '*'} ({kind})"
    return "\n".join(f"- {e.key}: {', '.join(map(shown, e.fields))}" for e in entities)


def run(
    session: Session, spec: Any, *, organization_id: uuid.UUID, scope: Any,
    permissions: frozenset[str] | set[str], is_superuser: bool, user_id: uuid.UUID | None = None,
) -> tuple[str, dict[str, Any], int]:
    """One report as text for the model, the spec that ran, and its number of rows."""
    spec = builder.validate(spec)
    entity = builder.CATALOG[spec["entity"]]
    if entity not in _entities(permissions, is_superuser):
        raise builder.ReportBuilderError(f"the caller lacks {entity.permission}")
    for f in spec["filters"]:
        # People write "Fortinet" and the catalog says "fortinet": `eq` would answer that there is none.
        if f["op"] == "eq" and entity.field(f["field"]).type == "string" and not f["field"].endswith("cve_id"):
            f["op"] = "contains"
    if spec["group_by"] and not spec["sort"]:
        # Without an order the cut would keep the first names, not the highest counts.
        spec["sort"] = [{"field": builder.aggregate_key(spec["aggregates"][0]), "dir": "desc"}]
    result = builder.run(session, spec, scope, organization_id, user_id=user_id, limit=MAX_ROWS,
                         leave_out_restricted=True)
    labels = {c["key"]: c["label"] for c in result["columns"]}
    asked = "; ".join(filter(None, [
        "where " + " and ".join(f"{f['field']} {f['op']} {json.dumps(f.get('value'))}" for f in spec["filters"])
        if spec["filters"] else "",
        f"for each {', '.join(spec['group_by'])}" if spec["group_by"] else "",
        "sorted by " + ", ".join(f"{s['field']} {s['dir']}" for s in spec["sort"]) if spec["sort"] else "",
    ]))
    lines: list[str] = []
    for row in result["rows"]:
        lines.append("  - " + "; ".join(f"{labels[k]}: {'none' if v is None else v}" for k, v in row.items()))
        if sum(map(len, lines)) > MAX_CHARS:
            break
    cut = result["truncated"] or len(lines) < len(result["rows"])
    head = f"REPORT {entity.label}{', ' + asked if asked else ''}. " + (
        f"The first {len(lines)} rows, there are more:" if cut else f"All {len(lines)} rows:" if lines
        else "No record matches.")
    return "\n".join([head, *lines]), result["spec"], len(lines)


def choose(
    session: Session, *, organization_id: uuid.UUID, question: str, scope: Any,
    permissions: frozenset[str] | set[str], is_superuser: bool, user_id: uuid.UUID | None = None,
) -> tuple[list[tuple[str, dict[str, Any], int]] | None, list[str]]:
    """What the model picks for ``question``: the reports, already run (None when it could
    not pick any), and the words to look for in what people wrote (`recall`)."""
    entities = _entities(permissions, is_superuser)
    if not entities:
        return None, []
    prompt = PROMPT.format(
        most=MAX_REPORTS, catalog=_catalog(entities), today=dt.date.today().isoformat(), question=question.strip(),
        operators="\n".join(f"- {kind}: {', '.join(ops)}" for kind, ops in builder.OPERATORS.items()))
    refused, words = "", []
    for _attempt in range(2):
        reply = invoke(
            session, organization_id=organization_id,
            request=AiRequest(capability=AiCapability.ASSISTANT.value, prompt=prompt + refused,
                              classification=ASSISTANT_CLASSIFICATION),
            permissions=permissions, is_superuser=is_superuser, user_id=user_id)
        if not reply.allowed or reply.degraded:
            return None, words
        done, errors = [], []
        try:
            picked = parse_json_object(reply.text)
            if isinstance(picked.get("search"), list):
                words = [w for w in picked["search"] if isinstance(w, str)] or words
            specs = picked.get("reports")
            if not isinstance(specs, list):
                raise ProviderError('the object has no list "reports"')
            for spec in specs[:MAX_REPORTS]:
                try:
                    done.append(run(session, spec, organization_id=organization_id, scope=scope,
                                    permissions=permissions, is_superuser=is_superuser, user_id=user_id))
                except builder.ReportBuilderError as exc:
                    errors.append(str(exc))
        except ProviderError as exc:
            errors.append(str(exc))
        if done or not errors:
            return done, words
        log.info("the reports a model picked were refused: %s", "; ".join(errors))
        refused = f"\n\nYour last reply was refused: {'; '.join(errors)[:600]}\nThe reply was: {reply.text[:1500]}\nCorrect it."
    return None, words


__all__ = ["OVERVIEW", "choose", "run"]
