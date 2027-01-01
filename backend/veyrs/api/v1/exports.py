"""Section exports: a console section as CSV, XLSX, JSON or Word (0.86.0).

Every card in the console (a chart, a table, the findings or assets list) has
an Export menu. The console sends what the section SHOWS -- column headers and
cell text as rendered, after the reader's own filters and permissions -- and
this route only turns it into a file through `reporting.render_document`, the
one place VEYRS exports become bytes (provenance header, formula guard).

Why the browser sends the rows instead of the server re-querying them: "the
export is what is on screen" is the requirement, and the screen is assembled
from many endpoints (dashboard widgets, module pages). Re-deriving each one
server-side would be a second implementation of every page that drifts. The
data cannot widen anyone's access: the caller already received every value
through the routes that enforce their permissions, and gets the same values
back as a file. PDF is not here on purpose: the console prints the section
itself, so the PDF is the rendering on screen, not a re-drawn report.

Exports leave the platform, so each one is audited (`report.exported`) with
the section title, format, row count and the page it came from.
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field, field_validator

from ...security.deps import CurrentPrincipal, TenantSession, audit_actor
from ...services import audit, reporting

router = APIRouter(prefix="/exports", tags=["dashboards & reports"])

FORMATS = ("csv", "xlsx", "json", "docx")
MAX_ROWS = 50_000          # the report builder's export limit
MAX_CELL = 4_000

Cell = str | int | float | bool | None


class Sheet(BaseModel):
    name: str = Field(default="data", max_length=80)
    columns: list[str] = Field(min_length=1, max_length=60)
    rows: list[list[Cell]] = Field(default_factory=list, max_length=MAX_ROWS)

    @field_validator("columns")
    @classmethod
    def _columns(cls, v: list[str]) -> list[str]:
        return [c[:200] for c in v]


class SectionExport(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    format: str = Field(pattern="^(csv|xlsx|json|docx)$")
    #: The console route the section was on (`#/findings?severity=high`), for the audit trail.
    source: str = Field(default="", max_length=500)
    sheets: list[Sheet] = Field(min_length=1, max_length=20)


def _tables(body: SectionExport) -> list[tuple[str, list[dict[str, Any]]]]:
    if sum(len(s.rows) for s in body.sheets) > MAX_ROWS:
        raise HTTPException(422, f"a section export carries at most {MAX_ROWS} rows")
    out = []
    for sheet in body.sheets:
        # Duplicate headers would collapse into one dict key and lose a column.
        cols, seen = [], {}
        for c in sheet.columns:
            n = seen[c] = seen.get(c, 0) + 1
            cols.append(c if n == 1 else f"{c} ({n})")
        rows = []
        for raw in sheet.rows:
            cells = [x[:MAX_CELL] if isinstance(x, str) else x for x in raw[:len(cols)]]
            cells += [None] * (len(cols) - len(cells))
            rows.append(dict(zip(cols, cells)))
        out.append((sheet.name or "data", rows))
    return out


@router.post("/section", summary="A console section, as shown, as a CSV/XLSX/JSON/Word file")
def export_section(body: SectionExport, request: Request, session: TenantSession,
                   principal: CurrentPrincipal) -> Response:
    tables = _tables(body)
    slug = re.sub(r"[^a-z0-9]+", "-", body.title.lower()).strip("-")[:60] or "section"
    provenance = reporting.provenance_for(session, principal.organization_id, slug, body.title,
                                          {"source": body.source} if body.source else None)
    provenance["exported_by"] = principal.label
    provenance["note"] = ("Exactly what the console section showed at the moment above, "
                          "under the exporting user's permissions and filters.")
    report = {"provenance": provenance,
              "sheets": [{"name": n, "rows": r} for n, r in tables]}
    try:
        payload, ctype, filename = reporting.render_document(
            report, tables, body.format, slug=slug, title=body.title)
    except reporting.ReportError as exc:
        raise HTTPException(422, str(exc)) from exc
    audit.record(session, action="report.exported", object_type="section", object_id=slug,
                 object_label=body.title,
                 changes={"format": body.format, "bytes": len(payload),
                          "rows": sum(len(r) for _, r in tables), "source": body.source},
                 **audit_actor(request, principal))
    session.commit()
    return Response(content=payload, media_type=ctype,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})
