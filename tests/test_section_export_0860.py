"""0.86.0: export any console section as shown; schedule reports to your own mailbox."""
from __future__ import annotations

import io
import re
import uuid
from email.message import EmailMessage
from pathlib import Path

import pytest
from sqlalchemy import select

from _module_helpers import restore_module_state
from conftest import login
from grc_support import seed_library, switch
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.dashboards.models import ReportSchedule
from veyrs.models import AuditLog, Notification
from veyrs.services import notifications

X = "/api/v1/exports/section"
R = "/api/v1/dashboards-reports"
PASSWORD = "Str0ng-Passw0rd!x"
CONSOLE = Path(__file__).resolve().parents[1] / "frontend" / "console"
SHEETS = [{"name": "Data", "columns": ["Title", "Risk", "Title"],
           "rows": [["=HYPERLINK(\"x\")", 90, "dup"], ["openssh", 7.5]]}]


@pytest.fixture(autouse=True)
def _mods():
    with restore_module_state():
        switch(dashboards=True, reports=True, grc=True, compliance=True, risk_register=True)
        seed_library()
        yield


def _reader(client, admin, slug):
    """A built-in role that reads reports but may not write them."""
    email = f"r-{uuid.uuid4().hex[:8]}@{slug}.test"
    made = client.post("/api/v1/users", headers=admin, json={
        "email": email, "full_name": "Report Reader", "password": PASSWORD,
        "role_slugs": ["asset-owner"]})
    assert made.status_code == 201, made.text
    headers = {"Authorization": f"Bearer {login(client, email, slug, PASSWORD)['access_token']}"}
    return headers, uuid.UUID(made.json()["id"])


# --------------------------------------------------------------------------- section export
@pytest.mark.parametrize("fmt,magic", [("csv", b"\xef\xbb\xbf"), ("xlsx", b"PK"), ("docx", b"PK"),
                                       ("json", b"{")])
def test_a_section_exports_in_every_format(client, admin_a, fmt, magic):
    r = client.post(X, headers=admin_a, json={"title": "Open findings", "format": fmt,
                                              "source": "#/findings?severity=high", "sheets": SHEETS})
    assert r.status_code == 200, r.text
    assert r.content.startswith(magic)
    assert re.search(r'filename="veyrs-open-findings-\d{8}-\d{6}\.' + fmt, r.headers["content-disposition"])


def test_the_csv_keeps_every_column_and_neutralises_formulas(client, admin_a):
    body = client.post(X, headers=admin_a, json={"title": "Open findings", "format": "csv",
                                                 "sheets": SHEETS}).content.decode("utf-8-sig")
    assert "Title,Risk,Title (2)" in body          # a repeated header does not swallow a column
    assert "'=HYPERLINK" in body and "openssh,7.5," in body
    assert "# exported_by" in body


def test_the_word_file_holds_the_rows(client, admin_a):
    from docx import Document

    r = client.post(X, headers=admin_a, json={"title": "Assets", "format": "docx", "sheets": SHEETS})
    doc = Document(io.BytesIO(r.content))
    cells = [c.text for c in doc.tables[0].rows[2].cells]
    assert cells == ["openssh", "7.5", ""]


def test_an_export_is_audited_and_needs_a_session(client, admin_a, org_a):
    assert client.post(X, json={"title": "x", "format": "csv", "sheets": SHEETS}).status_code == 401
    client.post(X, headers=admin_a, json={"title": "Audited section", "format": "json",
                                          "source": "#/assets", "sheets": SHEETS})
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        row = s.execute(select(AuditLog).where(AuditLog.action == "report.exported",
                                               AuditLog.object_label == "Audited section")).scalars().one()
        assert row.changes["source"] == "#/assets" and row.changes["rows"] == 2


@pytest.mark.parametrize("bad", [{"format": "pdf"}, {"format": "exe"}, {"sheets": []},
                                 {"sheets": [{"columns": [str(i) for i in range(61)], "rows": []}]},
                                 {"sheets": [{"columns": ["a"], "rows": [[{"nested": 1}]]}]}])
def test_malformed_exports_are_422(client, admin_a, bad):
    body = {"title": "x", "format": "csv", "sheets": SHEETS, **bad}
    assert client.post(X, headers=admin_a, json=body).status_code == 422


# --------------------------------------------------------------------------- schedules
def _schedule(**extra):
    return {"name": "Mine", "report_type": "executive", "format": "docx", "cron": "0 6 * * 1",
            "params": {"days": 30}, **extra}


def test_a_reader_schedules_for_themselves_only(client, admin_a, org_a):
    reader, reader_id = _reader(client, admin_a, org_a[1])
    other = client.post(f"{R}/schedules", headers=admin_a, json=_schedule(name="Admin's")).json()

    assert client.post(f"{R}/schedules", headers=reader,
                       json=_schedule(recipient_user_ids=[str(uuid.uuid4())])).status_code == 403
    r = client.post(f"{R}/schedules", headers=reader, json=_schedule())
    assert r.status_code == 201, r.text
    mine = r.json()
    assert mine["recipient_user_ids"] == [str(reader_id)] and mine["format"] == "docx"

    # Lists, history and changes reach the reader's own schedules only.
    assert [s["id"] for s in client.get(f"{R}/schedules", headers=reader).json()["items"]] == [mine["id"]]
    assert {mine["id"], other["id"]} <= {s["id"] for s in client.get(f"{R}/schedules", headers=admin_a).json()["items"]}
    assert client.delete(f"{R}/schedules/{other['id']}", headers=reader).status_code == 404
    assert client.post(f"{R}/schedules/{other['id']}/run", headers=reader).status_code == 404
    admin_run = client.post(f"{R}/schedules/{other['id']}/run", headers=admin_a).json()
    assert client.get(f"{R}/history/{admin_run['id']}/download", headers=reader).status_code == 404

    run = client.post(f"{R}/schedules/{mine['id']}/run", headers=reader)
    assert run.status_code == 200 and run.json()["status"] == "ok", run.text
    hist = client.get(f"{R}/history", headers=reader).json()["items"]
    assert [h["schedule_id"] for h in hist] == [mine["id"]]
    dl = client.get(f"{R}/history/{run.json()['id']}/download", headers=reader)
    assert dl.status_code == 200 and dl.content.startswith(b"PK")
    assert client.patch(f"{R}/schedules/{mine['id']}", headers=reader, json={"enabled": False}).json()["enabled"] is False
    assert client.delete(f"{R}/schedules/{mine['id']}", headers=reader).status_code == 204


def test_the_scheduled_e_mail_carries_the_file(client, admin_a, org_a):
    me = client.get("/api/v1/auth/me", headers=admin_a).json()["id"]
    sched = client.post(f"{R}/schedules", headers=admin_a,
                        json=_schedule(format="pdf", recipient_user_ids=[me])).json()
    snap = client.post(f"{R}/schedules/{sched['id']}/run", headers=admin_a).json()
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        note = s.execute(select(Notification).where(
            Notification.event == "report.scheduled", Notification.channel == "email",
            Notification.organization_id == org_a[0])).scalars().first()
        assert note is not None and note.payload["snapshot_id"] == snap["id"]
        assert "#/report-schedule" in note.body
        message = EmailMessage()
        message.set_content(note.body)
        notifications._attach_report(note, message)
        files = list(message.iter_attachments())
        assert len(files) == 1 and files[0].get_content_type() == "application/pdf"
        assert files[0].get_content().startswith(b"%PDF")
        # Another tenant's snapshot id is never attached.
        note.organization_id = uuid.uuid4()
        bare = EmailMessage()
        bare.set_content("x")
        notifications._attach_report(note, bare)
        assert not list(bare.iter_attachments())
        s.rollback()
        assert s.get(ReportSchedule, uuid.UUID(sched["id"])).last_status == "ok"


# --------------------------------------------------------------------------- console
def test_the_console_exports_in_place_and_reports_is_gone():
    app = (CONSOLE / "app.js").read_text()
    dash = (CONSOLE / "modules" / "dashboards.js").read_text()
    assert "route('reports'" not in app and "#/reports" not in app and "reportBuilderTab" not in app
    assert "path: 'reports'" not in app
    for f in ("'csv'", "'xlsx'", "'docx'", "'json'", "'pdf'"):
        assert f in app.split("const XPORT_FORMATS")[1].split("\n")[0]
    assert "'/exports/section'" in app and "window.print()" in app
    assert "xportMenu(true)" in app and "currentList = {" in app       # list pages
    assert "decorateExports();" in app                                 # every card, via the observer
    assert "path: 'report-schedule'" in dash and "'report-schedule': schedulePage" in dash
    # 0.87.1: any "*-row" is a chart row, cells keep their spaces, a redrawn header gets its menu back.
    assert """'[class$="-row"], [class*="-row "]""" in app
    assert "c.querySelectorAll('*').forEach(x => x.append(' '));" in app
    assert "d.closest('.card') === card" in app and "card.dataset.xport ||" not in app
    css = (CONSOLE / "console.css").read_text()
    assert "body.printing > *:not(#print-host)" in css
