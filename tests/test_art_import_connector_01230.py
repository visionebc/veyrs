"""0.123.0: VEYRS reads the ARTEX findings from art-import's API, and the
import runs list filters on each of its columns."""
from __future__ import annotations

import json
import uuid

import httpx
import pytest
from sqlalchemy import select

from test_phase33_scanner_connectors import _make_connector
from veyrs.db import SessionLocal, set_tenant
from veyrs.models import ScannerConnector
from veyrs.models.integration import ImportRun
from veyrs.models.vulnerability import Finding
from veyrs.services import scanners

KEY = "forge_0a_test"
PROJECT = "5b0f7b8e-0000-4000-8000-000000000001/7"


def _finding(n, **over):
    return {"artex_id": f"artex.example/{n}", "vulnclass": "sqli", "name": f"SQL injection {n}", "severity": "high",
            "status": "open", "summary": "s", "assets": [f"http://app{n}.example.test:8080/"], **over}


@pytest.fixture
def art_import(monkeypatch):
    """art-import's API on a mock transport: no network, the real driver."""
    state = {"findings": [_finding(1)], "asked": [], "calls": 0}

    def answer(request: httpx.Request) -> httpx.Response:
        state["calls"] += 1
        state["asked"].append((request.url.path, dict(request.url.params)))
        if request.headers.get("authorization") != f"Bearer {KEY}":
            return httpx.Response(401)
        if request.url.path == "/api/v1/projects":
            return httpx.Response(200, json={"projects": [{"id": PROJECT, "name": "Shop", "source_name": "ARTEX",
                                                           "status": "done", "completed_at": None}]})
        return httpx.Response(200, json=state.get("body") or {
            "schema": "artimport.bundle/1", "generated_at": f"now-{state['calls']}",
            "source": {"product": "art-import", "version": "x"}, "findings": state["findings"]})

    monkeypatch.setattr(scanners, "_client", lambda spec: httpx.Client(
        base_url=spec.base_url, transport=httpx.MockTransport(answer)))
    return state


def _spec(key=KEY):
    return scanners.ScannerSpec("art_import", "https://art-import.invalid", {"api_key": key})


def test_projects_are_the_scans_and_all_covers_new_ones(art_import):
    driver = scanners.DRIVERS["art_import"]
    assert [s.id for s in driver.list_scans(_spec())] == ["all", PROJECT]
    driver.fetch_report(_spec(), "all")
    driver.fetch_report(_spec(), PROJECT)
    assert art_import["asked"][1:] == [("/api/v1/findings", {"status": "open"}),
                                       ("/api/v1/findings", {"status": "open", "project": PROJECT})]


def test_a_refused_key_and_a_foreign_answer_are_errors(art_import):
    driver = scanners.DRIVERS["art_import"]
    with pytest.raises(scanners.ScannerError, match="api_key"):
        driver.fetch_report(_spec(""), "all")
    with pytest.raises(scanners.ScannerError, match="rejected these credentials"):
        driver.fetch_report(_spec("other"), "all")
    art_import["body"] = {"findings": []}
    with pytest.raises(scanners.ScannerError, match="not an art-import bundle"):
        driver.fetch_report(_spec(), "all")


def test_pull_skip_and_update(client, admin_a, org_a, art_import, monkeypatch):
    monkeypatch.setattr(scanners, "credentials_of", lambda c: {"api_key": KEY})
    org = org_a[0]
    cid = _make_connector(org, driver="art_import", base_url="https://art-import.invalid", allowed_scans=["all"])
    mark = uuid.uuid4().hex[:8]
    art_import["findings"] = [_finding(1, artex_id=f"{mark}/1", assets=[f"http://{mark}.example.test:8080/"])]

    def sync():
        r = client.post(f"/api/v1/integrations/scanners/{cid}/sync", headers=admin_a, json={})
        assert r.status_code == 200, r.text
        return r.json()["results"][0]

    first = sync()
    assert first["status"] == "imported", first
    run = client.get(f"/api/v1/integrations/imports/{first['run_id']}", headers=admin_a).json()
    assert (run["source"], run["records_seen"], run["findings_created"], run["records_rejected"]) == ("art-import", 1, 1, 0)
    assert run["filename"].endswith(":all.json")
    # Only the time of the answer changed: nothing to import.
    assert sync()["status"] == "skipped"
    # ARTEX reworded it and changed its severity: the same finding, not a second one.
    art_import["findings"][0].update(name="Reworded", severity="critical")
    again = client.get(f"/api/v1/integrations/imports/{sync()['run_id']}", headers=admin_a).json()
    assert (again["findings_created"], again["findings_updated"]) == (0, 1)
    with SessionLocal() as s:
        set_tenant(s, org)
        mine = s.scalars(select(Finding.id).where(Finding.scanner == "art-import", Finding.import_run_id.in_(
            [uuid.UUID(first["run_id"]), uuid.UUID(again["id"])]))).all()
        assert len(mine) == 1
        assert s.get(ScannerConnector, cid).last_error is None

    # The list a person opens from the run.
    listed = client.get("/api/v1/findings", headers=admin_a, params={"scanner": "art-import", "size": 200}).json()
    assert str(mine[0]) in {f["id"] for f in listed["items"]}
    # What the Source filter offers: this tenant's sources, each once.
    sources = client.get("/api/v1/findings/sources", headers=admin_a).json()
    assert "art-import" in sources and sources == sorted(set(sources))
    groups = client.get("/api/v1/findings/groups", headers=admin_a, params={"scanner": "no-such"}).json()
    assert groups["total"] == 0
    other = client.get("/api/v1/findings", headers=admin_a, params={"scanner": "nessus", "size": 200}).json()
    assert str(mine[0]) not in {f["id"] for f in other["items"]}


def test_import_runs_filter_on_every_column(client, admin_a, org_a):
    mark = uuid.uuid4().hex[:8]
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        s.add(ImportRun(organization_id=org_a[0], source="art-import", filename=f"{mark}_a%.json", status="complete",
                        records_seen=12, findings_created=3, inventory_added=40))
        s.add(ImportRun(organization_id=org_a[0], source="nessus", filename=f"{mark}_b.nessus", status="failed"))
        s.commit()

    def names(**params):
        r = client.get("/api/v1/integrations/imports", headers=admin_a, params={"limit": 200, **params})
        assert r.status_code == 200, r.text
        return {i["filename"].split("_")[1] for i in r.json()["items"] if (i["filename"] or "").startswith(mark)}

    assert names() == names(days=1) == names(q=mark.upper()) == {"a%.json", "b.nessus"}
    assert names(q="a%.") == names(source="art-import") == names(status="complete") == {"a%.json"}
    assert names(status="failed", q=mark) == {"b.nessus"}
    for column, hit, miss in (("records_seen", ">=12", "<12"), ("findings_created", "2-4", ">3"),
                              ("inventory_added", "40", "41")):
        assert "a%.json" in names(**{column: hit}) and "a%.json" not in names(**{column: miss})
    for column in ("findings_updated", "records_rejected", "findings_closed_absent", "inventory_hosts",
                   "inventory_unmatched"):
        assert names(**{column: "0"}) and not names(**{column: ">0"})
    bad = client.get("/api/v1/integrations/imports", headers=admin_a, params={"records_seen": "many"})
    assert bad.status_code == 422 and "records_seen" in bad.text
