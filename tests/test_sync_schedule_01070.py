"""0.107.0 (owner request) -- one list of everything VEYRS reads on its own.

Scanner and ITSM connectors were only ever read by a person, although the
console said "on a schedule". Pinned here: they are read when their interval
elapses and only then; a failure is recorded and tried again; a few dead tickets
do not block the rest; and the list shows each caller its own organization, the
pages it may open, and a status that is never "on time" when it is not.
"""
from __future__ import annotations

import datetime as dt
import uuid

import pytest

from veyrs.db import SessionLocal, set_tenant
from veyrs.models import ItsmConnector, ScannerConnector
from veyrs.models.integration import ExternalLink, ImportRun
from veyrs.services import itsm, scanners, sync_schedule
from test_phase33_scanner_connectors import _make_connector, stub_driver  # noqa: F401  (fixture)

URL = "/api/v1/system/schedule"
NOW = dt.datetime.now(dt.timezone.utc)
H = dt.timedelta(hours=1)


@pytest.fixture(autouse=True)
def only_mine(monkeypatch):
    """Other tests' connectors share the database: read only the ones made here."""
    mine: set[uuid.UUID] = set()
    for service, name in ((scanners, "next_sync_at"), (itsm, "next_pull_at")):
        real = getattr(service, name)
        monkeypatch.setattr(service, name, lambda c, real=real: real(c) if c.id in mine else None)
    return mine


def _with(org_id, model, row_id, **values):
    """Read a row, after setting `values` on it."""
    with SessionLocal() as session:
        set_tenant(session, org_id)
        row = session.get(model, row_id)
        for key, value in values.items():
            setattr(row, key, value)
        session.commit()
        session.refresh(row)
        session.expunge(row)
        return row


@pytest.fixture()
def scanner(org_a, only_mine, stub_driver):
    row_id = _make_connector(org_a[0])
    only_mine.add(row_id)
    return row_id


@pytest.fixture()
def jira(org_a, only_mine):
    with SessionLocal() as session:
        set_tenant(session, org_a[0])
        row = ItsmConnector(organization_id=org_a[0], slug="j-" + uuid.uuid4().hex[:8], name="Jira",
                            system="jira", base_url="https://jira.invalid", ticket_types=[], field_mapping={})
        session.add(row)
        session.flush()
        for n in range(8):
            session.add(ExternalLink(organization_id=org_a[0], connector_id=row.id, object_type="ticket",
                                     object_id=str(n), remote_id=f"SEC-{n}", remote_status="Open"))
        session.commit()
        only_mine.add(row.id)
        return row.id


def _runs(org_id, slug):
    with SessionLocal() as session:
        set_tenant(session, org_id)
        return session.query(ImportRun).filter(ImportRun.filename.like(f"{slug}:%")).count()


def _find(client, headers, row_id):
    r = client.get(URL, headers=headers)
    assert r.status_code == 200, r.text
    return next((i for i in r.json()["items"] if i["id"] == str(row_id)), None)


# --- scanner connectors ----------------------------------------------------


def test_a_scanner_is_read_when_due_and_only_then(client, org_a, admin_a, scanner):
    org = org_a[0]
    row = _with(org, ScannerConnector, scanner)
    assert row.sync_interval_hours == 24
    sync_schedule.run_connectors()                      # just created: a day from now
    assert _runs(org, row.slug) == 0
    _with(org, ScannerConnector, scanner, last_sync_at=NOW - 25 * H, sync_interval_hours=0)
    sync_schedule.run_connectors()                      # only by hand
    assert _runs(org, row.slug) == 0 and _find(client, admin_a, scanner)["status"] == "manual"
    _with(org, ScannerConnector, scanner, sync_interval_hours=24)
    assert _find(client, admin_a, scanner)["status"] == "ok"        # due now is not late
    _with(org, ScannerConnector, scanner, last_sync_at=NOW - 27 * H)
    assert _find(client, admin_a, scanner)["status"] == "late"
    sync_schedule.run_connectors()
    sync_schedule.run_connectors()
    assert _runs(org, row.slug) == 1
    assert _find(client, admin_a, scanner)["status"] == "ok"


def test_a_scanner_that_is_down_is_tried_again_on_the_next_tick(client, org_a, admin_a, scanner, monkeypatch):
    org, up = org_a[0], scanners._NessusApiDriver.fetch_report

    def down(self, spec, scan_id):
        raise scanners.ScannerError("nessus.invalid did not answer")

    # Never read before: it must not wait another whole day either.
    _with(org, ScannerConnector, scanner, last_sync_at=None, last_error="earlier")
    monkeypatch.setattr(scanners._NessusApiDriver, "fetch_report", down)
    assert sync_schedule.run_connectors() == 0
    row = _with(org, ScannerConnector, scanner)
    assert row.last_sync_at is None and "did not answer" in row.last_error
    shown = _find(client, admin_a, scanner)
    assert (shown["status"], shown["error"]) == ("failed", row.last_error)
    monkeypatch.setattr(scanners._NessusApiDriver, "fetch_report", up)
    sync_schedule.run_connectors()
    assert _with(org, ScannerConnector, scanner).last_error is None


def test_two_syncs_of_one_scanner_do_not_run_at_once(org_a, scanner):
    with SessionLocal() as holder, SessionLocal() as other:
        for session in (holder, other):
            set_tenant(session, org_a[0])
        scanners.sync(holder, holder.get(ScannerConnector, scanner))
        with pytest.raises(scanners.ScannerError, match="another sync"):
            scanners.sync(other, other.get(ScannerConnector, scanner))
        holder.rollback()


# --- ITSM connectors -------------------------------------------------------


def test_ticket_status_is_read_on_schedule_and_dead_tickets_do_not_block_it(org_a, jira, monkeypatch):
    org, asked = org_a[0], []

    def fetch(self, spec, remote_id):
        asked.append(remote_id)
        if remote_id in {"SEC-0", "SEC-1", "SEC-2", "SEC-3", "SEC-4"}:
            raise itsm.ItsmError("remote returned HTTP 404")
        return itsm.RemoteTicket(remote_id=remote_id, status="Done")

    monkeypatch.setattr(itsm.JiraAdapter, "fetch", fetch)
    _with(org, ItsmConnector, jira, last_pull_at=NOW - 25 * H)
    sync_schedule.run_connectors()
    sync_schedule.run_connectors()                      # whatever the first pass met first
    row = _with(org, ItsmConnector, jira)
    assert row.last_pull_at > NOW - H
    with SessionLocal() as session:
        set_tenant(session, org)
        done = {l.remote_id for l in session.query(ExternalLink).filter_by(connector_id=jira)
                if l.remote_status == "Done"}
    assert done == {"SEC-5", "SEC-6", "SEC-7"}
    asked.clear()
    sync_schedule.run_connectors()
    assert asked == []


def test_an_itsm_that_is_down_is_given_up_early_and_retried(client, org_a, admin_a, jira, monkeypatch):
    asked = []

    def fetch(self, spec, remote_id):
        asked.append(remote_id)
        raise itsm.ItsmError("transport error: ConnectTimeout")

    monkeypatch.setattr(itsm.JiraAdapter, "fetch", fetch)
    before = NOW - 25 * H
    _with(org_a[0], ItsmConnector, jira, last_pull_at=before)
    sync_schedule.run_connectors()
    assert len(asked) == itsm.PULL_GIVE_UP
    assert _with(org_a[0], ItsmConnector, jira).last_pull_at == before
    shown = _find(client, admin_a, jira)
    assert shown["status"] == "failed" and "ConnectTimeout" in shown["error"]


def test_a_webhook_is_never_read(org_a, only_mine):
    row = ItsmConnector(id=uuid.uuid4(), system="webhook", is_enabled=True, sync_interval_hours=1,
                        last_pull_at=None, last_error=None, updated_at=NOW - 99 * H)
    only_mine.add(row.id)
    assert itsm.next_pull_at(row) is None


# --- the interval through the API ------------------------------------------


@pytest.mark.parametrize("path,body", [
    ("scanners", {"driver": "nessus", "base_url": "https://n.invalid"}),
    ("connectors", {"system": "jira", "base_url": "https://j.invalid"}),
])
def test_the_interval_is_a_setting_of_each_connector(client, admin_a, path, body):
    base = f"/api/v1/integrations/{path}"
    r = client.post(base, headers=admin_a, json={"slug": "s-" + uuid.uuid4().hex[:8], "name": "C", **body})
    assert r.status_code == 201 and r.json()["sync_interval_hours"] == 24, r.text
    one = f"{base}/{r.json()['id']}"
    assert client.patch(one, headers=admin_a, json={"sync_interval_hours": 0}).json()["sync_interval_hours"] == 0
    assert client.patch(one, headers=admin_a, json={"name": "D"}).json()["sync_interval_hours"] == 0
    for bad in (-1, 9000):
        assert client.patch(one, headers=admin_a, json={"sync_interval_hours": bad}).status_code == 422


# --- the list --------------------------------------------------------------


def test_the_list_has_the_feeds_and_the_asset_sources(client, admin_a):
    r = client.post("/api/v1/asset-sources", headers=admin_a, json={
        "slug": "nb-" + uuid.uuid4().hex[:8], "name": "NetBox", "driver": "netbox",
        "base_url": "https://netbox.example.com", "is_enabled": True, "collections": ["dcim.devices"]})
    assert r.status_code == 201, r.text
    source = _find(client, admin_a, r.json()["id"])
    assert (source["kind"], source["interval_minutes"], source["status"]) == ("asset_source", 1440, "incomplete")
    assert source["logs_href"].endswith("logs=" + r.json()["id"])
    body = client.get(URL, headers=admin_a).json()
    assert {i["id"] for i in body["items"] if i["kind"] == "feed"} == {"cwe", "nvd", "epss", "kev"}
    order = [sync_schedule.STATUS_ORDER.index(i["status"]) for i in body["items"]]
    assert order == sorted(order) and "status" in body["tick"]


def test_another_organization_sees_nothing_of_it(client, admin_b, scanner, jira):
    assert _find(client, admin_b, scanner) is None and _find(client, admin_b, jira) is None


def test_every_family_is_read_and_obeys_its_permission(org_a, scanner, jira):
    with SessionLocal() as session:
        set_tenant(session, org_a[0])
        for read, _, _ in sync_schedule.FAMILIES:
            list(read(session, org_a[0]))
        kinds = {i["kind"] for i in sync_schedule.listing(
            session, org_a[0], lambda p: p == "ticket:read")["items"]}
        assert kinds == {"itsm"}
        assert sync_schedule.listing(session, org_a[0], lambda p: False)["items"] == []
