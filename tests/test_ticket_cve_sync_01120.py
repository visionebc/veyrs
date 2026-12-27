"""0.112.0 - every open finding gets its ticket, on its own and on demand.

Automatic tickets shipped off, then with a threshold and "only with an owner":
an installation could hold thousands of CVE findings and no tickets, with
nothing on the ticket list to say why.
"""
from __future__ import annotations

import threading
import uuid

import pytest

from veyrs.db import SessionLocal, set_tenant
from veyrs.models import Asset, Cve, Finding, Organization, Ticket, Vulnerability
from veyrs.services import autoticket, intel_refresh, tick, ticketing_mode

API = "/api/v1"


def _estate(org_id, n):
    """`n` open findings of one CVE, low risk, on devices without a team."""
    cve = f"CVE-2099-{uuid.uuid4().int % 900000 + 100000}"
    with SessionLocal() as s:
        set_tenant(s, org_id)
        s.add(Cve(id=cve, description="fixture"))
        vuln = Vulnerability(organization_id=org_id, cve_id=cve, title=cve, severity="low")
        s.add(vuln)
        s.flush()
        for i in range(n):
            asset = Asset(organization_id=org_id, name=f"edge-{uuid.uuid4().hex[:6]}", asset_type="firewall")
            s.add(asset)
            s.flush()
            s.add(Finding(organization_id=org_id, vulnerability_id=vuln.id, asset_id=asset.id,
                          dedupe_key=uuid.uuid4().hex, title=cve, severity="low",
                          state="new", risk_score=5.0 + i))
        s.commit()
        return cve, vuln.id


def _ticketed(org_id):
    with SessionLocal() as s:
        set_tenant(s, org_id)
        return [t.finding_id for t in s.query(Ticket).filter(
            Ticket.organization_id == org_id, Ticket.finding_id.is_not(None))]


def test_the_scheduled_pass_tickets_everything_without_any_setting(org_a, monkeypatch):
    monkeypatch.setattr(autoticket, "BATCH", 2)          # five findings, three batches
    _estate(org_a[0], 5)
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        assert autoticket.preview(s, org_a[0])["would_create"] == 5
        assert autoticket.sweep(s, org_a[0])["created"] == 5
        s.rollback()                                     # the full batches are already saved
        assert len(_ticketed(org_a[0])) == 4
        assert autoticket.sweep(s, org_a[0])["created"] == 1
        s.commit()
        assert autoticket.sweep(s, org_a[0])["created"] == 0
        after = autoticket.preview(s, org_a[0])
    assert (after["would_create"], after["already_ticketed"], after["scanned"]) == (0, 5, 5)
    assert len(set(_ticketed(org_a[0]))) == len(_ticketed(org_a[0])) == 5


def test_a_saved_policy_is_not_widened_and_an_external_queue_starts_off(org_a, org_b):
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        autoticket.set_policy(s, org_a[0], {"enabled": False, "min_risk_score": 70, "require_owner": True})
        state = autoticket.state(s, org_a[0])
        assert (state["enabled"], state["min_risk_score"], state["require_owner"]) == (False, 70.0, True)
        s.get(Organization, org_b[0]).settings = {"ticketing": {"mode": "external"}}
        s.flush()
        assert ticketing_mode.is_external(s, org_b[0])
        assert autoticket.is_enabled(s, org_b[0]) is False
        autoticket.set_policy(s, org_b[0], {"enabled": True})
        assert autoticket.is_enabled(s, org_b[0]) is True
        s.rollback()


def test_the_button_and_the_schedule_at_once_open_one_ticket_each(org_a, monkeypatch):
    monkeypatch.setattr(autoticket, "BATCH", 3)
    _estate(org_a[0], 12)
    start, errors = threading.Barrier(2), []

    def run():
        try:
            with SessionLocal() as s:
                set_tenant(s, org_a[0])
                start.wait()
                autoticket.backfill(s, org_a[0], dry_run=False)
                s.commit()
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=run) for _ in range(2)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert not errors
    assert len(_ticketed(org_a[0])) == 12


def test_a_refresh_asked_for_in_the_console_ends_with_the_ticket_pass(org_a, monkeypatch):
    _estate(org_a[0], 2)
    monkeypatch.setattr(intel_refresh, "_run_feed", lambda feed, full_nvd: {"status": "ok"})
    # Only this test's organization: the shared database holds everybody's.
    real = tick._step_auto_tickets
    monkeypatch.setattr(tick, "_step_auto_tickets",
                        lambda s, org: real(s, org) if org.id == org_a[0] else "skipped")
    with SessionLocal() as s:
        if (intel_refresh.overview(s)["request"] or {}).get("status") != "queued":
            intel_refresh.request(s)
        s.commit()
    assert intel_refresh.run_requested(out=lambda m: None) == 0
    assert len(_ticketed(org_a[0])) == 2


def test_a_ticket_says_its_cve_and_a_vulnerability_its_tickets(client, org_a, admin_a):
    cve, vuln = _estate(org_a[0], 2)
    _estate(org_a[0], 1)
    made = client.post(f"{API}/tickets/automation/backfill", json={"dry_run": False}, headers=admin_a)
    assert made.json()["created"] == 3
    rows = client.get(f"{API}/tickets", params={"vulnerability_id": str(vuln)}, headers=admin_a).json()["items"]
    assert len(rows) == 3 and {r["cve_id"] for r in rows} == {cve}      # the group and its two devices
    one = client.get(f"{API}/tickets/{rows[0]['id']}", headers=admin_a).json()
    assert one["cve_id"] == cve


def test_an_unusable_external_queue_is_a_409_not_a_crash(client, org_a, admin_a):
    _estate(org_a[0], 1)
    with SessionLocal() as s:
        s.get(Organization, org_a[0]).settings = {"ticketing": {"mode": "external"}}
        s.commit()
    r = client.post(f"{API}/tickets/automation/backfill", json={"dry_run": False}, headers=admin_a)
    assert r.status_code == 409, r.text


@pytest.mark.parametrize("where", ["ticketViewSeg('board')}", "ticketViewSeg('list')}"])
def test_both_ticket_views_carry_the_button(where):
    from pathlib import Path

    src = (Path(__file__).parents[1] / "frontend/console/app.js").read_text()
    assert where + "${syncCveButton()}" in src
