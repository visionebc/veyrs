"""0.129.0 - A finding the IPS of a FortiGate stops: what counts, and when it stops counting."""
from __future__ import annotations

import datetime as dt
import uuid

import pytest
from sqlalchemy import select

from veyrs.db import SessionLocal, set_tenant
from veyrs.models import Asset, Cve, Finding, FindingEvent, Organization, Vulnerability
from veyrs.services import forge_client, ips_coverage

NOW = dt.datetime.now(dt.timezone.utc)
V31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def _device(cve, zones, read=NOW, name="fgt"):
    return {"device": name, "read_at": read.isoformat(), "zones": [zones], "cves": {cve: {"zone": 0, "signatures": ["Bash.X"]}}}


def _zone(net, *gaps):
    return {"network": net, "policies": [1], "gaps": list(gaps)}


@pytest.mark.parametrize("ips, zones, state", [
    (["198.19.8.10"], [_zone("198.19.8.0/24")], "covered"),
    (["198.19.8.10/24", "127.0.0.1", "fe80::1"], [_zone("198.19.8.0/24")], "covered"),
    (["198.19.8.10"], [_zone("198.19.8.0/24", "encrypted traffic is not opened")], "partial"),
    (["198.19.8.10", "198.19.12.9"], [_zone("198.19.8.0/24")], "partial"),        # one address is somewhere else
    (["198.19.8.10", "2001:db8::1"], [_zone("198.19.8.0/24")], "partial"),     # IPv6 is not proven
    (["198.19.8.10"], [_zone("198.19.8.0/24"), _zone("198.19.8.8/29", "policy 2 also reaches it")], "partial"),
    (["198.19.12.9"], [_zone("198.19.8.0/24")], None),
    ([], [_zone("198.19.8.0/24")], None),
    (["198.19.8.10"], [_zone("not-a-network")], None),
])
def test_only_a_complete_block_is_covered(ips, zones, state):
    got = ips_coverage.judge(ips, "CVE-1", [_device("CVE-1", zones)])
    assert (got or {}).get("state") == state
    assert ips_coverage.judge(ips, "CVE-2", [_device("CVE-1", zones)]) is None


def test_a_zone_that_does_not_exist_proves_nothing():
    d = _device("CVE-1", [_zone("10.0.0.0/8")])
    for zone in (5, -1, None, "0"):
        d["cves"]["CVE-1"]["zone"] = zone
        assert ips_coverage.judge(["198.19.2.1"], "CVE-1", [d]) is None


@pytest.fixture()
def estate(org_a, monkeypatch):
    """One open finding behind the FortiGate, and what FORGE answers."""
    tag = uuid.uuid4().hex[:6]
    cve = f"CVE-2099-{uuid.uuid4().int % 10**7:07d}"
    state = {"devices": [_device(cve, [_zone("198.19.8.0/24")])], "error": "", "asked": 0, "cve": cve}

    def answer(link):
        state["asked"] += 1
        if state["error"]:
            raise forge_client.ForgeError(state["error"])
        return state["devices"]
    monkeypatch.setattr(forge_client, "ips_coverage", answer)
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        s.add(Cve(id=cve, description="x"))
        s.flush()
        v = Vulnerability(organization_id=org_a[0], cve_id=cve, title=cve, severity="critical", cvss_score=9.8)
        a = Asset(organization_id=org_a[0], name=f"web-{tag}", exposure="internet", ip_addresses=["198.19.8.10"])
        s.add_all([v, a])
        s.flush()
        f = Finding(organization_id=org_a[0], vulnerability_id=v.id, asset_id=a.id, dedupe_key=uuid.uuid4().hex, title=cve,
                    severity="critical", state="assigned", cvss_score=9.8, cvss_vector=V31, detected_at=NOW)
        s.add(f)
        org = s.get(Organization, org_a[0])
        forge_client.set_connection(org, "https://forge.example.com", "k")
        s.flush()
        from veyrs.services import risk
        risk.score_finding(s, f)
        yield s, org, f, state
        s.rollback()


def test_the_risk_goes_down_while_it_is_blocked_and_the_finding_stays_open(estate):
    s, org, f, state = estate
    plain = f.exposure_risk
    print(ips_coverage.refresh(s, org, now=NOW))
    assert f.ips_coverage["state"] == "covered" and f.state == "assigned"
    assert f.exposure_risk < plain
    assert ips_coverage.refresh(s, org, now=NOW + dt.timedelta(minutes=5)).endswith("not due") and state["asked"] == 1

    # a hole appears: still shown, no longer counted
    state["devices"] = [_device(state["cve"], [_zone("198.19.8.0/24", "encrypted traffic is not opened")])]
    ips_coverage.refresh(s, org, now=NOW + dt.timedelta(minutes=20))
    assert f.ips_coverage["state"] == "partial" and f.exposure_risk == plain

    # the signature is removed
    state["devices"] = [{**state["devices"][0], "cves": {}}]
    ips_coverage.refresh(s, org, now=NOW + dt.timedelta(minutes=40))
    assert f.ips_coverage is None
    s.flush()
    assert s.execute(select(Finding.id).where(Finding.id == f.id, Finding.ips_coverage.is_(None))).scalar() == f.id
    events = s.execute(select(FindingEvent.details).where(FindingEvent.finding_id == f.id, FindingEvent.event == "ips_coverage_changed")
                       .order_by(FindingEvent.created_at)).scalars().all()
    assert sorted((e["from"], e["to"]) for e in events) == [("covered", "partial"), ("none", "covered"), ("partial", "none")]


def test_an_old_answer_is_not_believed(estate):
    s, org, f, state = estate
    ips_coverage.refresh(s, org, now=NOW)
    plain_block = f.ips_coverage
    state["error"] = "FORGE returned HTTP 503"
    ips_coverage.refresh(s, org, now=NOW + dt.timedelta(hours=2))
    assert f.ips_coverage == plain_block, "a FORGE that is down for a while changes nothing"
    assert "503" in org.settings["forge_ips"]["error"]
    ips_coverage.refresh(s, org, now=NOW + dt.timedelta(hours=27))
    assert f.ips_coverage is None

    state["error"] = ""        # a FortiGate SATOM has not read since then
    ips_coverage.refresh(s, org, now=NOW + dt.timedelta(hours=28))
    assert f.ips_coverage is None


def test_disconnecting_forge_ends_it_and_a_closed_finding_is_left_alone(estate):
    s, org, f, state = estate
    ips_coverage.refresh(s, org, now=NOW)
    org.settings = {k: v for k, v in org.settings.items() if k != "forge"}
    ips_coverage.refresh(s, org, now=NOW)
    assert f.ips_coverage is None and "forge_ips" not in org.settings
    f.state = "closed"
    s.flush()
    forge_client.set_connection(org, "https://forge.example.com", "k")
    ips_coverage.refresh(s, org, now=NOW)
    assert f.ips_coverage is None


def test_what_forge_sends_is_read_with_care(client, org_a, admin_a):
    import httpx
    answer = {"devices": [{"device": "a", "stale": True, "read_at": None, "zones": [[]], "cves": {"CVE-1": {"zone": 0}}},
                          {"device": "b", "zones": "x", "cves": {"CVE-1": "x", "CVE-2": {"zone": 0}}}, "junk"]}
    link = {"base_url": "https://forge.example.com", "api_key": "k"}
    got = forge_client.ips_coverage(link, transport=httpx.MockTransport(lambda r: httpx.Response(200, json=answer)))
    assert [(d["device"], d["zones"], list(d["cves"])) for d in got] == [("a", [[]], []), ("b", [], ["CVE-2"])]
    with pytest.raises(forge_client.ForgeError, match="0.35.0"):
        forge_client.ips_coverage(link, transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"items": []})))

    r = client.get("/api/v1/forge-link/ips", headers=admin_a)
    assert r.status_code == 200 and r.json()["items"] == [] and r.json()["connected"] is False
    assert client.get("/api/v1/forge-link/ips").status_code == 401
