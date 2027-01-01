"""DNS review end to end: events in, findings out, who may see them, and what each button does."""
from __future__ import annotations

import datetime as dt
import json

import pytest
from sqlalchemy import select

import events_support
from _module_helpers import restore_module_state
from events_support import ingest, user_headers
from extended_support import audit_actions, make_asset
from tip_support import FakeServer, allow_loopback, enable, reset_tip
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.detection.models import Alert, DetectionRule
from veyrs.features.dns_review import jobs, lists, service
from veyrs.features.dns_review.models import DnsDomain, DnsFinding, DnsState, IpList, IpRange
from veyrs.features.events.models import RiskObservation

API = "/api/v1/dns-review"
UTC = dt.timezone.utc
PC = "192.0.2.10"
OUT, OUT2 = "1.2.3.4", "1.2.3.5"
TV = "router1.teamviewer.com"


@pytest.fixture(autouse=True)
def _mods():
    with restore_module_state():
        enable(events=True, dns_review=True, tip=False, detection=True, cases=True)
        events_support.reset()
        reset_tip()
        with SessionLocal() as session:
            session.query(IpRange).delete()
            session.query(IpList).delete()
            session.commit()
        yield
        events_support.reset()


def bind(name: str, *, ip: str = PC, at: dt.datetime | None = None, qtype: str = "A", n: int = 0) -> str:
    """A BIND query log line, as `print-time yes` writes it (UTC)."""
    t = (at or dt.datetime.now(UTC) - dt.timedelta(minutes=5)).strftime("%d-%b-%Y %H:%M:%S.") + f"{n % 1000:03d}"
    return f"{t} queries: info: client @0x7f91b8005490 {ip}#{40000 + n} ({name}): query: {name} IN {qtype} +E(0)K (192.0.2.53)"


def traffic(src: str, dst: str, *, port: int = 443, action: str = "accept", n: int = 0) -> str:
    t = dt.datetime.now(UTC) - dt.timedelta(minutes=5, seconds=n)
    return (f'date={t:%Y-%m-%d} time={t:%H:%M:%S} devname="FGT" devid="FGVM" eventtime={int(t.timestamp())} tz="+0000" '
            f'logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip={src} srcport={50000 + n} '
            f'dstip={dst} dstport={port} proto=6 action="{action}" policyid=1 service="HTTPS" sentbyte=100 rcvdbyte=100')


def review(org) -> dict | None:  # noqa: ANN001
    with SessionLocal() as session:
        st = service.state_of(session, org, lock=True)
        st.requested_at = dt.datetime.now(UTC)
        session.commit()
        out = service.run_due(session, org, dt.datetime.now(UTC))
        session.commit()
        return out


def load(key: str, body: str) -> None:
    with SessionLocal() as session:
        lists.store(session, key, body.encode(), "test")
        session.commit()


def findings(client, headers, **params) -> dict[tuple[str, str], dict]:  # noqa: ANN001, ANN003
    r = client.get(f"{API}/findings", headers=headers, params={"days": 2, "severity": "info", **params})
    assert r.status_code == 200, r.text
    return {(d["device"], f["subject"]): f for d in r.json()["items"] for f in d["findings"]}


# --------------------------------------------------------------------------
# from the log to the page
# --------------------------------------------------------------------------
def test_from_the_log_to_the_page(client, org_a, admin_a, monkeypatch):
    org, _, _ = org_a
    make_asset(org, "laptop-ana", ip_addresses=[PC])
    ingest(org, [bind(TV, n=i) for i in range(41)] + [bind("www.wikipedia.org", n=i) for i in range(50, 60)], kind="dns")
    monkeypatch.setattr(service, "PAGE", 7)          # the pages of the reader must neither lose nor repeat a question
    assert review(org)["queries"] == 51
    f = findings(client, admin_a)[PC, "teamviewer.com"]
    assert (f["count"], f["blocked"], f["severity"]) == (41, 0, "medium")
    assert "TeamViewer" in f["reasons"][0]["text"] and f["reasons"][0]["points"] == 40
    body = client.get(f"{API}/findings", headers=admin_a, params={"days": 2}).json()
    assert body["items"][0]["name"] == "laptop-ana" and body["total"] == 1 and body["state"]["reviewed_at"]
    # the same day again changes nothing: no second line, no second risk entry
    review(org)
    assert findings(client, admin_a)[PC, "teamviewer.com"]["count"] == 41
    with SessionLocal() as session:
        set_tenant(session, org)
        obs = session.execute(select(RiskObservation).where(RiskObservation.organization_id == org)).scalars().all()
        assert len(obs) == 1 and obs[0].source_id == "dns_review:teamviewer.com" and "TeamViewer" in obs[0].reason
    ev = client.get(f"{API}/findings/{f['id']}/events", headers=admin_a).json()
    assert ev["items"] and {e["dns.question.name"] for e in ev["items"]} == {TV} and ev["more"]
    # in German for a German reader
    de = client.get(f"{API}/findings", headers={**admin_a, "Accept-Language": "de"}, params={"days": 2}).json()
    assert de["items"][0]["findings"][0]["subject"] == "teamviewer.com"


def test_connections_countries_and_lists(client, org_a, admin_a):
    org, _, _ = org_a
    load("tor", f"{OUT}\n")
    load("country", "ripencc|XX|ipv4|1.2.3.0|256|20200101|assigned|x\nripencc|ZZ|ipv4|198.51.100.0|256||reserved|\n")
    ingest(org, [traffic(PC, OUT, n=i) for i in range(4)] + [traffic(PC, OUT2, port=8443, n=9)]
           + [traffic(PC, OUT2, port=22, action="deny", n=20)], kind="fortigate")
    review(org)
    assert set(findings(client, admin_a)) == {(PC, "out:tor")}       # no country is marked until somebody says so
    r = client.post(f"{API}/rules", headers=admin_a, json={"kind": "country", "value": "xx", "reason": "No business there"})
    assert r.status_code == 201 and r.json()["value"] == "XX"
    review(org)
    f = findings(client, admin_a)
    assert set(f) == {(PC, "out:tor"), (PC, "out:XX")}
    assert f[PC, "out:XX"]["count"] == 6 and f[PC, "out:XX"]["blocked"] == 1
    assert "No business there" in f[PC, "out:XX"]["reasons"][0]["text"]
    ev = client.get(f"{API}/findings/{f[PC, 'out:tor']['id']}/events", headers=admin_a).json()
    assert len(ev["items"]) == 4 and {e["destination.ip"] for e in ev["items"]} == {OUT}


def test_threat_list_match_through_the_tip_module(client, org_a, admin_a):
    org, _, _ = org_a
    enable(tip=True)
    reset_tip()
    r = client.post("/api/v1/tip/indicators", headers=admin_a,
                    json={"type": "domain", "value": "evil.example.net", "confidence": 90, "source": "Feed X"})
    assert r.status_code in (200, 201), r.text
    ingest(org, [bind("login.evil.example.net")], kind="dns")
    review(org)
    assert findings(client, admin_a)[PC, "evil.example.net"]["severity"] == "high"


def test_new_domains_only_after_a_week(client, org_a, admin_a):
    org, _, _ = org_a
    ingest(org, [bind("www.first.example.com")], kind="dns")
    review(org)
    r = client.get(f"{API}/new-domains", headers=admin_a).json()
    assert r["items"] == [] and r["learning_until"]
    with SessionLocal() as session:
        set_tenant(session, org)
        old = dt.datetime.now(UTC).date() - dt.timedelta(days=30)
        session.execute(select(DnsState).where(DnsState.organization_id == org)).scalar_one().first_day = old
        for d in session.execute(select(DnsDomain).where(DnsDomain.organization_id == org)).scalars():
            d.first_day = old
        session.commit()
    ingest(org, [bind("cdn.second-example.org", n=5)], kind="dns")
    review(org)
    r = client.get(f"{API}/new-domains", headers=admin_a).json()
    assert [(d["domain"], d["device"]) for d in r["items"]] == [("second-example.org", PC)]


# --------------------------------------------------------------------------
# the buttons
# --------------------------------------------------------------------------
def test_it_is_fine_with_reason_and_end(client, org_a, admin_a):
    org, _, _ = org_a
    ingest(org, [bind(TV), bind(TV, ip="192.0.2.11", n=1)], kind="dns")
    review(org)
    f = findings(client, admin_a)[PC, "teamviewer.com"]
    url = f"{API}/findings/{f['id']}/allow"
    assert client.post(url, headers=admin_a, json={"reason": ""}).status_code == 422
    past = (dt.datetime.now(UTC) - dt.timedelta(days=1)).isoformat()
    assert client.post(url, headers=admin_a, json={"reason": "support tool", "expires_at": past}).status_code == 422
    end = (dt.datetime.now(UTC) + dt.timedelta(days=30)).isoformat()
    r = client.post(url, headers=admin_a, json={"reason": "support tool", "expires_at": end})
    assert r.status_code == 200 and r.json()["accepted"] == 1 and r.json()["rule"]["device"] == PC
    review(org)
    assert set(findings(client, admin_a)) == {("192.0.2.11", "teamviewer.com")}
    assert set(findings(client, admin_a, state="allowed")) == {(PC, "teamviewer.com")}
    with SessionLocal() as session:             # the end arrives: it is back
        set_tenant(session, org)
        for r_ in service.active_rules(session, org, dt.datetime.now(UTC)):
            r_.expires_at = dt.datetime.now(UTC) - dt.timedelta(minutes=1)
        session.commit()
    review(org)
    assert (PC, "teamviewer.com") in findings(client, admin_a)
    again = client.post(url, headers=admin_a, json={"reason": "support tool"}).json()["rule"]["id"]
    assert (PC, "teamviewer.com") not in findings(client, admin_a)
    assert client.delete(f"{API}/rules/{again}", headers=admin_a).status_code == 204
    assert (PC, "teamviewer.com") in findings(client, admin_a)      # removed: shown again, without a new review
    assert "dns_review.rule.set" in audit_actions(org, "dns_review.")


@pytest.mark.parametrize("kind,value,want", [
    ("allow", "*.Example.COM.", "example.com"), ("deny", "192.0.2.7/24", "192.0.2.0/24"), ("resolver", "192.0.2.53", "192.0.2.53"),
    ("country", "ch", "CH"), ("allow", "out:xx", "out:XX"), ("allow", "out:tor", "out:tor"), ("allow", "dga", "dga"),
    ("deny", "com", None), ("allow", "0.0.0.0/0", None), ("country", "CHE", None), ("resolver", "dns.example.com", None),
    ("deny", "bad name.com", None), ("resolver", "192.0.2.0/24", None)])
def test_values_of_the_own_list(kind, value, want):
    if want is None:
        with pytest.raises(service.DnsReviewError):
            service.clean_value(kind, value)
    else:
        assert service.clean_value(kind, value) == want


def test_alert_case_and_detection(client, org_a, admin_a):
    org, _, _ = org_a
    load("tor", f"{OUT}\n")
    ingest(org, [bind(TV)], kind="dns")
    ingest(org, [traffic(PC, OUT)], kind="fortigate")
    review(org)
    found = findings(client, admin_a)
    for f in found.values():
        a = client.post(f"{API}/findings/{f['id']}/alert", headers=admin_a)
        assert a.status_code == 200, a.text
        seen = client.get(f"/api/v1/detection/alerts/{a.json()['alert_id']}/events", headers=admin_a)
        assert seen.status_code == 200 and seen.json()["items"], seen.text
        c = client.post(f"{API}/findings/{f['id']}/case", headers=admin_a)
        assert c.status_code == 200, c.text
        d = client.post(f"{API}/findings/{f['id']}/detection", headers=admin_a)
        assert d.status_code == 201, d.text
        with SessionLocal() as session:
            set_tenant(session, org)
            alert = session.get(Alert, a.json()["alert_id"])
            assert PC in alert.title and alert.evidence["events"] and {"type": "ip", "value": PC} in [
                {k: e[k] for k in ("type", "value")} for e in alert.entities]
            rule = session.get(DetectionRule, d.json()["rule_id"])
            assert rule.status == "draft"
        got = findings(client, admin_a)[f["device"], f["subject"]]
        assert got["alert_id"] == a.json()["alert_id"] and got["case_id"] == c.json()["case_id"]
    enable(detection=False, cases=False)
    f = next(iter(found.values()))
    assert client.post(f"{API}/findings/{f['id']}/alert", headers=admin_a).status_code == 409


def test_one_file_once_and_nothing_stored(client, org_a, admin_a):
    org, _, _ = org_a
    body = "\n".join([bind(TV, n=i) for i in range(3)] + [traffic(PC, "8.8.8.8", port=53), "what is this"])
    r = client.post(f"{API}/review-file", headers=admin_a, content=body.encode())
    assert r.status_code == 200, r.text
    out = r.json()
    assert (out["lines"], out["queries"], out["connections"], out["not_understood"]) == (5, 3, 1, 1)
    assert {f["subject"] for f in out["findings"]} == {"teamviewer.com", "out:dns"}
    with SessionLocal() as session:
        set_tenant(session, org)
        assert not session.execute(select(DnsFinding).where(DnsFinding.organization_id == org)).first()
        assert not session.execute(select(DnsDomain).where(DnsDomain.organization_id == org)).first()
    assert events_support.count_events(org) == 0
    assert client.post(f"{API}/review-file", headers=admin_a, content=b"hello\n").status_code == 422
    adguard = json.dumps({"T": "2026-12-30T10:00:00.123+01:00", "QH": "www.anydesk.com", "QT": "A", "QC": "IN", "CP": "",
                          "Answer": "", "IP": PC, "Result": {"IsFiltered": True, "Reason": 3}, "Elapsed": 837429})
    (f,) = client.post(f"{API}/review-file", headers=admin_a, content=adguard.encode()).json()["findings"]
    assert f["subject"] == "anydesk.com" and f["blocked"] == 1


# --------------------------------------------------------------------------
# who may see it
# --------------------------------------------------------------------------
def test_permissions_isolation_and_audit(client, org_a, admin_a, org_b, admin_b):
    org, slug, _ = org_a
    ingest(org, [bind(TV)], kind="dns")
    review(org)
    f = findings(client, admin_a)[PC, "teamviewer.com"]
    analyst = user_headers(client, admin_a, slug, ["soc-analyst"])
    assert client.get(f"{API}/findings", headers=analyst).status_code == 403     # private: a permission of its own
    reviewer = user_headers(client, admin_a, slug, ["dns-reviewer"])
    assert findings(client, reviewer)
    assert client.get(f"{API}/findings/{f['id']}/events", headers=reviewer).status_code == 200
    for kind, value in (("country", "XX"), ("resolver", "192.0.2.53")):
        assert client.post(f"{API}/rules", headers=reviewer,
                           json={"kind": kind, "value": value, "reason": "because"}).status_code == 403
    assert client.post(f"{API}/findings/{f['id']}/case", headers=reviewer).status_code == 403
    assert client.post(f"{API}/lists/tor/download", headers=reviewer).status_code == 403
    looks = [a for a in audit_actions(org, "dns_review.") if a == "dns_review.look"]
    assert len(looks) == 3          # two people at the page, one at a device; not one line per reload
    findings(client, reviewer)
    assert len([a for a in audit_actions(org, "dns_review.") if a == "dns_review.look"]) == 3
    # the other organization sees nothing of it, nor by the identifier
    assert findings(client, admin_b) == {}
    for method, path in (("GET", "events"), ("POST", "allow"), ("POST", "alert"), ("POST", "case")):
        r = client.request(method, f"{API}/findings/{f['id']}/{path}", headers=admin_b,
                           json={"reason": "mine now"} if path == "allow" else None)
        assert r.status_code == 404, path
    enable(dns_review=False)
    assert client.get(f"{API}/findings", headers=admin_a).status_code == 404


def test_the_job_runs_when_due_or_asked(client, org_a, admin_a):
    org, _, _ = org_a
    ingest(org, [bind(TV)], kind="dns")
    now = dt.datetime.now(UTC)

    def run(at):  # noqa: ANN001, ANN202
        with SessionLocal() as session:
            out = service.run_due(session, org, at)
            session.commit()
            return out

    def requested() -> bool:
        return client.get(f"{API}/findings", headers=admin_a).json()["state"]["requested"]

    assert run(now) and run(now + dt.timedelta(minutes=5)) is None and not requested()
    assert client.post(f"{API}/review", headers=admin_a).status_code == 202 and requested()
    asked = dt.datetime.now(UTC) + dt.timedelta(seconds=1)
    assert run(asked) and not requested() and run(asked + dt.timedelta(minutes=5)) is None
    assert run(now + dt.timedelta(hours=1, minutes=1)) and "0 failed" in jobs.review(now)
    # findings leave with the events
    with SessionLocal() as session:
        set_tenant(session, org)
        for f in session.execute(select(DnsFinding).where(DnsFinding.organization_id == org)).scalars():
            f.day -= dt.timedelta(days=400)
        session.commit()
    run(now + dt.timedelta(hours=3))
    with SessionLocal() as session:
        set_tenant(session, org)
        days = session.execute(select(DnsFinding.day).where(DnsFinding.organization_id == org)).scalars().all()
        assert all((now.date() - d).days < 40 for d in days)


# --------------------------------------------------------------------------
# address lists
# --------------------------------------------------------------------------
def test_lists_parse_merge_and_lookup():
    got = lists.parse("country", b"2|nro|20261230|3|||\nripencc|CH|ipv4|1.2.3.0|128|2020|assigned|a\n"
                                 b"ripencc|CH|ipv4|1.2.3.128|128|2020|assigned|b\nripencc|DE|ipv6|2001:db8::|32|2020|assigned|c\n")
    assert got == [("1.2.3.0", "1.2.3.255", "CH"),
                   ("2001:db8::", str(__import__("ipaddress").ip_network("2001:db8::/32")[-1]), "DE")]
    assert lists.parse("country", b'"1.2.3.0","1.2.3.9","CH"\n1.2.3.64/26,DE\n')[1] == ("1.2.3.64", "1.2.3.127", "DE")
    assert lists.parse("vpn", b"# x\n1.2.3.0/25\n1.2.3.64/26 ; y\n") == [("1.2.3.0", "1.2.3.127", "")]
    with pytest.raises(lists.ListError):
        lists.parse("tor", b"<html>maintenance</html>")
    load("country", "a|CH|ipv4|1.2.3.0|64|2020|assigned|a\na|DE|ipv6|2001:db8::|32|2020|assigned|c\n")
    load("vpn", "1.2.3.32/27\n")
    with SessionLocal() as session:
        assert lists.lookup(session, ["1.2.3.1", "1.2.3.40", "1.2.3.64", "1.2.3.31", "192.0.2.255", "2001:db8:1::1", "3fff::1"]) == {
            "1.2.3.1": {"country": "CH"}, "1.2.3.31": {"country": "CH"}, "1.2.3.40": {"country": "CH", "vpn": True}, "2001:db8:1::1": {"country": "DE"}}


def test_a_failed_download_keeps_the_last_copy(client, org_a, admin_a, monkeypatch):
    # The first active organization owns the installation, not org_a: say it is.
    monkeypatch.setattr("veyrs.security.platform.home_organization_id", lambda: org_a[0])
    with FakeServer() as srv, allow_loopback(monkeypatch):
        spec = lists.LISTS["tor"]
        monkeypatch.setitem(lists.LISTS, "tor", type(spec)(spec.name, srv.base + "/tor", spec.licence, 1))
        srv.route("GET", "/tor", f"{OUT}\n{OUT2}\n")
        r = client.post(f"{API}/lists/tor/download", headers=admin_a)
        assert r.status_code == 200 and r.json()["ranges"] == 1 and r.json()["last_error"] is None     # neighbours merge
        srv.route("GET", "/tor", "<html>sorry</html>")
        r = client.post(f"{API}/lists/tor/download", headers=admin_a).json()
        assert r["ranges"] == 1 and "no address range" in r["last_error"]
        srv.route("GET", "/tor", lambda _r: (503, {}, "down"))
        assert "503" in client.post(f"{API}/lists/tor/download", headers=admin_a).json()["last_error"]
        with SessionLocal() as session:
            assert lists.lookup(session, [OUT]) == {OUT: {"tor": True}}
            assert not lists.due(lists.rows(session)["tor"], dt.datetime.now(UTC) + dt.timedelta(hours=1))
            assert lists.due(lists.rows(session)["tor"], dt.datetime.now(UTC) + dt.timedelta(days=2))
        r = client.post(f"{API}/lists/vpn/upload?name=vpn.txt", headers=admin_a, content=b"1.2.3.128/25\n")
        assert r.status_code == 200 and r.json()["origin"] == "vpn.txt"
        assert client.post(f"{API}/lists/vpn/upload", headers=admin_a, content=b"nothing").status_code == 422
        assert client.put(f"{API}/lists/tor", headers=admin_a, json={"enabled": False}).json()["enabled"] is False
        with SessionLocal() as session:
            assert lists.lookup(session, [OUT, "1.2.3.200"]) == {"1.2.3.200": {"vpn": True}}
