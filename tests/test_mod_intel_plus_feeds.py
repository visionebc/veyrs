"""intel_plus sources: parsers against recorded payloads, full syncs against a
fake HTTP server, retries, failure recording, backoff, conditional GET,
credentials, the outbound guard, health/freshness/reliability and history."""
from __future__ import annotations

import datetime as dt
import json

import pytest
from sqlalchemy import func, select

from _module_helpers import restore_module_state
from intel_plus_support import (
    FakeIntel, allow_loopback, enable, fixture, osv_zip, reset,
)
from veyrs.db import SessionLocal
from veyrs.features.intel_plus import cli as ip_cli, http as ip_http, parsers, service, sources
from veyrs.features.intel_plus.models import IntelAdvisory, IntelCveHistory, IntelExploitRef
from veyrs.models import FeedRun

UTC = dt.timezone.utc


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    allow_loopback(monkeypatch)
    with restore_module_state():
        enable(True)
        reset()
        yield
        reset()


@pytest.fixture()
def fake():
    with FakeIntel() as server:
        server.serve_all()
        server.configure()
        yield server


def _sync(key: str) -> dict:
    with SessionLocal() as s:
        return sources.run_source(s, key)


def _history(kind: str | None = None) -> list[tuple]:
    with SessionLocal() as s:
        stmt = select(IntelCveHistory.cve_id, IntelCveHistory.kind, IntelCveHistory.source)
        if kind:
            stmt = stmt.where(IntelCveHistory.kind == kind)
        return sorted(tuple(r) for r in s.execute(stmt).all())


# ------------------------------------------------------------------ parsers
def test_parsers_read_every_recorded_format():
    ghsa = parsers.parse_ghsa(json.loads(fixture("ghsa_page1.json")))
    assert ghsa[0]["cve_ids"] == ["CVE-2099-1001"] and ghsa[0]["patch_available"]
    assert ghsa[0]["cvss_score"] == 9.8 and ghsa[0]["packages"][0]["fixed"] == ["2.4.1"]
    malware = parsers.parse_ghsa(json.loads(fixture("ghsa_page2.json")))[0]
    assert malware["kind"] == "malicious" and malware["cve_ids"] == []

    import io
    osv = list(parsers.iter_osv_zip(io.BytesIO(osv_zip()), "PyPI"))
    assert {o["advisory_id"]: o["kind"] for o in osv} == {"PYSEC-2099-11": "advisory",
                                                           "MAL-2099-77": "malicious"}
    edb = parsers.parse_exploitdb_csv(fixture("files_exploits.csv").decode())
    assert [(r["ref_id"], r["cve_id"], r["verified"]) for r in edb] == [
        ("EDB-99001", "CVE-2099-1001", True), ("EDB-99002", "CVE-2099-1002", False)]
    assert all("file" not in r and r["url"].startswith("https://www.exploit-db.com/exploits/")
               for r in edb)                                     # a reference, never the file

    msf = parsers.parse_metasploit(fixture("modules_metadata_base.json").decode())
    assert {(r["cve_id"], r["exploit_type"], r["rank"]) for r in msf} == {
        ("CVE-2099-1001", "exploit", "excellent"), ("CVE-2099-1003", "auxiliary", "normal")}
    vc, pages = parsers.parse_vulncheck_kev(json.loads(fixture("vulncheck_kev.json")))
    assert pages == 1 and vc[0]["cve_id"] == "CVE-2099-1002" and vc[0]["kind"] == "exploitation"
    forti = parsers.parse_vendor_rss(fixture("fortinet_psirt.xml"), parsers.FORTINET_ID,
                                     vendor="Fortinet")
    assert [(a["advisory_id"], a["cve_ids"]) for a in forti] == [("FG-IR-99-001",
                                                                  ["CVE-2099-1004"])]
    cvrf = parsers.parse_msrc_cvrf(json.loads(fixture("msrc_cvrf_2099-Jan.json")), "2099-Jan")
    assert [(a["cve_ids"][0], a["exploited"], a["patch_available"]) for a in cvrf] == [
        ("CVE-2099-1006", True, True), ("CVE-2099-1007", False, False)]
    rh = parsers.parse_redhat(json.loads(fixture("redhat_cves.json")))
    assert rh[0]["patch_available"] and rh[0]["details"]["advisories"] == ["RHSA-2099:0101"]


def test_parsers_refuse_payloads_not_in_the_documented_format():
    with pytest.raises(parsers.ParseError):
        parsers.parse_exploitdb_csv("a,b\n1,2\n")
    with pytest.raises(parsers.ParseError):
        parsers.parse_msrc_updates({"nope": 1})
    with pytest.raises(parsers.ParseError):
        list(parsers.iter_json_object_items("[1, 2]"))
    with pytest.raises(Exception):
        parsers.parse_rss(b'<!DOCTYPE x [<!ENTITY a "b">]><rss/>')  # entity declarations refused


def test_streaming_json_object_reader_matches_json_loads():
    text = fixture("modules_metadata_base.json").decode()
    assert dict(parsers.iter_json_object_items(text)) == json.loads(text)
    assert list(parsers.iter_json_object_items(" { } ")) == []


# ------------------------------------------------------------------ syncs
def test_every_source_syncs_from_the_fake_server_with_attribution_and_history(fake):
    results = {k: _sync(k)["status"] for k in sources.REGISTRY}
    assert results.pop("vulncheck_kev") == "not_configured"      # no API key: not a failure
    assert set(results.values()) == {"succeeded"}, results
    with SessionLocal() as s:
        by_source = dict(s.execute(select(IntelAdvisory.source, func.count())
                                   .group_by(IntelAdvisory.source)).all())
        refs = dict(s.execute(select(IntelExploitRef.source, func.count())
                              .group_by(IntelExploitRef.source)).all())
        mal = s.execute(select(IntelAdvisory.advisory_id).where(
            IntelAdvisory.kind == "malicious")).scalars().all()
    assert by_source == {"ghsa": 2, "osv": 2, "fortinet_psirt": 1, "cisa_ics": 1, "msrc": 2,
                         "redhat": 1}
    assert refs == {"exploitdb": 2, "metasploit": 2, "msrc": 1}
    assert sorted(mal) == ["GHSA-cccc-dddd-0002", "MAL-2099-77"]
    kinds = {(c, k) for c, k, _ in _history()}
    assert ("CVE-2099-1001", "advisory_published") in kinds
    assert ("CVE-2099-1001", "patch_available") in kinds
    assert ("CVE-2099-1001", "exploit_published") in kinds
    assert ("CVE-2099-1006", "exploitation_reported") in kinds     # MSRC "Exploited: Yes"
    # GHSA followed the Link header; the watermark is the newest update seen
    assert len(fake.hits("/advisories-p2")) == 1
    with SessionLocal() as s:
        run = s.execute(select(FeedRun).where(FeedRun.feed == "ghsa")).scalar_one()
    assert json.loads(run.watermark) == {"reviewed": "2099-01-13T10:00:00Z"}
    assert fake.hits("/advisories")[0]["query"]["type"] == ["reviewed"]


def test_rerun_is_idempotent_and_uses_conditional_get(fake):
    _sync("exploitdb"), _sync("osv")
    before = len(_history())
    again = _sync("exploitdb")
    assert again["status"] == "succeeded" and again.get("not_modified") is True
    _sync("osv")
    assert fake.hits("/edb/files_exploits.csv")[-1]["headers"].get("If-None-Match") == '"edb-1"'
    assert len(_history()) == before


def test_vulncheck_uses_the_stored_credential_which_is_never_exposed(fake, client, org_a):
    with SessionLocal() as s:
        sources.set_credential(s, "vulncheck", "vc-secret-token")
        s.commit()
        row = sources.settings_block(s)["credentials"]["vulncheck"]
    assert "vc-secret-token" not in row                               # encrypted at rest
    assert _sync("vulncheck_kev")["status"] == "succeeded"
    assert fake.hits("/vulncheck")[0]["headers"]["Authorization"] == "Bearer vc-secret-token"
    assert ("CVE-2099-1002", "exploitation_reported", "vulncheck_kev") in _history()
    with SessionLocal() as s:
        h = sources.health(s, sources.get("vulncheck_kev"))
    assert h["credential"] == {"name": "vulncheck", "required": True, "configured": True,
                               "origin": "stored"}
    assert "vc-secret-token" not in json.dumps(h)


def test_github_without_a_token_stops_at_the_rate_limit_and_resumes(fake):
    fake.route("/advisories", fixture("ghsa_page1.json"),
               headers={"Link": '<{base}/advisories-p2>; rel="next"',
                        "X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "4102444800"})
    out = _sync("ghsa")
    assert out["status"] == "succeeded" and out["partial"] and out["rate_limited"]
    assert not out["authenticated"] and fake.hits("/advisories-p2") == []
    assert "Authorization" not in fake.hits("/advisories")[0]["headers"]
    fake.route("/advisories", b"[]", status=403,
               headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "4102444800"})
    second = _sync("ghsa")
    assert second["status"] == "succeeded" and second["pages"] == 0
    since = fake.hits("/advisories")[-1]["query"]["updated"][0]
    assert since == ">=2099-01-12T08:30:00Z"                    # resumed from the watermark


def test_a_failing_source_is_retried_recorded_backed_off_and_keeps_its_data(fake, monkeypatch):
    assert _sync("fortinet_psirt")["status"] == "succeeded"
    fake.route("/fortinet.xml", b"down", status=503)
    out = _sync("fortinet_psirt")
    assert out["status"] == "failed" and "503" in out["error"]
    assert len(fake.hits("/fortinet.xml")) == 1 + ip_http.ATTEMPTS      # in-run retries
    with SessionLocal() as s:
        kept = s.execute(select(func.count()).select_from(IntelAdvisory).where(
            IntelAdvisory.source == "fortinet_psirt")).scalar_one()
        spec = sources.get("fortinet_psirt")
        h = sources.health(s, spec)
        later = dt.datetime.now(UTC) + dt.timedelta(hours=7)
        d_now = sources.decide(s, spec, now=later)
        d_soon = sources.decide(s, spec, now=dt.datetime.now(UTC) + dt.timedelta(minutes=5))
    assert kept == 1                                                       # previous data kept
    assert h["status"] == "failing" and h["last_error"] and "503" in h["last_error"]
    assert h["reliability"]["attempts"] == 2 and h["reliability"]["success_rate"] == 0.5
    assert h["reliability"]["consecutive_failures"] == 1
    assert d_now["due"] is True
    assert d_soon["due"] is False                                          # interval not elapsed


def test_backoff_after_repeated_failures():
    spec = sources.get("redhat")
    now = dt.datetime.now(UTC)
    with SessionLocal() as s:
        for hours in (5, 3):
            s.add(FeedRun(feed="redhat", status="failed", started_at=now - dt.timedelta(hours=hours),
                          finished_at=now - dt.timedelta(hours=hours), error="x"))
        s.commit()
        assert sources.decide(s, spec, now=now)["due"] is True           # 3 h >= 2 h backoff
        s.add(FeedRun(feed="redhat", status="failed", started_at=now - dt.timedelta(hours=1),
                      finished_at=now - dt.timedelta(hours=1), error="x"))
        s.commit()
        decision = sources.decide(s, spec, now=now)
    assert decision["due"] is False and "backing off after 3" in decision["reason"]


def test_the_outbound_guard_refuses_a_metadata_address(fake):
    with SessionLocal() as s:
        sources.set_config(s, "fortinet_psirt", options={"url": "http://169.254.169.254/feed"})
        s.commit()
    out = _sync("fortinet_psirt")
    assert out["status"] == "failed" and "outbound guard" in out["error"]


def test_health_reports_freshness_items_and_status(fake):
    _sync("exploitdb")
    with SessionLocal() as s:
        rows = {h["key"]: h for h in sources.all_health(s)}
        stale = sources.health(s, sources.get("exploitdb"),
                               now=dt.datetime.now(UTC) + dt.timedelta(days=5))
    assert rows["exploitdb"]["status"] == "ok" and rows["exploitdb"]["freshness"] == "fresh"
    assert rows["exploitdb"]["items"] == 2 and rows["exploitdb"]["reliability"]["grade"] == "good"
    assert rows["vulncheck_kev"]["status"] == "not_configured"
    assert rows["ghsa"]["status"] == "never_run" and rows["ghsa"]["freshness"] == "never"
    assert stale["freshness"] == "stale"


def test_exploit_status_contract(fake):
    for key in ("exploitdb", "metasploit", "msrc"):
        _sync(key)
    with SessionLocal() as s:
        status = service.exploit_status(s, ["cve-2099-1001", "CVE-2099-1006", "CVE-2099-9999"])
    first = status["CVE-2099-1001"]
    assert set(first) >= {"kev", "public_exploit", "exploit_refs", "epss", "active_exploitation"}
    assert first["public_exploit"] and first["weaponized"] and not first["active_exploitation"]
    assert {r["source"] for r in first["exploit_refs"]} == {"exploitdb", "metasploit"}
    assert status["CVE-2099-1006"]["active_exploitation"] is True
    assert status["CVE-2099-1006"]["exploitation_sources"] == ["msrc"]
    assert status["CVE-2099-9999"] == {"kev": False, "public_exploit": False, "exploit_refs": [],
                                       "epss": None, "active_exploitation": False,
                                       "weaponized": False, "exploitation_sources": []}


def test_cli_sync_due_runs_due_sources_and_is_a_no_op_while_off(fake, capsys):
    import argparse

    args = argparse.Namespace(intel_sources_cmd="sync", keys=[], due=True, all=False,
                              no_rescore=True)
    assert ip_cli._run(args) == 0
    out = capsys.readouterr().out
    assert "exploitdb       succeeded" in out and "vulncheck_kev   skipped" in out
    second = ip_cli._run(args)
    assert second == 0 and "interval" in capsys.readouterr().out          # nothing due now
    enable(False)
    assert ip_cli._run(args) == 0
    assert "module intel_plus is off" in capsys.readouterr().out
