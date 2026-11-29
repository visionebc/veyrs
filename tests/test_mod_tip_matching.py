"""TIP seams: the events indicator matcher, sightings + RBA + alerts, lookup(), VQL
`lookup indicators`, the index deltas, the lifecycle job and the priority factor."""
from __future__ import annotations

import datetime as dt
import json
import types
import uuid

import pytest
from sqlalchemy import select

from _module_helpers import restore_module_state
from events_support import ingest, reset
from tip_support import enable, fake_owner_module, reset_tip
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.events import rba
from veyrs.features.events.vql import VQLError, run as vql_run
from veyrs.features.tip import jobs, matcher
from veyrs.features.tip import service as svc
from veyrs.features.tip.models import TipIndicator, TipSighting

UTC = dt.timezone.utc


@pytest.fixture(autouse=True)
def _mods(monkeypatch):
    with restore_module_state():
        enable(events=True, tip=True)
        reset()
        reset_tip()
        monkeypatch.setattr(matcher, "CHECK_SECONDS", 0.0)
        yield
        reset()


def add(org, *items, **kw):  # noqa: ANN001, ANN002, ANN003
    with SessionLocal() as s:
        res = svc.upsert_many(s, org, [svc.IndicatorInput(**i) for i in items], **kw)
        s.commit()
        return res


_seq = iter(range(10**9))


def ev(**fields) -> str:  # noqa: ANN003
    fields.setdefault("timestamp", dt.datetime.now(UTC).replace(microsecond=0).isoformat())
    fields.setdefault("message", f"test event {next(_seq)}")   # distinct: no duplicate folding
    return json.dumps(fields)


def _ind(org, type_, value):  # noqa: ANN001
    with SessionLocal() as s:
        set_tenant(s, org)
        return s.execute(select(TipIndicator).where(TipIndicator.organization_id == org,
                                                    TipIndicator.type == type_,
                                                    TipIndicator.value_norm == value)).scalar_one()


def test_matcher_covers_every_indicator_kind_and_writes_the_document(org_a):
    a = org_a[0]
    add(a, dict(type="ip", value="203.0.113.66", confidence=90),
        dict(type="cidr", value="198.51.100.0/24", confidence=60),
        dict(type="domain", value="evil.example", confidence=80),
        dict(type="url", value="http://evil.example/gate.php", confidence=80),
        dict(type="sha256", value="ab" * 32, confidence=95),
        dict(type="md5", value="cd" * 16, confidence=95),
        dict(type="user-agent", value="EvilBot/2.0", confidence=70),
        dict(type="email", value="phish@evil.example", confidence=70))
    res = ingest(a, [
        ev(**{"destination.ip": "203.0.113.66", "host.name": "web01"}),
        ev(**{"source.ip": "198.51.100.7", "destination.ip": "192.0.2.10"}),
        ev(**{"dns.question.name": "a.b.Evil.Example."}),
        ev(**{"url.full": "HTTP://EVIL.EXAMPLE:80/gate.php"}),
        ev(**{"file.hash.sha256": ("AB" * 32), "file.hash.md5": "cd" * 16}),
        ev(**{"user_agent.original": "EvilBot/2.0", "user.name": "PHISH@evil.example"}),
        ev(**{"source.ip": "192.0.2.50", "url.domain": "benign.example"}),
    ], kind="json")
    assert res.stored == 7
    got = {(m.row_index, m.field, m.indicator_type) for m in res.indicator_matches}
    assert {(0, "destination.ip", "ip"), (1, "source.ip", "cidr"), (2, "dns.question.name", "domain"),
            (3, "url.full", "url"), (4, "file.hash.sha256", "sha256"), (4, "file.hash.md5", "md5"),
            (5, "user_agent.original", "user-agent"), (5, "user.name", "email")} == got
    matched = res.rows[0]["doc"]["threat"]["indicator"]["matched"]
    assert matched[0]["value"] == "203.0.113.66" and matched[0]["confidence"] == 90
    assert "threat" not in res.rows[6]["doc"]


def test_inactive_indicators_are_never_threats(org_a):
    a = org_a[0]
    now = dt.datetime.now(UTC)
    add(a, dict(type="ip", value="192.0.2.101", confidence=90, valid_from=now - dt.timedelta(days=10),
                valid_until=now - dt.timedelta(days=1)),
        dict(type="ip", value="192.0.2.102", confidence=90, revoked=True),
        dict(type="ip", value="192.0.2.103", confidence=10),
        dict(type="ip", value="192.0.2.104", confidence=90, valid_from=now + dt.timedelta(days=2)),
        dict(type="ip", value="192.0.2.105", confidence=90))
    ips = [f"192.0.2.10{i}" for i in range(1, 6)]
    res = ingest(a, [ev(**{"source.ip": ip}) for ip in ips], kind="json")
    assert [m.value for m in res.indicator_matches] == ["192.0.2.105"]
    with SessionLocal() as s:
        assert set(svc.lookup(s, a, ips)) == {"192.0.2.105"}
        set_tenant(s, a)
        states = {i.value_norm: svc.state_of(i, svc.now_utc(), 30) for i in s.execute(
            select(TipIndicator).where(TipIndicator.organization_id == a)).scalars()}
    assert states == {"192.0.2.101": "expired", "192.0.2.102": "revoked", "192.0.2.103": "low_confidence",
                      "192.0.2.104": "pending", "192.0.2.105": "active"}


def test_sightings_risk_observations_and_alerts(org_a, monkeypatch):
    a = org_a[0]
    alerts = []

    def raise_alert(session, org_id, **kw):  # noqa: ANN001, ANN003
        alerts.append((org_id, kw))
        return f"alert-{len(alerts)}"

    add(a, dict(type="ip", value="203.0.113.66", confidence=90, technique_ids=["T1071"]),
        dict(type="domain", value="meh.example", confidence=50))
    with fake_owner_module(monkeypatch, "detection", "detection", raise_alert=raise_alert):
        from tip_support import enable as en

        en(detection=True)
        ingest(a, [ev(**{"destination.ip": "203.0.113.66", "host.name": "WEB01"}),
                   ev(**{"destination.ip": "203.0.113.66", "host.name": "web01"}),
                   ev(**{"url.domain": "meh.example", "source.ip": "192.0.2.5"})], kind="json")
        ingest(a, [ev(**{"destination.ip": "203.0.113.66", "host.name": "web01"})], kind="json")
    with SessionLocal() as s:
        set_tenant(s, a)
        rows = {(x.where_kind, x.where_value, x.field): x for x in s.execute(
            select(TipSighting).where(TipSighting.organization_id == a)).scalars()}
        web = rows[("host", "web01", "destination.ip")]
        assert web.count == 3 and web.origin == "auto" and len(web.event_refs) == 3
        assert web.alert_id == "alert-2"                    # one alert call per batch, deduplicated by key
        assert ("ip", "192.0.2.5", "url.domain") in rows
        assert _ind(a, "ip", "203.0.113.66").sighting_count == 3
        obs = rba.observations(s, a, source_kind="tip")
    kinds = {(o.entity_type, o.entity_value) for o in obs}
    assert {("indicator", "203.0.113.66"), ("host", "web01"), ("indicator", "meh.example"),
            ("ip", "192.0.2.5")} <= kinds
    assert all(o.technique_ids == ["T1071"] for o in obs if o.entity_value == "203.0.113.66")
    assert len(alerts) == 2 and all(k["dedupe_key"].startswith("tip:") for _, k in alerts)
    assert alerts[0][1]["severity"] == "high" and alerts[0][1]["source_kind"] == "tip"
    assert {e["type"] for e in alerts[0][1]["entities"]} == {"indicator", "host"}
    assert not any("meh.example" in k["title"] for _, k in alerts)    # 50 < alert_min_confidence


def test_lookup_contract_cidr_parents_isolation_and_off(org_a, org_b):
    a, b = org_a[0], org_b[0]
    add(a, dict(type="cidr", value="198.51.100.0/24", confidence=70),
        dict(type="domain", value="evil.example", confidence=70),
        dict(type="cve", value="cve-2024-3400", confidence=70),
        dict(type="md5", value="ef" * 16, confidence=70))
    add(b, dict(type="ip", value="198.51.100.9", confidence=70))
    with SessionLocal() as s:
        r = svc.lookup(s, a, ["198.51.100.9", "www.EVIL.example", "CVE-2024-3400", "EF" * 16, "192.0.2.1", ""])
        assert set(r) == {"198.51.100.9", "www.EVIL.example", "CVE-2024-3400", "EF" * 16}
        assert r["198.51.100.9"][0]["matched"] == "cidr" and r["198.51.100.9"][0]["type"] == "cidr"
        assert r["www.EVIL.example"][0]["matched"] == "parent-domain"
        rb = svc.lookup(s, b, ["198.51.100.9", "evil.example"])
        assert list(rb) == ["198.51.100.9"] and rb["198.51.100.9"][0]["type"] == "ip"
    enable(tip=False)
    with SessionLocal() as s:
        assert svc.lookup(s, a, ["198.51.100.9"]) == {}


def test_vql_lookup_indicators_sql_path_isolation_and_off(org_a, org_b):
    a, b = org_a[0], org_b[0]
    add(a, dict(type="ip", value="203.0.113.66", confidence=90, labels=["c2", "apt"]),
        dict(type="domain", value="evil.example", confidence=80))
    add(b, dict(type="ip", value="192.0.2.77", confidence=90))
    ingest(a, [ev(**{"destination.ip": "203.0.113.66"}), ev(**{"destination.ip": "192.0.2.77"}),
               ev(**{"url.domain": "EVIL.example", "destination.ip": "192.0.2.78"})], kind="json")
    with SessionLocal() as s:
        r = vql_run(s, a, "* | lookup indicators on destination.ip | stats count() as n by indicator.type, "
                          "indicator.labels")
        assert sorted(r.rows, key=str) == sorted([["ip", "c2,apt", 1], [None, None, 2]], key=str)
        r2 = vql_run(s, a, "* | lookup indicators on url.domain | where isnotnull(indicator.id) "
                           "| stats count() as n by indicator.confidence")
        assert r2.rows == [[80, 1]]
    enable(tip=False)
    with SessionLocal() as s, pytest.raises(VQLError) as e:
        vql_run(s, a, "* | lookup indicators on destination.ip")
    assert e.value.kind == "vql_lookup" and "not available" in e.value.message


def test_index_applies_deltas_and_rebuilds_after_delete(org_a):
    a = org_a[0]
    add(a, dict(type="ip", value="192.0.2.1", confidence=90))
    ctx = types.SimpleNamespace(organization_id=a, session=None)
    rows = [{"src_ip": "192.0.2.1", "doc": {}}, {"src_ip": "192.0.2.2", "doc": {}}]
    with SessionLocal() as s:
        ctx.session = s
        assert [m.value for m in matcher.match_rows(ctx, rows)] == ["192.0.2.1"]
    add(a, dict(type="ip", value="192.0.2.2", confidence=90))
    with SessionLocal() as s:
        ctx.session = s
        assert sorted(m.value for m in matcher.match_rows(ctx, rows)) == ["192.0.2.1", "192.0.2.2"]
        ind = _ind(a, "ip", "192.0.2.1")
        gen_before = matcher.index_for(s, a).generation
    with SessionLocal() as s:
        svc.revoke(s, a, svc.get_indicator(s, a, ind.id))
        s.commit()
    with SessionLocal() as s:
        ctx.session = s
        assert [m.value for m in matcher.match_rows(ctx, rows)] == ["192.0.2.2"]
        svc.delete_indicator(s, a, svc.get_indicator(s, a, _ind(a, "ip", "192.0.2.2").id))
        s.commit()
    with SessionLocal() as s:
        ctx.session = s
        assert matcher.match_rows(ctx, rows) == []
        assert matcher.index_for(s, a).generation == gen_before + 1


def test_lifecycle_expires_and_decays_by_type(org_a):
    a = org_a[0]
    now = dt.datetime.now(UTC)
    old = now - dt.timedelta(days=60)
    add(a, dict(type="ip", value="192.0.2.31", confidence=80, valid_from=old, first_seen=old, last_seen=old,
                valid_until=now + dt.timedelta(days=30)),
        dict(type="sha256", value="12" * 32, confidence=80, valid_from=old, first_seen=old, last_seen=old),
        dict(type="domain", value="gone.example", confidence=80, valid_from=old,
             valid_until=now - dt.timedelta(hours=1)))
    out = jobs.lifecycle()
    assert "expired" in out
    ip = _ind(a, "ip", "192.0.2.31")
    assert ip.base_confidence == 80 and ip.confidence == 20      # two 30-day half-lives
    assert _ind(a, "sha256", "12" * 32).confidence == 80         # hashes do not decay
    gone = _ind(a, "domain", "gone.example")
    assert gone.expired_at is not None
    with SessionLocal() as s:
        assert svc.lookup(s, a, ["192.0.2.31", "gone.example", "12" * 32]).keys() == {"12" * 32}
    # A feed re-asserting the address revives its confidence.
    add(a, dict(type="ip", value="192.0.2.31", confidence=80))
    assert _ind(a, "ip", "192.0.2.31").confidence == 80


def test_priority_factor_active_exploitation(org_a):
    from veyrs.models import Cve, Vulnerability
    from veyrs.services import priority_factors

    a = org_a[0]
    now = dt.datetime.now(UTC)
    with SessionLocal() as s:
        for cid in ("CVE-2024-3400", "CVE-2023-0001", "CVE-2022-0002"):
            if s.get(Cve, cid) is None:
                s.add(Cve(id=cid))
        s.flush()
        set_tenant(s, a)
        v1 = Vulnerability(organization_id=a, cve_id="CVE-2024-3400", title="PAN-OS")
        v2 = Vulnerability(organization_id=a, cve_id="CVE-2023-0001", title="old")
        v3 = Vulnerability(organization_id=a, cve_id="CVE-2022-0002", title="indicator")
        s.add_all([v1, v2, v3])
        s.commit()
        vids = (v1.id, v2.id, v3.id)
        camp, _ = svc.upsert_object(s, a, {"type": "campaign", "name": "Active one", "last_seen": now})
        stale, _ = svc.upsert_object(s, a, {"type": "campaign", "name": "Stale one",
                                            "last_seen": now - dt.timedelta(days=400)})
        vuln, _ = svc.upsert_object(s, a, {"type": "vulnerability", "name": "CVE-2024-3400"})
        vuln2, _ = svc.upsert_object(s, a, {"type": "vulnerability", "name": "CVE-2023-0001"})
        svc.add_relationship(s, a, source_ref=camp.stix_id, relationship_type="targets", target_ref=vuln.stix_id)
        svc.add_relationship(s, a, source_ref=stale.stix_id, relationship_type="targets", target_ref=vuln2.stix_id)
        s.commit()
    add(a, dict(type="cve", value="CVE-2022-0002", confidence=70))
    findings = [types.SimpleNamespace(id=uuid.uuid4(), vulnerability_id=v) for v in vids]
    with SessionLocal() as s:
        out = priority_factors.contributions(s, a, findings)
    hit = {f.id: out.get(f.id, {}).get("active_exploitation_tip") for f in findings}
    c1, c2, c3 = (hit[f.id] for f in findings)
    assert c1 is not None and c1.evidence["campaigns"][0]["name"] == "Active one" and c1.points == 15.0
    assert c2 is None                                           # only a stale campaign targets it
    assert c3 is not None and c3.evidence["indicators"]
    enable(tip=False)
    with SessionLocal() as s:
        assert not any("active_exploitation_tip" in v for v in priority_factors.contributions(s, a, findings).values())
