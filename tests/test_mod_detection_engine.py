"""Detection engine end to end on real events in the test database: every rule
type, the scheduler's watermarks, continuation of aggregating hits, sample and
historical tests."""
from __future__ import annotations

import datetime as dt

import pytest

from _module_helpers import restore_module_state
from detection_support import alerts, enable, hits, ingest, make_rule, minute, no_starter, reset, run, win
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.detection import rules, starter
from veyrs.features.detection.models import DetectionRule

UTC = dt.timezone.utc
FAILED = "event.dataset=windows.security winlog.event_id=4625"


@pytest.fixture(autouse=True)
def _on():
    with restore_module_state():  # do not leak the switches into later files
        enable(True)
        reset()
        yield
        reset()


def _t0() -> dt.datetime:
    return minute(dt.datetime.now(UTC) - dt.timedelta(hours=2))


def test_threshold_rule_watermark_and_continuation(org_a):
    org = org_a[0]
    no_starter(org)
    t = _t0()
    rid = make_rule(org, {"name": "Brute force", "rule_type": "vql", "severity": "medium",
                          "definition": {"query": FAILED, "group_by": ["user.name"],
                                         "threshold": {"func": "count", "op": ">=", "value": 10}},
                          "entity_mapping": [{"type": "user", "field": "user.name"}],
                          "lookback_seconds": 300, "interval_seconds": 60,
                          "technique_ids": ["T1110.001"]}, deploy_at=t)
    ingest(org, [win(4625, t + dt.timedelta(seconds=30 + 10 * i)) for i in range(12)]
           + [win(4625, t + dt.timedelta(seconds=40 + i), user="bob") for i in range(3)],
           received_at=t + dt.timedelta(minutes=3))
    first = run(org, rid, t + dt.timedelta(minutes=5))
    assert first["status"] == "ok", first
    assert first["hits"] == 1 and first["alerts"] == 1 and first["rows"] >= 12
    [alert] = alerts(org)
    assert alert.severity == "medium" and alert.technique_ids == ["T1110.001"]
    assert {"type": "user", "value": "alice", "field": "user.name"} in alert.entities
    assert alert.event_count == 12 and len(alert.evidence["events"]) == 12
    # risk-based alerting: the hit attributed risk to the user
    from veyrs.features.events import rba
    with SessionLocal() as s:
        obs = rba.observations(s, org, entity_type="user", entity_value="alice")
    assert len(obs) == 1 and obs[0].source_id.startswith("detection:")

    # nothing new ingested since the watermark: no hit, no double count
    again = run(org, rid, t + dt.timedelta(minutes=6))
    assert again["hits"] == 0 and len(hits(org, rid)) == 1

    # three more failures inside the window: the same hit continues, one alert
    ingest(org, [win(4625, t + dt.timedelta(minutes=5, seconds=10 + i)) for i in range(3)],
           received_at=t + dt.timedelta(minutes=5, seconds=30))
    third = run(org, rid, t + dt.timedelta(minutes=7))
    assert third["hits"] == 1 and third["alerts"] == 0
    stored = hits(org, rid)
    assert len(stored) == 1 and stored[0].updates == 1 and stored[0].event_count == 12  # 9 still in the window + 3
    [alert] = alerts(org)
    assert alert.occurrence_count == 1 and alert.event_count == 12


def test_event_rule_reads_each_event_exactly_once(org_a):
    org = org_a[0]
    no_starter(org)
    t = _t0()
    rid = make_rule(org, {"name": "Special logon", "rule_type": "vql", "severity": "low",
                          "definition": {"query": "event.dataset=windows.security winlog.event_id=4672"},
                          "entity_mapping": [{"type": "user", "field": "user.name"}],
                          "interval_seconds": 60, "lookback_seconds": 60}, deploy_at=t)
    ingest(org, [win(4672, t + dt.timedelta(seconds=10 + i), SubjectUserName="carol") for i in range(3)],
           received_at=t + dt.timedelta(seconds=20))
    one = run(org, rid, t + dt.timedelta(minutes=2))
    assert one["hits"] == 1, one
    assert hits(org, rid)[0].event_count == 3
    assert run(org, rid, t + dt.timedelta(minutes=3))["hits"] == 0
    # a late event (old timestamp, ingested now) is still seen, once
    ingest(org, [win(4672, t - dt.timedelta(minutes=30), SubjectUserName="carol")],
           received_at=t + dt.timedelta(minutes=2, seconds=30))
    late = run(org, rid, t + dt.timedelta(minutes=4))
    assert late["hits"] == 1
    assert [h.event_count for h in hits(org, rid)] == [3, 1]
    assert run(org, rid, t + dt.timedelta(minutes=5))["hits"] == 0
    # both runs fall in one dedupe window: one alert, two occurrences
    [alert] = alerts(org)
    assert alert.occurrence_count == 2 and alert.event_count == 4


def test_failed_run_keeps_the_watermark(org_a, monkeypatch):
    from veyrs.features.detection import engine

    org = org_a[0]
    no_starter(org)
    t = _t0()
    rid = make_rule(org, {"name": "Flaky", "rule_type": "vql",
                          "definition": {"query": FAILED}, "interval_seconds": 60}, deploy_at=t)

    def boom(*a, **k):  # noqa: ANN002, ANN003
        raise engine.EngineError("the query ran longer than allowed", kind="vql_timeout")

    monkeypatch.setattr(engine, "evaluate", boom)
    for i in range(3):
        out = run(org, rid, t + dt.timedelta(minutes=2 + i))
        assert out["status"] == "timeout"
    with SessionLocal() as s:
        set_tenant(s, org)
        rule = s.get(DetectionRule, rid)
        assert rule.watermark == t                      # nothing skipped
        assert rule.enabled is False and rule.auto_disabled_at is not None
        assert "3 consecutive timeouts" in rule.auto_disabled_reason
    health = alerts(org, source_kind="detection")
    assert len(health) == 1 and "disabled" in health[0].title


def test_sigma_rule_end_to_end(org_a):
    org = org_a[0]
    no_starter(org)
    t = _t0()
    rid = make_rule(org, {"rule_type": "sigma", "definition": {"yaml": starter.ADMIN_GROUP_SIGMA},
                          "entity_mapping": [{"type": "user", "field": "user.target.name"},
                                             {"type": "host", "field": "host.name"}],
                          "interval_seconds": 60}, deploy_at=t)
    ingest(org, [
        win(4728, t + dt.timedelta(seconds=5), user="Domain Admins", MemberName="CN=mallory,OU=Staff,DC=example,DC=org",
            SubjectUserName="helpdesk"),
        win(4728, t + dt.timedelta(seconds=6), user="Print Users", MemberName="CN=bob,DC=example,DC=org"),
        win(4732, t + dt.timedelta(seconds=7), user="Administrators", MemberName="CN=trent,DC=example,DC=org",
            host="srv02"),
    ], received_at=t + dt.timedelta(seconds=10))
    out = run(org, rid, t + dt.timedelta(minutes=2))
    assert out["status"] == "ok", out
    found = hits(org, rid)
    assert {h.group_values.get("host.name") for h in found} == {"ws01", "srv02"}
    with SessionLocal() as s:
        set_tenant(s, org)
        rule = rules.serialize(s.get(DetectionRule, rid), full=True)
    assert rule["severity"] == "high" and rule["technique_ids"] == ["T1098"]
    assert len(alerts(org)) == 2


def test_sigma_regex_is_rechecked_in_python(org_a):
    org = org_a[0]
    no_starter(org)
    t = _t0()
    yaml = r"""
title: Privilege discovery with whoami
logsource: {product: windows, category: process_creation}
detection:
  image:
    Image|endswith: '\cmd.exe'
  priv:
    CommandLine|re|i: 'whoami\s+/priv'
  condition: image and priv
level: medium
tags: [attack.discovery, attack.t1033]
"""
    rid = make_rule(org, {"rule_type": "sigma", "definition": {"yaml": yaml},
                          "entity_mapping": [{"type": "host", "field": "host.name"}],
                          "interval_seconds": 60}, deploy_at=t)
    ingest(org, [
        win(4688, t + dt.timedelta(seconds=1), NewProcessName=r"C:\Windows\System32\cmd.exe",
            CommandLine="cmd.exe /c WHOAMI   /PRIV", SubjectUserName="dave", host="ws07"),
        win(4688, t + dt.timedelta(seconds=2), NewProcessName=r"C:\Windows\System32\cmd.exe",
            CommandLine="cmd.exe /c dir", SubjectUserName="dave", host="ws08"),
        win(4688, t + dt.timedelta(seconds=3), NewProcessName=r"C:\Windows\notepad.exe",
            CommandLine="whoami /priv", SubjectUserName="dave", host="ws09"),
    ], received_at=t + dt.timedelta(seconds=5))
    out = run(org, rid, t + dt.timedelta(minutes=2))
    assert out["status"] == "ok", out
    assert [h.group_values["host.name"] for h in hits(org, rid)] == ["ws07"]


def test_statistical_rule_flags_the_outlier_only(org_a):
    org = org_a[0]
    no_starter(org)
    now_real = dt.datetime.now(UTC)
    h_end = dt.datetime.fromtimestamp(int(now_real.timestamp()) // 3600 * 3600 - 3600, UTC)
    h_start = h_end - dt.timedelta(hours=1)
    rid = make_rule(org, {"name": "Failed logon spike per host", "rule_type": "statistical",
                          "definition": {"query": FAILED, "entity_field": "host.name", "metric": "count",
                                         "bucket_seconds": 3600, "baseline_buckets": 30,
                                         "min_history_buckets": 12, "k": 3.0, "min_value": 20},
                          "entity_mapping": [{"type": "host", "field": "host.name"}],
                          "interval_seconds": 900}, deploy_at=h_start)
    records = []
    for k in range(1, 31):
        hour = h_start - dt.timedelta(hours=k)
        for host in ("web01", "web02"):
            for j in range(3 + (k % 3)):
                records.append(win(4625, hour + dt.timedelta(minutes=5 + j), host=host))
    for j in range(40):
        records.append(win(4625, h_start + dt.timedelta(minutes=1, seconds=j * 20), host="web01"))
    for j in range(6):
        records.append(win(4625, h_start + dt.timedelta(minutes=2, seconds=j), host="web02"))
    ingest(org, records, received_at=h_end)
    out = run(org, rid, h_end + dt.timedelta(minutes=2))
    assert out["status"] == "ok", out
    [hit] = hits(org, rid)
    assert hit.group_values == {"host.name": "web01"} and hit.value == 40
    assert hit.context["median"] == 4.0 and hit.context["z"] > 3
    # the bucket was evaluated: the watermark moved to its end, no second hit
    assert run(org, rid, h_end + dt.timedelta(minutes=20))["hits"] == 0


def test_sequence_rule_needs_the_order(org_a):
    org = org_a[0]
    no_starter(org)
    t = _t0()
    spec = next(s for s in starter.STARTER if s["key"] == "starter.win-success-after-failures")
    rid = make_rule(org, {k: v for k, v in spec.items() if k != "key"}, deploy_at=t)
    recs = [win(4625, t + dt.timedelta(seconds=5 + i), user="erin") for i in range(5)]
    recs.append(win(4624, t + dt.timedelta(seconds=30), user="erin"))
    recs.append(win(4624, t + dt.timedelta(seconds=31), user="frank"))           # success only
    recs += [win(4625, t + dt.timedelta(seconds=40 + i), user="gina") for i in range(2)]
    recs.append(win(4624, t + dt.timedelta(seconds=50), user="gina"))            # too few failures
    recs.append(win(4624, t + dt.timedelta(seconds=1), user="hank"))             # success BEFORE
    recs += [win(4625, t + dt.timedelta(seconds=2 + i), user="hank") for i in range(6)]
    ingest(org, recs, received_at=t + dt.timedelta(minutes=1))
    out = run(org, rid, t + dt.timedelta(minutes=3))
    assert out["status"] == "ok", out
    [hit] = hits(org, rid)
    assert hit.group_values == {"user.name": "erin"} and hit.event_count == 6
    assert len(hit.events) == 6


def test_correlation_rule_counts_distinct_rules_per_entity(org_a):
    org = org_a[0]
    no_starter(org)
    t = _t0()
    common = {"rule_type": "vql", "entity_mapping": [{"type": "user", "field": "user.name"}],
              "interval_seconds": 60}
    r1 = make_rule(org, {**common, "name": "special logon",
                         "definition": {"query": "event.dataset=windows.security winlog.event_id=4672"}},
                   deploy_at=t)
    r2 = make_rule(org, {**common, "name": "user created", "rba_only": True,
                         "definition": {"query": "event.dataset=windows.security winlog.event_id=4720"}},
                   deploy_at=t)
    corr = make_rule(org, {"name": "two detections on a user", "rule_type": "correlation",
                           "definition": {"min_distinct_rules": 2, "window_seconds": 3600,
                                          "entity_types": ["user"]}, "interval_seconds": 60},
                     deploy_at=t)
    ingest(org, [win(4672, t + dt.timedelta(seconds=5), SubjectUserName="ivan"),
                 win(4720, t + dt.timedelta(seconds=6), user="newbie", SubjectUserName="ivan"),
                 win(4672, t + dt.timedelta(seconds=7), SubjectUserName="judy")],
           received_at=t + dt.timedelta(seconds=10))
    assert run(org, r1, t + dt.timedelta(minutes=2))["hits"] == 2
    assert run(org, r2, t + dt.timedelta(minutes=2))["hits"] == 1
    # hits of this very tick are read by the next one (half-open windows)
    assert run(org, corr, t + dt.timedelta(minutes=2))["hits"] == 0
    out = run(org, corr, t + dt.timedelta(minutes=3))
    assert out["status"] == "ok", out
    [hit] = hits(org, corr)
    assert hit.entities[0]["value"].lower() == "ivan" and hit.value == 2
    # rba_only rule: risk, no alert of its own
    assert {a.source_id for a in alerts(org, source_kind="rule")} == {str(r1), str(corr)}
    # ivan collected risk from three rules: the risk notable fired too
    assert [a.source_id for a in alerts(org, source_kind="rba")] == ["user:ivan"]
    assert run(org, corr, t + dt.timedelta(minutes=4))["hits"] == 0


def test_context_condition_joins_findings(org_a):
    from veyrs.models.assets import Asset
    from veyrs.models.vulnerability import Finding, Vulnerability

    org = org_a[0]
    no_starter(org)
    t = _t0()
    with SessionLocal() as s:
        set_tenant(s, org)
        asset = Asset(organization_id=org, name="web-kev", hostname="web-kev",
                      ip_addresses=["203.0.113.50"], asset_type="server")
        s.add(asset)
        s.flush()
        vuln = Vulnerability(organization_id=org, internal_ref="VULN-KEV-1", title="RCE", severity="critical",
                             kev=True)
        s.add(vuln)
        s.flush()
        s.add(Finding(organization_id=org, vulnerability_id=vuln.id, asset_id=asset.id, dedupe_key="k1",
                      title="CVE-2024-0001 RCE", severity="critical", kev=True, state="new"))
        s.commit()
    spec = next(x for x in starter.STARTER if x["key"] == "starter.suricata-high-on-kev-asset")
    rid = make_rule(org, {k: v for k, v in spec.items() if k != "key"}, deploy_at=t)

    def eve(dst: str, sev: int, n: int) -> dict:
        return {"event_type": "alert", "timestamp": (t + dt.timedelta(seconds=n)).isoformat(),
                "src_ip": "198.51.100.9", "dest_ip": dst, "src_port": 40000 + n, "dest_port": 443,
                "proto": "TCP", "alert": {"signature": "ET EXPLOIT test", "signature_id": 2000000 + n,
                                          "severity": sev, "action": "allowed"}}

    ingest(org, [eve("203.0.113.50", 1, 1), eve("203.0.113.51", 1, 2), eve("203.0.113.50", 3, 3)],
           kind="suricata", received_at=t + dt.timedelta(seconds=10))
    out = run(org, rid, t + dt.timedelta(minutes=2))
    assert out["status"] == "ok", out
    [hit] = hits(org, rid)
    assert hit.group_values["destination.ip"] == "203.0.113.50"
    assert hit.context["assets"][0]["kev_findings"] == 1
    [alert] = alerts(org, source_kind="rule")
    assert alert.severity == "critical" and "KEV" in alert.title


def test_tests_against_samples_and_history(org_a):
    org = org_a[0]
    no_starter(org)
    t = _t0()
    data = {"name": "Brute force", "rule_type": "vql",
            "definition": {"query": FAILED, "group_by": ["user.name"],
                           "threshold": {"func": "count", "op": ">=", "value": 5}},
            "entity_mapping": [{"type": "user", "field": "user.name"}], "lookback_seconds": 300}
    rid = make_rule(org, data)
    samples = [win(4625, t + dt.timedelta(seconds=i), user="kim") for i in range(6)]
    samples += [win(4625, t + dt.timedelta(seconds=i), user="lee") for i in range(2)]
    with SessionLocal() as s:
        set_tenant(s, org)
        rule = s.get(DetectionRule, rid)
        snap = rules.snapshot_of(rule)
        rec = rules.run_test(s, org, snap, mode="samples", samples=samples, kind="windows", rule=rule,
                             version=1)
        s.commit()
        assert rec.ok, rec.error
        assert rec.hit_count == 1 and rec.sample_count == 8
        hit = rec.result["hits"][0]
        assert hit["group_values"] == {"user.name": "kim"} and hit["value"] == 6
        assert hit["context"]["sample_events"][0]["dataset"] == "windows.security"
        assert rule.tested_version == 1
    # nothing of the samples reached the event store
    assert run_count(org) == 0
    # historical: the same events ingested for real, then a dry run over the range
    ingest(org, samples, received_at=t + dt.timedelta(minutes=1))
    with SessionLocal() as s:
        set_tenant(s, org)
        rec = rules.run_test(s, org, snap, mode="historical", earliest=t - dt.timedelta(hours=1),
                             latest=t + dt.timedelta(hours=1))
        s.commit()
        assert rec.ok and rec.hit_count == 1 and rec.rows_scanned == 8
    assert len(alerts(org)) == 0                      # a test never alerts


def run_count(org) -> int:  # noqa: ANN001
    from sqlalchemy import text

    with SessionLocal() as s:
        set_tenant(s, org)
        return s.execute(text("SELECT count(*) FROM security_events")).scalar_one()
