"""Sentinel fast path: events -> incidents -> correlation -> score -> evidence -> proposal.

Ported intent of SATOM tests/test_sentinel_scenarios.py: one evaded request
outranks a wall of blocked noise, context outweighs signatures, unknown is
never zero, each factor counts once, the AI cannot break the pipeline.
"""
from __future__ import annotations

import datetime as dt
import time
import uuid

import pytest

from _module_helpers import restore_module_state
from sqlalchemy import select

from sentinel_support import (
    enable, ingest_waf, make_device, metrics_transport, reset, settings, waf_line,
)
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.events.models import MaintenanceWindow, TrustedNetwork
from veyrs.features.sentinel import baseline, correlate, metrics, pipeline, scoring, service
from veyrs.features.sentinel.models import (
    SentinelAction, SentinelEvidence, SentinelIncident, SentinelMetricQuery,
)
from veyrs.models.assets import Asset

UTC = dt.timezone.utc


@pytest.fixture(autouse=True)
def _on():
    with restore_module_state():
        enable(True)
        reset()
        yield
        reset()


def _incidents(org):  # noqa: ANN001, ANN202
    with SessionLocal() as s:
        set_tenant(s, org)
        return list(s.execute(select(SentinelIncident).where(
            SentinelIncident.organization_id == org).order_by(SentinelIncident.first_seen)).scalars())


def _factors(inc) -> set:  # noqa: ANN001
    return {f["factor"] for f in inc.score_factors}


def test_events_become_one_incident_keyed_and_absorbed(org_a):
    org = org_a[0]
    now = time.time()
    ingest_waf(org, [waf_line(ts=now - 90, action="Alert"), waf_line(ts=now - 60, action="Alert"),
                     waf_line(ts=now - 30, action="Deny", status=403)])
    ingest_waf(org, [waf_line(ts=now - 20, sub_type="Cross Site Scripting")])
    r = pipeline.sweep_tenant(org)
    assert r["ok"] and r["ingest"]["read"] == 4
    incs = _incidents(org)
    assert sorted(i.attack_family for i in incs) == ["sqli", "xss"]
    sqli = next(i for i in incs if i.attack_family == "sqli")
    assert sqli.event_count == 3 and sqli.blocked_count == 1 and sqli.passed_count == 2
    assert sqli.equipment == "fw-lab" and sqli.src_ip == "203.0.113.9"
    assert sqli.policy == "pol-web" and sqli.src_country == "United States"
    assert sqli.first_seen < sqli.last_seen and sqli.severity == "critical"  # threat_level wins
    assert sqli.severity_history and sqli.severity_history[-1]["score"] == sqli.score
    # a second sweep reads nothing new (cursor) and absorbs, never duplicates
    r2 = pipeline.sweep_tenant(org)
    assert r2["ingest"]["read"] == 0 and len(_incidents(org)) == 2


def test_evasion_outranks_blocked_noise_and_unknown_layers_are_not_zero(org_a):
    org = org_a[0]
    now = time.time()
    ingest_waf(org, [waf_line(src="203.0.113.50", ts=now - 40 - i, action="Deny", status=403)
                     for i in range(20)])
    ingest_waf(org, [waf_line(src="203.0.113.51", ts=now - 30, action="Alert", status=200)])
    pipeline.sweep_tenant(org)
    incs = {i.src_ip: i for i in _incidents(org)}
    blocked, evaded = incs["203.0.113.50"], incs["203.0.113.51"]
    assert "waf_blocked" in _factors(blocked) and "http_evasion" not in _factors(blocked)
    assert "http_evasion" in _factors(evaded) and "waf_blocked" not in _factors(evaded)
    assert evaded.score > blocked.score
    # no metrics configured: every metric layer is unknown (None), never False / 0
    assert set(evaded.layers_unknown) >= {"box", "vm", "host", "backend"}
    assert evaded.impact["vm"] is None and evaded.impact["host"] is None
    assert "baseline_immature" in _factors(evaded)
    with SessionLocal() as s:
        set_tenant(s, org)
        ev = list(s.execute(select(SentinelEvidence).where(
            SentinelEvidence.incident_id == evaded.id)).scalars())
    layers = {e.layer for e in ev}
    assert {"waf", "http", "vm", "host"} <= layers
    unknown = [e for e in ev if e.layer == "vm"]
    assert unknown and unknown[0].confidence == "unknown" and unknown[0].observed is None
    waf = next(e for e in ev if e.layer == "waf")
    assert waf.source == "events:waf" and waf.ts is not None and waf.correlation
    assert waf.detail["events"] and "id" in waf.detail["events"][0]


def test_each_factor_counts_once():
    class R:  # minimal reading
        def __init__(self, layer):  # noqa: ANN001
            self.layer, self.usable, self.anomalous, self.deviation = layer, True, True, 9.0
            self.label, self.unit, self.peak, self.median, self.ratio, self.lag_s = layer, "", 9, 1, 9, 5

    ctx = correlate.WindowContext(equipment="e", src_ip="203.0.113.1", attack_family="sqli",
                                  t0=dt.datetime.now(UTC), start=dt.datetime.now(UTC),
                                  end=dt.datetime.now(UTC))
    ctx.readings = [R("vm"), R("vm"), R("vm"), R("host")]
    out = scoring.score_context(ctx)
    names = [f["factor"] for f in out["factors"]]
    assert len(names) == len(set(names))
    assert names.count("vm_anomaly") == 1 and "causal_chain" in names


def test_trusted_source_and_maintenance_reduce_with_evidence(org_a):
    org = org_a[0]
    with SessionLocal() as s:
        set_tenant(s, org)
        s.add(TrustedNetwork(organization_id=org, cidr="203.0.113.77/32", reason="pentest"))
        s.add(MaintenanceWindow(organization_id=org, name="patch night", kind="one_off",
                                starts_at=dt.datetime.now(UTC) - dt.timedelta(hours=1),
                                ends_at=dt.datetime.now(UTC) + dt.timedelta(hours=1),
                                hostnames=["fw-lab"]))
        s.commit()
    ingest_waf(org, [waf_line(src="203.0.113.77", action="Alert")])
    ingest_waf(org, [waf_line(src="203.0.113.78", action="Alert")])
    pipeline.sweep_tenant(org)
    incs = {i.src_ip: i for i in _incidents(org)}
    trusted = incs["203.0.113.77"]
    assert trusted.src_trusted and "trusted_source" in _factors(trusted)
    assert "maintenance_window" in _factors(incs["203.0.113.78"])
    assert trusted.score < incs["203.0.113.78"].score
    assert trusted.recommendation == "investigate"           # never answered with a block


def test_metrics_layers_baseline_and_causal_chain(org_a):
    org = org_a[0]
    now = dt.datetime.now(UTC)
    with SessionLocal() as s:
        set_tenant(s, org)
        asset = Asset(organization_id=org, name="web-backend", ip_addresses=["198.51.100.20"])
        s.add(asset)
        s.flush()
        qvm = SentinelMetricQuery(organization_id=org, asset_id=asset.id, kind="vm",
                                  label="VM CPU", unit="%", query='cpu{vm="web"}')
        qhv = SentinelMetricQuery(organization_id=org, asset_id=asset.id, kind="proxmox",
                                  label="node CPU", unit="%", query='cpu{node="pve1"}')
        s.add_all([qvm, qhv])
        s.flush()
        for q in (qvm, qhv):     # mature, flat-ish baseline at 20%
            baseline.recompute(s, org, f"q:{q.id}",
                               [(now - dt.timedelta(weeks=w), 20.0 + (w % 3)) for w in range(1, 20)],
                               min_samples=12)
        s.commit()
        aid, kvm, khv = asset.id, qvm.query, qhv.query
    t0 = time.time() - 120
    metrics.set_transport(metrics_transport({
        kvm: [(t0 - 30, 21), (t0 + 10, 95), (t0 + 40, 96)],
        khv: [(t0 - 30, 22), (t0 + 20, 90), (t0 + 50, 91)]}))
    settings(org, metrics_url="https://198.51.100.7:8428")
    ingest_waf(org, [waf_line(ts=t0, action="Alert")])
    pipeline.sweep_tenant(org)
    inc = _incidents(org)[0]
    assert {"vm_anomaly", "host_anomaly", "causal_chain"} <= _factors(inc)
    assert inc.impact["vm"] is True and inc.impact["host"] is True
    assert "vm" not in inc.layers_unknown and "box" in inc.layers_unknown
    assert any(a["id"] == str(aid) and a["role"] == "target" for a in inc.related_assets)
    with SessionLocal() as s:
        set_tenant(s, org)
        vm_ev = s.execute(select(SentinelEvidence).where(
            SentinelEvidence.incident_id == inc.id, SentinelEvidence.layer == "vm")).scalars().first()
    assert vm_ev.observed == 96 and vm_ev.baseline is not None and vm_ev.deviation > 6
    assert vm_ev.asset_id == aid and vm_ev.source == "metrics:vm"


def test_cve_context_from_findings_and_priority_factor(org_a):
    from veyrs.models.intelligence import Cve
    from veyrs.models.vulnerability import Finding, Vulnerability

    org = org_a[0]
    cve_id = f"CVE-2026-{uuid.uuid4().int % 90000 + 10000}"
    with SessionLocal() as s:
        if s.get(Cve, cve_id) is None:
            s.add(Cve(id=cve_id, kev=True, exploit_known=True, cvss3_base_score=9.8))
        set_tenant(s, org)
        asset = Asset(organization_id=org, name="shop", ip_addresses=["198.51.100.20"])
        s.add(asset)
        s.flush()
        vuln = Vulnerability(organization_id=org, cve_id=cve_id, title="RCE")
        s.add(vuln)
        s.flush()
        f = Finding(organization_id=org, vulnerability_id=vuln.id, asset_id=asset.id,
                    dedupe_key=uuid.uuid4().hex, title="RCE in shop", state="new")
        s.add(f)
        s.commit()
        aid, fid = asset.id, f.id
    ingest_waf(org, [waf_line(action="Alert", cve=cve_id)])
    pipeline.sweep_tenant(org)
    inc = _incidents(org)[0]
    assert {"cve_known", "exploit_available", "target_vulnerable"} <= _factors(inc)
    assert inc.target_vulnerable and inc.exploit_available
    assert inc.cves[0]["cve"] == cve_id and inc.cves[0]["on_asset"]
    with SessionLocal() as s:
        set_tenant(s, org)
        by_asset = service.incidents_for_assets(s, org, [aid])
        assert by_asset[str(aid)][0]["ref"] == inc.ref
        finding = s.get(Finding, fid)
        contrib = service.active_incident_factor(s, org, [finding])
    if inc.score >= 40:
        assert contrib[fid].points > 0 and contrib[fid].evidence["incidents"][0]["ref"] == inc.ref


def test_rba_observation_and_proposal_recorded(org_a):
    from veyrs.features.events import rba

    org = org_a[0]
    ingest_waf(org, [waf_line(action="Alert", severity="Critical") for _ in range(3)])
    pipeline.sweep_tenant(org)
    inc = _incidents(org)[0]
    with SessionLocal() as s:
        obs = rba.observations(s, org, entity_type="ip", entity_value="203.0.113.9",
                               source_kind="sentinel")
        assert obs and obs[0].source_id == inc.ref
        props = list(s.execute(select(SentinelAction).where(
            SentinelAction.organization_id == org)).scalars())
    if inc.band == "semi_auto":
        assert props and props[0].action_type == "block_ip" and len(props[0].checks) == 13


def test_ai_failure_never_blocks_the_pipeline(org_a, monkeypatch):
    from veyrs.features.sentinel import ai

    org = org_a[0]
    settings(org, ai_enabled=True, ai_min_score=0)

    def boom(*a, **k):  # noqa: ANN002, ANN003
        raise RuntimeError("model host on fire")

    monkeypatch.setattr("veyrs.services.ai.gateway.invoke", boom)
    ingest_waf(org, [waf_line(action="Alert")])
    r = pipeline.sweep_tenant(org)
    inc = _incidents(org)[0]
    assert r["ok"] and r["scored"] == 1 and inc.score > 0
    assert inc.ai.get("ok") is False and "on fire" in inc.ai.get("error", "")
    # a model reply that is not JSON or out of enum is rejected, not obeyed
    assert ai.validate({"recommended_action": "rm -rf the firewall"})["rejected"]
    assert ai.validate({"recommended_action": "block_ip"})["recommended_action"] == "block_ip"


def test_module_off_nothing_runs(org_a):
    org = org_a[0]
    enable(False)
    ingest_waf(org, [waf_line(action="Alert")])
    with SessionLocal() as s:
        out = service.propose_action(s, org, action="block_ip", target="203.0.113.9", reason="x",
                                     evidence={}, requested_by_label="soar", source_kind="soar",
                                     source_id="r1")
        assert out["status"] == "module_disabled"
        assert service.incidents_for_assets(s, org, [uuid.uuid4()]) == {}


def test_cross_tenant_isolation(org_a, org_b):
    a, b = org_a[0], org_b[0]
    ingest_waf(a, [waf_line(action="Alert")])
    pipeline.sweep_tenant(a)
    pipeline.sweep_tenant(b)
    assert _incidents(a) and not _incidents(b)
