"""0.47.0 integration: the seams between the optional modules, with the real
modules on both sides (each workstream tested its side against a fake).

* module keys: every key the contracts name exists, and every module-key
  literal in feature code (is_enabled, owner/provider helpers, widget/report
  requirements, unit ExecConditions, container workers) names a real module;
* priority factors: one fact, one factor (incidents, internet exposure, TIP
  exploitation), and the registry refuses a second name for a concept;
* Sentinel -> SOAR: `sentinel.incident` and `sentinel.action_ineffective`;
* SOAR -> cases: `cases.service.update` / `add_task` through the real steps;
* detection -> hunting: `technique_coverage` and ONE ATT&CK catalogue;
* detection / cases / easm -> dashboards and GRC: the summary providers;
* SBOM -> intel_plus: the OSV seam (`intel_plus.service.osv_lookup`).
"""
from __future__ import annotations

import datetime as dt
import json
import pathlib
import re
import types
import uuid

import pytest
from sqlalchemy import delete, select

from _module_helpers import restore_module_state, switch
from veyrs import modules
from veyrs.db import SessionLocal, set_tenant
from veyrs.services import priority_factors

ROOT = pathlib.Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend" / "veyrs"
CONSOLE = ROOT / "frontend" / "console"
UTC = dt.timezone.utc

#: Module keys named in /root/veyrs-platform/CONTRACTS.md (owners and callers).
CONTRACT_KEYS = ("events", "intel_plus", "detection", "cases", "sentinel", "tip", "hunting", "ueba",
                 "easm", "attack_paths", "bizservices", "sbom", "cloud", "identity",
                 "secrets_exposure", "soar", "remediation_plus", "changes", "grc", "dashboards",
                 "xdr", "ip_blocking", "dns_review")


@pytest.fixture(autouse=True)
def _module_state():
    with restore_module_state():
        yield


# --------------------------------------------------------------------------
# (k) module keys
# --------------------------------------------------------------------------
def test_every_contract_module_key_is_registered():
    reg = modules.registry()
    missing = [k for k in CONTRACT_KEYS if k not in reg]
    assert not missing, missing
    # default-on among the new modules: exactly intel_plus and dashboards.
    new_default_on = sorted(k for k in CONTRACT_KEYS if reg[k].default_enabled)
    assert new_default_on == ["dashboards", "intel_plus"], new_default_on


#: Helpers that take a module key as their first argument (feature code).
_KEY_CALL = re.compile(
    r"""\b(?:is_enabled|_owner_on|_other_enabled|_owner|owner|_provider|module_guard|_gate|switch|get)"""
    r"""\(\s*["']([a-z][a-z0-9_]*)["']""")
_REGISTRY_IN = re.compile(r"""["']([a-z][a-z0-9_]*)["']\s+(?:not\s+)?in\s+modules\.registry\(\)""")
_JS_KEY = re.compile(r"""\bmoduleOn\(\s*['"]([a-z][a-z0-9_]*)['"]""")
_UNIT_KEY = re.compile(r"modules is-enabled ([a-z][a-z0-9_]*)")
_WORKER_KEY = re.compile(r'module-worker\.sh",\s*"([a-z][a-z0-9_]*)"')


def test_every_module_key_literal_in_the_code_names_a_real_module():
    reg = set(modules.registry())
    found: dict[str, set[str]] = {}

    def note(key: str, where: str) -> None:
        found.setdefault(key, set()).add(where)

    for path in BACKEND.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        rel = str(path.relative_to(ROOT))
        for m in _KEY_CALL.finditer(text):
            name = text[max(0, m.start() - 40):m.start()]
            call = m.group(0).split("(")[0]
            # `get("...")` / `switch("...")` only when called on the modules API.
            if call in ("get", "switch") and not re.search(r"modules\.(?:registry\(\)\.)?$", name):
                continue
            note(m.group(1), rel)
        for m in _REGISTRY_IN.finditer(text):
            note(m.group(1), rel)
    for path in [CONSOLE / "app.js", *sorted((CONSOLE / "modules").glob("*.js"))]:
        for m in _JS_KEY.finditer(path.read_text(encoding="utf-8")):
            note(m.group(1), str(path.relative_to(ROOT)))
    for path in sorted((ROOT / "infrastructure" / "systemd").glob("*")):
        for m in _UNIT_KEY.finditer(path.read_text(encoding="utf-8")):
            note(m.group(1), str(path.relative_to(ROOT)))
    for m in _WORKER_KEY.finditer((ROOT / "docker" / "compose.yaml").read_text(encoding="utf-8")):
        note(m.group(1), "docker/compose.yaml")
    # Structured requirements, read from the objects rather than the text.
    for spec in modules.registry().values():
        for dep in spec.depends:
            note(dep, f"ModuleSpec({spec.key}).depends")
    from veyrs.features.dashboards import reports, widgets
    from veyrs.features.hunting import templates

    for w in widgets.REGISTRY.values():
        for k in w.modules:
            note(k, f"widget {w.key}")
    for t in reports.TYPES.values():
        for k in t.modules:
            note(k, f"report {t.key}")
    for t in templates.BUILTIN:
        for k in t.get("requires") or []:
            note(k, f"hunting template {t['id']}")
    unknown = {k: sorted(v) for k, v in found.items() if k not in reg}
    assert not unknown, unknown
    # The scan really looked: the cross-module seams are all in there.
    for key in ("events", "detection", "cases", "soar", "tip", "sentinel", "intel_plus", "easm"):
        assert key in found, key


# --------------------------------------------------------------------------
# (a) priority factors: one fact, one factor
# --------------------------------------------------------------------------
#: Names that would measure the same fact; at most one of each group may be registered.
SAME_FACT = (
    {"incidents", "active_incident", "sentinel_incident", "open_incident"},
    {"exposure", "internet_exposure", "easm_exposure", "external_exposure"},
    {"attack_path", "attack_paths", "attack_path_participation"},
    {"active_exploitation_tip", "tip_exploitation", "tip_sighting", "threat_intel_exploitation"},
)


def test_one_factor_per_fact_after_every_module_registered():
    modules.load_hooks()
    providers = priority_factors.providers()
    concepts = priority_factors.concepts()
    assert len(set(concepts.values())) == len(concepts), concepts
    for group in SAME_FACT:
        assert len(group & set(providers)) <= 1, sorted(group & set(providers))
    # Who owns which fact.
    assert providers["active_incident"][0] == "sentinel" and "incidents" not in providers
    assert providers["exposure"][0] == "easm" and "internet_exposure" not in providers
    assert providers["attack_path"][0] == "attack_paths"
    assert providers["active_exploitation_tip"][0] == "tip"
    assert {n for n, (owner, _) in providers.items() if owner == "intel_plus"} == {
        "weaponized_exploit", "public_exploit", "exploited_in_the_wild"}
    # A provider measuring a built-in fact carries the built-in's name, so the
    # engine counts it once (adds only the excess).
    from veyrs.engines import risk

    builtin = set(risk.FACTOR_LABELS) - set(risk.SLOT_OF)
    for name in providers:
        if name not in risk.SLOT_OF and concepts[name] in builtin:
            assert name == concepts[name], name


def test_the_registry_refuses_a_second_name_for_a_concept():
    modules.load_hooks()
    with pytest.raises(priority_factors.DuplicateConcept):
        priority_factors.register("incidents", "intel_plus", lambda *a: {}, concept="incident")
    assert "incidents" not in priority_factors.providers()
    # Re-registering the SAME name (a hook module imported twice) is fine.
    owner, fn = priority_factors.providers()["active_incident"]
    priority_factors.register("active_incident", owner, fn, concept="incident")


def test_intel_exploitation_factor_does_not_read_tip(org_a, monkeypatch):
    """TIP references are the tip module's `active_exploitation_tip`; intel's
    `exploited_in_the_wild` must not count them again."""
    from veyrs.features.intel_plus import providers
    from veyrs.features.tip import service as tip_service

    switch(intel_plus=True, tip=True)
    calls = []
    monkeypatch.setattr(tip_service, "lookup", lambda *a, **k: calls.append(a) or {"X": [{}]})
    finding = types.SimpleNamespace(id=uuid.uuid4(), asset_id=uuid.uuid4(), vulnerability_id=uuid.uuid4())
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        assert providers.exploited_in_the_wild(s, org_a[0], [finding]) == {}
    assert calls == []


# --------------------------------------------------------------------------
# (b) Sentinel -> SOAR
# --------------------------------------------------------------------------
def test_sentinel_emits_soar_events_for_incidents_and_ineffective_actions(org_a, monkeypatch):
    from veyrs.features.sentinel import incident, responder
    from veyrs.features.soar import service as soar
    from veyrs.features.soar.models import SoarPlaybook, SoarRun

    org = org_a[0]
    switch(soar=True)
    with SessionLocal() as s:
        soar.seed_starters(s, org, actor_label="test")
        pb = s.execute(select(SoarPlaybook).where(SoarPlaybook.organization_id == org,
                                                  SoarPlaybook.starter == "sentinel-ineffective")).scalar_one()
        pb.enabled = True
        s.commit()
        pb_id = pb.id
    action = types.SimpleNamespace(id=uuid.uuid4(), action_type="block_ip", target="203.0.113.9",
                                   params={"src_ip": "203.0.113.9"}, correlation_id=None, escalated=False)
    for _ in range(2):                              # judged twice: one run
        with SessionLocal() as s:
            set_tenant(s, org)
            responder.escalate(s, org, action, None, "1200 events before, 1180 after")
            s.commit()
    with SessionLocal() as s:
        set_tenant(s, org)
        runs = s.execute(select(SoarRun).where(SoarRun.organization_id == org,
                                               SoarRun.playbook_id == pb_id)).scalars().all()
    assert len(runs) == 1 and action.escalated
    assert runs[0].trigger_event == "sentinel.action_ineffective"
    assert runs[0].trigger_payload["idempotency_key"] == f"sentinel.action_ineffective:{action.id}"
    assert runs[0].trigger_payload["effective"] is False and runs[0].trigger_payload["target"] == "203.0.113.9"

    seen = []
    monkeypatch.setattr(soar, "trigger", lambda session, org_id, event, payload: seen.append((event, payload)) or [])
    inc = types.SimpleNamespace(id=uuid.uuid4(), ref="SEN-1", src_ip="198.51.100.4", equipment="waf-1",
                                attack_family="sqli")
    with SessionLocal() as s:
        incident._soar(s, org, inc)
    assert seen and seen[0][0] == "sentinel.incident" and seen[0][1]["incident_id"] == str(inc.id)
    switch(soar=False)
    seen.clear()
    with SessionLocal() as s:
        assert incident.soar_trigger(s, org, "sentinel.incident", {"incident_id": "x"}) == []
    assert seen == []


# --------------------------------------------------------------------------
# (c) SOAR -> cases
# --------------------------------------------------------------------------
def _step_ctx(session, org):  # noqa: ANN001, ANN202
    from veyrs.features.soar import steps

    return steps.StepContext(session=session, organization_id=org,
                             run=types.SimpleNamespace(id=uuid.uuid4()),
                             playbook=types.SimpleNamespace(slug="it-playbook"), step={}, data={},
                             now=dt.datetime.now(UTC), actor_label="it-playbook")


def test_soar_case_steps_use_the_cases_contract(org_a):
    from veyrs.features.cases import service as cases
    from veyrs.features.cases.models import Case, CaseTask
    from veyrs.features.soar import steps

    org, _slug, email = org_a
    switch(events=True, detection=True, cases=True, soar=True)
    with SessionLocal() as s:
        case = cases.create_case(s, org, title="Phishing wave", severity="medium",
                                 actor_label="test")
        s.commit()
        cid = case.id
    with SessionLocal() as s:
        set_tenant(s, org)
        ctx = _step_ctx(s, org)
        out = steps._run_update_case(ctx, {"case_id": str(cid), "fields": {
            "severity": "high", "status": "in_progress", "summary": "Reported by 4 users",
            "assignee": email, "not_a_field": 1}})
        assert out.status == "ok" and set(out.output["changed"]) == {"severity", "status",
                                                                    "description", "assignee"}
        task = steps._run_add_case_task(ctx, {"case_id": str(cid), "title": "Pull the mails",
                                              "description": "From every mailbox"})
        assert task.status == "ok" and task.output["task_id"]
        s.commit()
    with SessionLocal() as s:
        set_tenant(s, org)
        row = s.get(Case, cid)
        assert (row.severity, row.status, row.description) == ("high", "in_progress", "Reported by 4 users")
        assert row.assignee_label and row.resolve_due_at is not None
        t = s.execute(select(CaseTask).where(CaseTask.case_id == cid)).scalar_one()
        assert t.title == "Pull the mails"
    with SessionLocal() as s:
        set_tenant(s, org)
        with pytest.raises(cases.CaseError):            # closing still needs a resolution
            cases.update(s, org, cid, status="closed")
        with pytest.raises(cases.CaseError):
            cases.update(s, org, uuid.uuid4(), severity="low")
        with pytest.raises(cases.CaseError):
            cases.add_task(s, org, cid, title="  ")
    switch(cases=False)
    with SessionLocal() as s:
        set_tenant(s, org)
        assert cases.update(s, org, cid, severity="low") is None
        out = steps._run_add_case_task(_step_ctx(s, org), {"case_id": str(cid), "title": "x"})
        assert out.status == "skipped" and out.output["skipped"] == "the cases module is off"


# --------------------------------------------------------------------------
# (d) detection -> hunting, one ATT&CK catalogue
# --------------------------------------------------------------------------
def test_one_attack_catalogue_for_every_module():
    from veyrs.data import attack
    from veyrs.features.detection import attack as det_attack
    from veyrs.features.hunting import attack as hunt_attack

    cat = attack.catalogue()
    assert len(cat["techniques"]) >= 700 and det_attack.catalogue() is cat
    assert [t[1] for t in hunt_attack.TACTICS] == [t["shortname"] for t in cat["tactics"]]
    assert set(hunt_attack.TECHNIQUES) == {t["id"] for t in cat["techniques"]}
    assert not (BACKEND / "features" / "detection" / "data").exists()
    # Every technique id written in feature code is in the catalogue.
    known = set(cat["by_id"])
    stray = {}
    for path in (BACKEND / "features").rglob("*.py"):
        for tid in re.findall(r"""["'](T\d{4}(?:\.\d{3})?)["']""", path.read_text(encoding="utf-8")):
            if tid not in known:
                stray.setdefault(str(path.relative_to(ROOT)), set()).add(tid)
    assert not stray, stray


def _rule(session, org, techs, **kw):  # noqa: ANN001, ANN202
    from veyrs.features.detection.models import DetectionRule

    row = DetectionRule(organization_id=org, key=f"it-{uuid.uuid4().hex[:8]}", name="it rule",
                        rule_type="vql", status=kw.get("status", "deployed"),
                        enabled=kw.get("enabled", True), deployed_version=kw.get("deployed", 1),
                        technique_ids=techs, definition={"query": "*"})
    session.add(row)
    session.flush()
    return row


def test_technique_coverage_feeds_the_hunting_view(client, org_a, admin_a):
    from veyrs.features.detection import service as detection

    org = org_a[0]
    switch(events=True, detection=True, hunting=True)
    with SessionLocal() as s:
        set_tenant(s, org)
        _rule(s, org, ["T1110.003", "t1059"])
        _rule(s, org, ["T1110"])
        _rule(s, org, ["T1110"], enabled=False)             # not live
        _rule(s, org, ["T1046"], status="retired")          # not live
        s.commit()
    with SessionLocal() as s:
        cov = detection.technique_coverage(s, org)
    assert cov == {"T1059": 1, "T1110": 2, "T1110.003": 1}
    body = client.get("/api/v1/hunting/coverage", headers=admin_a).json()
    assert body["detection_module"] is True
    cred = {t["id"]: t for x in body["tactics"] if x["short"] == "credential-access" for t in x["techniques"]}
    assert cred["T1110"]["state"] == "detected" and cred["T1110"]["rules"] == 2
    assert cred["T1110.003"]["rules"] == 1               # named sub-technique shown
    assert "T1110.001" not in cred                       # unnamed sub-techniques are not rows
    switch(detection=False)
    with SessionLocal() as s:
        assert detection.technique_coverage(s, org) == {}


# --------------------------------------------------------------------------
# (e) summary providers for dashboards and GRC
# --------------------------------------------------------------------------
def test_dashboard_widgets_and_reports_get_data_from_detection_cases_and_easm(client, org_a, admin_a):
    from veyrs.features.cases import service as cases
    from veyrs.features.detection import alerts as alerts_mod, service as detection
    from veyrs.features.easm import service as easm
    from veyrs.features.easm.models import EasmHost
    from veyrs.features.grc import evidence

    org = org_a[0]
    switch(events=True, detection=True, cases=False, easm=True, dashboards=True)
    with SessionLocal() as s:                 # before cases is on: no automatic grouping
        for sev in ("high", "high", "low"):
            alerts_mod.raise_alert(s, org, source_kind="rule", source_id="r", title=f"a {sev}",
                                   severity=sev, entities=[{"type": "ip", "value": "198.51.100.9"}],
                                   evidence={}, dedupe_key=uuid.uuid4().hex)
        s.commit()
    switch(cases=True)
    with SessionLocal() as s:
        c = cases.create_case(s, org, title="Case 1", severity="critical", actor_label="test")
        cases.create_case(s, org, title="Case 2", severity="low", actor_label="test")
        cases.set_status(s, c, "resolved", actor_id=None, actor_label="test", resolution="true_positive")
        set_tenant(s, org)
        s.add(EasmHost(organization_id=org, kind="domain", name="www.example.net", ips=["203.0.113.80"],
                       classification="unknown", open_ports=[443], internet_reachable=True, status="active"))
        s.commit()
    with SessionLocal() as s:
        summ = detection.alert_summary(s, org, since=dt.datetime.now(UTC) - dt.timedelta(days=1))
        m = cases.metrics(s, org, days=7)
        surf = easm.surface_summary(s, org)
        grc_result = evidence.c_incident_response(s, org, days=7)
    assert summ["total"] == 3 and summ["by_severity"] == {"high": 2, "low": 1} and summ["open"] == 3
    assert (m["opened"], m["closed"], m["open"]) == (2, 1, 1) and m["by_severity"] == {"critical": 1, "low": 1}
    assert m["mean_hours_to_close"] is not None
    assert surf["hosts_unknown"] == 1 and surf["hosts_internet_reachable"] == 1
    assert all(not isinstance(v, (dict, list)) for v in surf.values())
    assert grc_result.status == "measured" and grc_result.outcome == "informational"

    r = client.get("/api/v1/dashboards/widgets/secops.alerts/data", headers=admin_a)
    assert r.status_code == 200, r.text
    assert json.dumps(r.json()).count("high") >= 1
    r = client.get("/api/v1/dashboards/widgets/secops.cases/data", headers=admin_a)
    assert r.status_code == 200, r.text
    r = client.get("/api/v1/dashboards-reports/run/incident", headers=admin_a)
    assert r.status_code == 200, r.text
    assert '"opened": 2' in r.text.replace("'", '"') or '"opened":2' in r.text
    r = client.get("/api/v1/dashboards-reports/run/attack_surface", headers=admin_a)
    assert r.status_code == 200 and "external_discovery" in r.text and "hosts_unknown" in r.text


# --------------------------------------------------------------------------
# (f) SBOM <-> intel_plus OSV seam
# --------------------------------------------------------------------------
def _osv_record(name: str) -> dict:
    return {"id": f"GHSA-it{uuid.uuid4().hex[:4]}-test-0001", "aliases": ["CVE-2049-1000001"],
            "summary": "Template injection", "modified": "2026-11-01T00:00:00Z",
            "published": "2026-10-01T00:00:00Z",
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
            "affected": [{"package": {"ecosystem": "PyPI", "name": name},
                          "ranges": [{"type": "ECOSYSTEM",
                                      "events": [{"introduced": "3.0"}, {"fixed": "3.2.5"},
                                                 {"introduced": "4.0"}, {"fixed": "4.1.2"}]}],
                          "versions": ["3.0", "3.1"]}]}


def test_sbom_reads_osv_advisories_from_intel_plus(org_a):
    from veyrs.features.intel_plus import parsers, service as intel, store
    from veyrs.features.intel_plus.models import IntelAdvisory
    from veyrs.features.sbom import osv

    pkg = f"Veyrs_Integration.Pkg{uuid.uuid4().hex[:6]}"
    record = _osv_record(pkg)
    switch(intel_plus=True, sbom=True)
    with SessionLocal() as s:
        store.upsert_advisories(s, "osv", [parsers.parse_osv(record, "PyPI")], commit=False)
        s.commit()
    try:
        wanted = [{"ecosystem": "PyPI", "name": pkg.lower().replace("_", "-").replace(".", "-")},
                  {"ecosystem": "npm", "name": f"left-pad-{uuid.uuid4().hex[:6]}"}]
        with SessionLocal() as s:
            answer = intel.osv_lookup(s, wanted)
            found = osv.local_advisories(s, wanted)
        # intel covers PyPI only (the default OSV source does not sync npm): the npm
        # package has no key in intel's answer and falls through to the SBOM store.
        assert list(answer) == [f"PyPI:{wanted[0]['name']}"]
        key = osv.key("PyPI", wanted[0]["name"])
        advisories = found[key]
        assert len(advisories) == 1 and advisories[0]["source"] == "intel"
        assert advisories[0]["severity"] == "critical" and advisories[0]["cvss_score"] == 9.8
        entries = osv.entries_for(advisories[0], "PyPI", pkg)
        assert entries and osv.fixed_versions(entries[0]) == ["3.2.5", "4.1.2"]
        assert [v for v in ("2.9", "3.1", "3.2.5", "4.0.1", "4.1.2") if osv.affects(entries[0], v)] == ["3.1", "4.0.1"]
        assert found[osv.key("npm", wanted[1]["name"])] == []
        switch(intel_plus=False)
        with SessionLocal() as s:
            assert intel.osv_lookup(s, wanted) is None
            assert osv.local_advisories(s, wanted)[key] == []     # the SBOM store has nothing
    finally:
        with SessionLocal() as s:
            s.execute(delete(IntelAdvisory).where(IntelAdvisory.source == "osv",
                                                  IntelAdvisory.advisory_id == record["id"]))
            s.commit()


# --------------------------------------------------------------------------
# Network access page: module destinations follow the module switch
# --------------------------------------------------------------------------
def test_module_destinations_are_listed_only_while_their_module_is_on():
    from veyrs.services import network_requirements as net

    reg = modules.registry()
    mod_rows = [d for d in net.REGISTRY if d.module]
    assert {d.module for d in mod_rows} >= {"intel_plus", "tip", "xdr", "identity", "sbom", "easm", "ip_blocking"}
    for d in mod_rows:
        assert d.module in reg, d.key
    assert all(d.module for d in net.REGISTRY if d.group == "modules")
    switch(intel_plus=False, tip=False, xdr=False, identity=False, sbom=False, easm=False, ip_blocking=False)
    keys = {r["key"] for r in net.registry()}
    assert not keys & {d.key for d in mod_rows} and "nvd" in keys
    switch(intel_plus=True, events=True, detection=True, xdr=True)
    keys = {r["key"] for r in net.registry()}
    assert {"intel-plus-osv", "intel-plus-ghsa", "xdr-crowdstrike"} <= keys
    assert "tip-feeds" not in keys


def test_tenant_configured_module_endpoints_follow_the_switch(org_a):
    from veyrs.features.tip.models import TipFeed
    from veyrs.services import network_requirements as net

    org = org_a[0]
    with SessionLocal() as s:
        set_tenant(s, org)
        s.add(TipFeed(organization_id=org, name="Partner TAXII", kind="taxii",
                      url="https://taxii.example.net/api/collections/x/"))
        s.add(TipFeed(organization_id=org, name="Old feed", kind="csv", enabled=False,
                      url="https://old.example.net/x.csv"))
        s.commit()
    switch(tip=True)
    with SessionLocal() as s:
        set_tenant(s, org)
        rows = [r for r in net.configured_endpoints(s, org) if r.get("module") == "tip"]
    assert [(r["name"], r["host"], r["port"]) for r in rows] == [("Partner TAXII", "taxii.example.net", 443)]
    switch(tip=False)
    with SessionLocal() as s:
        set_tenant(s, org)
        assert not [r for r in net.configured_endpoints(s, org) if r.get("module") == "tip"]
