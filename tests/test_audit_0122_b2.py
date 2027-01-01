"""Regression tests for the 2026-12-27 audit, part B: H1-H3, M4, M6, L1-L4, L9."""
from __future__ import annotations

import datetime as dt
import importlib.util
import json
import pathlib
import uuid

import pytest
from sqlalchemy import select

from _module_helpers import restore_module_state
from conftest import auth_headers
from veyrs.config import settings
from veyrs.db import SessionLocal, set_tenant

UTC = dt.timezone.utc
ROOT = pathlib.Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def runner():
    spec = importlib.util.spec_from_file_location(
        "veyrs_agent_audit_b2", ROOT / "integrations" / "veyrs-agent" / "veyrs_agent.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --- H1: one target is one host, on the server and in the agent -------------------
@pytest.mark.parametrize("target", [
    "http://app.example.com/,169.254.169.254", "app.example.com,192.0.2.9",
    "app.example.com 192.0.2.9", "app.example.com\t192.0.2.9", "-oN/tmp/x.example.com",
    "http://evil.example\\@app.example.com/", "app.example.com:x/../../etc", "[2001:db8::1]x",
    "2130706433", "0x7f000001", "127.1", "169.254.169.253-254", "192.0.2.0/24",
    "http://app.example.com:99999/", "http://[::1",
])
def test_h1_a_target_that_is_not_one_host_is_refused_twice(runner, target):
    from veyrs.services import agents

    with pytest.raises(agents.TargetRefused):
        agents.split_target(target, "nuclei")
    assert runner.locally_allowed(target, ["*", "0.0.0.0/0", "::/0"], "nuclei") is False


def test_h1_artifact_tools_have_their_own_rule(runner):
    from veyrs.services import agents

    for target in ("registry.example.com/app:1.2", "/srv/checkout", "app.example.com"):
        assert agents.split_target(target, "trivy")[0] == runner.target_host(target, "trivy") != ""
    for target in ("--config=x", "/srv/../etc", "a,b", "app.example.com:x/../../etc"):
        with pytest.raises(agents.TargetRefused):
            agents.split_target(target, "semgrep")
        assert runner.target_host(target, "semgrep") == ""


def test_h1_the_agent_refuses_reserved_addresses_a_network_rule_covers(runner):
    assert runner.locally_allowed("0.0.0.0", ["0.0.0.0/0"]) is False
    assert runner.locally_allowed("::ffff:169.254.169.254", ["::/0"]) is False


def test_h1_the_agent_never_runs_a_smuggled_target(runner, monkeypatch):
    failed = []

    class Client:
        def fail(self, job_id, lease, message, requeue=True):  # noqa: ANN001, ANN202
            failed.append((message, requeue))

    monkeypatch.setattr(runner.Tool, "available", True)
    monkeypatch.setattr(runner.subprocess, "Popen", lambda *a, **k: pytest.fail("a scanner started"))
    runner.run_job(Client(), {"id": "j" * 8, "tool": "nuclei",
                              "target": "http://app.example.com/,169.254.169.254"},
                   "lease", ["*.example.com"], timeout=5)
    assert len(failed) == 1 and "allowlist" in failed[0][0] and failed[0][1] is False


# --- H2: a device credential goes only to its organization and address ------------
@pytest.fixture()
def sentinel(monkeypatch):
    import sentinel_support as sup

    with restore_module_state():
        sup.enable(True)
        sup.reset()
        sup.allow_loopback(monkeypatch)
        waf = sup.MockFortiWeb()
        yield sup, waf
        waf.close()
        sup.reset()


def _check(sup, waf, org, tmp_path, over=None):  # noqa: ANN001, ANN202
    from veyrs.features.sentinel import credentials, responder
    from veyrs.features.sentinel.models import SentinelDevice

    dev = sup.make_device(org, base_url=waf.url, capability_ok=None)
    with SessionLocal() as s:
        set_tenant(s, org)
        s.get(SentinelDevice, dev).capability_requested_at = dt.datetime.now(UTC)
        s.commit()
    creds, problems = credentials.load(sup.cred_file(tmp_path, org, waf.url, over=over))
    assert problems == []
    responder.tick_tenant(org, creds, problems)
    with SessionLocal() as s:
        set_tenant(s, org)
        return s.get(SentinelDevice, dev).capability["list"]


@pytest.mark.parametrize(("over", "why"), [
    ({"org": str(uuid.uuid4())}, "another organization"),
    ({"base_url": "http://127.0.0.1:9"}, "different or non-https address"),
    ({"base_url": "https://waf.example.com"}, "different or non-https address"),
    ({"org": None}, "is not bound"), ({"base_url": None}, "is not bound"),
])
def test_h2_an_unbound_credential_never_leaves(org_a, sentinel, tmp_path, over, why):
    sup, waf = sentinel
    result = _check(sup, waf, org_a[0], tmp_path, over)
    assert result["ok"] is False and why in result["reason"]
    assert waf.requests == []


def test_h2_plain_http_needs_the_test_only_setting(org_a, sentinel, tmp_path, monkeypatch):
    sup, waf = sentinel
    assert _check(sup, waf, org_a[0], tmp_path)["ok"] is True and waf.requests
    from veyrs.features.sentinel.responder import _origin

    monkeypatch.setattr(settings, "outbound_allow_loopback", False)
    assert _origin(waf.url) is None
    monkeypatch.setattr(settings, "outbound_allow_loopback", True)
    assert _origin("http://192.0.2.5") is None
    assert _origin("https://WAF.example.com:443/x") == _origin("https://waf.example.com")
    assert _origin("https://waf.example.com:8443") != _origin("https://waf.example.com")
    assert _origin("waf.example.com") is None


def test_h2_present_is_said_only_about_the_callers_own_credential(client, org_a, org_b, admin_a,
                                                                  admin_b, sentinel, tmp_path):
    from veyrs.features.sentinel import responder

    sup, waf = sentinel
    for org in (org_a[0], org_b[0]):
        sup.make_device(org, base_url=waf.url)
    responder.tick(cred_path=sup.cred_file(tmp_path, org_a[0], waf.url),
                   cred_kw={"api_user": "nobody-such-user"})
    seen = [client.get(f"{sup.API}/devices", headers=h).json()["items"][0]["credential_present"]
            for h in (admin_a, admin_b)]
    assert seen == [True, False]


# --- H3: characters PostgreSQL refuses do not cost the batch ----------------------
@pytest.fixture()
def events():
    import events_support as sup

    with restore_module_state():
        sup.enable_events(True)
        sup.reset()
        yield sup
        sup.reset()


@pytest.mark.parametrize("bad", ["\x00", "\ud800"])
def test_h3_nul_and_lone_surrogates_are_removed_everywhere(org_a, events, bad):
    from veyrs.features.events.models import security_events as ev

    marker = uuid.uuid4().hex
    dirty = {"message": f"m{bad}{marker}", "user.name": f"al{bad}ice", f"k{bad}ey": f"v{bad}",
             "nested": {f"a{bad}": [f"b{bad}", {"c": bad}]}, "tags": [f"t{bad}"],
             "labels": {f"l{bad}": bad}, "source.ip": f"192.0.2.1{bad}"}
    result = events.ingest(org_a[0], [dirty, {"message": f"clean {marker}"}], kind="json")
    assert result.stored == 2
    with SessionLocal() as s:
        set_tenant(s, org_a[0])
        rows = s.execute(select(ev.c.message, ev.c.raw).where(
            ev.c.organization_id == org_a[0], ev.c.message.contains(marker))).all()
    assert len(rows) == 2 and all(bad not in (m + (r or "")) for m, r in rows)


def test_h3_one_bad_entry_does_not_hold_back_its_group(org_a, events, monkeypatch):
    from veyrs.features.events import buffer, worker

    real = worker.ingest_batch

    def poisoned(session, org_id, src, records, **kw):  # noqa: ANN001, ANN003, ANN202
        if any("poison" in str(r) for r in records):
            raise RuntimeError("refused by the store")
        return real(session, org_id, src, records, **kw)

    monkeypatch.setattr(worker, "ingest_batch", poisoned)
    org, tag = org_a[0], uuid.uuid4().hex
    key = buffer.stream_key(org)
    entry = {"src": "", "kind": "json", "sender": "", "rcv": str(dt.datetime.now(UTC).timestamp())}
    w = worker.Worker()
    w._ensure_group(key)
    items = [(f"{n}-1", {**entry, "recs": json.dumps([{"message": f"{word} {tag} {n}"}])})
             for n, word in enumerate(("good", "poison", "good"), 1)]
    assert w.process_entries(key, items).stored == 2
    assert buffer.dead_letters(org) == 0


# --- M4: the XML parser itself looks for entity declarations ----------------------
DTD = '<!DOCTYPE r [<!ENTITY a "BOOM">]><r>&a;</r>'


@pytest.mark.parametrize("document", [
    b"<!-- <x -->" + DTD.encode(), b"<?pi <x ?>" + DTD.encode(),
    ('<?xml version="1.0" encoding="utf-16"?>' + DTD).encode("utf-16"),
    '<?xml version="1.0" encoding="bogus"?>' + DTD, b'<!DOCTYPE r [<!ENTITY % p "x">]><r/>',
])
def test_m4_entity_declarations_cannot_be_hidden(document):
    from veyrs.services import xmlsafe

    with pytest.raises(xmlsafe.UnsafeXmlError):
        xmlsafe.reject_entity_declarations(document)


def test_m4_the_guard_reads_what_the_parser_will_read():
    """As bytes this document is unreadable, as text it expands."""
    from veyrs.services.documents import ExtractionError, _from_xml
    from veyrs.services.importers.base import ParserError
    from veyrs.services.importers.parsers import _parse_xml

    hidden = ('<?xml version="1.0" encoding="utf-16"?>' + DTD).encode()
    with pytest.raises(ParserError, match="entity declarations"):
        _parse_xml(hidden)
    with pytest.raises(ExtractionError, match="entity declarations"):
        _from_xml(hidden)


def test_m4_clean_files_pass():
    from veyrs.services import xmlsafe

    clean = '<!-- <x --><!DOCTYPE r><r><![CDATA[<!ENTITY a "quoted">]]></r>'
    for document in (clean, clean.encode(), clean.encode("utf-16")):
        xmlsafe.reject_entity_declarations(document)


# --- M6: regular expressions of detection rules ------------------------------------
RULE = """title: Audit regex
logsource: {product: windows, service: security}
detection:
  sel:
    CommandLine|re: '%s'
  condition: sel
"""


@pytest.mark.parametrize("pattern", [r"(a+)+$", r"(\w+\s?)*$", r"(.|\s)*x", r"(a|aa)+$",
                                     r"(\w+\s\w*)+$", r"((ab)*)*c", r"(\d+|\w)+$"])
def test_m6_an_exponential_pattern_is_refused_at_save(pattern):
    from veyrs.features.detection import sigma

    with pytest.raises(sigma.SigmaError, match="repeat inside a repeat"):
        sigma.compile_one(RULE % pattern)


@pytest.mark.parametrize("pattern", [r"(\w+\s)+x", r"(?:\\[^\\]+)+", r"(?:\w+\W+)+", r".*foo.*bar",
                                     r"(\d{1,3}\.){3}\d{1,3}", r"(?:[^"r'"'r"\\]|\\.)*",
                                     r"(?:cmd|curl)+", r"\b[A-Za-z0-9+/]{40,}={0,2}"])
def test_m6_ordinary_patterns_are_accepted(pattern):
    from veyrs.features.detection import sigma

    assert sigma.compile_one(RULE % pattern).needs_python


def test_m6_a_stored_pattern_costs_only_the_event_that_triggers_it():
    from veyrs.features.detection import logic

    stored = logic.from_json(logic.to_json(logic.Match(("m",), "re", "(a+)+$")))
    assert logic.evaluate_rows(stored, [{"m": "a" * 60 + "!"}, {"m": "aaa"}, {"m": "b"}]) == [
        None, True, False]


# --- L1: the author of a playbook version ------------------------------------------
def _waiting_run(org_id, headers, client):  # noqa: ANN001, ANN202
    """Publish a playbook over the API as ``headers`` and park an event-started run on it."""
    from veyrs.features.soar.models import SoarApproval, SoarPlaybook, SoarRun

    api = "/api/v1/soar"
    step = {"id": "r", "type": "recommend", "params": {"title": "x"}}
    definition = {"schema": 1, "triggers": [{"event": "manual"}], "inputs": [], "variables": {},
                  "start": "r", "steps": [step], "outputs": {}, "settings": {}}
    r = client.post(f"{api}/playbooks", headers=headers,
                    json={"name": f"pb {uuid.uuid4().hex[:6]}", "definition": definition})
    assert r.status_code == 201, r.text
    pid = r.json()["id"]
    r = client.post(f"{api}/playbooks/{pid}/publish", headers=headers)
    assert r.status_code == 201, r.text
    with SessionLocal() as s:
        set_tenant(s, org_id)
        pb = s.get(SoarPlaybook, uuid.UUID(pid))
        run = SoarRun(organization_id=org_id, playbook_id=pb.id, version_id=pb.current_version_id,
                      version=pb.current_version, trigger_event="alert.created",
                      state="waiting_approval", idempotency_key=uuid.uuid4().hex)
        s.add(run)
        s.flush()
        approval = SoarApproval(organization_id=org_id, run_id=run.id, playbook_id=pb.id,
                                step_id="r", state="pending", approver_role="org-admin",
                                prompt="ok?", due_at=dt.datetime.now(UTC) + dt.timedelta(hours=1))
        s.add(approval)
        s.commit()
        return approval.id


def test_l1_the_author_approves_only_where_nobody_else_can(client, org_a, admin_a):
    from soar_support import switch, user

    org_id, slug, email = org_a
    with restore_module_state():
        switch(soar=True)

        def decide(aid, headers):  # noqa: ANN001, ANN202
            return client.post(f"/api/v1/soar/approvals/{aid}/decide", headers=headers,
                               json={"decision": "approved"})

        alone = _waiting_run(org_id, admin_a, client)
        assert decide(alone, admin_a).status_code == 200                # the only holder of the role
        _, other = user(org_id, ["org-admin"])
        second = _waiting_run(org_id, admin_a, client)
        refused = decide(second, admin_a)
        assert refused.status_code == 403 and "author" in refused.text
        assert decide(second, auth_headers(client, other, slug)).status_code == 200


# --- L2: Sentinel proposer and approver ---------------------------------------------
def test_l2_own_proposal_and_api_keys(client, org_a, admin_a, sentinel):
    from events_support import api_key_headers, user_headers
    from veyrs.features.sentinel.models import SentinelAction, SentinelIncident
    from veyrs.models import AuditLog

    sup, _ = sentinel
    org, slug, _ = org_a
    sup.make_device(org)
    sup.arm(org)

    def proposal(headers, src):  # noqa: ANN001, ANN202
        now = dt.datetime.now(UTC)
        with SessionLocal() as s:
            set_tenant(s, org)
            inc = SentinelIncident(organization_id=org, ref=f"SNT-B2-{uuid.uuid4().hex[:6]}",
                                   first_seen=now, last_seen=now, equipment="fw-lab",
                                   product="fortiweb", policy="pol-web", src_ip=src,
                                   attack_family="sqli", score=95, severity="high")
            s.add(inc)
            s.commit()
            iid = inc.id
        r = client.post(f"{sup.API}/incidents/{iid}/propose", headers=headers,
                        json={"action_type": "block_ip"})
        assert r.status_code == 200, r.text
        return r.json()["id"]

    def approve(aid, headers):  # noqa: ANN001, ANN202
        return client.post(f"{sup.API}/actions/{aid}/approve", headers=headers, json={})

    key = api_key_headers(client, admin_a, ["sentinel:read", "sentinel:write"])
    solo = proposal(key, "203.0.113.21")                    # the key acts for the administrator
    assert approve(solo, key).status_code == 403            # never an API key
    assert approve(solo, admin_a).json()["status"] == "queued"     # nobody else could approve
    with SessionLocal() as s:
        set_tenant(s, org)
        row = s.execute(select(AuditLog).where(
            AuditLog.action == "sentinel.action.authorized",
            AuditLog.object_id == solo)).scalar_one()
        assert row.changes["own_proposal"] is True

    other = user_headers(client, admin_a, slug, ["sentinel-approver"])
    mine = proposal(key, "203.0.113.22")
    refused = approve(mine, admin_a)
    assert refused.status_code == 403 and "another Sentinel approver" in refused.text
    with SessionLocal() as s:
        set_tenant(s, org)
        assert s.get(SentinelAction, uuid.UUID(mine)).status == "proposed"
    assert approve(mine, other).json()["status"] == "queued"


# --- L3: templates hold plain names only --------------------------------------------
@pytest.mark.parametrize("body", ["{title:>2000000000}", "{title!r}", "{title.__class__}",
                                  "{title:{title.__class__.__name__[0]}>20}"])
def test_l3_format_specifications_are_refused_and_never_executed(client, admin_a, body):
    from veyrs.services import notifications, workflow

    r = client.put("/api/v1/notifications/templates/sla.breached/en", headers=admin_a,
                   json={"subject": "s", "body": body})
    assert r.status_code == 422, r.text
    with pytest.raises(workflow.WorkflowError):
        workflow.validate_steps([{"action": "comment", "config": {"body": body}}])
    # One stored before the check: no padding, no attribute access.
    assert len(notifications.fill(body, {"title": "T"})) <= 1


def test_l3_plain_templates_render_as_before():
    from veyrs.services import notifications

    assert notifications.fill("{{{title}}} {gone}{n}", {"title": "T", "n": None}) == "{T} None"


# --- L4: PDF text is text ------------------------------------------------------------
def test_l4_markup_in_titles_does_not_reach_the_pdf_renderer(monkeypatch):
    from reportlab.platypus import paraparser

    from veyrs.services import reporting

    monkeypatch.setattr(paraparser.ParaParser, "start_img",
                        lambda *a, **k: pytest.fail("an <img> of a title was interpreted"))
    hostile = '<img src="http://192.0.2.1/x"/> a < b & <b>'
    report = {"provenance": {"organization": hostile}}
    out, _, _ = reporting.render_document(report, [(hostile, [{"a": hostile}])], "pdf",
                                          slug="t", title=hostile)
    assert out.startswith(b"%PDF")


# --- L9: the result of a job speaks about its host only -------------------------------
def _nuclei(host: str) -> bytes:
    return (json.dumps({"template-id": f"t-{host}", "info": {"name": f"Issue {host}", "severity": "high"},
                        "host": f"https://{host}", "matched-at": f"https://{host}/",
                        "type": "http"}) + "\n").encode()


def test_l9_records_about_other_assets_and_another_scanner_are_refused(org_a):
    from veyrs.models import AgentTool, Asset, AuditLog, Finding, ImportRun
    from veyrs.services import agents, risk, sla
    from veyrs.services.importers.base import OUTSIDE_TARGET

    org = org_a[0]
    with SessionLocal() as s:
        set_tenant(s, org)
        risk.seed_profiles(s, org)
        sla.seed_policies(s, org)
        assets = [Asset(organization_id=org, name=f"{n}-01", hostname=n, fqdn=f"{n}.example.com",
                        ip_addresses=[ip], asset_type="server", criticality="high",
                        exposure="internal")
                  for n, ip in (("app", "192.0.2.10"), ("db", "192.0.2.11"))]
        # The same host registered twice, the second time by its address only.
        assets.append(Asset(organization_id=org, name="app by address", ip_addresses=["192.0.2.10"],
                            asset_type="server", criticality="high", exposure="internal"))
        s.add_all(assets)
        agent, _ = agents.enroll(s, org, name="b2", allowed_targets=["*.example.com"])
        agents.heartbeat(s, agent, tools=[{"name": "nuclei", "parser": "nuclei"}])
        agents.set_tool_enabled(s, agent, "nuclei", True)
        s.flush()
        assert s.execute(select(AgentTool.parser).where(AgentTool.agent_id == agent.id)).scalar_one() == "nuclei"
        agents.queue_job(s, org, tool="nuclei", target="app.example.com", agent=agent, reason="b2")
        s.commit()
        job = agents.claim_next(s, agent)
        out = agents.submit_result(
            s, agent, job, scanner="nessus",
            payload=_nuclei("app.example.com") + _nuclei("192.0.2.10") + _nuclei("db.example.com"))
        s.commit()
        run = s.get(ImportRun, uuid.UUID(out["import_run_id"]))
        assert run.source == "nuclei" and run.reject_reasons == {OUTSIDE_TARGET: 1}
        found = set(s.execute(select(Finding.asset_id).where(Finding.organization_id == org)).scalars())
        assert assets[1].id not in found and assets[0].id in found
        audit = s.execute(select(AuditLog).where(AuditLog.action == "agent.job_finished",
                                                 AuditLog.object_id == str(job.id))).scalar_one()
        assert audit.changes["records_outside_target"] == 1
