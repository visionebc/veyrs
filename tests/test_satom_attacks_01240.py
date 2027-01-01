"""0.124.0 - SATOM's WAF attacks and ML verdicts reach Sentinel through the pairing code."""
from __future__ import annotations

import time

import pytest
from sqlalchemy import select

from _module_helpers import restore_module_state
from sentinel_support import enable, reset
from test_satom_nuclei import _link, managed_dir  # noqa: F401 - fixture
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.events import buffer
from veyrs.features.events.models import EventSource
from veyrs.features.events.worker import Worker
from veyrs.features.sentinel import pipeline
from veyrs.features.sentinel.models import SentinelIncident

URL = "/api/v1/agents/self/satom/events"


@pytest.fixture(autouse=True)
def _on():
    with restore_module_state():
        enable(True)
        reset()
        yield
        reset()


def _attack(product="fortiweb", incident="INC-2026-000068", **over):
    """A row as FortiWeb 8.0.8 logs a machine learning detection."""
    now = int(time.time()) - 30
    return {"product": product, "device": "fw-lab", "incident": incident, "fields": {
        "eventtime": f"{now}664035754", "rel_time": str(now), "log_id": "20000037",
        "msg_id": "000000008927", "policy": "shop", "http_method": "get", "action": "Alert",
        "http_url": "/login?user%3D{%22$ne%22:null}", "severity_level": "High",
        "main_type": "Machine Learning", "sub_type": "Anomaly in http argument",
        "msg": "Machine Learning Anomaly Detection: noSQL Injection", "signature_id": "N/A",
        "src": "203.0.113.37", "dst": "198.51.100.10", "ml_arg_dbid": "4", "pcap_id": 1, **over}}


def _post(client, code, **body):
    return client.post(URL, headers={"X-Agent-Token": code}, json=body)


def _incidents(org):
    with SessionLocal() as s:
        set_tenant(s, org)
        return list(s.execute(select(SentinelIncident).where(
            SentinelIncident.organization_id == org)).scalars())


def _sweep(org):
    Worker(client=buffer.redis_client()).drain()
    assert pipeline.sweep_tenant(org)["ok"]


def test_an_attack_becomes_an_incident_that_names_satom(client, org_a, admin_a):
    org, code = org_a[0], _link(client, admin_a)
    r = _post(client, code, events=[_attack(), _attack("fortiadc", "INC-2026-000069",
                                                       src="203.0.113.38")])
    assert r.status_code == 200 and r.json()["accepted"] == 2, r.text
    _sweep(org)
    by_src = {i.src_ip: i for i in _incidents(org)}
    inc = by_src["203.0.113.37"]
    assert (inc.equipment, inc.product, inc.attack_family) == ("fw-lab", "fortiweb", "sqli")
    assert inc.context["reported_by"] == "SATOM"            # and a re-score keeps it
    assert inc.context["satom_incident"] == "INC-2026-000068"
    assert by_src["203.0.113.38"].product == "fortiadc"
    page = client.get(f"/api/v1/sentinel/incidents/{inc.id}", headers=admin_a).json()
    assert any("Machine Learning: noSQL Injection" in t["text"] and "SATOM" in t["text"]
               for t in page["timeline"])


def test_a_false_positive_closes_it_and_an_unknown_one_is_returned(client, org_a, admin_a):
    org, code = org_a[0], _link(client, admin_a)
    verdict = {"incident": "INC-2026-000068", "verdict": "false_positive", "by": "ana",
               "detail": "customer reference", "close": True}
    # SATOM may judge before Sentinel has read the event: it must be told to retry.
    assert _post(client, code, verdicts=[verdict]).json()["verdicts_unmatched"] == [
        "INC-2026-000068"]
    _post(client, code, events=[_attack()])
    _sweep(org)
    assert _post(client, code, verdicts=[{**verdict, "verdict": "attack"}]).json()[
        "verdicts_unmatched"] == []
    assert _incidents(org)[0].status == "open"              # an attack never closes it
    assert _post(client, code, verdicts=[verdict]).json()["verdicts_unmatched"] == []
    inc = _incidents(org)[0]
    assert (inc.status, inc.fp_reason, inc.closed_by_label) == (
        "false_positive", "noisy_signature", "SATOM: ana")


def test_only_the_pairing_code_and_only_while_the_source_is_on(client, org_a, admin_a, org_b,
                                                                admin_b):
    from test_satom_nuclei import _scanner

    org, code = org_a[0], _link(client, admin_a)
    _agent, other = _scanner(org)
    assert _post(client, other, events=[_attack()]).status_code == 403
    assert client.post(URL, json={"events": [_attack()]}).status_code == 401
    assert _post(client, code, events=[_attack()]).status_code == 200
    with SessionLocal() as s:
        set_tenant(s, org)
        s.execute(select(EventSource).where(
            EventSource.organization_id == org, EventSource.kind == "satom")).scalar_one().enabled = False
        s.commit()
    assert _post(client, code, events=[_attack()]).status_code == 403


def test_the_console_opens_the_incident_page():
    """The console passes a page the route parts AFTER its name: the id is the first one."""
    from pathlib import Path
    js = (Path(__file__).parents[1] / "frontend/console/modules/sentinel.js").read_text()
    assert "incidentPage(el, parts[0])" in js and "parts[1]" not in js
