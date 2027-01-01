"""The responder against a mock FortiWeb HTTP server (never a real device).

Ported intent of SATOM tests/test_sentinel_response.py and _transports.py:
re-validation at execution, device configuration verified first, applied is
proved by re-reading, applied is not effective, ineffective escalates and is
never retried, expiry runs with the kill switch off, the appliance's own
block-period is modelled, FortiGate is never written, and the responder's
credentials are out of the API user's reach.
"""
from __future__ import annotations

import datetime as dt
import os
import pathlib
import stat
import time
import uuid

import pytest

from _module_helpers import restore_module_state
from sqlalchemy import select, update

from sentinel_support import (
    LIST, MockFortiWeb, allow_loopback, arm, cred_file, enable, ingest_waf, make_device, reset,
    settings, waf_line,
)
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.sentinel import credentials, fortiweb, responder, service
from veyrs.features.sentinel.models import (
    SentinelAction, SentinelActionResult, SentinelDevice, SentinelIncident,
)

UTC = dt.timezone.utc


@pytest.fixture(autouse=True)
def _on(monkeypatch):
    with restore_module_state():
        enable(True)
        reset()
        allow_loopback(monkeypatch)
        yield
        reset()


@pytest.fixture()
def fw():
    m = MockFortiWeb()
    yield m
    m.close()


def _incident(org, dev, *, src="203.0.113.9", score=95):  # noqa: ANN001, ANN202
    now = dt.datetime.now(UTC)
    with SessionLocal() as s:
        set_tenant(s, org)
        inc = SentinelIncident(organization_id=org, ref=f"SNT-R-{uuid.uuid4().hex[:6]}",
                               first_seen=now, last_seen=now, equipment="fw-lab", product="fortiweb",
                               policy="pol-web", src_ip=src, attack_family="sqli", score=score,
                               device_id=dev, severity="high")
        s.add(inc)
        s.commit()
        return inc.id


def _queued(org, fw, *, src="203.0.113.9", capability_ok=True):  # noqa: ANN001, ANN202
    dev = make_device(org, base_url=fw.url, capability_ok=capability_ok)
    arm(org, level=2, min_confidence=50, ttl=30)
    inc_id = _incident(org, dev, src=src)
    with SessionLocal() as s:
        set_tenant(s, org)
        inc = s.get(SentinelIncident, inc_id)
        a = service.propose(s, org, action_type="block_ip", incident=inc, target=src, by="user:t")
        s.commit()
        out = service.approve(s, org, a, actor="approver")
        s.commit()
        assert out["status"] == "queued", out
        return a.id, inc_id, dev


def _tick(org, tmp_path):  # noqa: ANN001, ANN202
    with SessionLocal() as s:
        set_tenant(s, org)
        url = s.execute(select(SentinelDevice.base_url).where(
            SentinelDevice.organization_id == org)).scalar_one()
    creds, problems = credentials.load(cred_file(tmp_path, org, url))
    assert problems == []
    return responder.tick_tenant(org, creds, problems)


def _action(org, aid):  # noqa: ANN001, ANN202
    with SessionLocal() as s:
        set_tenant(s, org)
        a = s.get(SentinelAction, aid)
        res = list(s.execute(select(SentinelActionResult).where(
            SentinelActionResult.action_id == aid).order_by(SentinelActionResult.at)).scalars())
        return a, res


def test_executes_after_preflight_and_re_reads(org_a, fw, tmp_path):
    org = org_a[0]
    aid, inc_id, _ = _queued(org, fw)
    _tick(org, tmp_path)
    a, res = _action(org, aid)
    assert a.status == "applied" and a.attempts == 1 and a.expires_at > a.applied_at
    assert [m["ip"] for m in fw.members[LIST]] == ["203.0.113.9"]
    assert [r.phase for r in res] == ["preflight", "verify"]
    assert len(a.exec_checks) == 13 and all(c["phase"] == "execution" for c in a.exec_checks)
    first_write = next(i for i, r in enumerate(fw.requests) if r[0] != "GET")
    assert any("server-policy/policy" in r[1] for r in fw.requests[:first_write])  # verified first
    assert all(h and "s3cret" not in h for h in fw.auth_headers)          # encoded, never plain
    with SessionLocal() as s:
        set_tenant(s, org)
        assert s.get(SentinelIncident, inc_id).status == "verifying"


def test_list_not_referenced_by_profile_is_denied_with_no_write(org_a, fw, tmp_path):
    org = org_a[0]
    fw.profiles["wpp-web"]["ip-list-policy"] = "someone-elses-list"
    aid, _, _ = _queued(org, fw)
    _tick(org, tmp_path)
    a, res = _action(org, aid)
    assert a.status == "rejected" and "mechanism_verified" in a.detail
    assert "does not reference" in res[0].observed
    assert fw.writes() == [] and fw.members[LIST] == []


def test_list_without_native_block_period_is_denied(org_a, fw, tmp_path):
    org = org_a[0]
    fw.lists[LIST]["action"] = "deny"
    aid, _, _ = _queued(org, fw)
    _tick(org, tmp_path)
    a, _ = _action(org, aid)
    assert a.status == "rejected" and fw.writes() == []


def test_http_200_without_actual_block_is_a_failure(org_a, fw, tmp_path):
    org = org_a[0]
    fw.accept_but_drop = True
    aid, _, _ = _queued(org, fw)
    _tick(org, tmp_path)
    a, res = _action(org, aid)
    assert a.status == "failed" and "not in" in a.detail
    assert any(r.verdict == "apply_failed" for r in res)


def test_kill_switch_at_execution_time_refuses(org_a, fw, tmp_path):
    org = org_a[0]
    aid, _, _ = _queued(org, fw)
    settings(org, response_enabled=False)
    _tick(org, tmp_path)
    a, _ = _action(org, aid)
    assert a.status == "queued" and fw.writes() == []         # drain is a no-op while disarmed
    settings(org, response_enabled=True)
    with SessionLocal() as s:                                  # trusted after approval
        set_tenant(s, org)
        from veyrs.features.events.models import TrustedNetwork

        s.add(TrustedNetwork(organization_id=org, cidr="203.0.113.9/32", reason="authorised"))
        s.commit()
    _tick(org, tmp_path)
    a, _ = _action(org, aid)
    assert a.status == "rejected" and "trusted_source" in a.detail and fw.writes() == []


def test_effective_and_ineffective_verification_escalates_and_never_retries(org_a, fw, tmp_path):
    from events_support import audit_actions
    from veyrs.models.workflow import Notification

    org = org_a[0]
    aid, inc_id, _ = _queued(org, fw)
    now = time.time()
    ingest_waf(org, [waf_line(ts=now - 60 - i) for i in range(6)])   # 6 attacks before
    _tick(org, tmp_path)
    a, _ = _action(org, aid)
    assert a.status == "applied" and a.params["baseline_events"] == 6
    # the block changed nothing: the attacks continue after the action
    applied = dt.datetime.now(UTC) - dt.timedelta(minutes=10)
    with SessionLocal() as s:
        set_tenant(s, org)
        s.execute(update(SentinelAction).where(SentinelAction.id == aid).values(applied_at=applied))
        s.commit()
    ingest_waf(org, [waf_line(ts=applied.timestamp() + 30 + i) for i in range(5)])
    _tick(org, tmp_path)
    a, res = _action(org, aid)
    assert a.effect == "ineffective" and a.escalated
    assert res[-1].phase == "effect" and res[-1].effective is False
    with SessionLocal() as s:
        set_tenant(s, org)
        inc = s.get(SentinelIncident, inc_id)
        assert inc.status == "open" and "INEFFECTIVE" in inc.resolution_note
        notes = s.execute(select(Notification).where(
            Notification.organization_id == org,
            Notification.event == "sentinel.action_ineffective")).scalars().all()
        assert notes
        # never retried: the policy engine does not propose the same decision again
        again = service.propose(s, org, action_type="block_ip", incident=inc, target=inc.src_ip,
                                by="policy_engine")
        assert again.id == aid
    assert "sentinel.action.ineffective" in audit_actions(org, "sentinel.")
    writes = len(fw.writes())
    _tick(org, tmp_path)
    assert len(fw.writes()) == writes


def test_effective_when_traffic_stops_and_unknown_without_prior_events(org_a, fw, tmp_path):
    org = org_a[0]
    assert responder.classify(6, 0)[0] == "effective"
    assert responder.classify(6, 2)[0] == "partial"
    assert responder.classify(6, 5)[0] == "ineffective"
    assert responder.classify(0, 0)[0] == "unknown"            # never "success" without data
    assert responder.classify(None, 3)[0] == "unknown"


def test_a_failed_attempt_is_not_retried(org_a, fw, tmp_path):
    org = org_a[0]
    fw.fail_writes = True
    aid, _, _ = _queued(org, fw)
    _tick(org, tmp_path)
    a, _ = _action(org, aid)
    assert a.status == "failed" and a.attempts == 1
    fw.fail_writes = False
    with SessionLocal() as s:                                  # even if somebody re-queues it
        set_tenant(s, org)
        s.execute(update(SentinelAction).where(SentinelAction.id == aid).values(status="queued"))
        s.commit()
    _tick(org, tmp_path)
    a, _ = _action(org, aid)
    assert a.status == "failed" and "never retries" in a.detail and fw.members[LIST] == []


def test_ttl_rollback_is_independent_and_runs_with_the_kill_switch_off(org_a, fw, tmp_path):
    org = org_a[0]
    aid, _, _ = _queued(org, fw)
    _tick(org, tmp_path)
    assert fw.members[LIST]
    settings(org, response_enabled=False)                     # disarm mid-incident
    with SessionLocal() as s:
        set_tenant(s, org)
        s.execute(update(SentinelAction).where(SentinelAction.id == aid).values(
            expires_at=dt.datetime.now(UTC) - dt.timedelta(seconds=1)))
        s.commit()
    _tick(org, tmp_path)
    a, res = _action(org, aid)
    assert a.status == "expired" and fw.members[LIST] == []
    assert res[-1].phase == "rollback" and res[-1].verdict == "rolled_back"


def test_native_expiry_on_the_appliance_is_modelled(org_a, fw, tmp_path):
    org = org_a[0]
    aid, _, _ = _queued(org, fw)
    _tick(org, tmp_path)
    fw.expire_now()                         # the block-period lifted it while VEYRS was down
    with SessionLocal() as s:
        set_tenant(s, org)
        s.execute(update(SentinelAction).where(SentinelAction.id == aid).values(
            expires_at=dt.datetime.now(UTC) - dt.timedelta(seconds=1)))
        s.commit()
    deletes_before = [r for r in fw.writes() if r[0] == "DELETE"]
    _tick(org, tmp_path)
    a, _ = _action(org, aid)
    assert a.status == "expired" and "already absent" in a.detail
    assert [r for r in fw.writes() if r[0] == "DELETE"] == deletes_before


def test_operator_rollback_request_is_executed_by_the_responder(org_a, fw, tmp_path):
    org = org_a[0]
    aid, _, _ = _queued(org, fw)
    _tick(org, tmp_path)
    with SessionLocal() as s:
        set_tenant(s, org)
        service.request_rollback(s, org, s.get(SentinelAction, aid), actor="op", reason="FP")
        s.commit()
    assert fw.members[LIST]                 # the API moved a row; nothing touched the device
    _tick(org, tmp_path)
    a, _ = _action(org, aid)
    assert a.status == "rolled_back" and fw.members[LIST] == []


def test_responder_failure_device_unreachable(org_a, fw, tmp_path):
    org = org_a[0]
    aid, _, dev = _queued(org, fw)
    with SessionLocal() as s:
        set_tenant(s, org)
        s.get(SentinelDevice, dev).base_url = "http://127.0.0.1:9"   # nothing listens there
        s.commit()
    _tick(org, tmp_path)
    a, res = _action(org, aid)
    assert a.status == "rejected" and a.attempts == 1
    assert res[0].phase == "preflight" and "device error" in res[0].observed


def test_missing_credentials_or_bad_file_touch_nothing(org_a, fw, tmp_path):
    org = org_a[0]
    aid, _, _ = _queued(org, fw)
    creds, problems = credentials.load(cred_file(tmp_path, org, fw.url, refs=("other",)))
    responder.tick_tenant(org, creds, problems)
    a, _ = _action(org, aid)
    assert a.status == "rejected" and fw.requests == []


def test_capability_check_is_read_only_and_recorded(org_a, fw, tmp_path):
    org = org_a[0]
    dev = make_device(org, base_url=fw.url, capability_ok=None)
    with SessionLocal() as s:
        set_tenant(s, org)
        s.get(SentinelDevice, dev).capability_requested_at = dt.datetime.now(UTC)
        s.commit()
    _tick(org, tmp_path)
    with SessionLocal() as s:
        set_tenant(s, org)
        d = s.get(SentinelDevice, dev)
        assert d.capability["list"]["ok"] and d.capability["policies"]["pol-web"]["block_ip"]["ok"]
        assert d.capability_checked_at is not None
    assert fw.writes() == []


def test_raise_protection_moves_and_restores_the_read_profile(fw):
    client = fortiweb.FortiWebClient(fw.url, {"username": "u", "password": "p"})
    t = fortiweb.RaiseProtectionTransport(["wpp-hard"])
    assert t.preflight(client, {"policy": "pol-web"})[0]
    res = t.apply(client, {"policy": "pol-web"})
    assert res.ok and fw.policies["pol-web"]["web-protection-profile"] == "wpp-hard"
    assert t.rollback(client, res.handle).ok
    assert fw.policies["pol-web"]["web-protection-profile"] == "wpp-web"
    assert not t.rollback(client, {"policy": "pol-web", "previous": ""}).ok   # never unbinds


def test_fortigate_is_never_written():
    """No module of the package carries a FortiGate write path or a FortiGate client."""
    pkg = pathlib.Path(fortiweb.__file__).parent
    for f in pkg.glob("*.py"):
        text = f.read_text()
        assert "/api/v2/cmdb/firewall" not in text and "/api/v2/monitor" not in text, f.name
        assert "FortiGateClient" not in text, f.name
    feed_src = (pkg / "feed.py").read_text()
    assert "httpx" not in feed_src and "requests" not in feed_src


def test_credentials_file_permission_logic(tmp_path):
    p = tmp_path / "c.json"
    p.write_text('{"devices": {"a": {"username": "u", "password": "p"}}}')
    api_uid, api_gid = 4242, 4343

    def uid_of(name):  # noqa: ANN001, ANN202
        return api_uid if name == "veyrs" else None

    def groups(name):  # noqa: ANN001, ANN202
        return {api_gid}

    def fake_stat(mode, uid=0, gid=0):  # noqa: ANN001, ANN202
        real = os.stat(p)
        return os.stat_result((stat.S_IFREG | mode, real.st_ino, real.st_dev, 1, uid, gid,
                               real.st_size, 0, 0, 0))

    kw = {"uid_of": uid_of, "groups_of": groups}
    assert credentials.check_file(str(p), stat_fn=lambda _: fake_stat(0o600), **kw) == []
    assert credentials.check_file(str(p), stat_fn=lambda _: fake_stat(0o400), **kw) == []
    # group-readable by the API user's group
    probs = credentials.check_file(str(p), stat_fn=lambda _: fake_stat(0o640, gid=api_gid), **kw)
    assert any("group or others" in x for x in probs) and any("could read" in x for x in probs)
    # world-readable
    assert credentials.check_file(str(p), stat_fn=lambda _: fake_stat(0o604), **kw)
    # owned by the API user
    probs = credentials.check_file(str(p), stat_fn=lambda _: fake_stat(0o600, uid=api_uid), **kw)
    assert any("owned by the API user" in x for x in probs)
    # the process itself runs as the API user
    assert credentials.process_problems(euid=api_uid, uid_of=uid_of)
    assert credentials.process_problems(euid=0, uid_of=uid_of) == []
    # a refused file yields no credentials at all
    os.chmod(p, 0o644)
    creds, problems = credentials.load(str(p), api_user="nobody-such-user")
    assert creds == {} and problems
    os.chmod(p, 0o600)
    creds, problems = credentials.load(str(p), api_user="nobody-such-user")
    assert problems == [] and "a" in creds
    assert credentials.load(str(tmp_path / "absent.json"))[1]


def test_module_off_tick_does_nothing(org_a, fw, tmp_path):
    org = org_a[0]
    aid, _, _ = _queued(org, fw)
    enable(False)
    out = responder.tick(cred_path=cred_file(tmp_path, org, fw.url), cred_kw={"api_user": "nobody-such-user"})
    assert out.get("skipped") == "module_disabled" and fw.requests == []
    a, _ = _action(org, aid)
    assert a.status == "queued"
