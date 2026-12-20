"""EASM discovery engine and agent built-in tool, against LOCAL fake services only.

The scope boundary is tested at both enforcement points:
* the engine (`ScopeGuard` + `Net`): an out-of-scope name is never queried, an
  out-of-scope address is never connected to, whatever DNS or CT say;
* the agent (`run_builtin_job`): a job whose target is outside the agent's
  local allowlist never builds an engine, and derived targets the local
  allowlist does not cover are never probed even when the server scope would.
"""
from __future__ import annotations

import datetime as dt
import json

import pytest

from easm_support import (
    FakeDNS, FakeHTTP, FakeTCP, ct_body, load_agent, load_engine, make_cert, tls_server_context,
)

E = load_engine()
DOMAIN = "corp.example.com"


@pytest.fixture(autouse=True)
def _no_internet(monkeypatch):
    """Belt and braces: no engine built here may default to a real endpoint."""
    monkeypatch.setattr(E, "CLOUD_ENDPOINTS", {})
    monkeypatch.setattr(E, "CT_URL", "http://127.0.0.1:9/")


def _engine(scope, params=None, *, dns, ct=None, cloud=None, local=None):  # noqa: ANN001, ANN202
    # Never the internet: without a local fake, cloud hints are off and point nowhere.
    base = {"qps": 50, "max_qps": 200, "timeout": 2} if cloud else {"qps": 50, "max_qps": 200, "timeout": 2, "cloud": False}
    return E.Engine(scope, {**base, **(params or {})},
                    local_check=local, resolvers=[dns.address],
                    ct_url=f"http://127.0.0.1:{ct.port}/" if ct else "http://127.0.0.1:9/",
                    cloud_endpoints=cloud or {}, banner_wait=0.2,
                    limiter=E.Limiter(1000, 1000))


@pytest.fixture()
def fakes(tmp_path):
    cert, key, der = make_cert(tmp_path, [f"app.{DOMAIN}", f"www.{DOMAIN}"])
    web = FakeHTTP({
        "/": (200, {"Server": "nginx/1.25.3", "Set-Cookie": "grafana_session=x"},
              b"<html><head><title>Grafana</title></head><body class='grafana-app'></body></html>"),
        "/favicon.ico": (200, {"Content-Type": "image/x-icon"}, b"\x00\x01icon-bytes"),
        "/files/": (200, {}, b"<title>Index of /files</title>"),
    })
    listing = FakeHTTP({"/": (200, {"Server": "Apache/2.4.58"},
                              b"<html><title>Index of /</title><body>..</body></html>")})
    tls = FakeHTTP({"/": (200, {"Server": "nginx"}, b"<title>App</title>")},
                   tls_context=tls_server_context(cert, key))
    redis = FakeTCP(reply=b"+PONG\r\n")
    ct = FakeHTTP({"/": (200, {"Content-Type": "application/json"},
                         ct_body([f"app.{DOMAIN}", f"*.{DOMAIN}", "evil.example.net",
                                  f"excluded.{DOMAIN}", f"ct-only.{DOMAIN}"]))})
    cloud = FakeHTTP({"*": (404, {}, b"")}, head_status={"/s3/example": 200, "/s3/corp-example-backup": 403})
    dns = FakeDNS({
        DOMAIN: {"A": ["127.0.0.1"], "MX": ["10 mail.corp.example.com"],
                 "TXT": ["veyrs-verify=token-abcdefgh", "v=spf1 -all"],
                 "CAA": ["0 issue ca.example.net"], "NS": ["ns1.example.net"]},
        f"www.{DOMAIN}": {"A": ["127.0.0.1"]},
        f"app.{DOMAIN}": {"CNAME": ["edge.example.net"]},
        "edge.example.net": {"A": ["127.0.0.1"]},
        f"vpn.{DOMAIN}": {"A": ["127.0.0.2"]},           # loopback, NOT in the scope CIDR
        f"excluded.{DOMAIN}": {"A": ["127.0.0.1"]},
        "evil.example.net": {"A": ["127.0.0.1"]},
    })
    yield {"web": web, "listing": listing, "tls": tls, "redis": redis, "ct": ct, "cloud": cloud,
           "dns": dns, "der": der}
    for s in (web, listing, tls, redis, ct, cloud):
        s.close()
    dns.close()


def _scope(**extra):  # noqa: ANN003, ANN202
    return {"domains": [DOMAIN], "cidrs": ["127.0.0.1/32"],
            "exclusions": [f"excluded.{DOMAIN}"], **extra}


# --------------------------------------------------------------------------
# building blocks
# --------------------------------------------------------------------------
def test_dns_client_reads_every_record_type(fakes):
    dns = fakes["dns"]
    rcode, answers = E.resolve(DOMAIN, "MX", [dns.address])
    assert rcode == 0 and answers[0]["value"] == "10 mail.corp.example.com"
    _, txt = E.resolve(DOMAIN, "TXT", [dns.address])
    assert {a["value"] for a in txt} == {"veyrs-verify=token-abcdefgh", "v=spf1 -all"}
    _, caa = E.resolve(DOMAIN, "CAA", [dns.address])
    assert caa[0]["value"] == "0 issue ca.example.net"
    _, chain = E.resolve(f"app.{DOMAIN}", "A", [dns.address])
    assert [(a["type"], a["value"]) for a in chain] == [("CNAME", "edge.example.net"),
                                                        ("A", "127.0.0.1")]
    assert E.resolve(f"nope.{DOMAIN}", "A", [dns.address])[0] == 3
    assert E.resolve(DOMAIN, "A", [("127.0.0.1", 9)], timeout=0.3)[0] == -1


def test_murmur3_matches_the_reference_vectors():
    assert E.murmur3_32(b"") == 0
    assert E.murmur3_32(b"foo") == -156908512
    assert E.murmur3_32(b"hello") == 613153351
    assert isinstance(E.favicon_hash(b"\x00\x01"), int)


def test_certificate_parser_describes_rsa_and_ec(tmp_path):
    _, _, der = make_cert(tmp_path, [f"a.{DOMAIN}", f"b.{DOMAIN}"], days_valid=10, days_ago=2)
    info = E.parse_certificate(der)
    assert "parse_error" not in info, info
    assert info["subject"]["CN"] == f"a.{DOMAIN}" and info["issuer"]["O"] == "Example Test CA"
    assert info["san"] == [f"a.{DOMAIN}", f"b.{DOMAIN}"] and info["san_ips"] == ["127.0.0.1"]
    assert (info["key_type"], info["key_bits"]) == ("RSA", 2048)
    assert info["signature_algorithm"] == "sha256WithRSAEncryption" and not info["weak_signature"]
    assert info["self_signed"] is True
    days = (dt.datetime.fromisoformat(info["not_after"]) - dt.datetime.now(dt.timezone.utc)).days
    assert 6 <= days <= 8
    _, _, der_ec = make_cert(tmp_path, [f"ec.{DOMAIN}"], ec=True)
    ec = E.parse_certificate(der_ec)
    assert (ec["key_type"], ec["key_bits"], ec["signature_algorithm"]) == \
        ("EC", 256, "ecdsa-with-SHA256")
    assert E.name_matches_cert(f"b.{DOMAIN}", info) and not E.name_matches_cert(DOMAIN, info)
    assert "parse_error" in E.parse_certificate(b"\x30\x03garbage")


def test_params_and_scope_are_clamped_never_trusted():
    p = E.clamp_params({"qps": 1e9, "concurrency": 999, "max_hosts": -5, "timeout": "x",
                        "ports": list(range(1, 200)) + ["22; rm -rf /"], "http_paths": "../../",
                        "verify_token": "bad token!", "shell": "sh -c id"})
    assert p["qps"] == 50.0 and p["concurrency"] == 32 and p["max_hosts"] == 1
    assert p["timeout"] == 4.0 and len(p["ports"]) == 64 and p["http_paths"] == "light"
    assert p["verify_token"] == "" and "shell" not in p
    s = E.clamp_scope({"domains": ["Corp.Example.com.", "*.x.example.com", "not a name", "1.2"],
                       "cidrs": ["10.0.0.0/8", "198.51.100.0/24", "bogus"],
                       "cloud_patterns": ["corp-*", "bad pattern!"]})
    assert s["domains"] == ["corp.example.com", "x.example.com"]
    assert s["cidrs"] == ["198.51.100.0/24"]          # a /8 is refused outright
    assert s["cloud_patterns"] == ["corp-*"]


def test_scope_guard_rules(monkeypatch):
    g = E.ScopeGuard({"domains": [DOMAIN], "cidrs": ["198.51.100.0/28"],
                      "exclusions": ["dev.corp.example.com", "198.51.100.5/32"]})
    assert g.name_allowed(DOMAIN) and g.name_allowed(f"a.b.{DOMAIN}")
    assert not g.name_allowed("corp.example.com.evil.example.net")
    assert not g.name_allowed("notcorp.example.com")
    assert not g.name_allowed(f"dev.{DOMAIN}")                      # exclusion
    assert g.ip_allowed("198.51.100.3") and not g.ip_allowed("198.51.100.5")
    assert not g.ip_allowed("198.51.100.20")                        # outside the CIDR
    assert not g.ip_allowed("198.19.2.3", via=f"www.{DOMAIN}")        # private, resolved
    assert not g.ip_allowed("169.254.169.254", via=f"www.{DOMAIN}")
    monkeypatch.setattr(E, "_is_public", lambda a: str(a).startswith("203.0.113."))
    assert g.ip_allowed("203.0.113.7", via=f"www.{DOMAIN}")         # public, from an in-scope name
    assert not g.ip_allowed("203.0.113.7", via="www.example.net")   # from an out-of-scope name
    assert not g.ip_allowed("203.0.113.7")                          # no name speaks for it
    strict = E.ScopeGuard({"domains": [DOMAIN], "allow_resolved_addresses": False})
    assert not strict.ip_allowed("203.0.113.7", via=f"www.{DOMAIN}")
    local = E.ScopeGuard({"domains": [DOMAIN]}, local_check=lambda t: t == DOMAIN)
    assert local.name_allowed(DOMAIN) and not local.name_allowed(f"www.{DOMAIN}")
    assert {r["reason"] for r in local.refused} == {"outside the agent's local allowlist"}


def test_limiter_paces_each_target():
    clock = {"t": 0.0}
    slept: list[float] = []

    def sleep(d):  # noqa: ANN001, ANN202
        slept.append(d)
        clock["t"] += d

    lim = E.Limiter(2.0, 100.0, clock=lambda: clock["t"], sleep=sleep)
    for _ in range(3):
        lim.wait("198.51.100.1")
    lim.wait("198.51.100.2")
    assert slept[:2] == [0.5, 0.5]                    # 2 qps on one target
    assert sum(slept) < 1.1                           # another target is not held back by much


# --------------------------------------------------------------------------
# a full run
# --------------------------------------------------------------------------
def test_full_run_against_local_fakes(fakes, monkeypatch):
    f = fakes
    redis_port = f["redis"].port
    monkeypatch.setitem(E.HANDSHAKES, redis_port, E._redis)
    eng = _engine(_scope(), {"ports": [f["web"].port, f["listing"].port, f["tls"].port, redis_port],
                             "http_paths": "light", "verify_token": "token-abcdefgh"},
                  dns=f["dns"], ct=f["ct"],
                  cloud={"aws_s3": f"http://127.0.0.1:{f['cloud'].port}/s3/{{name}}"})
    doc = eng.run("full")
    json.dumps(doc, default=str)                       # the document is serialisable
    names = {h["name"] for h in doc["hosts"]}
    assert {DOMAIN, f"www.{DOMAIN}", f"app.{DOMAIN}", f"ct-only.{DOMAIN}", "127.0.0.1"} <= names
    assert "evil.example.net" not in names and f"excluded.{DOMAIN}" not in names
    app = next(h for h in doc["hosts"] if h["name"] == f"app.{DOMAIN}")
    assert "ct" in app["sources"] and app["records"]["CNAME"] == ["edge.example.net"]
    vpn = next(h for h in doc["hosts"] if h["name"] == f"vpn.{DOMAIN}")
    assert vpn["ips"] == [] and vpn["private_ips"] == ["127.0.0.2"]   # recorded, never probed
    assert doc["verification"][0]["records"] == ["veyrs-verify=token-abcdefgh"]

    by_port = {s["port"]: s for s in doc["services"]}
    grafana = by_port[f["web"].port]
    assert grafana["service"] == "http" and grafana["http"]["title"] == "Grafana"
    assert {t["name"] for t in grafana["technologies"]} >= {"nginx", "Grafana"}
    assert grafana["admin_interfaces"][0]["product"] == "Grafana"
    assert isinstance(grafana["http"]["favicon_hash"], int)
    assert by_port[f["listing"].port]["http"]["directory_listing"] is True
    tls = by_port[f["tls"].port]
    assert tls["service"] == "https" and tls["tls"]["version"].startswith("TLS")
    cert = next(c for c in doc["certificates"] if c["sha256"] == tls["tls"]["certificate"])
    assert f"app.{DOMAIN}" in cert["san"] and cert["self_signed"]
    redis = by_port[redis_port]
    assert redis["service"] == "redis" and redis["exposure"] == {"kind": "redis", "auth": "none"}

    checks = {x["check_id"] for x in doc["findings"]}
    assert {"easm-exposed-redis", "easm-admin-interface", "easm-directory-listing",
            "easm-tls-self-signed", "easm-dns-private-address",
            "easm-cloud-public-bucket"} <= checks
    assert next(x for x in doc["findings"] if x["check_id"] == "easm-exposed-redis")["severity"] \
        == "critical"
    assert {(c["name"], c["status"]) for c in doc["cloud"]} >= {("example", "public"),
                                                                ("corp-example-backup", "exists")}

    # The boundary: every connection went to the authorized address, and no
    # out-of-scope name was ever asked about.
    assert {ip for ip, _port, _via in eng.net.log} == {"127.0.0.1"}
    queried = {n for n, _t in f["dns"].queries}
    assert "evil.example.net" not in queried and f"excluded.{DOMAIN}" not in queried
    assert "edge.example.net" not in queried       # a CNAME target is not a new scope
    refused = {r["target"] for r in doc["refused"]}
    assert f"excluded.{DOMAIN}" in refused
    assert not any(ip == "127.0.0.2" for ip, _p, _v in eng.net.log)


def test_out_of_scope_targets_are_never_probed_by_the_engine(fakes):
    f = fakes
    # Scope = the name only, no CIDR: its loopback address is not public, so
    # NOTHING may be connected to, whatever the name resolves to.
    eng = _engine({"domains": [DOMAIN]}, {"ports": [f["web"].port], "ct": False, "brute": False},
                  dns=f["dns"])
    doc = eng.run("full")
    assert eng.net.log == [] and doc["services"] == []
    apex = next(h for h in doc["hosts"] if h["name"] == DOMAIN)
    assert apex["ips"] == [] and apex["private_ips"] == ["127.0.0.1"]
    # And with the CIDR but a local allowlist that says no: still nothing.
    eng2 = _engine(_scope(), {"ports": [f["web"].port], "ct": False, "brute": False},
                   dns=f["dns"], local=lambda t: False)
    doc2 = eng2.run("full")
    assert eng2.net.log == [] and doc2["hosts"] == []
    # A direct attempt through Net is refused before a socket exists.
    with pytest.raises(E.OutOfScope):
        eng.net.connect("127.0.0.1", f["web"].port)
    with pytest.raises(E.OutOfScope):
        eng.net.passive("http://198.51.100.9/anything")


def test_verify_profile_only_reads_the_txt_record(fakes):
    f = fakes
    eng = _engine({"domains": [DOMAIN]}, {"ports": [f["web"].port]}, dns=f["dns"], ct=f["ct"])
    doc = eng.run("verify")
    assert doc["verification"] == [{"domain": DOMAIN, "rcode": 0,
                                    "records": ["veyrs-verify=token-abcdefgh"]}]
    assert f["dns"].queries == [(DOMAIN, "TXT")] and eng.net.log == [] and f["ct"].paths == []


def test_cloud_hints_never_fall_back_to_real_endpoints(fakes):
    eng = _engine({"domains": [DOMAIN]}, {"cloud": True}, dns=fakes["dns"], cloud={})
    assert eng.cloud_endpoints == {} and eng.cloud_candidates() == []
    denied = E.Engine({"domains": [DOMAIN]}, {"cloud": True}, local_check=lambda t: False,
                      resolvers=[fakes["dns"].address], cloud_endpoints={"aws_s3": "http://127.0.0.1:9/{name}"})
    assert denied.cloud_candidates() == []          # a domain the agent may not touch derives nothing


def test_kill_stops_the_run(fakes):
    f = fakes
    eng = _engine(_scope(), {"ports": [f["web"].port]}, dns=f["dns"])
    eng.kill()
    doc = eng.run("full")
    assert doc["cancelled"] is True and eng.net.log == []


# --------------------------------------------------------------------------
# the agent
# --------------------------------------------------------------------------
class _Client:
    def __init__(self):
        self.failed, self.submitted, self.events_sent = [], [], []

    def events(self, job_id, lease, events):  # noqa: ANN001, ANN201
        self.events_sent.extend(events)

    def extend(self, job_id, lease):  # noqa: ANN001, ANN201
        return None

    def fail(self, job_id, lease, error, *, requeue=True):  # noqa: ANN001, ANN201
        self.failed.append((error, requeue))

    def submit(self, job_id, lease, payload, *, scanner, exit_code, filename, stats=None):  # noqa: ANN001, ANN201
        self.submitted.append({"payload": json.loads(payload), "scanner": scanner,
                               "exit_code": exit_code, "stats": stats})
        return {"state": "succeeded"}


def test_agent_declares_the_builtin_only_with_the_engine():
    agent = load_agent()
    declared = {t["name"]: t for t in agent.declared_tools()}
    assert declared["easm"]["parser"] == "easm"
    assert set(declared["easm"]["profiles"]) == set(E.PROFILES)
    assert "easm" not in agent.TOOLS               # never an argv-built subprocess tool


def test_agent_refuses_a_job_outside_its_local_allowlist(monkeypatch):
    agent = load_agent()
    built = []
    monkeypatch.setattr(agent.BUILTINS["easm"], "run", lambda *a: built.append(a))
    client = _Client()
    job = {"id": "00000000-0000-0000-0000-000000000001", "tool": "easm",
           "target": "other.example.org", "profile": "full",
           "params": {"scope": {"domains": ["other.example.org"]}}}
    agent.run_job(client, job, "lease", [f"*.{DOMAIN}", DOMAIN], timeout=60)
    assert built == [] and client.submitted == []
    assert client.failed and client.failed[0][1] is False and "local allowlist" in client.failed[0][0]
    client2 = _Client()
    agent.run_job(client2, {**job, "target": DOMAIN, "profile": "rm -rf"}, "lease", [DOMAIN],
                  timeout=60)
    assert built == [] and "profile" in client2.failed[0][0]


def test_agent_never_probes_derived_targets_its_operator_did_not_allow(fakes, monkeypatch):
    f = fakes
    agent = load_agent()
    engines = []
    original = agent._easm_run

    def capture(*a):  # noqa: ANN002, ANN202
        eng = original(*a)
        eng.banner_wait = 0.2
        eng.ct_url = f"http://127.0.0.1:{f['ct'].port}/"
        eng.net.passive_hosts = {"127.0.0.1"}
        engines.append(eng)
        return eng

    monkeypatch.setattr(agent.BUILTINS["easm"], "run", capture)
    monkeypatch.setattr(agent, "RESOLVERS", [f"127.0.0.1:{f['dns'].port}"])
    client = _Client()
    # The SERVER scope is the whole domain and the loopback CIDR; this agent's
    # operator allows the apex name and the address only -- not *.corp.example.com.
    job = {"id": "00000000-0000-0000-0000-000000000002", "tool": "easm", "target": DOMAIN,
           "profile": "full",
           "params": {"scope": _scope(), "ports": [f["web"].port], "qps": 50, "cloud": False}}
    agent.run_job(client, job, "lease", [DOMAIN, "127.0.0.1/32"], timeout=120)
    assert client.failed == [], client.failed
    (sub,) = client.submitted
    assert sub["scanner"] == "easm" and sub["payload"]["format"] == "veyrs-easm"
    names = {h["name"] for h in sub["payload"]["hosts"]}
    assert DOMAIN in names and not any(n.endswith("." + DOMAIN) for n in names)
    queried = {n for n, _t in f["dns"].queries}
    assert not any(n.endswith("." + DOMAIN) for n in queried), queried
    assert {ip for ip, _p, _v in engines[0].net.log} <= {"127.0.0.1"}
    assert sub["stats"]["easm"]["refused"] >= 1
