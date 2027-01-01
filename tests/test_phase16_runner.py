"""Phase 16: the reference agent runner's safety-critical logic.

The runner is not part of the backend package (it ships as one standalone file
an operator drops on a jump host), so it is loaded by path. Only the parts that
would be a security incident if they were wrong are tested here:

* argv construction - the server's `params` must never become arbitrary flags;
* the local allowlist - the second of the two authorisations, and the only one
  that still holds if VEYRS itself is compromised.

There is deliberately no test that shells out to a real scanner: that would
test nmap, not VEYRS.
"""
from __future__ import annotations

import importlib.util
import pathlib

import pytest

RUNNER = (pathlib.Path(__file__).resolve().parents[1]
          / "integrations" / "veyrs-agent" / "veyrs_agent.py")


def _load():
    spec = importlib.util.spec_from_file_location("veyrs_agent", RUNNER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def runner():
    assert RUNNER.exists(), f"reference agent missing at {RUNNER}"
    return _load()


# ---------------------------------------------------------------------------
# argv construction
# ---------------------------------------------------------------------------
def test_server_params_cannot_inject_flags(runner):
    """A hostile server sends extra keys and shell metacharacters. Neither
    reaches the argv: unknown keys are dropped, and the target is a single
    element in a list passed to a shell-less exec."""
    argv = runner.build_nuclei(
        "app.example.com; rm -rf /",
        "quick",
        {"rate_limit": 10, "extra_args": "--interactsh-server evil.example",
         "templates": "/etc/passwd", "output": "/etc/shadow"},
        "/tmp/out.jsonl",
    )
    assert "--interactsh-server" not in argv
    assert "/etc/passwd" not in argv and "/etc/shadow" not in argv
    # The metacharacters survive as ONE argv element - which is exactly why
    # shell=False matters: they are a hostname, not a command separator.
    assert "app.example.com; rm -rf /" in argv
    assert argv.count("-output") == 1 and argv[argv.index("-output") + 1] == "/tmp/out.jsonl"


def test_numeric_knobs_are_clamped_not_trusted(runner):
    fast = runner.build_nuclei("h", None, {"rate_limit": 10 ** 9}, "/tmp/o")
    assert fast[fast.index("-rate-limit") + 1] == "1000"
    slow = runner.build_nuclei("h", None, {"rate_limit": -5}, "/tmp/o")
    assert slow[slow.index("-rate-limit") + 1] == "1"
    junk = runner.build_nuclei("h", None, {"rate_limit": "; reboot"}, "/tmp/o")
    assert junk[junk.index("-rate-limit") + 1] == "150"


def test_every_registered_tool_writes_only_to_the_agents_own_temp_file(runner):
    for name, tool in runner.TOOLS.items():
        argv = tool.build("target.example.com", "quick", {}, "/tmp/veyrs-out")
        assert isinstance(argv, list) and all(isinstance(a, str) for a in argv), name
        assert argv[0] == tool.binary, name
        assert "/tmp/veyrs-out" in argv, f"{name} must write to the path the agent chose"


# ---------------------------------------------------------------------------
# local allowlist
# ---------------------------------------------------------------------------
def test_local_allowlist_is_deny_by_default(runner):
    assert runner.locally_allowed("app.example.com", []) is False
    assert runner.locally_allowed("", ["*"]) is False


@pytest.mark.parametrize("target,rules,expected", [
    ("app.example.com", ["*.example.com"], True),
    ("app.example.com", ["*.other.com"], False),
    ("https://app.example.com:8443/x", ["*.example.com"], True),
    ("198.19.6.10", ["198.19.6.0/24"], True),
    ("198.19.7.10", ["198.19.6.0/24"], False),
    # A name never matches a network rule: the DNS-rebinding guard, mirrored
    # from the server so both halves agree.
    ("app.example.com", ["198.19.6.0/24"], False),
    ("127.0.0.1", ["0.0.0.0/0"], False),
    ("169.254.169.254", ["169.254.0.0/16"], False),
    ("169.254.169.254", ["169.254.169.254"], True),
])
def test_local_allowlist_cases(runner, target, rules, expected):
    assert runner.locally_allowed(target, rules) is expected


def test_target_host_parsing_matches_the_server(runner):
    from veyrs.services import agents as agent_service

    for target in ("https://app.example.com:8443/x?y=1", "app.example.com:443",
                   "198.19.6.10", "[2001:db8::1]:443", "app.example.com"):
        assert runner.target_host(target) == agent_service.split_target(target)[0], target


def test_the_runner_refuses_to_start_without_a_local_allowlist(runner, capsys):
    code = runner.main(["--url", "https://veyrs.invalid", "--token", "veyrsagent_a_b",
                        "--allow", "", "--once"])
    assert code == 2
    assert "VEYRS_AGENT_ALLOW" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# Active scanning off: back off on the claim, log the state change once
# ---------------------------------------------------------------------------
def test_console_rules_need_this_machine_to_ask_for_them(runner):
    envelope = {"allowed_targets": ["192.0.2.0/24", "*.example.com"]}
    assert runner.rules_for(["198.19.6.0/24"], envelope) == ["198.19.6.0/24"]
    rules = runner.rules_for(["198.19.6.0/24", "@console"], envelope)
    assert rules == ["198.19.6.0/24", "192.0.2.0/24", "*.example.com"]
    assert runner.locally_allowed("https://shop.example.com", rules)
    assert not runner.locally_allowed("203.0.113.9", rules)
    # An older server sends no list: nothing is allowed.
    assert not runner.locally_allowed("192.0.2.9", runner.rules_for(["@console"], {}))


def _standby_loop(runner, monkeypatch, capsys, *, refused: int, beat_says_on_at: float | None = None):
    """Drive main() against a fake server on a virtual clock; returns claim times."""
    clock = [0.0]
    monkeypatch.setattr(runner.time, "time", lambda: clock[0])
    monkeypatch.setattr(runner.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s))
    monkeypatch.setattr(runner, "declared_tools", lambda: [])
    claims: list[float] = []

    class FakeClient:
        def __init__(self, *a, **k):
            pass

        def heartbeat(self, tools, console_targets):
            on = beat_says_on_at is not None and clock[0] >= beat_says_on_at
            return {"status": "idle", "active_scanning": on}

        def claim(self):
            claims.append(clock[0])
            if len(claims) <= refused:
                raise runner.ApiError("POST /agents/self/jobs/claim -> 403: active scanning is "
                                      "disabled for this organization", 403, "scanning-disabled")
            if len(claims) > refused + 1:
                raise KeyboardInterrupt
            return None

    monkeypatch.setattr(runner, "Client", FakeClient)
    assert runner.main(["--url", "https://veyrs.example", "--token", "t", "--allow", "*",
                        "--poll", "15", "--resolvers", "/nonexistent"]) == 0
    return claims, capsys.readouterr().out


def test_the_agent_backs_off_while_scanning_is_disabled(runner, monkeypatch, capsys):
    claims, out = _standby_loop(runner, monkeypatch, capsys, refused=10)
    gaps = [round(b - a) for a, b in zip(claims, claims[1:])]
    assert gaps[:10] == [15, 30, 60, 120, 240, 480, 900, 900, 900, 900], gaps
    assert out.count("active scanning is disabled") == 1, out      # once, not per poll
    assert out.count("enabled again") == 1, out
    assert "api error" not in out
    # Back to the normal poll after a successful claim.
    assert gaps[10] == 15


def test_a_heartbeat_saying_scanning_is_on_ends_the_wait(runner, monkeypatch, capsys):
    claims, _ = _standby_loop(runner, monkeypatch, capsys, refused=8, beat_says_on_at=1000)
    # The 7th claim is at t=945 (15+30+...+480) and would wait 900 s; the first
    # heartbeat after t=1000 (they keep their 60 s pace) ends that wait instead.
    assert claims[6] == 945
    assert 1000 <= claims[7] <= 1000 + 60 + 15


def test_older_servers_scanning_refusal_is_recognised_by_its_message(runner):
    old = runner.ApiError("POST /agents/self/jobs/claim -> 403: active scanning is disabled "
                          "for this organization, so claiming a scan job is refused", 403)
    assert old.scanning_disabled
    assert not runner.ApiError("POST /agents/self/jobs/claim -> 403: agent is disabled", 403).scanning_disabled
    assert not runner.ApiError("transport error").scanning_disabled


# ---------------------------------------------------------------------------
# AUD-10: the runner's upstream_version is a deliberate copy (the runner is
# standard-library only); the two must give the same answer.
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("raw", [
    None, "", "   ", "1.24.0", "1:1.24.0-2ubuntu7.1", "1:9.2p1-2+deb12u10", "1.22.1-9+deb12u9",
    "4.9.6-150600.3.1", "2.0.0~rc1-1", "3.0.2+dfsg-1", "1.2.3-r0", "0:5.1-6.el9",
    "7.88.1-10+deb12u5", "  1:2.3.4-5 ", "1:", "-1", "20230311git5e5f5a3-1",
])
def test_the_runner_and_the_server_reduce_versions_alike(runner, raw):
    from veyrs.services.versions import upstream_version
    assert runner.upstream_version(raw) == upstream_version(raw), raw
