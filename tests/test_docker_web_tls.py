"""0.57.0 -- the web certificate on a DOCKER install.

Before 0.57.0 a Docker stack stored the certificate and never served it: no
root timer, no Docker socket, and the page said "Installing..." forever. Now:

* the `tls` compose service renders the active certificate into the
  `veyrs-tls` volume and probes console:8443 (``web_tls.sync_container``);
* the console container copies the set into its own tmpfs, runs ``nginx -t``,
  and only then reloads (``docker/console-tls-watch.sh``) -- tested here
  against a REAL nginx: a refused set is never loaded;
* the host publishes the port only when VEYRS_HTTPS_BIND is set
  (``docker/compose.https.yaml``), and the console can ask the host updater to
  set it (``POST /admin/web-certificate/publish`` -> ``publish_https`` in
  ``scripts/veyrs-docker-updater.sh``), which refuses a busy port and rolls back.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import signal
import socket
import ssl
import subprocess
import time
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from tests.test_web_tls import NGINX, _clean, _platform_admin, _ready, pki, trust_root  # noqa: F401
from veyrs.db import SessionLocal
from veyrs.models.web_tls import WebTlsNode
from veyrs.services import updates
from veyrs.services import web_tls as wt

ROOT = Path(__file__).resolve().parents[1]
DOCKER = ROOT / "docker"
WATCHER = DOCKER / "console-tls-watch.sh"
UPDATER = ROOT / "scripts" / "veyrs-docker-updater.sh"
NOW = dt.datetime.now(dt.timezone.utc)


def _activate(pki, names=("veyrs-t.example.com",)):
    trust_root(pki)
    row = _ready(pki, names)
    with SessionLocal() as s:
        wt.activate(s, row.id, "t")
        s.commit()
    return row


def _status(tls: Path, state="ok", age=0, detail="loaded"):
    at = int(NOW.timestamp()) - age
    (tls / wt.CONSOLE_STATUS_FILE).write_text(
        f"at={at}\nstate={state}\nversion=1.28.0\nloaded=x\ndetail={detail}\n")


def _node():
    with SessionLocal() as s:
        n = s.get(WebTlsNode, wt.CONTAINER_NODE)
        return None if n is None else (n.state, n.detail, n.nginx_version)


# ---------------------------------------------------------------- render ---
def test_the_container_set_listens_on_8443_from_the_console_tmpfs(pki, tmp_path):
    row = _activate(pki)
    with SessionLocal() as s:
        active = wt.active(s)
        files = wt.render_container(active, {"redirect_http": True}, tmp_path, None)
    listen = files["nginx/listen.conf"][0].decode()
    assert "listen 8443 ssl;" in listen and "http2 on;" in listen
    # nginx loads the TESTED copy in its own tmpfs, never the shared volume
    assert "ssl_certificate     /tmp/veyrs-tls/server.crt;" in listen
    assert str(tmp_path) not in listen
    # the console is uid 101, the writer 10001: group-readable, nothing more
    assert files["server.key"][1] == 0o640
    # no redirect while HTTPS is not published: it would send browsers nowhere
    assert "nginx/redirect.conf" not in files
    assert row.cert_fingerprint


@pytest.mark.parametrize("bind,suffix", [(("0.0.0.0", 443), "https://$host$request_uri"),
                                         (("0.0.0.0", 8443), "https://$host:8443$request_uri")])
def test_the_redirect_goes_to_the_published_port_and_spares_loopback(pki, tmp_path, bind, suffix):
    _activate(pki)
    with SessionLocal() as s:
        files = wt.render_container(wt.active(s), {"redirect_http": True}, tmp_path, bind)
    redirect = files["nginx/redirect.conf"][0].decode()
    assert f"return 301 {suffix};" in redirect
    assert "if ($remote_addr = 127.0.0.1)" in redirect      # the image HEALTHCHECK
    assert "healthz|readyz" in redirect


@pytest.mark.parametrize("value,parsed", [("0.0.0.0:443", ("0.0.0.0", 443)), ("127.0.0.1:8443", ("127.0.0.1", 8443)),
                                          ("", None), ("443", None), ("999.1.1.1:443", None),
                                          ("0.0.0.0:0", None), ("0.0.0.0:70000", None), ("host:443", None)])
def test_https_bind_is_parsed_strictly(value, parsed):
    assert wt.parse_https_bind(value) == parsed


# ------------------------------------------------------------------ sync ---
def _sync(tmp_path, bind="", served=None, **kw):
    return wt.sync_container(tls_dir=tmp_path, bind_value=bind, probe=lambda sni: served, **kw)


def test_without_a_certificate_the_stack_is_http_only(tmp_path):
    _status(tmp_path)
    assert _sync(tmp_path)["state"] == "off"
    assert _node()[0] == "off"
    assert not (tmp_path / "nginx" / "listen.conf").exists()


def test_an_old_console_image_is_named_not_waited_for(pki, tmp_path):
    _activate(pki)
    res = _sync(tmp_path)                              # no console-status at all
    assert res["state"] == "not_configured" and "0.57.0" in res["detail"]
    assert (tmp_path / "server.crt").is_file()          # the files are written anyway
    _status(tmp_path, age=wt.CONSOLE_STATUS_MAX_AGE + 5)  # a watcher that stopped
    assert _sync(tmp_path)["state"] == "not_configured"


def test_a_refused_set_is_reported_with_what_nginx_said(pki, tmp_path):
    _activate(pki)
    _status(tmp_path, state="error", detail="SSL_CTX_use_PrivateKey failed (key values mismatch)")
    res = _sync(tmp_path)
    assert res["state"] == "error" and "key values mismatch" in res["detail"]


def test_served_but_unpublished_is_not_serving(pki, tmp_path):
    row = _activate(pki)
    _status(tmp_path)
    assert _sync(tmp_path, served=None)["state"] == "pending"
    assert _sync(tmp_path, served="0" * 64)["state"] == "pending"
    res = _sync(tmp_path, served=row.cert_fingerprint)
    assert res["state"] == "not_published" and "VEYRS_HTTPS_BIND" in res["detail"]
    with SessionLocal() as s:
        ov = wt.overview(s)
    [n] = [n for n in ov["nodes"] if n["node"] == wt.CONTAINER_NODE]
    assert n["in_sync"] is False, "the right fingerprint on an unpublished port is not Serving HTTPS"
    res = _sync(tmp_path, bind="0.0.0.0:443", served=row.cert_fingerprint)
    assert res["state"] == "applied" and "0.0.0.0:443" in res["detail"]
    with SessionLocal() as s:
        [n] = [n for n in wt.overview(s)["nodes"] if n["node"] == wt.CONTAINER_NODE]
    assert n["in_sync"] is True and n["nginx_version"] == "1.28.0"


def test_the_cli_container_mode_needs_no_root(pki, tmp_path, monkeypatch, capsys):
    import argparse
    _status(tmp_path)
    monkeypatch.setenv("VEYRS_HTTPS_BIND", "")
    rc = wt.run_cli(argparse.Namespace(tls_dir=str(tmp_path), container=True))
    assert rc == 0 and "docker-console: off" in capsys.readouterr().out


# -------------------------------------------------------- the real watcher ---
def _selfsigned(cn):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(NOW - dt.timedelta(days=1)).not_valid_after(NOW + dt.timedelta(days=30))
            .sign(key, hashes.SHA256()))
    kpem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())
    return cert.public_bytes(serialization.Encoding.PEM), kpem, cert.fingerprint(hashes.SHA256()).hex()


def _wait(pred, timeout=20.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.3)
    return False


@pytest.mark.skipif(NGINX is None or os.geteuid() != 0, reason="needs nginx and root (API nodes)")
def test_the_console_watcher_tests_before_it_loads_against_a_real_nginx(tmp_path):
    vol, live = tmp_path / "vol", tmp_path / "live"
    (vol / "nginx").mkdir(parents=True)
    pid, err = tmp_path / "nginx.pid", tmp_path / "error.log"
    conf = tmp_path / "nginx.conf"
    temp = " ".join(f"{k}_temp_path {tmp_path}/{k};" for k in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
    conf.write_text(f"pid {pid};\nerror_log {err};\nevents {{}}\nhttp {{ access_log off; {temp}\n"
                    f"  server {{ listen 127.0.0.1:18580; include {live}/*.conf;\n"
                    f"    location / {{ return 200 \"ok\"; }} }} }}\n")
    base = [NGINX, "-e", str(err), "-c", str(conf)]
    # nginx 1.22 on the API nodes has no `http2 on`; the listen line is the one variable here.
    listen = (f"listen 127.0.0.1:18543 ssl;\nssl_certificate {live}/server.crt;\n"
              f"ssl_certificate_key {live}/server.key;\n")
    crt_a, key_a, fp_a = _selfsigned("a.example.com")
    crt_b, _key_b, _ = _selfsigned("b.example.com")

    def put(crt, key, with_listen=True):
        (vol / "server.crt").write_bytes(crt)
        (vol / "server.key").write_bytes(key)
        lp = vol / "nginx" / "listen.conf"
        lp.write_text(listen) if with_listen else lp.unlink(missing_ok=True)

    def served():
        return wt.served_fingerprint(None, port=18543, host="127.0.0.1", timeout=1)

    def status():
        try:
            return dict(line.split("=", 1) for line in (vol / "console-status").read_text().splitlines() if "=" in line)
        except OSError:
            return {}

    assert subprocess.run(base, capture_output=True).returncode == 0
    env = {**os.environ, "VEYRS_TLS_DIR": str(vol), "VEYRS_TLS_LIVE": str(live), "VEYRS_TLS_WATCH_INTERVAL": "1",
           "VEYRS_TLS_NGINX": " ".join(base), "VEYRS_TLS_PIDFILE": str(pid)}
    watcher = subprocess.Popen(["sh", str(WATCHER)], env=env, start_new_session=True,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        assert watcher.wait(timeout=10) == 0, "the entrypoint hook must return at once"
        assert served() is None                                 # plain HTTP to start with
        put(crt_a, key_a)
        assert _wait(lambda: served() == fp_a), (status(), err.read_text())
        assert _wait(lambda: status().get("state") == "ok")
        # a set nginx refuses (certificate B with key A) is never loaded
        put(crt_b, key_a)
        assert _wait(lambda: status().get("state") == "error"), status()
        assert "mismatch" in status().get("detail", "") or "error" in status().get("detail", "").lower()
        assert served() == fp_a, "a refused set must leave the previous certificate serving"
        # and the copy nginx would load on its next start is still the good one
        assert (live / "server.crt").read_bytes() == crt_a, "the refused copy must be rolled back"
        assert not (tmp_path / "live.old").exists() and not (tmp_path / "live.new").exists()
        # uninstall: no listen.conf -> HTTPS stops after a clean reload
        put(crt_a, key_a, with_listen=False)
        (vol / "server.crt").unlink()
        (vol / "server.key").unlink()
        assert _wait(lambda: served() is None and status().get("state") == "ok"), status()
    finally:
        try:
            os.killpg(watcher.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        # Not `nginx -s stop`: it parses the configuration first, and a broken
        # copy (exactly what a regression here would leave) makes it refuse.
        try:
            os.kill(int(pid.read_text().strip()), signal.SIGTERM)
        except (OSError, ValueError):
            pass


# --------------------------------------------------------------- publish ---
@pytest.fixture()
def docker_host(tmp_path, monkeypatch):
    spool, status = tmp_path / "requests", tmp_path / "status"
    spool.mkdir()
    status.mkdir()
    (status / updates.HOST_UPDATER_MARKER).write_text("0.57.0\n")
    monkeypatch.setattr(updates.settings, "update_spool", str(spool))
    monkeypatch.setattr(updates.settings, "update_status_dir", str(status))
    monkeypatch.setattr(updates, "detect_mode", lambda root=None, **_: "docker")
    monkeypatch.setenv("VEYRS_HTTP_BIND", "0.0.0.0:8080")
    monkeypatch.setenv("VEYRS_HTTPS_BIND", "")
    return {"spool": spool, "status": status}


def test_publish_queues_one_request_for_the_host(docker_host):
    q = wt.request_publish(https_bind_value="0.0.0.0:443", public_url="https://veyrs-t.example.com/",
                           requested_by="admin@example.test")
    [f] = list(docker_host["spool"].glob("request-*.json"))
    data = json.loads(f.read_text())
    assert data["kind"] == "publish_https" and data["https_bind"] == "0.0.0.0:443"
    assert data["public_url"] == "https://veyrs-t.example.com" and q["file"] == f.name
    assert oct(f.stat().st_mode & 0o777) == "0o600"
    with pytest.raises(wt.WebTlsError, match="already queued"):
        wt.request_publish(https_bind_value="0.0.0.0:443", public_url=None, requested_by="x")


@pytest.mark.parametrize("bind,url,match", [
    ("443", None, "ADDRESS:PORT"), ("0.0.0.0:8080", None, "HTTP port"),
    ("0.0.0.0:443", "http://veyrs-t.example.com", "https://"), ("0.0.0.0:443", "https://a b", "https://")])
def test_publish_refuses_what_the_host_would(docker_host, bind, url, match):
    with pytest.raises(wt.WebTlsError, match=match):
        wt.request_publish(https_bind_value=bind, public_url=url, requested_by="x")
    assert list(docker_host["spool"].glob("*.json")) == []


def test_publish_exists_only_on_docker_with_the_host_updater(docker_host, monkeypatch):
    (docker_host["status"] / updates.HOST_UPDATER_MARKER).unlink()
    with pytest.raises(wt.WebTlsError, match="veyrs-docker-updater"):
        wt.request_publish(https_bind_value="0.0.0.0:443", public_url=None, requested_by="x")
    monkeypatch.setattr(updates, "detect_mode", lambda root=None, **_: "native")
    with pytest.raises(wt.WebTlsError, match="only on a Docker install"):
        wt.request_publish(https_bind_value="0.0.0.0:443", public_url=None, requested_by="x")


def test_the_publish_route_is_platform_admin_only_and_audited(client, org_a, docker_host):
    from tests.conftest import auth_headers
    _, slug, email = org_a
    url = "/api/v1/admin/web-certificate/publish"
    assert client.post(url, headers=auth_headers(client, email, slug), json={"https_bind": "0.0.0.0:443"}).status_code == 403
    h = _platform_admin(client, org_a)
    r = client.post(url, headers=h, json={"https_bind": "0.0.0.0:443"})
    assert r.status_code == 202, r.text
    body = r.json()
    assert body["queued"]["https_bind"] == "0.0.0.0:443" and body["deployment"]["mode"] == "docker"
    assert body["deployment"]["pending"], "the page must see the queued request"
    r = client.post(url, headers=h, json={"https_bind": "0.0.0.0:443"})
    assert r.status_code == 422 and "already queued" in r.text


# ------------------------------------------------------ the host updater ---
STUB_DOCKER = """#!/usr/bin/env bash
echo "docker $*" >>"$FAKE_LOG"
envf="$FAKE_ENV"
bind="$(sed -n 's/^VEYRS_HTTPS_BIND=//p' "$envf" | tail -1)"
case "$*" in
  *"{{.Ports}}"*) [ -n "$bind" ] && echo "0.0.0.0:8080->8080/tcp, ${bind}->8443/tcp" || echo "0.0.0.0:8080->8080/tcp" ;;
  *com.docker.compose.service\\"*) printf "api\\nconsole\\ntls\\n" ;;
  *" up "*) exit "${FAKE_UP_RC:-0}" ;;
esac
exit 0
"""
STUB_SS = """#!/usr/bin/env bash
for p in $FAKE_BUSY; do case "$*" in *":$p"*) echo "LISTEN 0 4096 0.0.0.0:$p 0.0.0.0:* users:((\\"nginx\\",pid=1))"; exit 0;; esac; done
exit 0
"""
STUB_CURL = """#!/usr/bin/env bash
exit "${FAKE_CURL_RC:-0}"
"""
# Never the real firewall of the machine running the tests.
STUB_FIREWALL = """#!/usr/bin/env bash
echo "$(basename "$0") $*" >>"$FAKE_LOG"
case "$*" in --state) exit 1 ;; status) echo "Status: inactive" ;; esac
exit 0
"""


def _publish_host(tmp_path, env_lines):
    dh = tmp_path / "dh"
    tree = dh / "releases" / "0.57.0"
    (tree / "docker").mkdir(parents=True)
    (tree / "scripts").mkdir()
    (tree / "pyproject.toml").write_text("[project]\nversion = \"0.57.0\"\n")
    for f in ("compose.yaml", "compose.https.yaml", "compose.updates.yaml"):
        (tree / "docker" / f).write_text((DOCKER / f).read_text())
    (dh / "current").symlink_to(tree)
    (dh / ".installed").write_text("")
    envf = dh / "veyrs.env"
    envf.write_text("\n".join(env_lines) + "\n")
    u = dh / "updates"
    for d in ("requests", "status", "uploads"):
        (u / d).mkdir(parents=True)
    stubs = tmp_path / "bin"
    stubs.mkdir()
    for name, body in (("docker", STUB_DOCKER), ("ss", STUB_SS), ("curl", STUB_CURL),
                       ("firewall-cmd", STUB_FIREWALL), ("ufw", STUB_FIREWALL)):
        (stubs / name).write_text(body)
        (stubs / name).chmod(0o755)
    return {"dh": dh, "u": u, "env": envf, "bin": stubs, "log": tmp_path / "docker.log", "work": tmp_path / "work"}


def _publish(h, bind, url="", **fake):
    req = {"kind": "publish_https", "https_bind": bind, "public_url": url, "requested_by": "admin@example.test"}
    (h["u"] / "requests" / "request-20261214T000000Z-abcd.json").write_text(json.dumps(req, indent=2) + "\n")
    env = {**os.environ, "PATH": f"{h['bin']}:{os.environ['PATH']}", "VEYRS_DOCKER_HOME": str(h["dh"]),
           "VEYRS_DOCKER_UPDATER_WORK": str(h["work"]), "FAKE_LOG": str(h["log"]), "FAKE_ENV": str(h["env"]),
           "VEYRS_DOCKER_READY_TIMEOUT": "3",
           **{k: str(v) for k, v in fake.items()}}
    proc = subprocess.run(["bash", str(UPDATER)], env=env, capture_output=True, text=True, timeout=120)
    assert list((h["u"] / "requests").glob("*.json")) == []
    assert not any(h["work"].glob("work.*")), "the work copy must be removed"
    [f] = list((h["u"] / "status").glob("*.json"))
    run = json.loads(f.read_text())
    f.unlink()
    return proc.returncode, run


ENV = ["VEYRS_HTTP_BIND=0.0.0.0:8080", "VEYRS_PUBLIC_BASE_URL=http://veyrs-t.example.com:8080",
       "VEYRS_CORS_ORIGINS=http://veyrs-t.example.com:8080", "VEYRS_COMPOSE_OVERLAYS=compose.updates.yaml"]


def test_the_host_publishes_https_and_says_so(tmp_path, monkeypatch):
    h = _publish_host(tmp_path, ENV)
    rc, run = _publish(h, "0.0.0.0:443", "https://veyrs-t.example.com")
    assert rc == 0 and run["state"] == "succeeded" and run["kind"] == "publish_https", run
    assert [s["name"] for s in run["steps"]] == ["request", "preflight", "apply", "verify"]
    env = h["env"].read_text()
    assert "VEYRS_HTTPS_BIND=0.0.0.0:443" in env and "VEYRS_PUBLIC_BASE_URL=https://veyrs-t.example.com" in env
    assert "VEYRS_CORS_ORIGINS=https://veyrs-t.example.com" in env
    up = [line for line in h["log"].read_text().splitlines() if " up " in line]
    assert up and "compose.https.yaml" in up[-1] and "--no-build --pull never" in up[-1]
    assert "compose.updates.yaml" in up[-1]
    # the update history does not show it; the certificate page does
    (h["u"] / "status" / "x.json").write_text(json.dumps(run))
    assert updates.recent_status(status_dir=h["u"] / "status") == []
    monkeypatch.setattr(updates.settings, "update_status_dir", str(h["u"] / "status"))
    assert wt.last_publish()["https_bind"] == "0.0.0.0:443"


def test_a_busy_port_is_refused_before_anything_changes(tmp_path):
    h = _publish_host(tmp_path, ENV)
    before = h["env"].read_text()
    rc, run = _publish(h, "0.0.0.0:443", FAKE_BUSY="443")
    assert rc == 1 and run["state"] == "refused" and "already in use" in run["steps"][-1]["detail"]
    assert h["env"].read_text() == before
    assert not h["log"].exists() or " up " not in h["log"].read_text()


def test_a_stack_that_does_not_come_back_is_rolled_back(tmp_path):
    h = _publish_host(tmp_path, ENV)
    before = h["env"].read_text()
    rc, run = _publish(h, "0.0.0.0:443", FAKE_CURL_RC=1)
    assert rc == 1 and run["state"] == "failed" and run["steps"][-1]["name"] == "apply"
    assert h["env"].read_text() == before, "veyrs.env must be restored"
    ups = [line for line in h["log"].read_text().splitlines() if " up " in line]
    assert len(ups) == 2 and "compose.https.yaml" not in ups[-1], "recreated as it was"


@pytest.mark.parametrize("bind,url", [("0.0.0.0:443; rm -rf /", ""), ("0.0.0.0:99999", ""),
                                      ("0.0.0.0:443", "https://x.example.com/$(id)")])
def test_the_host_re_validates_the_request(tmp_path, bind, url):
    h = _publish_host(tmp_path, ENV)
    before = h["env"].read_text()
    rc, run = _publish(h, bind, url)
    assert rc == 1 and run["state"] == "refused" and run["steps"][-1]["name"] == "request", run
    assert h["env"].read_text() == before


def test_unpublishing_closes_the_port(tmp_path):
    h = _publish_host(tmp_path, ENV + ["VEYRS_HTTPS_BIND=0.0.0.0:443"])
    rc, run = _publish(h, "")
    assert rc == 0 and run["state"] == "succeeded", run
    assert "VEYRS_HTTPS_BIND=\n" in h["env"].read_text()
    up = [line for line in h["log"].read_text().splitlines() if " up " in line][-1]
    assert "compose.https.yaml" not in up


# --------------------------------------------------------- static guards ---
# Parsed as TEXT, like tests/test_container_stack.py: PyYAML is not a dependency.
from tests.test_container_stack import COMPOSE, _service, _uncommented  # noqa: E402


def test_the_tls_service_is_default_hardened_and_unpublished():
    body = _uncommented(_service("tls"))
    assert "profiles:" not in body, "without it a certificate installed in the console is never served"
    assert "ports:" not in body
    assert "<<: *hardening" in body, "read_only, cap_drop ALL, no-new-privileges"
    assert "\"tls-sync\", \"--container\"" in body
    assert "- veyrs-tls:/etc/veyrs/tls" in body


def test_the_volume_is_shared_by_init_tls_and_console_only():
    names = re.findall(r"^  (\w[\w-]*):$", COMPOSE.split("\nvolumes:\n")[0].split("\nservices:\n")[1], re.M)
    users = {n for n in names if "- veyrs-tls:/etc/veyrs/tls" in _uncommented(_service(n))}
    assert users == {"init", "tls", "console"}
    assert re.search(r"^  veyrs-tls:$", COMPOSE.split("\nvolumes:\n")[-1], re.M)


def test_the_https_port_is_an_overlay_not_a_default():
    assert "8443" not in _uncommented(_service("console"))
    overlay = (DOCKER / "compose.https.yaml").read_text()
    ports = re.findall(r"^\s*- \"(.+)\"$", overlay, re.M)
    assert ports == ["${VEYRS_HTTPS_BIND:?VEYRS_HTTPS_BIND is empty - compose.https.yaml is added only when it is set}:8443"]


def test_nginx_includes_only_the_tested_copy():
    conf = (DOCKER / "console.conf").read_text()
    assert conf.count("include /tmp/veyrs-tls/*.conf;") == 1
    assert "include /etc/veyrs/tls" not in conf


def test_the_image_runs_the_watcher_and_init_owns_the_volume():
    df = (DOCKER / "Dockerfile").read_text()
    assert "COPY docker/console-tls-watch.sh /docker-entrypoint.d/40-veyrs-tls-watch.sh" in df
    assert "EXPOSE 8080 8443" in df
    init = (DOCKER / "init.sh").read_text()
    assert "10001:101" in init and "2770" in init
    assert os.access(WATCHER, os.X_OK)


def test_every_wrapper_adds_the_overlay_when_the_bind_is_set():
    for path in (DOCKER / "veyrs-docker.sh", ROOT / "veyrs-setup.sh", UPDATER):
        text = path.read_text()
        assert "compose.https.yaml" in text and "VEYRS_HTTPS_BIND" in text, path.name


def test_the_page_no_longer_waits_forever():
    js = (ROOT / "frontend" / "console" / "app.js").read_text()
    assert "Not served: nothing installs it" in js
    assert "terminate TLS on the proxy in front of the stack instead" not in js
    assert "/admin/web-certificate/publish" in js
