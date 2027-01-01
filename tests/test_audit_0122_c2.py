"""Audit of 2026-12-27, part C: Docker images, releases and the console."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from veyrs.config import settings
from veyrs.services import local_scanner

from tests.test_local_scanner_01110 import TEMPLATES
from tests.test_phase52_release_signing import make_key, sign, write_sums

ROOT = Path(__file__).resolve().parents[1]
NODE = shutil.which("node") or "/root/.nvm/versions/node/v20.20.2/bin/node"


def _fn(src: str, name: str) -> str:
    """One shell or JavaScript function of a file, by name."""
    m = re.search(rf"^(?:function )?{name}\(.*?^\}}\n", src, re.S | re.M)
    assert m, f"{name} not found"
    return m.group(0)


# ---------------------------------------------------------------- L5: links ---
def test_a_link_from_a_feed_is_only_a_link_when_it_is_http():
    app = (ROOT / "frontend/console/app.js").read_text()
    if not Path(NODE).exists():
        pytest.skip("no node binary")
    script = ("const esc = s => String(s).replace(/[&<>\"']/g, c => '&#' + c.charCodeAt(0) + ';');\n"
              + _fn(app, "fixSafeLink")
              + "console.log(JSON.stringify([fixSafeLink('javascript:alert(1)', 'x', 'mono'),"
                " fixSafeLink('https://a.example/', 'x', 'mono'), fixSafeLink('data:text/html,x', 'x')]));")
    out = json.loads(subprocess.run([NODE, "-e", script], capture_output=True, text=True, check=True).stdout)
    assert "href" not in out[0] and 'class="mono"' in out[0] and "href" not in out[2]
    assert 'href="https://a.example/"' in out[1]


@pytest.mark.parametrize("name", ["app.js", "modules/intel_plus.js", "modules/remediation_plus.js"])
def test_no_page_writes_a_link_to_an_unchecked_address(name):
    src = (ROOT / "frontend/console" / name).read_text().replace(_fn(
        (ROOT / "frontend/console/app.js").read_text(), "fixSafeLink"), "")
    bad = re.findall(r'href="\$\{esc\((?:r|x|h|a|e|p|c)\.(?:\w*url\w*|reference)[^)]*\)\}"', src)
    assert not bad, f"use fixSafeLink / VEYRS.safeLink: {bad}"


# ------------------------------------------------------ L2: nuclei templates ---
@pytest.fixture
def scanner(tmp_path, monkeypatch):
    root = tmp_path / "local"
    monkeypatch.setattr(settings, "local_scanner", True)
    monkeypatch.setattr(settings, "local_scanner_dir", str(root))
    monkeypatch.setattr(local_scanner, "_engine_ready", lambda: True)
    root.mkdir()
    (root / "org.allow").write_text("")
    return root


def _serve(monkeypatch, body: bytes) -> list[str]:
    import httpx

    from veyrs.intel import feeds
    asked: list[str] = []

    def answer(request):
        asked.append(str(request.url))
        if request.url.host == "api.github.com":
            return httpx.Response(200, json={"tag_name": "v99.0.0"})
        return httpx.Response(200, content=body)
    monkeypatch.setattr(feeds, "http_client",
                        lambda: httpx.Client(transport=httpx.MockTransport(answer)))
    return asked


def test_templates_with_another_hash_are_refused(scanner, monkeypatch):
    asked = _serve(monkeypatch, TEMPLATES)
    with pytest.raises(local_scanner.LocalScannerError, match="SHA-256"):
        local_scanner.ensure_files()
    assert asked == [f"{local_scanner.TEMPLATES_ARCHIVE}/v{local_scanner.TEMPLATES_VERSION}.zip"]
    assert not (scanner / "templates.zip").exists() and not list(scanner.glob("*.part"))


def test_the_daily_job_follows_the_release_and_keeps_what_a_person_chose(scanner, monkeypatch):
    monkeypatch.setattr(local_scanner, "TEMPLATES_SHA256", hashlib.sha256(TEMPLATES).hexdigest())
    asked = _serve(monkeypatch, TEMPLATES)
    pin = local_scanner.TEMPLATES_VERSION
    assert pin in local_scanner.refresh_due()

    # A person asked for the newest ones: it works, and a month later they are still there.
    assert local_scanner.download_templates()["version"] == "99.0.0"
    meta = json.loads((scanner / "templates.json").read_text())
    meta["at"] = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=30)).isoformat()
    (scanner / "templates.json").write_text(json.dumps(meta))
    asked.clear()
    assert local_scanner.refresh_due() == "up to date" and not asked

    # An older download is replaced by the release's version; an upload never is.
    for source, expected in (("upload", "up to date"), ("download", f"updated: templates {pin}")):
        (scanner / "templates.json").write_text(json.dumps({**meta, "version": "1.2.3", "source": source}))
        assert local_scanner.refresh_due() == expected


def test_the_agent_image_pins_the_same_templates():
    entry = (ROOT / "docker/agent-entrypoint.sh").read_text()
    assert f"\nTEMPLATES_VERSION={local_scanner.TEMPLATES_VERSION}\n" in entry
    assert f"\nTEMPLATES_SHA256={local_scanner.TEMPLATES_SHA256}\n" in entry
    # nuclei updates its templates at the start of a scan unless it is told not to.
    assert re.search(r"^export DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD=true$", entry, re.M)


# -------------------------------- M1, M6, L9: docker/veyrs-docker.sh ---
VER = "9.8.7"
NAMES = ("veyrs", "veyrs-console", "veyrs-agent")
LINES = [f"ghcr.io/visionebc/{n}:{VER}@sha256:{str(i) * 64}" for i, n in enumerate(NAMES, 1)]


@pytest.fixture
def stack(tmp_path):
    """The real driver in a small tree with a throw-away release key; docker is a
    recorder, and curl answers for the console and reads the release from disk."""
    tree, bindir, rel = tmp_path / "tree", tmp_path / "bin", tmp_path / "releases" / f"v{VER}"
    for d in (tree / "docker", tree / "scripts", tree / "release", bindir, rel):
        d.mkdir(parents=True)
    for f in ("docker/veyrs-docker.sh", "docker/env.example", "docker/compose.yaml", "scripts/verify-release.sh"):
        shutil.copy(ROOT / f, tree / f)
    (tree / "pyproject.toml").write_text(f'version = "{VER}"\n')
    key, signers = make_key(tmp_path)
    shutil.copy(signers, tree / "release/allowed_signers")
    log = tmp_path / "docker.log"
    (bindir / "docker").write_text(f'#!/bin/sh\necho "$*" >>{log}\n'
                                   f'[ "$1" != load ] || for i in ghcr.io/visionebc/veyrs:{VER} '
                                   f'ghcr.io/visionebc/veyrs-console:{VER} postgres:15 redis:7; do echo "Loaded image: $i"; done\n')
    (bindir / "curl").write_text(f'#!/bin/sh\ncase "$*" in *file://*) exec {shutil.which("curl")} "$@";; esac\n')
    for f in bindir.iterdir():
        f.chmod(0o755)
    log.touch()

    class Stack:
        def run(self, *args):
            return subprocess.run(["bash", str(tree / "docker/veyrs-docker.sh"), *args], capture_output=True, text=True,
                                  env={**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}",
                                       "VEYRS_RELEASE_BASE": f"file://{rel.parent}"})

        def env(self, name):
            return re.search(rf"^{name}=(.*)$", (tree / "docker/.env").read_text(), re.M).group(1)

        def setenv(self, name, value):
            f = tree / "docker/.env"
            f.write_text(re.sub(rf"^{name}=.*\n", "", f.read_text(), flags=re.M) + f"{name}={value}\n")

        def calls(self):
            return log.read_text()

        def release(self, digests=LINES, listed=True, signed_by=key):
            (rel / "veyrs-setup.sh").write_text("x")
            (rel / "IMAGE_DIGESTS").write_text("".join(f"{x}\n" for x in digests))
            write_sums(rel, ["veyrs-setup.sh"] + ["IMAGE_DIGESTS"] * listed)
            if signed_by:
                sign(rel, signed_by)

    s = Stack()
    s.rel, s.key, s.tmp = rel, key, tmp_path
    assert s.run("init").returncode == 0
    return s


def test_up_pulls_the_digests_the_release_signs(stack):
    stack.release()
    r = stack.run("up")
    assert r.returncode == 0, r.stderr
    assert [stack.env(k) for k in ("VEYRS_IMAGE", "VEYRS_CONSOLE_IMAGE", "VEYRS_AGENT_IMAGE")] == LINES
    # Settled: the next start asks nobody.
    shutil.rmtree(stack.rel)
    r = stack.run("up")
    assert r.returncode == 0 and "warning: no signed" not in r.stderr, r.stderr


@pytest.mark.parametrize("change", ["digest file altered", "signed by someone else", "image left out"])
def test_up_refuses_a_digest_list_that_is_not_the_signed_one(stack, change):
    if change == "signed by someone else":
        other = stack.tmp / "other"
        other.mkdir()
        stack.release(signed_by=make_key(other)[0])
    elif change == "image left out":
        stack.release(LINES[:1])
    else:
        stack.release()
        (stack.rel / "IMAGE_DIGESTS").write_text("\n".join(LINES).replace("1" * 64, "f" * 64) + "\n")
    r = stack.run("up")
    assert r.returncode == 1 and "Nothing was pulled" in r.stderr, r.stderr
    assert " pull" not in stack.calls()


@pytest.mark.parametrize("older", ["no list", "not signed", "nothing there"])
def test_up_still_starts_a_release_without_digests_and_says_so(stack, older):
    if older != "nothing there":
        stack.release(listed=older == "not signed", signed_by=None if older == "not signed" else stack.key)
    r = stack.run("up")
    assert r.returncode == 0 and "pulled by tag" in r.stderr, r.stderr
    assert stack.env("VEYRS_IMAGE") == f"ghcr.io/visionebc/veyrs:{VER}" and " pull" in stack.calls()


def test_the_first_password_leaves_the_env_file_once_the_stack_is_ready(stack):
    assert len(stack.env("VEYRS_ADMIN_PASSWORD")) >= 12
    stack.setenv("VEYRS_FORCE_BOOTSTRAP", "1")
    assert stack.run("up").returncode == 0
    # FORCE with no password would stop the next start (init exits 78).
    assert (stack.env("VEYRS_ADMIN_PASSWORD"), stack.env("VEYRS_FORCE_BOOTSTRAP")) == ("", "0")
    assert stack.run("up").returncode == 0 and stack.env("VEYRS_ADMIN_PASSWORD") == ""


def _bundle(stack, signed_by=None):
    f = stack.tmp / f"veyrs-images-{VER}-amd64.tar.gz"
    f.write_bytes(b"images")
    sums = f.with_name(f.name + ".sha256")
    sums.write_text(f"{hashlib.sha256(b'images').hexdigest()}  {f.name}\n")
    if signed_by:
        subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(signed_by), "-n", "veyrs-release", str(sums)],
                       check=True, capture_output=True)
    return f


def test_load_takes_only_a_bundle_signed_by_the_release_key(stack):
    r = stack.run("load", str(_bundle(stack)))
    assert r.returncode == 1 and "--allow-unsigned" in r.stderr, r.stderr
    f = _bundle(stack, stack.key)
    renamed = f.with_name("other.tar.gz")
    for ext in ("", ".sha256", ".sha256.sig"):
        shutil.copy(f"{f}{ext}", f"{renamed}{ext}")
    r = stack.run("load", str(renamed))
    assert r.returncode == 1 and "for another file" in r.stderr, r.stderr
    assert "load" not in stack.calls()
    r = stack.run("load", str(f))
    assert r.returncode == 0 and "signature ok" in r.stdout, r.stderr
    assert stack.env("VEYRS_IMAGE_SOURCE") == "local"


def test_allow_unsigned_accepts_a_missing_signature_never_a_wrong_one(stack):
    r = stack.run("load", "--allow-unsigned", str(_bundle(stack)))
    assert r.returncode == 0 and "UNVERIFIED ORIGIN" in r.stderr, r.stderr
    other = stack.tmp / "other"
    other.mkdir()
    r = stack.run("load", str(_bundle(stack, make_key(other)[0])), "--allow-unsigned")
    assert r.returncode == 1 and "not signed by the VEYRS release key" in r.stderr, r.stderr
    assert stack.calls().count("load -i") == 1


def test_setup_checks_the_bundle_before_it_changes_anything(stack):
    src = (ROOT / "veyrs-setup.sh").read_text()

    def choose(f, allow=0):
        script = "\n".join([
            "set -Eeuo pipefail", 'ok(){ echo "OK: $*"; }; warn(){ echo "WARN: $*"; }; info(){ :; }',
            'die(){ echo "DIE: $*"; exit 1; }', 'have(){ command -v "$1" >/dev/null; }',
            f"ALLOW_UNSIGNED={allow}; VERSION={VER}; IMAGES_ARG={f}",
            *re.findall(r"^(?:SIGNED_SINCE|SIGN_NAMESPACE|SIGN_PRINCIPAL|RELEASE_KEY_RE)=.*$", src, re.M),
            f'RELEASE_ALLOWED_SIGNERS="$(cat {stack.tmp}/tree/release/allowed_signers)"',
            *(_fn(src, n) for n in ("verify_sha256", "check_release_signature", "signature_policy", "choose_images")),
            "choose_images; echo SRC=$IMAGE_SRC"])
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True).stdout

    assert "cannot be verified" in choose(_bundle(stack))
    assert "SRC=local" in choose(_bundle(stack), allow=1)
    f = _bundle(stack, stack.key)
    assert "signature verified" in (out := choose(f)) and "SRC=local" in out
    f.write_bytes(b"other images")
    assert "MISMATCH" in choose(f, allow=1)


def test_the_publisher_signs_what_the_installers_ask_for():
    def run(*args):
        return subprocess.run(["bash", str(ROOT / "scripts/publish-images.sh"), *args], capture_output=True, text=True,
                              env={k: v for k, v in os.environ.items() if k != "VEYRS_RELEASE_SIGNING_KEY"})
    r = run("--bundle", "/nonexistent", "--upload")
    assert r.returncode == 2 and "VEYRS_RELEASE_SIGNING_KEY" in r.stderr
    r = run("--digests", "/nonexistent/f")
    assert r.returncode == 2 and "needs --push" in r.stderr


def test_setup_never_trusts_a_new_repository_key_on_suse(tmp_path):
    src = (ROOT / "veyrs-setup.sh").read_text()
    assert "gpg-auto-import-keys" not in src
    z = _fn(src, "zypper_install")
    for zypper, expected in ((0, 0), (106, 0), (104, 104)):   # 106: a repository was skipped
        r = subprocess.run(["bash", "-c", 'LOG=log; warn(){ echo "$*"; }; run_quiet(){ return %d; }\n%szypper_install tar'
                            % (zypper, z)], capture_output=True, text=True)
        assert r.returncode == expected and ("zypper refresh" in r.stdout) == (zypper == 106)


# ------------------------------------------------------------ M7: licences ---
def test_the_notices_name_every_pinned_package_and_reach_every_image():
    notices = (ROOT / "THIRD_PARTY_NOTICES.md").read_text()
    pins = re.findall(r"^([A-Za-z0-9_.-]+)==([^\s\\;]+)", (ROOT / "requirements.txt").read_text(), re.M)
    block = notices.split("<!-- python packages: begin -->")[1].split("<!-- python packages: end -->")[0]
    assert re.findall(r"^\| (\S+) \| (\S+) \|", block, re.M)[1:] == pins, "run scripts/third-party-notices.py --write"
    assert "not verified" not in block and "not stated" not in block
    docker = (ROOT / "docker/Dockerfile").read_text()
    for version in (re.search(r"NUCLEI_VERSION=(\S+)", docker).group(1), "Redis 7.4", "OWASP", "CC BY-SA 3.0", "MITRE"):
        assert version in notices
    api, console, agent = (docker.split(f" AS {n}\n")[1].split("\nFROM ")[0] for n in ("api", "console", "agent"))
    assert "COPY LICENSE THIRD_PARTY_NOTICES.md" in api and "COPY LICENSE THIRD_PARTY_NOTICES.md" in console
    assert "/usr/share/licenses/nuclei/LICENSE.md" in agent
    assert "THIRD_PARTY_NOTICES.md" in (ROOT / "LICENSE").read_text()
