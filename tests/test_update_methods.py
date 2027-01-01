"""0.43.0 -- updates by signed package, by git repository, or both.

* The installation chooses its update method (`update.methods`: packages |
  git | both; unset = both). A method that is off makes its sources not
  applicable, with the reason, in the status and in POST /apply.
* The repository is set ONLY in .env (VEYRS_UPDATE_GIT_URL): the console can
  switch the method, never repoint the root updater.
* The root updater clones the tag v<X.Y.Z>, checks the version it declares
  (and its signature, unless .env accepts unsigned tags), drops the
  .git so the result stays a native install, and runs the tree's installer.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from sqlalchemy import delete, select

from tests.conftest import auth_headers
from tests.test_phase52_updates import _make_platform_admin, needs_tools  # noqa: F401
from tests.test_phase55_local_update import _request, _run, bench, fake_root  # noqa: F401
from veyrs.db import SessionLocal, set_tenant
from veyrs.models.audit import AuditLog
from veyrs.models.web_tls import InstallationSetting
from veyrs.services import updates

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")


@pytest.fixture(autouse=True)
def _no_stored_method():
    """The method row is installation-wide: never leak it into another test."""
    def wipe():
        with SessionLocal() as s:
            s.execute(delete(InstallationSetting).where(
                InstallationSetting.key.in_([updates.METHODS_KEY, updates.GIT_KEY])))
            s.commit()
    wipe()
    yield
    wipe()


def _git(cwd: Path, *args: str, env: dict | None = None) -> str:
    base = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(cwd),
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
            "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True,
                          env={**base, **(env or {})}).stdout


def make_repo(root: Path, version: str = "0.34.0", declared: str | None = None,
              setup_body: str = "#!/bin/sh\nexit 0\n", sign_key: Path | None = None) -> Path:
    """A tiny VEYRS-shaped repository with the tag v<version>."""
    repo = root / "repo"
    (repo / "backend" / "veyrs").mkdir(parents=True)
    (repo / "backend" / "veyrs" / "__init__.py").write_text("")
    (repo / "install.sh").write_text("#!/bin/sh\nexit 0\n")
    (repo / "veyrs-setup.sh").write_text(setup_body)
    (repo / "pyproject.toml").write_text(f'[project]\nname = "veyrs"\nversion = "{declared or version}"\n')
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", f"VEYRS {version}")
    if sign_key is not None:
        _git(repo, "-c", "gpg.format=ssh", "-c", f"user.signingkey={sign_key}",
             "tag", "-s", "-m", f"VEYRS {version}", f"v{version}")
    else:
        _git(repo, "tag", "-a", "-m", f"VEYRS {version}", f"v{version}")
    return repo


def ssh_key(root: Path) -> tuple[Path, Path]:
    root.mkdir(parents=True, exist_ok=True)
    key = root / "tag-key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "tags", "-f", str(key)], check=True)
    signers = root / "allowed_signers"
    signers.write_text("release@veyrs " + (root / "tag-key.pub").read_text().split(" ", 2)[0] + " "
                       + (root / "tag-key.pub").read_text().split(" ", 2)[1] + "\n")
    return key, signers


# ------------------------------------------------------------- service ---
def test_parse_tags_keeps_release_tags_only_newest_first():
    out = ("a\trefs/tags/v0.9.0\nb\trefs/tags/v0.10.0\nc\trefs/tags/v1.0.0-rc1\n"
           "d\trefs/tags/latest\ne\trefs/heads/main\nf\trefs/tags/v0.10.0\n")
    assert updates.parse_tags(out) == ["0.10.0", "0.9.0"]


def test_the_method_defaults_to_both_and_is_stored_installation_wide():
    with SessionLocal() as s:
        m = updates.get_method(s)
        assert m["method"] == "both" and m["explicit"] is False
        assert [c["value"] for c in m["choices"]] == ["packages", "git", "both"]
        assert updates.set_method(s, "git", "a@b")["method"] == "git"
        s.commit()
    with SessionLocal() as s:
        m = updates.get_method(s)
        assert m["method"] == "git" and m["explicit"] and m["updated_by"] == "a@b"
        with pytest.raises(ValueError):
            updates.set_method(s, "ftp", "a@b")


def test_method_allows():
    assert updates.method_allows("both", "git") and updates.method_allows("both", "upload")
    assert updates.method_allows("git", "git") and not updates.method_allows("git", "release")
    assert updates.method_allows("packages", "local") and not updates.method_allows("packages", "git")


def test_the_token_travels_in_a_header_variable_never_in_the_arguments(monkeypatch):
    monkeypatch.setattr(updates.settings, "update_git_token", "s3cret")
    monkeypatch.setattr(updates.settings, "update_git_ca_file", "/etc/ca.pem")
    env = updates.git_env()
    assert env["GIT_TERMINAL_PROMPT"] == "0" and env["GIT_CONFIG_COUNT"] == "2"
    assert env["GIT_CONFIG_KEY_0"] == "http.extraHeader"
    assert env["GIT_CONFIG_VALUE_0"].startswith("Authorization: Basic ") and "s3cret" not in env["GIT_CONFIG_VALUE_0"]
    assert env["GIT_CONFIG_KEY_1"] == "http.sslCAInfo"
    assert updates.redact_url("https://user:pw@git.example.com/o/veyrs.git") == "https://git.example.com/o/veyrs.git"


def test_git_versions_unconfigured_failing_and_cached(monkeypatch):
    monkeypatch.setattr(updates.settings, "update_git_url", "")
    g = updates.git_versions()
    assert g["configured"] is False and "VEYRS_UPDATE_GIT_URL" in g["error"]
    updates.clear_cache()
    calls = []

    def lister(url, timeout):
        calls.append(url)
        return "x\trefs/tags/v0.34.0\n"
    g = updates.git_versions(url="https://u:p@git.example.com/veyrs.git", lister=lister, now=1000.0)
    assert g["latest"] == "0.34.0" and g["url"] == "https://git.example.com/veyrs.git"
    assert updates.git_versions(url="https://u:p@git.example.com/veyrs.git", lister=lister, now=1001.0)["cached"]
    assert len(calls) == 1

    def broken(url, timeout):
        raise RuntimeError("fatal: repository not found")
    g = updates.git_versions(url="https://git.example.com/other.git", lister=broken)
    assert g["checked"] is False and "repository not found" in g["error"]
    updates.clear_cache()


@pytest.fixture()
def git_root(fake_root, monkeypatch):
    monkeypatch.setattr(updates.settings, "update_git_url", "https://git.example.com/veyrs.git")
    monkeypatch.setattr(updates, "_ls_remote", lambda url, t, *a: "x\trefs/tags/v0.34.0\ny\trefs/tags/v0.33.0\n")
    updates.clear_cache()
    yield fake_root
    updates.clear_cache()


def test_the_method_decides_which_sources_may_apply(git_root):
    st = updates.status(method="both")
    assert st["git"]["latest"] == "0.34.0" and st["git"]["update_available"]
    assert st["git"]["can_apply"] is True, st["git"]["reason"]
    st = updates.status(method="packages")
    assert st["git"]["can_apply"] is False and "git repository are switched off" in st["git"]["reason"]
    st = updates.status(method="git")
    assert st["git"]["can_apply"] is True
    assert st["can_apply"] is False   # update_url is empty in the fixture anyway


@needs_tools
def test_packages_off_makes_a_signed_local_copy_not_applicable(git_root):
    from tests.test_phase52_release_signing import make_release
    make_release(git_root["local"] / "v0.34.0", git_root["key"], version="0.34.0")
    item = next(i for i in updates.status(method="both")["local"] if i["version"] == "0.34.0")
    assert item["can_apply"], item["reason"]
    item = next(i for i in updates.status(method="git")["local"] if i["version"] == "0.34.0")
    assert not item["can_apply"] and "signed packages are switched off" in item["reason"]


def test_git_is_refused_on_a_checkout_and_in_docker(git_root):
    st = updates.status(method="both", mode="git")
    assert not st["git"]["can_apply"] and "git deploy" in st["git"]["reason"]
    st = updates.status(method="both", mode="docker")
    assert not st["git"]["can_apply"] and "Docker" in st["git"]["reason"]


def test_an_older_tag_is_not_applicable(git_root, monkeypatch):
    monkeypatch.setattr(updates, "_ls_remote", lambda url, t, *a: "x\trefs/tags/v0.33.0\n")
    updates.clear_cache()
    g = updates.status()["git"]
    assert not g["can_apply"] and "not newer" in g["reason"]


def test_the_git_request_carries_the_keyword_only(git_root):
    updates.request_apply(target_version="0.34.0", requested_by="a@b", source="git")
    data = json.loads(next(git_root["spool"].glob("*.json")).read_text())
    assert data["source"] == "git" and set(data) <= set(updates.REQUEST_KEYS)
    assert "git.example.com" not in json.dumps(data)


# ----------------------------------------------------------------- API ---
def test_choosing_the_method_is_platform_admin_only_and_audited(client, org_a, git_root):
    _, slug, email = org_a
    h = auth_headers(client, email, slug)
    assert client.put("/api/v1/admin/updates/methods", headers=h, json={"method": "git"}).status_code == 403
    _make_platform_admin(org_a)
    h = auth_headers(client, email, slug)
    assert client.put("/api/v1/admin/updates/methods", headers=h, json={"method": "ftp"}).status_code == 422
    r = client.put("/api/v1/admin/updates/methods", headers=h, json={"method": "packages"})
    assert r.status_code == 200 and r.json()["method"] == "packages"
    st = client.get("/api/v1/admin/updates", headers=h).json()
    assert st["methods"]["method"] == "packages" and st["git"]["can_apply"] is False
    r = client.post("/api/v1/admin/updates/apply", headers=h, json={"version": "0.34.0", "source": "git"})
    assert r.status_code == 409 and "switched off" in r.text
    org_id = org_a[0]
    with SessionLocal() as session:
        set_tenant(session, org_id)
        rows = session.execute(select(AuditLog).where(
            AuditLog.organization_id == org_id,
            AuditLog.action == "software.update.method_changed")).scalars().all()
    assert len(rows) == 1 and rows[0].object_label == "update method both -> packages"


def test_apply_from_git_queues_the_newest_tag(client, org_a, git_root):
    _make_platform_admin(org_a)
    _, slug, email = org_a
    h = auth_headers(client, email, slug)
    r = client.post("/api/v1/admin/updates/apply", headers=h, json={"version": "0.33.0", "source": "git"})
    assert r.status_code == 409 and "v0.34.0" in r.text
    r = client.post("/api/v1/admin/updates/apply", headers=h, json={"version": "0.34.0", "source": "git"})
    assert r.status_code == 202, r.text
    assert json.loads(next(git_root["spool"].glob("*.json")).read_text())["source"] == "git"


# ------------------------------------------------------- the root updater ---
def _marker_setup(bench) -> str:
    m = bench["marker"]
    return (f'#!/usr/bin/env bash\nprintf "%s\\n" "$*" > "{m}"\n'
            f'[ -e "$(dirname "$0")/.git" ] && echo GIT-PRESENT >> "{m}"\nexit 0\n')


@needs_tools
@needs_git
def test_updater_installs_a_tag_from_the_repository(bench):
    repo = make_repo(bench["tmp"], setup_body=_marker_setup(bench))
    bench["env"]["VEYRS_UPDATE_GIT_URL"] = f"file://{repo}"
    bench["env"]["VEYRS_UPDATE_GIT_ALLOW_UNSIGNED"] = "1"
    _request(bench, "git")
    r, st = _run(bench)
    assert r.returncode == 0 and st["state"] == "succeeded", r.stdout + r.stderr
    names = [s["name"] for s in st["steps"]]
    assert names == ["request", "preflight", "download", "verify", "backup", "install", "health"]
    assert "cloned from file://" in st["steps"][2]["detail"]
    ran = bench["marker"].read_text()
    assert "--source /var/tmp/veyrs-update." in ran and "veyrs-0.34.0" in ran
    assert "GIT-PRESENT" not in ran, "the installed tree must not keep the clone's .git"


@needs_tools
@needs_git
def test_updater_git_without_a_repository_is_refused(bench):
    bench["env"]["VEYRS_UPDATE_GIT_URL"] = ""
    empty = bench["tmp"] / "empty-src.sh"          # the console has no repository either
    empty.write_text("#!/bin/sh\necho GIT_SRC_URL_B64=\n")
    empty.chmod(0o755)
    bench["env"]["VEYRS_UPDATER_GIT_SOURCE_CMD"] = str(empty)
    _request(bench, "git")
    r, st = _run(bench)
    assert st["state"] == "refused" and "VEYRS_UPDATE_GIT_URL" in st["steps"][-1]["detail"]


@needs_tools
@needs_git
def test_updater_refuses_a_tag_that_declares_another_version(bench):
    repo = make_repo(bench["tmp"], declared="0.33.9", setup_body=_marker_setup(bench))
    bench["env"]["VEYRS_UPDATE_GIT_URL"] = f"file://{repo}"
    bench["env"]["VEYRS_UPDATE_GIT_ALLOW_UNSIGNED"] = "1"
    _request(bench, "git")
    r, st = _run(bench)
    assert st["state"] == "refused" and "declares version '0.33.9'" in st["steps"][-1]["detail"]
    assert not bench["marker"].exists()


@needs_tools
@needs_git
def test_updater_never_shows_the_credentials_of_the_url(bench):
    bench["env"]["VEYRS_UPDATE_GIT_URL"] = "file://someone:hunter2@/nonexistent/repo"
    _request(bench, "git")
    r, st = _run(bench)
    assert st["state"] == "failed" and st["steps"][-1]["name"] == "download"
    assert "hunter2" not in json.dumps(st)


@needs_tools
@needs_git
def test_updater_requires_a_good_tag_signature_when_signers_are_set(bench):
    key, signers = ssh_key(bench["tmp"] / "tagkeys")
    bench["env"]["VEYRS_UPDATE_GIT_ALLOWED_SIGNERS"] = str(signers)

    unsigned = make_repo(bench["tmp"] / "u", setup_body=_marker_setup(bench))
    bench["env"]["VEYRS_UPDATE_GIT_URL"] = f"file://{unsigned}"
    _request(bench, "git")
    r, st = _run(bench)
    assert st["state"] == "refused" and "TAG SIGNATURE" in st["steps"][-1]["detail"]
    assert not bench["marker"].exists()

    shutil.rmtree(bench["tmp"] / "status")
    signed = make_repo(bench["tmp"] / "s", setup_body=_marker_setup(bench), sign_key=key)
    bench["env"]["VEYRS_UPDATE_GIT_URL"] = f"file://{signed}"
    _request(bench, "git")
    r, st = _run(bench)
    assert st["state"] == "succeeded", r.stdout + r.stderr
    assert "tag signature good" in next(s for s in st["steps"] if s["name"] == "verify")["detail"]


@needs_tools
@needs_git
def test_updater_refuses_an_unsigned_tag_of_a_pinned_repository(bench):
    """0.122: without a signers file the installed release key is the one that counts."""
    _, bench["env"]["VEYRS_UPDATER_ALLOWED_SIGNERS"] = map(str, ssh_key(bench["tmp"] / "tagkeys"))
    repo = make_repo(bench["tmp"], setup_body=_marker_setup(bench))
    bench["env"]["VEYRS_UPDATE_GIT_URL"] = f"file://{repo}"
    _request(bench, "git")
    r, st = _run(bench)
    detail = st["steps"][-1]["detail"]
    assert st["state"] == "refused" and "TAG SIGNATURE" in detail, r.stdout + r.stderr
    assert "VEYRS_UPDATE_GIT_ALLOWED_SIGNERS" in detail and "VEYRS_UPDATE_GIT_ALLOW_UNSIGNED=1" in detail
    assert not bench["marker"].exists()


# ------------------------------------------- 0.44.0: set from the browser ---
@pytest.mark.parametrize("url", [
    "file:///srv/veyrs.git", "ext::sh -c touch% /tmp/pwned", "ssh://-oProxyCommand=x/repo",
    "http://git.example.com/veyrs.git", "https://git.example.com", "git.example.com:repo",
])
def test_the_console_may_not_store_dangerous_urls(url, monkeypatch):
    monkeypatch.setattr(updates.settings, "update_git_url", "")
    with SessionLocal() as s, pytest.raises(updates.GitSourceRefused):
        updates.set_git_source(s, url=url, by="a@b")


def test_the_console_stores_a_repository_with_a_sealed_token(monkeypatch):
    monkeypatch.setattr(updates.settings, "update_git_url", "")
    with SessionLocal() as s:
        with pytest.raises(updates.GitSourceRefused):
            updates.set_git_source(s, url="https://user:pw@git.example.com/veyrs.git", by="a@b")
        out = updates.set_git_source(s, url="https://git.example.com/sec/veyrs.git", token="tok-123",
                                     by="a@b")
        s.commit()
        assert out["has_token"] and "tok-123" not in json.dumps(out) and out["origin"] == "console"
        row = s.get(InstallationSetting, updates.GIT_KEY)
        assert "tok-123" not in json.dumps(row.value), "the token is stored sealed"
        assert updates.git_source(s)["token"] == "tok-123"
        lines = updates.shell_source(s).splitlines()
        assert all(re.fullmatch(r"GIT_SRC_[A-Z0-9_]+=[A-Za-z0-9+/=]*", l) for l in lines), lines
        out = updates.set_git_source(s, url="https://git.example.com/sec/veyrs.git", clear_token=True, by="a@b")
        assert not out["has_token"]


def test_the_console_may_not_choose_who_signs_the_tags(monkeypatch):
    """SEC-01: the repository's chooser must not also choose its signers."""
    monkeypatch.setattr(updates.settings, "update_git_url", "")
    monkeypatch.setattr(updates.settings, "update_git_allowed_signers", "")
    with SessionLocal() as s:
        with pytest.raises(updates.GitSourceRefused, match="host only"):
            updates.set_git_source(s, url="https://git.example.com/sec/veyrs.git",
                                   allowed_signers="evil@x ssh-ed25519 AAAA", by="a@b")
        # A row written by an older version may still hold signers: they are ignored.
        s.add(InstallationSetting(key=updates.GIT_KEY, value={
            "url": "https://git.example.com/sec/veyrs.git", "allowed_signers": "evil@x ssh-ed25519 AAAA"}))
        s.flush()
        src = updates.git_source(s)
        assert src["signers"] is None
        assert src["signers_file"] == str(updates.INSTALL_ROOT / "release" / "allowed_signers")
        assert "SIGNERS" not in updates.shell_source(s)
        assert updates.git_public(s)["allowed_signers"] == ""
        st = updates.git_versions(session=s, lister=lambda *a, **k: "", force=True)
        assert st["signed_tags_required"] is True
        s.rollback()


def test_an_env_repository_pins_and_locks_the_console(monkeypatch):
    monkeypatch.setattr(updates.settings, "update_git_url", "https://git.example.com/pinned.git")
    with SessionLocal() as s:
        assert updates.git_public(s)["locked"] is True
        with pytest.raises(updates.GitSourceRefused, match="pinned"):
            updates.set_git_source(s, url="https://elsewhere.example.com/x.git", by="a@b")


def test_setting_the_repository_is_platform_admin_only_and_audited(client, org_a, fake_root, monkeypatch):
    monkeypatch.setattr(updates.settings, "update_git_url", "")
    _, slug, email = org_a
    h = auth_headers(client, email, slug)
    body = {"url": "https://git.example.com/sec/veyrs.git", "token": "tok-9"}
    assert client.put("/api/v1/admin/updates/git", headers=h, json=body).status_code == 403
    _make_platform_admin(org_a)
    h = auth_headers(client, email, slug)
    r = client.put("/api/v1/admin/updates/git", headers=h, json=body)
    assert r.status_code == 200 and "tok-9" not in r.text and r.json()["has_token"]
    r = client.put("/api/v1/admin/updates/git", headers=h, json={"url": "file:///etc"})
    assert r.status_code == 409
    with SessionLocal() as session:
        set_tenant(session, org_a[0])
        rows = session.execute(select(AuditLog).where(
            AuditLog.organization_id == org_a[0],
            AuditLog.action == "software.update.git_source_changed")).scalars().all()
    assert len(rows) == 1 and "tok-9" not in json.dumps(rows[0].changes)


@needs_tools
@needs_git
def test_updater_refuses_a_console_url_that_is_not_https_or_ssh(bench):
    import base64
    bench["env"]["VEYRS_UPDATE_GIT_URL"] = ""
    fake = bench["tmp"] / "src.sh"
    url = base64.b64encode(b"file:///tmp/whatever").decode()
    fake.write_text(f"#!/bin/sh\necho GIT_SRC_URL_B64={url}\necho GIT_SRC_TOKEN_B64=\n")
    fake.chmod(0o755)
    bench["env"]["VEYRS_UPDATER_GIT_SOURCE_CMD"] = str(fake)
    _request(bench, "git")
    r, st = _run(bench)
    assert st["state"] == "refused" and "not an https:// or ssh://" in st["steps"][-1]["detail"]


@needs_tools
@needs_git
def test_updater_ignores_anything_but_base64_from_the_source_command(bench):
    bench["env"]["VEYRS_UPDATE_GIT_URL"] = ""
    fake = bench["tmp"] / "src.sh"
    fake.write_text("#!/bin/sh\necho 'GIT_SRC_URL_B64=$(touch /tmp/veyrs-pwned-test)'\n")
    fake.chmod(0o755)
    bench["env"]["VEYRS_UPDATER_GIT_SOURCE_CMD"] = str(fake)
    _request(bench, "git")
    r, st = _run(bench)
    assert st["state"] == "refused" and "no repository is set" in st["steps"][-1]["detail"]
    assert not Path("/tmp/veyrs-pwned-test").exists()


def _console_source(bench, url: str, signers_text: str = "") -> None:
    import base64
    b64 = lambda v: base64.b64encode(v.encode()).decode()  # noqa: E731
    fake = bench["tmp"] / "src.sh"
    fake.write_text(f"#!/bin/sh\necho GIT_SRC_URL_B64={b64(url)}\necho GIT_SRC_TOKEN_B64=\n"
                    f"echo GIT_SRC_SIGNERS_B64={b64(signers_text)}\n")
    fake.chmod(0o755)
    bench["env"]["VEYRS_UPDATE_GIT_URL"] = ""
    bench["env"]["VEYRS_UPDATER_GIT_SOURCE_CMD"] = str(fake)


@needs_tools
@needs_git
def test_updater_never_takes_signers_from_the_console(bench):
    """SEC-01: a console repository needs signers the host controls; signers the
    console sends are ignored, so it cannot vouch for its own repository."""
    key, signers = ssh_key(bench["tmp"] / "tagkeys")
    (bench["app"] / "release" / "allowed_signers").unlink()
    _console_source(bench, "https://git.nonexistent.invalid/veyrs.git", signers.read_text())
    _request(bench, "git")
    r, st = _run(bench)
    assert st["state"] == "refused", r.stdout + r.stderr
    assert "signers set on the host" in st["steps"][-1]["detail"]
    assert st["steps"][-1]["name"] == "download"
    assert "cloned" not in json.dumps(st)


@needs_tools
@needs_git
def test_updater_lets_a_console_repository_through_with_host_signers(bench):
    # release/allowed_signers is installed: the gate opens, the clone itself fails here.
    _console_source(bench, "https://git.nonexistent.invalid/veyrs.git")
    _request(bench, "git")
    r, st = _run(bench)
    assert st["state"] == "failed" and st["steps"][-1]["name"] == "download", r.stdout + r.stderr
    assert "could not clone" in st["steps"][-1]["detail"]
