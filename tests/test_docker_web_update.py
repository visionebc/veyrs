"""0.56.0 — a Docker install is updated from the console.

The api (in its container, no Docker socket, no root) only queues a request and
keeps the upload; the host's root `scripts/veyrs-docker-updater.sh` verifies the
upload with the INSTALLED key — including the image bundle, whose checksum
carries its own signature because SHA256SUMS does not cover it — and runs the
installed offline updater beside the verified files.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.test_phase52_release_signing import make_key, make_release
from tests.test_phase52_updates import needs_tools  # noqa: F401
from tests.test_phase55_local_update import _bundle, _upload_file, fake_root  # noqa: F401
from veyrs.services import updates

ROOT = Path(__file__).resolve().parents[1]
UPDATER = ROOT / "scripts" / "veyrs-docker-updater.sh"
V = "0.34.0"
IMAGES = f"veyrs-images-{V}-amd64.tar.gz"


def add_images(rel: Path, key: Path | None, version: str = V) -> None:
    """A fake image bundle, its .sha256 and (with a key) the signed .sha256.sig."""
    name = f"veyrs-images-{version}-amd64.tar.gz"
    (rel / name).write_bytes(b"not really images")
    digest = hashlib.sha256((rel / name).read_bytes()).hexdigest()
    (rel / f"{name}.sha256").write_text(f"{digest}  {name}\n")
    if key is not None:
        subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", "veyrs-release",
                        str(rel / f"{name}.sha256")], check=True, capture_output=True,
                       stdin=subprocess.DEVNULL)


# ------------------------------------------------------------- console ---
def test_upload_names_include_the_images_and_their_signature(fake_root):
    uid = updates.upload_start()
    for name in (IMAGES, f"{IMAGES}.sha256", f"{IMAGES}.sha256.sig"):
        updates.upload_chunk(uid, name, 0, 1, b"x")
    with pytest.raises(updates.UploadError):
        updates.upload_chunk(uid, f"{IMAGES}.sig", 0, 1, b"x")


@needs_tools
def test_the_package_keeps_its_images_only_on_docker(fake_root, tmp_path, monkeypatch):
    rel = tmp_path / "pkg"
    make_release(rel, fake_root["key"], version=V)
    add_images(rel, fake_root["key"])
    monkeypatch.setattr(updates, "detect_mode", lambda root=None, **_: "docker")
    item = _upload_file(_bundle(tmp_path, rel))
    assert {IMAGES, f"{IMAGES}.sha256", f"{IMAGES}.sha256.sig"} <= set(item["files"])
    assert item["has_images"] is True


@needs_tools
def test_docker_apply_needs_the_host_updater_then_the_signed_images(fake_root, tmp_path, monkeypatch):
    status_dir = tmp_path / "status"
    status_dir.mkdir()
    monkeypatch.setattr(updates.settings, "update_status_dir", str(status_dir))
    rel = tmp_path / "pkg"
    make_release(rel, fake_root["key"], version=V)
    _upload_file(_bundle(tmp_path, rel))              # native mode: images dropped anyway

    def docker_item():
        updates._verify_cache.clear()
        return next(i for i in updates.status(mode="docker")["local"] if i["version"] == V)

    item = docker_item()
    assert item["can_apply"] is False and "update.sh" in item["reason"]

    (status_dir / updates.HOST_UPDATER_MARKER).write_text("0.56.0\n")
    item = docker_item()
    assert item["can_apply"] is False and "update.tar" in item["reason"]

    up = Path(item["path"])
    add_images(up, fake_root["key"])
    item = docker_item()
    assert item["can_apply"] is True, item["reason"]


def test_in_the_container_cannot_verify_means_checked_by_the_host(fake_root, tmp_path, monkeypatch):
    """Found by the 0.56.1 bench: the api image has no ssh-keygen and no key
    file, so the advisory check said `cannot_verify` and the Apply button could
    never appear on Docker. The host updater is the one that verifies."""
    status_dir = tmp_path / "status"
    status_dir.mkdir()
    (status_dir / updates.HOST_UPDATER_MARKER).write_text("0.56.2\n")
    monkeypatch.setattr(updates.settings, "update_status_dir", str(status_dir))
    monkeypatch.setattr(updates, "verify_dir", lambda *a, **k: {
        "verification": "cannot_verify", "verification_detail": "no ssh-keygen"})
    rel = tmp_path / "pkg"
    make_release(rel, None, version=V)
    (rel / "SHA256SUMS.sig").write_text("placeholder\n")
    add_images(rel, None)
    (rel / f"{IMAGES}.sha256.sig").write_text("placeholder\n")
    monkeypatch.setattr(updates, "detect_mode", lambda root=None, **_: "docker")
    item = _upload_file(_bundle(tmp_path, rel))
    assert item["verification"] == "host"
    docker = next(i for i in updates.status(mode="docker")["local"] if i["version"] == V)
    assert docker["verification"] == "host" and docker["can_apply"] is True, docker["reason"]
    native = next(i for i in updates.status(mode="native")["local"] if i["version"] == V)
    assert native["verification"] == "cannot_verify" and native["can_apply"] is False


# --------------------------------------------------------- host updater ---
def _host(tmp_path: Path, key: Path, signers: Path, *, installed: str = "0.33.2",
          fake_rc: int = 0) -> dict:
    dh = tmp_path / "dh"
    tree = dh / "releases" / installed
    (tree / "scripts").mkdir(parents=True)
    (tree / "release").mkdir()
    (tree / "pyproject.toml").write_text(f'[project]\nversion = "{installed}"\n')
    shutil.copy(ROOT / "scripts" / "verify-release.sh", tree / "scripts" / "verify-release.sh")
    shutil.copy(signers, tree / "release" / "allowed_signers")
    record = tmp_path / "record.txt"
    (tree / "scripts" / "veyrs-offline-update.sh").write_text(
        '#!/usr/bin/env bash\nHERE="$(cd "$(dirname "$0")" && pwd)"\n'
        f'echo "args=$*" >>"{record}"; ls "$HERE" >>"{record}"\nexit {fake_rc}\n')
    (dh / "current").symlink_to(tree)
    (dh / ".installed").write_text("")
    u = dh / "updates"
    for d in ("requests", "status", "uploads"):
        (u / d).mkdir(parents=True)
    rel = u / "uploads" / f"v{V}"
    make_release(rel, key, version=V)
    add_images(rel, key)
    return {"dh": dh, "u": u, "rel": rel, "record": record, "work": tmp_path / "work"}


def _run(h: dict, source: str = "upload") -> tuple[int, dict]:
    updates.request_apply(target_version=V, requested_by="admin@example.test", source=source,
                          spool=h["u"] / "requests")
    env = {**os.environ, "VEYRS_DOCKER_HOME": str(h["dh"]), "VEYRS_DOCKER_UPDATER_WORK": str(h["work"])}
    proc = subprocess.run(["bash", str(UPDATER)], env=env, capture_output=True, text=True, timeout=120)
    assert list((h["u"] / "requests").glob("*.json")) == [], "the request must never stay in the spool"
    assert not any(h["work"].glob("work.*")), "the work copy must be removed"
    [run] = updates.recent_status(status_dir=h["u"] / "status")
    return proc.returncode, run


@needs_tools
def test_the_host_updater_verifies_then_runs_the_installed_updater(tmp_path):
    key, signers = make_key(tmp_path / "keys")
    h = _host(tmp_path, key, signers)
    rc, run = _run(h)
    assert rc == 0 and run["ok"] is True and run["state"] == "succeeded", run
    assert [s["name"] for s in run["steps"]] == ["request", "preflight", "copy", "verify", "update"]
    assert run["from_version"] == "0.33.2" and run["target_version"] == V
    record = h["record"].read_text()
    assert "args=--docker" in record
    for f in ("update.sh", "SHA256SUMS.sig", f"veyrs-{V}-src.tar.gz", IMAGES, f"{IMAGES}.sha256.sig"):
        assert f in record


def _break(h: dict, how: str, tmp_path: Path) -> None:
    rel = h["rel"]
    if how == "images_unsigned":
        (rel / f"{IMAGES}.sha256.sig").unlink()
    elif how == "images_other_key":
        other, _ = make_key(tmp_path / "other")
        (rel / f"{IMAGES}.sha256.sig").unlink()
        subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(other), "-n", "veyrs-release",
                        str(rel / f"{IMAGES}.sha256")], check=True, capture_output=True)
    elif how == "images_tampered":
        (rel / IMAGES).write_bytes(b"something else")
    elif how == "release_tampered":
        with open(rel / f"veyrs-{V}-src.tar.gz", "ab") as fh:
            fh.write(b"x")
    elif how == "symlink":
        (rel / "veyrs-setup.sh.sha256").unlink()
        (rel / "veyrs-setup.sh.sha256").symlink_to("/dev/null")
    elif how == "stray_file":
        (rel / "evil.sh").write_text("#!/bin/sh\n")


@needs_tools
@pytest.mark.parametrize("how,failing_step", [
    ("images_unsigned", "copy"), ("images_other_key", "verify"), ("images_tampered", "verify"),
    ("release_tampered", "verify"), ("symlink", "copy"), ("stray_file", "copy"),
])
def test_the_host_updater_refuses_what_it_cannot_trust(tmp_path, how, failing_step):
    key, signers = make_key(tmp_path / "keys")
    h = _host(tmp_path, key, signers)
    _break(h, how, tmp_path)
    rc, run = _run(h)
    assert rc != 0 and run["ok"] is False and run["state"] == "refused", run
    assert run["steps"][-1]["name"] == failing_step and run["steps"][-1]["ok"] is False
    assert not h["record"].exists(), "nothing may run after a refused check"


@needs_tools
def test_the_host_updater_refuses_an_older_target_and_other_sources(tmp_path):
    key, signers = make_key(tmp_path / "keys")
    h = _host(tmp_path, key, signers, installed=V)
    rc, run = _run(h)
    assert rc != 0 and run["steps"][-1]["name"] == "preflight" and "not newer" in run["steps"][-1]["detail"]
    h2 = _host(tmp_path / "b", key, signers)
    rc, run = _run(h2, source="release")
    assert rc != 0 and run["steps"][-1]["name"] == "request"
    assert not h["record"].exists() and not h2["record"].exists()


@needs_tools
def test_a_failed_update_is_reported_as_failed(tmp_path):
    key, signers = make_key(tmp_path / "keys")
    h = _host(tmp_path, key, signers, fake_rc=3)
    rc, run = _run(h)
    assert rc != 0 and run["state"] == "failed" and run["steps"][-1]["name"] == "update"
    assert "exit 3" in run["steps"][-1]["detail"]



# ------------------------------------------- 0.65.1: small package on Docker ---
@needs_tools
def test_docker_console_applies_a_small_package(fake_root, tmp_path, monkeypatch):
    status_dir = tmp_path / "status"
    status_dir.mkdir()
    (status_dir / updates.HOST_UPDATER_MARKER).write_text("0.65.1\n")
    monkeypatch.setattr(updates.settings, "update_status_dir", str(status_dir))
    monkeypatch.setattr(updates, "detect_mode", lambda root=None, **_: "docker")
    rel = tmp_path / "pkg"
    make_release(rel, fake_root["key"], version=V)
    (rel / "PATCH_FROM").write_text("0.33.0\n")
    item = _upload_file(_bundle(tmp_path, rel))
    assert "PATCH_FROM" in item["files"] and item["has_patch_from"] and not item["has_images"]
    updates._verify_cache.clear()
    docker = next(i for i in updates.status(mode="docker")["local"] if i["version"] == V)
    assert docker["can_apply"] is True, docker["reason"]


@needs_tools
def test_the_host_updater_runs_a_small_package_without_images(tmp_path):
    key, signers = make_key(tmp_path / "keys")
    h = _host(tmp_path, key, signers)
    for f in (IMAGES, f"{IMAGES}.sha256", f"{IMAGES}.sha256.sig"):
        (h["rel"] / f).unlink()
    (h["rel"] / "PATCH_FROM").write_text("0.33.0\n")
    rc, run = _run(h)
    assert rc == 0 and run["state"] == "succeeded", run
    assert "small package" in run["steps"][2]["detail"] and "built" in run["steps"][-1]["detail"]
    record = h["record"].read_text()
    assert "PATCH_FROM" in record and IMAGES not in record


@needs_tools
@pytest.mark.parametrize("content", ["../../etc\n", "\n", "0.65; rm -rf /\n"])
def test_the_host_updater_refuses_a_bad_patch_from(tmp_path, content):
    key, signers = make_key(tmp_path / "keys")
    h = _host(tmp_path, key, signers)
    for f in (IMAGES, f"{IMAGES}.sha256", f"{IMAGES}.sha256.sig"):
        (h["rel"] / f).unlink()
    (h["rel"] / "PATCH_FROM").write_text(content)
    rc, run = _run(h)
    assert rc != 0 and run["state"] == "refused" and run["steps"][-1]["name"] == "copy", run
    assert not h["record"].exists()

# ----------------------------------------------------- wiring guards ---
def test_the_overlay_gives_the_api_the_shared_directories_and_nothing_else():
    text = (ROOT / "docker" / "compose.updates.yaml").read_text()
    body = [l for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")]
    assert body == [
        "services:",
        "  api:",
        "    environment:",
        "      VEYRS_UPDATE_SPOOL: /var/lib/veyrs-updates/requests",
        "      VEYRS_UPDATE_STATUS_DIR: /var/lib/veyrs-updates/status",
        "      VEYRS_UPDATE_UPLOAD_DIR: /var/lib/veyrs-updates/uploads",
        "    volumes:",
        "      - ${VEYRS_UPDATES_DIR:-/opt/veyrs-docker/updates}:/var/lib/veyrs-updates",
    ]


def test_setup_installs_the_updater_before_the_stack_starts_and_still_detects_external_db():
    s = (ROOT / "veyrs-setup.sh").read_text()
    flow = s[s.index("    place_docker_tree\n    write_docker_env\n"):]
    assert flow.index("install_docker_updater") < flow.index("compose_cmd")
    assert flow.index("write_docker_env") < flow.index("install_docker_updater")
    # The overlay list now carries compose.updates.yaml: "any overlay" must not
    # be read as "external database" on the next run.
    assert 'if [ -n "$(env_get VEYRS_COMPOSE_OVERLAYS)" ]; then' not in s
    assert "compose\\.external-db\\.yaml" in s
    assert "remove_docker_updater" in s[s.index("uninstall_docker() {"):]


def test_no_script_reads_any_overlay_as_an_external_database():
    # Found by the 0.56.0 bench: update.sh refused every later Docker update
    # ("this stack uses an EXTERNAL database") once compose.updates.yaml was listed.
    off = (ROOT / "scripts" / "veyrs-offline-update.sh").read_text()
    assert "^VEYRS_COMPOSE_OVERLAYS=..*" not in off
    assert "VEYRS_COMPOSE_OVERLAYS=.*compose\\.external-db\\.yaml" in off
    assert '*"/compose.external-db.yaml "*' in (ROOT / "docker" / "veyrs-docker.sh").read_text()


def test_the_units_point_at_the_installed_script_and_the_spool():
    sd = ROOT / "infrastructure" / "systemd"
    assert "PathExistsGlob=/opt/veyrs-docker/updates/requests/request-*.json" in (sd / "veyrs-docker-updater.path").read_text()
    assert "ExecStart=/bin/bash /opt/veyrs-docker/current/scripts/veyrs-docker-updater.sh" in (sd / "veyrs-docker-updater.service").read_text()


def _service_blocks(text: str) -> dict[str, str]:
    """Top-level compose services -> their text (two-space keys under `services:`)."""
    body = text[text.index("\nservices:\n"):]
    body = re.split(r"\n(?=[a-z])", body[1:])[0]          # up to the next top-level key
    parts = re.split(r"(?m)^  ([a-z][a-z0-9-]*):\s*$", body)
    return dict(zip(parts[1::2], parts[2::2]))


def test_the_external_db_overlay_redirects_every_service_that_uses_the_database():
    """0.91.0 redirected init/api/intel/digest only: tls, jobs, ingest-worker and
    soar-worker kept the bundled `postgres:5432`, where the overlay runs no database."""
    base = _service_blocks((ROOT / "docker" / "compose.yaml").read_text())
    users = {name for name, block in base.items() if "<<: *veyrs-env" in block}
    assert {"api", "tls", "jobs", "ingest-worker", "soar-worker"} <= users
    overlay = _service_blocks((ROOT / "docker" / "compose.external-db.yaml").read_text())
    redirected = {name for name, block in overlay.items()
                  if "VEYRS_DATABASE_URL: ${VEYRS_EXT_DATABASE_URL" in block
                  and "extra_hosts: *external-hosts" in block}
    assert users <= redirected, f"still on the bundled database: {sorted(users - redirected)}"
