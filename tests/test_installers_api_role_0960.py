"""0.96.0 -- the installers and updates create the API's non-owner role (SEC-08)."""
from __future__ import annotations

import pathlib
import re

from veyrs.services import db_roles

ROOT = pathlib.Path(__file__).resolve().parents[1]


def test_api_url_swaps_only_the_credentials():
    url = db_roles.api_url("postgresql+psycopg://veyrs:ownerpw@postgres:5432/veyrs", "veyrs_api", "s3cr3t")
    assert url == "postgresql+psycopg://veyrs_api:s3cr3t@postgres:5432/veyrs"


def test_the_entrypoint_helper_keeps_the_owner_unless_the_role_connects(monkeypatch, capsys):
    monkeypatch.setenv("VEYRS_DATABASE_URL", "postgresql+psycopg://veyrs:o@db:5432/veyrs")
    monkeypatch.delenv("VEYRS_DB_API_PASSWORD", raising=False)
    monkeypatch.setenv("VEYRS_DB_API_USER", "veyrs_api")
    assert db_roles.main() == 0 and capsys.readouterr().out == ""
    monkeypatch.setenv("VEYRS_DB_API_PASSWORD", "pw")
    monkeypatch.setattr(db_roles, "can_connect", lambda url, timeout=5: False)
    assert db_roles.main() == 0 and capsys.readouterr().out == ""
    monkeypatch.setattr(db_roles, "can_connect", lambda url, timeout=5: True)
    assert db_roles.main() == 0
    assert capsys.readouterr().out.strip() == "postgresql+psycopg://veyrs_api:pw@db:5432/veyrs"


def _compose_services() -> dict[str, str]:
    """Service name -> its block of compose.yaml (text; PyYAML is not a dependency)."""
    text = (ROOT / "docker/compose.yaml").read_text()
    body = text[text.index("\nservices:\n"):]
    out, name = {}, None
    for line in body.splitlines()[2:]:
        m = re.match(r"^  ([a-z][a-z0-9-]*):\s*$", line)
        if m:
            name = m.group(1); out[name] = ""
        elif re.match(r"^\S", line):
            break
        elif name:
            out[name] += line + "\n"
    return out


def test_compose_switches_only_the_request_facing_services():
    services = _compose_services()
    api_side = {n for n, block in services.items()
                if re.search(r"^\s+VEYRS_DB_CONNECT_AS: api\b", block, re.M)}
    assert api_side == {"api", "jobs", "ingest-worker", "soar-worker"}
    anchor = (ROOT / "docker/compose.yaml").read_text().split("x-veyrs-env: &veyrs-env", 1)[1]
    anchor = anchor.split("\n\n\n", 1)[0] if "\n\n\n" in anchor else anchor
    assert "VEYRS_DB_API_PASSWORD: ${VEYRS_DB_API_PASSWORD:-}" in anchor
    assert "VEYRS_DB_API_USER:" in anchor
    assert "init" in services and "VEYRS_DB_CONNECT_AS" not in services["init"]


def test_docker_init_creates_the_role_before_init_db_and_only_with_createrole():
    init = (ROOT / "docker/init.sh").read_text()
    assert init.index("VEYRS_DB_API_PASSWORD") < init.index("python -m veyrs.cli init-db")
    assert "rolcreaterole" in init and 'export VEYRS_API_DB_ROLE="$API_USER"' in init
    entry = (ROOT / "docker/entrypoint.sh").read_text()
    assert 'VEYRS_DB_CONNECT_AS:-}" = "api"' in entry and "python -m veyrs.services.db_roles" in entry
    assert re.search(r"^VEYRS_DB_API_PASSWORD=$", (ROOT / "docker/env.example").read_text(), re.M)


def test_docker_updates_add_the_password_for_the_bundled_database():
    tool = (ROOT / "docker/veyrs-docker.sh").read_text()
    assert 'EXTERNAL_DB:-0}" != 1' in tool and "env_set VEYRS_DB_API_PASSWORD" in tool
    setup = (ROOT / "veyrs-setup.sh").read_text()
    assert "s|^VEYRS_DB_API_PASSWORD=.*|VEYRS_DB_API_PASSWORD=$(rand_hex 24)|" in setup
    assert 'env_set VEYRS_DB_API_PASSWORD "$(rand_hex 24)"' in setup


def test_install_sh_writes_env_api_only_after_the_role_logged_in():
    s = (ROOT / "install.sh").read_text()
    step6b, step7 = s.index('step "6b. '), s.index('step "7. systemd unit"')
    assert step6b < step7
    body = s[s.index("ensure_api_role() {"):step7]
    assert body.index('wait_for 20 "password login of') < body.index('.env.api.XXXXXX')
    assert "api-role --apply" in body and "NOBYPASSRLS" in body


def test_backups_keep_the_api_url():
    assert '"$APP_DIR/.env.api" "$TARGET/env.api"' in (ROOT / "scripts/backup.sh").read_text()
