"""0.122 audit, part C1: the native installation (install.sh, scripts/, the units).

install.sh cannot run here, so each function or block is cut out of the real file
and run in a temporary folder, with stubs for the commands that need root.
"""
from __future__ import annotations

import datetime as dt
import os
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
INSTALL = (ROOT / "install.sh").read_text()


def _function(text: str, name: str) -> str:
    return re.search(rf"(?ms)^{name}\(\) \{{.*?^\}}", text).group(0)


def _bash(script: str, **env) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", "-c", "set -uo pipefail\n" + script], text=True, capture_output=True,
                          env={"PATH": os.environ["PATH"], **{k: str(v) for k, v in env.items()}})


def _unit(path: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for line in (ROOT / path).read_text().splitlines():
        if re.match(r"[A-Za-z]+=", line):
            key, _, value = line.partition("=")
            out.setdefault(key, []).append(value)
    return out


# --- H1: backups and links ----------------------------------------------------
def test_var_dir_never_touches_what_a_link_points_at(tmp_path):
    target = tmp_path / "target"
    target.mkdir(mode=0o755)
    (tmp_path / "documents").symlink_to(target)
    r = _bash('warn() { echo "WARN $*"; }\n' + _function(INSTALL, "var_dir") + """
        var_dir "$D/documents" "$(id -u)" "$(id -g)" 700
        var_dir "$D/plain" "$(id -u)" "$(id -g)" 700""", D=tmp_path)
    assert r.returncode == 0, r.stderr
    assert "documents is a symbolic link" in r.stdout
    assert target.stat().st_mode & 0o777 == 0o755
    assert (tmp_path / "plain").stat().st_mode & 0o777 == 0o700


def test_the_migration_script_skips_links_under_var(tmp_path):
    sh = (ROOT / "scripts/migrate-service-user.sh").read_text()
    loop = re.search(r"(?ms)^for sub in documents update-uploads; do.*?^done", sh).group(0)
    (tmp_path / "var").mkdir()
    (tmp_path / "var/documents").symlink_to("/etc")
    r = _bash('run() { echo "RUN $*"; }\n' + loop, VEYRS_DIR=tmp_path, SVC_USER="veyrs")
    assert "var/documents is a symbolic link" in r.stderr
    assert "documents" not in r.stdout and "RUN chown -R veyrs:veyrs" in r.stdout


def test_no_backup_job_prunes_the_files_of_another(tmp_path):
    """backup.sh, veyrs-pgdump.sh and the updater share /var/backups/veyrs."""
    old = dt.datetime(2026, 1, 1).timestamp()
    folders = ["veyrs-20260101-020000"]
    files = ["veyrs-20260101T021500Z.dump", "veyrs-20260101T021500Z.dump.sha256",
             "veyrs-pre-0.121.1-20260101T030000Z.dump", "veyrs-pre-0.121.1-20260101T030000Z-tree.tgz"]
    for n in folders:
        (tmp_path / n).mkdir()
        (tmp_path / n / "veyrs.dump").write_text("x")
    for n in files:
        (tmp_path / n).write_text("x")
    for p in [*tmp_path.rglob("*")]:
        os.utime(p, (old, old))

    pgdump = (ROOT / "infrastructure/backup/veyrs-pgdump.sh").read_text()
    prune = re.search(r"(?m)^OWN_DUMPS=.*$", pgdump).group(0) + "\n" + re.search(
        r'(?m)^find "\$LOCAL_DIR".*-delete$', pgdump).group(0)
    assert _bash(prune, LOCAL_DIR=tmp_path, KEEP_LOCAL_DAYS=7).returncode == 0
    assert sorted(p.name for p in tmp_path.iterdir()) == sorted(folders + files[2:])
    assert (tmp_path / folders[0] / "veyrs.dump").exists()

    backup = (ROOT / "scripts/backup.sh").read_text()
    prune = re.search(r'(?ms)^find "\$BACKUP_DIR".*?\|\| true$', backup).group(0)
    assert _bash(prune, BACKUP_DIR=tmp_path, RETAIN_DAYS=30).returncode == 0
    assert sorted(p.name for p in tmp_path.iterdir()) == sorted(files[2:])

    # The weekly restore check must not pick the updater's newer dump.
    verify = (ROOT / "infrastructure/backup/veyrs-pgverify.sh").read_text()
    pick = re.search(r'(?ms)^DUMP="\$\(find.*?\)"$', verify).group(0)
    assert _bash(pick + '\necho "[$DUMP]"', LOCAL_DIR=tmp_path).stdout.strip() == "[]"


def test_no_script_writes_a_predictable_file_in_a_shared_folder():
    """M4 and L11: a dump or an error log there can be read, or planted, by anyone."""
    for path in ("scripts/veyrs-offline-update.sh", "infrastructure/backup/veyrs-pgverify.sh",
                 "infrastructure/backup/veyrs-pgdump.sh"):
        for line in (ROOT / path).read_text().splitlines():
            if re.search(r"/(var/)?tmp/", line) and not line.lstrip().startswith("#"):
                assert "mktemp" in line, f"{path}: {line.strip()}"


def test_the_offline_update_dump_is_private_from_the_first_byte(tmp_path):
    """M4: written by root into the root-only folder, never by postgres elsewhere."""
    sh = (ROOT / "scripts/veyrs-offline-update.sh").read_text()
    (tmp_path / ".env").write_text("VEYRS_DATABASE_URL=postgresql+psycopg://veyrs:x@127.0.0.1:5432/veyrs\n")
    out = tmp_path / "backups"
    out.mkdir()
    r = _bash("""umask 022
        die() { echo "DIE $*"; exit 1; }; ok() { :; }; info() { :; }
        su() { echo "$*" > "$BACKUP_DIR/su.args"; stat -c %a "$BACKUP_DIR"/*.dump > "$BACKUP_DIR/mode"; echo DUMP; }
        pg_restore() { for i in $(seq 12); do echo "1; TABLE DATA t$i"; done; }
        tar() { :; }
        """ + _function(sh, "backup_native") + "\nbackup_native", NATIVE_DIR=tmp_path, BACKUP_DIR=out,
              VEYRS_VERSION="9.9.9", TS="T")
    assert r.returncode == 0, r.stdout + r.stderr
    assert (out / "mode").read_text().strip() == "600"
    assert (out / "veyrs-pre-9.9.9-T.dump").read_text() == "DUMP\n"
    assert " -f " not in (out / "su.args").read_text()


# --- M2: the owner's connection string ----------------------------------------
def test_every_unit_of_the_service_account_gets_the_api_role_from_systemd():
    units = [*ROOT.glob("infrastructure/systemd/*.service"), *ROOT.glob("integrations/systemd/*.service")]
    seen = 0
    for path in units:
        u = _unit(str(path.relative_to(ROOT)))
        if u.get("User") != ["veyrs"]:
            continue
        seen += 1
        files = u.get("EnvironmentFile", [])
        assert files[:1] == ["/opt/veyrs/.env"] and files[-1] == "-/opt/veyrs/.env.api", path.name
    assert seen >= 7


def _env_block(tmp_path, tick: str) -> str:
    block = INSTALL[INSTALL.index("# --- .env: root only"):INSTALL.index("# --- end .env")]
    units = tmp_path / "units"
    units.mkdir()
    (units / "veyrs-intel-sync.service").write_text(tick)
    (tmp_path / ".env").write_text("X=1\n")
    r = _bash("""chown() { echo "chown $*"; }; warn() { echo "WARN $*"; }; ok() { :; }
        DRY_RUN=0; SERVICE_USER=veyrs
        """ + block.replace("/etc/systemd/system", str(units)), VEYRS_DIR=tmp_path)
    assert r.returncode == 0, r.stderr
    return r.stdout


def test_the_installer_closes_env_to_the_service_account(tmp_path):
    out = _env_block(tmp_path, "User=veyrs\nEnvironmentFile=/opt/veyrs/.env\n")
    assert "chown root:root" in out
    assert (tmp_path / ".env").stat().st_mode & 0o777 == 0o600


def test_env_stays_readable_while_an_old_tick_reads_it_by_itself(tmp_path):
    out = _env_block(tmp_path, "User=veyrs\nExecStart=/opt/veyrs/scripts/sync-intel.sh\n")
    assert "chown root:veyrs" in out and "WARN" in out and "veyrs-intel-sync.service" in out
    assert (tmp_path / ".env").stat().st_mode & 0o777 == 0o640


@pytest.mark.parametrize("script", ["scripts/sync-intel.sh", "scripts/send-digest.sh"])
def test_the_ticks_keep_the_connection_systemd_gave_them(script, tmp_path):
    (tmp_path / ".env").write_text("VEYRS_DATABASE_URL=owner\n")
    block = re.search(r'(?ms)^if \[ -z "\$\{VEYRS_DATABASE_URL.*?^fi$', (ROOT / script).read_text()).group(0)
    run = f'cd "$ROOT"\n{block}\necho "$VEYRS_DATABASE_URL"'
    assert _bash(run, ROOT=tmp_path, VEYRS_DATABASE_URL="api").stdout.strip() == "api"
    assert _bash(run, ROOT=tmp_path).stdout.strip() == "owner"


def test_an_unreadable_env_does_not_stop_the_application(tmp_path):
    (tmp_path / ".env").write_text("VEYRS_APP_NAME=from-the-file\n")
    code = ("import os, sys\n"
            "if sys.argv[1] == 'no': os.access = lambda *a, **k: False\n"
            "from veyrs.config import Settings\n"
            "from veyrs.features.events.config import EventsSettings\n"
            "print(Settings().app_name, EventsSettings.model_config['env_file'])")
    import sys

    def run(readable: str) -> str:
        env = {k: v for k, v in os.environ.items() if k != "VEYRS_APP_NAME"} | {"PYTHONPATH": str(ROOT / "backend")}
        return subprocess.run([sys.executable, "-c", code, readable], cwd=tmp_path, env=env, text=True,
                              capture_output=True, check=True).stdout.strip()

    assert run("yes") == "from-the-file .env"
    assert run("no") == "VEYRS None"


def test_a_run_as_the_api_role_leaves_the_audit_trails_to_their_owner(monkeypatch, capsys):
    from veyrs.services import db_roles, retention

    monkeypatch.setattr(db_roles, "status", lambda conn: {"owns_tables": False})
    ran = []
    monkeypatch.setattr(retention, "_run_rule", lambda s, rule, c, **k: ran.append(rule.table) or 0)
    result = retention.prune(apply=True)
    assert not retention.AUDIT_TABLES & set(ran) and "job_runs" in ran
    assert all(result[t]["rows"] is None for t in retention.AUDIT_TABLES)
    assert retention.run_cli(apply=True, tables=["audit_log"]) == 0
    assert "only the table owner" in capsys.readouterr().out


def test_the_audit_retention_has_its_own_unit_and_the_installer_enables_it():
    from veyrs.services.retention import AUDIT_TABLES

    u = _unit("infrastructure/systemd/veyrs-retention.service")
    assert u["DynamicUser"] == ["yes"] and "User" not in u
    assert u["EnvironmentFile"] == ["/opt/veyrs/.env"]          # the owner, not .env.api
    assert set(re.findall(r"--table (\w+)", u["ExecStart"][0])) == AUDIT_TABLES
    names = re.search(r"(?s)TIMER_NAMES=\((.*?)\)", INSTALL).group(1)
    assert "veyrs-retention.timer" in names
    assert "veyrs-retention.$ext" in (ROOT / "scripts/migrate-service-user.sh").read_text()


# --- M3, M5: scanners have accounts of their own ------------------------------
@pytest.mark.parametrize("path, user", [
    ("infrastructure/systemd/veyrs-scanner.service", "veyrs-scanner"),
    ("integrations/veyrs-agent/veyrs-agent.service", "veyrs-agent"),
])
def test_scanners_run_as_their_own_account(path, user):
    u = _unit(path)
    assert u["User"] == [user] and u["Group"] == [user]
    for key, value in (("CapabilityBoundingSet", ""), ("ProtectSystem", "strict"), ("ProtectHome", "yes"),
                       ("NoNewPrivileges", "yes"), ("ProtectProc", "invisible")):
        assert u[key] == [value], key
    assert "/opt/veyrs/.env" not in u.get("EnvironmentFile", [])


def test_the_api_writes_the_scanner_files_for_the_group(tmp_path):
    from veyrs.services import local_scanner

    before = os.umask(0o077)
    try:
        local_scanner._write(tmp_path / "x.json", b"{}")
    finally:
        os.umask(before)
    assert (tmp_path / "x.json").stat().st_mode & 0o777 == 0o640


def test_the_agent_refuses_to_start_with_no_templates(tmp_path):
    pre = _unit("integrations/veyrs-agent/veyrs-agent.service")["ExecStartPre"][0]
    script = re.fullmatch(r"/bin/sh -c '(.*)'", pre).group(1).replace("$$", "$")
    fake = tmp_path / "bin"
    fake.mkdir()

    def run() -> int:
        return subprocess.run(["/bin/sh", "-c", script], capture_output=True,
                              env={"PATH": f"{fake}:/usr/bin:/bin", "HOME": str(tmp_path)}).returncode

    (fake / "nuclei").write_text("#!/bin/sh\n")
    (fake / "nuclei").chmod(0o755)
    assert run() == 1
    (tmp_path / "nuclei-templates").mkdir()
    (tmp_path / "nuclei-templates/a.yaml").write_text("id: a\n")
    assert run() == 0


# --- L3: tags of a pinned repository ------------------------------------------
def test_a_pinned_repository_needs_signed_tags_unless_the_host_says_otherwise(monkeypatch):
    from veyrs.services import updates

    monkeypatch.setattr(updates.settings, "update_git_url", "https://git.example.com/veyrs.git")
    monkeypatch.setattr(updates.settings, "update_git_allowed_signers", "")
    assert updates.git_source()["signers_file"].endswith("release/allowed_signers")
    monkeypatch.setattr(updates.settings, "update_git_allow_unsigned", True)
    assert updates.git_source()["signers_file"] is None
    monkeypatch.setattr(updates.settings, "update_git_allowed_signers", "/etc/veyrs/signers")
    assert updates.git_source()["signers_file"] == "/etc/veyrs/signers"


# --- L6: a site file of an older version --------------------------------------
def test_the_installer_names_the_headers_an_older_site_lacks(tmp_path):
    template = re.search(r"(?s)<<NGEOF\n(.*?)\nNGEOF", INSTALL).group(1)
    fn = _function(INSTALL, "vhost_headers")
    headers = _bash(fn + "\nvhost_headers", ).stdout
    r = subprocess.run(["bash", "-c", fn + "\nvhost_headers"], input=template, text=True, capture_output=True)
    lines = r.stdout.splitlines()
    assert headers == "" and any(l.startswith("add_header Content-Security-Policy") for l in lines)
    old = tmp_path / "site"
    old.write_text("\n".join(l for l in template.splitlines() if "X-Content-Type-Options" not in l))
    block = re.search(r'(?ms)^ +MISSING_HEADERS=.*?NGINX_SITE"\)\)"$', INSTALL).group(0)
    r = _bash(fn + "\n" + block + '\nprintf "%s" "$MISSING_HEADERS"', VEYRS_DIR=ROOT, NGINX_SITE=old)
    assert r.stdout.startswith("add_header X-Content-Type-Options") and "\n" not in r.stdout.strip()


# --- L7: passwords are not arguments ------------------------------------------
def test_the_installer_passes_no_password_as_an_argument(tmp_path):
    r = _bash('su() { echo "ARGS $*"; cat; }; DRY_RUN=0\n' + _function(INSTALL, "psql_super_secret")
              + "\npsql_super_secret \"CREATE ROLE r PASSWORD 'hunter2';\"")
    args, sql = r.stdout.splitlines()
    assert "hunter2" not in args and "hunter2" in sql
    assert not re.search(r'psql_super "[^"]*PASSWORD', INSTALL)
    assert not re.search(r"redis-cli[^\n]* -a ", INSTALL)

    conf = tmp_path / "redis.conf"
    conf.write_text("bind 127.0.0.1\n# requirepass foobared\n")
    block = re.search(r"(?ms)^ +sed -i -f /dev/stdin.*?>> \"\$REDIS_CONF\"$", INSTALL).group(0)
    assert _bash(block, REDIS_CONF=conf, REDIS_PASSWORD="abc").returncode == 0
    assert conf.read_text() == "bind 127.0.0.1\nrequirepass abc\n"


# --- L8: the root units -------------------------------------------------------
def test_the_root_units_carry_the_sandbox_their_work_allows():
    base = "infrastructure/systemd/veyrs-"
    for name in ("modules-sync", "tls-sync"):
        u = _unit(f"{base}{name}.service")
        for key in ("NoNewPrivileges", "ProtectKernelTunables", "ProtectKernelModules",
                    "ProtectControlGroups", "RestrictSUIDSGID", "LockPersonality"):
            assert u.get(key) == ["yes"], f"{name}: {key}"
    assert _unit(base + "modules-sync.service")["ProtectSystem"] == ["strict"]
    tls = _unit(base + "tls-sync.service")
    assert tls["ProtectSystem"] == ["full"] and tls["ReadWritePaths"] == ["-/etc/veyrs"]
    # install.sh runs su(1) and the package manager under this one.
    assert "NoNewPrivileges" not in _unit(base + "updater.service")
    assert _unit(base + "docker-updater.service")["NoNewPrivileges"] == ["yes"]


# --- L10: package trust -------------------------------------------------------
def test_the_installer_accepts_no_key_a_repository_offers():
    code = "\n".join(l for l in INSTALL.splitlines() if not l.lstrip().startswith("#"))
    assert "--gpg-auto-import-keys" not in code
    assert "--upgrade pip" not in code
