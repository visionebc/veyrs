"""Deterministic remediation procedure and script templates, per platform.

Every value interpolated into a script is validated against a strict
pattern first (`_check`): package names, versions, unit names, image names,
Kubernetes object names, file names. A value that does not match is refused
-- there is no quoting scheme to get right, because no shell metacharacter
can get in. The output is a DRAFT: it names the version check, the update, the
verification and the rollback, and it says at the top that VEYRS never runs it.

Template keys and versions are recorded on every generated script, so a
reviewer can tell which template produced a draft and a template change never
silently rewrites an approved script.
"""
from __future__ import annotations

import dataclasses
import re
from typing import Any, Callable

TEMPLATE_VERSION = 1

PATTERNS = {
    "package": re.compile(r"^[A-Za-z0-9@][A-Za-z0-9._+:@/-]{0,127}$"),
    "version": re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+:~-]{0,63}$"),
    "service": re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._-]{0,63}$"),
    "kb": re.compile(r"^KB[0-9]{6,8}$"),
    "image": re.compile(r"^[a-z0-9][a-z0-9._/-]{0,200}$"),
    "k8s_name": re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$"),
    "file": re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"),
    "path": re.compile(r"^/[A-Za-z0-9._/-]{1,250}$"),
    "cve": re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$"),
    "word": re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"),
}


class GenerationError(ValueError):
    pass


def _check(kind: str, value: Any, label: str, required: bool = True) -> str | None:
    if value in (None, ""):
        if required:
            raise GenerationError(f"{label} is required for this platform")
        return None
    text = str(value).strip()
    if not PATTERNS[kind].match(text):
        raise GenerationError(f"{label} {text!r} contains characters a script cannot safely carry")
    return text


@dataclasses.dataclass(frozen=True)
class Platform:
    key: str
    label: str
    language: str          # powershell | bash | esxcli | fortios | kubectl | text
    params: tuple[dict, ...]
    restart: str           # none | service | container | host | device | rolling
    downtime: str          # none | brief | maintenance_window
    render: Callable[[dict], dict]

    def as_public(self) -> dict:
        return {"key": self.key, "label": self.label, "language": self.language,
                "params": list(self.params), "restart": self.restart, "downtime": self.downtime,
                "template_version": TEMPLATE_VERSION}


def _p(name: str, label: str, kind: str, required: bool = False, help_: str = "") -> dict:
    return {"name": name, "label": label, "kind": kind, "required": required, "help": help_}


def _header(comment: str, ctx: dict) -> list[str]:
    lines = [
        "VEYRS remediation DRAFT -- review and test before use. VEYRS never executes this script.",
        f"Vulnerability: {ctx.get('cve_id') or 'n/a'}   Target version: {ctx.get('target_version') or 'n/a'}",
        f"Asset: {ctx.get('asset_name') or 'n/a'}   Template: {ctx['platform']} v{TEMPLATE_VERSION}",
        "Take a backup or snapshot first and run inside an approved change window.",
    ]
    return [f"{comment} {line}" for line in lines]


def _out(procedure: list[str], script: list[str], verification: list[str], rollback: list[str],
         notes: list[str] | None = None) -> dict:
    return {"procedure": procedure, "script": "\n".join(script) + "\n", "verification": verification,
            "rollback": rollback, "notes": notes or []}


# --------------------------------------------------------------------------
# operating systems
# --------------------------------------------------------------------------
def _windows(ctx: dict) -> dict:
    kb = _check("kb", ctx.get("kb"), "KB article", required=False)
    pkg = _check("package", ctx.get("package"), "product name", required=not kb)
    ver = _check("version", ctx.get("target_version"), "target version", required=not kb)
    script = _header("#", ctx) + ["$ErrorActionPreference = 'Stop'", ""]
    if kb:
        script += [
            "# 1. Is the update already installed?",
            f"$installed = Get-HotFix -Id '{kb}' -ErrorAction SilentlyContinue",
            f"if ($installed) {{ Write-Output '{kb} is already installed'; exit 0 }}",
            "",
            "# 2. Install it from Windows Update (PSWindowsUpdate) or your WSUS/ConfigMgr channel",
            f"Install-WindowsUpdate -KBArticleID '{kb}' -AcceptAll -IgnoreReboot",
            "",
            "# 3. Verify",
            f"Get-HotFix -Id '{kb}'",
            "# A restart is usually required; schedule it in the change window:",
            "# Restart-Computer",
        ]
        verify = [f"Get-HotFix -Id '{kb}' returns the update", "Re-scan the host with VEYRS"]
        rollback = [f"wusa.exe /uninstall /kb:{kb[2:]} /norestart, then restart in the change window",
                    "Restore the pre-change snapshot if the host does not come back"]
    else:
        script += [
            "# 1. Current version",
            f"Get-Package -Name '{pkg}' -ErrorAction SilentlyContinue | Select-Object Name, Version",
            "",
            f"# 2. Upgrade to {ver} (winget shown; use your software distribution tool if it owns the package)",
            f"winget upgrade --exact --id '{pkg}' --version '{ver}' --silent --accept-package-agreements",
            "",
            "# 3. Verify",
            f"Get-Package -Name '{pkg}' | Select-Object Name, Version",
        ]
        verify = [f"Get-Package -Name '{pkg}' reports {ver} or later", "Re-scan the host with VEYRS"]
        rollback = [f"Reinstall the previous version of {pkg} from the software repository",
                    "Restore the pre-change snapshot if the service does not start"]
    proc = ["Confirm the host is in an approved change window and a snapshot/backup exists",
            "Run the version check and record the current state",
            "Apply the update", "Restart if the update requires it", "Run the verification and request a VEYRS rescan"]
    return _out(proc, script, verify, rollback)


def _linux(manager: str) -> Callable[[dict], dict]:
    def render(ctx: dict) -> dict:
        pkg = _check("package", ctx.get("package"), "package name")
        ver = _check("version", ctx.get("target_version"), "target version", required=False)
        svc = _check("service", ctx.get("service"), "systemd service", required=False)
        script = _header("#", ctx) + ["set -euo pipefail", "", "# 1. Current version"]
        if manager == "apt":
            script += [f"dpkg-query -W -f='${{Package}} ${{Version}}\\n' {pkg}", "",
                       "# 2. Update the package lists and upgrade only this package",
                       "apt-get update",
                       f"apt-get install --only-upgrade -y {pkg}" + (f"={ver}" if ver and ctx.get("pin") else "")]
            check = f"dpkg-query -W -f='${{Version}}\\n' {pkg}"
            rollback = [f"apt-get install -y --allow-downgrades {pkg}=<previous version> (from apt history / the snapshot)"]
        elif manager == "dnf":
            script += [f"rpm -q {pkg}", "", "# 2. Upgrade only this package",
                       f"dnf upgrade -y {pkg}" + (f"-{ver}" if ver and ctx.get("pin") else "")]
            check = f"rpm -q --qf '%{{VERSION}}-%{{RELEASE}}\\n' {pkg}"
            rollback = [f"dnf history undo <transaction id>  (dnf history list {pkg})"]
        else:
            script += [f"rpm -q {pkg}", "", "# 2. Upgrade only this package", "zypper --non-interactive refresh",
                       f"zypper --non-interactive update {pkg}"]
            check = f"rpm -q --qf '%{{VERSION}}-%{{RELEASE}}\\n' {pkg}"
            rollback = [f"zypper --non-interactive install --oldpackage {pkg}-<previous version>"]
        script += ["", "# 3. Verify", check]
        if svc:
            script += ["", "# 4. Restart the service that loads the library/binary",
                       f"systemctl restart {svc}", f"systemctl is-active {svc}"]
        else:
            script += ["", "# 4. Restart whatever loads the updated files (needrestart / reboot if it is the kernel)"]
        verify = [f"{check} reports {ver or 'the fixed version'} or later",
                  "No process still maps the old file (needrestart -r l, or lsof | grep DEL)",
                  "Re-scan the host with VEYRS"]
        proc = ["Confirm the change window and a snapshot/backup", "Record the current package version",
                f"Upgrade {pkg} with {manager}", "Restart the dependent service (or reboot for a kernel)",
                "Verify the version and request a VEYRS rescan"]
        return _out(proc, script, verify, rollback + ["Restore the snapshot if the service does not recover"])

    return render


def _esxi(ctx: dict) -> dict:
    depot = _check("path", ctx.get("depot"), "offline bundle path (on a datastore)")
    profile = _check("word", ctx.get("profile"), "image profile")
    script = _header("#", ctx) + [
        "# 1. Current build", "vmware -vl", "esxcli software profile get", "",
        "# 2. Evacuate the host (vMotion or shut down its VMs), then enter maintenance mode",
        "esxcli system maintenanceMode set --enable true", "",
        "# 3. Dry run, then apply the image profile from the offline bundle",
        f"esxcli software profile update -d {depot} -p {profile} --dry-run",
        f"esxcli software profile update -d {depot} -p {profile}", "",
        "# 4. Reboot (the update takes effect after it), then leave maintenance mode",
        "# reboot", "# esxcli system maintenanceMode set --enable false", "",
        "# 5. Verify after the reboot", "vmware -vl",
    ]
    return _out(["Confirm the change window; the host will reboot", "Migrate or stop the VMs",
                 "Enter maintenance mode", "Apply the image profile (dry run first)", "Reboot",
                 "Verify the build and exit maintenance mode", "Request a VEYRS rescan"],
                script, ["vmware -vl reports the fixed build", "Re-scan the host with VEYRS"],
                ["Shift+R at boot reverts to the previous bootbank (ESXi keeps one alternate image)",
                 "Re-apply the previous image profile from its offline bundle"])


def _proxmox(ctx: dict) -> dict:
    pkg = _check("package", ctx.get("package"), "package", required=False)
    script = _header("#", ctx) + [
        "set -euo pipefail", "", "# 1. Current versions", "pveversion -v", "",
        "# 2. Migrate guests off this node (HA / online migration) if a reboot will be needed", "",
        "# 3. Update", "apt-get update",
    ]
    script += [f"apt-get install --only-upgrade -y {pkg}"] if pkg else ["pveupgrade"]
    script += ["", "# 4. Verify", "pveversion -v",
               "# A new kernel needs a reboot; check: ls /run/reboot-required 2>/dev/null"]
    return _out(["Confirm the change window", "Migrate guests if the node will reboot",
                 "Update with pveupgrade (or only the affected package)", "Reboot if a new kernel was installed",
                 "Verify with pveversion -v and request a VEYRS rescan"], script,
                ["pveversion -v shows the fixed version", "Cluster status is quorate (pvecm status)",
                 "Re-scan the node with VEYRS"],
                ["Boot the previous kernel from the boot menu (proxmox-boot-tool kernel pin)",
                 "Downgrade the package from apt history if a userland package regressed"])


def _fortios(ctx: dict) -> dict:
    image = _check("file", ctx.get("image"), "firmware image file name")
    ver = _check("version", ctx.get("target_version"), "target FortiOS version")
    server = _check("word", ctx.get("tftp_server"), "TFTP server name or address", required=False)
    script = _header("#", ctx) + [
        "# 1. Current firmware and HA state", "get system status", "get system ha status", "",
        "# 2. Back up the configuration first",
        "execute backup config tftp pre-upgrade.conf " + (server or "<tftp-server>"), "",
        f"# 3. Check the upgrade path to {ver} (Fortinet upgrade path tool) -- intermediate builds may be required",
        f"execute restore image tftp {image} " + (server or "<tftp-server>"),
        "# The unit reboots; in an HA cluster the secondary upgrades first", "",
        "# 4. Verify after the reboot", "get system status",
    ]
    return _out(["Confirm the change window; the device reboots", "Back up the configuration",
                 "Follow the vendor upgrade path (intermediate versions)", "Upload and install the image",
                 "Verify version, HA sync and traffic", "Request a VEYRS rescan"], script,
                [f"get system status reports {ver}", "get system ha status shows the cluster in sync",
                 "Re-scan the device with VEYRS"],
                ["Install the previous firmware image the same way and restore pre-upgrade.conf",
                 "In HA, fail back to the not-yet-upgraded unit"])


def _kubernetes(ctx: dict) -> dict:
    ns = _check("k8s_name", ctx.get("namespace"), "namespace")
    dep = _check("k8s_name", ctx.get("deployment"), "deployment")
    container = _check("k8s_name", ctx.get("container"), "container")
    image = _check("image", ctx.get("image"), "image")
    tag = _check("version", ctx.get("target_version"), "image tag")
    script = _header("#", ctx) + [
        "set -euo pipefail", "", "# 1. Current image",
        f"kubectl -n {ns} get deployment {dep} -o jsonpath='{{.spec.template.spec.containers[?(@.name==\"{container}\")].image}}'",
        "", "# 2. Roll out the fixed image (prefer changing it in Git / Helm values if the deployment is managed)",
        f"kubectl -n {ns} set image deployment/{dep} {container}={image}:{tag}",
        f"kubectl -n {ns} rollout status deployment/{dep} --timeout=10m",
    ]
    return _out(["Change the image in the manifest/Helm values if GitOps manages it", "Roll out",
                 "Watch the rollout and the readiness probes", "Request a VEYRS rescan"], script,
                [f"kubectl -n {ns} get pods -o wide shows only pods with {image}:{tag}",
                 "Re-scan the image / cluster with VEYRS"],
                [f"kubectl -n {ns} rollout undo deployment/{dep}"])


def _docker(ctx: dict) -> dict:
    image = _check("image", ctx.get("image"), "image")
    tag = _check("version", ctx.get("target_version"), "image tag")
    svc = _check("service", ctx.get("compose_service"), "compose service")
    script = _header("#", ctx) + [
        "set -euo pipefail", "", "# 1. Current image",
        f"docker compose images {svc}", "",
        f"# 2. Set the image to {image}:{tag} in compose.yaml (or the .env variable it reads), then",
        f"docker compose pull {svc}", f"docker compose up -d {svc}", "", "# 3. Verify", f"docker compose images {svc}",
        f"docker compose ps {svc}",
    ]
    return _out(["Change the image tag in compose.yaml", "Pull and recreate the service", "Check health",
                 "Request a VEYRS rescan"], script,
                [f"docker compose images {svc} shows {image}:{tag}", "Re-scan the host/image with VEYRS"],
                ["Put the previous tag back in compose.yaml and run docker compose up -d again"])


# --------------------------------------------------------------------------
# databases and web applications
# --------------------------------------------------------------------------
def _postgresql(ctx: dict) -> dict:
    ver = _check("version", ctx.get("target_version"), "target version")
    pkg = _check("package", ctx.get("package") or "postgresql", "package")
    svc = _check("service", ctx.get("service") or "postgresql", "service")
    script = _header("#", ctx) + [
        "set -euo pipefail", "", "# 1. Running version", "psql -XAtc 'SELECT version();'", "",
        f"# 2. A MINOR update ({ver} on the same major) is a package update and a restart; a MAJOR",
        "#    upgrade needs pg_upgrade or dump/restore and is NOT what this script does.",
        "apt-get update", f"apt-get install --only-upgrade -y {pkg}", f"systemctl restart {svc}", "",
        "# 3. Verify", "psql -XAtc 'SHOW server_version;'",
    ]
    return _out(["Confirm the target is a minor version on the same major", "Take a base backup",
                 "Update the packages", "Restart (fail over first on a replicated cluster)",
                 "Verify server_version and request a VEYRS rescan"], script,
                [f"SHOW server_version returns {ver} or later", "Replication lag returns to normal",
                 "Re-scan the host with VEYRS"],
                ["Minor versions share the on-disk format: reinstall the previous minor package and restart",
                 "Restore the base backup if the cluster does not start"],
                ["Major upgrades (pg_upgrade) need their own change with a tested rollback"])


def _mysql(ctx: dict) -> dict:
    ver = _check("version", ctx.get("target_version"), "target version")
    pkg = _check("package", ctx.get("package") or "mysql-server", "package")
    svc = _check("service", ctx.get("service") or "mysql", "service")
    script = _header("#", ctx) + [
        "set -euo pipefail", "", "# 1. Running version", "mysql -NBe 'SELECT VERSION();'", "",
        "# 2. Update the server package (in-place minor update), then restart",
        "apt-get update", f"apt-get install --only-upgrade -y {pkg}", f"systemctl restart {svc}", "",
        "# 3. Verify", "mysql -NBe 'SELECT VERSION();'",
    ]
    return _out(["Take a logical or physical backup", "Update the package", "Restart (replicas first)",
                 "Verify the version and request a VEYRS rescan"], script,
                [f"SELECT VERSION() returns {ver} or later", "Re-scan the host with VEYRS"],
                ["Reinstall the previous package version; restore the backup if the data dictionary was upgraded"],
                ["MySQL 8 upgrades the data dictionary on start: a downgrade may need the backup"])


def _webapp(manager: str) -> Callable[[dict], dict]:
    def render(ctx: dict) -> dict:
        pkg = _check("package", ctx.get("package"), "package")
        ver = _check("version", ctx.get("target_version"), "target version")
        if manager == "npm":
            cmds = [f"npm ls {pkg}", f"npm install --save-exact {pkg}@{ver}", "npm audit --omit=dev",
                    f"npm ls {pkg}"]
            lock = "package-lock.json"
        elif manager == "pip":
            cmds = [f"python -m pip show {pkg}", f"python -m pip install --upgrade '{pkg}=={ver}'",
                    f"python -m pip show {pkg}"]
            lock = "requirements.txt / the lock file"
        else:
            cmds = [f"composer show {pkg}", f"composer require {pkg}:{ver} --update-with-dependencies",
                    f"composer show {pkg}"]
            lock = "composer.lock"
        script = _header("#", ctx) + ["set -euo pipefail", "",
                                      f"# Run in the application repository, commit {lock}, deploy through CI.",
                                      *cmds]
        return _out([f"Bump {pkg} to {ver} in the dependency manifest", f"Commit {lock}",
                     "Run the test suite in CI", "Deploy", "Request a VEYRS rescan of the application"],
                    script, [f"The deployed build lists {pkg} {ver} (SBOM / dependency listing)",
                             "Re-scan the application with VEYRS"],
                    ["Revert the commit and redeploy the previous build"])

    return render


_PKG = _p("package", "Package / product", "package", True)
_VER = _p("target_version", "Target version", "version", True)
PLATFORMS: dict[str, Platform] = {p.key: p for p in (
    Platform("windows", "Windows Server (PowerShell)", "powershell",
             (_p("kb", "KB article", "kb", help_="e.g. KB5031361; or give a package and version"), _PKG, _VER),
             "host", "maintenance_window", _windows),
    Platform("linux_apt", "Linux (apt: Debian, Ubuntu)", "bash",
             (_PKG, _p("target_version", "Target version", "version"), _p("service", "Service to restart", "service")),
             "service", "brief", _linux("apt")),
    Platform("linux_dnf", "Linux (dnf: RHEL, Rocky, Alma, Fedora)", "bash",
             (_PKG, _p("target_version", "Target version", "version"), _p("service", "Service to restart", "service")),
             "service", "brief", _linux("dnf")),
    Platform("linux_zypper", "Linux (zypper: SUSE)", "bash",
             (_PKG, _p("target_version", "Target version", "version"), _p("service", "Service to restart", "service")),
             "service", "brief", _linux("zypper")),
    Platform("esxi", "VMware ESXi (esxcli)", "esxcli",
             (_p("depot", "Offline bundle path", "path", True), _p("profile", "Image profile", "word", True), _VER),
             "host", "maintenance_window", _esxi),
    Platform("proxmox", "Proxmox VE (apt / pveupgrade)", "bash", (_p("package", "Package (empty = all)", "package"),),
             "host", "maintenance_window", _proxmox),
    Platform("fortios", "Fortinet FortiOS (CLI)", "fortios",
             (_p("image", "Firmware image file", "file", True), _VER, _p("tftp_server", "TFTP server", "word")),
             "device", "maintenance_window", _fortios),
    Platform("kubernetes", "Kubernetes (kubectl)", "kubectl",
             (_p("namespace", "Namespace", "k8s_name", True), _p("deployment", "Deployment", "k8s_name", True),
              _p("container", "Container", "k8s_name", True), _p("image", "Image", "image", True), _VER),
             "rolling", "none", _kubernetes),
    Platform("docker", "Docker Compose (image bump)", "bash",
             (_p("compose_service", "Compose service", "service", True), _p("image", "Image", "image", True), _VER),
             "container", "brief", _docker),
    Platform("postgresql", "PostgreSQL (version check, minor update)", "bash",
             (_VER, _p("package", "Package", "package"), _p("service", "Service", "service")),
             "service", "brief", _postgresql),
    Platform("mysql", "MySQL / MariaDB (version check, minor update)", "bash",
             (_VER, _p("package", "Package", "package"), _p("service", "Service", "service")),
             "service", "brief", _mysql),
    Platform("webapp_npm", "Web application (npm)", "bash", (_PKG, _VER), "service", "brief", _webapp("npm")),
    Platform("webapp_pip", "Web application (pip)", "bash", (_PKG, _VER), "service", "brief", _webapp("pip")),
    Platform("webapp_composer", "Web application (Composer)", "bash", (_PKG, _VER), "service", "brief",
             _webapp("composer")),
)}


def render(platform: str, ctx: dict) -> dict:
    spec = PLATFORMS.get(platform)
    if spec is None:
        raise GenerationError(f"unknown platform {platform!r}")
    cve = ctx.get("cve_id")
    if cve and not PATTERNS["cve"].match(str(cve)):
        raise GenerationError("cve_id is not a CVE identifier")
    # The asset name lands in a comment only; still, no newlines or control characters.
    ctx = {**ctx, "platform": platform,
           "asset_name": re.sub(r"[^\w .:@/-]", "_", str(ctx.get("asset_name") or ""))[:120]}
    out = spec.render(ctx)
    out.update({"platform": platform, "language": spec.language, "restart": spec.restart,
                "downtime": spec.downtime, "template_version": TEMPLATE_VERSION})
    return out


# --------------------------------------------------------------------------
# platform detection (a suggestion; the person generating can override it)
# --------------------------------------------------------------------------
def detect(*, operating_system: str | None, asset_type: str | None, vendor: str | None,
           product: str | None) -> str | None:
    words = " ".join(x for x in (vendor, product) if x).lower()
    osname = (operating_system or "").lower()
    for needle, key in (("fortios", "fortios"), ("fortigate", "fortios"), ("esxi", "esxi"),
                        ("proxmox", "proxmox"), ("kubernetes", "kubernetes"), ("postgresql", "postgresql"),
                        ("mysql", "mysql"), ("mariadb", "mysql"), ("docker", "docker")):
        if needle in words:
            return key
    for needle, key in (("windows", "windows"), ("ubuntu", "linux_apt"), ("debian", "linux_apt"),
                        ("red hat", "linux_dnf"), ("rhel", "linux_dnf"), ("rocky", "linux_dnf"),
                        ("alma", "linux_dnf"), ("centos", "linux_dnf"), ("fedora", "linux_dnf"),
                        ("oracle linux", "linux_dnf"), ("suse", "linux_zypper"), ("sles", "linux_zypper"),
                        ("esxi", "esxi"), ("fortios", "fortios"), ("proxmox", "proxmox")):
        if needle in osname:
            return key
    if (asset_type or "").lower() in ("container", "image"):
        return "docker"
    if "linux" in osname:
        return "linux_apt"
    if any(w in words for w in ("node.js", "npm")):
        return "webapp_npm"
    return None


#: Lines and inline code that look like commands, for the "AI never adds commands" check.
_COMMAND_WORDS = re.compile(
    r"\b(apt(-get)?|dpkg|dnf|yum|rpm|zypper|esxcli|vmware|kubectl|helm|docker|podman|systemctl|service|"
    r"pveupgrade|pveversion|psql|mysql|npm|npx|pip3?|python3?|composer|winget|choco|wusa|msiexec|"
    r"Install-\w+|Get-\w+|Set-\w+|Remove-\w+|Restart-\w+|Stop-\w+|Start-\w+|Invoke-\w+|iex|"
    r"execute|config|get system|diagnose|rm|mv|cp|dd|mkfs|curl|wget|nc|bash|sh|zsh|powershell|pwsh|cmd|"
    r"sudo|su|chmod|chown|chattr|iptables|nft|ufw|firewall-cmd|reboot|shutdown|halt|kill|pkill|"
    r"crontab|ssh|scp|tar|git)\b", re.IGNORECASE)


def commands_in(text: str) -> set[str]:
    """Normalised command-looking fragments: fenced/indented lines, `inline code`, and
    any line that starts with a command word."""
    found: set[str] = set()
    if not text:
        return found
    fenced = False
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("```"):
            fenced = not fenced
            continue
        candidate = None
        if fenced or raw.startswith(("    ", "\t")) or line.startswith(("$ ", "# ", "> ", "PS>")):
            candidate = line.lstrip("$#>PS ").strip()
        else:
            # A (numbered) line that starts with a command word and carries an
            # argument is a command, whatever follows (pipes, redirections...).
            # Deliberately conservative: prose that happens to start with such a
            # word is refused too, which costs a polish, never a command.
            body = re.sub(r"^\s*(\d+[.)]|[-*])\s+", "", line)
            if _COMMAND_WORDS.match(body) and re.match(r"^\S+\s+\S", body):
                candidate = body
        if candidate:
            found.add(" ".join(candidate.split()).lower())
    for code in re.findall(r"`([^`\n]+)`", text):
        found.add(" ".join(code.split()).lower())
    return {c for c in found if c and _COMMAND_WORDS.search(c)}
