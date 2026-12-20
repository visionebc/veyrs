"""Docker configuration analysis (pure): `docker inspect` output and daemon.json.

Input formats are Docker Engine's documented ones: the array ``docker inspect
<container>...`` prints (``Name``, ``Config``, ``HostConfig``, ``Mounts``,
``NetworkSettings``) and the daemon configuration file ``/etc/docker/
daemon.json`` (dockerd reference, "Daemon configuration file").
"""
from __future__ import annotations

import json
from typing import Any

from .k8s import SEVERITY_ORDER

#: Capabilities that amount to (or come close to) host root.
DANGEROUS_CAPS = frozenset({
    "ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "SYS_RAWIO", "SYS_BOOT", "DAC_READ_SEARCH",
    "DAC_OVERRIDE", "NET_ADMIN", "BPF", "PERFMON", "SYS_TIME", "MAC_ADMIN", "MAC_OVERRIDE",
    "SETFCAP",
})
SOCKETS = ("docker.sock", "containerd.sock", "crio.sock", "podman.sock")
SENSITIVE_MOUNTS = ("/", "/etc", "/root", "/proc", "/sys", "/var/run", "/run", "/boot",
                    "/var/lib/docker")
ALL_INTERFACES = ("", "0.0.0.0", "::", "[::]")


class DockerInputError(ValueError):
    """The upload is neither a docker inspect array nor a daemon.json."""


def load(payload: bytes) -> Any:
    try:
        return json.loads(payload.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DockerInputError(f"not JSON: {exc}") from None


def classify(data: Any) -> str:
    """'inspect' | 'daemon'. An inspect document is an array of containers."""
    if isinstance(data, list):
        if data and not any(isinstance(c, dict) and ("HostConfig" in c or "Config" in c) for c in data):
            raise DockerInputError("the array holds no container (no Config/HostConfig)")
        return "inspect"
    if isinstance(data, dict):
        if "HostConfig" in data or "Config" in data:
            return "inspect"
        return "daemon"
    raise DockerInputError("expected a docker inspect array or a daemon.json object")


def _cap(value: Any) -> str:
    text = str(value or "").strip().upper()
    return text[4:] if text.startswith("CAP_") else text


def _name(container: dict) -> str:
    return str(container.get("Name") or container.get("Id") or "container").lstrip("/")


def analyze_containers(containers: list[dict]) -> list[dict]:
    out: list[dict] = []
    for container in containers:
        if not isinstance(container, dict):
            continue
        name = _name(container)
        config = container.get("Config") or {}
        host = container.get("HostConfig") or {}
        base = {"object": f"container/{name}", "container": name, "image": config.get("Image")}

        def add(rule: str, severity: str, title: str, detail: str, recommendation: str,
                suffix: str = "", **extra: Any) -> None:
            out.append({"ref": f"{rule}:{name}{(':' + suffix) if suffix else ''}", "rule": rule,
                        "severity": severity, "title": title, "detail": detail,
                        "recommendation": recommendation, **base, **extra})

        if host.get("Privileged") is True:
            add("docker.privileged", "critical", f"{name} runs privileged",
                "--privileged gives the container every capability and all host devices.",
                "Remove --privileged; add only the capability the workload needs.")
        caps = sorted({_cap(c) for c in host.get("CapAdd") or []} & DANGEROUS_CAPS)
        if caps:
            add("docker.dangerous_caps", "high", f"{name} adds dangerous capabilities: {', '.join(caps)}",
                "These capabilities let a process inside the container affect the host.",
                "Drop the capabilities or run the task on the host instead.", capabilities=caps)
        sources = [(m.get("Source") or "", m.get("Destination") or "", m.get("RW", True))
                   for m in container.get("Mounts") or [] if isinstance(m, dict)]
        for bind in host.get("Binds") or []:
            parts = str(bind).split(":")
            if len(parts) >= 2:
                sources.append((parts[0], parts[1], not (len(parts) > 2 and "ro" in parts[2].split(","))))
        reported: set[str] = set()
        for source, dest, rw in sources:
            src = str(source).rstrip("/") or "/"
            if src in reported:
                continue
            if any(src.endswith(s) or str(dest).endswith(s) for s in SOCKETS):
                reported.add(src)
                add("docker.socket_mount", "critical", f"{name} mounts the container runtime socket",
                    f"{src} is mounted into the container: whoever controls it controls the host.",
                    "Remove the socket mount; use a narrowly scoped API proxy if the tool needs it.",
                    suffix=src, mount=src)
            elif src in SENSITIVE_MOUNTS:
                reported.add(src)
                add("docker.sensitive_mount", "high" if rw else "medium",
                    f"{name} mounts host path {src}{'' if rw else ' read-only'}",
                    f"The host directory {src} is visible inside the container at {dest}.",
                    "Mount only the directories the workload needs, read-only.",
                    suffix=src, mount=src, read_write=bool(rw))
        user = str(config.get("User") or "").strip()
        if user in ("", "root", "0", "0:0", "root:root"):
            add("docker.root_user", "medium", f"{name} runs as root",
                "No USER is set (or it is root): a container escape lands as root on the host.",
                "Run as an unprivileged user (USER in the image or --user).")
        if host.get("ReadonlyRootfs") is not True:
            add("docker.writable_rootfs", "low", f"{name} has a writable root filesystem",
                "The image filesystem is writable, so a compromise can persist tooling inside it.",
                "Run with --read-only and explicit tmpfs/volume mounts for writable paths.")
        exposed = []
        for port, binds in (host.get("PortBindings") or {}).items():
            for binding in binds or []:
                if isinstance(binding, dict) and str(binding.get("HostIp") or "") in ALL_INTERFACES:
                    exposed.append(f"{binding.get('HostPort') or '?'}->{port}")
        if exposed:
            add("docker.ports_all_interfaces", "medium",
                f"{name} publishes ports on all interfaces: {', '.join(sorted(exposed))}",
                "Published ports bind every host address and bypass host firewall rules (Docker inserts its own).",
                "Bind published ports to a specific address (-p 127.0.0.1:8080:80) or front them with a proxy.",
                ports=sorted(exposed))
        for key, sev, label in (("NetworkMode", "high", "network"), ("PidMode", "high", "PID"),
                                ("IpcMode", "medium", "IPC")):
            if str(host.get(key) or "") == "host":
                add(f"docker.host_{label.lower()}", sev, f"{name} shares the host {label} namespace",
                    f"{key}=host removes the container's {label} isolation.",
                    f"Remove --{label.lower()}=host.")
        for opt in host.get("SecurityOpt") or []:
            text = str(opt).replace(":", "=").lower()
            if text in ("seccomp=unconfined", "apparmor=unconfined"):
                profile = text.split("=")[0]
                add(f"docker.{profile}_unconfined", "high", f"{name} runs with {profile} unconfined",
                    f"The {profile} profile is disabled for this container.",
                    f"Remove --security-opt {profile}=unconfined.")
            elif text == "label=disable":
                add("docker.selinux_disabled", "medium", f"{name} disables SELinux labelling",
                    "label=disable turns off SELinux separation for this container.",
                    "Remove --security-opt label=disable.")
            elif text in ("no-new-privileges=false",):
                add("docker.new_privileges", "low", f"{name} allows new privileges",
                    "no-new-privileges is explicitly off.", "Set --security-opt no-new-privileges.")
    return out


def analyze_daemon(conf: dict, label: str = "daemon.json") -> list[dict]:
    out: list[dict] = []

    def add(rule: str, severity: str, title: str, detail: str, recommendation: str, **extra: Any) -> None:
        out.append({"ref": f"{rule}:{label}", "rule": rule, "severity": severity, "title": title,
                    "detail": detail, "recommendation": recommendation, "object": f"daemon/{label}",
                    **extra})

    hosts = [str(h) for h in conf.get("hosts") or []]
    tcp = [h for h in hosts if h.startswith("tcp://")]
    if tcp and conf.get("tlsverify") is not True:
        add("docker.daemon_tcp_no_tls", "critical",
            f"The Docker API listens on {', '.join(tcp)} without client certificate verification",
            "Anyone who reaches the socket owns the host." + (
                " TLS is on but clients are not verified." if conf.get("tls") else ""),
            "Set tlsverify with tlscacert/tlscert/tlskey, or listen on the unix socket only.", hosts=tcp)
    if conf.get("icc") is not False:
        add("docker.daemon_icc", "medium", "Inter-container communication is enabled on the default bridge",
            "Every container on the default bridge can reach every other one.",
            "Set \"icc\": false and use user-defined networks.")
    if not conf.get("userns-remap"):
        add("docker.daemon_no_userns", "low", "User-namespace remapping is not configured",
            "Root in a container is root on the host.", "Set \"userns-remap\": \"default\".")
    if conf.get("no-new-privileges") is not True:
        add("docker.daemon_new_privileges", "low", "no-new-privileges is not the default",
            "Containers may gain privileges through setuid binaries unless each run sets it.",
            "Set \"no-new-privileges\": true.")
    insecure = [str(r) for r in conf.get("insecure-registries") or []]
    if insecure:
        add("docker.daemon_insecure_registries", "medium",
            f"Insecure registries are allowed: {', '.join(insecure)}",
            "Images from these registries are pulled over plain HTTP or unverified TLS.",
            "Remove insecure-registries; give the registry a trusted certificate.", registries=insecure)
    if conf.get("live-restore") is not True:
        add("docker.daemon_live_restore", "low", "live-restore is off",
            "Restarting the daemon (e.g. to patch it) stops every container, which discourages patching.",
            "Set \"live-restore\": true.")
    return out


def analyze(*, inspect: Any = None, daemon: Any = None, daemon_label: str = "daemon.json") -> dict[str, Any]:
    detections: list[dict] = []
    objects: dict[str, int] = {}
    if inspect is not None:
        containers = inspect if isinstance(inspect, list) else [inspect]
        objects["containers"] = len(containers)
        detections += analyze_containers(containers)
    if daemon is not None:
        if not isinstance(daemon, dict):
            raise DockerInputError("daemon.json must be a JSON object")
        objects["daemon"] = 1
        detections += analyze_daemon(daemon, daemon_label)
    detections.sort(key=lambda d: (-SEVERITY_ORDER.index(d["severity"]), d["ref"]))
    return {"detections": detections, "objects": objects}
