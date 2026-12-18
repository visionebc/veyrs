"""Signal extraction: which stored events matter for cross-domain correlation.

Runs in the events post-store hook (hooks.py), synchronously in the ingest
worker, so everything here is pure Python over the stored rows: no network,
no per-row queries. A row becomes at most one signal, and only rows a
detector cares about become signals at all.

Domain classification (identity / endpoint / network / cloud) uses, in this
order: an explicit `labels.xdr_domain` (set by the XDR connectors from the
vendor's own service source), the dataset prefix, then the ECS category.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import re
from typing import Any

UTC = dt.timezone.utc

CLOUD_PREFIXES = ("aws", "azure", "gcp", "cloud", "o365", "m365", "office365", "entra.audit")
IDENTITY_HINTS = ("auth", "identity", "okta", "aad", "entra", "ldap", "radius", "kerberos", "sso")
ENDPOINT_PREFIXES = ("xdr.", "windows", "sysmon", "wazuh", "edr", "crowdstrike", "defender",
                     "osquery", "auditd")
NETWORK_HINTS = ("fortinet", "fortigate", "suricata", "zeek", "firewall", "ids", "netflow", "ipfix",
                 "paloalto", "cef", "proxy", "dns", "fortiweb", "waf")
ENDPOINT_CATEGORIES = {"process", "file", "malware", "driver", "registry", "library"}
NETWORK_CATEGORIES = {"network", "intrusion_detection", "web"}
IDENTITY_CATEGORIES = {"authentication", "iam", "session"}

#: Processes attackers use to live off the land, with the command-line
#: patterns that make their use suspicious (lower-case regex) and the ATT&CK
#: technique each pattern indicates. Our own list, from public descriptions
#: of these techniques; no third-party rule text.
SUSPICIOUS_PROCESS: tuple[tuple[str, str, str, str], ...] = (
    ("powershell.exe", r"(-enc(odedcommand)?\s|-e\s+[a-z0-9+/=]{20,}|frombase64string)",
     "T1059.001", "PowerShell with an encoded command"),
    ("powershell.exe", r"(downloadstring|downloadfile|invoke-webrequest|iwr\s|net\.webclient)",
     "T1105", "PowerShell downloading content"),
    ("powershell.exe", r"(iex\s*\(|invoke-expression)", "T1059.001", "PowerShell invoking an expression"),
    ("pwsh.exe", r"(-enc(odedcommand)?\s|frombase64string|downloadstring)", "T1059.001",
     "PowerShell Core with an encoded or download command"),
    ("certutil.exe", r"(-urlcache|-decode|-encode)", "T1105", "certutil used to fetch or decode a file"),
    ("mshta.exe", r"(https?://|javascript:|vbscript:)", "T1218.005", "mshta running remote or inline script"),
    ("rundll32.exe", r"(javascript:|https?://|\\\\[0-9a-z.]+\\)", "T1218.011", "rundll32 proxy execution"),
    ("regsvr32.exe", r"(/i:https?://|scrobj\.dll)", "T1218.010", "regsvr32 loading a remote scriptlet"),
    ("bitsadmin.exe", r"/transfer", "T1197", "BITS job transferring a file"),
    ("wmic.exe", r"process\s+call\s+create", "T1047", "WMIC creating a process"),
    ("vssadmin.exe", r"delete\s+shadows", "T1490", "shadow copies deleted"),
    ("wbadmin.exe", r"delete\s+(catalog|systemstatebackup)", "T1490", "backup catalog deleted"),
    ("bcdedit.exe", r"recoveryenabled\s+no", "T1490", "recovery disabled"),
    ("procdump.exe", r"lsass", "T1003.001", "LSASS memory dumped"),
    ("procdump64.exe", r"lsass", "T1003.001", "LSASS memory dumped"),
    ("rundll32.exe", r"comsvcs\.dll.*minidump", "T1003.001", "LSASS dump through comsvcs"),
    ("reg.exe", r"save\s+hklm\\(sam|security|system)", "T1003.002", "registry hive saved for credentials"),
    ("ntdsutil.exe", r"(ifm|create\s+full)", "T1003.003", "NTDS database copied"),
    ("schtasks.exe", r"/create.*(/ru\s+system|https?://|powershell)", "T1053.005",
     "scheduled task created to run with SYSTEM or a script"),
    ("net.exe", r"(user\s+\S+\s+\S+\s+/add|localgroup\s+administrators\s+\S+\s+/add)", "T1136.001",
     "local account or administrator membership added"),
    ("net1.exe", r"(user\s+\S+\s+\S+\s+/add|localgroup\s+administrators)", "T1136.001",
     "local account or administrator membership added"),
)
TOOL_NAMES = {"mimikatz.exe": ("T1003", "credential dumping tool"),
              "psexec.exe": ("T1569.002", "remote service execution tool"),
              "psexesvc.exe": ("T1569.002", "remote service execution (PsExec service)"),
              "rubeus.exe": ("T1558", "Kerberos ticket abuse tool"),
              "sharphound.exe": ("T1087", "directory enumeration tool")}
PRIVILEGED_GROUP = re.compile(r"(admin|domain admins|enterprise admins|schema admins|backup operators)", re.I)
PRIV_TECHNIQUES = {"T1068", "T1548", "T1134", "T1078.002", "T1484"}
SUSPICIOUS_PORTS = {4444, 1337, 31337, 6667, 6697, 5555, 9001, 8333}
LARGE_OUTBOUND_BYTES = 1_000_000_000
CLOUD_RISKY_ACTIONS = {
    "stoplogging": ("T1685.002", "cloud audit logging stopped"),
    "deletetrail": ("T1685.002", "cloud audit trail deleted"),
    "updatetrail": ("T1685.002", "cloud audit trail changed"),
    "deleteflowlogs": ("T1685.002", "network flow logs deleted"),
    "putbucketpolicy": ("T1530", "storage bucket policy changed"),
    "putbucketacl": ("T1530", "storage bucket ACL changed"),
    "createaccesskey": ("T1098.001", "access key created"),
    "attachuserpolicy": ("T1098", "policy attached to a user"),
    "createloginprofile": ("T1098", "console password created for a user"),
    "updateassumerolepolicy": ("T1098", "role trust policy changed"),
    "disablekey": ("T1485", "encryption key disabled"),
    "scheduledkeydeletion": ("T1485", "encryption key scheduled for deletion"),
    "add member to role": ("T1098.003", "member added to a directory role"),
    "consent to application": ("T1528", "application consent granted"),
}


def _get(doc: Any, path: str) -> Any:
    """Read a dotted path from a nested document (or a flat dotted dict)."""
    if not isinstance(doc, dict):
        return None
    if path in doc:
        return doc[path]
    cur: Any = doc
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _lower(v: Any) -> str:
    return str(v).lower() if v is not None else ""


#: Internal address space: an address outside these is "external" (the
#: documentation ranges count as external on purpose -- they stand in for
#: Internet addresses in examples and tests).
INTERNAL_NETS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "0.0.0.0/8", "224.0.0.0/4", "255.255.255.255/32",
    "fc00::/7", "fe80::/10", "::1/128", "ff00::/8"))


def is_public(ip: str | None) -> bool:
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return not any(a in n for n in INTERNAL_NETS if n.version == a.version)


def classify(dataset: str | None, category: Any = None, explicit: str | None = None) -> str:
    if explicit in ("identity", "endpoint", "network", "cloud"):
        return explicit
    ds = _lower(dataset)
    cats = {c.lower() for c in (category if isinstance(category, (list, tuple)) else [category]) if c}
    if ds.startswith(CLOUD_PREFIXES):
        return "cloud"
    if cats & IDENTITY_CATEGORIES or any(h in ds for h in IDENTITY_HINTS):
        return "identity"
    if ds.startswith(ENDPOINT_PREFIXES) or cats & ENDPOINT_CATEGORIES:
        return "endpoint"
    if cats & NETWORK_CATEGORIES or any(h in ds for h in NETWORK_HINTS):
        return "network"
    return "other"


def _techniques(row: dict, doc: dict) -> list[str]:
    raw = row.get("threat_technique_ids") or _get(doc, "threat.technique.id") or []
    if isinstance(raw, str):
        raw = [raw]
    return sorted({str(t).upper() for t in raw if str(t).upper().startswith("T")})[:20]


def extract(row: dict) -> dict | None:
    """One stored event row -> a signal dict, or None."""
    doc = row.get("doc") or {}
    dataset = row.get("dataset") or _get(doc, "event.dataset") or ""
    category = row.get("event_category") or _get(doc, "event.category")
    domain = classify(dataset, category, _get(doc, "labels.xdr_domain"))
    sev = int(row.get("severity") or 0)
    user = row.get("user_name") or _get(doc, "user.name")
    host = row.get("host_name") or _get(doc, "host.name")
    src = row.get("src_ip") or _get(doc, "source.ip")
    dst = row.get("dst_ip") or _get(doc, "destination.ip")
    techniques = _techniques(row, doc)
    proc = _lower(row.get("process_name") or _get(doc, "process.name"))
    cmd = _lower(row.get("process_command_line") or _get(doc, "process.command_line"))
    action = _lower(row.get("event_action") or _get(doc, "event.action"))
    outcome = _lower(row.get("event_outcome") or _get(doc, "event.outcome"))
    kind_ = _lower(row.get("event_kind") or _get(doc, "event.kind"))
    event_id = _get(doc, "winlog.event_id")
    try:
        event_id = int(event_id) if event_id is not None else None
    except (TypeError, ValueError):
        event_id = None
    base = {"dataset": dataset[:120] or "unknown", "domain": domain, "severity": sev,
            "user_name": (str(user)[:255] if user else None), "host_name": (str(host)[:255] if host else None),
            "source_ip": str(src) if src else None, "destination_ip": str(dst) if dst else None,
            "technique_ids": techniques, "event_id": row.get("id"), "event_ts": row.get("ts"),
            "ts": row.get("ts")}

    def sig(kind: str, summary: str, severity: int | None = None, extra_t: str | None = None,
            **detail: Any) -> dict:
        t = sorted(set(techniques) | ({extra_t} if extra_t else set()))
        return {**base, "kind": kind, "summary": summary[:500],
                "severity": max(sev, severity or 0), "technique_ids": t, "detail": detail}

    # 1. Vendor alerts (EDR / XDR / Wazuh) -- already a judgement by a sensor.
    if dataset.startswith("xdr.") or (kind_ == "alert" and sev >= 40):
        return sig("edr_alert", str(row.get("rule_name") or _get(doc, "rule.name")
                                    or row.get("message") or "vendor alert"),
                   vendor=row.get("observer_vendor") or _get(doc, "observer.vendor"))
    if dataset.startswith("wazuh") and sev >= 50:
        return sig("edr_alert", str(row.get("rule_name") or _get(doc, "rule.name") or "Wazuh alert"),
                   vendor="Wazuh")
    # 2. Suspicious process creation (EDR process events, Windows 4688, Sysmon 1).
    if proc and (event_id in (4688, 1) or "process" in _lower(category) or cmd):
        if proc in TOOL_NAMES:
            t, what = TOOL_NAMES[proc]
            return sig("suspicious_process", f"{what}: {proc}", 70, t, process=proc, command_line=cmd[:500])
        for name, pattern, t, what in SUSPICIOUS_PROCESS:
            if proc == name and re.search(pattern, cmd):
                return sig("suspicious_process", f"{what} ({proc})", 60, t, process=proc,
                           command_line=cmd[:500])
    # 3. Logons: network (3) / remote interactive (10) -> lateral movement input.
    logon_type = _get(doc, "winlog.logon.type")
    if event_id == 4624 and str(logon_type) in ("3", "10"):
        rdp = str(logon_type) == "10"
        return sig("remote_logon", f"{'RDP' if rdp else 'network'} logon by {user} on {host}"
                   + (f" from {src}" if src else ""), 20, "T1021.001" if rdp else "T1021",
                   logon_type=int(logon_type))
    # 4. Privilege escalation.
    if event_id == 4672 and user and not str(user).endswith("$") and \
            _lower(user) not in ("system", "local service", "network service"):
        return sig("privilege_escalation", f"special privileges assigned to {user} on {host}", 40,
                   "T1078", privileges=(_get(doc, "winlog.privileges") or [])[:10])
    if event_id in (4728, 4732, 4756):
        group = str(_get(doc, "group.name") or "")
        if PRIVILEGED_GROUP.search(group):
            return sig("privilege_escalation", f"member added to privileged group {group}", 60, "T1098",
                       group=group, target=_get(doc, "user.target.name"))
    if event_id == 4720:
        return sig("privilege_escalation", f"user account created: {_get(doc, 'user.target.name')}",
                   45, "T1136", target=_get(doc, "user.target.name"))
    if set(techniques) & PRIV_TECHNIQUES:
        return sig("privilege_escalation", str(row.get("rule_name") or "privilege escalation technique"), 50)
    # 5. Authentication outcomes.
    if "authentication" in _lower(category) or event_id in (4625, 4771, 4776):
        if outcome == "failure" or event_id == 4625:
            return sig("auth_failure", f"failed logon for {user}" + (f" from {src}" if src else ""), 0)
        if outcome == "success" and is_public(src):
            return sig("auth_success_external", f"logon by {user} from public address {src}", 25)
    # 6. Abnormal network connections.
    dport = row.get("dst_port") or _get(doc, "destination.port")
    if domain == "network" or row.get("dst_ip"):
        matched = _get(doc, "threat.indicator.matched")
        if matched:
            return sig("abnormal_connection", f"connection matching a threat indicator: {src} -> {dst}",
                       70, "T1071", indicators=matched if isinstance(matched, list) else [matched])
        try:
            port = int(dport) if dport is not None else None
        except (TypeError, ValueError):
            port = None
        if port in SUSPICIOUS_PORTS and is_public(dst):
            return sig("abnormal_connection", f"outbound to {dst}:{port} (port associated with "
                       "remote access tooling)", 55, "T1571", port=port)
        nbytes = row.get("network_bytes") or _get(doc, "network.bytes")
        try:
            nbytes = int(nbytes) if nbytes is not None else 0
        except (TypeError, ValueError):
            nbytes = 0
        if nbytes >= LARGE_OUTBOUND_BYTES and is_public(dst) and not is_public(src):
            return sig("abnormal_connection", f"large outbound transfer to {dst} ({nbytes} bytes)", 55,
                       "T1048", bytes=nbytes)
    # 7. Cloud control-plane anomalies.
    if domain == "cloud":
        for key, (t, what) in CLOUD_RISKY_ACTIONS.items():
            if key in action.replace("_", "").replace("-", "") or key == action:
                return sig("cloud_anomaly", f"{what} ({action})", 60, t, action=action)
        if "consolelogin" in action and _lower(_get(doc, "event.reason")).find("mfa") >= 0:
            return sig("cloud_anomaly", "console login without MFA", 50, "T1078.004", action=action)
    # 8. Anything else this severe is worth a place on a chain.
    if sev >= 80:
        return sig("high_severity", str(row.get("rule_name") or row.get("message") or dataset)[:300])
    return None


def aggregate(signals: list[dict]) -> list[dict]:
    """Collapse auth failures per (user, source, host) within one batch."""
    out: list[dict] = []
    failures: dict[tuple, dict] = {}
    for s in signals:
        if s["kind"] != "auth_failure":
            out.append(s)
            continue
        key = (s["user_name"], s["source_ip"], s["host_name"])
        cur = failures.get(key)
        if cur is None:
            failures[key] = {**s, "count": 1}
        else:
            cur["count"] += 1
            if s["ts"] and cur["ts"] and s["ts"] > cur["ts"]:
                cur["ts"] = s["ts"]
    for f in failures.values():
        f["summary"] = f"{f['count']} failed logon(s) for {f['user_name']}" + (
            f" from {f['source_ip']}" if f["source_ip"] else "")
        out.append(f)
    return out
