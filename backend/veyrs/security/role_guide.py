"""What a role lets somebody do, in the words of the console.

Shown behind the (i) beside each role in the console and in the generated
`docs/reference/permissions.md`. Derived from the permissions, so it cannot
promise something a role does not hold, and it works for custom roles too.
"""
from __future__ import annotations

from . import permissions as perms

#: (permission, what it lets a person do, core). core = also listed under "Cannot" when missing.
CAPABILITIES = [
    ("finding:write", "Triage findings: assign them and change their state, one or many at once", True),
    ("risk:write", "Re-score a finding in the CVSS calculator, and request or decide a formal risk acceptance (API; nobody approves their own request)", True),
    ("risk:admin", "Accept a risk with the button on the finding, and re-score every open finding", True),
    ("asset:write", "Create and edit assets, one or many at once, and import an inventory file", True),
    ("asset:delete", "Delete assets", True),
    ("asset:admin", "Manage asset groups", False),
    ("importer:write", "Import scanner reports, run a configured source or scanner, and manage engagements", True),
    ("importer:admin", "Add, change and delete asset sources and scanner connections", True),
    ("ticket:write", "Create tickets, move them and comment on them", True),
    ("ticket:admin", "Set automatic ticket creation and the ITSM connections", False),
    ("agent:write", "Start and cancel scans", True),
    ("agent:admin", "Enrol scan agents and choose what they may run", False),
    ("sla:write", "Create and edit SLA policies and upgrade path rules", True),
    ("sla:admin", "Delete SLA policies", False),
    ("escalation:write", "Create escalation ladders", False),
    ("riskprofile:write", "Create risk profiles", False),
    ("workflow:write", "Create and edit workflows", False),
    ("riskregister:write", "Add and edit entries of the risk register", False),
    ("riskregister:delete", "Remove entries of the risk register", False),
    ("compliance:write", "Record how controls are met and run compliance assessments", False),
    ("evidence:write", "Attach evidence to controls", False),
    ("grc:write", "Write policies, run control assessments and keep treatment plans", False),
    ("document:write", "Add and edit documents", False),
    ("knowledge:write", "Write and publish knowledge articles", False),
    ("remediation:write", "Write remediation guidance and scripts, and review scripts", False),
    ("change:write", "Open change requests and carry them through", False),
    ("case:write", "Open and work cases", False),
    ("event:write", "Send in security events", False),
    ("detection:write", "Write, test, enable and tune detection rules", False),
    ("soar:write", "Write, publish and run playbooks", False),
    ("hunt:write", "Run threat hunts", False),
    ("tip:write", "Manage threat indicators", False),
    ("ueba:write", "Review behaviour anomalies", False),
    ("xdr:write", "Work attack chains and pull from XDR connections", False),
    ("sentinel:write", "Propose, approve, reject and roll back Sentinel actions", False),
    ("ipblock:write", "Block and unblock IP addresses on the FortiGates and at Cloudflare", False),
    ("ipblock:admin", "Connect the firewalls and Cloudflare zones that block addresses, set what may never be blocked, and write WAF rules at Cloudflare", False),
    ("dnsreview:read", "See which names and addresses each device asked for (private: every look is written down)", False),
    ("dnsreview:write", "Decide in the DNS review what is fine or never allowed, and open alerts from it", False),
    ("dnsreview:admin", "Mark countries for the DNS review and name the company's DNS servers", False),
    ("easm:write", "Run external scans inside authorized scopes and turn hosts into assets", False),
    ("attackpath:write", "Recalculate attack paths and add relationships", False),
    ("bizservice:write", "Create and edit business services", False),
    ("sbom:write", "Import software bills of materials", False),
    ("cloud:write", "Import and analyse cloud and container posture", False),
    ("identity:write", "Collect from configured directories and review identity detections", False),
    ("secretexposure:write", "Scan for exposed secrets and review them", False),
    ("dashboard:write", "Create and edit dashboards", False),
    ("ai:read", "Ask the AI assistant", False),
    ("audit:read", "Read the audit log", True),
    ("user:write", "Create and edit users and set their passwords", True),
    ("team:write", "Create and edit teams and their members", False),
    ("role:admin", "Create roles, and limit a user to some teams", True),
    ("apikey:write", "Issue API keys", False),
    ("settings:admin", "Change the organization's settings: sign-in, passwords, two-factor, scanning, ticketing", True),
    ("ai:admin", "Choose the AI providers and what they may receive", False),
    ("notification:admin", "Manage webhooks, notification texts and the digest", False),
    ("platform:admin", "Open the installation-wide pages (only in the organization VEYRS was installed for)", False),
]
#: Granted by some role but checked by no route: they open nothing by themselves.
UNUSED_WRITES = {"product:write", "vulnerability:write", "report:write", "ai:write"}
AREA = {
    "agent": "scan agents", "apikey": "API keys", "attackpath": "attack paths", "audit": "audit log",
    "bizservice": "business services", "cloud": "cloud posture", "compliance": "compliance", "cve": "CVEs",
    "dnsreview": "DNS review", "easm": "external exposure", "escalation": "escalation ladders", "event": "security events",
    "evidence": "evidence", "grc": "governance", "hunt": "threat hunts", "identity": "identity exposure",
    "importer": "imports", "intel": "threat intel", "ipblock": "blocked addresses", "knowledge": "knowledge articles", "remediation": "remediation guidance",
    "risk": "risk scores", "riskprofile": "risk profiles", "riskregister": "risk register", "sbom": "software bills of materials",
    "secretexposure": "exposed secrets", "sentinel": "Sentinel", "settings": "settings", "sla": "SLA policies",
    "soar": "playbooks", "tip": "threat indicators", "ueba": "behaviour anomalies", "vulnerability": "vulnerabilities", "xdr": "XDR",
}


def undescribed(permissions: list[str]) -> list[str]:
    """Permissions that change something and have no text here."""
    if perms.WILDCARD in permissions:
        return []
    return sorted({p for p in perms.expand(permissions) if not p.endswith(":read")}
                  - {p for p, _t, _c in CAPABILITIES} - UNUSED_WRITES)


def explain(permissions: list[str]) -> dict[str, list[str]]:
    held = perms.expand(permissions)
    acts_on = {p.split(":")[0] for p, _t, _c in CAPABILITIES if p in held}
    read = {p.split(":")[0] for p in held if p.endswith(":read")}
    return {
        "can": [t for p, t, _c in CAPABILITIES if p in held],
        "cannot": [t for p, t, core in CAPABILITIES if core and p not in held],
        "reads": sorted(AREA.get(r, r + "s") for r in read - acts_on - {"product"}),
        "permissions": [perms.WILDCARD] if perms.WILDCARD in permissions else sorted(held),
    }
