"""The built-in starter set of hunting templates, one or more per ATT&CK tactic.

Written for this module against the normalized event fields
(docs/functional/security-events.md). Each is a starting point -- a
hypothesis and a VQL query that surfaces candidates -- not a detection: the
thresholds are deliberately loose and an analyst tunes them in the hunt.
Templates marked ``requires`` need another module (the TIP ``indicators``
lookup); they are listed but flagged while it is off.
"""
from __future__ import annotations

BUILTIN: tuple[dict, ...] = (
    {"id": "builtin:recon-port-scan", "tactic": "reconnaissance", "technique_ids": ["T1595", "T1046"],
     "name": "Hosts probing many ports",
     "hypothesis": "An external or internal host is scanning our address space for open services.",
     "query": "* | stats dc(destination.port) as ports, dc(destination.ip) as targets by source.ip "
              "| where ports > 50 OR targets > 100 | sort -ports",
     "data_sources": ["firewall", "netflow", "ids"]},
    {"id": "builtin:ia-web-exploit", "tactic": "initial-access", "technique_ids": ["T1190"],
     "name": "Sources causing server errors on web applications",
     "hypothesis": "A public-facing application is being exploited: one source produces bursts of 5xx answers "
                   "across many paths.",
     "query": "http.response.status_code>=500 | stats count() as errors, dc(url.path) as paths by source.ip, "
              "url.domain | where errors > 20 AND paths > 5 | sort -errors",
     "data_sources": ["waf", "proxy", "web server"]},
    {"id": "builtin:ia-phishing-domains", "tactic": "initial-access", "technique_ids": ["T1566.002"],
     "name": "Visits to domains known to threat intelligence", "requires": ["tip"],
     "hypothesis": "Users clicked links to phishing or malware domains that our intelligence already lists.",
     "query": "* | lookup indicators on url.domain | where isnotnull(indicator.id) "
              "| stats count() as visits, dc(user.name) as users by url.domain, indicator.confidence "
              "| sort -visits",
     "data_sources": ["proxy", "dns"]},
    {"id": "builtin:ia-valid-accounts", "tactic": "initial-access", "technique_ids": ["T1078", "T1133"],
     "name": "Accounts signing in from many addresses",
     "hypothesis": "Stolen credentials are being used: one account authenticates successfully from an unusual "
                   "number of source addresses.",
     "query": "event.category=authentication event.outcome=success | stats dc(source.ip) as sources, "
              "count() as logins by user.name | where sources > 5 | sort -sources",
     "data_sources": ["identity provider", "vpn", "windows security"]},
    {"id": "builtin:exec-encoded-powershell", "tactic": "execution", "technique_ids": ["T1059.001", "T1027"],
     "name": "Encoded PowerShell command lines",
     "hypothesis": "An attacker runs PowerShell with an encoded command to hide what it does.",
     "query": "process.name IN (\"powershell.exe\", \"pwsh.exe\") | where like(lower(process.command_line), "
              "\"%-enc%\") OR like(lower(process.command_line), \"%frombase64string%\") "
              "| stats count() as n by host.name, user.name, process.parent.name",
     "data_sources": ["edr", "sysmon"]},
    {"id": "builtin:exec-wmi", "tactic": "execution", "technique_ids": ["T1047"],
     "name": "Processes spawned by WMI",
     "hypothesis": "WMI is used to execute code remotely or persistently.",
     "query": "process.parent.name=\"wmiprvse.exe\" | stats count() as n by host.name, process.name, user.name "
              "| sort -n",
     "data_sources": ["edr", "sysmon"]},
    {"id": "builtin:persist-new-service", "tactic": "persistence", "technique_ids": ["T1543.003"],
     "name": "Newly installed Windows services",
     "hypothesis": "Malware installed itself as a service to survive reboots.",
     "query": "event.action IN (\"service-installed\", \"service-created\") OR winlog.event_id=7045 "
              "| stats count() as n by host.name, service.name, user.name | sort n",
     "data_sources": ["windows system", "edr"]},
    {"id": "builtin:persist-scheduled-task", "tactic": "persistence", "technique_ids": ["T1053.005"],
     "name": "Scheduled tasks created from the command line",
     "hypothesis": "A scheduled task was created to run an attacker's payload.",
     "query": "process.name=\"schtasks.exe\" | where like(lower(process.command_line), \"%/create%\") "
              "| stats count() as n by host.name, user.name, process.command_line",
     "data_sources": ["edr", "sysmon"]},
    {"id": "builtin:persist-account-created", "tactic": "persistence", "technique_ids": ["T1136", "T1098"],
     "name": "Accounts created or added to groups",
     "hypothesis": "An attacker created an account or added one to a privileged group.",
     "query": "event.category=iam event.type IN (creation, change, group) "
              "| stats count() as n by user.name, user.target.name, event.action | sort -n",
     "data_sources": ["active directory", "identity provider"]},
    {"id": "builtin:privesc-exploit-crash", "tactic": "privilege-escalation", "technique_ids": ["T1068"],
     "name": "Unexpected children of system services",
     "hypothesis": "A local exploit makes a system service spawn a shell.",
     "query": "process.parent.name IN (\"services.exe\", \"spoolsv.exe\", \"lsass.exe\") process.name IN "
              "(\"cmd.exe\", \"powershell.exe\", \"rundll32.exe\") | stats count() as n by host.name, "
              "process.parent.name, process.name",
     "data_sources": ["edr", "sysmon"]},
    {"id": "builtin:evasion-log-cleared", "tactic": "defense-impairment", "technique_ids": ["T1685.005"],
     "name": "Security event logs cleared",
     "hypothesis": "Someone cleared event logs to remove traces.",
     "query": "winlog.event_id IN (1102, 104) OR event.action=\"audit-log-cleared\" "
              "| stats count() as n by host.name, user.name",
     "data_sources": ["windows security", "windows system"]},
    {"id": "builtin:evasion-long-cmdline", "tactic": "stealth", "technique_ids": ["T1027"],
     "name": "Very long command lines",
     "hypothesis": "Obfuscated scripts are passed inline on the command line.",
     "query": "* | where len(process.command_line) > 1000 | stats count() as n by host.name, process.name "
              "| sort -n",
     "data_sources": ["edr", "sysmon"]},
    {"id": "builtin:cred-brute-force", "tactic": "credential-access", "technique_ids": ["T1110", "T1110.003"],
     "name": "Failed sign-in bursts and password spraying",
     "hypothesis": "A source is guessing passwords: many failures, possibly across many accounts.",
     "query": "event.category=authentication event.outcome=failure | stats count() as failures, "
              "dc(user.name) as accounts by source.ip | where failures >= 20 | sort -failures",
     "data_sources": ["identity provider", "vpn", "windows security"]},
    {"id": "builtin:cred-lsass-access", "tactic": "credential-access", "technique_ids": ["T1003.001"],
     "name": "Tools touching LSASS",
     "hypothesis": "Credentials are being dumped from LSASS memory.",
     "query": "* | where like(lower(process.command_line), \"%lsass%\") "
              "| stats count() as n by host.name, process.name, user.name",
     "data_sources": ["edr", "sysmon"]},
    {"id": "builtin:disc-account-enum", "tactic": "discovery", "technique_ids": ["T1087", "T1018"],
     "name": "Account and host enumeration commands",
     "hypothesis": "An intruder enumerates domain accounts and hosts after landing.",
     "query": "process.name IN (\"net.exe\", \"net1.exe\", \"nltest.exe\", \"dsquery.exe\", \"adfind.exe\") "
              "| stats count() as n, dc(process.command_line) as variants by host.name, user.name | sort -n",
     "data_sources": ["edr", "sysmon"]},
    {"id": "builtin:lat-rdp-fanout", "tactic": "lateral-movement", "technique_ids": ["T1021.001"],
     "name": "One source opening RDP to many hosts",
     "hypothesis": "An attacker moves laterally over RDP from a compromised host.",
     "query": "destination.port=3389 | stats dc(destination.ip) as targets by source.ip "
              "| where targets >= 5 | sort -targets",
     "data_sources": ["firewall", "netflow", "windows security"]},
    {"id": "builtin:lat-smb-admin-shares", "tactic": "lateral-movement", "technique_ids": ["T1021.002", "T1570"],
     "name": "SMB fan-out to many hosts",
     "hypothesis": "Tools are copied to many hosts over admin shares.",
     "query": "destination.port=445 | stats dc(destination.ip) as targets, sum(network.bytes) as bytes "
              "by source.ip | where targets >= 10 | sort -targets",
     "data_sources": ["firewall", "netflow"]},
    {"id": "builtin:coll-archives", "tactic": "collection", "technique_ids": ["T1560"],
     "name": "Archivers run by users",
     "hypothesis": "Data is staged in archives before exfiltration.",
     "query": "process.name IN (\"7z.exe\", \"rar.exe\", \"winrar.exe\", \"zip\", \"tar\") "
              "| stats count() as n by host.name, user.name, process.name | sort -n",
     "data_sources": ["edr", "sysmon"]},
    {"id": "builtin:c2-dns-long-names", "tactic": "command-and-control", "technique_ids": ["T1071.004", "T1572"],
     "name": "Unusually long DNS names",
     "hypothesis": "A host tunnels data or commands through DNS queries.",
     "query": "* | where isnotnull(dns.question.name) AND len(dns.question.name) > 60 "
              "| stats count() as queries, dc(dns.question.name) as names by source.ip | sort -queries",
     "data_sources": ["dns"]},
    {"id": "builtin:c2-indicator-sweep", "tactic": "command-and-control", "technique_ids": ["T1071"],
     "name": "Connections to addresses known to threat intelligence", "requires": ["tip"],
     "hypothesis": "A host talks to command-and-control infrastructure our intelligence already lists.",
     "query": "* | lookup indicators on destination.ip | where isnotnull(indicator.id) "
              "| stats count() as connections by source.ip, destination.ip, indicator.confidence "
              "| sort -connections",
     "data_sources": ["firewall", "proxy", "netflow"]},
    {"id": "builtin:c2-remote-tools", "tactic": "command-and-control", "technique_ids": ["T1219"],
     "name": "Remote access software",
     "hypothesis": "Commercial remote-access tools are used as a backdoor.",
     "query": "process.name IN (\"anydesk.exe\", \"teamviewer.exe\", \"screenconnect.clientservice.exe\", "
              "\"rustdesk.exe\") | stats count() as n by host.name, user.name, process.name",
     "data_sources": ["edr", "sysmon"]},
    {"id": "builtin:c2-tool-download", "tactic": "command-and-control", "technique_ids": ["T1105"],
     "name": "Built-in binaries downloading files",
     "hypothesis": "certutil / bitsadmin are abused to fetch tools.",
     "query": "process.name IN (\"certutil.exe\", \"bitsadmin.exe\") | where like(lower(process.command_line), "
              "\"%http%\") | stats count() as n by host.name, user.name, process.command_line",
     "data_sources": ["edr", "sysmon"]},
    {"id": "builtin:exfil-large-outbound", "tactic": "exfiltration", "technique_ids": ["T1048", "T1041"],
     "name": "Large outbound transfers",
     "hypothesis": "Data leaves the network in unusually large transfers.",
     "query": "network.direction IN (outbound, egress) | stats sum(network.bytes) as bytes by source.ip, "
              "destination.ip | where bytes > 1000000000 | sort -bytes",
     "data_sources": ["firewall", "netflow", "proxy"]},
    {"id": "builtin:impact-mass-file-changes", "tactic": "impact", "technique_ids": ["T1486"],
     "name": "Processes touching thousands of files",
     "hypothesis": "Ransomware is encrypting files.",
     "query": "event.category=file | stats dc(file.path) as files by host.name, process.name "
              "| where files > 500 | sort -files",
     "data_sources": ["edr", "file integrity"]},
    {"id": "builtin:impact-shadow-copies", "tactic": "impact", "technique_ids": ["T1490"],
     "name": "Shadow copies deleted",
     "hypothesis": "Recovery is being inhibited before encryption.",
     "query": "process.name IN (\"vssadmin.exe\", \"wmic.exe\", \"wbadmin.exe\") "
              "| where like(lower(process.command_line), \"%delete%\") | stats count() as n by host.name, user.name",
     "data_sources": ["edr", "sysmon"]},
)

BY_ID = {t["id"]: t for t in BUILTIN}
