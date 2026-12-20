"""Built-in starter rules (VEYRS content, written for the normalized events).

Installed for every tenant the first time the scheduler sees it with the
module on (or through ``POST /detection/rules/starter``), as **deployed but
disabled**: approved VEYRS content that a tenant opts into rule by rule.
A tenant may tune them like any rule (tune -> review -> approve -> deploy).
"""
from __future__ import annotations

import datetime as dt
import logging
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...db import set_tenant
from . import rules as rules_mod
from .models import DetectionRule, DetectionSettings

log = logging.getLogger("veyrs.detection.starter")
UTC = dt.timezone.utc
STARTER_VERSION = 1
AUTHOR = "VEYRS starter content"

ADMIN_GROUP_SIGMA = """\
title: Member added to a privileged group
id: veyrs-starter-admin-group-member
status: stable
description: A member was added to an administrative security group (4728 global, 4732 local,
    4756 universal group).
author: VEYRS starter content
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID:
            - 4728
            - 4732
            - 4756
    privileged:
        TargetUserName|contains:
            - admin
            - Backup Operators
            - Account Operators
            - Server Operators
    condition: selection and privileged
falsepositives:
    - Planned administrative changes (record them as a maintenance window or an exception)
level: high
tags:
    - attack.persistence
    - attack.privilege_escalation
    - attack.t1098
"""

SERVICE_INSTALL_SIGMA = """\
title: New service installed
id: veyrs-starter-service-install
status: stable
description: A service was installed on a Windows host (System log, event 7045). Common for
    software deployment, also how attackers persist and move laterally.
author: VEYRS starter content
logsource:
    product: windows
    service: system
detection:
    selection:
        EventID: 7045
    condition: selection
falsepositives:
    - Software installation and updates
level: low
tags:
    - attack.persistence
    - attack.t1543.003
"""

WIN_FAILED = "event.dataset=windows.security winlog.event_id=4625"
WIN_SUCCESS = "event.dataset=windows.security winlog.event_id=4624"
WAF_ATTACK = "event.category=intrusion_detection event.dataset=fortiweb.attack"

STARTER: list[dict] = [
    {"key": "starter.win-brute-force", "name": "Brute force against an account",
     "rule_type": "vql", "severity": "medium", "risk_score": 40,
     "description": "Ten or more failed Windows logons (4625) for one account within five minutes.",
     "definition": {"query": WIN_FAILED, "group_by": ["user.name"],
                    "threshold": {"func": "count", "op": ">=", "value": 10}},
     "entity_mapping": [{"type": "user", "field": "user.name"}],
     "lookback_seconds": 300, "interval_seconds": 300, "technique_ids": ["T1110.001"],
     "tactics": ["credential-access"], "data_dependencies": ["windows.security (4625)"],
     "false_positive_notes": "A service with an expired password retries constantly; add an exception for that account.",
     "title_template": "Brute force against {user.name} ({value} failed logons)"},
    {"key": "starter.win-password-spray", "name": "Password spray from one address",
     "rule_type": "vql", "severity": "high", "risk_score": 60,
     "description": "Failed Windows logons (4625) for ten or more distinct accounts from one source address within ten minutes.",
     "definition": {"query": WIN_FAILED, "group_by": ["source.ip"],
                    "threshold": {"func": "dc", "field": "user.name", "op": ">=", "value": 10}},
     "entity_mapping": [{"type": "ip", "field": "source.ip"}],
     "lookback_seconds": 600, "interval_seconds": 300, "technique_ids": ["T1110.003"],
     "tactics": ["credential-access"], "data_dependencies": ["windows.security (4625 with IpAddress)"],
     "false_positive_notes": "A jump host or VDI broker relaying many users; add it as a trusted network or an exception.",
     "title_template": "Password spray from {source.ip} ({value} accounts)"},
    {"key": "starter.win-success-after-failures", "name": "Successful logon after repeated failures",
     "rule_type": "sequence", "severity": "high", "risk_score": 70,
     "description": "Five or more failed logons followed by a successful logon of the same account within 30 minutes.",
     "definition": {"by": ["user.name"], "window_seconds": 1800, "steps": [
         {"name": "failed logons", "query": WIN_FAILED, "min_count": 5},
         {"name": "successful logon", "query": WIN_SUCCESS, "min_count": 1}]},
     "entity_mapping": [{"type": "user", "field": "user.name"}],
     "lookback_seconds": 1800, "interval_seconds": 300, "technique_ids": ["T1110"],
     "tactics": ["credential-access"], "data_dependencies": ["windows.security (4624, 4625)"],
     "false_positive_notes": "A user who mistyped a new password several times.",
     "title_template": "{user.name} logged on after repeated failures"},
    {"key": "starter.win-admin-group-member", "name": "Member added to a privileged group",
     "rule_type": "sigma", "risk_score": 60,
     "definition": {"yaml": ADMIN_GROUP_SIGMA},
     "entity_mapping": [{"type": "user", "field": "user.target.name"}, {"type": "host", "field": "host.name"}],
     "lookback_seconds": 300, "interval_seconds": 300,
     "title_template": "{user.target.name} added to a privileged group on {host.name}"},
    {"key": "starter.win-service-install", "name": "New service installed",
     "rule_type": "sigma", "risk_score": 15, "rba_only": True,
     "definition": {"yaml": SERVICE_INSTALL_SIGMA},
     "entity_mapping": [{"type": "host", "field": "host.name"}, {"type": "service", "field": "service.name"}],
     "lookback_seconds": 300, "interval_seconds": 300},
    {"key": "starter.suricata-high-on-kev-asset", "name": "High-severity IDS alert on an asset with a KEV finding",
     "rule_type": "vql", "severity": "critical", "risk_score": 90,
     "description": "A Suricata alert of high severity whose target is an asset that has an open finding listed in CISA KEV.",
     "definition": {"query": "event.dataset=suricata.alert event.severity>=70",
                    "context_conditions": [{"type": "asset_kev_finding"}]},
     "entity_mapping": [{"type": "ip", "field": "destination.ip"}, {"type": "ip", "field": "source.ip"},
                        {"type": "asset", "field": "asset.id"}],
     "lookback_seconds": 300, "interval_seconds": 120, "technique_ids": ["T1190"],
     "tactics": ["initial-access"], "data_dependencies": ["suricata.alert", "findings (KEV)"],
     "false_positive_notes": "Signatures that fire on scanner traffic; tune by signature (rule.id) with an exception.",
     "title_template": "IDS alert against {destination.ip}, which has a KEV finding"},
    {"key": "starter.waf-attack-burst", "name": "WAF attack burst against a host",
     "rule_type": "vql", "severity": "low", "risk_score": 20, "rba_only": True,
     "description": "Twenty or more WAF attack events against one destination within ten minutes (risk only).",
     "definition": {"query": WAF_ATTACK, "group_by": ["destination.ip"],
                    "threshold": {"func": "count", "op": ">=", "value": 20}},
     "entity_mapping": [{"type": "ip", "field": "destination.ip"}],
     "lookback_seconds": 600, "interval_seconds": 300, "technique_ids": ["T1190"],
     "tactics": ["initial-access"], "data_dependencies": ["fortiweb.attack"]},
    {"key": "starter.waf-burst-vulnerable-asset", "name": "WAF attack burst against a vulnerable asset",
     "rule_type": "vql", "severity": "high", "risk_score": 60,
     "description": "A WAF attack burst whose target asset has an open high or critical finding.",
     "definition": {"query": WAF_ATTACK, "group_by": ["destination.ip", "asset.id"],
                    "threshold": {"func": "count", "op": ">=", "value": 20},
                    "context_conditions": [{"type": "asset_open_finding", "min_severity": "high"}]},
     "entity_mapping": [{"type": "ip", "field": "destination.ip"}, {"type": "asset", "field": "asset.id"}],
     "lookback_seconds": 600, "interval_seconds": 300, "technique_ids": ["T1190"],
     "tactics": ["initial-access"], "data_dependencies": ["fortiweb.attack", "findings"],
     "title_template": "WAF attack burst ({value}) against vulnerable {destination.ip}"},
    {"key": "starter.web-5xx-spike", "name": "Web server error spike",
     "rule_type": "statistical", "severity": "medium", "risk_score": 25, "rba_only": True,
     "description": "Hourly count of HTTP 5xx responses per server far above its own median (median/MAD).",
     "definition": {"query": "http.response.status_code>=500", "entity_field": "destination.ip",
                    "metric": "count", "bucket_seconds": 3600, "baseline_buckets": 168, "k": 4.0,
                    "min_value": 50, "min_history_buckets": 24},
     "entity_mapping": [{"type": "ip", "field": "destination.ip"}],
     "lookback_seconds": 3600, "interval_seconds": 900, "technique_ids": ["T1499"],
     "tactics": ["impact"], "data_dependencies": ["web logs with http.response.status_code"]},
    {"key": "starter.web-5xx-with-waf-attacks", "name": "Web errors spike while under WAF attack",
     "rule_type": "correlation", "severity": "high", "risk_score": 70,
     "description": "The same server shows a 5xx spike and a WAF attack burst within one hour.",
     "definition": {"rule_keys": ["starter.web-5xx-spike", "starter.waf-attack-burst"],
                    "min_distinct_rules": 2, "window_seconds": 3600, "entity_types": ["ip"]},
     "lookback_seconds": 3600, "interval_seconds": 300, "technique_ids": ["T1190"],
     "tactics": ["initial-access"]},
    {"key": "starter.multi-detection-entity", "name": "Several detections on one entity",
     "rule_type": "correlation", "severity": "high", "risk_score": 50,
     "description": "Three or more different rules matched the same user, host or address within 24 hours.",
     "definition": {"min_distinct_rules": 3, "window_seconds": 86400,
                    "entity_types": ["user", "host", "ip"]},
     "lookback_seconds": 86400, "interval_seconds": 600},
]


def _marker(session: Session, org_id: uuid.UUID) -> DetectionSettings:
    row = session.execute(select(DetectionSettings).where(
        DetectionSettings.organization_id == org_id)).scalar_one_or_none()
    if row is None:
        row = DetectionSettings(organization_id=org_id, values={})
        session.add(row)
    return row


def install(session: Session, org_id: uuid.UUID, *, force: bool = False) -> int:
    """Create the missing starter rules (deployed, disabled). Returns how many."""
    set_tenant(session, org_id)
    marker = _marker(session, org_id)
    if not force and int((marker.values or {}).get("_starter_version") or 0) >= STARTER_VERSION:
        return 0
    have = set(session.execute(select(DetectionRule.key).where(
        DetectionRule.organization_id == org_id, DetectionRule.key.like("starter.%"))).scalars())
    now = dt.datetime.now(UTC)
    created = 0
    for spec in STARTER:
        if spec["key"] in have:
            continue
        data = {k: v for k, v in spec.items() if k != "key"}
        try:
            with session.begin_nested():
                rule = rules_mod.create(session, org_id, data, actor_id=None, actor_label=AUTHOR,
                                        builtin=True, key=spec["key"],
                                        source_meta={"starter_version": STARTER_VERSION})
                rule.status = "deployed"
                rule.tested_version = rule.approved_version = rule.deployed_version = 1
                rule.approved_by_label = AUTHOR
                rule.approved_at = rule.deployed_at = now
                rule.enabled = False
                rules_mod.event(session, rule, "installed", frm="draft", to="deployed", version=1,
                                note="starter content, deployed disabled", actor_label=AUTHOR)
                session.flush()
            created += 1
        except rules_mod.RuleError as exc:
            log.error("starter rule %s could not be installed: %s", spec["key"], exc)
    set_tenant(session, org_id)
    marker = _marker(session, org_id)
    marker.values = {**(marker.values or {}), "_starter_version": STARTER_VERSION}
    session.flush()
    return created
