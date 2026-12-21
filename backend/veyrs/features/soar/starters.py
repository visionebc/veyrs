"""Starter playbooks shipped with VEYRS (written for VEYRS; seeded disabled).

`POST /soar/starters` creates the ones a tenant does not have yet, publishes
version 1 of each, and leaves them switched OFF: a playbook starts working on
the day somebody reads it and turns it on, not on the day the module is.
"""
from __future__ import annotations

PHISHING = {
    "schema": 1, "start": "collect",
    "triggers": [
        {"event": "alert.created",
         "when": "lower(default(trigger.payload.category, '')) == 'phishing' "
                 "or 'phish' in lower(default(trigger.payload.title, ''))"},
        {"event": "manual"},
    ],
    "inputs": [
        {"name": "alert_id", "type": "string", "from": "trigger.payload.alert_id"},
        {"name": "subject", "type": "string", "from": "coalesce(trigger.payload.subject, trigger.payload.title)"},
        {"name": "sender", "type": "string", "from": "trigger.payload.sender"},
        {"name": "indicators", "type": "list",
         "from": "default(trigger.payload.indicators, pluck(default(trigger.payload.entities, []), 'value'))",
         "default": []},
        {"name": "severity", "type": "string", "from": "trigger.payload.severity", "default": "medium"},
    ],
    "outputs": {"case_id": "{{ steps.open_case.case_id }}",
                "known_indicators": "{{ default(steps.tip.matched, 0) }}"},
    "settings": {"compensate_on_failure": False, "max_concurrent": 5, "timeout_minutes": 240},
    "steps": [
        {"id": "collect", "type": "set_variable", "name": "Collect the IOCs",
         "params": {"name": "iocs", "value": "{{ unique(default(inputs.indicators, [])) }}"},
         "next": "tip", "position": {"x": 40, "y": 60}},
        {"id": "tip", "type": "enrich", "name": "Look the IOCs up in the TIP",
         "params": {"kind": "indicator", "values": "{{ vars.iocs }}"},
         "retry": {"max_attempts": 3, "backoff_seconds": 30, "factor": 2},
         "on_error": "continue", "next": "facts", "position": {"x": 40, "y": 160}},
        {"id": "facts", "type": "enrich", "name": "Offline facts about the sender and IOCs",
         "params": {"kind": "network", "values": "{{ vars.iocs + [default(inputs.sender, '')] }}"},
         "next": "decide", "position": {"x": 40, "y": 260}},
        {"id": "decide", "type": "condition", "name": "Known-bad, or reported as serious?",
         "params": {"expression": "default(steps.tip.matched, 0) > 0 or inputs.severity in ['high', 'critical']"},
         "branches": {"true": "open_case", "false": "benign"}, "position": {"x": 40, "y": 360}},
        {"id": "benign", "type": "recommend", "name": "Recommend closing as benign",
         "params": {"title": "No known-bad indicator in the reported e-mail",
                    "detail": "None of {{ len(vars.iocs) }} indicator(s) matched the TIP. Review the "
                              "message headers, then close the alert as benign or escalate manually.",
                    "suggested_action": "close_alert_benign"},
         "position": {"x": 320, "y": 460}},
        {"id": "open_case", "type": "create_case", "name": "Open a phishing case",
         "params": {"title": "Phishing: {{ default(inputs.subject, 'reported e-mail') }}",
                    "severity": "high",
                    "entities": "{{ default(trigger.payload.entities, []) }}",
                    "evidence": {"alert_id": "{{ inputs.alert_id }}", "sender": "{{ inputs.sender }}",
                                 "matched": "{{ steps.tip.matched }}"}},
         "next": "evidence", "position": {"x": 40, "y": 460}},
        {"id": "evidence", "type": "collect_evidence", "name": "Snapshot the enrichment into the case",
         "params": {"label": "Phishing triage enrichment", "case_id": "{{ steps.open_case.case_id }}",
                    "data": {"iocs": "{{ vars.iocs }}", "tip": "{{ steps.tip.results }}",
                             "facts": "{{ steps.facts.results }}"}},
         "next": "tell_soc", "position": {"x": 40, "y": 560}},
        {"id": "tell_soc", "type": "notify", "name": "Notify the SOC",
         "params": {"to": ["role:soc-analyst"], "channels": ["in_app", "email"],
                    "subject": "Phishing triage: {{ default(steps.tip.matched, 0) }} known indicator(s)",
                    "body": "Playbook run {{ run.id }} opened case {{ steps.open_case.case_id }} for "
                            "'{{ default(inputs.subject, 'reported e-mail') }}' from {{ default(inputs.sender, '?') }}."},
         "position": {"x": 40, "y": 660}},
    ],
}

KEV_INTERNET = {
    "schema": 1, "start": "lookup",
    "triggers": [{"event": "finding.kev", "when": "trigger.payload.exposure == 'internet'"}],
    "inputs": [{"name": "finding_id", "type": "string", "from": "trigger.payload.finding_id", "required": True},
               {"name": "asset_id", "type": "string", "from": "trigger.payload.asset_id"},
               {"name": "cve_id", "type": "string", "from": "trigger.payload.cve_id"}],
    "outputs": {"ticket": "{{ steps.ticket.reference }}", "due_at": "{{ steps.ticket.due_at }}"},
    "settings": {"compensate_on_failure": True, "max_concurrent": 10, "timeout_minutes": 120},
    "steps": [
        {"id": "lookup", "type": "enrich", "name": "Read the finding",
         "params": {"kind": "finding", "values": "{{ inputs.finding_id }}"},
         "next": "ticket", "position": {"x": 40, "y": 60}},
        {"id": "ticket", "type": "create_ticket", "name": "Open the remediation ticket (SLA of the finding)",
         "params": {"ticket_type": "remediation", "finding_id": "{{ inputs.finding_id }}", "priority": "critical"},
         "next": "tag", "position": {"x": 40, "y": 160}},
        {"id": "tag", "type": "set_field", "name": "Tag the asset kev-exposed",
         "params": {"target": "asset.tags", "id": "{{ inputs.asset_id }}", "value": ["kev-exposed"]},
         "on_error": "continue", "next": "owner", "position": {"x": 40, "y": 260}},
        {"id": "owner", "type": "notify", "name": "Notify the asset owner and the assignee",
         "params": {"to": ["asset_owner", "assignee"], "finding_id": "{{ inputs.finding_id }}",
                    "ticket_id": "{{ steps.ticket.ticket_id }}",
                    "subject": "Exploited vulnerability on an internet-facing asset: {{ default(inputs.cve_id, 'KEV') }}",
                    "body": "{{ default(inputs.cve_id, 'A CVE') }} is in CISA KEV and affects an internet-facing "
                            "asset you own. Ticket {{ steps.ticket.reference }} is due {{ default(steps.ticket.due_at, 'per SLA') }}."},
         "position": {"x": 40, "y": 360}},
    ],
}

BRUTE_FORCE = {
    "schema": 1, "start": "facts",
    "triggers": [{"event": "alert.created",
                  "when": "lower(default(trigger.payload.category, '')) == 'brute_force' "
                          "or 'T1110' in default(trigger.payload.technique_ids, [])"}],
    "inputs": [{"name": "source_ip", "type": "string",
                "from": "coalesce(trigger.payload.source_ip, first(pluck(where(default(trigger.payload.entities, []), 'type', 'ip'), 'value')))",
                "required": True},
               {"name": "alert_id", "type": "string", "from": "trigger.payload.alert_id"}],
    "outputs": {"proposal": "{{ steps.propose.proposal_id }}", "decision": "{{ steps.approve.decision }}"},
    "settings": {"compensate_on_failure": False, "max_concurrent": 5, "timeout_minutes": 1440},
    "steps": [
        {"id": "facts", "type": "enrich", "name": "Is the source internal or trusted?",
         "params": {"kind": "network", "values": "{{ inputs.source_ip }}"},
         "next": "internal", "position": {"x": 40, "y": 60}},
        {"id": "internal", "type": "condition", "name": "Internal or trusted source?",
         "params": {"expression": "steps.facts.results[inputs.source_ip].internal == true "
                                  "or steps.facts.results[inputs.source_ip].trusted_network == true"},
         "branches": {"true": "investigate", "false": "approve"}, "position": {"x": 40, "y": 160}},
        {"id": "investigate", "type": "recommend", "name": "Recommend investigating, not blocking",
         "params": {"title": "Brute force from an internal or trusted address",
                    "detail": "{{ inputs.source_ip }} is internal or in a trusted network: blocking it at the "
                              "edge would not stop it. Investigate the host and the targeted accounts.",
                    "suggested_action": "investigate_host"},
         "position": {"x": 320, "y": 260}},
        {"id": "approve", "type": "approval", "name": "Approve proposing a block",
         "params": {"approver_role": "sentinel-approver", "timeout_minutes": 60,
                    "escalate_to_role": "security-manager", "escalation_minutes": 60,
                    "prompt": "Propose to Sentinel that {{ inputs.source_ip }} is blocked (alert {{ default(inputs.alert_id, '?') }})?",
                    "summary": {"source_ip": "{{ inputs.source_ip }}", "alert": "{{ trigger.payload.title }}"}},
         "branches": {"approved": "propose", "rejected": "declined", "timeout": "declined"},
         "position": {"x": 40, "y": 260}},
        {"id": "propose", "type": "propose_sentinel_action", "name": "Propose block_ip to Sentinel",
         "params": {"action": "block_ip", "target": "{{ inputs.source_ip }}",
                    "reason": "Brute force against {{ default(trigger.payload.target, 'our services') }} "
                              "({{ default(trigger.payload.title, 'alert') }})",
                    "evidence": {"alert_id": "{{ inputs.alert_id }}", "facts": "{{ steps.facts.results }}"}},
         "next": "tell_soc", "position": {"x": 40, "y": 360}},
        {"id": "tell_soc", "type": "notify", "name": "Tell the SOC what was proposed",
         "params": {"to": ["role:soc-analyst"], "channels": ["in_app"],
                    "subject": "Block of {{ inputs.source_ip }} proposed to Sentinel",
                    "body": "Proposal {{ steps.propose.proposal_id }} is {{ steps.propose.status }}."},
         "position": {"x": 40, "y": 460}},
        {"id": "declined", "type": "recommend", "name": "Record why nothing was proposed",
         "params": {"title": "No block proposed", "detail": "Approval outcome: {{ steps.approve.decision }}."},
         "position": {"x": 320, "y": 360}},
    ],
}

INEFFECTIVE = {
    "schema": 1, "start": "case",
    "triggers": [{"event": "sentinel.action_ineffective"},
                 {"event": "sentinel.incident", "when": "trigger.payload.effective == false"}],
    "inputs": [{"name": "action", "type": "string", "from": "trigger.payload.action", "default": "response action"},
               {"name": "target", "type": "string", "from": "trigger.payload.target", "default": "?"},
               {"name": "incident_id", "type": "string", "from": "coalesce(trigger.payload.incident_id, trigger.payload.proposal_id)"}],
    "outputs": {"case_id": "{{ steps.case.case_id }}", "ticket": "{{ steps.ticket.reference }}"},
    "settings": {"compensate_on_failure": False, "max_concurrent": 5, "timeout_minutes": 120},
    "steps": [
        {"id": "case", "type": "create_case", "name": "Open a case",
         "params": {"title": "Sentinel {{ inputs.action }} on {{ inputs.target }} was ineffective",
                    "severity": "high",
                    "entities": [{"type": "ip", "value": "{{ inputs.target }}"}],
                    "evidence": {"incident": "{{ inputs.incident_id }}", "payload": "{{ trigger.payload }}"}},
         "next": "ticket", "position": {"x": 40, "y": 60}},
        {"id": "ticket", "type": "create_ticket", "name": "Open an incident ticket (4 h)",
         "params": {"ticket_type": "incident", "priority": "high", "due_in_hours": 4,
                    "title": "Sentinel {{ inputs.action }} ineffective on {{ inputs.target }}",
                    "description": "The response Sentinel applied did not stop the activity. "
                                   "Incident {{ inputs.incident_id }}; case {{ steps.case.case_id }}."},
         "next": "escalate", "position": {"x": 40, "y": 160}},
        {"id": "escalate", "type": "notify", "name": "Escalate to the security manager",
         "params": {"to": ["role:security-manager", "role:sentinel-approver"],
                    "ticket_id": "{{ steps.ticket.ticket_id }}",
                    "subject": "Escalation: Sentinel {{ inputs.action }} on {{ inputs.target }} did not work",
                    "body": "Ticket {{ steps.ticket.reference }} (due in 4 h). Review the control that "
                            "failed and decide the next measure."},
         "next": "advise", "position": {"x": 40, "y": 260}},
        {"id": "advise", "type": "recommend", "name": "Recommend the next measure",
         "params": {"title": "Consider raising the protection level",
                    "detail": "If the activity continues, propose raise_protection for the affected service "
                              "through Sentinel, and review the signature that should have matched.",
                    "suggested_action": "raise_protection"},
         "position": {"x": 40, "y": 360}},
    ],
}

STARTERS = [
    {"starter": "phishing-triage", "slug": "phishing-triage", "name": "Phishing triage",
     "description": "Enrich the IOCs of a reported phishing alert, open a case with the evidence when "
                    "something is known-bad, and notify the SOC.",
     "tags": ["phishing", "triage"], "definition": PHISHING},
    {"starter": "kev-internet-facing", "slug": "kev-internet-facing", "name": "KEV on an internet-facing asset",
     "description": "When a CISA KEV vulnerability lands on an internet-facing asset: remediation ticket "
                    "with the finding's SLA, tag the asset, notify its owner.",
     "tags": ["kev", "vulnerability"], "definition": KEV_INTERNET},
    {"starter": "brute-force-block", "slug": "brute-force-block", "name": "Brute force: propose a block",
     "description": "On a brute-force alert from an external address, ask a Sentinel approver, then "
                    "propose block_ip to Sentinel (Sentinel's controls decide).",
     "tags": ["sentinel", "brute-force"], "definition": BRUTE_FORCE},
    {"starter": "sentinel-ineffective", "slug": "sentinel-ineffective", "name": "Ineffective Sentinel action: escalate",
     "description": "When Sentinel reports that a response did not work: case, 4-hour incident ticket and "
                    "an escalation to the security manager.",
     "tags": ["sentinel", "escalation"], "definition": INEFFECTIVE},
]
