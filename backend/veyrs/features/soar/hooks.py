"""SOAR registrations with the rest of VEYRS (imported once per process by modules.load_hooks).

* The workflow engine's listener seam (`services.workflow.add_listener`): a
  finding that is created already in CISA KEV, or whose KEV flag turns on,
  fires the SOAR event `finding.kev`.
* Notification templates for the messages SOAR sends (registered, not edited
  into the core table, so the core file stays untouched).

Every registered function checks `modules.is_enabled("soar")` when it runs.
"""
from __future__ import annotations

import logging

from ... import modules
from ...services import notifications, workflow

log = logging.getLogger("veyrs.soar.hooks")

TEMPLATES = {
    "soar.notify": {
        "en": {"subject": "[VEYRS] {subject}", "body": "{body}\n\nPlaybook: {playbook}\n{link}"},
    },
    "soar.approval_requested": {
        "en": {"subject": "[VEYRS] Approval needed: {playbook}",
               "body": "{prompt}\n\nApprover role: {role}\nDecide before: {due_at}\n\n{link}"},
    },
    "soar.approval_escalated": {
        "en": {"subject": "[VEYRS] ESCALATED approval: {playbook}",
               "body": "Nobody decided in time; this approval is escalated to you.\n\n{prompt}\n"
                       "Decide before: {due_at}\n\n{link}"},
    },
}
for _event, _tpl in TEMPLATES.items():
    notifications.BUILTIN_TEMPLATES.setdefault(_event, _tpl)


def finding_payload(session, finding) -> dict:  # noqa: ANN001
    from ...models import Asset, Vulnerability

    asset = session.get(Asset, finding.asset_id)
    vuln = session.get(Vulnerability, finding.vulnerability_id)
    return {
        "finding_id": str(finding.id), "asset_id": str(finding.asset_id),
        "cve_id": vuln.cve_id if vuln is not None else None, "title": finding.title,
        "severity": finding.severity, "risk_score": finding.risk_score, "kev": bool(finding.kev),
        "exposure": asset.exposure if asset is not None else None,
        "asset": asset.name if asset is not None else None,
        "environment": asset.environment if asset is not None else None,
        "criticality": asset.criticality if asset is not None else None,
    }


def on_workflow_event(session, organization_id, trigger_name, *, finding=None, ticket=None,  # noqa: ANN001
                      extra=None) -> None:
    if not modules.is_enabled("soar") or finding is None:
        return
    if trigger_name == "intel.kev_added" or (trigger_name == "finding.created" and finding.kev):
        from . import service

        service.trigger(session, organization_id, "finding.kev", finding_payload(session, finding),
                        actor_label=f"workflow:{trigger_name}")


workflow.add_listener(on_workflow_event)
