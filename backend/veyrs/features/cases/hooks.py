"""Registrations of the cases module (``ModuleSpec.hooks``).

* ``detection.alerts.on_alert`` -> automatic grouping of new alerts into
  cases (``service.group_alert``; checks the switch on every call).
* Notification templates for the case events (English; other languages fall
  back to English until the notification service ships translations).
"""
from __future__ import annotations

from ...services import notifications
from ..detection import alerts as detection_alerts
from . import service

TEMPLATES = {
    "case.assigned": {"en": {"subject": "[VEYRS] Case #{number} assigned to you: {title}",
                             "body": "You have been assigned a security case.\n\n#{number} {title}\n"
                                     "Severity: {severity}  Priority: {priority}\n\n{link}"}},
    "case.task_assigned": {"en": {"subject": "[VEYRS] Task on case #{number}: {task}",
                                  "body": "A task of security case #{number} ({title}) was assigned "
                                          "to you:\n\n{task}\n\n{link}"}},
    "case.escalated": {"en": {"subject": "[VEYRS] Case #{number} escalated (level {level}): {title}",
                              "body": "Security case #{number} was escalated to level {level}.\n"
                                      "Reason: {reason}\nSeverity: {severity}  Priority: {priority}\n\n{link}"}},
    "case.sla_breached": {"en": {"subject": "[VEYRS] SLA breached on case #{number}: {title}",
                                 "body": "Security case #{number} missed its {breached} deadline.\n"
                                         "Severity: {severity}  Priority: {priority}\n\n{link}"}},
    "case.created": {"en": {"subject": "[VEYRS] New {severity} case #{number}: {title}",
                            "body": "A security case was opened from an alert.\n\n#{number} {title}\n"
                                    "Severity: {severity}\n\n{link}"}},
}
for _event, _per_locale in TEMPLATES.items():
    notifications.BUILTIN_TEMPLATES.setdefault(_event, _per_locale)


@detection_alerts.on_alert
def group_new_alert(session, org_id, alert) -> None:  # noqa: ANN001
    service.group_alert(session, org_id, alert)
