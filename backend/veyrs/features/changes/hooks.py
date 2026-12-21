"""Change management registrations (imported once per process by modules.load_hooks).

Notification templates for the messages this module sends, registered at
import rather than edited into the core table.
"""
from __future__ import annotations

from ...services import notifications

TEMPLATES = {
    "change.approval_requested": {
        "en": {"subject": "[VEYRS] Change {reference} needs your approval",
               "body": "{reference}: {title}\nType: {type}   Risk: {risk}\n\n{link}"},
    },
}
for _event, _tpl in TEMPLATES.items():
    notifications.BUILTIN_TEMPLATES.setdefault(_event, _tpl)
