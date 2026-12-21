"""Registrations with other modules (imported once per process by modules.load_hooks)."""
from __future__ import annotations

from ...services import priority_factors


def _active_incident(session, organization_id, findings):  # noqa: ANN001, ANN202
    from ... import modules

    if not modules.is_enabled("sentinel"):
        return {}
    from .service import active_incident_factor

    return active_incident_factor(session, organization_id, findings)


# The one incident factor (concept "incident"): intel_plus no longer scores incidents.
priority_factors.register("active_incident", "sentinel", _active_incident, concept="incident")
