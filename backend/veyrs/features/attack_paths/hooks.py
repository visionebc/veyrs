"""Registrations of the attack-paths module: the `attack_path` priority factor."""
from __future__ import annotations

from ...services import priority_factors
from . import service


def attack_path(session, organization_id, findings):  # noqa: ANN001, ANN201
    from ... import modules

    if not modules.is_enabled(service.MODULE_KEY):
        return {}
    return service.attack_path_factor(session, organization_id, findings)


priority_factors.register("attack_path", service.MODULE_KEY, attack_path)
