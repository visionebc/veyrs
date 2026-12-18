"""Registrations of the EASM module (imported once per process by modules.load_hooks).

* the agent result handler for tool `easm` (inventory intake + scope re-check),
* the `easm` importer in the unified ingest (findings),
* the internet-exposure priority factor, registered under the engine's built-in
  name `exposure` so it only adds what the asset's declared exposure does not
  already score (engines/risk._context_factors: counted once).

Each registered function checks the module switch when it runs; the parser
is pure and harmless while the module is off (it only accepts documents the
handler produced).
"""
from __future__ import annotations

from ...services import agents, priority_factors
from ...services.importers import PARSERS
from . import service
from .parser import parse_easm

PARSERS.setdefault("easm", parse_easm)
agents.register_result_handler(service.TOOL, service.handle_result)


def internet_exposure(session, organization_id, findings):  # noqa: ANN001, ANN201
    from ... import modules

    if not modules.is_enabled(service.MODULE_KEY):
        return {}
    return service.internet_exposure_factor(session, organization_id, findings)


priority_factors.register("exposure", service.MODULE_KEY, internet_exposure, concept="exposure")
