"""Registrations of intel_plus with the core (imported once per process).

* the three exploit/exploitation priority-factor providers (open Sentinel
  incidents and TIP references are the sentinel and tip modules' own factors);
* the CVE listener that records CVSS changes in `intel_cve_history`.

Each registered function checks `modules.is_enabled("intel_plus")` when it
runs, so switching the module never needs a restart.
"""
from __future__ import annotations

from ...services import intelligence, priority_factors
from . import providers, service

for _name, _owner, _fn in providers.PROVIDERS:
    priority_factors.register(_name, _owner, _fn)

if service.record_cvss_change not in intelligence.CVE_LISTENERS:
    intelligence.CVE_LISTENERS.append(service.record_cvss_change)
