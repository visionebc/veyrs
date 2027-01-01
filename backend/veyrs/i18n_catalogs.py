"""The code-defined vocabularies the API serves for display, per catalog.

docs/functional/i18n.md, "API display text". A *catalog* here is a
vocabulary that lives in the code (the module registry, the dashboard widget
registry, the SOAR step types, Sentinel's controls and modes, the network
requirements, the workflow actions...) and that the console shows as text. The
API translates its display fields into the request's language with
``veyrs.i18n.localize`` (or ``gettext`` field by field); identifiers, codes
and keys are never touched.

Each entry of :data:`CATALOGS` names a producer returning the ENGLISH
payload, and the dict keys of that payload which are display text. The same
keys are what the API localizes, so ``scripts/i18n-extract-api.py`` can list
every source string into ``backend/veyrs/i18n/en.json`` and its ``--check``
(run by tests/test_backend_i18n.py) fails the moment a new label is added
without its English catalog entry.

Literals built inside request handlers (column headings of a widget, the
"module is off" reasons) are marked with ``veyrs.i18n.N_`` instead and found
by the extractor's source scan.

NOT catalogs, and never translated (shipped reference DATA whose identity is
the text itself, or tenant data): framework and control titles, ATT&CK
technique names, CWE/CVE text, starter detection rules, hunting templates,
starter playbooks and workflows, Sigma rules, built-in role names (they are
rows an administrator may rename), and everything an operator typed.
"""
from __future__ import annotations

from typing import Any, Callable

Producer = Callable[[], Any]

#: Display fields of a module (registry spec) and of a job.
MODULE_FIELDS = ("name", "domain", "description", "resource_note")


def module_strings() -> set[str]:
    from . import modules

    out: set[str] = set()
    for spec in modules.registry().values():
        out.update(v for v in (getattr(spec, f) for f in MODULE_FIELDS) if v)
        out.update(j.description for j in spec.jobs if j.description)
    return out


# ---------------------------------------------------------------------------
# Producers (English payloads, session-free)
# ---------------------------------------------------------------------------
def _widgets() -> Any:
    from .features.dashboards import widgets

    return [w.public() for w in widgets.REGISTRY.values()]


def _layouts() -> Any:
    from .features.dashboards import layouts

    return [{"name": v["name"], "description": v["description"]} for v in layouts.BUILTIN.values()]


def _soar() -> Any:
    from .features.soar import steps

    return steps.catalogue()


def _sentinel() -> Any:
    from .features.sentinel import actions, config, correlate, incident, modes, scoring

    return {"actions": actions.catalog_rows(), "controls": actions.control_rows(),
            "weights": scoring.explain(), "modes": [*modes.MODES, modes.CUSTOM],
            "layers": dict(correlate.LAYER_LABELS),
            "fp_reasons": [{"key": k, "label": v} for k, v in incident.FP_REASONS],
            "settings": {"groups": [{"key": k, "label": v} for k, v in config.GROUPS],
                         "spec": config.SPEC}}


def _remediation() -> Any:
    from .features.remediation_plus import templates

    return [p.as_public() for p in templates.PLATFORMS.values()]


def _events_fields() -> Any:
    from .features.events import fields

    return fields.catalogue()


def _network() -> Any:
    import dataclasses

    from .services import network_requirements as nr

    return {"groups": [{"key": k, "label": label} for k, label in nr.GROUPS],
            "destinations": [dataclasses.asdict(d) for d in nr.REGISTRY],
            "browser": nr.BROWSER_TEXT, "inbound": nr.INBOUND_TEXT}


def _workflow() -> Any:
    from .services import workflow

    return workflow.describe()


#: name -> (producer, display keys, display maps). The API endpoint that
#: serves the catalog localizes with the SAME keys/maps (see each api module).
CATALOGS: dict[str, tuple[Producer, frozenset[str], frozenset[str]]] = {
    # widgets.public_widget / layouts.builtin_dict translate these fields.
    "dashboards.widgets": (_widgets, frozenset({"title", "description"}), frozenset()),
    "dashboards.layouts": (_layouts, frozenset({"name", "description"}), frozenset()),
    "soar": (_soar, frozenset({"label", "summary", "help"}), frozenset()),
    "sentinel": (_sentinel, frozenset({"label", "summary", "blast", "why", "risk", "help"}),
                 frozenset({"layers"})),
    "remediation": (_remediation, frozenset({"label", "help"}), frozenset()),
    "events.fields": (_events_fields, frozenset({"description"}), frozenset()),
    "network": (_network, frozenset({"label", "purpose", "used_by", "offline", "note",
                                     "browser", "inbound"}), frozenset()),
    "workflow": (_workflow, frozenset({"label", "summary", "requires", "help"}),
                 frozenset({"trigger_help"})),
}


def keys(name: str) -> tuple[frozenset[str], frozenset[str]]:
    _, k, m = CATALOGS[name]
    return k, m


def localize(name: str, payload: Any, locale: str | None) -> Any:
    from . import i18n

    k, m = keys(name)
    return i18n.localize(payload, locale, k, m)


def all_strings() -> set[str]:
    """Every display source string of every catalog (the extractor's runtime half)."""
    from . import i18n

    out = module_strings()
    for producer, k, m in CATALOGS.values():
        out |= i18n.display_strings(producer(), k, m)
    return out
