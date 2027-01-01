"""Optional platform modules: what can be switched off, and the switch itself.

VEYRS is one product built from sections that not every team needs. A module
that is OFF costs nothing: its API answers 404 `module_disabled`, its jobs are
never scheduled, its long-running units are stopped by the root reconciler
(`veyrs modules sync-units`), and the console never downloads its script.

Two kinds of module live in the same registry:

* **Feature packages** -- `veyrs/features/<key>/__init__.py` exporting
  ``MODULE = ModuleSpec(...)``. They are discovered, never listed by hand, so
  parallel work on two features never edits the same registration file. The
  package ``__init__`` must stay import-light: every reference to code is a
  dotted string resolved on demand.
* **Built-in sections** that predate the feature packages (AI, compliance,
  risk register, reports, scanning agents, CMDB, knowledge). They are declared
  in ``BUILTIN_MODULES`` below and gated where their router is included.

The core (assets, findings, tickets, SLA, identity, administration, intel
catalogue) is not a module: it cannot be switched off.

State: ``installation_settings['modules']`` = ``{"enabled": {key: bool}}``.
A key absent from the row takes the module's ``default_enabled``. The value is
cached per process for ``CACHE_SECONDS`` so a1 and a2 converge within that
window without a restart.
"""
from __future__ import annotations

import dataclasses
import importlib
import logging
import pkgutil
import threading
import time
from typing import Any, Callable, Iterable

from .i18n import N_

CACHE_SECONDS = 30
SETTINGS_KEY = "modules"


@dataclasses.dataclass(frozen=True)
class JobSpec:
    """A periodic job owned by a module. Runs only while the module is on.

    ``func`` is a dotted path ``package.module:function``; the function takes
    no arguments and returns a short human-readable result (stored with
    ``str()``; ``None`` is stored as empty) or raises. Jobs run from
    ``veyrs jobs run-due`` (``veyrs-jobs.timer`` on the primary node, or the
    compose ``jobs`` service) under a PostgreSQL advisory lock per job name,
    and every run is recorded (services/jobs.py).
    """

    name: str
    func: str
    interval_seconds: int
    description: str = ""


@dataclasses.dataclass(frozen=True)
class ModuleSpec:
    key: str
    name: str
    domain: str
    description: str
    #: Other module keys this one cannot work without. Enabling this module
    #: requires them on; disabling one of them requires this one off first.
    depends: tuple[str, ...] = ()
    default_enabled: bool = False
    #: Dotted paths to `fastapi.APIRouter` objects, e.g.
    #: "veyrs.features.events.api:router". Mounted under the API prefix with
    #: the module guard applied, so a disabled module answers 404.
    routers: tuple[str, ...] = ()
    #: Dotted module paths that define SQLAlchemy models; imported before
    #: `create_all` / `sync-schema` so the tables exist whether or not the
    #: module is enabled (a disabled module keeps its data).
    models: tuple[str, ...] = ()
    #: Tables of this module that are installation-wide (no RLS).
    global_tables: frozenset[str] = frozenset()
    jobs: tuple[JobSpec, ...] = ()
    #: systemd units that exist only to serve this module; the reconciler
    #: starts them while the module is on and stops them while it is off.
    units: tuple[str, ...] = ()
    #: Console assets under frontend/console/modules/, loaded only while on.
    console: tuple[str, ...] = ()
    #: One line for the Modules page: what switching it off saves.
    resource_note: str = ""
    #: Dotted paths to lists of (identifier, idempotent SQL) applied by
    #: `init-db` after the core schema steps (see veyrs.schema_steps).
    schema_steps: tuple[str, ...] = ()
    #: Dotted module paths imported once per process by `load_hooks()` (API
    #: startup, CLI, workers, jobs) so the module can register its hooks with
    #: other modules (events enrichers, RBA threshold callbacks, priority
    #: factors, ...). Registered functions must check `is_enabled(key)` when
    #: they run: the switch changes without a restart.
    hooks: tuple[str, ...] = ()
    builtin: bool = False

    def as_public(self) -> dict[str, Any]:
        return {
            "key": self.key, "name": self.name, "domain": self.domain,
            "description": self.description, "depends": list(self.depends),
            "default_enabled": self.default_enabled, "builtin": self.builtin,
            "console": list(self.console), "units": list(self.units),
            "jobs": [j.name for j in self.jobs], "resource_note": self.resource_note,
        }


# Sections that existed before the module system. Their routers are included
# in api/v1/__init__.py with `module_guard(<key>)`; default on, because an
# upgrade must not silently remove a page an installation already uses.
BUILTIN_MODULES: tuple[ModuleSpec, ...] = (
    ModuleSpec("ai", "AI assistant", "AI Security Intelligence",
               "Local-model explanations, summaries and natural-language search.",
               default_enabled=True, builtin=True,
               resource_note="No model calls; the AI pages and endpoints disappear."),
    ModuleSpec("compliance", "Compliance", "Governance, Risk & Compliance",
               "Framework library, control mapping, evidence and assessments.",
               default_enabled=True, builtin=True),
    ModuleSpec("risk_register", "Risk register", "Risk Management",
               "Business risks, treatment, acceptance and the risk matrix.",
               default_enabled=True, builtin=True),
    ModuleSpec("reports", "Reports", "Reporting",
               "Report builder, saved queries, PDF/CSV/XLSX exports.",
               default_enabled=True, builtin=True),
    ModuleSpec("agents", "Scanning agents", "Vulnerability Management",
               "Enrolled scan agents and the jobs they run.",
               default_enabled=True, builtin=True,
               resource_note="No agent heartbeats or job dispatch.",
               jobs=(JobSpec("satom.nuclei", "veyrs.services.satom_link:run_due", 300,
                             "Nuclei scans of SATOM: keep the agent's managed allowlist "
                             "in step and queue scheduled scans SATOM allowed."),
                     JobSpec("agents.local-scanner", "veyrs.services.local_scanner:refresh_due",
                             86400, "Scanner on this server: refresh nuclei and its templates "
                             "when a VEYRS release brings newer ones."))),
    ModuleSpec("cmdb", "CMDB sources", "Integrations & Automation",
               "Asset inventory synchronisation from NetBox and other CMDBs.",
               default_enabled=True, builtin=True),
    ModuleSpec("knowledge", "Knowledge base", "Remediation Intelligence",
               "Runbooks, documents and Confluence publishing.",
               default_enabled=True, builtin=True),
)

_lock = threading.Lock()
_specs: dict[str, ModuleSpec] | None = None
_state: tuple[float, dict[str, bool]] | None = None


def resolve(path: str) -> Any:
    """'pkg.mod:attr' -> attr (imported on demand)."""
    module, _, attr = path.partition(":")
    obj = importlib.import_module(module)
    return getattr(obj, attr) if attr else obj


def _discover() -> dict[str, ModuleSpec]:
    from . import features  # the namespace of feature packages

    found: dict[str, ModuleSpec] = {s.key: s for s in BUILTIN_MODULES}
    for info in sorted(pkgutil.iter_modules(features.__path__), key=lambda m: m.name):
        if not info.ispkg or info.name.startswith("_"):
            continue
        pkg = importlib.import_module(f"{features.__name__}.{info.name}")
        spec = getattr(pkg, "MODULE", None)
        if not isinstance(spec, ModuleSpec):
            continue
        if spec.key in found:
            raise RuntimeError(f"duplicate module key {spec.key!r}")
        found[spec.key] = spec
    for spec in found.values():
        for dep in spec.depends:
            if dep not in found:
                raise RuntimeError(f"module {spec.key!r} depends on unknown module {dep!r}")
    return found


def registry() -> dict[str, ModuleSpec]:
    global _specs
    if _specs is None:
        with _lock:
            if _specs is None:
                _specs = _discover()
    return _specs


def get(key: str) -> ModuleSpec:
    try:
        return registry()[key]
    except KeyError:
        raise KeyError(f"unknown module {key!r}") from None


def load_state_strict() -> dict[str, bool]:
    """The stored switches, raising when they cannot be read.

    For callers that ACT on the answer outside this process (the unit
    reconciler, `modules is-enabled` in an `ExecCondition=`): reading
    "defaults" during a database outage would stop every default-off module's
    workers on every node at once.
    """
    from sqlalchemy import select

    from .db import SessionLocal
    from .models.web_tls import InstallationSetting

    with SessionLocal() as session:
        row = session.execute(
            select(InstallationSetting).where(InstallationSetting.key == SETTINGS_KEY)
        ).scalar_one_or_none()
        value = (row.value or {}) if row else {}
    enabled = value.get("enabled") or {}
    return {k: bool(v) for k, v in enabled.items()}


def _load_state() -> dict[str, bool]:
    try:
        return load_state_strict()
    except Exception:  # noqa: BLE001 - an unreadable state means defaults, never "all on"
        return {}


def _overrides() -> dict[str, bool]:
    global _state
    now = time.monotonic()
    current = _state
    if current is None or now - current[0] > CACHE_SECONDS:
        current = (now, _load_state())
        _state = current
    return current[1]


def invalidate() -> None:
    global _state
    _state = None


def switch(key: str, overrides: dict[str, bool] | None = None) -> bool:
    """The module's OWN switch (stored value, else its default)."""
    spec = get(key)
    state = _overrides() if overrides is None else overrides
    return bool(state.get(key, spec.default_enabled))


def is_enabled(key: str, overrides: dict[str, bool] | None = None) -> bool:
    """Effective state: its own switch on AND every dependency effectively on.

    ``overrides`` evaluates against a given switch map instead of the cached
    one (the reconciler passes the strictly read state; the admin API passes a
    proposed change).
    """
    spec = get(key)
    if not switch(key, overrides):
        return False
    # A module whose dependency is off is off, whatever its own switch says.
    return all(is_enabled(dep, overrides) for dep in spec.depends)


def enabled_keys() -> list[str]:
    return [k for k in registry() if is_enabled(k)]


def dependents(key: str) -> list[str]:
    return [s.key for s in registry().values() if key in s.depends]


def all_jobs() -> Iterable[tuple[ModuleSpec, JobSpec]]:
    for spec in registry().values():
        for job in spec.jobs:
            yield spec, job


def module_guard(key: str, paths: tuple[str, ...] | None = None) -> Callable[..., None]:
    """FastAPI dependency: 404 `module_disabled` while the module is off.

    404 rather than 403: a disabled section does not exist on this
    installation, and the answer must not depend on who is asking.

    ``paths`` limits the guard to request paths (below the API prefix) that
    start with one of these prefixes. Built-in routers that predate the module
    system mix a section with core routes (the reports router also serves the
    dashboards; the knowledge router also serves global search and the threat
    news), so only the section's own paths go dark.
    """
    from fastapi import HTTPException, Request

    get(key)  # unknown key fails at import time, like require()

    if paths is None:
        def _guard() -> None:
            if not is_enabled(key):
                raise HTTPException(status_code=404, detail="module_disabled")
    else:
        from .config import settings

        prefixes = tuple(settings.api_prefix + p for p in paths)

        def _matches(path: str) -> bool:
            return any(path == p or path.startswith(p + "/") for p in prefixes)

        def _guard(request) -> None:  # type: ignore[no-untyped-def,misc]
            if _matches(request.url.path) and not is_enabled(key):
                raise HTTPException(status_code=404, detail="module_disabled")

        # A real class, not the string `from __future__ import annotations`
        # would leave: FastAPI resolves string annotations in THIS module's
        # globals, where `Request` is deliberately not imported (import-light).
        import inspect

        _guard.__signature__ = inspect.Signature([inspect.Parameter(  # type: ignore[attr-defined]
            "request", inspect.Parameter.POSITIONAL_OR_KEYWORD, annotation=Request)])

    _guard.__name__ = f"module_guard_{key}"
    return _guard


# ---------------------------------------------------------------------------
# Switching (used by the admin API and the CLI)
# ---------------------------------------------------------------------------
def localized(entry: dict[str, Any], locale: str | None) -> dict[str, Any]:
    """A copy of a module entry (``as_public``/``overview`` shape, optionally
    with job dicts) with its display text in ``locale``.

    Name, domain, description, resource note and each job's description are
    translated (``veyrs.i18n``, sources listed in en.json by
    scripts/i18n-extract-api.py); the key, dependencies, assets, units and job
    names are identifiers and stay as they are. The registry itself is never
    modified: it is cached per process and shared by every caller.
    """
    from . import i18n

    out = dict(entry)
    for f in ("name", "domain", "description", "resource_note"):
        if isinstance(out.get(f), str) and out[f]:
            out[f] = i18n.gettext(out[f], locale)
    if isinstance(out.get("jobs"), list):
        out["jobs"] = [({**j, "description": i18n.gettext(j["description"], locale)}
                        if isinstance(j, dict) and j.get("description") else j)
                       for j in out["jobs"]]
    return out


def display_name(key: str, locale: str | None) -> str:
    from . import i18n

    return i18n.gettext(get(key).name, locale)


class DependencyConflict(Exception):
    """A switch that would leave a module on without what it needs."""

    def __init__(self, key: str, enabled: bool, blockers: list[str]):
        self.key, self.enabled, self.blockers = key, enabled, blockers
        names = ", ".join(blockers)
        if enabled:
            message = f"turn on {names} first: {key} depends on it"
            self.source = N_("Turn on {modules} first: {module} cannot work without it.")
        else:
            message = f"turn off {names} first: it depends on {key}"
            self.source = N_("Turn off {modules} first: it depends on {module}.")
        super().__init__(message)


def check_change(key: str, enabled: bool, overrides: dict[str, bool] | None = None) -> None:
    """Raise `DependencyConflict` unless switching ``key`` is consistent.

    Enabling needs every dependency effectively on; disabling needs every
    dependent's own switch off (a dependent left switched on would silently
    become "on but dead", and come back by itself the day the dependency
    returns).
    """
    spec = get(key)
    state = _overrides() if overrides is None else overrides
    if enabled:
        missing = [d for d in spec.depends if not is_enabled(d, state)]
        if missing:
            raise DependencyConflict(key, True, missing)
    else:
        on = [d for d in dependents(key) if switch(d, state)]
        if on:
            raise DependencyConflict(key, False, sorted(on))


def overview(overrides: dict[str, bool] | None = None) -> list[dict[str, Any]]:
    """Every module with its switch and effective state, for the admin page."""
    state = _overrides() if overrides is None else overrides
    out = []
    for spec in registry().values():
        entry = spec.as_public()
        entry.update({
            "enabled": switch(spec.key, state),
            "effective": is_enabled(spec.key, state),
            "overridden": spec.key in state,
            "dependents": dependents(spec.key),
        })
        out.append(entry)
    return out


_hooks_loaded = False


def load_hooks(*, strict: bool = True) -> list[str]:
    """Import every module's `hooks` paths (idempotent, once per process).

    ``strict=False`` (the CLI's recovery commands: init-db, check, modules, ...)
    logs a module whose hooks fail to import and skips it, so one broken
    package cannot disable the tools that repair it. Returns the skipped keys.
    """
    global _hooks_loaded
    if _hooks_loaded:
        return []
    _hooks_loaded = True
    skipped: list[str] = []
    for spec in registry().values():
        for path in spec.hooks:
            try:
                importlib.import_module(path)
            except Exception:
                if strict:
                    raise
                logging.getLogger(__name__).error(
                    "module %s: hooks %s failed to import; skipped for this command",
                    spec.key, path, exc_info=True)
                skipped.append(spec.key)
                break
    return skipped


def feature_model_modules() -> list[str]:
    return [m for s in registry().values() for m in s.models]


def feature_schema_steps() -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for spec in registry().values():
        for path in spec.schema_steps:
            for ident, sql in resolve(path):
                out.append((f"{spec.key}:{ident}", sql))
    return out


def set_state(session, enabled: dict[str, bool], *, actor_label: str | None = None) -> None:
    """Persist switches (merged into the stored ones) and drop the cache.

    No dependency checking here: the admin API validates first. Tests use
    this directly to switch a module on.
    """
    import datetime as dt

    from .models.web_tls import InstallationSetting

    row = session.get(InstallationSetting, SETTINGS_KEY)
    if row is None:
        row = InstallationSetting(key=SETTINGS_KEY, value={})
        session.add(row)
    current = dict((row.value or {}).get("enabled") or {})
    current.update({k: bool(v) for k, v in enabled.items()})
    row.value = {**(row.value or {}), "enabled": current}
    row.updated_at = dt.datetime.now(dt.timezone.utc)
    row.updated_by_label = actor_label
    session.commit()
    invalidate()


def feature_global_tables() -> set[str]:
    return {t for s in registry().values() for t in s.global_tables}
