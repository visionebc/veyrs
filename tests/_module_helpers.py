"""Test helpers for optional modules (veyrs.modules).

* ``fake_registry(monkeypatch, *specs)`` -- the real registry plus test-only
  ModuleSpecs, for the duration of one test. No shipped package is created.
* ``restore_module_state()`` -- context manager: whatever a test switches in
  ``installation_settings['modules']`` is put back afterwards, so switch tests
  never leak into the rest of the suite.
"""
from __future__ import annotations

import contextlib
import copy

from veyrs import modules
from veyrs.db import SessionLocal
from veyrs.models.web_tls import InstallationSetting


def fake_registry(monkeypatch, *specs: modules.ModuleSpec) -> dict[str, modules.ModuleSpec]:
    reg = dict(modules.registry())
    for spec in specs:
        reg[spec.key] = spec
    monkeypatch.setattr(modules, "_specs", reg)
    modules.invalidate()
    return reg


@contextlib.contextmanager
def restore_module_state():
    with SessionLocal() as session:
        row = session.get(InstallationSetting, modules.SETTINGS_KEY)
        saved = copy.deepcopy(row.value) if row is not None else None
    try:
        yield
    finally:
        with SessionLocal() as session:
            row = session.get(InstallationSetting, modules.SETTINGS_KEY)
            if saved is None:
                if row is not None:
                    session.delete(row)
            else:
                if row is None:
                    row = InstallationSetting(key=modules.SETTINGS_KEY, value=saved)
                    session.add(row)
                row.value = saved
            session.commit()
        modules.invalidate()


def switch(**state: bool) -> None:
    with SessionLocal() as session:
        modules.set_state(session, state)
