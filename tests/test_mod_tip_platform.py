"""TIP / hunting / UEBA on the module platform: registry, switches, jobs, hooks, scope, secrets."""
from __future__ import annotations

import pathlib
import types
import uuid

import pytest
from fastapi import HTTPException

from _module_helpers import restore_module_state
from tip_support import enable
from veyrs import modules
from veyrs.security import scope as team_scope

ROOT = pathlib.Path(__file__).resolve().parents[1]
KEYS = ("tip", "hunting", "ueba")


def test_specs_default_off_with_dependencies_and_assets():
    reg = modules.registry()
    for key in KEYS:
        spec = reg[key]
        assert spec.default_enabled is False and not spec.builtin
        for asset in spec.console:
            assert (ROOT / "frontend" / "console" / "modules" / asset).is_file(), asset
        assert (ROOT / "frontend" / "console" / "i18n" / "en" / f"{key}.json").is_file()
        for path in spec.routers:
            modules.resolve(path)
        for job in spec.jobs:
            assert callable(modules.resolve(job.func)), job.name
    assert reg["tip"].depends == ()
    assert reg["hunting"].depends == ("events",) and reg["ueba"].depends == ("events",)
    assert {j.name for j in reg["tip"].jobs} == {"tip.feeds", "tip.lifecycle"}
    assert {j.name for j in reg["ueba"].jobs} == {"ueba.hourly", "ueba.nightly"}
    assert reg["tip"].hooks == ("veyrs.features.tip.hooks",)


def test_off_means_404_and_dependants_follow_events(client, admin_a):
    with restore_module_state():
        enable(events=True, tip=False, hunting=False, ueba=False)
        for path in ("/api/v1/tip/indicators", "/api/v1/hunting/hunts", "/api/v1/ueba/entities"):
            r = client.get(path, headers=admin_a)
            assert r.status_code == 404 and r.json()["detail"] == "module_disabled", path
        enable(tip=True, hunting=True, ueba=True)
        assert all(client.get(p, headers=admin_a).status_code == 200
                   for p in ("/api/v1/tip/indicators", "/api/v1/hunting/hunts", "/api/v1/ueba/entities"))
        enable(events=False)
        assert modules.is_enabled("tip") and not modules.is_enabled("hunting") and not modules.is_enabled("ueba")
        with pytest.raises(modules.DependencyConflict):
            modules.check_change("events", False)


def test_hooks_are_inert_while_off():
    from veyrs.features.events import hooks as ev_hooks
    from veyrs.features.tip import hooks, matcher
    from veyrs.services import priority_factors

    hooks.register()
    assert matcher.match_rows in ev_hooks._indicator_matchers
    assert ev_hooks.lookup_provider("indicators") is hooks.LOOKUP
    assert "active_exploitation_tip" in priority_factors.providers()
    with restore_module_state():
        enable(tip=False)
        ctx = types.SimpleNamespace(organization_id=uuid.uuid4(), session=None)
        assert matcher.match_rows(ctx, [{"src_ip": "192.0.2.1", "doc": {}}]) == []   # no DB touched
        hooks.on_stored(types.SimpleNamespace(indicator_matches=[object()], organization_id=uuid.uuid4()))


def test_routers_are_refused_to_team_restricted_principals():
    from veyrs.features.hunting.api import router as hunting
    from veyrs.features.tip.api import router as tip
    from veyrs.features.ueba.api import router as ueba

    restricted = team_scope.TeamScope(restricted=True, team_ids=frozenset({uuid.uuid4()}))
    for router in (tip, hunting, ueba):
        assert set(router.tags) <= team_scope.REFUSED_TAGS
        request = types.SimpleNamespace(scope={"route": types.SimpleNamespace(tags=router.tags)})
        with pytest.raises(HTTPException) as e:
            team_scope.enforce_route_policy(request, restricted)
        assert e.value.status_code == 403
        team_scope.enforce_route_policy(request, team_scope.UNRESTRICTED)


def test_feed_credentials_are_a_registered_secret():
    from veyrs.services import secret_storage

    assert ("tip_feeds", "credentials_enc") in {(c.table, c.column) for c in secret_storage.COLUMNS}


def test_every_write_route_needs_a_write_permission():
    """Separate read from write: no POST/PUT/PATCH/DELETE route guarded by a :read permission
    alone, except the read-only POSTs (lookup, search-like) listed here."""
    from veyrs.features.hunting.api import router as hunting
    from veyrs.features.tip.api import router as tip
    from veyrs.features.ueba.api import router as ueba

    read_posts = {"/tip/lookup", "/tip/export/stix", "/hunting/pivot", "/hunting/export",
                  "/hunting/hunts/{hunt_id}/queries/{query_id}/run"}
    for router in (tip, hunting, ueba):
        for route in router.routes:
            if not (set(route.methods) & {"POST", "PUT", "PATCH", "DELETE"}) or route.path in read_posts:
                continue
            closure = [c.cell_contents for d in route.dependant.dependencies
                       for c in (d.call.__closure__ or ()) if isinstance(c.cell_contents, tuple)]
            needed = {p for t in closure for p in t if isinstance(p, str)}
            assert needed and all(not p.endswith(":read") or p == "event:read" for p in needed), (route.path, needed)
            assert any(p.split(":")[1] in ("write", "delete", "admin") for p in needed), (route.path, needed)
