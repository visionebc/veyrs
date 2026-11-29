---
title: ADR 0010: Optional modules that cost nothing while off
purpose: Record why VEYRS sections are switchable modules, what "off" means, and how the switch reaches the API, the jobs, the long-running units and the console.
scope: The module registry and switch (veyrs.modules), the jobs runner, the unit reconciler, the Docker equivalent and the console loader. Individual modules are out of scope.
version: 0.45.0
verified: 2026-11-29
status: Implemented
sources: [backend/veyrs/modules.py, backend/veyrs/api/v1/__init__.py, backend/veyrs/api/v1/module_admin.py, backend/veyrs/services/jobs.py, backend/veyrs/services/module_units.py, docker/module-worker.sh, frontend/console/app.js, tests/test_platform_modules.py, tests/test_platform_jobs.py, tests/test_platform_units.py]
related: [functional/modules.md, ADRs/README.md, ADRs/0007-stateless-app-nodes.md]
---

# ADR 0010 - Optional modules that cost nothing while off

**Status:** Accepted · **Date:** 2026-11-29 · **Implemented in:** 0.46 (platform branch)

## Context

VEYRS is growing from a vulnerability-management product into a platform with
SIEM, SOAR, threat intelligence, EASM, GRC and more. Most installations need a
subset. The owner's requirement: every section can be switched off **so that
it consumes no resources** -- not hidden, off.

Hiding a menu entry saves nothing: the API still answers, timers still run,
workers still hold memory and connections, the browser still downloads the
code.

## Decision

1. **One registry, two kinds.** `veyrs.modules` holds `ModuleSpec`s for the
   built-in sections (declared in code, on by default so an upgrade removes
   nothing) and for feature packages under `veyrs/features/<key>/`
   (discovered, off by default). A spec references code only by dotted string,
   so reading the registry imports nothing heavy.
2. **The switch is data**, `installation_settings['modules']`, cached 30 s per
   process. No restart, no configuration file, no per-node drift.
3. **Off is enforced at each consumer, by that consumer:**
   * API: a router-level dependency answers 404 `module_disabled` (to
     everybody: a section that does not exist must not answer differently to
     different callers). Built-in routers that mix core and section routes are
     gated by path prefix rather than split.
   * Jobs: one tick (`veyrs jobs run-due`, 60 s) runs only enabled modules' due
     jobs, each under a PostgreSQL advisory lock; history in `job_runs`, last
     state in `job_state`.
   * Long-running units: a ROOT reconciler on every node
     (`veyrs modules sync-units`, 60 s) enables or disables them. The API stays
     sandboxed and never starts anything. If the switch cannot be read, the
     reconciler does nothing.
   * Docker: no Docker socket in any container; a worker's own container runs
     `module-worker.sh`, which starts or stops the worker as the switch says.
   * Console: the enabled list arrives once after sign-in; disabled modules'
     scripts are never fetched.
4. **Dependencies are explicit** (`depends`), and the admin API refuses a
   switch that would leave a module on without what it needs (409), instead of
   silently cascading.
5. **Data is never deleted** by a switch. Models are always imported and
   tables always exist.

## Alternatives rejected

* **Feature flags checked inside every handler.** Easy to forget in one route;
  the router dependency cannot be forgotten. The guard test walks the app with
  every module on so auth is still checked on every route.
* **Install/uninstall of packages.** Turns a console switch into a deployment,
  differs per node, and loses the "no restart" property.
* **Docker socket in a controller container.** Root on the host for an
  application container.
* **Per-tenant module switches.** Workers, timers and downloads are
  per-installation costs; per-tenant visibility can be layered later with
  permissions.

## Consequences

* A disabled module's 404 precedes authentication; `test_every_route_is_protected`
  therefore walks the app with every module switched on.
* Feature routers must use an OpenAPI tag the team-scope policy knows
  (`security/scope.py`), or team-restricted principals get 403 on them.
* Job interval accuracy is one tick (60 s).
* The 30 s cache means a switch takes up to 30 s (API) plus up to 60 s (units)
  to reach every node.

## Check against 0.45.0 (platform branch)

Implemented as described; tests `test_platform_modules.py`,
`test_platform_jobs.py`, `test_platform_units.py`, `test_console_platform.py`.
