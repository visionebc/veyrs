---
title: Optional modules (switching sections on and off)
purpose: Explain how an installation switches whole sections of VEYRS on and off so a section it does not use consumes nothing, and the contract a module (built-in or feature package) follows to take part.
scope: The module registry, the switches and their dependency rules, the admin and console APIs, the jobs runner, the unit reconciler, the Docker equivalents and the console loader. The i18n part of the console is in i18n.md.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/modules.py, backend/veyrs/api/v1/module_admin.py, backend/veyrs/api/v1/__init__.py, backend/veyrs/services/jobs.py, backend/veyrs/services/module_units.py, backend/veyrs/models/jobs.py, backend/veyrs/services/tick.py, backend/veyrs/services/ai/gateway.py, backend/veyrs/services/search.py, infrastructure/systemd/veyrs-jobs.service, infrastructure/systemd/veyrs-jobs.timer, infrastructure/systemd/veyrs-modules-sync.service, infrastructure/systemd/veyrs-modules-sync.timer, docker/compose.yaml, docker/module-worker.sh, install.sh, frontend/console/app.js, tests/test_platform_modules.py, tests/test_platform_jobs.py, tests/test_platform_units.py, tests/test_console_platform.py]
related: [functional/i18n.md, functional/administration-platform.md]
---

# Optional modules

Console: **Settings → Platform → Modules** (`#/admin?tab=modules`) and
**Settings → Platform → Module jobs** (`#/admin?tab=jobs`;
`frontend/console/app.js:2347-2348`). Platform administrators only: a switch
changes the installation for every organization on it. (The *Jobs* icon of
the Settings group at the foot of the sidebar, `#/jobs`, lists the background jobs that changes
run since 0.68.0; it is not the module job health page.)

VEYRS is one product built from sections that not every team needs. A module
that is **off**:

| Surface | While off |
|---|---|
| API | every route of the module answers **404** with `detail: "module_disabled"`, to everybody, signed in or not |
| Jobs | never scheduled: `veyrs jobs run-due` does not look at them and records nothing |
| Long-running units | stopped on every node within about a minute by `veyrs-modules-sync.timer` |
| Console | its script and stylesheet are not downloaded, its menu entries are gone, its URLs show "This module is turned off on this installation" |
| Data | **kept**. Tables exist whether or not the module is on; switching it back on restores everything as it was |

The core cannot be switched off: assets, findings, tickets, SLA, identity,
administration and the intelligence catalogue (NVD, EPSS, KEV, CWE sync).

## The modules

Two kinds share one registry (`backend/veyrs/modules.py`):

* **Built-in sections** that predate the module system, listed in
  `BUILTIN_MODULES`, **on by default** (an upgrade never removes a page an
  installation already uses):

  | Key | What goes dark | Notes |
  |---|---|---|
  | `ai` | `/ai/*`; the AI Assistant pages and Settings → AI providers & policy | `gateway.invoke` refuses as well, so the CVSS bulletin assistant makes no model call either |
  | `compliance` | `/compliance/*`, Reporting → Compliance | |
  | `risk_register` | `/risks/*`, Work → Risk Register, Settings → Risk register | independent of the per-organization register switch, which still applies when the module is on |
  | `reports` | `/reports*`, `/report-builder/*`, and the `dashboards` module's report catalogue and schedules (`/dashboards-reports/*`, `_reports_on`, `features/dashboards/api.py:49-51`) | **dashboards stay**: `/dashboard/*` share the router but are core. The console *Reporting → Reports* page was removed in 0.86.0 (API only) |
  | `agents` | `/agents/*` including the agent's own `self/*` endpoints, Settings → Vulnerability scanner | see "Agents while off" below |
  | `cmdb` | `/asset-sources/*`, Settings → Asset sources | |
  | `knowledge` | `/knowledge*`, `/knowledge-publishing`, `/documents*`, Documents & Advisories, the Knowledge Base button | **global search and threat news stay**; search stops returning documents and runbooks |

* **Feature packages** `backend/veyrs/features/<key>/` exporting
  `MODULE = ModuleSpec(...)`. Discovered, never registered by hand. **Off by
  default.** Their routers, models and schema steps are mounted from the
  registry (`api/v1/__init__.py`, `models/__init__.py`, `schema_steps`).
  A module's `hooks` are imported once per process by `load_hooks()`
  (`modules.py:403`): the API and most CLI commands stop if one fails to import, while the
  CLI's recovery commands (`RECOVERY_COMMANDS`, `cli.py:906-909`) log it and skip that
  module since 0.93.0, so a broken package cannot disable the tools that repair it
  (symptom and fix: [troubleshooting](../troubleshooting/README.md)).

### Agents while off

An enrolled agent's heartbeat and claim calls get 404. The agent
(`integrations/veyrs-agent`) treats any API error as transient: it logs
`api error: ... 404: module_disabled` and retries after `min(poll × 4, 120)`
seconds, indefinitely. A job it was running cannot report its result while the
section is off; its lease expires and, since the hourly tick also skips the
reaper while `agents` is off, it is requeued by the first tick after the
section comes back. Nothing needs to be done on the agent host either way.

## Switches and dependencies

State lives in `installation_settings['modules'] = {"enabled": {key: bool}}`.
A key absent from it takes the module's `default_enabled`. Every process caches
the map for 30 seconds, so all app nodes converge within that window without a
restart.

A module's **effective** state is its own switch AND every module it `depends`
on being effectively on. The API refuses an inconsistent change with **409**:

* enabling needs every dependency on: *"Turn on {modules} first: {module}
  cannot work without it."*
* disabling needs every dependent's own switch off: *"Turn off {modules} first:
  it depends on {module}."*

The message is translated into the caller's language (`veyrs.i18n`); the
409 body is `{"detail": {"error": "module_dependency", "message": ..., "blockers": [keys]}}`.
Every change is audited as `platform.module.enabled` / `platform.module.disabled`
(object type `module`, filed under the administrator's organization); a PUT
that changes nothing writes no audit row.

## API

| Route | Who | What |
|---|---|---|
| `GET /api/v1/admin/modules` | platform administrators | every module: key, name, domain, description, depends, dependents, enabled (own switch), effective, overridden, default_enabled, builtin, console assets, units, resource note, and each job with its health |
| `PUT /api/v1/admin/modules/{key}` `{"enabled": bool}` | platform administrators | switch, dependency-checked, audited. 404 unknown key, 409 dependency, 422 extra fields |
| `GET /api/v1/system/jobs?job=&limit=` | platform administrators | job health and the latest runs |
| `GET /api/v1/system/schedule` | any signed-in identity without a team scope | every automatic read the caller may see: interval, last success, next, status ([Automation](../integrations/automation.md)) |
| `GET /api/v1/system/modules` | any signed-in identity | only what the console needs: `version`, `enabled` keys, `modules` (enabled: key, name, console assets), `disabled` (key, name), `languages`, the caller's `locale` |
| `PUT /api/v1/auth/me/locale` `{"locale": "de"}` | the signed-in user | the account's language (console and e-mail notifications) |

Names, domains, descriptions, resource notes and job descriptions in these
answers are in the caller's language (i18n.md, "API display text"); keys,
dependencies, assets, units and job names are identifiers and never change.

## Jobs

A module declares periodic work as `JobSpec(name, func, interval_seconds,
description)`; `func` is `"package.module:function"`, takes no argument and
returns a short result string or raises.

`veyrs jobs run-due` (every 60 s from `veyrs-jobs.timer`, as the `veyrs`
service account with the API unit's hardening; the `jobs` compose service in
Docker) runs every **enabled** module's jobs whose interval has elapsed since
their last **attempt**:

* each job runs under `pg_try_advisory_lock(hashtext('veyrs-job:' || name))` on
  its own connection. Two nodes may run the timer; the one that finds the lock
  held records the run as `skipped` and moves on, it never waits;
* an exception in one job is recorded (`error`, message truncated to 2,000
  characters) and the remaining jobs still run; the command exits 1 so the
  unit records a failure;
* every run is a row of `job_runs` (name, module, started/finished, status
  `ok|error|skipped`, duration, result, error, node); `job_state` keeps the last
  outcome per job, which is what "due", `jobs list` and the Jobs page read;
* `job_runs` is pruned by `VEYRS_RETENTION_JOB_RUNS_DAYS` (default 14) by the
  hourly maintenance tick (`services/retention`).

Both tables are installation-wide (`GLOBAL_TABLES`, no RLS): a job runs once
per installation and iterates the tenants it serves itself.

Health on the Jobs page: `ok`; `failing` (last run raised); `stale` (last
success older than three intervals: the timer is not running); `never_run`;
`disabled` (its module is off).

```
veyrs jobs run-due                 # what the timer runs
veyrs jobs list                    # every declared job, its module, interval, health, last run
veyrs jobs run <name> [--force]    # one job now if due (or always with --force); exit 3 if its module is off
```

### Built-in steps gated by a switch

The hourly tick (`scripts/sync-intel.sh` → `veyrs maintenance`) skips the agent
lease reaper while `agents` is off (`services/tick.py:164-165`). The
intelligence sync, SLA sweep, notification dispatch, risk-acceptance expiry,
the late-CVE relink and retention are core and run regardless. The tick also
calls `veyrs intel-sources sync`, which does nothing while the `intel_plus`
module is off (`scripts/sync-intel.sh:136-145`). The daily digest reads only core data and is not gated.

## Units (long-running workers)

`ModuleSpec.units` lists systemd units that exist only for the module.
`veyrs modules sync-units` (root, every 60 s from `veyrs-modules-sync.timer`,
on **every** node) runs `systemctl enable --now` for units of effectively-on
modules that are not enabled and active, and `systemctl disable --now` for
units of off modules that are enabled or active. It acts only on a
difference, logs each change, skips units not installed on the node, never
touches a masked unit, and changes **nothing** (exit 2) if the switch map
cannot be read from the database. `--dry-run` reports only.

A module unit can also guard itself with
`ExecCondition=/opt/veyrs/venv/bin/python -m veyrs modules is-enabled <key>`:
exit 0 = on, 1 = off (systemd skips the start without a failure), 255 =
unknown key or unreadable state.

```
veyrs modules list                    # every module, on/off, needs
veyrs modules set <key> on|off        # from the host: same dependency rules, audited as "cli (host)"
veyrs modules is-enabled <key>
veyrs modules sync-units [--dry-run]
```

`install.sh` installs and enables `veyrs-jobs.timer` and
`veyrs-modules-sync.timer` with the intel and digest timers (and, like them,
leaves one an operator disabled on this host disabled on a re-run).

### Docker

The stack has no root reconciler and no Docker socket. Instead:

* the `jobs` service (`workers` profile, `up --with-workers`) runs
  `tick.sh jobs 60 5 python -m veyrs jobs run-due`;
* a module's worker is a compose service of its own, also in the `workers`
  profile, whose command is wrapped in `docker/module-worker.sh <key>
  <command...>`. The wrapper polls `veyrs modules is-enabled <key>` every 30 s
  and starts or stops the worker inside its own container. While the module is
  off the container holds only that loop. The template is in the wrapper's
  header. Shipped module workers: `ingest-worker` (module `events`) and
  `soar-worker` (module `soar`) (`docker/compose.yaml:631-661`).

## Console

After sign-in the console calls `GET /system/modules`, then loads the enabled
modules' assets in order (`/modules/<asset>?v=<version>`, scripts with
`async=false`, stylesheets as `<link>`), and the language catalogs of the core
and each enabled module, **before** the first render, so the menu never shows a
section that then vanishes. An API without that route (a node mid-update)
leaves every built-in section visible, as before.

Built-in NAV entries carry `module: '<key>'`; `navShown` hides them while
their module is off. A disabled module's URL renders an empty state: "This
module is turned off on this installation", the module's name, and a link to
Settings → Modules for platform administrators.

### The module author's contract

```js
VEYRS.registerModule({
  key: 'cases',                                    // the ModuleSpec key
  nav: [                                           // NAV-style items; `group` = an existing group key
    { group: 'work', path: 'cases', label: 'Cases', ico: 'tickets', perm: 'case:read',
      children: [{ path: 'cases', label: 'Open', q: { state: 'open' } }] },
    { group: 'soc', groupLabel: 'Security operations', groupIco: 'shield', before: 'assets',
      path: 'alerts', label: 'Alerts', ico: 'bell' },          // a new group
  ],
  configure: [                                     // pages of the Settings menu (before Administration)
    { path: 'cases-config', label: 'Case settings', ico: 'admin', perm: 'case:admin',
      sec: 'Policies & automation', blurb: 'One line for the Settings hub.' },
  ],
  sections: { 'Security operations': ['shield', 'What this Settings section is for.'] },
  icons: { shield: '<path d="M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6z"/>' },
  routes: {
    cases: async (el, parts, params) => { el.innerHTML = `<h1>${VEYRS.esc(VEYRS.t('Cases'))}</h1>`; },
    'cases-config': async el => { /* drawn inside the Settings frame */ },
  },
  panels: { 'finding-detail': (el, ctx) => { /* a card on a core detail page */ } },
});
```

* every nav and configure entry is tagged with the module key; registering
  twice does not duplicate; a module can add icons but not replace one; a nav
  `group: 'configure'` lands in the Settings group;
* `panels` adds a card to a core detail page, `findingStates` adds finding
  states, `configureHook` runs once after registration
  (`frontend/console/app.js:17255-17300`);
* route names are the module key, the key with `_` written as `-`, or start
  with `<key>-` (that is how the console recognises the URL of a module that
  is off and therefore not loaded);
* strings go through `VEYRS.t('English source', {vars})` and are listed in
  `frontend/console/i18n/en/<key>.json` (`python3 scripts/i18n-extract.py`
  writes it); see [i18n](i18n.md);
* every class used needs a CSS rule in `console.css` or the module's own
  stylesheet (`tests/test_console_layout_classes.py` scans `modules/` too);
  tokens only, no inline styles or scripts (CSP `script-src 'self'`).

`window.VEYRS` (frozen) offers: `version`, `lang`, `languages`, `theme`,
`api get post put patch del ApiError download`, `t esc icon titleCase qs pageOf`,
`route render registerModule moduleOn can navigate`,
`toast ok err modal explainer notConfigured`,
`fmtDate fmtDay fmtShortDate fmtNum fmtPct fmtScore fmtDuration`,
`sevPill critPill statePill safeLink` (a link only for http and https),
`table kpi bars stackBar donut trendChart smoothPath sparkline meter ring histogram rankedBars splitBars flowColumns`,
`pager statePage fmtAgo`, `$ $$`, `i18n.translate(el)`, `i18n.setLanguage(code)`, `setTheme('dark'|'light'|'system')`.

## Publishing

The console is `index.html app.js console.css fonts/ modules/ i18n/`.
`scripts/publish-console.sh <docroot> [--owner user:group] [--dry-run]`
installs it (`install -m 644`, directories 755), replaces `modules/` and
`i18n/` whole (a removed asset disappears), compares every file with the
checkout and prints one md5 per tree plus the `console=<12 hex>` fingerprint.
The three vhosts (`infrastructure/nginx-veyrs-console.conf`,
`docker/console.conf`, the heredoc in `install.sh`) serve `/modules/` and
`/i18n/` with `expires 7d` (every URL is versioned by `?v=`), never with
`add_header`, which would drop the server's security headers.
