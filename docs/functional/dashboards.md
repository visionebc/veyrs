---
title: Posture dashboards
purpose: Describe the dashboards module - the widget registry, the built-in specialised dashboards, personal and shared layouts, period-over-period comparison, drill-down and team scope.
scope: The optional module `dashboards` (feature package backend/veyrs/features/dashboards, API tag "posture dashboards" under /dashboards, console module dashboards.js). The core Executive / Technical / SLA dashboards (functional/dashboards-reports.md) are unchanged. Reports are in functional/reporting.md.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/features/dashboards/__init__.py, backend/veyrs/features/dashboards/widgets.py, backend/veyrs/features/dashboards/layouts.py, backend/veyrs/features/dashboards/models.py, backend/veyrs/features/dashboards/api.py, frontend/console/modules/dashboards.js, tests/test_mod_dashboards.py]
related: [functional/reporting.md, functional/dashboards-reports.md, functional/grc.md, functional/xdr.md]
---

# Posture dashboards

The `dashboards` module (domain "Reporting") is **on by default** because it
supersedes nothing: it adds dashboards next to the core ones
(`features/dashboards/__init__.py:15-38`). Switched off, its API answers 404
and its two jobs stop; the core dashboards remain.

Console: *Overview → Posture dashboards* with one entry per built-in dashboard
(`registerModule`, `frontend/console/modules/dashboards.js:489-503`). The page
title carries the 0.91.0 ⓘ *About this section* help (`PAGE_HELP.dashboards`).

## Widget registry

`widgets.py` declares every widget as a `WidgetSpec` (registry at
`features/dashboards/widgets.py:476-545`): key, title, renderer
(`RENDERERS`, `:40`: `kpi`, `donut`, `histogram`, `bars`, `trend`, `flow`, `ranked`, `table`,
`meter`), category, the permission to read its data, the modules that must
be on, whether its data has a team dimension, whether it supports period
comparison, its parameters (validated, bounded) and a drill-down route.
Every widget is a server-side query over real data:

| Category | Widgets |
|---|---|
| Vulnerability | open findings (reconstructed "open at the end of the window", so the previous period is measured, not guessed), new findings, severity donut, CVSS and EPSS histograms (unscored counted separately), KEV, detected vs remediated flow, average risk trend, remediation SLA (bars per severity since 0.85.2), MTTR, top assets/products/CWE |
| Risk | internet-facing exposure, critical assets, open risk by environment, risk register by band, top business risks, assets with accepted risk (0.108.0; from the findings, with their controls) |
| Executive | exposure score, risk reduction (risk points remediated vs arrived) |
| Compliance | GRC posture (assessed frameworks, claimed implemented ratio, controls with fresh evidence) -- module `grc` |
| Security operations | event volume (VQL timechart), current attack sources (VQL stats on severity >= 70), riskiest entities (RBA), cross-domain chains (xdr), alerts by severity (detection, via `alert_summary()` when that module provides it), open incidents (cases `metrics()`), Sentinel incidents (`incidents_for_assets()`) |

A widget whose module is off, or whose data the caller may not read, is not
listed and its data call answers `status: unavailable`. Widgets of other
modules read only through those modules' public functions and report
`unavailable` while those functions are absent.

## Built-in dashboards

`posture` (unified), `secops`, `vulnerability`, `risk`, `executive`
(`layouts.BUILTIN`, `features/dashboards/layouts.py:24-51`). Hidden widgets are listed with the reason.
The sidebar labels the `vulnerability` dashboard *VuMa* since 0.84.2; the
dashboard keeps its full title (`frontend/console/modules/dashboards.js:495`).
The module also adds *Reporting → Report catalogue* and *Reporting → Schedule*
(`:496-499`; see [reporting.md](reporting.md)).

## Layouts

`dashboard_layouts`: name, base, ordered widgets with size S/M/L (grid
spans 4/6/12) and params. Since 0.84.4 each row fills its 12 columns
(`packSpans`, `frontend/console/modules/dashboards.js:31-46`): a run of S cards
shares its row evenly (three → thirds, four → quarters, two → halves) and the
last card of a row that cannot take the next one widens to the row's end. `owner_id` set = personal (dashboard:write),
NULL = shared (dashboard:admin to create or change). "Customize" copies a
built-in dashboard; the console edits by drag-and-drop or the arrow buttons
(keyboard), resizes with S/M/L, adds and removes widgets, and saves with
`PUT /dashboards/{id}` (the list order is the grid order).

## Comparison, drill-down, scope

* `compare=true` adds `previous` computed over the window of the same
  length immediately before; KPI tiles show a signed delta whose colour
  follows the widget's `good_when`.
* `drill` routes lead to the list pages with filters (`#/findings?state=open&severity=critical`,
  `#/assets?exposure=internet`, `#/risks`, `#/events`, `#/xdr`...).
* Tag "posture dashboards" is SCOPED: team-scoped widgets narrow every
  finding/asset predicate with `security.scope`; estate-only widgets answer
  `status: restricted` to a team-restricted principal. `team_id` gives the
  same per-team view as the core dashboards.

* `accepted=true|false` (0.120.0) on `GET /widgets/{key}/data` and `POST /data`
  charts the accepted risk with the open findings or leaves it out, as on the
  [core dashboards](dashboards-reports.md#dashboards). The console sends it from
  the *Include accepted risk* checkbox.

## Remediation SLA widget (0.85.2)

`vm.sla` (`q_sla`, `features/dashboards/widgets.py:208-226`) counts findings
with an SLA detected in the window, grouped by severity in one query: `ratio`,
`value`, `total`, `hint`, plus `breached` and `by_severity` (`severity`,
`total`, `breached`; no severity = `unrated`); target 0.9. The console
(`slaMeter`, `frontend/console/modules/dashboards.js:99-117`) shows the
percentage with its distance from the target, one on-time/late bar with the
target marked, and one row per severity whose late count opens
`#/findings?sla_breached=true&severity=<s>`. A card narrower than 360 px
hides the per-severity rows (`modules/dashboards.css:40`).

Every card carries the section *Export* menu (CSV, Excel, Word, JSON, PDF;
see [reporting.md](reporting.md)).

## API (prefix /dashboards)

GET /widgets · GET /widgets/{key}/data?days=&compare=&team_id=&accepted=&<params> ·
POST /data (all widgets of one dashboard) · GET "" (built-in + custom) ·
GET /{key} · POST "" · PUT /{id} · DELETE /{id}. Writes are audited
(`dashboard.layout.*`).

## Status

Verified in code; tested by `tests/test_mod_dashboards.py`.
