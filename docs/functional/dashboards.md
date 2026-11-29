---
title: Posture dashboards
purpose: Describe the dashboards module - the widget registry, the built-in specialised dashboards, personal and shared layouts, period-over-period comparison, drill-down and team scope.
scope: The optional module `dashboards` (feature package backend/veyrs/features/dashboards, API tag "posture dashboards" under /dashboards, console module dashboards.js). The core Executive / Technical / SLA dashboards (functional/dashboards-reports.md) are unchanged. Reports are in functional/reporting.md.
version: 0.45.0
verified: 2026-11-29
status: Implemented
sources: [backend/veyrs/features/dashboards/__init__.py, backend/veyrs/features/dashboards/widgets.py, backend/veyrs/features/dashboards/layouts.py, backend/veyrs/features/dashboards/models.py, backend/veyrs/features/dashboards/api.py, frontend/console/modules/dashboards.js, tests/test_mod_dashboards.py]
related: [ADRs/0020-grc-dashboards-xdr.md, functional/reporting.md, functional/dashboards-reports.md, functional/grc.md, functional/xdr.md]
---

# Posture dashboards

The `dashboards` module (domain "Reporting") is **on by default** because it
supersedes nothing: it adds dashboards next to the core ones. Switched off,
its API answers 404 and its two jobs stop; the core dashboards remain.

## Widget registry

`widgets.py` declares every widget as a `WidgetSpec`: key, title, renderer
(`kpi`, `donut`, `histogram`, `bars`, `trend`, `flow`, `ranked`, `table`,
`meter`), category, the permission to read its data, the modules that must
be on, whether its data has a team dimension, whether it supports period
comparison, its parameters (validated, bounded) and a drill-down route.
Every widget is a server-side query over real data:

| Category | Widgets |
|---|---|
| Vulnerability | open findings (reconstructed "open at the end of the window", so the previous period is measured, not guessed), new findings, severity donut, CVSS and EPSS histograms (unscored counted separately), KEV, detected vs remediated flow, average risk trend, remediation SLA ring, MTTR, top assets/products/CWE |
| Risk | internet-facing exposure, critical assets, open risk by environment, risk register by band, top business risks, active risk acceptances |
| Executive | exposure score, risk reduction (risk points remediated vs arrived) |
| Compliance | GRC posture (assessed frameworks, claimed implemented ratio, controls with fresh evidence) -- module `grc` |
| Security operations | event volume (VQL timechart), current attack sources (VQL stats on severity >= 70), riskiest entities (RBA), cross-domain chains (xdr), alerts by severity (detection, via `alert_summary()` when that module provides it), open incidents (cases `metrics()`), Sentinel incidents (`incidents_for_assets()`) |

A widget whose module is off, or whose data the caller may not read, is not
listed and its data call answers `status: unavailable`. Widgets of modules
built by other workstreams read only through their public functions
(CONTRACTS.md) and report `unavailable` while those functions are absent.

## Built-in dashboards

`posture` (unified), `secops`, `vulnerability`, `risk`, `executive`
(`layouts.BUILTIN`). Hidden widgets are listed with the reason.

## Layouts

`dashboard_layouts`: name, base, ordered widgets with size S/M/L (grid
spans 4/6/12) and params. `owner_id` set = personal (dashboard:write),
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

## API (prefix /dashboards)

GET /widgets · GET /widgets/{key}/data?days=&compare=&team_id=&<params> ·
POST /data (all widgets of one dashboard) · GET "" (built-in + custom) ·
GET /{key} · POST "" · PUT /{id} · DELETE /{id}. Writes are audited
(`dashboard.layout.*`).

## Status

Implemented and tested (tests/test_mod_dashboards.py); console checked in
headless Chromium against a running API (dark and light).
