---
title: Report catalogue and scheduled reports
purpose: Describe the extended report types, their provenance, formats, localisation, evidence attachments, schedules, delivery and history.
scope: The report part of the `dashboards` module (backend/veyrs/features/dashboards/reports.py, API under /dashboards-reports). Uses the core renderers in services/reporting.py; the core /reports exports are unchanged. Gated by the built-in `reports` section as well.
version: 0.45.0
verified: 2026-11-29
status: Implemented
sources: [backend/veyrs/features/dashboards/reports.py, backend/veyrs/features/dashboards/api.py, backend/veyrs/features/dashboards/jobs.py, backend/veyrs/services/reporting.py, backend/veyrs/services/notifications.py, backend/veyrs/i18n/en.json, tests/test_mod_dashboards_reports.py]
related: [functional/dashboards.md, functional/dashboards-reports.md, functional/grc.md, functional/notifications-digest.md, ADRs/0020-grc-dashboards-xdr.md]
---

# Report catalogue and scheduled reports

Built inside the `dashboards` module (decided by code reality: the core
`reporting` engine already owns rendering, provenance and the formula
guard; a second engine would drift). The endpoints also require the
built-in `reports` section to be on.

## Report types

| Key | Permission | Needs module | Data |
|---|---|---|---|
| executive | report:read | - | executive dashboard, risk reduction, top business risks (risk_register), compliance posture (grc) |
| vulnerability | finding:read | - | CVSS/EPSS/CWE/state/scanner, open findings (filters severity, kev, environment) |
| asset_exposure | asset:read | - | assets by exposure with open risk |
| attack_surface | asset:read | - | internet-facing assets, open ports/services from findings, EASM `surface_summary()` when that module provides it |
| attack_path | attackpath:read | attack_paths | `participation()` per asset (paths, crown jewel, max score) |
| threat_intelligence | intel:read | - | open KEV and EPSS >= 50 % findings, KEV detected in the window, threat source health |
| incident | case:read | cases | `metrics()` of the cases module |
| sentinel_response | sentinel:read | sentinel | `incidents_for_assets()` |
| remediation_sla | sla:read | - | SLA by severity, MTTR by severity, breached open findings |
| compliance | compliance:read | compliance | grc posture, SoA for one framework/assessment, evidence attachments; core coverage while grc is off |
| risk_register | riskregister:read | risk_register | register, acceptances, treatment plans (grc) |

A type whose module is off (or not installed) is not offered and its run
endpoint answers 404. Team-restricted principals are refused: a report is an
estate-wide document.

## Provenance and formats

Every report carries: organization, title, description, `generated_at`,
VEYRS version, `data_sources`, `scope` ("whole estate"), `filters` and the
requester. Formats: PDF (reportlab), XLSX (openpyxl), CSV (UTF-8 with BOM),
JSON -- through `reporting.render_document`, so the formula-injection guard
applies to every cell. Titles and section labels go through
`veyrs.i18n.gettext` (English catalog entries in `backend/veyrs/i18n/en.json`;
other languages fall back string by string).

## Evidence attachments

The compliance report lists every evidence item behind the framework (id,
control, kind, source, outcome, collected_at, valid_until, freshness,
sha256); `include_evidence=true` adds each automatic item's measurement and
query to the JSON.

## Schedules, delivery, history

* `report_schedules`: report type, format, params, five-field cron (UTC;
  lists, ranges, steps; day-of-month OR day-of-week when both are set),
  recipients (users of the organization only), enabled.
* Job `dashboards.report_schedules` (every 5 min) runs due schedules once per
  due time, stores the file in `report_snapshots` (bytes, sha256, data
  sources, status; files over 20 MB are recorded but not kept) and queues an
  in-app + e-mail notification `report.scheduled` (template added to the core
  notification templates) with the link and sha256. Failures are stored with
  the error and the next run is still scheduled.
* `?store=true` on an on-demand run keeps the file in the history too.
* Job `dashboards.history_retention` deletes stored files after 400 days.

## API (prefix /dashboards-reports)

GET /types · GET /run/{key}?format=&<filters>&store= · GET|POST /schedules ·
PATCH|DELETE /schedules/{id} · POST /schedules/{id}/run · GET /history ·
GET /history/{id}/download. Every generation and download is audited
(`report.generated`, `report.downloaded`, `report.schedule.*`).

## Status

Implemented and tested: every core-data type in every format, filters,
gating, cron, schedules, delivery and history (tests/test_mod_dashboards_reports.py).
