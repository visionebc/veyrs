---
title: Report catalogue and scheduled reports
purpose: Describe the extended report types, their provenance, formats, localisation, evidence attachments, schedules, delivery and history.
scope: The report part of the `dashboards` module (backend/veyrs/features/dashboards/reports.py, API under /dashboards-reports). Uses the core renderers in services/reporting.py; the core /reports exports are unchanged. Gated by the built-in `reports` section as well.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/features/dashboards/reports.py, backend/veyrs/features/dashboards/api.py, backend/veyrs/features/dashboards/jobs.py, backend/veyrs/features/dashboards/__init__.py, backend/veyrs/services/reporting.py, backend/veyrs/services/notifications.py, backend/veyrs/api/v1/exports.py, frontend/console/modules/dashboards.js, frontend/console/app.js, backend/veyrs/i18n/en.json, tests/test_mod_dashboards_reports.py]
related: [functional/dashboards.md, functional/dashboards-reports.md, functional/grc.md, functional/notifications-digest.md]
---

# Report catalogue and scheduled reports

Built inside the `dashboards` module on top of the core `reporting` engine,
which already owns rendering, provenance and the formula guard
(`reporting.render_document`, `services/reporting.py:331`). The endpoints
also require the built-in `reports` section to be on.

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

Types and their permission and modules: `TYPES`, `features/dashboards/reports.py:429-451`.
A type whose module is off (or not installed) is not offered and its run
endpoint answers 404; running one needs the type's permission (403
otherwise). Team-restricted principals are refused with 403: a report is an
estate-wide document (`_not_restricted`, `features/dashboards/api.py:54`).

## Provenance and formats

Every report carries: organization, title, description, `generated_at`,
VEYRS version, `data_sources`, `scope` ("whole estate"), `filters` and the
requester. Formats (`FORMATS`, `features/dashboards/reports.py:42`): PDF
(reportlab), XLSX (openpyxl), CSV (UTF-8 with BOM), JSON and, since 0.86.0,
Word (`docx`) -- through `reporting.render_document`, so the formula-injection guard
applies to every cell. Titles and section labels go through
`veyrs.i18n.gettext` (English catalog entries in `backend/veyrs/i18n/en.json`;
other languages fall back string by string).

## Evidence attachments

While the `grc` module is on and a `framework_id` is given, the compliance
report lists the evidence behind each control of the framework, up to 20
items per control (control, id, kind, title, source, assessment,
collected_at, valid_until, fresh, content_hash); `include_evidence=true`
adds each item's measurement and query (`features/dashboards/reports.py:353-369`).
With `grc` off the report needs `framework_id` and returns the core
coverage only.

## Schedules, delivery, history

* `report_schedules`: report type, format, params, five-field cron (UTC;
  lists, ranges, steps; day-of-month OR day-of-week when both are set),
  recipients (users of the organization only), owner, enabled.
* **Who may schedule (0.86.0):** any principal with `report:read` creates a
  schedule delivered to their own mailbox only; naming anyone else needs
  `report:write` (403 otherwise) (`_recipients`,
  `features/dashboards/api.py:326-343`). Without `report:write` the list,
  edit, delete, run-now, history and download routes see only the caller's
  own schedules (`_mine`, `:348-350`; `list_schedules`, `:354`); `report:write`
  manages every schedule.
* **Console: *Reporting → Schedule*** (`#/report-schedule`,
  `frontend/console/modules/dashboards.js:500-502`): daily, weekly or monthly
  at a local time, converted to a UTC cron (`toCron`, `:353-363`; a monthly
  time near midnight can cross a UTC date line, noted in the code). Schedules
  and their history moved here from the report catalogue.
* Job `dashboards.report_schedules` (every 5 min, `features/dashboards/__init__.py:29-31`; does nothing while the `reports` section is off) runs due schedules once per
  due time, stores the file in `report_snapshots` (bytes, sha256, data
  sources, status; files over 20 MB are recorded but not kept) and queues an
  in-app + e-mail notification `report.scheduled` (template added to the core
  notification templates) with the link and sha256. Since 0.86.0 the e-mail
  carries the file as an attachment up to 10 MB (`MAX_ATTACHMENT_BYTES`,
  `services/notifications.py:385`) and, when SMTP and e-mail notifications are
  configured, is sent when the report is generated, not at the next hourly
  dispatch (`features/dashboards/reports.py:630-642`). Failures are stored with
  the error and the next run is still scheduled.
* A schedule is paused (`enabled` off, the reason in `last_error`) when its
  owner no longer holds `report:read` or the report type's permission, or is
  now limited to some teams. Give the permission back and resume it, or create
  it again from another account.
* `?store=true` on an on-demand run keeps the file in the history too.
* Job `dashboards.history_retention` (daily) deletes `report_snapshots` rows
  older than 400 days (`HISTORY_DAYS`, `features/dashboards/jobs.py:17,43-53`).
  This is the module's own retention; `veyrs prune` does not cover
  `report_snapshots` or `report_schedules`.

## Console

The *Reporting* group lists Audit Log, Compliance, then this module's Report
catalogue and Schedule (`frontend/console/app.js:2232-2236`,
`modules/dashboards.js:499-500`; Audit Log first since 0.87.4). The *Report catalogue* (`#/dashboards-reports`) shows one card
per offered type with its formats (PDF, Excel, Word, CSV, JSON;
`REPORT_FORMATS`, `modules/dashboards.js:304`). The core *Reporting → Reports*
page (fixed reports and the builder, `#/reports`) was removed in 0.86.0; its
API routes remain for API clients (see [dashboards-reports.md](dashboards-reports.md)).

## Section export (0.86.0)

Every titled card with a table, chart or field list, and every list page,
has an *Export* menu: CSV, Excel, Word, JSON or PDF (`XPORT_FORMATS`,
`frontend/console/app.js:874-879`). For the data formats the console sends
the rows as shown (a list: every row its filters select, up to
`LIST_EXPORT_MAX` = 10,000) to `POST /api/v1/exports/section`
(`export_section`, `api/v1/exports.py:80`; any authenticated principal, since
the caller already received every value through permission-checked routes;
at most 50,000 rows, 60 columns, 20 sheets, cells cut at 4,000 characters,
`:34-56`). The file goes through `reporting.render_document` (provenance
header, formula guard) and is audited as `report.exported`. PDF is the
browser printing the section, not a server rendering. Since 0.87.1 any
element whose class ends in `-row` counts as a chart row (`XPORT_MARKS`), and
exported cells keep the spaces the screen shows.

## API (prefix /dashboards-reports)

GET /types · GET /run/{key}?format=&<filters>&store= · GET|POST /schedules ·
PATCH|DELETE /schedules/{id} · POST /schedules/{id}/run · GET /history ·
GET /history/{id}/download. Every generation and download is audited
(`report.generated`, `report.downloaded`, `report.schedule.*`).

## Status

Implemented and covered by tests/test_mod_dashboards_reports.py: every
core-data type in every format, filters, gating, cron, schedules, delivery
and history. Section export and own-schedule rules: read in code at 0.91.0.
