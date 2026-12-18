"""Posture dashboards, customisable widgets and the extended report catalogue.

Default ON: it supersedes nothing -- the existing Executive / Technical / SLA
dashboards and the core report exports stay exactly where they are. It adds
a unified posture dashboard, four specialised dashboards (security
operations, vulnerability management, risk management, executive), a widget
registry with personal and shared layouts, period-over-period comparison,
drill-down links, eleven report types in PDF/CSV/XLSX/JSON, scheduled
reports with stored history and notification delivery.

Import-light on purpose (see ``veyrs.modules``): only strings here.
"""
from ...modules import JobSpec, ModuleSpec

MODULE = ModuleSpec(
    key="dashboards",
    name="Posture dashboards",
    domain="Reporting",
    description=("Unified posture dashboard, Security Operations / Vulnerability / Risk / "
                 "Executive dashboards, customisable widget layouts (personal and shared, "
                 "period-over-period, drill-down), eleven report types and scheduled reports."),
    depends=(),
    default_enabled=True,
    routers=("veyrs.features.dashboards.api:router",
             "veyrs.features.dashboards.api:reports_router"),
    models=("veyrs.features.dashboards.models",),
    global_tables=frozenset(),
    jobs=(
        JobSpec("dashboards.report_schedules", "veyrs.features.dashboards.jobs:report_schedules",
                300, "Generate the scheduled reports that are due, store them and notify "
                     "their recipients."),
        JobSpec("dashboards.history_retention", "veyrs.features.dashboards.jobs:history_retention",
                86400, "Delete stored report files older than 400 days."),
    ),
    console=("dashboards.js", "dashboards.css"),
    resource_note=("No scheduled report generation (one 5-minute job); widget queries only run "
                   "when someone opens a dashboard."),
)
