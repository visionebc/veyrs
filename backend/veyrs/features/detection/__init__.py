"""Detection: the SIEM detection engine, risk-based alerting and alerts.

Rule types (VQL threshold, Sigma, statistical baseline, sequence,
correlation), the detection-engineering lifecycle with immutable versions,
the per-minute scheduler with watermarks, suppressions, exceptions, alert
deduplication and storm aggregation, risk observations and risk notables,
the alert queue and the ATT&CK coverage matrix.

Import-light on purpose (see ``veyrs.modules``): only strings here.
"""
from ...modules import JobSpec, ModuleSpec

MODULE = ModuleSpec(
    key="detection",
    name="Detection and alerts",
    domain="Security Operations",
    description=("Detection rules over the security-event store (VQL thresholds, Sigma, "
                 "statistical baselines, sequences, correlations) with a reviewed lifecycle, "
                 "risk-based alerting, the alert queue and ATT&CK coverage."),
    depends=("events",),
    default_enabled=False,
    routers=("veyrs.features.detection.api:router",),
    models=("veyrs.features.detection.models",),
    global_tables=frozenset(),
    schema_steps=("veyrs.features.detection.schema:STEPS",),
    hooks=("veyrs.features.detection.hooks",),
    jobs=(
        JobSpec("detection.scheduler", "veyrs.features.detection.scheduler:run_due", 60,
                "Run every due detection rule of every tenant (each at its own interval, "
                "from its watermark), record performance, auto-disable rules that keep "
                "timing out."),
        JobSpec("detection.retention", "veyrs.features.detection.scheduler:retention", 3600,
                "Prune rule runs, rule hits and expired exceptions past their retention."),
    ),
    console=("detection.js", "detection.css"),
    resource_note=("No rule queries against the event store (the scheduler job stops); "
                   "raise_alert() becomes a no-op for the other modules; stored rules, "
                   "versions and alerts stay."),
)
