"""User and entity behaviour analytics (UEBA).

Entities (users, service accounts, hosts, applications, network devices,
business services) are derived from the event store. An hourly job folds the
completed hours into per-entity hourly features (logins, source addresses and
countries, hosts accessed, admin actions, process starts, new services, bytes
out, destinations and ports, ...); a nightly job rebuilds the hour-of-week
baselines (median + MAD) and peer-group statistics. Detectors compare each new
hour with the baseline by a robust z-score, explain every anomaly with the
numbers behind it, classify it (statistical anomaly / suspicious / confirmed
malicious -- the last only with a corroborating TIP or detection signal) and
attribute risk (RBA) instead of alerting.

Depends on ``events``. Import-light on purpose (see ``veyrs.modules``).
"""
from ...modules import JobSpec, ModuleSpec

MODULE = ModuleSpec(
    key="ueba",
    name="User and entity behaviour analytics",
    domain="Security Operations",
    description=("Behaviour baselines per user, service account, host, application, network device "
                 "and business service from the event store; robust-statistics anomaly detection "
                 "with explanations, risk attribution and known-good suppression."),
    depends=("events",),
    default_enabled=False,
    routers=("veyrs.features.ueba.api:router",),
    models=("veyrs.features.ueba.models",),
    global_tables=frozenset(),
    jobs=(
        JobSpec("ueba.hourly", "veyrs.features.ueba.jobs:hourly", 3600,
                "Fold the completed hours of events into per-entity features and run the detectors."),
        JobSpec("ueba.nightly", "veyrs.features.ueba.jobs:nightly", 86400,
                "Rebuild hour-of-week baselines, entity profiles and peer-group statistics; prune old "
                "features and anomalies."),
    ),
    console=("ueba.js", "ueba.css"),
    resource_note=("The hourly feature queries over the event store and the nightly baseline rebuild "
                   "stop; nothing else runs. Baselines and anomalies stay."),
)
