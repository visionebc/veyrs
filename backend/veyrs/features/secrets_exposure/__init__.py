"""Secrets exposure: leaked credentials found in code, archives and scanner reports.

Unifies the secret findings of Gitleaks, TruffleHog and Trivy with a native
scanner (uploaded files/archives in the request, configured repositories in a
worker job), deduplicated by an HMAC fingerprint of the secret. The plaintext
of a secret is masked in memory at ingest (``services.secret_mask``) and never
reaches the database, a log, the API, AI context or an export.

Import-light on purpose (see ``veyrs.modules``): only strings here.
"""
from ...modules import JobSpec, ModuleSpec

MODULE = ModuleSpec(
    key="secrets_exposure",
    name="Secrets exposure",
    domain="Application Security",
    description=("Leaked credentials from Gitleaks, TruffleHog and Trivy reports plus a native "
                 "scanner for uploaded files, archives and configured repositories; masked at "
                 "ingest (type, HMAC fingerprint, first 4 + last 2 characters, location), "
                 "deduplicated across sources, with rotation and revocation guidance."),
    default_enabled=False,
    routers=("veyrs.features.secrets_exposure.api:router",),
    models=("veyrs.features.secrets_exposure.models",),
    global_tables=frozenset(),
    jobs=(
        JobSpec("secrets_exposure.scan", "veyrs.features.secrets_exposure.jobs:scan_queued", 60,
                "Run queued repository scans (HTTP archive download or read-only shallow git "
                "clone, bounded) and record masked sightings."),
        JobSpec("secrets_exposure.sync", "veyrs.features.secrets_exposure.jobs:sync_findings", 900,
                "Fold secret findings created through the normal scanner imports into exposed "
                "secrets (dedupe by fingerprint)."),
    ),
    console=("secrets_exposure.js",),
    resource_note=("No repository downloads or clones, no scan or sync jobs; exposed secrets "
                   "and sightings stay stored until switched back on."),
)
