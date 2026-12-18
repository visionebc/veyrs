---
title: Documentation coverage index
purpose: Measures how much of the system the hand-written documentation covers.
scope: Routes, tags, tables, settings, modules, CLI commands, units and front matter. Each figure states how it was counted.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py]
related: [reference/traceability.md, audit/README.md]
---

# Documentation coverage index

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.
> Documentation-derived: rewritten by every run, not byte-checked by tests.


> [!IMPORTANT]
> The generated references (API, configuration, permissions, schema, inventory) cover 100% of their items **by construction** - they are produced from the code. The percentages below measure the **hand-written** documents only, by text search: a mention is counted, its quality is not. Read them as "where is nothing written", not as a quality score.

| Domain | Measure | Covered | Total | Coverage |
|---|---|---|---|---|
| API | Paths mentioned verbatim in hand-written docs | 386 | 706 | 55% |
| API | Tags named in functional docs / manuals | 39 | 40 | 98% |
| API | Operations in the generated reference | 894 | 894 | 100% (generated) |
| Database | Tables drawn in `database/er-diagrams.md` | 90 | 236 | 38% |
| Database | Tables named anywhere in hand-written docs | 190 | 236 | 81% |
| Database | Tables in the generated schema reference | 236 | 236 | 100% (generated) |
| Configuration | `VEYRS_*` settings named in hand-written docs | 84 | 84 | 100% |
| Backend | Modules mentioned by path or dotted name | 368 | 442 | 83% |
| Backend | Modules referenced by a test file | 325 | 442 | 74% |
| Operations | CLI commands named in hand-written docs | 50 | 52 | 96% |
| Operations | Shipped systemd units named in hand-written docs | 29 | 30 | 97% |
| Quality | Hand-written docs with complete front matter | 145 | 145 | 100% |

## Gaps

- **Tables never named in hand-written docs** (46): `background_jobs`, `change_approvals`, `change_events`, `change_policies`, `change_requests`, `event_settings`, `event_sources`, `grc_assessment_scopes`, `grc_audit_packages`, `hunt_saved_queries`, `remediation_guidance`, `remediation_script_events`, `remediation_scripts`, `risk_observations`, `sentinel_action_results`, `sentinel_actions`, `sentinel_baselines`, `sentinel_coordination`, `sentinel_devices`, `sentinel_evidence`, `sentinel_incident_events`, `sentinel_incidents`, `sentinel_metric_queries`, `sentinel_peers`, `sentinel_policies`, `sentinel_settings`, `soar_approvals`, `soar_compensations`, `soar_evidence`, `soar_playbook_versions`, `soar_playbooks`, `soar_runs`, `soar_settings`, `soar_step_runs`, `soar_webhook_deliveries`, `soar_webhooks`, `trusted_networks`, `ueba_anomalies`, `ueba_entities`, `ueba_state`, `ueba_suppressions`, `vendor_advisories`, `web_certificates`, `xdr_chains`, `xdr_connectors`, `xdr_detections`
- **CLI commands never named** (2): `intel-sources due`, `intel-sources recompute`
- **Units never named** (1): `veyrs-docker-updater.service`
- **API tags not named in functional docs** (1): `background jobs`
