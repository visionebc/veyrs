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
| API | Paths mentioned verbatim in hand-written docs | 482 | 792 | 61% |
| API | Tags named in functional docs / manuals | 44 | 44 | 100% |
| API | Operations in the generated reference | 1009 | 1009 | 100% (generated) |
| Database | Tables drawn in `database/er-diagrams.md` | 236 | 245 | 96% |
| Database | Tables named anywhere in hand-written docs | 238 | 245 | 97% |
| Database | Tables in the generated schema reference | 245 | 245 | 100% (generated) |
| Configuration | `VEYRS_*` settings named in hand-written docs | 89 | 89 | 100% |
| Backend | Modules mentioned by path or dotted name | 442 | 486 | 91% |
| Backend | Modules referenced by a test file | 362 | 486 | 74% |
| Operations | CLI commands named in hand-written docs | 55 | 57 | 96% |
| Operations | Shipped systemd units named in hand-written docs | 33 | 33 | 100% |
| Quality | Hand-written docs with complete front matter | 140 | 320 | 44% |

## Gaps

- **Tables never named in hand-written docs** (7): `dns_domains`, `dns_findings`, `dns_rules`, `dns_state`, `ip_block_points`, `ip_block_pushes`, `ip_blocks`
- **CLI commands never named** (2): `intel-sources due`, `intel-sources recompute`
- **Docs without complete front matter** (180): `manual/README.md`, `manual/account.md`, `manual/admin-agents.md`, `manual/admin-apikeys.md`, `manual/admin-departments.md`, `manual/admin-diagnostics.md`, `manual/admin-directory.md`, `manual/admin-forge.md`, `manual/admin-jobs.md`, `manual/admin-modules.md`, `manual/admin-network.md`, `manual/admin-org.md`, `manual/admin-organizations.md`, `manual/admin-passwords.md`, `manual/admin-proxy.md`, `manual/admin-radius.md`, `manual/admin-riskregister.md`, `manual/admin-roles.md`, `manual/admin-satom.md`, `manual/admin-scanning.md`, `manual/admin-schedule.md`, `manual/admin-secrets.md`, `manual/admin-software.md`, `manual/admin-sources.md`, `manual/admin-sso.md`, `manual/admin-teamimport.md`, `manual/admin-teams.md`, `manual/admin-ticketing.md`, `manual/admin-truststore.md`, `manual/admin-updates.md`, `manual/admin-users.md`, `manual/admin-webcert.md`, `manual/advisories.md`, `manual/ai.md`, `manual/aiconfig.md`, `manual/around.md`, `manual/asset-catalog.md`, `manual/assets-item.md`, `manual/assets.md`, `manual/attack_paths-config.md`, `manual/attack_paths.md`, `manual/audit.md`, `manual/automation.md`, `manual/bizservices-config.md`, `manual/bizservices-detail.md`, `manual/bizservices.md`, `manual/cases-case.md`, `manual/cases-config.md`, `manual/cases.md`, `manual/changes-calendar.md`, `manual/changes-config.md`, `manual/changes-requests.md`, `manual/changes.md`, `manual/cloud-analysis.md`, `manual/cloud.md`, `manual/compliance-item.md`, `manual/compliance.md`, `manual/cvss.md`, `manual/dashboard.md`, `manual/dashboards-reports.md`, `manual/dashboards.md`, `manual/detection-alert.md`, `manual/detection-config.md`, `manual/detection-coverage.md`, `manual/detection-performance.md`, `manual/detection-rule.md`, `manual/detection-rules.md`, `manual/detection-sigma.md`, `manual/detection-tuning.md`, `manual/detection.md`, `manual/dns_review-config.md`, `manual/dns_review-file.md`, `manual/dns_review-new.md`, `manual/dns_review-rules.md`, `manual/dns_review.md`, `manual/documents.md`, `manual/easm-host.md`, `manual/easm-scopes.md`, `manual/easm.md`, `manual/entity-risk-item.md`, `manual/entity-risk.md`, `manual/env-rescores.md`, `manual/event-sources.md`, `manual/events-config.md`, `manual/events.md`, `manual/feeds.md`, `manual/findings-item.md`, `manual/findings.md`, `manual/first-day.md`, `manual/grc-assessments-item.md`, `manual/grc-assessments.md`, `manual/grc-control.md`, `manual/grc-exceptions.md`, `manual/grc-finding.md`, `manual/grc-framework.md`, `manual/grc-packages.md`, `manual/grc-policies.md`, `manual/grc-treatment.md`, `manual/grc.md`, `manual/hunting-coverage.md`, `manual/hunting-hunt.md`, `manual/hunting-pivot.md`, `manual/hunting-saved.md`, `manual/hunting-templates.md`, `manual/hunting.md`, `manual/identity-config.md`, `manual/identity-detections.md`, `manual/identity-principals-item.md`, `manual/identity-principals.md`, `manual/identity-privileged.md`, `manual/identity.md`, `manual/integrations.md`, `manual/intel-item.md`, `manual/intel.md`, `manual/intel_plus-cve.md`, `manual/intel_plus-finding.md`, `manual/intel_plus-history.md`, `manual/intel_plus-source.md`, `manual/intel_plus.md`, `manual/ip_blocking-config.md`, `manual/ip_blocking-destination.md`, `manual/ip_blocking-policies.md`, `manual/ip_blocking-waf.md`, `manual/ip_blocking.md`, `manual/issues.md`, `manual/jobs.md`, `manual/knowledge-item.md`, `manual/knowledge.md`, `manual/notifications.md`, `manual/policies.md`, `manual/remediation_plus-guidance.md`, `manual/remediation_plus-scripts.md`, `manual/remediation_plus.md`, `manual/report-schedule.md`, `manual/risks-item.md`, `manual/risks.md`, `manual/sbom-config.md`, `manual/sbom-subject.md`, `manual/sbom.md`, `manual/scanner.md`, `manual/search.md`, `manual/secrets_exposure-repos.md`, `manual/secrets_exposure-scans.md`, `manual/secrets_exposure-secret.md`, `manual/secrets_exposure.md`, `manual/sentinel-config.md`, `manual/sentinel-item.md`, `manual/sentinel.md`, `manual/settings.md`, `manual/signin.md`, `manual/soar-approvals.md`, `manual/soar-config.md`, `manual/soar-editor.md`, `manual/soar-runs.md`, `manual/soar.md`, `manual/start.md`, `manual/ticket-board.md`, `manual/tickets-item.md`, `manual/tickets.md`, `manual/tip-feeds.md`, `manual/tip-graph.md`, `manual/tip-indicator.md`, `manual/tip-object.md`, `manual/tip-objects.md`, `manual/tip-settings.md`, `manual/tip-sightings.md`, `manual/tip.md`, `manual/ueba-anomalies.md`, `manual/ueba-entity.md`, `manual/ueba-settings.md`, `manual/ueba-suppressions.md`, `manual/ueba.md`, `manual/vulnerabilities-item.md`, `manual/vulnerabilities.md`, `manual/words.md`, `manual/xdr-chain.md`, `manual/xdr-config.md`, `manual/xdr-detections.md`, `manual/xdr-timeline.md`, `manual/xdr.md`
