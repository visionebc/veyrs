---
title: Remediation intelligence
purpose: Describe the optional remediation intelligence module - per-vulnerability fix intelligence with source attribution, the curated tenant layer, template-generated procedures and scripts per platform, the local-AI wording polish that may never add a command, and the four-eyes approval before an approved download.
scope: The optional module `remediation_plus` (feature package backend/veyrs/features/remediation_plus, API tag "Remediation intelligence" under /remediation). It reuses services/fix_plan.py and the intelligence tables; it has no job and no unit.
version: 0.45.0
verified: 2026-11-29
status: Implemented
sources: [backend/veyrs/features/remediation_plus/__init__.py, backend/veyrs/features/remediation_plus/models.py, backend/veyrs/features/remediation_plus/templates.py, backend/veyrs/features/remediation_plus/service.py, backend/veyrs/features/remediation_plus/api.py, backend/veyrs/services/fix_plan.py, frontend/console/modules/remediation_plus.js, tests/test_mod_remediation_plus.py]
related: [ADRs/0019-soar-playbooks-step-classes.md, functional/remediation-fix-plans.md, functional/change-management.md, functional/ai.md]
---

# Remediation intelligence

The `remediation_plus` module (name "Remediation intelligence", **off by
default**) answers, for a CVE on a product or a finding: what is affected, what
fixes it, how, at what cost, how to undo it and how to prove it is fixed - and
generates a DRAFT procedure and script that a second person approves. VEYRS
never executes a script.

## Intelligence (`GET /remediation/cves/{cve}` and `/remediation/findings/{id}`)

Every field is `{value, source, basis}`:

| Field | Derived from |
|---|---|
| affected versions | NVD configurations (CPE match ranges) |
| fixed versions | range `version_end_excluding` and advisory fixed versions naming the product (`fix_plan.cve_facts`) |
| recommended patch | the fix plan (`fix_plan.plan_for_finding`): best single target, or the nearest on the installed branch, with the upgrade path |
| vendor advisories | NVD references tagged Vendor Advisory / Patch |
| temporary mitigation | CISA KEV required action, else references tagged Mitigation |
| dependencies | prerequisites and intermediate versions of the upgrade-path rules |
| effort, downtime, restart | VEYRS estimate from the version step (patch/minor/major) and the platform template |
| rollback, verification | the platform template (version check command), the rescan, the KEV action as config check |
| other advisories | OSV/GHSA when an intel module registers a provider (`register_advisory_source`, or `intel_plus.service.advisories`); absent = not listed |
| runbooks | published knowledge articles linked to the CVE |

**Curated layer**: `/remediation/guidance` rows (per CVE, optionally per
product key) override a field and are shown as `tenant guidance (<author>)`.
Other tenants never see them.

## Scripts

`POST /remediation/scripts {finding_id | cve_id | asset_id, platform?, params}`
renders a deterministic template. The platform is detected from the product
and the asset's operating system unless given:

`windows` (PowerShell, KB or package), `linux_apt`, `linux_dnf`,
`linux_zypper`, `esxi` (esxcli image profile), `proxmox` (apt/pveupgrade),
`fortios` (FortiOS CLI image install), `kubernetes` (kubectl set image +
rollout), `docker` (compose image bump), `postgresql` and `mysql` (version
check, minor update), `webapp_npm`, `webapp_pip`, `webapp_composer`.

Every interpolated value (package, version, unit, image, Kubernetes names, file
and path names, KB) must match a strict pattern; anything carrying a shell
metacharacter or whitespace is refused (422). Each draft records its template
and version, its sources, procedure, verification, rollback, restart and
downtime.

**Approval**: draft -> submit -> approve/reject. The approver must be a person
who is neither the author nor the last editor; the approval binds the sha256 of
the text. Any edit (or a later AI polish) returns the script to draft.
`GET /scripts/{id}/download` refuses unless approved and unchanged; with
`?approved=false` it downloads a copy whose first line says DRAFT - NOT
APPROVED. Every download is audited.

**AI polish** (`POST /scripts/{id}/polish`): only a LOCAL provider selected by
the AI gateway policy may receive the procedure (external providers are refused
before any call; an external answer is discarded). Only the wording of the
procedure is changed; the script body never goes through the model. The result
is rejected if it contains any command-like line or inline code that is not
already in the template.

## Contract for other modules

`service.script_status(session, org_id, ids) -> {id: approved|draft|in_review|rejected|missing}`
(approved = digest still matches) - used by change management to refuse
scheduling a change whose scripts are not approved.

## Permissions and audit

`remediation:read`, `remediation:write` (guidance, generate, edit, polish,
submit, approve, reject), `remediation:delete` (guidance, archive). Audited:
`remediation.guidance.*`, `remediation.script.{generate,edit,polish,submit,approve,reject,download,archive}`.
The router tag is refused for team-restricted principals.

## Console

Work -> **Remediation intelligence** (lookup by CVE or finding, every field
with its source, fix plan, generate form per platform) and **Remediation
scripts** (list, detail with procedure, script, sources, history; submit,
approve, reject, edit, polish, download). Settings -> **Remediation guidance**.

## When the module is off

The API answers 404 `module_disabled`; there is no background work. Data stays.
