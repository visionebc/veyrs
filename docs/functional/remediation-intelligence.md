---
title: Remediation intelligence
purpose: Describe the optional remediation intelligence module - per-vulnerability fix intelligence with source attribution, the curated tenant layer, template-generated procedures and scripts per platform, the local-AI wording polish that may never add a command, and the four-eyes approval before an approved download.
scope: The optional module `remediation_plus` (feature package backend/veyrs/features/remediation_plus, API tag "Remediation intelligence" under /remediation). It reuses services/fix_plan.py and the intelligence tables; it has no job and no unit.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/features/remediation_plus/__init__.py, backend/veyrs/features/remediation_plus/models.py, backend/veyrs/features/remediation_plus/templates.py, backend/veyrs/features/remediation_plus/service.py, backend/veyrs/features/remediation_plus/api.py, backend/veyrs/services/fix_plan.py, backend/veyrs/security/scope.py, backend/veyrs/features/changes/service.py, frontend/console/modules/remediation_plus.js, tests/test_mod_remediation_plus.py]
related: [functional/remediation-fix-plans.md, functional/change-management.md, functional/ai.md]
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
| other advisories | providers registered through `register_advisory_source`, or an `advisories` function of `intel_plus.service` while that module is on. At 0.91.0 nothing calls `register_advisory_source` and `intel_plus.service` has no `advisories` function, so this field is always an empty list (`backend/veyrs/features/remediation_plus/service.py:66-95`) |
| runbooks | published knowledge articles linked to the CVE |

**Curated layer**: `/remediation/guidance` rows (per CVE, optionally per
vendor and product key; one row per CVE and product, a duplicate is 409)
override a field and are shown as `tenant guidance (<author>)`. A
product-specific row is applied after the CVE-wide one and wins. Guidance
references must be http(s) URLs. Other tenants never see them.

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

**Approval**: draft -> submit -> approve/reject (a rejection needs a reason).
The approver must be a person who is neither the author nor the last editor
(403 otherwise); an API key cannot approve (409). The approval binds the sha256
of the body, procedure, polished procedure, verification and rollback. Any edit (or a later AI polish) returns the script to draft.
`GET /scripts/{id}/download` refuses (409) unless approved and unchanged; with
`?approved=false` it downloads a copy whose first line says DRAFT - NOT
APPROVED. The response carries the digest in `X-VEYRS-Script-Digest`. Every
download is counted, recorded as a script event and audited.

**AI polish** (`POST /scripts/{id}/polish`): only a LOCAL provider selected by
the AI gateway policy may receive the procedure (external providers are refused
before any call; an external answer is discarded). Only the wording of the
procedure is changed; the script body never goes through the model. The result
is rejected if it contains any command-like line or inline code that is not
already in the template.

## Contract for other modules

`service.script_status(session, org_id, ids) -> {id: approved|draft|in_review|rejected|missing}`
(approved = digest still matches; an approved script whose text changed reports `draft`) -
used by change management to refuse scheduling a change whose scripts are not
approved (`backend/veyrs/features/changes/service.py:534-536`).

## Permissions and audit

`remediation:read`, `remediation:write` (guidance, generate, edit, polish,
submit, approve, reject), `remediation:delete` (guidance, archive). Audited:
`remediation.guidance.{create,update,delete}`, `remediation.script.{generate,edit,polish,submit,approve,reject,download,archive}`.
Team-restricted principals get 403 on every route. The refused-tag list names
`remediation intelligence` in lower case while the router's tag is
`Remediation intelligence`, so the refusal comes from the fail-closed rule for
a tag in neither the scoped nor the exempt list ("endpoint is not team-scope
aware"), not from the estate-wide message (`backend/veyrs/security/scope.py:134-136,264-280`).

## Console

Work -> **Remediation intelligence** (lookup by CVE or finding, every field
with its source, fix plan, generate form per platform) and **Remediation
scripts** (list, detail with procedure, script, sources, history; submit,
approve, reject, edit, polish, download draft or approved). Settings ->
**Remediation guidance** (list, add, edit). Archiving a script and deleting
guidance are API only (`frontend/console/modules/remediation_plus.js:299-312`).

## When the module is off

The API answers 404 `module_disabled`; there is no background work. Data stays.
`remediation_guidance`, `remediation_scripts` and `remediation_script_events`
have no retention rule in `veyrs prune`: they are kept (archiving only hides a
script from the lists; deleting guidance removes the row).
