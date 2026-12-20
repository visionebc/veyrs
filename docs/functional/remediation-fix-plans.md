---
title: Remediation, verification and fix plans
purpose: Explain how VEYRS computes fixed versions and upgrade paths, how remediation is tracked and what "verified" means.
scope: Fix plans, upgrade-path rules and the remediation/verification states; tickets are in ticketing-itsm.md.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/api/v1/fix_plan.py, backend/veyrs/services/fix_plan.py, backend/veyrs/models/upgrade.py, backend/veyrs/services/remediation.py, backend/veyrs/services/engagements.py, backend/veyrs/services/ticketing.py, frontend/console/app.js]
related: [functional/vulnerability-management.md, functional/ticketing-itsm.md, functional/ai.md, api/reference/policies.md]
---

# Remediation, verification and fix plans

## Fix plan

A deterministic computation (no LLM) of the version a product must reach to clear a finding, from CPE version ranges, advisory fixed versions and operator `UpgradePathRule`s (model `backend/veyrs/models/upgrade.py`, table `upgrade_path_rules`; computation `services/fix_plan.py`). It never claims "fixed" on missing data: the status is `no_fix_known` and the plan states "N of M open findings have a known fixed version". Paths are capped at 16 hops with a cycle guard; each step is classified `patch`, `minor`, `major` or `unknown` (`MAX_HOPS`, `services/fix_plan.py:57`). Console: a *Fix plan* card on the finding detail and on the asset detail (`frontend/console/app.js:4576-4588`, `:5183`); rules are edited under Settings → SLA & Policies → *Upgrade paths* (`#/policies?tab=upgrade`, `:6955`).

| Feature | Endpoint | Permission | Source | Status |
|---|---|---|---|---|
| Plan for a finding | `GET /findings/{finding_id}/fix-plan` | `finding:read` | `fix_plan.py:51` | Verified |
| Plan for an asset | `GET /assets/{asset_id}/fix-plan` | `asset:read`, `finding:read` | `:62` | Implemented |
| List rules | `GET /upgrade-path-rules` | `finding:read` | `:193` | Implemented |
| Create rule | `POST /upgrade-path-rules` | `sla:write` | `:215` | Implemented |
| Update rule | `PATCH /upgrade-path-rules/{rule_id}` | `sla:write` | `:238` | Implemented |
| Delete rule | `DELETE /upgrade-path-rules/{rule_id}` | `sla:write` | `:267` | Implemented |

Rule writes also require an estate-wide scope (team-scoped principals get 403, `api/v1/fix_plan.py:175`). Validation 422s include "from range is empty" and "via_version must be newer". Data: `upgrade_path_rules`, `findings`, `vulnerabilities`, installed products. Tests: `test_phase49_fix_plan` (28 tests, name only).

## Remediation and verification

There is no dedicated verification endpoint. Verification is the state sequence `remediated`, `verification`, `verified`, `closed` driven through `POST /findings/{id}/transition` (see [vulnerability-management.md](vulnerability-management.md)), plus absence on re-import: after the test's threshold of consecutive absences the finding moves to `remediated`, never to `verified` (`services/engagements.py:328`), through `observe_fix` (`services/correlation.py:475`). Since 0.80.0 the same evidence (a re-import that no longer sees the finding, the installed version leaving the CVE's range, a verified change) also resolves the finding's remediation sub-ticket, logged as `closed_by_finding` (`ticketing.close_for_finding`, `services/ticketing.py:410-427`). Remediation tickets (`POST /findings/{id}/remediation`) are described in [ticketing-itsm.md](ticketing-itsm.md); AI-drafted remediation text is `POST /ai/findings/{id}/remediation` in [ai.md](ai.md). Status: Partial (no verification workflow beyond states).
