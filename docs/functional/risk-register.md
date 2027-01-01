---
title: Risk register
purpose: Document the enterprise risk register module: records, RACI, links, scoring matrix and the on/off switch.
scope: The `/risks` API and service; finding-level scoring is in risk-engine.md.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/api/v1/risk_register.py, backend/veyrs/api/v1/admin.py, backend/veyrs/services/risk_register.py, backend/veyrs/services/risk_register_mode.py, backend/veyrs/models/risk_register.py, backend/veyrs/modules.py, backend/veyrs/security/scope.py, frontend/console/app.js]
related: [functional/risk-engine.md, functional/administration-platform.md, api/reference/risk-register.md]
---

# Risk register

A register of organisational risks (as opposed to per-asset findings) with treatment, owner and RACI. Tests: `test_phase46_risk_register`, `test_phase47_risk_matrix` (names read only). Console: **Risk Register** in the sidebar (`#/risks`, entries *All risks*, *Open only*, *Nobody accountable*, *Review overdue*; `frontend/console/app.js:2180-2184`, page at `:9667`).

## Rules

- Code format `RISK-%06d`, allocated from the shared per-tenant `ticket_counters` (`services/risk_register.py:57-87`).
- Status and treatment vocabularies: `models/risk_register.py:76-82`.
- Score = likelihood x impact on a 5x5 matrix, derived by the platform (a caller cannot set `score`); bands critical >= 15, high >= 10, medium >= 5, else low (`risk_band`, `models/risk_register.py:113-123`). The same applies to the residual score.
- Closing a risk requires `closure_note`.
- At most one Accountable, and it must be a person, not a team; a risk may be stored with nobody accountable (the *Nobody accountable* filter lists those). A person seated under a team must be a member of it. RACI is replaced as a whole matrix (`set_raci`, `services/risk_register.py:320`).
- Soft delete.
- Module switch: `organizations.settings["risk_register"]` (default on), toggled with `GET/PUT /risk-register` (`settings:read` / `settings:admin`, `api/v1/admin.py:400,415`; console `#/admin?tab=riskregister`). When off, writes return 409 and reads stay open (`api/v1/risk_register.py:146-152`). Since 0.47.0 the installation-wide built-in module `risk_register` (Settings → Platform → Modules) sits above this switch: while the module is off every `/risks` route answers 404 `module_disabled` (see [modules.md](modules.md)).
- Team-scoped principals can read only risks on which they hold a seat (others answer 404) and every write is refused with 403 (`refuse_if_restricted`, `api/v1/risk_register.py:140`).

## Endpoints

| Feature | Endpoint | Permission | Source | Status |
|---|---|---|---|---|
| Metadata (vocabularies, matrix) | `GET /risks/meta` | `riskregister:read` | `risk_register.py:186` | Verified |
| Summary | `GET /risks/summary` | `riskregister:read` | `:214` | Verified |
| List | `GET /risks` | `riskregister:read` | `:227` | Implemented |
| Detail | `GET /risks/{risk_id}` | `riskregister:read` | `:299` | Implemented |
| Create | `POST /risks` | `riskregister:write` | `:312` | Implemented |
| Update | `PATCH /risks/{risk_id}` | `riskregister:write` | `:338` | Implemented |
| Replace RACI | `PUT /risks/{risk_id}/raci` | `riskregister:write` | `:361` | Implemented |
| Add link | `POST /risks/{risk_id}/links` | `riskregister:write` | `:392` | Implemented |
| Remove link | `DELETE /risks/{risk_id}/links/{link_id}` | `riskregister:write` | `:420` | Implemented |
| Delete | `DELETE /risks/{risk_id}` | `riskregister:delete` | `:445` | Implemented |

Links connect a risk to assets, findings, vulnerabilities or controls (`RISK_LINK_TYPES`, `models/risk_register.py:96`); linking the same object twice is idempotent. A control must belong to a built-in framework or to one of this organization's own. Data: `risk_register`, `risk_register_raci`, `risk_register_links`, `risk_register_events`. No retention rule covers these tables; `veyrs prune` does not touch them.

## Errors and exceptional conditions

404 `module_disabled` while the built-in module is off; 409 register switched off for the tenant (writes); 403 write by a team-scoped principal; 404 unknown or invisible risk; 422 missing `closure_note`, more than one Accountable, a team as Accountable, a party not found or not a member of the named team, an unknown field.

`GET /risks` loads every row and filters and paginates in memory (`api/v1/risk_register.py:228-298`). A risk has no acceptance-expiry field; only `review_due_at` (`models/risk_register.py:174`) feeds the `review_overdue` filter.
