---
title: Risk engine
purpose: Document how VEYRS computes a finding's risk score, the profiles that tune it, and the endpoints that rescore and simulate.
scope: The pure scoring engine and its API; the risk register (a separate feature) is in risk-register.md.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/engines/risk.py, backend/veyrs/services/risk.py, backend/veyrs/services/tenant_defaults.py, backend/veyrs/services/retention.py, backend/veyrs/api/v1/findings.py, backend/veyrs/api/v1/vuln_schemas.py, backend/veyrs/cli.py]
related: [functional/vulnerability-management.md, functional/risk-register.md, functional/cvss.md, api/reference/vulnerability-management.md]
---

# Risk engine

`backend/veyrs/engines/risk.py` is a pure function module: given a `RiskInput` it returns a 0-100 score, a band and four component scores. `services/risk.py` loads inputs from the database and persists results. Unit coverage: `tests/test_phase3_risk.py` (24 tests, read by name only).

## Formula

Overall = (technical x w_t + exploitability x w_x + business x w_b + exposure x w_e) / sum(w). Default weights (`DEFAULT_WEIGHTS`, `engines/risk.py:60`, used by the `balanced` profile at `:171`) are 0.30 / 0.30 / 0.25 / 0.15.

| Component | Rule as implemented |
|---|---|
| Technical | CVSS x 10; 40 when CVSS is missing. |
| Exploitability | sqrt(EPSS) x 60, +30 if KEV, +15 for active exploitation (else +10 for a known exploit or maturity A, +5 for maturity P); clamped 0-100. |
| Business | criticality x 55 + data class x 25 + environment x 10, plus bonuses (business-service criticality above asset criticality; revenue-per-hour bands 10/7/4/2). |
| Exposure | exposure weight x 60 + attack vector (N 25, A 15, L 8, P 2) + 15 for unauthenticated with no interaction, minus compensating-control credit (cap 0.5). |

Adjustments: floors of 75 (KEV), 90 (KEV on an internet-facing asset) and 80 (active exploitation); an age penalty of 3 per 30 days (doubled when the SLA is breached), capped at 15; CVSS 0.0 with no exploit signal scores 0.

## Explainable factors and slots (0.47.0)

Every score carries an explanation listing each factor under a stable key (`FACTOR_LABELS`, `engines/risk.py:91-113`). A profile may scale any factor through `options["factor_weights"]` (multiplier 0-5, default 1.0; with none set the scores are unchanged). Factors that describe the same fact share a slot and only the strongest one in a slot scores (`SLOTS`, `:116-120`: `known_exploitation` = CISA KEV / exploited in the wild; `exploit` = active exploitation down to proof of concept); the others stay in the breakdown with `counted: false`. Module providers (attack path, Sentinel incident, TIP, EASM exposure) register through `services/priority_factors` and are asked only while the `intel_plus` module is on (`explainable_scoring_enabled`, `services/risk.py:73-96`); with it off no provider is asked and no `breakdown` is written. See [intel-plus.md](intel-plus.md).

Bands: >= 90 critical, >= 70 high, >= 40 medium, >= 10 low, otherwise informational.

```mermaid
flowchart LR
    A[CVSS] --> T[technical]
    B[EPSS KEV exploit] --> X[exploitability]
    C[asset and service context] --> Bz[business]
    D[exposure and controls] --> E[exposure]
    T --> W[weighted mean]
    X --> W
    Bz --> W
    E --> W
    W --> F[floors and age penalty]
    F --> S[score and band]
```

**Legend:** rectangles are computed values; arrows are data flow; the weights come from the active risk profile.

## Profiles

Built-in profiles (`BUILTIN_PROFILES`, `engines/risk.py:170-213`): `balanced` (the default), `technical-security`, `executive-risk`, `internet-exposure`, `compliance`. `seed_profiles` (`services/risk.py:29`) adds the missing ones and flags `balanced` default only when the tenant has no default. A new tenant gets them from `veyrs bootstrap`, which seeds the built-in SLA policies, ladder and risk profiles for a tenant that has none of the built-in SLA policies (`cli.py:441-452`, `services/tenant_defaults.py:32-38`); an existing tenant is topped up with `veyrs seed-defaults --org <slug> --apply`. Scoring uses the explicit profile, else the tenant's default profile, else the engine defaults (`balanced` weights, `risk_profile_id` null; `resolve_profile`, `services/risk.py:57-70`). The `balanced` profile's description says "even weighting" although its weights are unequal. Console: Settings → SLA & Policies → *Risk profiles* (`#/policies?tab=risk`).

## Features and endpoints

| Feature | Endpoint | Permission | Source | Status |
|---|---|---|---|---|
| List profiles | `GET /risk/profiles` | `riskprofile:read` | `api/v1/findings.py:714` | Verified |
| Create profile | `POST /risk/profiles` | `riskprofile:write` | `api/v1/findings.py:726` | Implemented |
| Rescore one finding | `POST /findings/{finding_id}/rescore` | `risk:write` | `api/v1/findings.py:693` | Implemented |
| Rescore everything | `POST /risk/rescore` | `risk:admin` | `api/v1/findings.py:799` | Implemented |
| What-if simulation (no persistence) | `POST /risk/simulate` | `risk:read` | `api/v1/findings.py:757` | Implemented |

Rescore routes take an optional `profile_id`. Creating a profile with `is_default` clears the previous default. Errors: 404 finding not found; 409 profile slug already exists; 422 invalid body (non-numeric weights, out-of-range simulator inputs).

> [!NOTE]
> `POST /risk/simulate`: `age_days` feeds `vulnerability_age_days`; `exposure_days` is accepted for older clients and ignored, because the engine has no such input (`api/v1/vuln_schemas.py:517-519`). Route test: `tests/test_fix_api.py::test_risk_simulate_works`.

Data: `findings` (score columns), `risk_profiles`, `risk_score_history`, `vulnerabilities`, `epss_scores`, `kev_entries`, `assets`. `veyrs prune` deletes `risk_score_history` rows of findings that are no longer open once they are older than `retention_events_days` (default 730; `services/retention.py:90-91`).
