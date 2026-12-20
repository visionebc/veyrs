---
title: Business services
purpose: Describe business service intelligence - composition, KPIs, health, availability, the security-impact versus infrastructure-failure correlation, exposure and the services_for_assets contract.
scope: The optional module `bizservices` (feature package backend/veyrs/features/bizservices, API tag "Business services" under /business-services, two jobs). The business service register itself (`business_services`) is core.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/features/bizservices/__init__.py, backend/veyrs/features/bizservices/models.py, backend/veyrs/features/bizservices/service.py, backend/veyrs/features/bizservices/api.py, backend/veyrs/features/bizservices/jobs.py, backend/veyrs/models/assets.py, frontend/console/modules/bizservices.js, tests/test_mod_bizservices_api.py]
related: [functional/assets-inventory.md, functional/attack-paths.md, functional/security-events.md]
---

# Business services

The `bizservices` module (domain "Service Intelligence", **off by default**,
`features/bizservices/__init__.py:14-35`) turns the core `business_services`
register (name, criticality, owner, team, revenue per hour, SLA tier) into
service intelligence. The core `assets` router can only create and list
business services; this module adds changing (`PATCH /business-services/{id}`,
duplicate name 409) and removing them (`DELETE`, audited
`bizservices.service.delete`; `features/bizservices/api.py:249-288`). A removed
service leaves its assets in place with `business_service_id` cleared (foreign
key `ON DELETE SET NULL`, `models/assets.py:137-139`). Switched off, the API
answers 404, no KPI query leaves VEYRS and no health is recorded; the register
and `assets.business_service_id` are untouched.

## Composition

- **Profile** (`bizservice_profiles`): data sensitivity (asset ladder),
  owner label, availability target, tags.
- **Components** (`bizservice_components`): assets with a role, `critical`
  (down without it) or `supporting`. Assets whose own
  `business_service_id` points at the service count as supporting components.
- **Dependencies** (`bizservice_dependencies`): `hard` (down when the
  dependency is down) or `soft`; cycles are refused.

## KPIs and health

A KPI (`bizservice_kpis`) is a query, thresholds (`warning`, `critical`),
`direction` (`above` = a high value is bad, `below` = a low value is bad), a
weight, a category (`infrastructure`, `availability`, `security`) and an
interval:

- `prometheus`: an instant query on the Prometheus / VictoriaMetrics HTTP API
  (`/api/v1/query`; vector → first sample, scalar → value), through
  `net_guard.check_url` and the trust store, no redirects, optional bearer
  token stored with `security.secrets` and never returned (settings show
  `metrics_token_set` only).
- `vql`: a security-events query over the last `window_minutes`; the first
  number of the first row is the value (e.g. `"sql injection" | stats count()
  as n` for a WAF attack rate). Needs the `events` module.

A failing source records an `unknown` sample with the error. The **health
score** is the weighted mean of non-security KPI states (ok 100, warning 50,
critical 0; unknown excluded); state `critical` below `critical_below` (50),
`warning` below `warning_below` (80) (`STATE_SCORE` and defaults,
`features/bizservices/service.py:43-51`). A critical hard dependency makes an
otherwise healthy service critical; any degraded dependency makes it
warning. Services are evaluated dependencies first. **Availability** per
24 h / 7 d / 30 d = share of health samples marked available (availability
KPIs not critical, or the service not critical).

## Correlation: security impact or infrastructure failure

| Anomaly (non-security KPI warning/critical) | Attack signals | Verdict |
|---|---|---|
| yes | yes | `security_impact` |
| yes | no | `infrastructure_failure` |
| no | yes | `under_attack` (pressure, no impact yet) |
| no (dependency degraded) | no | `dependency_impact` |
| no | no | `healthy` (`unknown` when no KPI produced a value) |

Attack signals: a `security` KPI over threshold; RBA entity risk above its
threshold on a component (host, IP or asset; `events` module); an open
Sentinel incident on a component (contract `sentinel.incidents_for_assets`).
Every health row stores the verdict, a one-sentence reasoning and the
evidence list (each KPI out of range with value and thresholds, each risk
entity, each incident, each degraded dependency).

## Exposure, incidents, impact

The service page adds open findings on components by severity and KEV count,
internet-exposed components (EASM), potential attack paths through components
(`attack_paths.participation`), incidents and entity risk, and business
impact (criticality weight, data sensitivity, revenue at risk per hour while
degraded or down).

## Contract

`veyrs.features.bizservices.service.services_for_assets(session, org_id,
asset_ids) -> {asset_id: [{"id", "name", "criticality"}]}` (components and
`asset.business_service_id`). Attack paths uses it to make components of
critical services crown jewels.

## API (`/business-services`, tag "Business services")

| Route | Permission |
|---|---|
| `GET ""`, `GET /map`, `GET /for-assets?asset_id=`, `GET /settings`, `GET /{id}`, `GET /{id}/health?days=`, `GET /kpis/{id}/samples?hours=` | `bizservice:read` |
| `POST ""`, `PATCH /{id}`, `POST/DELETE /{id}/components...`, `POST/DELETE /{id}/dependencies...`, `POST /{id}/kpis`, `PATCH /kpis/{id}`, `POST /kpis/{id}/test`, `POST /{id}/evaluate` | `bizservice:write` |
| `DELETE /{id}`, `DELETE /kpis/{id}` | `bizservice:delete` |
| `PUT /settings` | `bizservice:admin` |

Jobs: `bizservices.evaluate` (300 s, KPIs due by their interval),
`bizservices.retention` (daily, `retention_days` 90, bounded 7-3650). Tables:
`bizservice_profiles`, `bizservice_components`, `bizservice_dependencies`,
`bizservice_kpis`, `bizservice_kpi_samples`, `bizservice_health`,
`bizservice_settings`.

## Console

`bizservices.js`: service map (SVG, layered by dependency depth, coloured by
health), service list, service page (health, score, availability, verdict
with evidence, score history chart, KPIs with test/edit, components,
dependencies, exposure, incidents) and Settings → Business service metrics.
Menu: *Exposure management → Business services* and *Settings → Exposure
management → Business service metrics* (`registerModule`,
`frontend/console/modules/bizservices.js:381-387`); both pages carry the 0.91.0
ⓘ *About this section* help (`PAGE_HELP` keys `bizservices`, `bizservices-config`).
The console never calls `GET /for-assets` or `GET /kpis/{id}/samples`: those are
API only (the contract below serves other modules in-process).
