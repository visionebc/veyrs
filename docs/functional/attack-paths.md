---
title: Attack paths
purpose: Describe the attack-graph engine - what the graph is built from, edge semantics and confidence, the analyses, the participation contract and the attack_path priority factor.
scope: The optional module `attack_paths` (feature package backend/veyrs/features/attack_paths, API tag "Attack paths" under /attack-paths, one job).
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/features/attack_paths/__init__.py, backend/veyrs/features/attack_paths/models.py, backend/veyrs/features/attack_paths/graph.py, backend/veyrs/features/attack_paths/builder.py, backend/veyrs/features/attack_paths/service.py, backend/veyrs/features/attack_paths/api.py, backend/veyrs/features/attack_paths/hooks.py, frontend/console/modules/attack_paths.js, tests/test_mod_attack_paths_graph.py, tests/test_mod_attack_paths_api.py]
related: [functional/easm.md, functional/business-services.md, functional/identity-exposure.md]
---

# Attack paths

The `attack_paths` module (domain "Exposure Management", **off by default**,
`features/attack_paths/__init__.py:15-35`)
builds one attack graph per tenant and finds the most likely ways from the
internet (and optionally from an assumed-breach zone) to the crown jewels.
**Every path is a potential path assembled from configuration and scan data,
never an observed compromise**: the API labels each one `assessment:
"potential"` with that statement, and the console says so above the graph.

## What the graph is built from

| Source | Becomes |
|---|---|
| Assets (active, not deleted) | `asset:<id>` nodes with type, criticality, classification, exposure, compensating controls |
| Zones (`ap_zones`, CIDRs; an asset belongs to the zone with the most specific network containing one of its addresses) | `zone:<id>` nodes; unzoned assets fall in `zone:implicit` (flat network) unless `flat_network` is off; a zone of kind `internet` is the `internet` node |
| Allowed flows (`ap_zone_flows`, ports) | display edges zone→zone, and the derived `exploits` edges below |
| Exposure: `asset.exposure = internet` (observed), EASM-verified reachability (confirmed, `easm.service.exposed_assets`) | `internet → asset` reachability, and entry `exploits` edges |
| Open findings + exploitability: intel contract `exploit_status` when `intel_plus` is on, else the CVE catalogue (`kev`, `exploit_known`, EPSS) and the finding's own `kev`/EPSS | the probability of `exploits` edges |
| Relationships (`ap_relationships`, attack direction: control of `src` gives `kind` access to `dst`): `admin_to`, `credential_access`, `trusts`, `hosts`, `depends_on`, `reachable` | edges; `depends_on` is drawn, not traversed; `reachable` between assets derives `exploits` |
| Identities: contract `identity.privileged_principals` when `identity` is on (`name`, `admin_on`/`admin_of`, `sessions_on`/`logged_on`), asset attributes `local_admins`, `logged_on_users` | `identity:<name>` nodes, `admin_to` and `credential_access` edges |
| Crown jewels: rules (criticality in list, tag, data classification, designated asset ids, components of critical business services via `bizservices.services_for_assets`) | `crown_jewel` nodes with impact 0.6×criticality + 0.4×classification weight (1.0 when designated) |

## Traversal semantics

An attacker holds positions: the internet, a zone (only by controlling a host
in it), a controlled asset, a held identity. Only compromise edges
(`exploits`, `admin_to`, `trusts`, `hosts`, `credential_access`) enter an
asset or identity, so every asset on a path is one the attacker would have to
compromise. A controlled asset gives a position in its zone (`reachable`).
**A flow does not move the attacker into the destination zone**: "the
internet may reach the DMZ on 443" lets the internet exploit DMZ hosts on 443;
reaching the internal zone needs a DMZ foothold first. Flows are port-aware:
a finding on a known port counts through a flow only when the port is
allowed (unknown port: allowed). From the internet only outside-exploitable
findings count (KEV, public exploit, active exploitation, EPSS ≥
`epss_threshold`, default 0.1; `features/attack_paths/builder.py:282`).

Edge probability (a ranking heuristic, not a measurement): active
exploitation 0.95, KEV 0.9, public exploit 0.7, EPSS as given, else critical
0.3, high 0.2, medium 0.1, low 0.03; each compensating control on the asset
multiplies by 0.6 (at most three); `admin_to` 0.95, `hosts` 0.9, `trusts` 0.7,
`credential_access` 0.6 (`SEVERITY_P`, `REL_P`, `features/attack_paths/builder.py:50-51`). Confidence: `confirmed` (measured: EASM saw the
service answer), `observed` (recorded by a data source: declared exposure,
CIDR membership, relationship, known exploitation), `inferred` (derived by a
rule: flows, the flat network, exploitability without known exploitation),
`unknown`. Weight = -ln(p × factor), factor 1 / 0.9 / 0.7 / 0.5 (`CONFIDENCE_FACTOR`, `features/attack_paths/graph.py:23`); path
likelihood = product; **path confidence = the weakest edge**.

## Analyses (`service.recompute`)

- **Paths**: Yen's k-shortest loopless paths (default k = 3, `max_hops` 8)
  from each seed to each crown jewel, scored `100 × likelihood × impact`,
  capped at `max_paths` (500); kinds `direct`, `lateral` (two or more assets),
  `privilege_escalation` (an identity or admin/credential edge).
- **Entry points**: assets with an `exploits` edge from the internet.
- **Single points of compromise**: nodes on ≥ 25 % of all paths, and nodes on
  every path to a given crown jewel; Brandes betweenness of the traversable
  graph as context (graphs ≤ 3000 nodes).
- **Weak segmentation**: allowed flows ranked by the number of paths using
  them, plus the flat network when it carries paths.
- **Excessive permissions**: identities admin of ≥ `admin_threshold` assets,
  or admin of a crown jewel with a credential exposed on a non-jewel asset.
- Snapshots keep nodes, edges (with evidence and `on_paths`), stats and
  analyses; the last `keep_snapshots` (5) are kept. Defaults and bounds of
  the settings: `features/attack_paths/service.py:33-41`, `:88-93` (k 1-10,
  max_hops 2-16, max_paths 10-5000, admin_threshold 2-10000, default 20).

## Contracts

- `veyrs.features.attack_paths.service.participation(session, org_id,
  asset_ids) -> {asset_id: {"paths", "to_crown_jewel", "max_score"}}` from the
  latest snapshot (assets on no path are omitted).
- Priority factor `attack_path`: a finding whose exploit is a step of a path:
  `min(25, 8 + score/5)` points with the path's confidence; a finding on an
  asset that lies on a path: `min(12, 3 + score/10)`, `inferred`
  (`features/attack_paths/service.py:412-422`).

## API (`/attack-paths`, tag "Attack paths")

| Route | Permission |
|---|---|
| `GET /graph?min_confidence=&only_paths=`, `GET /analyses`, `GET /paths?min_confidence=&kind=&asset_id=&target=`, `GET /paths/{id}`, `GET /assets/{asset_id}`, `GET /zones`, `GET /relationships`, `GET /settings` | `attackpath:read` |
| `POST /recompute`, `POST /relationships` | `attackpath:write` |
| `POST /zones`, `PATCH /zones/{id}`, `POST /flows`, `PUT /settings` | `attackpath:admin` |
| `DELETE /zones/{id}`, `DELETE /flows/{id}`, `DELETE /relationships/{id}` | `attackpath:delete` |

Job `attack_paths.recompute` (hourly). Tables: `ap_zones`, `ap_zone_flows`,
`ap_relationships`, `ap_settings`, `ap_snapshots`, `ap_paths`.

## Console

`attack_paths.js`: the graph as SVG with a layered left-to-right layout
computed in the browser (breadth-first layers from the internet, crown jewels
last, four barycentre passes to reduce crossings), wheel zoom, drag pan,
keyboard-focusable nodes and edges, an evidence panel, a confidence filter and
"only what lies on a path"; the ranked path list highlights a path in the
graph; analysis tables; Settings → Attack path rules (zones, flows,
relationships, crown-jewel rules, assume-breach zones). Menu: *Exposure management →
Attack paths* and *Settings → Exposure management → Attack path rules*
(`registerModule`, `frontend/console/modules/attack_paths.js:519-527`); both pages carry
the 0.91.0 ⓘ *About this section* help (`PAGE_HELP` keys `attack_paths`,
`attack_paths-config`). The console never calls `GET /paths/{id}` or
`GET /assets/{asset_id}` (it reads the whole path list and the graph): those are
API only.
