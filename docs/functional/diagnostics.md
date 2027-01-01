---
title: Diagnostics (what runs, what should, what to do)
purpose: Explain how VEYRS judges its own health — which units each app node runs against what its role should run, plus the database, jobs, feeds, notification queue, agents and AI provider — and how to read and act on the result.
scope: The collector on every app node, the node role setting, the unit rules, the checks and their thresholds, the platform-admin API, the CLI and the console page. Fleet-wide monitoring (Prometheus, Grafana) is outside VEYRS and not described here.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/services/diagnostics.py, backend/veyrs/services/jobs.py, backend/veyrs/services/intel_refresh.py, backend/veyrs/api/v1/diagnostics.py, backend/veyrs/models/diagnostics.py, backend/veyrs/config.py, backend/veyrs/cli.py, infrastructure/systemd/veyrs-diagnose.service, infrastructure/systemd/veyrs-diagnose.timer, install.sh, frontend/console/app.js, tests/test_diagnostics.py]
related: [functional/modules.md, functional/administration-platform.md, HIGH_AVAILABILITY.md]
---

# Diagnostics

Console: **Settings → Platform → Diagnostics** (`#/admin?tab=diagnostics`).
API: `GET /api/v1/system/diagnostics` and `DELETE /api/v1/system/diagnostics/nodes/{node_name}`
(forget a node), both behind `platform_admin` (`api/v1/diagnostics.py:30-53`).
CLI: `veyrs diagnose` (prints every check; exit 1 if one fails). Platform
administrators only. The page title carries the 0.91.0 ⓘ *About this section*
help (`PAGE_HELP['admin:diagnostics']`, `frontend/console/app.js:1410`).

A unit that systemd shows as `active` is not proof that it works: a timer can
fire every hour while the job it starts fails every time, and a failover node
can quietly run a second scan agent. Diagnostics compares **what each node
runs** with **what that node should run**, reads the state the database
shows, and gives every difference a severity, what was seen and the command
that fixes it.

**It is deterministic.** Every finding is a measurement compared with a rule
in `services/diagnostics.py` (`evaluate`, `services/diagnostics.py:977`); every
recommendation is a sentence written there. No AI model is asked anything, so the page works when the model host is
the thing that is down, and it never invents a cause. **It changes nothing**:
the actions are commands for an operator.

## How it works

```mermaid
flowchart LR
  subgraph a1[App node, primary]
    t1[veyrs-diagnose.timer<br/>every minute, user veyrs] --> c1[veyrs diagnose collect]
  end
  subgraph a2[App node, secondary]
    t2[veyrs-diagnose.timer] --> c2[veyrs diagnose collect]
  end
  c1 -->|one row| db[(diagnostic_nodes)]
  c2 -->|one row| db
  db --> j[services.diagnostics.evaluate]
  live[(jobs, tick, feeds,<br/>notifications, agents,<br/>replication slots, AI)] --> j
  j --> api[GET /system/diagnostics] --> ui[Settings > Platform > Diagnostics]
```

* **The collector** runs on every app node as the service account (reading
  unit state over D-Bus needs no privilege; the unit is sandboxed like the
  API). It records the state of every unit in the rules below and every
  installed `veyrs-*` unit, disk, memory and load, the clock against the
  database, Redis, and whether the console nginx serves equals the checkout.
* **The judge** runs when the page is opened. It never looks at a node
  itself: the API is sandboxed and sees only the node it runs on, and a
  failover pair must be judged as a pair.

A node whose report is older than **5 minutes** is *not reporting* (fail);
older than **7 days**, a note suggesting it was retired (`STALE_SECONDS`,
`RETIRED_SECONDS`, `services/diagnostics.py:58-60`). **Forget node**
removes a retired node's row (audited `diagnostics.forget_node`); a live node
writes it again within a minute.

## The node role

`VEYRS_NODE_ROLE` in each node's `.env`: `primary` (default) or `secondary`.

Rules: `UNIT_RULES` (`services/diagnostics.py:90-122`); a unit an enabled module
declares gets run/stopped, and a module timer may not stay silent more than 10
minutes (`rules_for`, `:119-132`).

| Unit | primary | secondary | Why |
|---|---|---|---|
| `veyrs-api.service` | run | run | the API |
| `nginx.service` | run | run | serves everything (optional: not judged if absent) |
| `veyrs-diagnose.timer` | run | run | this collector |
| `veyrs-tls-sync.timer` | run | run | web certificate installer (optional) |
| `veyrs-modules-sync.timer` | run | stopped | starts/stops module workers |
| `veyrs-jobs.timer` | run | stopped | module jobs |
| `veyrs-intel-sync.timer` | run | stopped | the tick: feeds, SLA, dispatch, maintenance (since 0.59.0 the timer fires every minute to run queued console feed refreshes; the hourly work runs when the last tick started 55+ minutes ago; judged stale after 3 h) |
| `veyrs-digest.timer` | run (warn if not) | stopped | daily digest |
| `veyrs-retention.timer` | run (optional; warn if not) | any | daily deletion of audit records past their retention period |
| `veyrs-agent.service` (module `agents`; stopped everywhere while it is off) | run (optional) | **stopped — fail if running** | two agents claim the same jobs |
| `veyrs-updater.path` | any (optional) | any (optional) | hand-off of update requests to the root updater |
| `veyrs-docker-updater.path` | any (optional) | any (optional) | Docker installs: hand-off of console updates to the root updater on the Docker host |
| units declared by enabled modules | run | stopped | module workers |
| units of modules that are off | stopped | stopped | |

A secondary is a failover node: it answers the console and the API, and keeps
the singletons installed but disabled until it is promoted. Promotion stays
manual (no fencing); when no primary reports, the page spells out the steps.

## Checks

| Area | Fails when | Warns when |
|---|---|---|
| nodes | a node stops reporting; no primary reports; two primaries; nodes on different commits | |
| services | a required unit is missing, stopped or failed; a timer has not fired for its maximum gap; a timer fires but its service ends in error; the agent runs on a secondary | a unit runs where it should not; masked; ≥ 3 restarts |
| host | disk ≥ 95 %; clock > 30 s off the database; Redis unreachable | disk ≥ 90 %; < 10 % memory free; load > 2 × CPUs; clock > 5 s off; the served console differs from the checkout; the node cannot read its own commit; the collector could not read everything |
| database | connected to a standby; a replication slot with no standby attached | a standby > 1 GB behind; > 80 % of connections in use |
| jobs | a module job failing, or not succeeded for 3 intervals (`STALE_FACTOR`, `services/jobs.py:45`) | a job of an enabled module never ran |
| intelligence | the hourly tick stale or failing; a feed older than twice its limit (NVD/EPSS 48 h, KEV/CWE 72 h) | a feed older than its limit, or never loaded |
| notifications | a channel with messages pending for > 3 h | failures in the last 24 h (held e-mail with `VEYRS_NOTIFY_EMAIL_ENABLED=false` is a note) |
| agents (module on) | | an agent silent > 10 min; leases expired > 30 min ago |
| AI (module on) | the default local provider's host does not accept a connection (answers then come from the deterministic writer) | the provider recorded an error |

Backups are not judged: the dumps run on the database host, which VEYRS does
not see.

## Adding a unit

`tests/test_diagnostics.py::test_every_unit_veyrs_ships_is_known_to_diagnostics`
fails if `infrastructure/systemd/` ships a unit the rules do not know (a
service is covered by the timer or path that starts it). Add a `UnitRule`, or
declare the unit in the module's `ModuleSpec.units`.
