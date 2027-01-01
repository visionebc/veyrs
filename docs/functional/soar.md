---
title: SOAR (security orchestration)
purpose: Describe the optional SOAR module - versioned playbooks, triggers, the expression language, step types and their enforced classes, the durable executor, approvals, compensation, the kill switch, signed webhooks, the visual editor and the public trigger() contract.
scope: The optional module `soar` (feature package backend/veyrs/features/soar, API tag "Security orchestration" under /soar, the unit veyrs-soar-worker.service and two jobs).
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/features/soar/__init__.py, backend/veyrs/features/soar/models.py, backend/veyrs/features/soar/expr.py, backend/veyrs/features/soar/cron.py, backend/veyrs/features/soar/steps.py, backend/veyrs/features/soar/dag.py, backend/veyrs/features/soar/engine.py, backend/veyrs/features/soar/service.py, backend/veyrs/features/soar/api.py, backend/veyrs/features/soar/hooks.py, backend/veyrs/features/soar/jobs.py, backend/veyrs/features/soar/worker.py, backend/veyrs/features/soar/starters.py, frontend/console/modules/soar.js, backend/veyrs/features/soar/schema.py, backend/veyrs/security/scope.py, backend/veyrs/services/itsm_inbound.py, tests/test_mod_soar_expr.py, tests/test_mod_soar_dag.py, tests/test_mod_soar_engine.py, tests/test_mod_soar_api.py]
related: [functional/change-management.md, functional/remediation-intelligence.md, functional/security-events.md, functional/ticketing-itsm.md]
---

# SOAR (security orchestration)

The `soar` module (name "Security orchestration (SOAR)", domain "Security
Operations", **off by default**) runs playbooks: versioned automations that
react to alerts, cases, Sentinel incidents, KEV findings, schedules, signed
webhooks or a person. Each playbook is a JSON graph of steps; every step type
declares what it may do, and only a Sentinel proposal can lead to an
infrastructure change, and only through Sentinel's contract, whose own 13
controls decide (`features/soar/steps.py:53-56`).

## Playbooks and versions

- A playbook has a **draft** (edited freely, validated on every save) and
  **published versions** (immutable: the API never edits one and a database
  trigger refuses `UPDATE`; each carries a sha256 digest). Publishing an
  unchanged draft returns the current version.
- `GET /playbooks/{id}/diff?from=1&to=draft` lists added, removed, changed (by
  field) and moved steps, and which playbook-level blocks changed.
  `POST /playbooks/{id}/revert` copies a version back into the draft.
- A playbook is **switched off** until somebody switches it on (only possible
  with a published version). A manual run works on a switched-off playbook.

## Definition

```json
{"schema": 1, "start": "facts",
 "triggers": [{"event": "alert.created", "when": "trigger.payload.severity == 'high'"},
              {"event": "schedule", "cron": "*/15 * * * *", "timezone": "Europe/Zurich"},
              {"event": "webhook", "webhook": "mail-gw"}],
 "inputs": [{"name": "source_ip", "type": "string", "from": "trigger.payload.source_ip", "required": true}],
 "outputs": {"proposal": "{{ steps.propose.proposal_id }}"},
 "settings": {"compensate_on_failure": true, "max_concurrent": 5, "timeout_minutes": 1440},
 "steps": [{"id": "facts", "type": "enrich", "params": {"kind": "network", "values": "{{ inputs.source_ip }}"},
            "next": "gate", "retry": {"max_attempts": 3, "backoff_seconds": 30, "factor": 2},
            "on_error": "stop", "position": {"x": 40, "y": 60}}]}
```

Events: `alert.created`, `case.created`, `case.updated`, `sentinel.incident`,
`sentinel.action_ineffective`, `finding.kev`, `schedule`, `manual`, `webhook`.
The graph must be acyclic; repetition is a `loop` step. Validation also checks
edges, step parameters, expressions, cron, inputs and outputs, and reports
unreachable steps as warnings.

## Expression language

Conditions and `{{ ... }}` templates in parameters. Literals, lists, paths
(`trigger.payload.entities[0].value`, `steps.tip.results[inputs.ip]`),
`== != < <= > >= and or not in`, `not in`, `contains startswith endswith + - * / %`,
and the functions `len count str int float bool lower upper trim exists default
coalesce list join split keys first last unique pluck where min max sum round
any all replace is_ip in_cidr is_private_ip domain_of now hours_since
add_minutes`. A template that is exactly one `{{ expr }}` keeps its type.
There is no attribute access, no method call, no user function and no code:
missing keys are `null`; budgets bound source size, tokens, depth, steps and
every string/list built. `POST /soar/expression/test` evaluates one against
sample data.

## Step types and classes

| Class | Types |
|---|---|
| read-only | `enrich` (TIP indicators, assets, findings, CVEs, offline network facts), `vql_query`, `call_integration` (GET-type ITSM operations: `itsm.fetch_ticket`, `itsm.verify_connector`, tenant allow-list) |
| analytical | `condition`, `branch`, `loop`, `wait`, `schedule` (a time, or the next change window via `changes.window_for`), `set_variable`, `approval` |
| recommendation | `recommend` |
| authorized-automated | `create_ticket` (remediation dispatcher for a finding, or a ticket pushed to an ITSM connector), `update_ticket`, `create_case`, `update_case`, `add_case_task`, `link_case`, `notify`, `set_field` (ticket priority/labels, asset tags, finding team), `collect_evidence` |
| requires-approval | `propose_sentinel_action` (`block_ip`, `block_country`, `raise_protection`, `tune_signature`) |

- A step may declare a **stricter** class, never a weaker one.
- `propose_sentinel_action` must be reachable only through the `approved` edge
  of an `approval` step (checked on every path at publish, and again at run
  time against the approvals granted in the run). It calls
  `sentinel.service.propose_action(... source_kind="playbook_run",
  source_id="<run>:<step>")`; Sentinel's controls decide.
- Refused at publish (and at run): unknown types, http/shell/script/code
  types, a step whose effect would be a direct infrastructure change, non-GET
  integration operations, `set_field` targets off the allow-list.
- Tenant setting `approval_for_automated` extends the approval gate to every
  authorized-automated step.
- Cross-module steps tolerate the owner being off: TIP lookups and case steps
  report `skipped`; a Sentinel proposal with Sentinel off fails the step.

## Execution

- `trigger()` queues runs (no step executes in the caller). Idempotency key:
  `idempotency_key` in the payload, else the event's id (`alert_id`, `case_id`,
  `incident_id`, `finding_id`...) for creation events, else a payload hash.
  Missing required inputs create a visible failed run.
- `veyrs-soar-worker.service` (every 15 s) and the `soar.executor` job (60 s,
  safety net) claim due runs per tenant with `FOR UPDATE SKIP LOCKED`, within
  the tenant's `max_concurrent_runs` and each playbook's `max_concurrent`.
- Each step runs in a SAVEPOINT and is committed; a step that already succeeded
  in the run is not executed again. `wait`/`schedule` park the run until
  `resume_at`; transient failures (`TransientError`, e.g. a connector timeout)
  retry after `backoff_seconds * factor^(attempt-1)`; other failures follow
  `on_error`. A run times out after `timeout_minutes`.
- **Approvals**: a pending approval names the approver role, a timeout and an
  optional escalation role. The holders of the role are notified; past the
  deadline the approval escalates once (`soar.housekeeping`), then times out to
  the `timeout` edge (or `rejected`). The person who started the run cannot
  approve it, nor can an API key, nor whoever edited or published the playbook
  version it runs while another active user holds the role (alone, they may;
  they can always reject). Deciding needs the role plus `soar:read` or
  `sentinel:write`.
- **Compensation**: `set_field`, tags/labels added and tickets created are
  recorded; `compensate_on_failure` reverts them (newest first, only if the
  value is still the one the run set) when the run fails;
  `POST /runs/{id}/compensate` does it on demand.
- **Kill switch** (`POST /soar/kill-switch`): active runs become `killed` at the
  next step boundary, pending approvals `cancelled`, `trigger()` starts nothing.
- Hourly budget `max_runs_per_hour`; skipped starts are counted.
- Retention: finished runs older than `retention_days` (default 180, minimum
  7) and webhook delivery digests older than a day are deleted by
  `soar.housekeeping` (`features/soar/jobs.py:41-56`). The core `veyrs prune`
  rules do not cover SOAR tables; playbooks and versions are never pruned.

## Starter playbooks

`POST /soar/starters` adds, published and switched off:

- **Phishing triage** - collect the IOCs, TIP lookup (retried), offline facts,
  open a case with evidence when something is known-bad or the alert is
  serious, notify the SOC; otherwise recommend closing as benign.
- **KEV on an internet-facing asset** (`finding.kev`, exposure internet) -
  remediation ticket through the dispatcher (finding SLA, priority critical),
  tag the asset `kev-exposed`, notify the owner and assignee.
- **Brute force: propose a block** - internal/trusted sources get a
  recommendation; external ones go to a `sentinel-approver` (escalating to
  `security-manager`), then `block_ip` is proposed to Sentinel.
- **Ineffective Sentinel action: escalate** - case, 4-hour incident ticket,
  escalation to `security-manager` and `sentinel-approver`, recommendation.

## Signed webhooks

`POST /soar/webhooks` (admin) creates a webhook and shows its secret once
(sealed at rest, listed in the secret-storage registry). Senders post JSON to
`/api/v1/soar/inbound/<organization>/<webhook>` with `X-VEYRS-Timestamp` and
`X-VEYRS-Signature: sha256=<hmac-sha256(secret, "<timestamp>." + body)>`.
Unknown organization, unknown and disabled webhooks and a missing, wrong or
stale (over 5 min) signature all answer the same 401, so nobody can guess names;
the reason for a known webhook is in the server log (`veyrs.soar`). A replayed
delivery answers 401 and says so. A body over 1 MiB answers 413 before anything
is looked up (`REPLAY_WINDOW_SECONDS`, `MAX_INBOUND_BYTES` in
`services/itsm_inbound.py:57-58`).

These webhooks are **inbound**: they start playbooks. VEYRS does not send
outbound webhooks from SOAR (there is no HTTP step type), and the core
`webhook_endpoints` table with its signing helper has no sender either (see
[notifications-digest.md](notifications-digest.md)).

## Console

Security operations -> **Playbooks** (list, KPIs, starters), the **editor**
(SVG graph: palette by class, drag nodes, drag an outcome port onto a node to
connect it, properties panel built from the step catalogue, inline validation
errors per node, triggers/inputs/outputs/settings, expression tester, versions
and diff), **Playbook runs** (filters; run view with per-step status on the
graph, step table with input/output, approvals, compensations, evidence,
cancel, undo) and **Playbook approvals**. Settings -> **SOAR settings**
(limits, kill switch, integration allow-list, webhooks).

## Permissions and audit

`soar:read` reads; `soar:write` edits drafts, publishes, runs and cancels;
`soar:delete` deletes playbooks; `soar:admin` settings, kill switch, webhooks,
starters, compensation. Every write is audited (`soar.playbook.*`,
`soar.run.*`, `soar.approval.*`, `soar.settings.update`, `soar.kill_switch.*`,
`soar.webhook.*`, `soar.webhook.inbound`). Team-restricted principals get 403
on every authenticated route (playbooks act across the estate). The refusal
comes from the fail-closed rule for tags that are in neither `SCOPED_TAGS` nor
`EXEMPT_TAGS`: the lowercase entry `security orchestration` in `REFUSED_TAGS`
does not match the router tag `Security orchestration`, because tags compare
case-sensitively (`security/scope.py:134-136,269-286`).

## Public contract

```python
from veyrs.features.soar import service as soar
run_ids = soar.trigger(session, org_id, "alert.created", {"alert_id": "...", ...})
```

Returns `[]` while the module is off or the kill switch is on; the caller
commits. `finding.kev` is fired by the module itself through the workflow
engine's listener seam (`services.workflow.add_listener`) when a finding is
created in KEV or its KEV flag turns on. The other events are emitted by their
owners (detection/cases, Sentinel).

## API (prefix /soar, tag "Security orchestration")

GET /catalogue · POST /expression/test · GET/POST /playbooks · GET/PATCH/DELETE
/playbooks/{id} · PUT /playbooks/{id}/draft · POST /playbooks/{id}/validate ·
POST /playbooks/{id}/publish · GET /playbooks/{id}/versions · GET
/playbooks/{id}/versions/{n} · GET /playbooks/{id}/diff · POST
/playbooks/{id}/revert · POST /playbooks/{id}/run · POST /starters · GET /runs ·
GET /runs/{id} · POST /runs/{id}/cancel · POST /runs/{id}/compensate · GET
/approvals · POST /approvals/{id}/decide · GET/PUT /settings · POST /kill-switch ·
GET/POST /webhooks · POST /webhooks/{id}/rotate · DELETE /webhooks/{id} · POST
/inbound/{organization_slug}/{webhook_slug}. A previous organization slug
keeps resolving for inbound webhooks since 0.52.0 (`org_slug.find`,
`features/soar/api.py:606-623`).

## When the module is off

The API answers 404 `module_disabled`, the worker unit is stopped (its
`ExecCondition` keeps it from starting), both jobs stop, `trigger()` returns
`[]`, the console does not load `soar.js`. Data stays.
