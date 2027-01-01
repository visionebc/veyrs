---
title: Execution agents
purpose: Document how scan/inventory agents are enrolled, authorised, dispatched work and how their results and inventories enter VEYRS.
scope: The 34 routes under /agents (control plane and agent data plane), the agent service and the agent credential. The importer parsers a result is fed to are owned by the integrations documents; the scanning on/off switch is in administration-platform.md.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/api/v1/agents.py, backend/veyrs/api/v1/__init__.py, backend/veyrs/api/v1/satom_link.py, backend/veyrs/services/tick.py, backend/veyrs/modules.py, integrations/veyrs-agent/README.md, integrations/veyrs-agent/veyrs-agent.service, frontend/console/app.js, backend/veyrs/services/agents.py, backend/veyrs/security/agent_auth.py, backend/veyrs/security/auth.py, backend/veyrs/models/agent.py, backend/veyrs/services/scanning.py]
related: [functional/administration-platform.md, functional/engagements-scan-import.md, functional/assets-inventory.md, integrations/README.md, api/reference/agents.md, security/security-architecture.md, api/guide.md]
---

# Execution agents

An execution agent is a small runner installed near the estate (for example running nuclei, or a package-manager sweep). VEYRS never scans by itself: it **queues jobs**, an agent **claims** them under a time-limited lease, streams progress, and **submits** the scanner output, which goes through the normal import pipeline. Agents also **report installed software** so that CVE correlation is continuous.

The routes belong to the built-in module `agents` ("Scanning agents", on by default, `modules.py:127-130`); while it is switched off the router answers 404 (`_gate`, `api/v1/__init__.py:15-42`). Console: *Settings → Data intake → Vulnerability scanner* (`#/scanner`, `frontend/console/app.js:2267`; hidden from the menu while active scanning is off), with the 0.91.0 ⓘ *About this section* help on its title (`PAGE_HELP.scanner`).

An agent is deliberately **not** a `Principal`: it has no permission set and can reach only `/agents/self/*` (`backend/veyrs/security/agent_auth.py:1-17`). Its credential is the header `X-Agent-Token: veyrsagent_<prefix>_<secret>` (not `Authorization`). A user credential is rejected by `get_agent` and an agent token by `get_principal` (`split_api_key` does not accept the `veyrsagent` scheme, `security/auth.py:178-208`).

```mermaid
stateDiagram-v2
  [*] --> queued: POST /agents/jobs
  queued --> leased: claim (POST /agents/self/jobs/claim)
  leased --> running: first events batch
  running --> succeeded: result accepted
  running --> failed: result failed or coverage refused
  leased --> succeeded: result accepted
  leased --> failed: result failed or coverage refused
  leased --> queued: fail with requeue, or lease expired (attempts left)
  running --> queued: fail with requeue, or lease expired (attempts left)
  leased --> failed: fail without requeue or no attempts left
  running --> failed: fail without requeue or no attempts left
  leased --> expired: lease expired, attempts exhausted
  running --> expired: lease expired, attempts exhausted
  queued --> cancelled: cancel
  leased --> cancelled: cancel
  running --> cancelled: cancel
  succeeded --> [*]
  failed --> [*]
  expired --> [*]
  cancelled --> [*]
```

**Legend**: states of `agent_jobs.state` (`models/agent.py:66-76`); `succeeded`, `failed`, `cancelled`, `expired` are terminal (`TERMINAL_JOB_STATES`). `queued` with a null `agent_id` is open to any capable agent; `attempts` is incremented on each lease and `max_attempts` defaults to 3 (1 to 10 through the API); a lease lasts the agent's `lease_seconds` (default 900, 60 to 86,400). Transitions: `claim_next`/`_lease` (`services/agents.py:723-777`), `mark_running`/`append_events` (`:753-803`), `submit_result` (`:939-1091`), `fail_job` (`:1181`), `cancel_job` (`:1203`), `reap_expired_leases` (`:1232`). A result may arrive while the job is still `leased` (no events sent first): `submit_result` checks only the lease, not `running`. Lease expiry is applied by `POST /agents/maintenance/reap` and by the hourly maintenance tick (step `reap-agents`, `_step_reap`, `services/tick.py:156-168`; skipped while the `agents` module is off).

Agent statuses (`AgentStatus`): `pending` (enrolled, never checked in), `idle`, `busy`, `offline` (missed heartbeats, jobs stop being offered), `disabled` (operator switched off) (`models/agent.py:51-60`). The whole `agents` tag is refused to team-scoped principals (`REFUSED_TAGS`, `security/scope.py:104`).

## Feature: enrolment and agent credential

- **What**: `POST /agents` creates an agent and returns its token **once**; `POST /agents/{agent_id}/rotate-token` mints a new one; `DELETE /agents/{agent_id}` removes it (`api/v1/agents.py:730-757`, `:663-733`, `services/agents.py:122-212`).
- **Why**: enrolment creates a new place scans can originate from, so it needs `agent:admin`, not `agent:write`.
- **How it works**: `enroll` slugifies the name (suffix `-2`, `-3` for duplicates), validates every target rule (`_validate_rule`: non-empty, CIDR must parse), generates `veyrsagent_<10 hex>_<secret>`, stores prefix and Argon2 hash, sets status `pending` and audits `agent.enrolled`. Policy defaults: `allowed_targets` empty (an agent with no allowlist can run **nothing**), `require_asset_match` true, `auto_enable_tools` false, `max_concurrency` 1 (1-32), `lease_seconds` 900 (60-86400), up to 200 rules per list and 40 labels. Authentication looks up by prefix then verifies the hash (`authenticate`, `services/agents.py:214`). A disabled agent still authenticates but is answered **403** `this agent has been disabled by an operator`, so it can tell "rotate" from "switched off" (`security/agent_auth.py:55-60`).
- **Permissions**: `agent:admin`.
- **Data**: `exec_agents` (model `ExecAgent`), `audit_log`.
- **Errors**: 403 when active scanning is off for the organization (`ScanningRefused`, enrolment refused), 422 invalid rule or empty name, 404 `agent not found`, 409 on delete when jobs are still queued/leased/running (`N job(s) are still queued or running on this agent; cancel them or disable the agent instead`), 401 `invalid agent token` on the data plane.
- **Exceptional**: the old token stops working immediately on rotation. The token is never shown again.
- **Status**: Verified (`tests/test_phase16_agents.py`).

## Feature: agent inventory and policy management

- **What**: `GET /agents` (filter `status`, `limit` 1-200, `offset`), `GET /agents/{agent_id}`, `PATCH /agents/{agent_id}`, `GET /agents/{agent_id}/tools`, `PATCH /agents/{agent_id}/tools/{tool_name}` (`api/v1/agents.py:711-885`).
- **How it works**: PATCH may change name, description, `status` (must be a valid `AgentStatus`; recorded by `set_status` as `agent.status_changed` and sets `disabled_at`), target rules (validated, lower-cased), concurrency, lease, labels; it audits `agent.updated`. Tools are declared by the agent in its heartbeat; a declaration does **not** authorise execution, an operator enables the tool with `PATCH .../tools/{tool_name}` `{"enabled": true}` (audited `agent.tool_enabled|disabled`) unless the agent was enrolled with `auto_enable_tools`. A tool the agent stops declaring is disabled, not deleted, so history is kept and re-adding the binary does not re-authorise it (`declare_tools`, `services/agents.py:326-379`). A parser name the platform does not know is dropped and recorded under `meta.rejected_parser`.
- **Permissions**: `agent:read` (reads), `agent:admin` (patch, tool toggle).
- **Data**: `exec_agents`, `agent_tools`.
- **Errors**: 404 `agent not found`; 422 unknown status, bad rule, `agent <slug> has not declared tool '<name>'`.
- **Status**: Verified.

## Feature: the scanner on this server (0.111.0)

- **What**: `GET /agents/local`, `POST /agents/local/on`, `POST /agents/local/off`, `POST /agents/local/templates`, `PUT /agents/local/files/{engine|templates}`; console *Settings → Scanning agents*.
- **How it works**: the API (`services/local_scanner.py`) downloads nuclei and the template archive (both with a pinned version and SHA-256; `POST /agents/local/templates` fetches the newest published templates instead) through the outbound proxy and the trust store, enrols an agent labelled `local-scanner` with nuclei already authorised, and writes its token and allowlist to `var/agent/local`. A separate service only reads that directory (`integrations/veyrs-agent/local_scanner.py`: compose service `scanner`, unit `veyrs-scanner.service`): it unpacks both files into its own directory and runs one `veyrs_agent.py` per organization while the credential exists. It has no database credential. The agent reads its allowlist again before every job (`VEYRS_AGENT_ALLOW_FILE`), so a change in the console needs no restart. nuclei uses the DNS servers of the VEYRS server (`/etc/resolv.conf`). Turning it off cancels the scan in progress; turning it on again reuses the agent with a new token.
- **Jobs**: `agents.local-scanner` (daily tick, `agents` module) installs the pinned nuclei and templates of a new VEYRS release while the scanner is on; newer templates downloaded by a person and uploaded ones are kept.
- **Permissions**: `agent:read` (state), `agent:admin` (the rest); uploads also need a platform administrator. Refused for a team-scoped identity.
- **Errors**: 403 active scanning off; 409 rotating this agent's token by hand; 413/422 upload refused (wrong SHA-256, not a ZIP, no templates), download failed, no scanner service in this installation.
- **Status**: Verified (`tests/test_local_scanner_01110.py`).

## Feature: devices to scan (0.125.0)

- **What**: `GET /agents/{agent_id}/devices`, `POST /agents/{agent_id}/devices`, `POST /agents/{agent_id}/devices/scan`; console *Settings → Scanning agents › Devices to scan*.
- **How it works** (`services/agent_devices.py`): a line is `address` or `address name`. Each device is found in the asset register by address or name, or created, gets the group as a tag, and its address is added to `allowed_targets` unless a rule already covers it. All the lines or none. The list applies the target policy (`policy_rule`) to every asset and returns the first address or name it accepts. The scan queues one `nuclei` job per device through `queue_job` and skips a device with one queued, leased or running.
- **Permissions**: `agent:read` + `asset:read` (list), `agent:admin` + `asset:write` (add), `agent:write` + `asset:read` (scan).
- **Errors**: 422 with `line N: ...` for each bad line (at most five), 422 over 200 rules, 422 for an agent that only reports software, 403 active scanning off.
- **Status**: Verified (`tests/test_agent_devices_01250.py`).

## Feature: targets managed in the console (0.126.0)

- **What**: an agent started with `VEYRS_AGENT_ALLOW=@console` scans the `allowed_targets` of the console, with no list of its own.
- **How it works**: `POST /agents/self/jobs/claim` answers the `allowed_targets` of the agent beside the job, and the runner checks every target against them (`rules_for`, `integrations/veyrs-agent/veyrs_agent.py`). The heartbeat says `console_targets`; it is kept in the agent's `meta` and returned by `GET /agents` (`true`, `false`, or `null` for an agent older than 1.6.0). The console shows it as the third condition of *Devices to scan*.
- **Security**: only the machine of the agent can choose it. An agent with a list of its own ignores the one of the console.
- **Status**: Verified (`tests/test_agent_devices_01250.py`, `tests/test_phase16_runner.py`).

## Feature: package inventory of a Linux server (0.125.0)

- **What**: `POST /agents/inventory`, `GET /agents/self/installer`, `GET /agents?inventory=true`; console *Settings → Scanning agents › Package inventory*.
- **How it works**: enrols an agent labelled `inventory`, with no tools and one allowed target, the server itself, with active scanning on or off. The installer route answers its own token with `integrations/veyrs-agent/install-inventory.sh`, which carries the program, the token and the server name. The script sends one report, then starts `veyrs-inventory.service`, which reports every 6 hours to `POST /agents/self/inventory`.
- **Permissions**: `agent:admin` + `asset:write`; the installer needs the agent token.
- **Errors**: 422 the server already has one, or the caller of the installer is another kind of agent.
- **Status**: Verified (`tests/test_agent_devices_01250.py`).

## Feature: target authorisation (policy engine)

- **What**: the rule that decides whether a target may be scanned or inventoried (`authorise_target`, `services/agents.py:553-613`). Not a route.
- **How it works**: applied **twice**: when a pinned job is queued, and again inside `claim_next` for the claiming agent (essential for unpinned jobs). The target must first be exactly one host name, address, `host:port` or URL; for `trivy` and `semgrep`, one image reference or path. The agent checks the same again. Order: (1) a loopback/link-local/multicast IP is refused unless the agent's allowlist contains that exact literal; (2) any matching `denied_targets` rule refuses; (3) an empty allowlist refuses (deny by default); (4) the target must match an allow rule: CIDR rules match IP targets only, name rules are `fnmatch` patterns (`*` matches any name), an IP target matches only an equal IP rule; (5) if `require_asset_match`, the host must resolve to an asset in the register by hostname, FQDN or recorded address. Names are **never resolved** against DNS, to avoid DNS-rebinding between authorisation and execution (module docstring, `:12-17`).
- **Errors**: surfaced as 422 `TargetRefused` with the rule that fired, because the fix is a policy edit.
- **Status**: Verified.

## Feature: queue, list, inspect and cancel jobs

- **What**: `POST /agents/jobs` (201), `GET /agents/jobs`, `GET /agents/jobs/summary`, `GET /agents/jobs/{job_id}`, `GET /agents/jobs/{job_id}/events`, `POST /agents/jobs/{job_id}/cancel` (`api/v1/agents.py:488-595`, `services/agents.py:614-712`).
- **Why**: operators schedule scans against registered assets; the mandatory `reason` (5-2000 chars) is stored and audited so the trail answers "why was this host scanned".
- **How it works**: `queue_job` refuses when active scanning is off, requires a tool and a reason, and either pins to an agent (agent must be enabled, tool enabled, profile implemented) or leaves it open to any capable agent (refused at once if no enabled agent in the tenant offers the tool). The tool `easm` is refused here: those runs start from an authorized scope ([EASM](easm.md)). It authorises the target, optionally binds an open engagement, records `meta.authorised_host/matched_rule` and audits `agent.job_queued`. Priority range -100..100, `max_attempts` 1-10. List filters: `state`, `agent_id`, `tool`, `active` (queued/leased/running), `limit` 1-200. Events are an incremental tail: poll with the last `seq` as `since_seq` (limit up to 2000); deliberately not a websocket. Summary returns counts per state plus `active` and `terminal`. Cancel takes an optional `note` in the JSON body.
- **Permissions**: `agent:read` (list, get, events, summary), `agent:write` (queue, cancel).
- **Data**: `agent_jobs`, `agent_job_events`, `engagements`, `audit_log`.
- **Errors**: 403 scanning disabled (`ScanningRefused`); 422 any other refusal (no tool, no reason, tool not enabled, target refused, engagement closed or not found, agent disabled, job already terminal on cancel); 404 `job not found`/`agent not found`.
- **Status**: Verified. `GET /agents/jobs/summary` returns one count per `JobState` plus `active` and `terminal` (`queue_summary`, `services/agents.py:1353-1369`).

## Feature: agent data plane (heartbeat, claim, stream, lease, result, fail)

- **What** (all authenticated with `X-Agent-Token`, `api/v1/agents.py:247-483`):

| Route | Purpose |
|---|---|
| `POST /agents/self/heartbeat` | check-in with version, hostname, platform and declared tools; response includes `active_scanning` so the agent can stand down |
| `POST /agents/self/jobs/claim` | lease the next authorised job; 204 when nothing is available; returns job plus a **lease token shown once** |
| `POST /agents/self/jobs/{job_id}/events` | batch of 1-200 progress events (message at most 8000 chars); first batch moves `leased` to `running` |
| `POST /agents/self/jobs/{job_id}/lease` | extend the lease for a long scan |
| `POST /agents/self/jobs/{job_id}/result` | raw request body is the scanner output; query `scanner`, `exit_code`, `filename`, header `X-Agent-Scan-Stats` (JSON) |
| `POST /agents/self/jobs/{job_id}/fail` | report the job could not run (`error`, `exit_code`, `requeue`) |
| `POST /agents/self/inventory` | installed-software report for one host |

- **How it works**:
  - Claim uses `SELECT ... FOR UPDATE SKIP LOCKED` over the oldest highest-priority 20 queued jobs for this agent or unpinned, skips jobs whose tool is not enabled or whose target the agent's policy refuses, and respects `max_concurrency`. It is refused when scanning is off: 403 with the header `X-Veyrs-Refusal: scanning-disabled` (`SCANNING_REFUSAL_HEADER`, `api/v1/agents.py:46`), so a runner backs off instead of treating it as an error; the reference runner 1.4.0 does (see [integrations/agent.md](../integrations/agent.md)).
  - Every write to a job must present the lease token (`verify_lease`, constant-time compare): the job must be leased to this agent, not terminal. The token is sent in the `X-Agent-Lease` header only; the old query parameter `lease_token` is no longer read (`lease_token`, `security/agent_auth.py`).
  - `submit_result` (limit 64 MiB, `MAX_RESULT_BYTES`; the route answers 413 without reading the rest) picks the parser from `scanner`, the declared tool parser, or format detection; an **empty** body is valid only when the scan is attested complete and the parser is known. A coverage check (`_coverage`, `services/agents.py:871`) refuses blind runs: no stats and empty output, unreachable probe, scanner completion below 80 percent, or error rate above 50 percent. A failed or unattested run never closes findings (`close_absent` forced off); a successful attested empty run does reconcile, which is how agent-run scans close fixed findings. The import is an `ImportRun`; the job stores `exit_code`, `output_bytes`, `output_sha256`, `import_run_id`.
  - `fail_job` requeues while attempts remain (job returns to the pinned agent or open pool), otherwise `failed`.
  - `submit_inventory` applies the **same target policy** as a scan, then upserts installed software (`replace` default true drops items this agent no longer reports, only its own `detected_by`), creates the asset only in discovery mode (`require_asset_match` false) and runs correlation immediately (`submit_inventory`, `services/agents.py:1154-1242`). Max 20000 items. Since 0.79.0 the last report (time, target, item count) is kept in the agent's `meta.last_inventory` (before, it was assigned to a non-existent column and lost).
- **SATOM pairing (0.79.0)**: *Administration → SATOM* (`GET`/`PUT /satom-link`, `POST /satom-link/code`; `agent:read` / `agent:admin`, `api/v1/satom_link.py:22-58`) maintains an inventory-only agent with no tools, limited to the listed SATOM node addresses. Its token is the pairing code SATOM uses to report its installed software to `POST /agents/self/inventory`; it works with active scanning off. Off disables the agent, on re-enables it with the same code, a new code retires the old one.
- **Nuclei scans of SATOM (0.92.0)**: on the same tab, `PUT /satom-link/nuclei` (`agent:admin`) picks a scanning agent that offers nuclei, a profile and a schedule; it adds the SATOM addresses as literals to that agent's allowlist, authorises nuclei on it and writes them to the managed local allowlist the co-located agent reads; off removes exactly that and cancels unstarted SATOM jobs. SATOM grants or revokes the scans through `POST /agents/self/satom` with its pairing code (only the link agent; answered with active scanning off; a revoke cancels unstarted jobs). `POST /satom-link/nuclei/scan` (`agent:write`) queues one nuclei job per node only with SATOM's permission and active scanning on; the `satom.nuclei` job (300 s, agents module) resyncs the managed allowlist and queues the daily/weekly schedule (`services/satom_link.py`).
- **WAF attacks from SATOM (0.124.0)**: `POST /agents/self/satom/events` takes up to 500 attacks and 200 operator verdicts from the link agent, with active scanning on or off. Attacks go to the event buffer under the event source `satom-waf-attacks` (created on first use, kind `satom`); a verdict is applied to the Sentinel incident that carries that SATOM number, and the ones not found yet come back in `verdicts_unmatched` so SATOM sends them again (`receive_events` in `services/satom_link.py`). 403 another agent or a disabled source, 409 Events module off, 429 buffer full, 503 buffer unavailable.
- **Devices and Linux servers of SATOM (0.131.0)**, `services/satom_fleet.py`, all with the pairing code (403 for any other agent):
  - `POST /agents/self/satom/devices`: the whole list of devices SATOM manages (1 to 20000; an empty list is 422). It is kept on the asset source `satom-devices`; see *SATOM driver* in [cmdb-asset-sources.md](cmdb-asset-sources.md). 409 when the asset sources module is off.
  - `POST /agents/self/satom/servers` `{hosts}` (max 500): per server its asset, the state, version and last report of its client, open findings by severity and last nuclei job; plus the version and SHA-256 of the client this VEYRS installs, which is how SATOM knows that an update exists, and the script that removes it.
  - `POST /agents/self/satom/servers/client` `{host, name, by}`: enrols the package inventory of that server, or gives the existing one a new token, and returns its install script (`Cache-Control: no-store`). Refused when an operator disabled that agent here. `/servers/client/removed` deletes the agent; the asset stays.
  - `POST /agents/self/satom/servers/scan`: adds the server to the targets of the scanner chosen for SATOM (else the first one with nuclei on) and queues one `quick` scan; one that is waiting or running is not repeated.
  - The three `servers` calls need the switch *Linux servers of SATOM* (`servers` in `PUT /satom-link`, off by default): with it, a stolen pairing code could add servers and scan them. `by` is the person in SATOM and is in every audit record.
- **Allowed while scanning is off**: heartbeat, result, events, lease, fail, inventory. Refused: queueing, claiming, enrolling (table in `services/scanning.py:13-31`).
- **Errors**: 401 `invalid agent token` (missing/malformed/unknown); 403 agent disabled, scanning disabled, or `claim` `AgentError`; 404 `job not found` (including jobs of other tenants); 422 for lease problems (`this job is not leased to this agent`, `job is already <state>`, `invalid or expired lease token`), target refused, oversize result, `at most 200 events per call`, and `an empty result must name its scanner`.
- **Exceptional**: leases are the safety net against dead agents: see housekeeping. Agents older than 0.41.0 send the `lease_token` as a query parameter, which is no longer read: their writes to a job are refused (422) until they are updated.
- **Status**: Verified (`tests/test_phase16_agents.py`, `tests/test_phase34_inventory_and_scanning.py`).

## Feature: maintenance (reap)

- **What**: `POST /agents/maintenance/reap?offline_after=` (default 180 s, 30-86400) (`api/v1/agents.py:598-612`).
- **How it works**: `reap_expired_leases` requeues leased/running jobs whose lease expired while attempts remain, otherwise marks them `expired` (not `failed`: nothing is known about whether the scan ran, so it must not be read as "the host was fine"); `mark_stale_agents_offline` flips agents with no heartbeat for `offline_after` seconds to `offline`. Idempotent.
- **Scheduling**: the hourly tick runs the same two functions for every organization in its maintenance step `reap-agents` (`_step_reap`, `services/tick.py:157-169`; `STEPS`, `:188-189`), with the default `offline_after` of 180 s (`DEFAULT_OFFLINE_AFTER`, `services/agents.py:63`). The step is skipped while the `agents` module is off; the first tick after it is switched back on reaps what was left. The route is for an operator who does not want to wait for the tick.
- **Permissions**: `agent:write`. **Data**: `agent_jobs`, `exec_agents`, `agent_job_events`.
- **Status**: Verified.

## Feature: installing the agent

The agent program (`integrations/veyrs-agent/veyrs_agent.py`) runs on its own host near the estate. Its systemd unit ships as `integrations/veyrs-agent/veyrs-agent.service` and is described in the agent README (`integrations/veyrs-agent/README.md:70-93`, user `veyrs-agent`, token in `/etc/veyrs-agent.env`); `install.sh` installs the VEYRS server only and does not install or enable the agent unit, so it is copied and enabled by hand. On a VEYRS node, Diagnostics fails when `veyrs-agent.service` runs on a secondary (see [diagnostics](diagnostics.md)).

## Route coverage

All 34 routes of the `agents` tag: the five `/agents/local*` routes, `/agents/inventory`, `/agents/self/installer`, `/agents/{agent_id}/devices` (GET, POST), `/agents/{agent_id}/devices/scan`, `/agents` (GET, POST), `/agents/{agent_id}` (GET, PATCH, DELETE), `/agents/{agent_id}/rotate-token`, `/agents/{agent_id}/tools` (GET), `/agents/{agent_id}/tools/{tool_name}` (PATCH), `/agents/jobs` (GET, POST), `/agents/jobs/summary`, `/agents/jobs/{job_id}` (GET), `/agents/jobs/{job_id}/events` (GET), `/agents/jobs/{job_id}/cancel`, `/agents/maintenance/reap`, and nine more `/agents/self/*` routes (the seven of the data-plane table plus `/agents/self/satom`, 0.92.0, and `/agents/self/satom/events`, 0.124.0). Route order in the module matters: `/self/*` and `/jobs/*` are declared before `/{agent_id}` or "jobs" would be parsed as a UUID and answered 422 (`api/v1/agents.py:11-13`).
