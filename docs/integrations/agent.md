---
title: Execution agent
purpose: Explain how VEYRS runs scanners through an enrolled agent, the trust model, the job lifecycle and states, the runner's configuration and tools, and the operating traps.
scope: Covers the agents API (control plane and data plane), authorisation, leasing, results and coverage, inventory reporting and the reference runner. Importer behaviour after a result arrives is in scanners.md.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/models/agent.py, backend/veyrs/services/agents.py, backend/veyrs/services/scanning.py, backend/veyrs/api/v1/agents.py, backend/veyrs/security/agent_auth.py, integrations/veyrs-agent/veyrs_agent.py, integrations/veyrs-agent/veyrs_easm.py, integrations/veyrs-agent/veyrs-agent.service, backend/veyrs/services/satom_link.py, backend/veyrs/features/easm/hooks.py, integrations/veyrs-agent/README.md, docker/compose.yaml]
related: [integrations/README.md, integrations/scanners.md, integrations/automation.md, integrations/extending.md, INTEGRATIONS.md]
---

# Execution agent

VEYRS can run scanners, not only import what somebody else ran. An **agent** is a long-lived worker inside a network segment. It polls VEYRS for work, builds the command line itself, runs a scanner, streams output and submits the result into the normal ingestion pipeline. VEYRS never connects to an agent.

## Trust model

The server sends `{tool, target, profile, params}` and nothing else. The agent owns the mapping to a command line.

| Rule | Enforced by |
|---|---|
| No command line from the server, no shell | The runner builds `argv` as a list and calls `subprocess.Popen(argv, shell=False)`; each `build_*()` whitelists and clamps its knobs. |
| A declared tool is not an authorised tool | `AgentTool.enabled` defaults false. An operator with `agent:admin` enables it. `auto_enable_tools` (default off) would skip that. |
| A target must be in scope | `services/agents.authorise_target`: exactly one host name, address, `host:port` or URL (no comma, space, backslash or leading `-`; no address range, no address written as a number); for `trivy` and `semgrep` one image reference or path without `..`; then deny rules, then allowlist, then the asset register (`require_asset_match`, default on). |
| Empty allowlist means nothing allowed | Enrolment with no `allowed_targets` yields an inert agent. |
| Reserved ranges refused | Loopback, link-local (including the cloud metadata address), multicast, unspecified and IANA-reserved addresses (`_is_reserved`) need an **exact literal** allow entry; a CIDR that merely contains one does not count. |
| Names are never resolved to match a CIDR | A name matches name globs only; an address matches networks and addresses only. Resolving at authorisation time would be a DNS-rebinding primitive. |
| Authorised twice | At queue time for a pinned job, and again at claim time against the claiming agent's own policy. |
| Local allowlist on the agent | The runner re-checks every target against `VEYRS_AGENT_ALLOW` and refuses to start without one. With `@console` (1.6.0) the machine's operator hands that list to VEYRS: the check then runs against the agent's `allowed_targets`, sent with each job, and no longer protects against a compromised VEYRS. |
| Dispatch is audited | `agent.job_queued` records who, what, where and the mandatory `reason` (5 to 2,000 characters). |

An agent token is **not** a principal: it reaches `/agents/self/*` only, and a user token does not work there. The token has the form `veyrsagent_<prefix>_<secret>`, is sent in `X-Agent-Token` (not `Authorization`), and only the Argon2 hash of the secret is stored. The clear token is returned once at enrolment and once per `rotate-token`.

## The active-scanning switch

A tenant switch (`organizations.settings.scanning.enabled`, default **true**; API `GET`/`PUT /scanning`, `settings:read`/`settings:admin`) decides whether VEYRS probes anything. It is enforced where work is created and handed out, not where it finishes:

| Call | With scanning off |
|---|---|
| `queue_job`, `claim_next`, `enroll` | Refused (`403`). The claim's refusal carries the header `X-Veyrs-Refusal: scanning-disabled`, so a runner can tell it from an agent that is refused. The inventory-only enrolment of the SATOM connection is exempt (`enroll(inventory_only=True)`). |
| `heartbeat` | Allowed; the response says `active_scanning: false` so a live agent stands down. |
| `submit_result`, `/self/inventory`, `run_import` | Allowed: a scan already in flight has already touched the estate, and ingestion is the point of the mode. |
| Queued jobs when the switch is turned off | Cancelled (through `cancel_job`, so each is audited). Running jobs are left alone. |

On 2026-11-17 the reference node had scanning **disabled** for its organization: its agent is `idle` and cannot claim.

## Permissions

`agent:admin` widens what may run where (enrol, rotate, delete, policy, status, tools), `agent:write` queues and cancels inside the policy, `agent:read` reads: the per-route permissions are in [Execution agents](../functional/agents.md#route-coverage).

## Job lifecycle

```mermaid
sequenceDiagram
  participant Op as Operator
  participant API as VEYRS API
  participant Ag as veyrs-agent
  participant Sc as Scanner binary
  Op->>API: POST /agents (agent:admin)
  API-->>Op: token, shown once
  Ag->>API: POST /agents/self/heartbeat with tools
  API-->>Ag: status, lease_seconds, active_scanning
  Op->>API: PATCH /agents/id/tools/nuclei enabled true
  Op->>API: POST /agents/jobs with reason
  Note over API: authorise_target, enabled_tool, audit job_queued
  Ag->>API: POST /agents/self/jobs/claim
  Note over API: FOR UPDATE SKIP LOCKED, re-authorise, lease
  API-->>Ag: job and lease_token
  Ag->>Sc: run argv, shell false
  loop while the scan runs
    Sc-->>Ag: output lines
    Ag->>API: POST events, lease_token
    Ag->>API: POST lease extend every 120 s
  end
  Ag->>API: POST result with X-Agent-Scan-Stats
  Note over API: coverage check, run_import, reconcile
  API-->>Ag: state, import_run_id, counts
```

**Legend.** Solid arrows are requests, dashed arrows responses. `Note` boxes are server-side decisions. The agent calls out only to VEYRS; the lease token is returned once to the winner of the claim and must accompany every later write to that job. The lease extension is drawn inside the loop but, since 0.41.0, is made by a watchdog thread on its own clock, not per output line.

### Job states

The state diagram, the terminal states and the code behind each transition are in [Execution agents](../functional/agents.md) (canonical). `expired` is **not** `failed`: nothing is known about whether the scan ran, so it must not be read as "the host is clean".

### Details that matter

- **Claim** (`POST /agents/self/jobs/claim`): returns `204` when there is nothing, or `{job, lease_token, lease_expires_at}`. Candidates are the highest `priority` then oldest; `FOR UPDATE SKIP LOCKED` makes several agents polling one queue safe without a broker. A job whose tool is not enabled for this agent, or whose target this agent's policy refuses, is skipped, not failed. If the agent already holds `max_concurrency` active jobs (default 1), the answer is `204`.
- **Events** (`/self/jobs/{id}/events`): at most 200 per call, 8,000 characters each; `seq` is assigned server-side. Kinds: `stdout`, `stderr`, `progress`, `status`, `partial`. The log is durable in `agent_job_events`; read it with `GET /agents/jobs/{id}/events?since_seq=`.
- **Lease token** is sent in the `X-Agent-Lease` header (since 0.41.0), and only there: the server no longer reads the old `?lease_token=` query parameter, so an agent older than 0.41.0 can claim a job but every write to it is refused (422). Update such agents. It is only valid until the job leaves `leased` or `running`.
- **Result** (`/self/jobs/{id}/result`): the raw body is the scanner output, at most 64 MiB. Query: `scanner`, `exit_code`, `filename`; header `X-Agent-Scan-Stats` (JSON). The format is the tool's declared `parser`, else `scanner`, else sniffed: the query cannot change what a tool declared. A record about a registered asset that is not the job's target host is rejected (`asset is outside the target of the scan job` in the run's `reject_reasons`, `records_outside_target` in the audit entry) and closes nothing there; tools with a module result handler (`easm`) apply their own scope instead. An empty body must still name its scanner.
- **Module result handlers.** A module can register a handler for its tool (`agents.register_result_handler`); it runs before the import and may replace the payload. The `easm` module registers one for tool `easm` (inventory intake and a scope re-check, `features/easm/hooks.py:21`). A handler that raises is logged and the raw result is imported.
- **A clean scan is a result.** An empty body from a completed scan is imported with `allow_empty` so reconciliation sees "the test reported nothing", which is how fixed findings close. `ImportOptions.allow_empty` is off for human uploads. Since 0.41.0 closure counts only on assets the run covered: the assets its records name and, when the coverage gate attested the run, the asset the job **target** resolves to. Jobs for different targets share the engagement's test for their scanner, so a clean run against host B no longer closes anything on host A.
- **Coverage gate** (`services/agents._coverage`): an exit code is not proof a scan looked at the target. With stats, the run is refused when the reachability probe says the target was unreachable, when the scanner completed under `MIN_COVERAGE_PERCENT = 80`, or when `errors / requests` exceeds `MAX_ERROR_RATE = 0.5`. A refused run is a **failed** job and may not close anything. Output with no stats is believed (findings are added) but is "not attested" and cannot close; no output and no stats is refused outright. The stats and verdict are kept on the job (`meta.scan_stats`) and on any closing event's `coverage` field.
- **Failure paths.** A non-zero exit never closes findings; with no output it is not imported at all. The job error carries the last three output lines (ANSI stripped). `POST .../fail` with `requeue` (default true) returns the job to `queued` while attempts remain.
- **Housekeeping.** `POST /agents/maintenance/reap` (`agent:write`) requeues or expires jobs whose lease passed and marks agents silent for more than 180 s (`offline_after`, 30 to 86,400) `offline`; a heartbeat brings an `offline` or `pending` agent back to `idle`.

> [!NOTE]
> **The hourly tick reaps.** `veyrs maintenance`, the last step of `scripts/sync-intel.sh`, runs the step `reap-agents` for every active organization while the `agents` module is on: `reap_expired_leases`, then `mark_stale_agents_offline` (`_step_reap`, `services/tick.py:156-168`). Until a lease is reaped, a job whose agent crashed stays `leased` and counts toward that agent's `max_concurrency`, so with the default concurrency of 1 a restarted agent gets `204` until the next hourly tick. `POST /agents/maintenance/reap` does the same at once.

## API summary

Every route, its permission and its errors: [Execution agents, route coverage](../functional/agents.md#route-coverage) and the generated [agents API reference](../api/reference/agents.md).

**Target rules** are CIDRs (`198.51.100.0/24`), bare addresses, or name globs (`*.example.com`); a malformed CIDR is rejected at write time. Rules are lower-cased on save.

## Inventory reporting

`POST /agents/self/inventory` reports a host's installed software so correlation is continuous: a CVE published tomorrow raises a finding tomorrow without a rescan. It is held to **the same target policy as a scan** (allowlist, deny rules, reserved-range rule, asset match), because an agent that could rewrite any asset's inventory could make a host look clean. `replace` defaults true (a package-manager sweep is complete) and is scoped to `detected_by = agent:<slug>`, so hand-entered or other-source rows are not touched. The runner enables it with `--inventory-target` and `--inventory-interval` (default 6 hours; `0` disables) and collects from `dpkg-query`, then `rpm`, then `apk info -v` (a heuristic split, treat Alpine as best effort). Since 0.79.0 the last report (time, target, item count) is kept in the agent's `meta["last_inventory"]` (`services/agents.py:1225`); before, the report left no trace on the agent.

### SATOM connection (0.79.0)

Settings > Administration > SATOM (`frontend/console/app.js:2319`, tab `:14631`) lets a SATOM installation report its own installed software (OS components, Python packages, browser assets) to `POST /agents/self/inventory` without installing the runner. Ticking *Enabled* with SATOM's addresses (IP literals only, at most 8, `MAX_ADDRESSES`, `services/satom_link.py:50`) enrols one inventory-only agent labelled `satom` with no tools whose allowlist is exactly those addresses, and shows its token once as the pairing code to paste into SATOM. The target policy of inventory reporting still applies (allowlist, deny rules, reserved ranges) except the asset match, which is off for this agent because SATOM nodes are usually not registered assets (`services/satom_link.py:157`); it works with active scanning off. Off disables the agent (reports answer 403); on re-enables the same agent and code; *New pairing code* retires the old one. API (tag `satom`, `api/v1/satom_link.py:22-72`): `GET /satom-link` (`agent:read`), `PUT /satom-link` and `POST /satom-link/code` (`agent:admin`, refused to team-scoped principals, audited e.g. `satom_link.saved`, `satom_link.code_replaced`). Status: Implemented (read in code).

### Nuclei scans of SATOM and the managed allowlist (0.92.0)

The same tab can have SATOM scanned with nuclei by one of the organization's agents. VEYRS records the request (`PUT /satom-link/nuclei`: scanner, profile `quick`/`full`, schedule `off`/`daily`/`weekly`); SATOM answers through the agent data plane, `POST /agents/self/satom` with its pairing code and `{"nuclei_allowed": bool, "satom_version": str}`, and reads back `requested`, `allowed`, `scanner_addresses` (the scanner's `last_ip`; for the scanner on this server, `VEYRS_HOST_ADDRESS` when set), `scanner`, `profile`, `schedule`, `last_scan` and `next_scan`. Only the SATOM link agent may call it (403 otherwise); it works with active scanning off. No job is queued without SATOM's permission and active scanning on; a revoked permission cancels the SATOM jobs not yet started. Audit: `satom_link.nuclei_saved`, `satom_link.nuclei_scan`, `satom_link.consent_allowed` / `satom_link.consent_revoked`.

### WAF attacks and verdicts from SATOM (0.124.0)

`POST /agents/self/satom/events`, with the pairing code:

```json
{
  "events": [
    {"product": "fortiweb", "device": "waf-1", "incident": "INC-12",
     "fields": {"main_type": "Machine Learning", "sub_type": "Anomaly in http argument", "msg": "...", "src": "203.0.113.7"}}
  ],
  "verdicts": [
    {"incident": "INC-12", "verdict": "false_positive", "by": "operator", "detail": "/search q", "close": true}
  ]
}
```

`fields` is the log record as the appliance gives it, flat, at most 200 keys. The answer is
`{"accepted": 1, "verdicts_unmatched": []}`. `accepted` means queued: the worker parses the
record (`parse_satom` in `features/events/parsers/fortinet.py`) and the next Sentinel sweep
correlates it. Send an unmatched verdict again later; its incident may not exist yet.

### How the runner checks a target

The runner double-checks every target against its own local list. Besides `VEYRS_AGENT_ALLOW` it reads, before every job, the `*.txt` files of `VEYRS_AGENT_MANAGED_ALLOW_DIR` (default `/opt/veyrs/var/agent/managed-allow.d`), accepting only literal, non-reserved IP addresses (`load_managed_allow`). VEYRS writes there one file per organization while SATOM scans are on (`write_managed_allow`, resynced by the `satom.nuclei` job). Only a VEYRS on the same host can write that directory, and that VEYRS already runs on the host; the most the directory can add is named single hosts. A runner on another host is unaffected and keeps its own list.

## The scanner on the VEYRS server (0.111.0)

For scans from the VEYRS server itself nothing here has to be installed: *Settings → Scanning agents → Turn on* does it (see the [administration guide](../ADMIN_GUIDE.md)). The rest of this page is for an agent on another machine.

## The reference runner

`integrations/veyrs-agent/veyrs_agent.py` (version 1.6.1) is a standard-library Python file; `veyrs_easm.py` beside it (also standard library, version 1.0.0) adds the built-in `easm` tool when it is importable. Declared tools are the scanner binaries found on `PATH` plus the built-ins.

| Setting | Flag | Default | Meaning |
|---|---|---|---|
| `VEYRS_URL` | `--url` | required | API base URL. |
| `VEYRS_AGENT_TOKEN` | `--token` | required | The enrolment token. |
| `VEYRS_AGENT_ALLOW` | `--allow` | required | Comma-separated local allowlist; empty refuses to start. `@console` takes the allowed targets of the console (1.6.0). |
| `VEYRS_AGENT_ALLOW_FILE` | none | none | File with one allowlist rule per line, read again before every job (1.5.0). With it, `VEYRS_AGENT_ALLOW` may be empty: an empty list scans nothing. Used by the scanner on the VEYRS server. |
| `VEYRS_AGENT_RESOLVERS` | `--resolvers` | `/etc/veyrs-agent/resolvers.txt` | DNS resolvers to scan with. |
| `VEYRS_AGENT_POLL` | `--poll` | 15 s | Wait between empty claims. |
| `VEYRS_AGENT_JOB_TIMEOUT` | `--job-timeout` | 3600 s | Hard kill for one scan. |
| `VEYRS_AGENT_INVENTORY_TARGET` | `--inventory-target` | none | Host name the local software list belongs to. |
| `VEYRS_AGENT_INVENTORY_INTERVAL` | `--inventory-interval` | 21,600 s | Seconds between reports. |
| none | `--once`, `--dry-run`, `--insecure`, `--inventory-now` | off | One poll; print argv only; skip TLS verification (lab only); report inventory once and exit. |

It heartbeats every 60 s (between jobs), extends the lease every 120 s from a watchdog thread on a monotonic clock (independent of output since 0.41.0; the same thread kills the scanner at `--job-timeout`), batches 25 output lines per events call, and sends API errors to the log with a back-off of `min(poll x 4, 120)` seconds. A claim refused because the organization has active scanning off (runner 1.4.0; it also recognises the message of servers that send no `X-Veyrs-Refusal` header) is not an error: the runner logs once that scanning is disabled and spaces its claims out, doubling from `--poll` up to 900 s; heartbeats keep their 60 s pace so the agent does not show as offline, a heartbeat answering `active_scanning: true` ends the wait, and the first successful claim logs once that scanning is enabled again and returns to `--poll`.

### Tools the reference runner ships

| Tool | Binary | Parser it declares | Profiles | Status |
|---|---|---|---|---|
| `nuclei` | `nuclei` | `nuclei` | `quick` (critical, high), `full` (all severities) | Verified: live agent runs it, 10 succeeded jobs |
| `trivy` | `trivy` | `trivy` | `quick`, `full` | Implemented |
| `zap` | `zap-baseline.py` (`zap-full-scan.py` for `full`) | `zap` | `quick`, `full` | Implemented |
| `semgrep` | `semgrep` | `semgrep` | `default` | Implemented; host-less output uses the job's authorised host as `target_asset` |
| `nmap` | `nmap` | `nmap` | `quick`, `full`, `default` | Implemented (0.41.0): one informational finding per open port; see [Scanners](scanners.md#nmap) |
| `easm` | none: in-process engine `veyrs_easm.py` (DNS, TLS, HTTP and service probes, each checked against the job's authorised scope and the local allowlist) | `easm` (registered by the `easm` module) | `verify`, `discover`, `services`, `cloud`, `full` | Implemented; queued only by the `easm` module for authorised scopes ([EASM](../functional/easm.md)) |

Until 0.41.0 the `nmap` tool declared a parser the server did not have, so every non-empty nmap result failed with `unknown importer 'nmap'`. The parser exists now, and `tests/test_fix_ingest.py::test_every_agent_tool_names_a_parser_the_server_has` fails if any runner tool names a parser `importers.PARSERS` lacks. An agent that declared `nmap` before the upgrade had the parser dropped (`meta.rejected_parser`); its next heartbeat declares it again and it is accepted.

Server knobs a job may pass in `params` are clamped by the runner: for nuclei `rate_limit` (1 to 1000, default 150), `timeout` (1 to 120, default 10) and `templates` (only `cves`, `exposures`, `misconfiguration`: a server-supplied template path would be code execution); for nmap `top_ports` (10 to 65,535); for trivy `kind` (`image` or `fs`).

### Resolvers: read before trusting a green scan

nuclei ignores the system resolver and uses public ones compiled in. On a split-horizon network it resolves an internal host to its public address, cannot route to it, and exits 0 having scanned almost nothing. Measured in the repository's notes: 5 % complete with more errors than requests, versus 97 % once an internal resolver is passed. Put one address per line in `/etc/veyrs-agent/resolvers.txt` (comments are stripped by the agent, which hands nuclei a sanitised copy, because nuclei would treat a comment as a resolver). With no file the agent starts anyway and logs a warning. The coverage gate above is the safety net: nuclei `-stats-json` counters plus a reachability probe taken with the system resolver, so a disagreement between them is the diagnosis.

### Running it

Host (the unit shipped in `integrations/veyrs-agent/veyrs-agent.service`; **the installer does not install it**, it is placed by hand):

```ini
[Service]
User=veyrs-agent
StateDirectory=veyrs-agent
Environment=HOME=/var/lib/veyrs-agent
WorkingDirectory=/opt/veyrs/integrations/veyrs-agent
EnvironmentFile=/etc/veyrs-agent/agent.env
ExecStart=/opt/veyrs/venv/bin/python veyrs_agent.py --poll 5 --job-timeout 1800
KillSignal=SIGINT
Restart=always
```

`agent.env` holds `VEYRS_URL`, `VEYRS_AGENT_TOKEN`, `VEYRS_AGENT_ALLOW`, `VEYRS_AGENT_RESOLVERS` and must be mode `0600`. The agent has an account of its own; nuclei reads its templates from `/var/lib/veyrs-agent/nuclei-templates`, and the unit does not start while nuclei is installed and that folder holds no template. An agent installed before 0.122 runs as root until you [move it](../operations/services.md#moving-an-agent-that-runs-as-root). `KillSignal=SIGINT` because the agent exits 0 on `KeyboardInterrupt`; a job in flight is abandoned either way.

Container: service `agent` in `docker/compose.yaml`, compose profile `agent`, build target `agent`, `stop_signal: SIGINT`. It talks to `http://api:8000` directly, mounts a `veyrs-agent-home` volume for the nuclei template corpus, and its entrypoint refuses to start if that corpus is empty (a nuclei with no templates reports a clean scan for everything). `NET_RAW` is deliberately not granted.

Enrolment walk-through:

```bash
# 1. Enrol (agent:admin). The response contains "token" exactly once.
curl -sS -X POST https://veyrs.example.com/api/v1/agents -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"dmz-runner","allowed_targets":["198.51.100.0/24","*.example.com"]}'
# 2. Start the runner (it heartbeats and declares its tools, all disabled).
# 3. Enable one tool.
curl -sS -X PATCH https://veyrs.example.com/api/v1/agents/$AGENT_ID/tools/nuclei \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{"enabled": true}'
# 4. Queue work; `reason` is mandatory and audited.
curl -sS -X POST https://veyrs.example.com/api/v1/agents/jobs -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"tool":"nuclei","target":"app.example.com","reason":"weekly external sweep"}'
```

A tool the agent stops declaring is **disabled**, not deleted, so history stays readable and re-adding the binary does not silently re-authorise it. An unknown declared parser is dropped, not guessed.

## Failure modes

| Symptom | Cause | Action |
|---|---|---|
| Agent `idle` but never gets work | Scanning switch off; tool not enabled; target refused by that agent's policy; max concurrency reached by a stale lease | `GET /scanning`; `GET /agents/{id}/tools`; run `maintenance/reap` |
| Job `failed`, error `scan coverage refused: ...` | Aborted or blind scan (split-horizon DNS is the usual cause) | Configure resolvers; re-run |
| Job `expired` | Agent died and attempts ran out | Check agent logs; requeue |
| Empty result refused: `the agent reported no scan coverage` | Agent older than 1.1.0 | Upgrade the agent |
| `an empty result must name its scanner` | Tool has no declared parser and no `scanner=` | Declare a parser in the heartbeat |
| nmap job `failed`, `unknown importer 'nmap'` | Server older than 0.41.0 | Upgrade the server |
| An attested clean run closed nothing | The job target matches no asset (closure counts only on covered assets; a CIDR target is not expanded) | Register the asset under the name, FQDN or IP the job targets |

## Risks and observations

- **Fixed in 0.41.0: lease extension and the job timeout were driven by output lines**, and nuclei's stats lines (stored and skipped with `continue`) bypassed both, so a quiet scan lost its lease and outlived `--job-timeout`. `JobWatchdog` in `veyrs_agent.py` now does both on its own clock. An agent must be updated to the new `veyrs_agent.py` to get the fix; the server is unchanged.
- **The runner does not heartbeat while a scan runs** (it beats between jobs, every 60 s). A `reap` with the default `offline_after=180` can mark a busy agent `offline` during a long scan; it returns to `idle` at its next heartbeat.
- On 2026-11-17 the reference node's agent was version 1.2.0, `idle`, with `nuclei` enabled and parser `nuclei`; the job summary showed 10 succeeded, 4 failed, 1 cancelled, 0 active.
