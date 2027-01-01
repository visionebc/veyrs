---
title: Background processes and automation
purpose: Find, for every process VEYRS runs outside a request, what starts it, what code it runs, what it writes, how it fails and how to stop it.
scope: The 30 systemd unit files in infrastructure/ and integrations/, the module jobs runner and its 41 registered jobs, the in-API background jobs, the hourly tick, the scan agent, the event ingest pipeline, backups, certificate installation and the root updater. Not covered - Docker compose services (docker/), cron on hosts outside the repository, the console's polling.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [infrastructure/systemd/veyrs-api.service, infrastructure/systemd/veyrs-diagnose.service, infrastructure/systemd/veyrs-diagnose.timer, infrastructure/systemd/veyrs-digest.service, infrastructure/systemd/veyrs-digest.timer, infrastructure/systemd/veyrs-docker-updater.path, infrastructure/systemd/veyrs-docker-updater.service, infrastructure/systemd/veyrs-ingest-syslog.service, infrastructure/systemd/veyrs-ingest-worker.service, infrastructure/systemd/veyrs-jobs.service, infrastructure/systemd/veyrs-jobs.timer, infrastructure/systemd/veyrs-modules-sync.service, infrastructure/systemd/veyrs-modules-sync.timer, infrastructure/systemd/veyrs-responder.service, infrastructure/systemd/veyrs-responder.timer, infrastructure/systemd/veyrs-soar-worker.service, infrastructure/systemd/veyrs-tls-sync.service, infrastructure/systemd/veyrs-tls-sync.timer, infrastructure/systemd/veyrs-updater.path, infrastructure/systemd/veyrs-updater.service, integrations/systemd/veyrs-intel-sync.service, integrations/systemd/veyrs-intel-sync.timer, integrations/veyrs-agent/veyrs-agent.service, integrations/veyrs-agent/veyrs_agent.py, infrastructure/backup/veyrs-pgdump.service, infrastructure/backup/veyrs-pgdump.timer, infrastructure/backup/veyrs-pgverify.service, infrastructure/backup/veyrs-pgverify.timer, infrastructure/backup/veyrs-replcheck.service, infrastructure/backup/veyrs-replcheck.timer, infrastructure/backup/veyrs-alert@.service, infrastructure/backup/veyrs-pgdump.sh, infrastructure/backup/veyrs-pgverify.sh, infrastructure/backup/veyrs-alert.sh, scripts/migrate-service-user.sh, scripts/sync-intel.sh, scripts/send-digest.sh, scripts/veyrs-updater.sh, backend/veyrs/cli.py, backend/veyrs/observability.py, backend/veyrs/modules.py, backend/veyrs/services/jobs.py, backend/veyrs/services/background_jobs.py, backend/veyrs/services/tick.py, backend/veyrs/services/intel_refresh.py, backend/veyrs/services/digest.py, backend/veyrs/services/diagnostics.py, backend/veyrs/services/module_units.py, backend/veyrs/services/web_tls.py, backend/veyrs/services/agents.py, backend/veyrs/api/v1/agents.py, backend/veyrs/services/notifications.py, backend/veyrs/services/workflow.py, backend/veyrs/services/engagements.py, backend/veyrs/api/v1/notification_admin.py, backend/veyrs/services/sla.py, backend/veyrs/services/retention.py, backend/veyrs/intel/feeds.py, backend/veyrs/features/sentinel/responder.py, backend/veyrs/features/soar/worker.py, backend/veyrs/features/events/syslog_receiver.py, backend/veyrs/features/events/worker.py, backend/veyrs/features/events/config.py, backend/veyrs/models/agent.py, backend/veyrs/models/background_jobs.py]
related: [dev/architecture.md, dev/security.md, dev/execution-flow.md, dev/database.md, operations/services.md, operations/backup-dr.md, security/sentinel-isolation.md]
---

# Background processes and automation

> Analysed at commit `61ba3b8` (VEYRS 0.92.2, 2026-12-20), the base of release 0.93.0; the release's own changes on top of it were checked in the 0.93.0 tree: every citation into a file they touch was re-read and re-numbered. First written at `07c93fe` (0.90.1). Method: every unit file was read in the repository (the installed copies under `/etc/systemd/system` can differ: deploys do not reinstall units, see dev-units); every entry point was followed to the function cited. Nothing was run.

## Process families

```mermaid
flowchart LR
  subgraph Timers["systemd timers / path units"]
    T1["veyrs-intel-sync.timer<br/>minutely"]
    T2["veyrs-digest.timer<br/>hourly"]
    T3["veyrs-jobs.timer<br/>60 s"]
    T4["veyrs-modules-sync.timer<br/>60 s, root"]
    T5["veyrs-diagnose.timer<br/>60 s"]
    T6["veyrs-tls-sync.timer<br/>30 s, root"]
    T7["veyrs-responder.timer<br/>60 s"]
    P1["veyrs-updater.path<br/>spool *.json"]
    B1["pgdump / pgverify / replcheck"]
  end
  subgraph CLI["python -m veyrs ..."]
    C1["sync-intel.sh: intel-refresh, tick,<br/>sync-*, intel-sources, run-sla, maintenance"]
    C2["digest"]
    C3["jobs run-due"]
    C4["modules sync-units"]
    C5["diagnose collect"]
    C6["tls-sync"]
    C7["sentinel-responder"]
  end
  subgraph Long["long-running services"]
    S1["veyrs-api (uvicorn x4)<br/>+ background-job ticker"]
    S2["veyrs-ingest-syslog"]
    S3["veyrs-ingest-worker"]
    S4["veyrs-soar-worker"]
    S5["veyrs-agent (remote host)"]
  end
  T1 --> C1
  T2 --> C2
  T3 --> C3
  T4 --> C4
  T5 --> C5
  T6 --> C6
  T7 --> C7
  C4 -. "enable/disable" .-> S2
  C4 -.-> S3
  C4 -.-> S4
  C4 -.-> T7
  P1 --> U["veyrs-updater.sh (root)"]
  S1 -. "writes request" .-> P1
  S2 --> R[("Redis streams")] --> S3
  S5 -- "/agents/self/*" --> S1
  click C1 "dev-f-backend-veyrs-services-tick-py.html#fn-run_maintenance"
  click C2 "dev-f-backend-veyrs-services-digest-py.html#fn-run_cli"
  click C3 "dev-f-backend-veyrs-services-jobs-py.html#fn-run_due"
  click C4 "dev-f-backend-veyrs-services-module-units-py.html#fn-run_cli"
  click C5 "dev-f-backend-veyrs-services-diagnostics-py.html#fn-collect_cli"
  click C6 "dev-f-backend-veyrs-services-web-tls-py.html#fn-run_cli"
  click C7 "dev-f-backend-veyrs-features-sentinel-responder-py.html#fn-run_cli"
  click S1 "dev-f-backend-veyrs-services-background-jobs-py.html#cls-BackgroundJobMiddleware"
  click S2 "dev-f-backend-veyrs-features-events-syslog-receiver-py.html#fn-run_cli"
  click S3 "dev-f-backend-veyrs-features-events-worker-py.html#fn-run_cli"
  click S4 "dev-f-backend-veyrs-features-soar-worker-py.html#fn-run_cli"
  click S5 "dev-f-integrations-veyrs-agent-veyrs-agent-py.html#fn-main"
```

Every CLI command is dispatched by `cli.main`, which since 0.93.0 first calls `setup_cli_logging`: every command, timer and worker writes the API's JSON log lines, on **stderr** (stdout stays the command's answer, which scripts read), and the call is a no-op when the root logger already has a handler. The three workers no longer call `logging.basicConfig`. Node role decides where singletons run: `VEYRS_NODE_ROLE=primary` runs the scan agent, intelligence tick, digest, module jobs and module workers; `secondary` has them installed but disabled (`diagnostics` docstring, `config.py:159`). Diagnostics flags a singleton running on both nodes (`judge_units`).

## Unit inventory

Operating these units (install, enable per node role, restart, logs) is owned by [operations/services.md](../operations/services.md) and, for the backup units, [operations/backup-dr.md](../operations/backup-dr.md); this page keeps the code-level facts.

30 unit files: 20 in `infrastructure/systemd/`, 7 in `infrastructure/backup/`, 2 in `integrations/systemd/`, 1 in `integrations/veyrs-agent/`. dev-units lists the 27 under `infrastructure/`.

### What starts what, as whom

| Unit | Trigger / frequency | User | Entry point | Purpose |
|---|---|---|---|---|
| veyrs-api.service | boot (`multi-user.target`), `Restart=on-failure` 5 s | veyrs | `uvicorn veyrs.main:app --workers 4` -> `create_app` | HTTP API; also hosts the background-job ticker |
| veyrs-intel-sync.timer / .service | `OnCalendar=minutely`, `Persistent=true`; oneshot, `TimeoutStartSec=infinity` | veyrs (root before 0.93.0, SEC-05); hardened like veyrs-api | sync-intel.sh | queued feed refresh every minute; hourly tick (feeds, intel sources, SLA, maintenance) |
| veyrs-digest.timer / .service | `OnCalendar=hourly`, 300 s jitter, `Persistent=true`; `TimeoutStartSec=600` | veyrs (root before 0.93.0, SEC-05); hardened like veyrs-api | send-digest.sh -> `digest.run_cli` | per-org daily digest at the org's configured hour |
| veyrs-jobs.timer / .service | `OnBootSec=45s`, `OnUnitActiveSec=60s`; `TimeoutStartSec=900`; primary node only | veyrs | `veyrs jobs run-due` -> `jobs.run_due` | due jobs of every enabled module |
| veyrs-modules-sync.timer / .service | `OnBootSec=30s`, 60 s; `TimeoutStartSec=180` | root | `veyrs modules sync-units` -> `module_units.run_cli` | make module units follow the module switch |
| veyrs-diagnose.timer / .service | `OnBootSec=30s`, 60 s; `TimeoutStartSec=60` | veyrs | `veyrs diagnose collect` -> `collect_cli` | record unit states and host facts per node |
| veyrs-tls-sync.timer / .service | `OnBootSec=20s`, 30 s; `TimeoutStartSec=120` | root | `veyrs tls-sync` -> `web_tls.run_cli` | install the console-chosen certificate in nginx |
| veyrs-responder.timer / .service | `OnBootSec=60s`, 60 s; enabled by modules-sync while `sentinel` is on; `ExecCondition` | veyrs-responder | `veyrs sentinel-responder` -> `responder.run_cli` | the only writer to WAF devices |
| veyrs-soar-worker.service | enabled by modules-sync while `soar` is on; `ExecCondition`; `Restart=on-failure` | veyrs | `veyrs soar-worker` -> `soar.worker.run_cli` | advance due playbook runs every 15 s |
| veyrs-ingest-syslog.service | enabled by modules-sync while `events` is on; `ExecCondition`; `Restart=on-failure` | veyrs | `veyrs ingest-syslog` -> `syslog_receiver.run_cli` | UDP+TCP syslog receiver, port 5514 |
| veyrs-ingest-worker.service | same as above | veyrs | `veyrs ingest-worker` -> `events.worker.run_cli` | drain Redis streams into the event store |
| veyrs-updater.path / .service | `PathExistsGlob=/var/lib/veyrs/update-requests/*.json`; oneshot, `TimeoutStartSec=3h` | root | veyrs-updater.sh | apply one queued update |
| veyrs-docker-updater.path / .service | `PathExistsGlob=.../updates/requests/request-*.json`; `TimeoutStartSec=3600` | root | veyrs-docker-updater.sh | Docker variant of the updater |
| veyrs-agent.service | boot, `Restart=always` 10 s | root | `veyrs_agent.py --poll 5 --job-timeout 1800` -> `main` | scan agent (claims and runs scan jobs) |
| veyrs-pgdump.timer / .service | `*-*-* 02:15`, 300 s jitter; `TimeoutStartSec=3600`, `MemoryMax=2G` | root (dump as postgres) | veyrs-pgdump.sh | nightly logical dump + off-host copy |
| veyrs-pgverify.timer / .service | `Sun 04:30`, 600 s jitter; `TimeoutStartSec=5400` | root | veyrs-pgverify.sh | restore the latest dump into a scratch DB and compare counts |
| veyrs-replcheck.timer / .service | `OnBootSec=5min`, every 15 min | root | veyrs-replcheck.sh | streaming replication health |
| veyrs-alert@.service | `OnFailure=` of the three backup services | root | veyrs-alert.sh `%i` | journal (crit), optional mail, optional `/etc/veyrs/alert-hook` |

### Data, logs, failure and shutdown

| Unit | DB / state written | Logs | Error handling, retry | Shutdown |
|---|---|---|---|---|
| veyrs-api | every table through requests; `background_jobs` | journal (stdout, JSON via `setup_logging`) | systemd restart; production boot refuses an RLS-bypassing role (`lifespan`) | `SIGTERM`, `TimeoutStopSec=30`; running background jobs become `interrupted` after 60 s (`expire_stale`) |
| veyrs-intel-sync | `feed_runs`, `cve`/`epss_*`/`kev_entries`/`cwe`, `installation_settings["intel_refresh"]`, `organizations.settings["tick"]`, findings, tickets, notifications, retention deletes | journal; script lines prefixed `===` per step, `!!!` on failure; Python steps log JSON on stderr | each step isolated; script exit 1 if any failed; next minute retries a queued refresh, the next hour the feeds; feed lock prevents overlap (`feed_lock`) | oneshot; a new minute does not start a second run while the service is active (systemd semantics) |
| veyrs-digest | `notifications`, `organizations.settings["digest"]` | journal | per-org lock (`claim_org`); empty digest not sent; always exit 0 | oneshot |
| veyrs-jobs | `job_runs`, `job_state`, plus each job's own tables | journal (one line per job), `job_runs.error` (2,000 chars) | one job's exception never stops the next; exit 1 if any failed; retried on its interval from the last attempt | oneshot, `TimeoutStartSec=900` kills it |
| veyrs-modules-sync | none (reads `installation_settings` strictly) | journal, only on change | exit 2 if the DB cannot be read (changes nothing); masked units untouched | oneshot |
| veyrs-diagnose | `diagnostic_nodes` (one row per node, `store`) | journal | next minute | oneshot |
| veyrs-tls-sync | `web_tls_nodes`; files under `/etc/veyrs/tls/` | journal (`<node>: <state> - <detail>`) | `nginx -t` before reload, previous files restored on failure (`sync_node`); exit 2 when not root | oneshot |
| veyrs-responder | `sentinel_*` action rows, `sentinel_responder_status` | journal (one JSON summary per tick) | acts only on the primary DB node (`node_role`); ineffective actions escalated, never retried | oneshot, `TimeoutStartSec=300` |
| veyrs-soar-worker | SOAR runs/steps (`soar.jobs.executor`) | journal (`tick:` lines when work was done) | exception logged, loop continues; `MemoryMax=384M`; restart on failure | `SIGTERM`/`SIGINT` set a flag; exits after the step in progress |
| veyrs-ingest-syslog | Redis `veyrs:ev:<org>` streams, counters `veyrs:ev:cnt:*`, `veyrs:ev:unknown` | journal | unknown or doubly claimed sender dropped and counted; full stream drops the batch; `MemoryMax=256M` | `SIGTERM`; exits when the module is off |
| veyrs-ingest-worker | `security_events` partitions; Redis ack/delete, dead-letter `veyrs:ev:dead:<org>` | journal | ack only after commit; pending entries reclaimed after 60 s; more than 5 deliveries -> dead letter; DB/Redis error: log, sleep 2 s; `MemoryMax=512M` | `SIGTERM` flag; exits when the module is off (checked every 30 s) |
| veyrs-updater | install tree, DB through `veyrs-setup.sh`; `/var/lib/veyrs/update-status/<id>.json` + `.log` | status JSON (`steps[]`) shown in the console, full log file | refuses (no change) on unsigned/bad signature, not newer, no backup; request file removed whatever the outcome | oneshot, up to 3 h |
| veyrs-agent | API only (`/agents/self/*`) | journal (`log()` lines) | API error: back off `min(poll x 4, 120)` s; claim refused because the tenant switched active scanning off: claims spaced out, doubling up to 900 s (agent 1.4.0, see [Scan agent](#scan-agent)); lease extended by a watchdog every 120 s; job killed after `--job-timeout` | `SIGINT` (`KillSignal`), `TimeoutStopSec=60` |
| veyrs-pgdump | none in VEYRS; `/var/backups/veyrs`, `/var/lib/veyrs-backup/status` | journal; status file | fail on small dump (RLS trap), unreadable archive, missing canary rows, failed off-host copy -> `veyrs-alert@` | oneshot |
| veyrs-pgverify / replcheck | scratch DB (dropped); `/var/lib/veyrs-backup/verify-status` / none | journal | any count or policy mismatch, non-zero exit -> `veyrs-alert@` | oneshot |

## Hourly tick and intelligence worker

sync-intel.sh runs every minute. The order is fixed and every step is isolated:

```mermaid
flowchart TD
  A["veyrs-intel-sync.timer (minutely)"] --> B["intel-refresh run-requested<br/>(console 'refresh now')"]
  B --> C{"intel-refresh hourly-due?"}
  C -- "no" --> Z["exit"]
  C -- "yes / unknown" --> D["tick start<br/>organizations.settings.tick"]
  D --> E["intel-due: CWE, NVD, EPSS, KEV due?"]
  E --> F["sync-cwe / sync-nvd / sync-epss / sync-kev<br/>(feed_lock per feed)"]
  F --> G["intel-sources sync --due"]
  G --> H["run-sla: evaluate_findings per org"]
  H --> I["maintenance: dispatch, reap-agents,<br/>expire-acceptances, relink-cves, retention"]
  I --> J["tick finish --status"]
  click B "dev-f-backend-veyrs-services-intel-refresh-py.html#fn-run_requested"
  click C "dev-f-backend-veyrs-services-intel-refresh-py.html#fn-hourly_due"
  click D "dev-f-backend-veyrs-services-tick-py.html#fn-mark_start"
  click E "dev-f-backend-veyrs-services-intel-schedule-py.html#fn-due_feeds"
  click F "dev-f-backend-veyrs-intel-feeds-py.html#fn-run_cli"
  click H "dev-f-backend-veyrs-services-sla-py.html#fn-run_cli"
  click I "dev-f-backend-veyrs-services-tick-py.html#fn-run_maintenance"
  click J "dev-f-backend-veyrs-services-tick-py.html#fn-mark_finish"
```

| Step | Function | What it does |
|---|---|---|
| Queued refresh | `intel_refresh.run_requested` | runs a console-requested refresh of CWE, NVD, EPSS, KEV; resumable per step, `attempts` capped |
| Hourly gate | `hourly_due` via `intel_refresh_cli` | exit 0 when the last tick started at least `HOURLY_MINUTES` (55) ago; an error counts as due |
| Tick bookkeeping | `mark_start`, `mark_finish` | per-org `settings["tick"]`; read by `GET /intel/health` (`tick.health`) |
| Asset sources | `asset-sources sync-due` (`cmdb.run_due`) | syncs each source whose `sync_interval_hours` elapsed, before the feeds; a failure is logged on the source and does not fail the tick |
| Feed schedule | `intel_due` -> `due_feeds` | prints `DUE`/`skip` with a reason per feed; always exit 0 |
| Feeds | `feeds.run_cli` -> `sync_cwe`, `sync_nvd`, `sync_epss`, `sync_kev` | NVD incremental by `lastModified` in 120-day windows; advisory lock per feed; records `feed_runs` |
| Intel sources | `intel-sources sync --due` (`intel_plus.cli`) | GitHub advisories, VulnCheck and other `intel_plus` sources |
| Connectors | `connectors sync-due` (`run_connectors`) | pulls the scanner connectors and reads the ticket status of the ITSM connectors whose `sync_interval_hours` elapsed; a failure is recorded on the connector and does not fail the tick |
| SLA sweep | `sla.run_cli` -> `evaluate_findings` | deadlines and escalations for every active org, unscoped; mirrors deadlines onto tickets |
| Maintenance | `run_maintenance` | per org: `_step_dispatch` (queued notifications of every channel, `webhook` rows included, `notifications.dispatch`), `_step_reap` (`reap_expired_leases`, `mark_stale_agents_offline`), `_step_expire` (formal risk acceptances, `expire_due`, and since 0.93.0 the `until=` date of single-finding acceptances, `expire_finding_acceptances`; result `risk acceptances: <n>, single-finding: <n>`), `_step_relink` (late CVEs); then `retention.prune(apply=True)` |

Outbound webhooks (0.93.0) use the same dispatcher, not a process of their own: a workflow `notify` step with the `webhook` channel calls `queue_webhooks` once per step (workflow.py:206-212), which writes one `notifications` row (`channel="webhook"`) per enabled endpoint subscribed to the event (`webhook_targets`). `_step_dispatch` sends them through `TRANSPORTS["webhook"]` = `_send_webhook`: JSON body, `X-VEYRS-Signature` HMAC when the endpoint has a secret (`sign_webhook`), `net_guard.check_url` on every attempt, no redirects, 15 s timeout; anything but 2xx raises, so the row stays pending and is retried on the next pass up to `max_attempts` (5), and the endpoint's `last_status`/`last_error` record the outcome. Endpoints and template overrides are managed by `notification_admin` (`create_webhook`, `put_template`).

The digest is separate: `digest.run_cli` checks `due_now` per org, takes `claim_org`, re-reads, queues per-recipient digests built under each recipient's own scope (`run`), then dispatches.

Every automatic read, with its interval and its state, is listed by `sync_schedule.listing` (`GET /api/v1/system/schedule`, *Settings → Schedule*, 0.107.0). ITSM status also arrives through the signed inbound webhook. The optional modules' own connectors are read by their jobs (see the job table below).

Workflow triggers and where they fire: `finding.created` (correlation.py:811), `finding.state_changed` (correlation.py:429), `finding.risk_changed` and `intel.kev_added` (risk.py:190), `sla.warned`, `sla.breached`, `sla.escalated` (sla.py:726), `ticket.created` and `ticket.state_changed` (tickets.py:256, :647). These are all the values of `TriggerType`; there is no manual or scheduled trigger.

## Module jobs runner

`veyrs jobs run-due` (`run_due`) reads `job_state`, selects jobs of enabled modules whose interval elapsed since the last **attempt** (`is_due`), and runs them one after another. The timer runs on the primary node only (`VEYRS_NODE_ROLE`; Diagnostics flags it on a secondary); the per-job advisory lock is the safety net: a second node running it by mistake records the job as `skipped` (veyrs-jobs.service:9-13). Since 0.93.0 the `JobSpec` docstring says the same (modules.py:46-52), so the earlier contradiction between the docstring and the unit comment is gone.

```mermaid
sequenceDiagram
  participant T as veyrs-jobs.timer
  participant R as jobs.run_due
  participant L as lock connection
  participant J as job function
  participant DB as job_runs / job_state
  T->>R: every 60 s (primary node)
  R->>DB: due_jobs (enabled modules, interval elapsed)
  loop each due job
    R->>L: pg_try_advisory_lock(hashtext('veyrs-job:'+name))
    alt lock held elsewhere
      R->>DB: job_runs status=skipped
    else got lock
      R->>J: modules.resolve(func)()
      J-->>R: result string or exception
      R->>L: pg_advisory_unlock
      R->>DB: job_runs + job_state (ok/error, consecutive_errors)
    end
  end
  R-->>T: exit 1 if any job errored
```

Code: `run_job`, `_record`, registry `modules.all_jobs` over each feature's `MODULE = ModuleSpec(jobs=(JobSpec(...),))` (`JobSpec`). Manual run: `veyrs jobs run <name> [--force]` (`run_named`, refuses a disabled module with exit 3). Health: `GET /system/jobs` (platform admin) -> `jobs.health`, stale after 3 intervals. `job_runs` retention 14 days (`VEYRS_RETENTION_JOB_RUNS_DAYS`).

### Registered jobs (41)

| Module | Job | Interval | Function | Does |
|---|---|---|---|---|
| attack_paths | `attack_paths.recompute` | 1 h | `recompute` | rebuild every tenant's attack graph |
| bizservices | `bizservices.evaluate` | 5 min | `evaluate` | evaluate due KPIs, record service health |
| bizservices | `bizservices.retention` | 1 d | `retention` | prune KPI samples and health history |
| cases | `cases.sla` | 5 min | `sla_job` | flag and escalate cases past their deadlines |
| changes | `changes.verification` | 5 min | `verification` | decide changes whose verification rescans finished |
| cloud | `cloud.collect` | 15 min | `collect_due` | collect RBAC and workloads from due clusters (read-only) |
| dashboards | `dashboards.report_schedules` | 5 min | `report_schedules` | generate scheduled reports, notify recipients |
| dashboards | `dashboards.history_retention` | 1 d | `history_retention` | delete stored reports older than 400 days |
| detection | `detection.scheduler` | 60 s | `run_due` | run due detection rules of every tenant from their watermark |
| detection | `detection.retention` | 1 h | `retention` | prune rule runs, hits, expired exceptions |
| easm | `easm.schedule` | 5 min | `schedule` | queue discovery for due authorised scopes |
| easm | `easm.cert_expiry` | 1 h | `cert_expiry` | certificate expiry alerts at 30/14/7 days |
| easm | `easm.retention` | 1 d | `retention` | prune observations and change events |
| events | `events.partitions` | 1 h | `partition_maintenance` | create day partitions 7 days ahead, drop expired |
| events | `events.retention` | 1 h | `retention` | per-tenant shorter retention; prune source stats |
| events | `events.rba_decay` | 15 min | `rba_decay` | decaying entity risk, threshold callbacks |
| events | `events.source_health` | 5 min | `source_health` | fold counters into source health, flag silent sources |
| grc | `grc.seed_library` | 1 h | `seed_library` | install/refresh the framework library on version change |
| dns_review | `dns_review.review` | 5 min | `jobs.review` | once an hour, or when asked: review the DNS questions and connections of the day; forget old findings |
| dns_review | `dns_review.lists` | 1 h | `jobs.lists` | download the address lists that are due |
| grc | `grc.collect_evidence` | 6 h | `collect_evidence` | measure scan coverage, KEV exposure, SLA, patch latency, MFA, access, logging, feeds, risk register |
| grc | `grc.lifecycle` | 1 h | `lifecycle` | expire exceptions, prune old audit packages |
| identity | `identity.collect` | 15 min | `collect_due` | collect due directories |
| intel_plus | `intel_plus.recompute` | 15 min | `recompute` | record KEV inclusions, re-score affected open findings |
| intel_plus | `intel_plus.requested` | 60 s | `requested` | run sources an administrator asked to sync now |
| sbom | `sbom.rematch` | 1 d | `rematch` | re-match SBOM subjects against OSV and NVD |
| ip_blocking | `ip_blocking.apply` | 60 s | `service.run_all` | apply, re-check and lift what is blocked on each firewall and Cloudflare connection |
| secrets_exposure | `secrets_exposure.scan` | 60 s | `scan_queued` | run queued repository scans (archive or shallow clone) |
| secrets_exposure | `secrets_exposure.sync` | 15 min | `sync_findings` | fold scanner secret findings into exposed secrets |
| sentinel | `sentinel_sweep` | 3 min | `sweep` | read WAF events, correlate, score, propose |
| sentinel | `sentinel_baseline` | 1 d | `baselines` | hour-of-week baselines |
| sentinel | `sentinel_peer` | 2 min | `peer_sync` | read the SATOM peer's coordination state |
| sentinel | `sentinel_retention` | 1 d | `retention` | delete closed incidents past retention |
| soar | `soar.executor` | 60 s | `executor` | safety net for the worker unit |
| soar | `soar.housekeeping` | 60 s | `housekeeping` | scheduled triggers, approval escalation/timeouts, retention |
| tip | `tip.feeds` | 5 min | `sync_feeds` | TAXII, MISP, CSV, STIX URL feeds with back-off |
| tip | `tip.lifecycle` | 1 h | `lifecycle` | expire indicators, decay confidence |
| ueba | `ueba.hourly` | 1 h | `hourly` | per-entity features, detectors |
| ueba | `ueba.nightly` | 1 d | `nightly` | baselines, profiles, peer groups; prune |
| xdr | `xdr.pull` | 60 s | `pull_connectors` | pull vendor alerts from connectors whose poll interval elapsed |
| xdr | `xdr.correlate` | 5 min | `correlate_all` | detections and cross-domain chains |
| xdr | `xdr.retention` | 1 d | `retention` | delete XDR signals older than 14 days |

All jobs share one oneshot with `TimeoutStartSec=900` and run serially: a slow job delays every job behind it in that minute. **Verified** (sequential loop in `run_due`).

## Module units and plugin execution

A module (`ModuleSpec`) contributes routers (guarded by `module_guard`, 404 while off), jobs, `units`, console assets and `hooks` imported by `load_hooks` in every process. Feature packages are discovered, not listed (`registry`). The switch lives in `installation_settings["modules"]`, cached 30 s per process (`is_enabled`).

| Module | Units |
|---|---|
| events | `veyrs-ingest-syslog.service`, `veyrs-ingest-worker.service` |
| sentinel | `veyrs-responder.timer` |
| soar | `veyrs-soar-worker.service` |

`module_units.sync` runs `systemctl enable --now` / `disable --now` only on a difference, reads the switch strictly (`load_state_strict`), never touches masked units. Each module unit also carries `ExecCondition=python -m veyrs modules is-enabled <key>` (`is_enabled_cli`: 0 on, 1 off, 255 unknown). Agent result handlers are a second plugin seam (`register_result_handler`).

## Background jobs in the API (`background_jobs`)

Any console write sent with `Prefer: respond-async` becomes a job of the same process (`BackgroundJobMiddleware`); `/auth/*` and `/background-jobs*` never do, nor bodies over 64 MiB or chunked bodies (`_wanted`). The middleware answers 202 with `Location: /api/v1/background-jobs/<id>`, then replays the request through the full app (`_run`).

```mermaid
stateDiagram-v2
  [*] --> queued: _create (202 to client)
  queued --> running: _run starts
  running --> succeeded: replayed status below 400
  running --> failed: status 400 or more, or exception
  running --> cancelled: checkpoint() raises JobCancelled
  queued --> interrupted: heartbeat older than 60 s (expire_stale)
  running --> interrupted: process died
  succeeded --> [*]
  failed --> [*]
  cancelled --> [*]
  interrupted --> [*]
```

| Aspect | Value | Code |
|---|---|---|
| Table | `background_jobs`, active = `queued`, `running` | `BACKGROUND_JOB_ACTIVE` |
| Heartbeat | every 3 s by one asyncio task per worker | `_tick_forever`, `_heartbeat` |
| Cancel | `POST /background-jobs/{id}/cancel` sets `cancel_requested`; same process stops at the next `checkpoint`; other process within 3 s; nothing committed | `cancel_job`, `request_stop` |
| Stale | `STALE_SECONDS=60` -> `interrupted`, checked on list/get | `expire_stale` |
| Result | up to 20 MiB stored; only the requester may fetch it | `job_result` |
| Retention | finished rows older than 14 days deleted at each new job | `_create` |
| Retry | none: a failed or interrupted job is re-submitted by the user | - |

## Scan agent

`veyrs_agent.py` runs on a host inside the scanned segment (unit: own account `veyrs-agent`, `--poll 5`, `--job-timeout 1800`, env file `/etc/veyrs-agent/agent.env` with `VEYRS_URL`, `VEYRS_AGENT_TOKEN`, `VEYRS_AGENT_ALLOW`). It refuses to start without a local allowlist (`VEYRS_AGENT_ALLOW`, or since 1.5.0 `VEYRS_AGENT_ALLOW_FILE`, which may be empty and then scans nothing).

The scanner on the VEYRS server (0.111.0, unit `veyrs-scanner.service`, compose service `scanner`) is `integrations/veyrs-agent/local_scanner.py`: every 5 s it reads `var/agent/local`, unpacks nuclei and its templates when the API stored new ones, and starts or stops one `veyrs_agent.py` per organization as its credential file appears, changes or disappears.

Standby back-off (agent 1.4.0, API 0.92+): when the organization has active scanning switched off, `POST jobs/claim` answers 403 with `X-Veyrs-Refusal: scanning-disabled` (`agent_claim`, agents.py:273-278). The agent treats it as a state, not an error (`ApiError.scanning_disabled`, which also recognises an older server's message): claims are spaced by `standby_delay` (doubling from the poll interval, capped at `MAX_STANDBY_SECONDS` = 900), heartbeats keep their 60 s pace so the agent does not turn offline, and a heartbeat reporting `active_scanning` again ends the wait. It logs once on entering and once on leaving the state. Every other API error keeps the `min(poll x 4, 120)` s back-off.

```mermaid
sequenceDiagram
  participant A as veyrs_agent main()
  participant W as JobWatchdog
  participant API as /api/v1/agents/self
  participant S as services.agents
  loop every --poll seconds
    A->>API: POST heartbeat (every 60 s, tools, version)
    API->>S: heartbeat
    A->>API: POST jobs/claim
    API->>S: claim_next (FOR UPDATE SKIP LOCKED,<br/>re-authorise tool + target)
    S-->>A: job + lease_token (lease_seconds, default 900)
    A->>A: locally_allowed(target)? build argv, no shell
    A->>W: start (extend every 120 s, kill at timeout)
    W->>API: POST jobs/{id}/lease (X-Agent-Lease)
    A->>API: POST jobs/{id}/events (stdout/stderr batches)
    A->>API: POST jobs/{id}/result (payload, scan stats)
    API->>S: verify_lease, submit_result
  end
  Note over S: hourly tick: reap_expired_leases requeues or expires
```

```mermaid
stateDiagram-v2
  [*] --> queued: queue_job (agent:write)
  queued --> leased: claim_next / _lease
  leased --> running: first event (mark_running)
  leased --> queued: lease expired, attempts left
  running --> queued: lease expired, attempts left
  running --> succeeded: submit_result
  running --> failed: fail_job / coverage below threshold
  leased --> expired: lease expired, no attempts left
  running --> expired: lease expired, no attempts left
  queued --> cancelled: cancel_job
  running --> cancelled: cancel_job
  succeeded --> [*]
  failed --> [*]
  expired --> [*]
  cancelled --> [*]
```

| Function | Role |
|---|---|
| `agent_claim` -> `claim_next` | concurrency cap `max_concurrency`; scanning switch re-checked; `FOR UPDATE SKIP LOCKED` over 20 candidates |
| `_lease`, `extend_lease` | 64-char token, `lease_expires_at = now + lease_seconds`, `attempts += 1` |
| `verify_lease` | same agent, not terminal, constant-time token compare |
| `submit_result` | 64 MiB cap; coverage check (`MIN_COVERAGE_PERCENT=80`, `MAX_ERROR_RATE=0.5`) |
| `reap_expired_leases` | requeue while `attempts < max_attempts`, else `expired` (not `failed`) |
| `mark_stale_agents_offline` | agents silent past `DEFAULT_OFFLINE_AFTER` (180 s) |
| `standby_delay` | claim back-off while scanning is disabled: `min(max(previous x 2, poll, 1), 900)` |
| `JobWatchdog` | monotonic clock; lease extension independent of scanner output |

Tables: `agent_jobs`, `agent_job_events`, `exec_agents`.

## Event ingest pipeline

```mermaid
flowchart LR
  SRC["Senders<br/>(syslog UDP/TCP :5514)"] --> RX["Receiver<br/>SenderMap.lookup (longest prefix, one tenant)"]
  RX -- "unknown / two tenants" --> DROP["dropped, counted<br/>veyrs:ev:unknown"]
  RX -- "batch 200 ms or N records" --> ST[("Redis stream<br/>veyrs:ev:org")]
  ST --> WK["Worker (group 'ingest')<br/>process_entries"]
  WK -- "commit then XACK/XDEL" --> EV[("security_events<br/>day partitions")]
  WK -- "> 5 deliveries" --> DL[("veyrs:ev:dead:org")]
  WK -. "reclaim pending > 60 s" .-> ST
  J1["events.partitions job"] -. "create 7 days ahead / drop" .-> EV
  click RX "dev-f-backend-veyrs-features-events-syslog-receiver-py.html#fn-SenderMap.lookup"
  click WK "dev-f-backend-veyrs-features-events-worker-py.html#fn-Worker.process_entries"
  click J1 "dev-f-backend-veyrs-features-events-jobs-py.html#fn-partition_maintenance"
```

Configuration (`events/config.py`): `VEYRS_SYSLOG_PORT` 5514, `VEYRS_SYSLOG_BIND` all interfaces, `VEYRS_SYSLOG_REFRESH_SECONDS` 30, `events_stream_maxlen` 20,000 entries and `events_stream_max_bytes` 256 MiB per tenant stream, `events_entry_records` 500, `VEYRS_EVENTS_WORKER_RECLAIM_MS` 60,000. Receiver: `Receiver.run`, `handle_tcp` (RFC 6587 octet counting or newline framing), `refresh`. Worker: `Worker.run_forever`, `reclaim`.

## Root-side automation: updates, certificates, module units

```mermaid
sequenceDiagram
  participant C as Console (platform admin)
  participant API as API (user veyrs)
  participant SP as /var/lib/veyrs/update-requests
  participant P as veyrs-updater.path
  participant U as veyrs-updater.sh (root)
  C->>API: POST /admin/updates/apply
  API->>SP: request_apply writes <id>.json
  P->>U: PathExistsGlob matches -> start service
  U->>U: preflight (not git checkout, newer, backup arranged)
  U->>U: download (release / upload / local / git clone)
  U->>U: verify: SHA256SUMS.sig with installed allowed_signers, git tag with the host's signers
  U->>U: backup hook, veyrs-setup.sh --yes, health check
  U->>SP: remove request, write update-status/id.json
  C->>API: GET /admin/updates (reads recent_status)
```

| Root process | Reads from the API side | Bounded by |
|---|---|---|
| veyrs-updater.sh | request JSON (version, source keyword, requester); for `source=git` the console repository via `veyrs update-git-source` (`shell_source`, base64-only lines) | signature for packages; for git only when allowed signers are set (see [security SEC-01](security.md)) |
| `veyrs tls-sync` | active `web_certificates` row, policy | fixed templates (`render`), `nginx -t`, rollback |
| `veyrs modules sync-units` | module switches | units declared in code only |

`sync-intel.sh` and `send-digest.sh` are no longer root processes: since 0.93.0 their units run as `veyrs` with the API's hardening (SEC-05, [security](security.md)); `scripts/migrate-service-user.sh` installs the two units over a node's root copies where they exist.

The updater units apply to native installations: `install.sh` installs `veyrs-updater.service` and enables `veyrs-updater.path` (install.sh:1304-1316); a git checkout is refused by the updater's preflight, and Docker installations use `veyrs-docker-updater.path` instead.

API-side producers: `request_apply`, `recent_status`, `git_source`.

## Backups

| Script | Steps | Configuration |
|---|---|---|
| veyrs-pgdump.sh | `pg_dump -Fc -Z6` as `postgres` (RLS-exempt, avoids the empty-dump trap); size floor `MIN_BYTES` 20 MB; `pg_restore --list` + canary tables `assets findings organizations users`; SHA-256; `scp` off-host + remote checksum; local retention 7 days, remote 30 | `VEYRS_DB`, `REMOTE_HOST`, `REMOTE_USER`, `REMOTE_DIR`, `KEEP_LOCAL_DAYS`, `KEEP_REMOTE_DAYS`, key `/root/.ssh/id_veyrs_backup` |
| veyrs-pgverify.sh | restore latest dump into a scratch database, compare tenant-table counts with production; RLS policies compared like with like (0.93.0): the `POLICY` entries of the archive (`pg_restore --list`) against the restored `pg_policies`, and the policies on non-partition tables live against restored, because day partitions of `security_events` are created and dropped between the dump and the check (veyrs-pgverify.sh:71-87); drop scratch | runs on the database node |
| veyrs-replcheck.sh | inactive replication slot or lag -> non-zero exit | runs on the primary database node |
| veyrs-alert.sh | journal `crit`, `VEYRS_ALERT_MAIL`, `/etc/veyrs/alert-hook`; never exits non-zero | `/etc/default/veyrs-alert` |

`install.sh` installs these units only with `--with-backup-timers` (install.sh:1506-1525), because they need the local PostgreSQL superuser and an off-host copy target. The installer never installs the scan agent's `veyrs-agent.service`; the agent is set up by hand from `integrations/veyrs-agent/` or run as the Compose `agent` profile.

Only the backup units have `OnFailure=`; no other VEYRS unit alerts on failure. Diagnostics surfaces unit state in the console instead (`judge_units`, `judge_jobs`, `judge_intel`).

## What could not be verified

- Which units are enabled on each node and whether installed unit files equal these (no host access).
- The Docker compose equivalents (`docker/`), referenced by several docstrings.
- Runtime durations (EPSS "over an hour", NVD first load) are docstring statements, not measured here.
- `veyrs-pgverify.sh` / `veyrs-replcheck.sh` thresholds beyond their headers.
