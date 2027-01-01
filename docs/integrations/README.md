---
title: Integration map
purpose: Show every system VEYRS exchanges data with, in which direction, by which mechanism, and how far each integration is implemented.
scope: Covers scanners, agents, ITSM, CMDB, threat intelligence, AI providers, mail, directories and scheduled jobs at map level; each topic has its own document. Security internals of authentication live elsewhere.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/api/v1/integrations.py, backend/veyrs/api/v1/agents.py, backend/veyrs/api/v1/cmdb.py, backend/veyrs/intel/feeds.py, backend/veyrs/services/notifications.py, backend/veyrs/api/v1/notification_admin.py, backend/veyrs/services/ai/providers.py, backend/veyrs/cli.py, integrations/, scripts/sync-intel.sh]
related: [INTEGRATIONS.md, integrations/scanners.md, integrations/threat-intel.md, integrations/itsm-and-webhooks.md, integrations/agent.md, integrations/notifications.md, integrations/automation.md, integrations/extending.md]
---

# Integration map

VEYRS talks to the outside world in three ways:

- **It receives.** Scanner exports uploaded over the API, results posted by execution agents, signed ITSM webhooks.
- **It pulls.** Threat-intelligence feeds, scanner consoles, CMDB sources, ITSM issue status.
- **It pushes.** Tickets to ITSM systems, runbooks to Confluence, signed outbound webhooks (0.93.0), prompts to AI models, mail to SMTP.

Nothing runs on its own except the systemd timers (or their container twins) described in [Automation](automation.md). Every pull connector is created **disabled or inert** and does nothing until an operator names what it may touch.

## Diagram

```mermaid
flowchart LR
  subgraph EXT_IN["Inbound sources"]
    SCAN["Scanner exports"]
    CONSOLE["Nessus / Tenable consoles"]
    CMDB["CMDB: file, JSON API, NetBox"]
    FEEDS["NVD, EPSS, KEV, CWE"]
    LDAPX["LDAP / RADIUS / OIDC"]
  end
  subgraph VEYRS["VEYRS"]
    API["API (FastAPI)"]
    IMP["Importers + dedupe"]
    SYNC["veyrs-intel-sync tick"]
    DIG["veyrs-digest tick"]
    WF["Workflow + SLA + autoticket"]
    GW["AI gateway"]
    DB[("PostgreSQL")]
  end
  subgraph AGENT_BOX["Network segment"]
    AGENT["veyrs-agent"]
  end
  subgraph EXT_OUT["Outbound targets"]
    ITSM["ServiceNow / Jira / webhook"]
    CONF["Confluence"]
    SMTP["SMTP relay"]
    LLM["Ollama / OpenAI / Anthropic / Gemini"]
    HOOK["Outbound webhook receivers"]
  end
  SCAN -->|"upload"| API
  API --> IMP --> DB
  CONSOLE -->|"pull export"| API
  CMDB -->|"pull or upload"| API
  FEEDS -->|"HTTPS GET"| SYNC --> DB
  LDAPX -->|"sign-in"| API
  AGENT -->|"claim, events, result"| API
  API -->|"job offered at claim"| AGENT
  DB --> WF
  SYNC -->|"run-sla"| WF
  SYNC -->|"dispatch: signed POST"| HOOK
  DIG --> DB
  WF -->|"notification rows"| DB
  DIG -->|"dispatch"| SMTP
  API -->|"push ticket"| ITSM
  ITSM -->|"signed inbound webhook"| API
  API -->|"publish article"| CONF
  API --> GW -->|"policy-checked prompt"| LLM
```

**Legend.** Rectangles are services or external systems; the cylinder is PostgreSQL; arrows show the direction of the initiating request and are labelled with the mechanism. The hourly tick's maintenance step dispatches queued notifications, outbound webhooks included. "Job offered at claim" means the agent polls; VEYRS never connects to an agent. Boxes in `EXT_IN` feed data in, boxes in `EXT_OUT` receive data from VEYRS; ITSM appears in both because the inbound webhook is a separate path.

## Integration inventory

| Integration | Direction | Mechanism | Document | Status |
|---|---|---|---|---|
| Scanner file import, 29 parser names (ARTEX, Nessus, Qualys, Greenbone/OpenVAS, nmap, CSV, JSON, SARIF, CodeQL, Trivy, Grype, Semgrep, Bandit, Gitleaks, Checkov, Nuclei, ZAP, npm audit, pip-audit, Dependabot, Prowler, SonarQube, TruffleHog, Dependency-Track, Dependency-Check, tfsec, kube-bench, trivy k8s; `services/importers/parsers.py:572-591`; the EASM module registers one more, see [Agent](agent.md#tools-the-reference-runner-ships)) | in | `POST /integrations/imports` multipart | [Scanners](scanners.md) | Verified |
| Scanner pull connectors (Nessus, Tenable.io, Tenable SC) | in, pull | `/integrations/scanners/*` | [Scanners](scanners.md#scanner-connectors-pull) | Implemented |
| Host inventory harvested from a Nessus export | in | second read of the same bytes | [Scanners](scanners.md#host-inventory-from-a-scan-report) | Implemented |
| Execution agent (nuclei) | in, agent polls | `/agents/self/*` with `X-Agent-Token` | [Agent](agent.md) | Verified |
| Execution agent tools nmap, trivy, zap, semgrep, and the built-in `easm` engine (module `easm`) | in, agent polls | same | [Agent](agent.md#tools-the-reference-runner-ships) | Implemented |
| Agent installed-software inventory | in | `POST /agents/self/inventory` | [Agent](agent.md#inventory-reporting) | Implemented |
| SATOM installed-software report (0.79.0) | in | inventory-only agent, `/satom-link` | [Agent](agent.md#satom-connection-0790) | Implemented |
| CMDB asset sources: `file`, `http_json`, `netbox` | in, pull or upload | `/asset-sources/*` | [ITSM and webhooks](itsm-and-webhooks.md#cmdb-and-asset-sources) | Verified |
| Team import from NetBox tenants and LDAP groups | in | `/teams/import/*` | [ITSM and webhooks](itsm-and-webhooks.md#team-import) | Implemented |
| Fleet collector and `import-inventory` CLI | in | JSON file | [ITSM and webhooks](itsm-and-webhooks.md#fleet-collector) | Implemented |
| ITSM push: ServiceNow, Jira Cloud and Data Center, generic webhook | out | `/integrations/connectors/*` | [ITSM and webhooks](itsm-and-webhooks.md) | Implemented |
| ITSM status poll | out, pull | hourly tick (own interval), `POST /integrations/connectors/{id}/pull` | [ITSM and webhooks](itsm-and-webhooks.md#status-pull) | Implemented |
| ITSM inbound webhook | in | `POST /integrations/itsm/{org}/{connector}/inbound`, HMAC | [ITSM and webhooks](itsm-and-webhooks.md#inbound-webhook) | Implemented |
| External ticketing mode | out | `PUT /ticketing` | [ITSM and webhooks](itsm-and-webhooks.md#external-ticketing-mode) | Implemented |
| Confluence runbook publishing | out | `POST /knowledge/{id}/publish` | [ITSM and webhooks](itsm-and-webhooks.md#confluence) | Implemented |
| Threat feeds NVD, EPSS, CISA KEV, MITRE CWE | in, pull | `veyrs sync-*`, intel tick (every minute since 0.59.0, hourly work), console refresh `/admin/intel-refresh` | [Threat intelligence](threat-intel.md) | Verified |
| Threat sources RSS, Atom, JSON, MISP, OpenCTI | in | source registry plus `POST /intel/articles` | [Threat intelligence](threat-intel.md#threat-sources-and-articles) | Partial |
| Intelligence+ sources (GHSA, OSV, Exploit-DB, Metasploit, VulnCheck KEV, Fortinet PSIRT, Microsoft MSRC, Red Hat, CISA ICS; module `intel_plus`, default on) | in, pull | module jobs, `/intel/feed-sources/*` | [Intelligence+](../functional/intel-plus.md) | Implemented |
| TIP feeds (STIX/TAXII, MISP, CSV; module `tip`) | in, pull | module jobs, `/tip/*` | [TIP](../functional/threat-intelligence-platform.md) | Implemented |
| Vendor advisories pasted or typed by hand (0.63.0) | in | `/advisories/*` | [Threat intelligence](../functional/threat-intelligence.md#vendor-advisories-0630) | Implemented |
| XDR pull connectors: Microsoft Defender XDR, CrowdStrike Falcon, Wazuh indexer (module `xdr`) | in, pull | job `xdr.pull`, `/xdr/connectors/*` | [XDR](../functional/xdr.md) | Implemented; Wazuh verified live 2026-12-19 per that page |
| Identity collectors (LDAP and Microsoft Graph; module `identity`) | in, pull | job `identity.collect`, `/identity/*` | [Identity exposure](../functional/identity-exposure.md) | Implemented |
| Cloud and container collectors (module `cloud`) | in, pull | job `cloud.collect`, `/cloud/*` | [Cloud security](../functional/cloud-security.md) | Implemented |
| FortiGate and FortiWeb (module `sentinel`) | in and out | Sentinel jobs and responder | [Sentinel](../functional/sentinel.md) | Implemented |
| AI providers `ollama`, `openai`, `openai_compatible`, `anthropic`, `gemini`, `deterministic` | out | `services/ai/gateway.invoke` | [Notifications and AI](notifications.md#ai-providers) | Verified |
| E-mail through SMTP | out | `smtplib`, STARTTLS | [Notifications and AI](notifications.md#e-mail) | Implemented |
| In-app notifications | internal | `notifications` rows | [Notifications and AI](notifications.md#channels) | Verified |
| Telegram | out, sign-in codes only | `security/mfa_delivery.py` | [Notifications and AI](notifications.md#telegram) | Partial |
| Outbound webhooks (0.93.0) | out | `/notifications/webhooks`; workflow `notify` step with the `webhook` channel, sent by the notification dispatcher, HMAC-SHA256 signed | [Notifications and digest](../functional/notifications-digest.md#outbound-webhooks) | Implemented |
| Slack | none | no transport; the workflow builder does not offer it | [Notifications and AI](notifications.md#outbound-webhooks-and-slack) | Planned |
| Daily digest | out | `veyrs digest`, hourly tick | [Notifications and AI](notifications.md#daily-digest) | Verified |
| LDAP, RADIUS, OIDC sign-in | in | `/ldap`, `/radius`, `/oidc`, `/auth/oidc/*` | [Security docs](../SECURITY.md) | Implemented |
| Prometheus scrape of `/metrics` | out, scraped | text exposition on the API itself, `Authorization: Bearer <VEYRS_METRICS_TOKEN>` (a wrong or missing token gets `404`; `main.py:140-164`); the container console answers `404` on `/metrics` (`docker/console.conf:184`), so a scrape goes to the API port | [Architecture](../ARCHITECTURE.md) | Implemented |
| Scheduled jobs (timers, CLI) | internal | systemd or `docker/tick.sh` | [Automation](automation.md) | Verified |
| Plugins | none | there is no plugin loader; optional modules (0.47.0) are in-tree feature packages under `backend/veyrs/features/`, switched on and off, not installed | [Extending](extending.md), [Modules](../functional/modules.md) | Planned |

**How Status was assigned.** `Verified` means the code path was read and either observed on the running node on 2026-11-17 (timers, feed runs, the agent, a NetBox source, AI providers, the digest) or covered by a test that was read. `Implemented` means read in code and covered only by tests or by nothing observable on that node (no ITSM connector or scanner connector was configured there). `Partial` means only part of the integration exists in code; the linked document says what works and what does not.

## Rules every integration shares

1. **Credentials are encrypted at rest** (Fernet envelope, `security/secrets.py`) and never returned by any response schema. Responses carry `credentials_set: true` instead.
2. **Connectors are created inert.** Scanner connectors default `is_enabled=false` and an empty `allowed_scans` means "may pull nothing". CMDB sources refuse to sync while disabled. The agent's empty allowlist means "may scan nothing".
3. **Absence is evidence, not proof.** Scanners and sources that stop reporting something do not delete it, and a finding closes only after a number of consecutive absences from the same scan test on an asset that run covered, because a host switched off during a scan looks the same as a patched one (`services/engagements.py`, `DEFAULT_ABSENCE_THRESHOLD`; [Scanners](scanners.md#reimport-closure)).
4. **An external system cannot close a security finding.** ITSM status is advisory unless an operator opts in per connector, and then it only moves a ticket through the ticket state machine.
5. **Everything is audited.** Connector create, update and delete, outbound webhook changes (`webhook.*`), imports, agent job queue and finish, feed-schedule changes, digest policy changes and digest sends from the console (`digest.policy`, `digest.send`) all write `audit` rows. The hourly digest run writes `notifications` rows, not audit rows.

## Where the live node stood on 2026-11-17

These are observations, not configuration advice.

| Check | Result |
|---|---|
| `veyrs-intel-sync.timer`, `veyrs-digest.timer` | active (at 0.39.1 both were hourly; the intel timer has woken every minute since 0.59.0), last run within the hour |
| `GET /intel/health` | NVD, EPSS and KEV `ok`, ages 5 to 6 hours |
| Agent `veyrs-agent.service` | running, one agent `idle`, one tool (`nuclei`) enabled |
| Active scanning switch (`GET /scanning`) | disabled for the organization: no new jobs can be queued or claimed |
| ITSM connectors, scanner connectors | none configured |
| CMDB sources | one NetBox source, enabled |
| Digest | enabled, channel `in_app` only |
