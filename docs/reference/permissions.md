---
title: Permissions and built-in roles
purpose: The RBAC vocabulary and what each built-in role grants, generated from the code.
scope: Permission strings, wildcard expansion and the role matrix. Team scope (row filtering) is in the security docs.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py, backend/veyrs/security/permissions.py, backend/veyrs/security/role_guide.py]
related: [SECURITY.md, api/reference/README.md]
---

# Permissions and built-in roles

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.


A permission is `<resource>:<action>`. **52 resources** × **4 actions** = 208 permissions, plus the wildcard `*:*`. Routes declare what they need with `require("resource:action")`; an unknown string raises at import time (`backend/veyrs/security/deps.py`).

## Resources

| Resource | Permissions |
|---|---|
| `organization` | `organization:read`, `organization:write`, `organization:delete`, `organization:admin` |
| `user` | `user:read`, `user:write`, `user:delete`, `user:admin` |
| `team` | `team:read`, `team:write`, `team:delete`, `team:admin` |
| `role` | `role:read`, `role:write`, `role:delete`, `role:admin` |
| `apikey` | `apikey:read`, `apikey:write`, `apikey:delete`, `apikey:admin` |
| `audit` | `audit:read`, `audit:write`, `audit:delete`, `audit:admin` |
| `asset` | `asset:read`, `asset:write`, `asset:delete`, `asset:admin` |
| `product` | `product:read`, `product:write`, `product:delete`, `product:admin` |
| `vulnerability` | `vulnerability:read`, `vulnerability:write`, `vulnerability:delete`, `vulnerability:admin` |
| `finding` | `finding:read`, `finding:write`, `finding:delete`, `finding:admin` |
| `cve` | `cve:read`, `cve:write`, `cve:delete`, `cve:admin` |
| `risk` | `risk:read`, `risk:write`, `risk:delete`, `risk:admin` |
| `riskprofile` | `riskprofile:read`, `riskprofile:write`, `riskprofile:delete`, `riskprofile:admin` |
| `riskregister` | `riskregister:read`, `riskregister:write`, `riskregister:delete`, `riskregister:admin` |
| `ticket` | `ticket:read`, `ticket:write`, `ticket:delete`, `ticket:admin` |
| `sla` | `sla:read`, `sla:write`, `sla:delete`, `sla:admin` |
| `escalation` | `escalation:read`, `escalation:write`, `escalation:delete`, `escalation:admin` |
| `workflow` | `workflow:read`, `workflow:write`, `workflow:delete`, `workflow:admin` |
| `intel` | `intel:read`, `intel:write`, `intel:delete`, `intel:admin` |
| `document` | `document:read`, `document:write`, `document:delete`, `document:admin` |
| `knowledge` | `knowledge:read`, `knowledge:write`, `knowledge:delete`, `knowledge:admin` |
| `compliance` | `compliance:read`, `compliance:write`, `compliance:delete`, `compliance:admin` |
| `evidence` | `evidence:read`, `evidence:write`, `evidence:delete`, `evidence:admin` |
| `report` | `report:read`, `report:write`, `report:delete`, `report:admin` |
| `importer` | `importer:read`, `importer:write`, `importer:delete`, `importer:admin` |
| `notification` | `notification:read`, `notification:write`, `notification:delete`, `notification:admin` |
| `ai` | `ai:read`, `ai:write`, `ai:delete`, `ai:admin` |
| `settings` | `settings:read`, `settings:write`, `settings:delete`, `settings:admin` |
| `agent` | `agent:read`, `agent:write`, `agent:delete`, `agent:admin` |
| `platform` | `platform:read`, `platform:write`, `platform:delete`, `platform:admin` |
| `event` | `event:read`, `event:write`, `event:delete`, `event:admin` |
| `detection` | `detection:read`, `detection:write`, `detection:delete`, `detection:admin` |
| `case` | `case:read`, `case:write`, `case:delete`, `case:admin` |
| `sentinel` | `sentinel:read`, `sentinel:write`, `sentinel:delete`, `sentinel:admin` |
| `easm` | `easm:read`, `easm:write`, `easm:delete`, `easm:admin` |
| `attackpath` | `attackpath:read`, `attackpath:write`, `attackpath:delete`, `attackpath:admin` |
| `bizservice` | `bizservice:read`, `bizservice:write`, `bizservice:delete`, `bizservice:admin` |
| `tip` | `tip:read`, `tip:write`, `tip:delete`, `tip:admin` |
| `hunt` | `hunt:read`, `hunt:write`, `hunt:delete`, `hunt:admin` |
| `ueba` | `ueba:read`, `ueba:write`, `ueba:delete`, `ueba:admin` |
| `sbom` | `sbom:read`, `sbom:write`, `sbom:delete`, `sbom:admin` |
| `cloud` | `cloud:read`, `cloud:write`, `cloud:delete`, `cloud:admin` |
| `identity` | `identity:read`, `identity:write`, `identity:delete`, `identity:admin` |
| `secretexposure` | `secretexposure:read`, `secretexposure:write`, `secretexposure:delete`, `secretexposure:admin` |
| `soar` | `soar:read`, `soar:write`, `soar:delete`, `soar:admin` |
| `remediation` | `remediation:read`, `remediation:write`, `remediation:delete`, `remediation:admin` |
| `change` | `change:read`, `change:write`, `change:delete`, `change:admin` |
| `grc` | `grc:read`, `grc:write`, `grc:delete`, `grc:admin` |
| `dashboard` | `dashboard:read`, `dashboard:write`, `dashboard:delete`, `dashboard:admin` |
| `xdr` | `xdr:read`, `xdr:write`, `xdr:delete`, `xdr:admin` |
| `ipblock` | `ipblock:read`, `ipblock:write`, `ipblock:delete`, `ipblock:admin` |
| `dnsreview` | `dnsreview:read`, `dnsreview:write`, `dnsreview:delete`, `dnsreview:admin` |

## Built-in roles

Somebody with several roles has the permissions of all of them. A role limited to a team reaches only that team's assets, findings and tickets. The permissions of a module do nothing while the module is off. In the Docs Center, the (i) beside a role shows its whole section.

| Role | Identifier | Description | Permissions |
|---|---|---|---|
| Organization Administrator | `org-admin` | Full control inside one organization, including RBAC and settings. | all |
| Platform Administrator | `platform-admin` | The installation-wide pages: software update, installed software, network access, trust store, web certificate. Effective only in the organization VEYRS was installed for. | 1 |
| Security Manager | `security-manager` | Owns risk posture: triage, risk profiles, SLA policy, escalation. | 69 |
| Security Engineer | `security-engineer` | Day-to-day triage and remediation work on findings and tickets. | 37 |
| SOC Analyst | `soc-analyst` | Investigates events, alerts and cases; hunts; manages indicators. Sees Sentinel actions but can neither propose nor approve one. | 26 |
| Detection Engineer | `detection-engineer` | Writes, tests, approves and tunes detection rules and playbooks. | 19 |
| Sentinel Approver | `sentinel-approver` | Approves or rejects proposed Sentinel response actions. Approval is an input to the 13 controls, never a way around them. | 7 |
| IP Blocker | `ip-blocker` | Sees, blocks and unblocks addresses on the FortiGates and at Cloudflare. Nothing else: combine it with another role for the rest of the console. | 2 |
| DNS Reviewer | `dns-reviewer` | Sees which names and addresses each device asked for, and decides what is fine. Nothing else: combine it with another role for the rest of the console. | 2 |
| Team Lead | `team-lead` | Accountable for their team's queue and SLA compliance. | 14 |
| Asset Owner | `asset-owner` | Business owner of assets: keeps their details current and follows their tickets. | 11 |
| Compliance Officer | `compliance-officer` | Control mapping, evidence collection and audit readiness. | 21 |
| Executive / CISO | `executive` | Read-only executive view plus formal risk acceptance. | 22 |
| Auditor | `auditor` | Immutable read across evidence and audit trail. No writes at all. | 19 |
| Service Account | `service-account` | Machine identity for importers and ITSM webhooks. | 11 |
| Read Only | `read-only` | Baseline visibility with no mutation rights. | 11 |

### Organization Administrator

Full control inside one organization, including RBAC and settings. Its identifier is `org-admin`.

**Can**

- Triage findings: assign them and change their state, one or many at once
- Re-score a finding in the CVSS calculator, and request or decide a formal risk acceptance (API; nobody approves their own request)
- Accept a risk with the button on the finding, and re-score every open finding
- Create and edit assets, one or many at once, and import an inventory file
- Delete assets
- Manage asset groups
- Import scanner reports, run a configured source or scanner, and manage engagements
- Add, change and delete asset sources and scanner connections
- Create tickets, move them and comment on them
- Set automatic ticket creation and the ITSM connections
- Start and cancel scans
- Enrol scan agents and choose what they may run
- Create and edit SLA policies and upgrade path rules
- Delete SLA policies
- Create escalation ladders
- Create risk profiles
- Create and edit workflows
- Add and edit entries of the risk register
- Remove entries of the risk register
- Record how controls are met and run compliance assessments
- Attach evidence to controls
- Write policies, run control assessments and keep treatment plans
- Add and edit documents
- Write and publish knowledge articles
- Write remediation guidance and scripts, and review scripts
- Open change requests and carry them through
- Open and work cases
- Send in security events
- Write, test, enable and tune detection rules
- Write, publish and run playbooks
- Run threat hunts
- Manage threat indicators
- Review behaviour anomalies
- Work attack chains and pull from XDR connections
- Propose, approve, reject and roll back Sentinel actions
- Block and unblock IP addresses on the FortiGates and at Cloudflare
- Connect the firewalls and Cloudflare zones that block addresses, set what may never be blocked, and write WAF rules at Cloudflare
- See which names and addresses each device asked for (private: every look is written down)
- Decide in the DNS review what is fine or never allowed, and open alerts from it
- Mark countries for the DNS review and name the company's DNS servers
- Run external scans inside authorized scopes and turn hosts into assets
- Recalculate attack paths and add relationships
- Create and edit business services
- Import software bills of materials
- Import and analyse cloud and container posture
- Collect from configured directories and review identity detections
- Scan for exposed secrets and review them
- Create and edit dashboards
- Ask the AI assistant
- Read the audit log
- Create and edit users and set their passwords
- Create and edit teams and their members
- Create roles, and limit a user to some teams
- Issue API keys
- Change the organization's settings: sign-in, passwords, two-factor, scanning, ticketing
- Choose the AI providers and what they may receive
- Manage webhooks, notification texts and the digest
- Open the installation-wide pages (only in the organization VEYRS was installed for)

**Permissions:** every one (`*:*`), so it also reads everything in its organization.

### Platform Administrator

The installation-wide pages: software update, installed software, network access, trust store, web certificate. Effective only in the organization VEYRS was installed for. Its identifier is `platform-admin`.

**Can**

- Open the installation-wide pages (only in the organization VEYRS was installed for)

**Cannot**

- Triage findings: assign them and change their state, one or many at once
- Re-score a finding in the CVSS calculator, and request or decide a formal risk acceptance (API; nobody approves their own request)
- Accept a risk with the button on the finding, and re-score every open finding
- Create and edit assets, one or many at once, and import an inventory file
- Delete assets
- Import scanner reports, run a configured source or scanner, and manage engagements
- Add, change and delete asset sources and scanner connections
- Create tickets, move them and comment on them
- Start and cancel scans
- Create and edit SLA policies and upgrade path rules
- Read the audit log
- Create and edit users and set their passwords
- Create roles, and limit a user to some teams
- Change the organization's settings: sign-in, passwords, two-factor, scanning, ticketing

**Only reads:** nothing. Give this role together with another one.

**Permissions (1):** `platform:admin`

### Security Manager

Owns risk posture: triage, risk profiles, SLA policy, escalation. Its identifier is `security-manager`.

**Can**

- Triage findings: assign them and change their state, one or many at once
- Re-score a finding in the CVSS calculator, and request or decide a formal risk acceptance (API; nobody approves their own request)
- Create and edit assets, one or many at once, and import an inventory file
- Import scanner reports, run a configured source or scanner, and manage engagements
- Create tickets, move them and comment on them
- Set automatic ticket creation and the ITSM connections
- Start and cancel scans
- Create and edit SLA policies and upgrade path rules
- Create escalation ladders
- Create risk profiles
- Create and edit workflows
- Add and edit entries of the risk register
- Remove entries of the risk register
- Write remediation guidance and scripts, and review scripts
- Open change requests and carry them through
- Run external scans inside authorized scopes and turn hosts into assets
- Recalculate attack paths and add relationships
- Create and edit business services
- Import software bills of materials
- Import and analyse cloud and container posture
- Collect from configured directories and review identity detections
- Scan for exposed secrets and review them
- Create and edit dashboards
- Ask the AI assistant
- Read the audit log

**Cannot**

- Accept a risk with the button on the finding, and re-score every open finding
- Delete assets
- Add, change and delete asset sources and scanner connections
- Create and edit users and set their passwords
- Create roles, and limit a user to some teams
- Change the organization's settings: sign-in, passwords, two-factor, scanning, ticketing

**Only reads:** CVEs, Sentinel, XDR, behaviour anomalies, cases, compliance, detections, evidence, governance, playbooks, reports, security events, teams, threat hunts, threat indicators, threat intel, users, vulnerabilities.

**Permissions (69):** `agent:read`, `agent:write`, `ai:read`, `ai:write`, `asset:read`, `asset:write`, `attackpath:read`, `attackpath:write`, `audit:read`, `bizservice:read`, `bizservice:write`, `case:read`, `change:read`, `change:write`, `cloud:read`, `cloud:write`, `compliance:read`, `cve:read`, `dashboard:read`, `dashboard:write`, `detection:read`, `easm:read`, `easm:write`, `escalation:read`, `escalation:write`, `event:read`, `evidence:read`, `finding:read`, `finding:write`, `grc:read`, `hunt:read`, `identity:read`, `identity:write`, `importer:read`, `importer:write`, `intel:read`, `product:read`, `product:write`, `remediation:read`, `remediation:write`, `report:read`, `report:write`, `risk:read`, `risk:write`, `riskprofile:read`, `riskprofile:write`, `riskregister:delete`, `riskregister:read`, `riskregister:write`, `sbom:read`, `sbom:write`, `secretexposure:read`, `secretexposure:write`, `sentinel:read`, `sla:read`, `sla:write`, `soar:read`, `team:read`, `ticket:admin`, `ticket:read`, `ticket:write`, `tip:read`, `ueba:read`, `user:read`, `vulnerability:read`, `vulnerability:write`, `workflow:read`, `workflow:write`, `xdr:read`

### Security Engineer

Day-to-day triage and remediation work on findings and tickets. Its identifier is `security-engineer`.

**Can**

- Triage findings: assign them and change their state, one or many at once
- Create and edit assets, one or many at once, and import an inventory file
- Create tickets, move them and comment on them
- Start and cancel scans
- Add and edit documents
- Write remediation guidance and scripts, and review scripts
- Open change requests and carry them through
- Import software bills of materials
- Scan for exposed secrets and review them
- Ask the AI assistant

**Cannot**

- Re-score a finding in the CVSS calculator, and request or decide a formal risk acceptance (API; nobody approves their own request)
- Accept a risk with the button on the finding, and re-score every open finding
- Delete assets
- Import scanner reports, run a configured source or scanner, and manage engagements
- Add, change and delete asset sources and scanner connections
- Create and edit SLA policies and upgrade path rules
- Read the audit log
- Create and edit users and set their passwords
- Create roles, and limit a user to some teams
- Change the organization's settings: sign-in, passwords, two-factor, scanning, ticketing

**Only reads:** CVEs, SLA policies, attack paths, cases, cloud posture, compliance, dashboards, external exposure, identity exposure, knowledge articles, reports, risk register, risk scores, teams, threat intel, vulnerabilities.

**Permissions (37):** `agent:read`, `agent:write`, `ai:read`, `asset:read`, `asset:write`, `attackpath:read`, `case:read`, `change:read`, `change:write`, `cloud:read`, `compliance:read`, `cve:read`, `dashboard:read`, `document:read`, `document:write`, `easm:read`, `finding:read`, `finding:write`, `identity:read`, `intel:read`, `knowledge:read`, `product:read`, `remediation:read`, `remediation:write`, `report:read`, `risk:read`, `riskregister:read`, `sbom:read`, `sbom:write`, `secretexposure:read`, `secretexposure:write`, `sla:read`, `team:read`, `ticket:read`, `ticket:write`, `vulnerability:read`, `vulnerability:write`

### SOC Analyst

Investigates events, alerts and cases; hunts; manages indicators. Sees Sentinel actions but can neither propose nor approve one. Its identifier is `soc-analyst`.

**Can**

- Open and work cases
- Send in security events
- Run threat hunts
- Manage threat indicators
- Ask the AI assistant

**Cannot**

- Triage findings: assign them and change their state, one or many at once
- Re-score a finding in the CVSS calculator, and request or decide a formal risk acceptance (API; nobody approves their own request)
- Accept a risk with the button on the finding, and re-score every open finding
- Create and edit assets, one or many at once, and import an inventory file
- Delete assets
- Import scanner reports, run a configured source or scanner, and manage engagements
- Add, change and delete asset sources and scanner connections
- Create tickets, move them and comment on them
- Start and cancel scans
- Create and edit SLA policies and upgrade path rules
- Read the audit log
- Create and edit users and set their passwords
- Create roles, and limit a user to some teams
- Change the organization's settings: sign-in, passwords, two-factor, scanning, ticketing

**Only reads:** CVEs, Sentinel, XDR, assets, attack paths, behaviour anomalies, business services, dashboards, detections, external exposure, findings, identity exposure, playbooks, reports, teams, threat intel, vulnerabilities.

**Permissions (26):** `ai:read`, `asset:read`, `attackpath:read`, `bizservice:read`, `case:read`, `case:write`, `cve:read`, `dashboard:read`, `detection:read`, `easm:read`, `event:read`, `event:write`, `finding:read`, `hunt:read`, `hunt:write`, `identity:read`, `intel:read`, `report:read`, `sentinel:read`, `soar:read`, `team:read`, `tip:read`, `tip:write`, `ueba:read`, `vulnerability:read`, `xdr:read`

### Detection Engineer

Writes, tests, approves and tunes detection rules and playbooks. Its identifier is `detection-engineer`.

**Can**

- Write, test, enable and tune detection rules
- Write, publish and run playbooks
- Run threat hunts
- Manage threat indicators
- Review behaviour anomalies
- Work attack chains and pull from XDR connections

**Cannot**

- Triage findings: assign them and change their state, one or many at once
- Re-score a finding in the CVSS calculator, and request or decide a formal risk acceptance (API; nobody approves their own request)
- Accept a risk with the button on the finding, and re-score every open finding
- Create and edit assets, one or many at once, and import an inventory file
- Delete assets
- Import scanner reports, run a configured source or scanner, and manage engagements
- Add, change and delete asset sources and scanner connections
- Create tickets, move them and comment on them
- Start and cancel scans
- Create and edit SLA policies and upgrade path rules
- Read the audit log
- Create and edit users and set their passwords
- Create roles, and limit a user to some teams
- Change the organization's settings: sign-in, passwords, two-factor, scanning, ticketing

**Only reads:** CVEs, Sentinel, assets, cases, dashboards, security events, threat intel.

**Permissions (19):** `asset:read`, `case:read`, `cve:read`, `dashboard:read`, `detection:read`, `detection:write`, `event:read`, `hunt:read`, `hunt:write`, `intel:read`, `sentinel:read`, `soar:read`, `soar:write`, `tip:read`, `tip:write`, `ueba:read`, `ueba:write`, `xdr:read`, `xdr:write`

### Sentinel Approver

Approves or rejects proposed Sentinel response actions. Approval is an input to the 13 controls, never a way around them. Its identifier is `sentinel-approver`.

**Can**

- Propose, approve, reject and roll back Sentinel actions

**Cannot**

- Triage findings: assign them and change their state, one or many at once
- Re-score a finding in the CVSS calculator, and request or decide a formal risk acceptance (API; nobody approves their own request)
- Accept a risk with the button on the finding, and re-score every open finding
- Create and edit assets, one or many at once, and import an inventory file
- Delete assets
- Import scanner reports, run a configured source or scanner, and manage engagements
- Add, change and delete asset sources and scanner connections
- Create tickets, move them and comment on them
- Start and cancel scans
- Create and edit SLA policies and upgrade path rules
- Read the audit log
- Create and edit users and set their passwords
- Create roles, and limit a user to some teams
- Change the organization's settings: sign-in, passwords, two-factor, scanning, ticketing

**Only reads:** assets, cases, dashboards, findings, security events.

**Permissions (7):** `asset:read`, `case:read`, `dashboard:read`, `event:read`, `finding:read`, `sentinel:read`, `sentinel:write`

### IP Blocker

Sees, blocks and unblocks addresses on the FortiGates and at Cloudflare. Nothing else: combine it with another role for the rest of the console. Its identifier is `ip-blocker`.

**Can**

- Block and unblock IP addresses on the FortiGates and at Cloudflare

**Cannot**

- Triage findings: assign them and change their state, one or many at once
- Re-score a finding in the CVSS calculator, and request or decide a formal risk acceptance (API; nobody approves their own request)
- Accept a risk with the button on the finding, and re-score every open finding
- Create and edit assets, one or many at once, and import an inventory file
- Delete assets
- Import scanner reports, run a configured source or scanner, and manage engagements
- Add, change and delete asset sources and scanner connections
- Create tickets, move them and comment on them
- Start and cancel scans
- Create and edit SLA policies and upgrade path rules
- Read the audit log
- Create and edit users and set their passwords
- Create roles, and limit a user to some teams
- Change the organization's settings: sign-in, passwords, two-factor, scanning, ticketing

**Only reads:** nothing. Give this role together with another one.

**Permissions (2):** `ipblock:read`, `ipblock:write`

### DNS Reviewer

Sees which names and addresses each device asked for, and decides what is fine. Nothing else: combine it with another role for the rest of the console. Its identifier is `dns-reviewer`.

**Can**

- See which names and addresses each device asked for (private: every look is written down)
- Decide in the DNS review what is fine or never allowed, and open alerts from it

**Cannot**

- Triage findings: assign them and change their state, one or many at once
- Re-score a finding in the CVSS calculator, and request or decide a formal risk acceptance (API; nobody approves their own request)
- Accept a risk with the button on the finding, and re-score every open finding
- Create and edit assets, one or many at once, and import an inventory file
- Delete assets
- Import scanner reports, run a configured source or scanner, and manage engagements
- Add, change and delete asset sources and scanner connections
- Create tickets, move them and comment on them
- Start and cancel scans
- Create and edit SLA policies and upgrade path rules
- Read the audit log
- Create and edit users and set their passwords
- Create roles, and limit a user to some teams
- Change the organization's settings: sign-in, passwords, two-factor, scanning, ticketing

**Only reads:** nothing. Give this role together with another one.

**Permissions (2):** `dnsreview:read`, `dnsreview:write`

### Team Lead

Accountable for their team's queue and SLA compliance. Its identifier is `team-lead`.

**Can**

- Triage findings: assign them and change their state, one or many at once
- Create tickets, move them and comment on them

**Cannot**

- Re-score a finding in the CVSS calculator, and request or decide a formal risk acceptance (API; nobody approves their own request)
- Accept a risk with the button on the finding, and re-score every open finding
- Create and edit assets, one or many at once, and import an inventory file
- Delete assets
- Import scanner reports, run a configured source or scanner, and manage engagements
- Add, change and delete asset sources and scanner connections
- Start and cancel scans
- Create and edit SLA policies and upgrade path rules
- Read the audit log
- Create and edit users and set their passwords
- Create roles, and limit a user to some teams
- Change the organization's settings: sign-in, passwords, two-factor, scanning, ticketing

**Only reads:** CVEs, SLA policies, assets, escalation ladders, reports, risk register, risk scores, teams, vulnerabilities.

**Permissions (14):** `asset:read`, `cve:read`, `escalation:read`, `finding:read`, `finding:write`, `product:read`, `report:read`, `risk:read`, `riskregister:read`, `sla:read`, `team:read`, `ticket:read`, `ticket:write`, `vulnerability:read`

### Asset Owner

Business owner of assets: keeps their details current and follows their tickets. Its identifier is `asset-owner`.

**Can**

- Create and edit assets, one or many at once, and import an inventory file
- Create tickets, move them and comment on them

**Cannot**

- Triage findings: assign them and change their state, one or many at once
- Re-score a finding in the CVSS calculator, and request or decide a formal risk acceptance (API; nobody approves their own request)
- Accept a risk with the button on the finding, and re-score every open finding
- Delete assets
- Import scanner reports, run a configured source or scanner, and manage engagements
- Add, change and delete asset sources and scanner connections
- Start and cancel scans
- Create and edit SLA policies and upgrade path rules
- Read the audit log
- Create and edit users and set their passwords
- Create roles, and limit a user to some teams
- Change the organization's settings: sign-in, passwords, two-factor, scanning, ticketing

**Only reads:** CVEs, findings, reports, risk register, risk scores, teams, vulnerabilities.

**Permissions (11):** `asset:read`, `asset:write`, `cve:read`, `finding:read`, `report:read`, `risk:read`, `riskregister:read`, `team:read`, `ticket:read`, `ticket:write`, `vulnerability:read`

### Compliance Officer

Control mapping, evidence collection and audit readiness. Its identifier is `compliance-officer`.

**Can**

- Add and edit entries of the risk register
- Record how controls are met and run compliance assessments
- Attach evidence to controls
- Write policies, run control assessments and keep treatment plans
- Add and edit documents
- Write and publish knowledge articles
- Read the audit log

**Cannot**

- Triage findings: assign them and change their state, one or many at once
- Re-score a finding in the CVSS calculator, and request or decide a formal risk acceptance (API; nobody approves their own request)
- Accept a risk with the button on the finding, and re-score every open finding
- Create and edit assets, one or many at once, and import an inventory file
- Delete assets
- Import scanner reports, run a configured source or scanner, and manage engagements
- Add, change and delete asset sources and scanner connections
- Create tickets, move them and comment on them
- Start and cancel scans
- Create and edit SLA policies and upgrade path rules
- Create and edit users and set their passwords
- Create roles, and limit a user to some teams
- Change the organization's settings: sign-in, passwords, two-factor, scanning, ticketing

**Only reads:** SLA policies, assets, findings, reports, risk scores, tickets, vulnerabilities.

**Permissions (21):** `asset:read`, `audit:read`, `compliance:read`, `compliance:write`, `document:read`, `document:write`, `evidence:read`, `evidence:write`, `finding:read`, `grc:read`, `grc:write`, `knowledge:read`, `knowledge:write`, `report:read`, `report:write`, `risk:read`, `riskregister:read`, `riskregister:write`, `sla:read`, `ticket:read`, `vulnerability:read`

### Executive / CISO

Read-only executive view plus formal risk acceptance. Its identifier is `executive`.

**Can**

- Re-score a finding in the CVSS calculator, and request or decide a formal risk acceptance (API; nobody approves their own request)
- Add and edit entries of the risk register
- Read the audit log

**Cannot**

- Triage findings: assign them and change their state, one or many at once
- Accept a risk with the button on the finding, and re-score every open finding
- Create and edit assets, one or many at once, and import an inventory file
- Delete assets
- Import scanner reports, run a configured source or scanner, and manage engagements
- Add, change and delete asset sources and scanner connections
- Create tickets, move them and comment on them
- Start and cancel scans
- Create and edit SLA policies and upgrade path rules
- Create and edit users and set their passwords
- Create roles, and limit a user to some teams
- Change the organization's settings: sign-in, passwords, two-factor, scanning, ticketing

**Only reads:** SLA policies, Sentinel, assets, attack paths, business services, cases, compliance, dashboards, external exposure, findings, governance, reports, risk profiles, threat intel, tickets, vulnerabilities.

**Permissions (22):** `asset:read`, `attackpath:read`, `audit:read`, `bizservice:read`, `case:read`, `compliance:read`, `dashboard:read`, `easm:read`, `finding:read`, `grc:read`, `intel:read`, `product:read`, `report:read`, `risk:read`, `risk:write`, `riskprofile:read`, `riskregister:read`, `riskregister:write`, `sentinel:read`, `sla:read`, `ticket:read`, `vulnerability:read`

### Auditor

Immutable read across evidence and audit trail. No writes at all. Its identifier is `auditor`.

**Can**

- Read the audit log

**Cannot**

- Triage findings: assign them and change their state, one or many at once
- Re-score a finding in the CVSS calculator, and request or decide a formal risk acceptance (API; nobody approves their own request)
- Accept a risk with the button on the finding, and re-score every open finding
- Create and edit assets, one or many at once, and import an inventory file
- Delete assets
- Import scanner reports, run a configured source or scanner, and manage engagements
- Add, change and delete asset sources and scanner connections
- Create tickets, move them and comment on them
- Start and cancel scans
- Create and edit SLA policies and upgrade path rules
- Create and edit users and set their passwords
- Create roles, and limit a user to some teams
- Change the organization's settings: sign-in, passwords, two-factor, scanning, ticketing

**Only reads:** SLA policies, Sentinel, assets, cases, changes, compliance, detections, evidence, findings, governance, playbooks, remediation guidance, reports, risk register, risk scores, tickets, vulnerabilities, workflows.

**Permissions (19):** `asset:read`, `audit:read`, `case:read`, `change:read`, `compliance:read`, `detection:read`, `evidence:read`, `finding:read`, `grc:read`, `remediation:read`, `report:read`, `risk:read`, `riskregister:read`, `sentinel:read`, `sla:read`, `soar:read`, `ticket:read`, `vulnerability:read`, `workflow:read`

### Service Account

Machine identity for importers and ITSM webhooks. Its identifier is `service-account`.

**Can**

- Triage findings: assign them and change their state, one or many at once
- Create and edit assets, one or many at once, and import an inventory file
- Import scanner reports, run a configured source or scanner, and manage engagements
- Send in security events

**Cannot**

- Re-score a finding in the CVSS calculator, and request or decide a formal risk acceptance (API; nobody approves their own request)
- Accept a risk with the button on the finding, and re-score every open finding
- Delete assets
- Add, change and delete asset sources and scanner connections
- Create tickets, move them and comment on them
- Start and cancel scans
- Create and edit SLA policies and upgrade path rules
- Read the audit log
- Create and edit users and set their passwords
- Create roles, and limit a user to some teams
- Change the organization's settings: sign-in, passwords, two-factor, scanning, ticketing

**Only reads:** CVEs, tickets, vulnerabilities.

**Permissions (11):** `asset:read`, `asset:write`, `cve:read`, `event:write`, `finding:read`, `finding:write`, `importer:read`, `importer:write`, `product:read`, `ticket:read`, `vulnerability:read`

### Read Only

Baseline visibility with no mutation rights. Its identifier is `read-only`.

**Can**

- Change nothing

**Cannot**

- Triage findings: assign them and change their state, one or many at once
- Re-score a finding in the CVSS calculator, and request or decide a formal risk acceptance (API; nobody approves their own request)
- Accept a risk with the button on the finding, and re-score every open finding
- Create and edit assets, one or many at once, and import an inventory file
- Delete assets
- Import scanner reports, run a configured source or scanner, and manage engagements
- Add, change and delete asset sources and scanner connections
- Create tickets, move them and comment on them
- Start and cancel scans
- Create and edit SLA policies and upgrade path rules
- Read the audit log
- Create and edit users and set their passwords
- Create roles, and limit a user to some teams
- Change the organization's settings: sign-in, passwords, two-factor, scanning, ticketing

**Only reads:** CVEs, assets, compliance, dashboards, findings, reports, risk register, risk scores, tickets, vulnerabilities.

**Permissions (11):** `asset:read`, `compliance:read`, `cve:read`, `dashboard:read`, `finding:read`, `product:read`, `report:read`, `risk:read`, `riskregister:read`, `ticket:read`, `vulnerability:read`

## Role × permission matrix

`✓` = granted (after wildcard expansion). Columns are the built-in role slugs.

| Permission | `org-admin` | `platform-admin` | `security-manager` | `security-engineer` | `soc-analyst` | `detection-engineer` | `sentinel-approver` | `ip-blocker` | `dns-reviewer` | `team-lead` | `asset-owner` | `compliance-officer` | `executive` | `auditor` | `service-account` | `read-only` |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `agent:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `agent:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `agent:read` | ✓ |  | ✓ | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |
| `agent:write` | ✓ |  | ✓ | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |
| `ai:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `ai:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `ai:read` | ✓ |  | ✓ | ✓ | ✓ |  |  |  |  |  |  |  |  |  |  |  |
| `ai:write` | ✓ |  | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `apikey:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `apikey:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `apikey:read` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `apikey:write` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `asset:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `asset:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `asset:read` | ✓ |  | ✓ | ✓ | ✓ | ✓ | ✓ |  |  | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `asset:write` | ✓ |  | ✓ | ✓ |  |  |  |  |  |  | ✓ |  |  |  | ✓ |  |
| `attackpath:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `attackpath:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `attackpath:read` | ✓ |  | ✓ | ✓ | ✓ |  |  |  |  |  |  |  | ✓ |  |  |  |
| `attackpath:write` | ✓ |  | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `audit:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `audit:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `audit:read` | ✓ |  | ✓ |  |  |  |  |  |  |  |  | ✓ | ✓ | ✓ |  |  |
| `audit:write` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `bizservice:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `bizservice:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `bizservice:read` | ✓ |  | ✓ |  | ✓ |  |  |  |  |  |  |  | ✓ |  |  |  |
| `bizservice:write` | ✓ |  | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `case:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `case:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `case:read` | ✓ |  | ✓ | ✓ | ✓ | ✓ | ✓ |  |  |  |  |  | ✓ | ✓ |  |  |
| `case:write` | ✓ |  |  |  | ✓ |  |  |  |  |  |  |  |  |  |  |  |
| `change:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `change:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `change:read` | ✓ |  | ✓ | ✓ |  |  |  |  |  |  |  |  |  | ✓ |  |  |
| `change:write` | ✓ |  | ✓ | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |
| `cloud:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `cloud:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `cloud:read` | ✓ |  | ✓ | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |
| `cloud:write` | ✓ |  | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `compliance:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `compliance:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `compliance:read` | ✓ |  | ✓ | ✓ |  |  |  |  |  |  |  | ✓ | ✓ | ✓ |  | ✓ |
| `compliance:write` | ✓ |  |  |  |  |  |  |  |  |  |  | ✓ |  |  |  |  |
| `cve:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `cve:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `cve:read` | ✓ |  | ✓ | ✓ | ✓ | ✓ |  |  |  | ✓ | ✓ |  |  |  | ✓ | ✓ |
| `cve:write` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `dashboard:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `dashboard:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `dashboard:read` | ✓ |  | ✓ | ✓ | ✓ | ✓ | ✓ |  |  |  |  |  | ✓ |  |  | ✓ |
| `dashboard:write` | ✓ |  | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `detection:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `detection:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `detection:read` | ✓ |  | ✓ |  | ✓ | ✓ |  |  |  |  |  |  |  | ✓ |  |  |
| `detection:write` | ✓ |  |  |  |  | ✓ |  |  |  |  |  |  |  |  |  |  |
| `dnsreview:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `dnsreview:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `dnsreview:read` | ✓ |  |  |  |  |  |  |  | ✓ |  |  |  |  |  |  |  |
| `dnsreview:write` | ✓ |  |  |  |  |  |  |  | ✓ |  |  |  |  |  |  |  |
| `document:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `document:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `document:read` | ✓ |  |  | ✓ |  |  |  |  |  |  |  | ✓ |  |  |  |  |
| `document:write` | ✓ |  |  | ✓ |  |  |  |  |  |  |  | ✓ |  |  |  |  |
| `easm:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `easm:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `easm:read` | ✓ |  | ✓ | ✓ | ✓ |  |  |  |  |  |  |  | ✓ |  |  |  |
| `easm:write` | ✓ |  | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `escalation:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `escalation:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `escalation:read` | ✓ |  | ✓ |  |  |  |  |  |  | ✓ |  |  |  |  |  |  |
| `escalation:write` | ✓ |  | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `event:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `event:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `event:read` | ✓ |  | ✓ |  | ✓ | ✓ | ✓ |  |  |  |  |  |  |  |  |  |
| `event:write` | ✓ |  |  |  | ✓ |  |  |  |  |  |  |  |  |  | ✓ |  |
| `evidence:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `evidence:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `evidence:read` | ✓ |  | ✓ |  |  |  |  |  |  |  |  | ✓ |  | ✓ |  |  |
| `evidence:write` | ✓ |  |  |  |  |  |  |  |  |  |  | ✓ |  |  |  |  |
| `finding:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `finding:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `finding:read` | ✓ |  | ✓ | ✓ | ✓ |  | ✓ |  |  | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `finding:write` | ✓ |  | ✓ | ✓ |  |  |  |  |  | ✓ |  |  |  |  | ✓ |  |
| `grc:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `grc:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `grc:read` | ✓ |  | ✓ |  |  |  |  |  |  |  |  | ✓ | ✓ | ✓ |  |  |
| `grc:write` | ✓ |  |  |  |  |  |  |  |  |  |  | ✓ |  |  |  |  |
| `hunt:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `hunt:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `hunt:read` | ✓ |  | ✓ |  | ✓ | ✓ |  |  |  |  |  |  |  |  |  |  |
| `hunt:write` | ✓ |  |  |  | ✓ | ✓ |  |  |  |  |  |  |  |  |  |  |
| `identity:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `identity:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `identity:read` | ✓ |  | ✓ | ✓ | ✓ |  |  |  |  |  |  |  |  |  |  |  |
| `identity:write` | ✓ |  | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `importer:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `importer:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `importer:read` | ✓ |  | ✓ |  |  |  |  |  |  |  |  |  |  |  | ✓ |  |
| `importer:write` | ✓ |  | ✓ |  |  |  |  |  |  |  |  |  |  |  | ✓ |  |
| `intel:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `intel:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `intel:read` | ✓ |  | ✓ | ✓ | ✓ | ✓ |  |  |  |  |  |  | ✓ |  |  |  |
| `intel:write` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `ipblock:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `ipblock:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `ipblock:read` | ✓ |  |  |  |  |  |  | ✓ |  |  |  |  |  |  |  |  |
| `ipblock:write` | ✓ |  |  |  |  |  |  | ✓ |  |  |  |  |  |  |  |  |
| `knowledge:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `knowledge:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `knowledge:read` | ✓ |  |  | ✓ |  |  |  |  |  |  |  | ✓ |  |  |  |  |
| `knowledge:write` | ✓ |  |  |  |  |  |  |  |  |  |  | ✓ |  |  |  |  |
| `notification:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `notification:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `notification:read` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `notification:write` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `organization:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `organization:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `organization:read` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `organization:write` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `platform:admin` | ✓ | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `platform:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `platform:read` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `platform:write` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `product:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `product:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `product:read` | ✓ |  | ✓ | ✓ |  |  |  |  |  | ✓ |  |  | ✓ |  | ✓ | ✓ |
| `product:write` | ✓ |  | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `remediation:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `remediation:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `remediation:read` | ✓ |  | ✓ | ✓ |  |  |  |  |  |  |  |  |  | ✓ |  |  |
| `remediation:write` | ✓ |  | ✓ | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |
| `report:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `report:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `report:read` | ✓ |  | ✓ | ✓ | ✓ |  |  |  |  | ✓ | ✓ | ✓ | ✓ | ✓ |  | ✓ |
| `report:write` | ✓ |  | ✓ |  |  |  |  |  |  |  |  | ✓ |  |  |  |  |
| `risk:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `risk:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `risk:read` | ✓ |  | ✓ | ✓ |  |  |  |  |  | ✓ | ✓ | ✓ | ✓ | ✓ |  | ✓ |
| `risk:write` | ✓ |  | ✓ |  |  |  |  |  |  |  |  |  | ✓ |  |  |  |
| `riskprofile:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `riskprofile:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `riskprofile:read` | ✓ |  | ✓ |  |  |  |  |  |  |  |  |  | ✓ |  |  |  |
| `riskprofile:write` | ✓ |  | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `riskregister:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `riskregister:delete` | ✓ |  | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `riskregister:read` | ✓ |  | ✓ | ✓ |  |  |  |  |  | ✓ | ✓ | ✓ | ✓ | ✓ |  | ✓ |
| `riskregister:write` | ✓ |  | ✓ |  |  |  |  |  |  |  |  | ✓ | ✓ |  |  |  |
| `role:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `role:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `role:read` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `role:write` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `sbom:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `sbom:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `sbom:read` | ✓ |  | ✓ | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |
| `sbom:write` | ✓ |  | ✓ | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |
| `secretexposure:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `secretexposure:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `secretexposure:read` | ✓ |  | ✓ | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |
| `secretexposure:write` | ✓ |  | ✓ | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |
| `sentinel:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `sentinel:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `sentinel:read` | ✓ |  | ✓ |  | ✓ | ✓ | ✓ |  |  |  |  |  | ✓ | ✓ |  |  |
| `sentinel:write` | ✓ |  |  |  |  |  | ✓ |  |  |  |  |  |  |  |  |  |
| `settings:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `settings:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `settings:read` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `settings:write` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `sla:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `sla:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `sla:read` | ✓ |  | ✓ | ✓ |  |  |  |  |  | ✓ |  | ✓ | ✓ | ✓ |  |  |
| `sla:write` | ✓ |  | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `soar:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `soar:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `soar:read` | ✓ |  | ✓ |  | ✓ | ✓ |  |  |  |  |  |  |  | ✓ |  |  |
| `soar:write` | ✓ |  |  |  |  | ✓ |  |  |  |  |  |  |  |  |  |  |
| `team:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `team:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `team:read` | ✓ |  | ✓ | ✓ | ✓ |  |  |  |  | ✓ | ✓ |  |  |  |  |  |
| `team:write` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `ticket:admin` | ✓ |  | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `ticket:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `ticket:read` | ✓ |  | ✓ | ✓ |  |  |  |  |  | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `ticket:write` | ✓ |  | ✓ | ✓ |  |  |  |  |  | ✓ | ✓ |  |  |  |  |  |
| `tip:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `tip:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `tip:read` | ✓ |  | ✓ |  | ✓ | ✓ |  |  |  |  |  |  |  |  |  |  |
| `tip:write` | ✓ |  |  |  | ✓ | ✓ |  |  |  |  |  |  |  |  |  |  |
| `ueba:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `ueba:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `ueba:read` | ✓ |  | ✓ |  | ✓ | ✓ |  |  |  |  |  |  |  |  |  |  |
| `ueba:write` | ✓ |  |  |  |  | ✓ |  |  |  |  |  |  |  |  |  |  |
| `user:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `user:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `user:read` | ✓ |  | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `user:write` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `vulnerability:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `vulnerability:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `vulnerability:read` | ✓ |  | ✓ | ✓ | ✓ |  |  |  |  | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `vulnerability:write` | ✓ |  | ✓ | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |
| `workflow:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `workflow:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `workflow:read` | ✓ |  | ✓ |  |  |  |  |  |  |  |  |  |  | ✓ |  |  |
| `workflow:write` | ✓ |  | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `xdr:admin` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `xdr:delete` | ✓ |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| `xdr:read` | ✓ |  | ✓ |  | ✓ | ✓ |  |  |  |  |  |  |  |  |  |  |
| `xdr:write` | ✓ |  |  |  |  | ✓ |  |  |  |  |  |  |  |  |  |  |
