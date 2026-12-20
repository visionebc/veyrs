---
title: Administrator Guide
purpose: Give organization administrators the procedures for users, roles, policies, connectors, asset sources, secret storage, scanning mode and software updates.
scope: Day-two administration of one organization (and, where stated, the platform) through the console and the API; screen-by-screen detail is in frontend/console.md and installation is in DEPLOYMENT.md.
version: 0.92.0
verified: 2026-12-20
status: Verified
sources: [frontend/console/app.js, backend/veyrs/security/permissions.py, backend/veyrs/security/platform.py, backend/veyrs/security/lockout.py, backend/veyrs/api/v1/admin.py, backend/veyrs/api/v1/cmdb.py, backend/veyrs/api/v1/integrations.py, backend/veyrs/services/sla.py, backend/veyrs/services/tenant_defaults.py, backend/veyrs/services/compliance.py, backend/veyrs/features/grc/catalog/__init__.py, backend/veyrs/services/secret_storage.py, backend/veyrs/security/secrets.py, backend/veyrs/services/retention.py, backend/veyrs/services/tick.py, backend/veyrs/services/mfa_admin.py, backend/veyrs/services/updates.py, backend/veyrs/config.py, backend/veyrs/cli.py, install.sh]
related: [USER_MANUAL.md, APP_FLOW.md, frontend/console.md, DEPLOYMENT.md, SYSTEM_MANUAL.md]
---

# Administrator Guide

For `org-admin`, `security-manager` and `compliance-officer` roles.

**Where the screens are.** Every administration screen named below as
*Administration → ...* lives under **Settings**, the pinned block at the foot
of the console sidebar (called *Configure* until 0.49.0; `#/configure` still
redirects). Settings opens an overview and a frame with its own one-level menu
on the left, grouped as **Data intake** (vulnerability scanner, data sources,
ticketing, asset sources, import teams, scanning, SATOM), **Intelligence & AI**
(threat intel feeds, AI providers & policy), **Policies & automation** (SLA &
Policies, Automation, risk register), **Access** (users, teams, roles,
departments, API keys, password policy, directory, RADIUS, single sign-on) and
**Platform** (organization, secret storage, installed software, network
access, outbound proxy, trust store, web certificate, software update,
modules, module jobs, diagnostics) (`NAV`, `frontend/console/app.js:1955-2172`;
`#/configure` redirects to `#/settings`, `app.js:2743`).
Optional modules add their own groups. Since 0.50.3 the menu is an accordion
that follows the page: only the group holding the open page is unfolded. It
still folds to an icon rail (button at its top, remembered per browser). The
**Jobs** icon beside Settings (0.85.1) lists the background jobs your actions
started. Since 0.91.0 every Settings page and each Administration tab has an
ⓘ (*About this section*) beside its title: hover, focus or tap it for the
page's purpose, what it holds and what you can do there (`PAGE_HELP`, keyed
`admin:<tab>` for Administration, `frontend/console/app.js:883-1298`). The
console only decides what to ask for: the server enforces every permission.

## Users, teams and roles

```
POST /api/v1/users        {"email": "...", "full_name": "...", "role_slugs": ["security-engineer"]}
POST /api/v1/teams        {"slug": "netsec", "name": "Network Security"}
POST /api/v1/teams/{id}/members/{user_id}
```

Fourteen built-in roles map to operational personas rather than generic tiers ([Permissions](reference/permissions.md) has the full matrix):

| Role | For |
|---|---|
| `org-admin` | Full control inside one organization, including RBAC |
| `platform-admin` | Only `platform:admin`: the installation-wide pages (software update, installed software, network access, outbound proxy, trust store, web certificate, diagnostics, modules), effective only in the organization VEYRS was installed for (0.42.2) |
| `security-manager` | Owns risk posture: triage, profiles, SLA policy, escalation |
| `security-engineer` | Day-to-day triage and remediation |
| `soc-analyst` | Security events, alerts and cases; hunting; indicators (module features) |
| `detection-engineer` | Detection rules and playbooks (module features) |
| `sentinel-approver` | Approves or rejects proposed Sentinel response actions |
| `team-lead` | Accountable for their team's queue and SLA |
| `asset-owner` | Business owner of assets and their tickets; reads risk (`risk:read` only, so cannot accept it) |
| `compliance-officer` | Control mapping, evidence, audit readiness |
| `executive` | Read-only executive view plus formal risk acceptance (`risk:write`: request and approve under `/api/v1/engagements/risk-acceptances`) |
| `auditor` | Immutable read across evidence and audit trail. No writes at all |
| `service-account` | Machine identity for importers and ITSM webhooks |
| `read-only` | Baseline visibility |

Custom roles: `POST /api/v1/roles` with a permission list. `GET /permissions`
returns the complete `resource:action` registry.

**Accounts in the console** (*Access → Users*, `user:write`):

- **Add user** creates the account with the password you type, active at once
  (it was called *Invite user* before 0.42.2 and never sent an invitation).
  *Ask for a new password at the first sign-in* sets
  `require_password_change`.
- **Edit** (0.51.0, `PATCH /api/v1/users/{id}`) changes e-mail, username, full
  name, job title, roles (an existing team scope is kept), active, the
  per-account two-factor requirement (`mfa_required`) and, for a local
  account, sets a new password (`POST /api/v1/users/{id}/password`: policy
  applied, sessions ended). You cannot deactivate yourself or change your own
  roles (422).
- **Require change** (`POST /api/v1/users/{id}/require-password-change`, 0.45.0)
  ends the account's sessions and opens only the change-password screen at the
  next sign-in. The list shows each account's password state.
- **Teams** in Add / Edit user (0.72.0, needs `team:write`): tick *Member* or
  *Responsible* per team and add the person's extra addresses for that team.
  Membership decides who owns a team's work and receives its notifications;
  *Scope…* is different, it limits what the person can see.
- **Locked accounts.** Failed sign-ins slow the client address first and,
  after 20 counted failures from several addresses, lock the account for
  1 minute doubling up to 1 hour (`backend/veyrs/security/lockout.py:55-58`);
  a successful sign-in clears both. There is no console or API action to
  lift a lock: on the host, `veyrs unlock --email ADDRESS --reason TEXT`
  clears the account lock and every address's back-off and writes
  `user.unlock_by_operator` to the audit log
  (`backend/veyrs/services/mfa_admin.py:164-185`).

Routes: `backend/veyrs/api/v1/admin.py:705-1072`.

**Password policy and two-factor** (*Access → Password policy*,
`GET`/`PUT /api/v1/password-policy`, 0.44.0): minimum length, optional
character classes, no name or e-mail in the password, reuse history, maximum
age with a warning window (`warn_days`, 0.45.0; a session is not renewed past
expiry) and whether self-service reset by e-mailed code is allowed. The same
page holds the organization-wide two-factor switch and, since 0.52.0, which
methods people may set up (authenticator app, e-mail code, Telegram code;
`PUT /api/v1/mfa-policy` with `methods`). Turning a method off stops new
set-ups only (409 `mfa_method_disabled`); accounts already using it keep it.
Routes: `backend/veyrs/api/v1/admin.py:205-266`.

**Organization** (*Platform → Organization*): name, locale and, since 0.52.0,
the sign-in slug (`PUT /api/v1/organization/slug`, `settings:admin`). The old
slug stays valid as an alias (up to five) for sign-in, password reset, SSO and
inbound webhook URLs (`backend/veyrs/api/v1/admin.py:99`). An organization
cannot be deactivated or removed from the console, the API or the CLI: the
`organizations.is_active` and `deleted_at` columns exist and the hourly
maintenance skips inactive organizations (`backend/veyrs/services/tick.py:194-196`),
but no code path sets either.

The direct *Accept risk* action on a finding (the console button and
`POST /api/v1/findings/{id}/accept-risk`) needs `risk:admin`, which among the
built-in roles only `org-admin` holds. Every other role that may accept risk
does it through the formal, two-person acceptance under
`/api/v1/engagements/risk-acceptances`.

## Risk profiles

```
GET  /api/v1/risk/profiles
POST /api/v1/risk/simulate   {"cvss_score": 7.5, "kev": true, "exposure": "internet",
                              "asset_criticality": "high", "profile": "executive-risk"}
```

Built-in: `balanced` (the default), `technical-security`, `executive-risk`,
`internet-exposure`, `compliance`. Create your own by adjusting the four
sub-score weights and the policy options (`kev_floor`, `internet_kev_floor`,
`active_exploitation_floor`, `age_penalty_per_30d`, `age_penalty_cap`,
`epss_high_threshold`, `control_credit_cap`). **No deployment is required** -
the weights are rows, not code.

Use `simulate` before switching the default. It takes raw scoring inputs (CVSS,
EPSS, KEV, exploit maturity, asset criticality, data classification, exposure,
environment, age, compensating controls) plus an optional profile slug, and
returns the score and its explanation without reading or rescoring any
finding.

> [!NOTE]
> Before 0.41.0 `POST /risk/simulate` failed with HTTP 500 (it passed fields the scoring engine does not have). It now works; `exposure_days` is accepted but has no effect. See [Risk engine](functional/risk-engine.md).

## SLA and escalation policies

```
POST /api/v1/policies/sla
{
  "slug": "critical-kev-internet", "name": "Critical + KEV + internet",
  "conditions": {"severity": ["critical"], "kev": true, "exposure": ["internet"]},
  "remediate_within_hours": 4, "priority": 5
}
```

The enabled policy with the **lowest** `priority` number that matches wins
(the built-in policy set in `services/sla.py` starts at 10 and ends with a
`default` catch-all at 1000). Since 0.41.0 a new organization is seeded with
the built-in SLA and escalation policies and risk profiles by `bootstrap`
(`backend/veyrs/cli.py:440-452`); an existing tenant missing some is topped up
with `veyrs seed-defaults --org SLUG --apply`, which only adds what is missing
(`backend/veyrs/services/tenant_defaults.py:1-38`).
Then attach an escalation ladder:

```
POST /api/v1/policies/escalation
{"slug": "critical", "name": "Critical", "levels": [
  {"level": 1, "after_hours": 4,  "notify": "team"},
  {"level": 2, "after_hours": 8,  "notify": "team_manager"},
  {"level": 3, "after_hours": 24, "notify": "security_manager"},
  {"level": 4, "after_hours": 48, "notify": "ciso"}]}
```

Since 0.41.0 `after_hours` counts from the SLA **deadline** (`sla_due_at`):
level 0 until the deadline, level N once its hours have passed it
(`backend/veyrs/services/sla.py:13-18`). Each `notify` target resolves to
people: `team` (members of the assigned team), `team_manager`
(`Team.manager_id`), `security_manager` (holders of `security-manager`),
`ciso` (holders of a tenant-defined `ciso` role; there is no built-in one),
`org_admin`, `asset_owner`, `assignee`, `role:<slug>`, `team:<slug>` or an
e-mail address; `EscalationPolicy.targets` overrides a name. A target that
resolves to nobody falls back to the organization's `org-admin` users and the
event records `fallback: true` (`backend/veyrs/services/sla.py:444-526`).

## Assignment rules

```
POST /api/v1/policies/assignment
{"name": "fortinet-to-netsec", "priority": 100,
 "conditions": {"vendor": "fortinet", "asset_type": "firewall"},
 "team_id": "<team uuid>"}
```

Rules are declarative and tried in ascending `priority` order; the first match
wins, and a finding no rule matches inherits its asset's team. `POST
/ai/findings/{id}/suggest-team` proposes an owner from your actual team list -
advisory only, and a hallucinated team is rejected rather than applied.

## Scanner imports

```
POST /api/v1/integrations/imports   (multipart)
  file=@scan.nessus  source=nessus  create_assets=false  min_severity=low
```

Formats: `nessus`, `qualys`, `greenbone`/`openvas`, `csv`, `json`, `nmap`,
plus `sarif`/`codeql`, `trivy`, `grype`, `semgrep`, `bandit`, `gitleaks`,
`checkov`, `nuclei`, `zap`, `npm_audit`, `pip_audit`, `dependabot`,
`prowler`, `sonarqube`, `trufflehog`, `dependency_track`, `dependency_check`,
`tfsec`, `kube_bench` and `trivy_k8s` (`backend/veyrs/services/importers/parsers.py:571-590`).
`GET /api/v1/integrations/importers` lists them with every option.

**Import review (0.53.0).** In the console (*Data sources → Scanner import*,
or *Findings → Import scan results*) the upload is first a dry run that lists
every row that would create a finding, flags rows that look like an open
finding already on the same asset and marks rows identified by title only.
Untick rows, then Import: the API takes `skip_records` (row numbers) and
`review_hash` (the dry run's `content_hash`; a different file is a 409)
(`backend/veyrs/api/v1/integrations.py:231-232`). A skipped duplicate counts
as a sighting of the existing finding, so absence closure does not close it.
Imports without `skip_records` (agents, connectors, scripts) are unchanged.

Two defaults that are deliberate and that you should understand before changing:

- **`create_assets=false`.** An import that invents inventory quietly destroys
  the asset register's meaning. Records whose asset cannot be identified are
  *rejected with a reason*, and the reasons plus a sample are on the import run.
  Read them - a renamed hostname column silently creating a 4,000-row blind spot
  is the classic failure.
- **Absence closes only within one scan test, and only after consecutive
  misses.** A finding absent from an export is marked absent on the test that
  reported it, never on other tests, and only on hosts the run covered (named
  by its records, the target asset or an attested agent target;
  `backend/veyrs/api/v1/integrations.py:191-199`). Once it has been missing from that test's
  runs `absence_threshold` times in a row, it is moved to `remediated`: by
  default 1 run for a `ci_cd` engagement, 2 for `scheduled` (which includes the
  default *Continuous scanning* engagement), never for `interactive`. Pass
  `close_absent=false` (or `absence_threshold=0`) to keep absent findings open,
  because scanners routinely skip hosts that were merely offline.
  `close_missing` is a deprecated alias for `close_absent` with a threshold of 1.

`dry_run=true` parses and reports without persisting.

## Asset sources (Administration → Asset sources)

Where VEYRS reads somebody else's inventory from. Three drivers
(`backend/veyrs/services/cmdb.py:908-916`):

| Driver | For | What decides the fields |
|---|---|---|
| `file` | A CSV / TSV / JSON / XLSX export uploaded by hand | Field mapping, **required** |
| `http_json` | Any JSON API (ServiceNow, GLPI, i-doit) | Field mapping, **required** |
| `netbox` | NetBox DCIM / IPAM | The source's **NetBox template**, required since 0.67.0 |

**`file` and `http_json` never write to `assets` on a sync.** They write
staging rows and link them to the assets they recognise; copying values into
the register is *promotion*, a separate act (unless the source has
*auto-promote*). That separation is what lets two sources be compared instead
of overwriting each other. **NetBox is the exception since 0.68.0:** a NetBox
sync writes straight into the asset register and a record that matches no
asset creates one (`auto_promotes()` / `creates_assets()`,
`backend/veyrs/services/cmdb.py:1023-1031`).

Every source has these actions:

- **Test** (0.60.0) signs in and reads one record of each section, with the
  section sizes: seconds, whatever the size of the estate
  (`POST /api/v1/asset-sources/{id}/test`).
- **Preview** (0.55.0) reads up to 2,000 records per section and lists each
  record's state (new / changed / unchanged) and the asset it would link to;
  you may then import only the ticked fields and records.
- **Records** (0.64.0): the staged records with counts, a drill-down by site,
  tenant, type and status, a server-side search, **Promote selected** and
  **Promote all that match** (500 at a time, resumable).
- **Clear data** (0.62.0): keeps the configuration and removes what the source
  imported: A, its staged records and sync history; B, also the assets it
  created that no other source describes (needs `asset:delete`). The dialog
  shows the counts and asks for the source slug.

Since 0.68.0 Sync and Save run as background jobs (see *Jobs* below).
Routes: `backend/veyrs/api/v1/cmdb.py:329-996`.

### NetBox

A NetBox source syncs **only what its NetBox template names**: per collection
(`dcim.devices`, `virtualization.virtual-machines`) a NetBox filter in NetBox's
own syntax and which NetBox path fills each VEYRS field (`hostname` ← `name`,
`extra.rack` ← `rack.name`), plus optionally the list teams are imported from.
No template, nothing synced. The source form (0.68.0) asks, in order, for
*Connection* (base URL and ONE sign-in method: an API token, or a username and
password that VEYRS exchanges on every run for a short-lived read-only token,
0.54.0), *Credentials*, *What to sync* and *Behaviour*. *What to sync* is
either **By template** (the standard devices template, or a file saved by the
standalone `tools/netbox_explorer.py`) or **By API selection**: an explorer
inside the form that walks NetBox's API tree, reads a list with a filter,
shows a record as a tree and lets you tick the fields to sync
(`POST /api/v1/asset-sources/netbox-browse`, `importer:admin`). Save stores
*What syncs* and starts the sync. A filter typed only to look at a few rows
does not limit the sync unless you choose *Also limits the sync* (0.73.0).
Template routes: `GET|PUT|DELETE /api/v1/asset-sources/{id}/netbox-template`
and `.../netbox-template/plan`.

The `extra.` prefix keeps an installation-specific field (`extra.vmid` ←
`custom_fields.vmid`); any other unrecognised target is refused with a 422
naming it. Since 0.77.0 the operating system a promoted record reports
(`operating_system` + `os_version`) becomes installed software on the asset,
so CVE correlation reaches NetBox-only devices; see
[CMDB asset sources](functional/cmdb-asset-sources.md).

### Value translation (`file` and `http_json`)

For fields VEYRS holds as a fixed vocabulary. A role slug the driver does not
recognise collapses to `server`, which is indistinguishable from a deliberate
answer, so say what your own roles mean:

```json
{"value_maps": {"asset_type": {"hipervisor": "server", "pve-host": "server"}}}
```

A translation to a type VEYRS does not have is refused when you save. NetBox
sources have no value translation since 0.68.0: `value_maps` is always stored
empty for them (`backend/veyrs/api/v1/cmdb.py:370`, `686`).

### Choosing which data to collect (`file` and `http_json`)

`include_fields` is an allowlist. **Empty means every field.** Tick a subset
and the source may report only those — `extra` and the raw payload survive,
because the raw payload is the audit trail of what the source actually said.

Keep at least one field the match ladder reads (`external_id`, `serial`,
`fqdn`, `hostname`, `ip`, `name`). A source narrowed past its own match keys
stages every host as unmatched, which reads as "the CMDB disagrees with the
estate" rather than as a filter set too tight. The server refuses that
combination.

### Permissions

`importer:read` to see the screen, `importer:write` to preview, upload and
sync, `importer:admin` to add, edit, test, clear or delete a source and to
edit its NetBox template; promoting records needs `asset:write`. Of the built-in roles
`security-manager` and the machine role `service-account` hold read and write;
**admin is `org-admin` only** ([Permissions](reference/permissions.md)).

## Importing teams (Administration → Import teams)

Creates VEYRS teams from a system that already has them.

- **NetBox** — the **teams list of the source's NetBox template** (0.67.0):
  any NetBox list (tenants, sites, contact groups, a plugin's list) with the
  path of the team name, slug, description and e-mail, every record, no cap.
  Since 0.70.0 the NetBox card has the same explorer as the source form
  (Connect, API tree, a list's records with Filter and Reload, the Fields
  table where each ticked field gets a team attribute); since 0.71.0 each
  record has a checkbox and only the ticked records are imported (stored as
  `id=` terms of the list's filter). Preview and Import store what is ticked
  as the template's teams list. An asset list (devices, virtual machines) is
  refused there. Editing the list needs `importer:admin`; without it the card
  shows the stored list read-only. A template without a teams list answers
  422.
- **LDAP / Active Directory** — every group under the configured group base.
  Not filtered by the group-to-role map: that map says which groups grant a
  *role*, and a team is not a role. This reads the directory **even when
  sign-in against it is off**, so you can use AD as an org chart without
  handing it the login page.

Preview first. The same code backs the preview and the result, so the screen
you approved and the summary you are shown cannot describe two different
things.

Three limits, each deliberate:

- **It never deletes.** A team absent from the source is reported as `orphan`
  and left alone. Reconciling by deletion means one expired bind password
  detaches every finding, ticket and escalation chain that pointed at it.
- **It never creates a user.** Membership seats accounts that already exist,
  matched on username then email. Directory provisioning is `jit_provisioning`
  under **Directory**, and it is off.
- **It never touches the manager, the department or the escalation chain.**
  No external system knows who gets paged.

Slug collisions are reported as `conflict`, not renumbered — rename one of them
at the source.

A team holds one or more e-mail addresses (`teams.emails`, 0.71.0), and
*Teams → Edit* lists the members: tick *Responsible* for the team leads
(`role_in_team = lead`), give a person extra addresses for that team, add or
remove members (`GET /api/v1/teams/{id}/members`,
`PATCH /api/v1/teams/{id}/members/{user_id}`). A notification aimed at a team
on the e-mail channel also reaches the team's addresses and the members'
extra addresses.

### Assigning assets

**Assign assets** points matched assets at the team their staged label names.
It reads the staging rows from the last sync, not NetBox, so it agrees with
what you reviewed and works while NetBox is unreachable. Dry-run first. An
asset somebody assigned by hand keeps that assignment unless you tick
overwrite.

**Match to teams** (*Assets → Match to teams*, 0.75.0,
`POST /api/v1/teams/import/match-assets`, dry run by default) pairs assets with
teams by a field a source synced (a NetBox tenant, a site, a custom field):
each distinct value pairs with the team of the same name or slug, or with the
team you choose for it. The preview shows per value how many assets would be
assigned, already are, or keep a team set by hand (*Replace a team already set
by hand* overrides). *Keep applying after every sync* stores the rule on the
source (`asset_sources.team_match`), so devices that arrive later get their
team.

Findings do not need individual assignment: a finding with no explicit owner
belongs to its asset's team, and since 0.77.0 a change of an asset's team or
owner re-runs the assignment of its open findings (findings assigned by a
rule, CODEOWNERS, a playbook or a person keep theirs). `veyrs
reassign-findings [--org SLUG] [--apply]` catches up older findings.

Needs `team:write`, which of the built-in roles only `org-admin` holds
(`backend/veyrs/api/v1/team_import.py:93-160`).

## ITSM connectors

```
POST /api/v1/integrations/connectors
{"slug": "snow", "name": "ServiceNow", "system": "servicenow",
 "base_url": "https://acme.service-now.com",
 "credentials": {"username": "svc", "password": "..."},
 "ticket_types": ["remediation", "change"],
 "field_mapping": {"table": "incident", "category": "security"}}
```

Systems: `servicenow`, `jira`, `webhook` (`ADAPTERS`,
`backend/veyrs/services/itsm.py:377-381`). Credentials are sealed through
secret storage (below) and never appear in any response.

Push is digest-guarded: an unchanged ticket is not re-sent. Pull changes the
VEYRS ticket's state **only**, never the finding's - an external system cannot
close a VEYRS finding (`backend/veyrs/services/itsm.py:6-10`).

### Internal tickets

*Settings → Automation → Automatic tickets* (`#/automation`) sets the
automatic-ticket policy and, since 0.80.0, **Ticket comments**: who may edit or
delete other people's comments (only the author, the default; the author and
ticket administrators; or anyone who can work tickets;
`GET`/`PUT /api/v1/tickets/comment-policy`, `ticket:admin` to change;
`frontend/console/app.js:7248-7369`). Since 0.80.0 remediation tickets are
grouped as sub-tickets of one parent per vulnerability and team, close when
their finding closes, and automatic ticketing has no per-run cap;
`veyrs group-tickets [--backfill] [--apply]` files older tickets (dry run by
default). See [Ticketing and ITSM](functional/ticketing-itsm.md).

## AI policy

The single most important admin setting. In the console it is *Settings →
Intelligence & AI → AI providers & policy* (`#/aiconfig`, since 0.43.0; tabs
Providers, Policy, AI audit). Since 0.42.3 an `openai` or `openai_compatible`
provider may sign in with an expiring token instead of a static key (a user
sign-in to a token URL, or OAuth 2.0 client credentials); **Test sign-in**
(`POST /api/v1/ai/providers/{id}/test`, `ai:admin`) shows the lifetime and where
it came from. Defaults are restrictive (`backend/veyrs/models/ai.py:94-109`):

```
PUT /api/v1/ai/policy
{"allow_external": false, "allow_local": true,
 "max_external_classification": "public",
 "max_local_classification": "restricted"}
```

Before enabling an external provider, dry-run the guardrails on real content:

```
POST /api/v1/ai/scan   {"text": "<paste a real advisory or ticket body>"}
```

It reports what would be redacted (secrets, personal data) and whether the call
would be blocked (`would_block`, prompt-injection score), without echoing the
sensitive text back (`backend/veyrs/api/v1/ai.py:684-705`).

`GET /api/v1/ai/capabilities` shows what is available right now and *why not*
otherwise. `GET /api/v1/ai/audit?decision=blocked` shows every refusal.

## Compliance

```
GET  /api/v1/compliance/frameworks
POST /api/v1/compliance/frameworks/{id}/refresh-signals
GET  /api/v1/compliance/frameworks/{id}/coverage
```

Built-in catalogues: NIST CSF 2.0, CIS Controls v8, ISO/IEC 27001:2022 Annex A,
ISO/IEC 27002:2022 (`BUILTIN_FRAMEWORKS`, `backend/veyrs/data/frameworks.py:270`).
**All are shipped partial** - identifiers and short titles
only, because the normative text of the ISO standards is copyrighted and we will
not redistribute it, and every coverage report says so in a disclaimer you
cannot turn off.

To complete a catalogue you license:

```
POST /api/v1/compliance/frameworks/{id}/controls:import   (CSV: ref,title,normative_text)
```

`is_partial` clears automatically when the imported count reaches the
publisher's official control count. It is derived, never hand-set.

Twelve automated signals compute evidence from live data and report their own
derivation (`AUTOMATED_SIGNALS`, `backend/veyrs/services/compliance.py:453-466`).
**Since 0.90.0 a signal only records evidence and never changes a control's
status** (before, a passing signal lifted `not_assessed` to `partial`); that
evidence expires after 7 days (`backend/veyrs/services/compliance.py:544-553`).
A green metric proves the machinery runs, not that the control is designed,
owned and operating. Every status is a human claim, and that is what an
auditor actually interviews about.

Since 0.87.5 a framework with no organization must be built-in (constraint
`ck_compliance_frameworks_global_is_builtin`): a custom framework always
belongs to a tenant.

**With the GRC module on** (*Administration → Modules*), a Compliance card opens
the framework's GRC page (assessments, evidence, statement of applicability).
The GRC library holds 14 catalogues: ISO/IEC 27001 and 27002, NIST CSF,
NIST SP 800-53, CIS Controls v8, OWASP ASVS, PCI DSS, DORA, NIS2, GDPR and,
since 0.89.0, four Swiss federal catalogues: ISA / ISG (`ch-isa`), CSO / CSV
(`ch-cso`), Si001 (`ch-si001`) and FADP / DSG + DPO (`ch-fadp`)
(`backend/veyrs/features/grc/catalog/__init__.py:41-49`). `GET /api/v1/grc/library` reports per catalogue its
`entries` (every row, headings such as themes, functions and families
included) and its `leaf_controls` (the rows an assessor gives a status to,
`is_leaf`, `backend/veyrs/features/grc/service.py:63-67`;
`backend/veyrs/features/grc/api.py:98-115`). Counted from the catalogue
sources at 0.91.0:

| Catalogue | Version | Entries | Controls | Partial |
|---|---|---:|---:|---|
| `iso-27001` | 2022 | 97 | 93 | yes |
| `iso-27002` | 2022 | 97 | 93 | yes |
| `nist-csf` | 2.0 | 134 | 106 | no |
| `nist-800-53` | Rev. 5 | 1,034 | 1,014 | no |
| `cis-controls` | 8 | 171 | 153 | yes |
| `owasp-asvs` | 4.0.3 | 371 | 286 | no |
| `pci-dss` | 4.0.1 | 80 | 68 | yes |
| `dora` | 2022/2554 | 28 | 23 | yes |
| `nis2` | 2022/2555 | 17 | 15 | yes |
| `gdpr` | 2016/679 | 18 | 16 | yes |
| `ch-isa` | SR 128 | 33 | 29 | yes |
| `ch-cso` | SR 128.51 | 17 | 13 | yes |
| `ch-si001` | 5.1 | 99 | 73 | no |
| `ch-fadp` | DSG 2025 + DSV 2025 | 29 | 25 | yes |

Where a catalogue declares the publisher's official count (the first six
rows) it equals the Controls column. "Partial" is the catalogue's own
`is_partial` flag.

Since 0.90.0 the GRC
posture follows the modules switched on: a collector whose module (Security
events, Cases, Risk register, GRC) is off writes nothing and its earlier
evidence stops counting; per framework the posture separates controls VEYRS
can measure now, controls a switched-off module would make measurable, and
controls that need manual evidence. See [GRC](functional/grc.md).

Other guardrails: `not_applicable` requires a justification; `implemented`
decays to `stale` when its review period lapses; `not_assessed` counts against
coverage; a completed assessment freezes its snapshot and auto-raises a gap per
shortfall.

## Operations

```bash
veyrs sync-nvd [--full]     # CVE catalogue
veyrs sync-epss             # EPSS scores + history
veyrs sync-kev              # CISA KEV
veyrs run-sla               # evaluate SLA state, fire escalations
veyrs recompute-risk [--org SLUG]
veyrs reassign-findings [--org SLUG] [--apply]  # open findings follow their asset's team
veyrs check                 # self-test config, storage, engines
veyrs keygen                # a fresh VEYRS_ENCRYPTION_KEY
veyrs secrets rekey [--apply]  # re-seal stored credentials after a key rotation
veyrs seed-defaults --org SLUG [--apply]  # add missing built-in SLA policies, ladder, risk profiles
veyrs maintenance           # the tick's housekeeping (below)
veyrs prune [--apply]       # delete rows past their retention settings
veyrs unlock --email ADDRESS --reason TEXT  # lift a sign-in lockout
```

The installers schedule these for you: since 0.59.0 the intelligence worker
wakes every minute (host `veyrs-intel-sync.timer`, `integrations/systemd/veyrs-intel-sync.timer:19`; Docker `tick.sh intel`),
runs a refresh queued from the console, and otherwise does the hourly work
(due feeds, SLA sweep, maintenance) once 55 minutes have passed since the last
tick (`HOURLY_MINUTES`, `backend/veyrs/services/intel_refresh.py:44`). The
hourly tick ends with `veyrs maintenance`, which per active organization
dispatches queued notifications (in-app and e-mail), reaps expired agent job
leases and marks silent agents offline, expires risk acceptances whose date
has passed, and moves findings off provisional vulnerabilities whose CVE has
since arrived (`STEPS`, `backend/veyrs/services/tick.py:183-184`),
then prunes every table by its `retention_*_days` setting (0 keeps forever;
audit and sign-in trails 400 days by default,
`backend/veyrs/services/retention.py:1-23`). A failing step does not skip the
others and makes the tick exit non-zero. A platform administrator can queue **Refresh all feeds now** (optionally
reloading the whole NVD history) under *Platform → Network access → Threat
intelligence feeds*, or with `veyrs intel-refresh request [--full-nvd]`
(`backend/veyrs/api/v1/intel_refresh.py`). `GET /api/v1/intel/health` shows
feed freshness and the last tick. See [Threat intelligence](integrations/threat-intel.md).

What the native installer sets up beyond the tick: `install.sh` enables
`veyrs-updater.path` (the root updater, see *Software update*,
`install.sh:1263-1274`). The database-host backup timers
(`veyrs-pgdump`, `veyrs-pgverify`, `veyrs-replcheck`, under
`infrastructure/backup/`) are installed only with
`install.sh --with-backup-timers` (`install.sh:177`). The scan agent's unit
(`integrations/veyrs-agent/veyrs-agent.service`) is never installed by
`install.sh`; it goes on the runner host.

## Secret storage: local or an external vault

VEYRS stores credentials for the systems it talks to (AI providers, ITSM
connectors and their inbound secrets, scanner connectors, asset sources,
threat sources, webhook endpoints, TIP feeds, SOAR webhooks, XDR connectors,
authenticator-app secrets and the LDAP service account; the registry is
`COLUMNS`, `backend/veyrs/services/secret_storage.py:57-77`). By default they are
encrypted with `VEYRS_ENCRYPTION_KEY` — which lives in `.env` **on the same
host as the database**. Anyone who can read that disk can read every one of
them. Pointing VEYRS at HashiCorp Vault or OpenBao moves them off the host.
What is stored where is in [SECURITY.md §Secrets at rest](SECURITY.md#secrets-at-rest);
the settings are in [SYSTEM_MANUAL.md §2.2.1](SYSTEM_MANUAL.md#221-secret-storage-local-fernet-or-an-external-vault).

**Administration → Secret storage** shows the current mode, whether the vault
answers, is unsealed and accepts VEYRS's credentials, how many of this
organization's credentials are still on the host, and the next command to run
(`GET /api/v1/secret-storage`, `settings:admin`,
`backend/veyrs/api/v1/admin.py:682-694`).
It is read-only **on purpose**: migration moves every tenant's credentials and
needs the host and the vault policy, so it is a CLI operation for whoever runs
the platform, not a button in one tenant's console.

### Moving credentials into the vault

1. **Prepare the vault.** A KV version 2 mount for this installation (default
   `veyrs`), an AppRole with the policy in SYSTEM_MANUAL §2.2.1, and its
   secret-id in a file readable only by the service account:

   ```bash
   install -m 0600 -o veyrs -g veyrs /dev/null /etc/veyrs/vault-secret-id
   # write the secret-id into it, then in /opt/veyrs/.env:
   VEYRS_VAULT_ADDR=https://vault.example.com:8200
   VEYRS_VAULT_ROLE_ID=<role-id>
   VEYRS_VAULT_SECRET_ID_FILE=/etc/veyrs/vault-secret-id
   ```

2. **Check it** without changing anything: `veyrs secrets status` must say
   `reachable: yes  sealed: no  auth: ok`. The backend is still `local`.

3. **Mirror.** Set `VEYRS_SECRET_BACKEND=mirror`, restart the API (and the
   timers' next run picks it up), then:

   ```bash
   veyrs secrets migrate --to mirror            # dry run: reads every value, writes nothing
   veyrs secrets migrate --to mirror --apply
   ```

   New and existing credentials now have a vault copy, but the local copies are
   **still on the host**. Run in this mode until you trust the vault: if it
   goes down, VEYRS falls back to the local copies and logs a warning.

4. **Vault only.** Set `VEYRS_SECRET_BACKEND=vault`, restart, then:

   ```bash
   veyrs secrets migrate --to vault --apply
   veyrs secrets status                         # "still on this host": 0
   ```

   The mirror → vault step reuses each vault entry and drops the local copy. From
   now on an unreachable or sealed vault makes credential-using features fail
   (`503 secret_storage_unavailable`, LDAP and MFA sign-ins refused) instead of
   guessing.

5. **Backups.** Database backups made before step 4 still contain the local
   copies. Age them out (or re-key them) on your normal retention schedule.

A row that cannot be read during a migration (corrupt, key changed, vault
missing the entry) is listed with its organization, column and row id and left
**exactly as it was** — never blanked. Fix it or re-enter that credential, then
run the same command again; it skips rows already in the target form.
`--org SLUG` (repeatable) limits a run to those organizations. Each applied
run writes `organization.secret_storage_migrated` to every organization's
audit log it changed (`backend/veyrs/services/secret_storage.py:265-343`).

### Rolling back

```bash
# keep the VEYRS_VAULT_* settings in place while doing this
VEYRS_SECRET_BACKEND=local   # in .env, then restart the API
veyrs secrets migrate --to local --apply
veyrs secrets status         # vault: 0, mirror: 0
```

`decrypt` follows each stored value, not the mode, so nothing breaks between the
restart and the migration: `vault:` rows are still read from the vault, and a
mirror row is read from its local copy in `local` mode
(`backend/veyrs/security/secrets.py:257-280`). Only
after `status` shows no `vault`/`mirror` rows may the `VEYRS_VAULT_*` settings be
removed. The migration does not delete vault entries, so the rollback itself can
be rolled back; delete them later with `gc`.

### Orphans

Replacing a credential stores a new vault entry and leaves the old one. List
and remove them:

```bash
veyrs secrets gc                    # lists unreferenced entries
veyrs secrets gc --apply            # deletes them
```

Entries younger than `--min-age-minutes` (default 60) are kept: they may belong
to a save whose database row has not been committed yet. `gc` also reports rows
whose vault entry is **missing** — those credentials will fail on their next
use and must be re-entered. Use one mount (or namespace) per VEYRS installation:
`gc` treats every unreferenced key under `secrets/` as its own
(`backend/veyrs/services/secret_storage.py:414-466`).

## Audit

```
GET /api/v1/audit?action=finding.transition&limit=100
GET /api/v1/ai/audit?decision=blocked
```

Append-only. There is no update or delete path in the application for any of the
three logs (`audit_log`, `auth_events` for sign-in attempts, `ai_audit_log`)
except retention: a database trigger refuses every DELETE unless the
transaction sets `veyrs.audit_prune`, which only `veyrs prune` does, and it
removes rows older than `retention_audit_days` (default 400; 0 keeps them for
ever) (`backend/veyrs/services/retention.py:108-120`).
`GET /api/v1/audit` reads only `audit_log`; sign-in and session events are
`GET /api/v1/auth-events` (`audit:read`; filters for event, success, user,
e-mail, address, reason and time; `backend/veyrs/api/v1/admin.py:1456-1475`),
which no console page shows.

Not everything reaches it. Creating a risk profile, re-scoring findings,
creating an escalation policy or an assignment rule, deleting an SLA policy and
rejecting a risk acceptance write no audit row today.

## Running VEYRS as an ingest-only platform (Administration → Scanning)

VEYRS does two different jobs and only one of them touches your estate. It
**ingests** what scanners report — uploads, scanner connectors, agent results —
and it **executes** scans itself, through an enrolled agent running nuclei.

If you already own a scanner, you want the first job and not the second.
Turning **active scanning** off makes VEYRS a vulnerability *management* and
*traceability* platform: findings arrive from your tool, and VEYRS does the
correlation, risk scoring, ownership, SLA, escalation, ticketing, verification
and audit on top of them. It probes nothing.

### Where it is

`Administration → Scanning`, or `PUT /api/v1/scanning`. It needs
**`settings:admin`** and is refused to a team-scoped identity: the switch
governs the whole estate, and a team that could turn scanning off would
silently stop the sweeps every other team's findings depend on.

### What "off" actually refuses

Hiding a button is not a control. The switch is enforced where work is
**created** and where it is **handed out**, and deliberately **not** where work
is **finished**.

| Capability | With scanning off |
|---|---|
| Queue a scan job | **refused** (403) |
| An agent claims a job | **refused** |
| Enrol a new agent | **refused** |
| Agent heartbeat | allowed — answers `active_scanning: false` so the runner stands down |
| Submit a scan result | allowed |
| Report host inventory | allowed |
| Import a file, pull a connector | allowed |

Three of those deserve their reasons out loud:

- **`claim_next` is the one that matters.** Enforcing this only at queue time
  would let a backlog queued before the flip drain into the estate afterwards —
  the estate gets scanned by a platform whose owner believes it stopped.
- **`submit_result` stays open.** A scan already in flight has already touched
  the estate. Refusing its output would discard the only thing of value it
  produced and leave its job wedged in `running` forever.
- **Inventory reporting stays open.** Reporting what is installed is not
  scanning, and an ingest-only deployment leans on the correlation engine
  harder than any other — blinding it would defeat the mode.

### Queued work

Turning scanning off **cancels jobs that are still queued** (you can opt out).
A job that can never be claimed is not queued, it is stuck, and a queue depth
counting work nobody will run is a number the dashboard reports wrongly. Each
cancellation goes through the normal path, so it appears in the job's own event
stream and in the audit log. Jobs already **running** are left alone.

### Turning it back on

The same screen. Previously cancelled jobs are not resurrected — re-queue what
you still want. The switch records **who** changed it, **when**, and the
**reason** you typed; "who stopped scanning production, and why" is the
question this setting will be asked six months from now.

### What it does not do

It does not stop or uninstall the agent process on the runner host. The agent
is *told* to stand down and is refused work; whether its systemd unit keeps
running is a decision for whoever owns that machine.

## Connecting SATOM (Administration → SATOM)

SATOM reports its own installed software to VEYRS: the OS components with
their package versions, every Python package of its virtual environment and
the third-party browser files it serves. VEYRS matches them to CVEs the way it
matches any inventory, so a CVE published next week opens a finding next week
without anyone scanning SATOM. Nothing is installed on the SATOM nodes.

1. In VEYRS, **Administration → SATOM**: tick *Enabled*, list the IP of each
   SATOM node (primary and standby) and **Save**. VEYRS shows a **pairing
   code once**, with the VEYRS address to use.
2. In SATOM, **Settings → Integrations → VEYRS**: tick *Enabled*, enter the
   VEYRS address, paste the code, **Save**, then **Test**. SATOM sends both
   nodes' inventory right away and again every day. (This step and its
   schedule are SATOM's; SATOM's code is not in this repository.)

The code is the token of an inventory-only agent (`satom`): it holds no
tools, is never offered a scan, and may write the inventory of the listed
addresses only (anything else is a 422). It works with active scanning off.
Each node appears as an asset named after its IP; the *Last report* line shows
when SATOM last reported. Turning the connection off disables the agent (SATOM
gets a 403); turning it back on re-enables it and the code SATOM holds keeps
working. **New pairing code** retires the old one at once. The connection needs
the *Scanning agents* module on (Administration → Modules).

API: `GET`/`PUT /api/v1/satom-link`, `POST /api/v1/satom-link/code`
(`agent:read` to read, `agent:admin` to change).

### Nuclei scans of SATOM (0.92.0)

On the same tab, under the connection, the **Nuclei scans of SATOM** card lets
VEYRS scan the SATOM nodes with nuclei. VEYRS asks; SATOM decides.

1. In VEYRS, tick *Enabled*, pick the **Scanner** (an enabled agent that
   declares nuclei, normally the agent on the VEYRS node), a **Profile**
   (Quick or Full) and a **Schedule** (Off = on demand, Daily, Weekly), and
   **Save**. The card shows *Waiting for SATOM to allow it*.
2. In SATOM, **Settings → Integrations → VEYRS** shows the request with the
   scanner's address; one click on **Allow nuclei scans** grants it. SATOM can
   revoke it the same way, and the card here then reads *Revoked by SATOM*.
3. With SATOM's permission and active scanning on (Administration →
   Scanning), **Scan now** queues one nuclei job per SATOM node, and the
   schedule queues them every day or week. The last scans are listed with a
   link to Jobs; findings land like any agent scan.

Saving adds each SATOM address, as a literal, to the scanner's allowlist and
authorises nuclei on it if it was not; switching it off (or turning the SATOM
connection off) removes exactly what it added and cancels scans that have not
started. A revoked permission also cancels them. No file or command is needed
on the VEYRS node: VEYRS writes the SATOM addresses to the agent's managed
local allowlist, `/opt/veyrs/var/agent/managed-allow.d/<organization>.txt`,
which the agent on the same host reads before every job (literal addresses
only). If the card shows *Agent allowlist: Not in step*, VEYRS could not write
that file; the `satom.nuclei` job retries every 5 minutes. An agent on another
host does not read that directory: add the SATOM addresses to its own
`VEYRS_AGENT_ALLOW`.

Scans queued here run nuclei at 40 requests per second (0.92.2): SATOM's nginx
allows 50 per second per client on `/api/v1/`, and nuclei's default of 150
made it answer HTTP 429. While the
permission stands, failed sign-ins from the scanner's address do not lock
SATOM accounts.

API: `PUT /api/v1/satom-link/nuclei` (`agent:admin`), `POST
/api/v1/satom-link/nuclei/scan` (`agent:write`); SATOM reports its permission
to `POST /api/v1/agents/self/satom` with its pairing code.

## Software update (Administration → Software update)

Platform administrators only: the installed version belongs to the
installation, not to one organization.

The tab shows the installed version, the latest release and its release notes,
whether that release is **signed** (it carries `SHA256SUMS.sig`), how this node
is installed, and the outcome of each past update with its steps. The check
runs at most once an hour (**Check now** forces it); with `VEYRS_UPDATE_URL`
empty — an air-gapped node — it is off and says so.

**Update method** (0.43.0): *Signed packages only*, *Git repository only* or
*Both*, stored installation-wide (`PUT /api/v1/admin/updates/methods`). The
git repository (0.44.0) is set in the console (URL, sealed token, allowed
signers; `PUT /api/v1/admin/updates/git`) unless `VEYRS_UPDATE_GIT_URL` in
`.env` pins it; the root updater clones the `vX.Y.Z` tag, checks the version,
the tree and (with signers) the tag signature, backs up and runs the
installer (`backend/veyrs/api/v1/updates.py:81-131`).

**Apply** appears only when the selected source can be applied. For a
**native** install: a newer, signed release (or tag), a pre-update backup
arranged, no request already queued and the updater spool writable. Since
0.42.4 a database on the same host needs no configuration (the updater runs
`scripts/backup.sh`); a remote database needs `BACKUP_DSN`,
`VEYRS_UPDATE_PRE_HOOK` or a deliberate `VEYRS_UPDATE_SKIP_BACKUP=1`. Since
0.56.0 a **Docker** install also applies an update from the console, but only
an *uploaded* `veyrs-<v>-update.tar` package and only when the host runs
`veyrs-docker-updater`; the package must carry the image bundle with its
signed checksum or (0.65.1) the `PATCH_FROM` of the small code-only package.
The API only queues the request; the root service on the host verifies the
signature with the installed release key, backs up, runs the installer and
checks `/healthz`. A git checkout is "managed by git deploy" and never updates
from here (`_can_apply`, `_can_apply_local`, `_can_apply_git`,
`backend/veyrs/services/updates.py:538-900`). Otherwise the tab states which
condition failed.

**Install from a local copy.** For a host that cannot reach GitHub, the same
tab lists release files found in the local update directory
(`VEYRS_UPDATE_LOCAL_DIR`) and lets you upload one release: the loose files
(`SHA256SUMS`, `SHA256SUMS.sig`, `veyrs-setup.sh`, the source tarball and,
optionally, the wheels tarball) or, since 0.55.2, the `veyrs-<v>-update.tar`
package as it is. Since 0.42.5 the wheels may be left out when every pinned
Python package is already installed. Uploads go in chunks to
`VEYRS_UPDATE_UPLOAD_DIR`, are verified against the release key shipped with
the installation, and are verified again by the root updater before anything
is installed; an unsigned copy cannot be applied. Procedure and failure
handling: [DEPLOYMENT.md](DEPLOYMENT.md#in-product-update-native-installs) and
[Updates](functional/updates.md).

## Platform pages (platform administrators)

These pages are installation-wide. Since 0.42.2 they open for an account with
`is_superuser` or with `platform:admin` in the organization VEYRS was
installed for (`org-admin` through its wildcard, or the `platform-admin` role).

| Page | What it does | Details |
|---|---|---|
| Outbound proxy (0.58.0) | Proxy address, credentials (sealed, never returned), bypass list with CIDR ranges, "always reach private addresses directly"; every outbound HTTP client uses it within 30 s, no restart; **Test** reports route, status and time | [Outbound proxy](functional/outbound-proxy.md) |
| Trust store (0.40.0) | Company root and intermediate CAs added to the public roots for every outbound TLS client; **Test a server** names the cause of a failure | [Trust store](functional/trust-store.md) |
| Web certificate (0.42.0) | The certificate VEYRS presents on HTTPS: generate a key and CSR here, or upload a PEM pair / PKCS#12; installed on each app node by `veyrs-tls-sync.timer`, on Docker (0.57.0) by the `tls` service, with **Publish HTTPS** on the host | [Web certificate](functional/web-certificate.md) |
| Modules (0.47.0) | Switch optional modules on or off; a module that is off answers 404 `module_disabled`, runs no job and loads no console script, and keeps its data. *Module jobs* lists the modules' scheduled jobs | [Modules](functional/modules.md) |
| Diagnostics (0.50.0) | Every app node's units judged against its role (`VEYRS_NODE_ROLE`), then the database, module jobs, the hourly tick and feeds, the notification queue, agents and the AI provider, each with the command that fixes it; deterministic, changes nothing (`GET /api/v1/system/diagnostics`, `veyrs diagnose`) | [Diagnostics](functional/diagnostics.md) |

## Jobs

Since 0.68.0 every write the console makes runs as a background job: the
console sends `Prefer: respond-async`, the API answers 202 with a job id, runs
the same request (same route, permissions and audit) and keeps its response
(`backend/veyrs/api/v1/background_jobs.py`). The **Jobs** page (icon beside
Settings at the sidebar foot since 0.85.1, `#/jobs`) lists each job with its
state, progress, duration and outcome; holders of `settings:admin` see
everybody's. **Stop** (`POST /api/v1/background-jobs/{id}/cancel`) ends a job
at its next checkpoint and rolls back what it did. An action still running
after a second shows *Running as a job. Open in Jobs* (0.74.0). Requests
without the preference (agents, API keys, scripts) and every `/auth/*` call
run as before.
