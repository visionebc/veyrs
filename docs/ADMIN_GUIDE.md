---
title: Administrator Guide
purpose: Give organization administrators the procedures for users, roles, policies, connectors, asset sources, secret storage, scanning mode and software updates.
scope: Day-two administration of one organization (and, where stated, the platform) through the console and the API; screen-by-screen detail is in frontend/console.md and installation is in DEPLOYMENT.md.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [frontend/console/app.js, backend/veyrs/security/permissions.py, backend/veyrs/security/platform.py, backend/veyrs/security/lockout.py, backend/veyrs/api/v1/admin.py, backend/veyrs/api/v1/cmdb.py, backend/veyrs/api/v1/integrations.py, backend/veyrs/services/sla.py, backend/veyrs/services/tenant_defaults.py, backend/veyrs/services/compliance.py, backend/veyrs/features/grc/catalog/__init__.py, backend/veyrs/services/secret_storage.py, backend/veyrs/security/secrets.py, backend/veyrs/services/retention.py, backend/veyrs/services/tick.py, backend/veyrs/services/mfa_admin.py, backend/veyrs/services/updates.py, backend/veyrs/config.py, backend/veyrs/cli.py, install.sh]
related: [USER_MANUAL.md, APP_FLOW.md, frontend/console.md, DEPLOYMENT.md, SYSTEM_MANUAL.md]
---

# Administrator Guide

For `org-admin`, `security-manager` and `compliance-officer` roles.

**Where the screens are.** Every administration screen named below as
*Administration → ...* lives under **Settings**, the pinned block at the foot
of the console sidebar (`#/configure` still redirects to `#/settings`,
`frontend/console/app.js:3042`); the Settings menu, its groups and the ⓘ
*About this section* panels are described once, in
[App Flow: Screen map](APP_FLOW.md#screen-map). The console
only decides what to ask for: the server enforces every permission.

## Users, teams and roles

```
POST /api/v1/users        {"email": "...", "full_name": "...", "role_slugs": ["security-engineer"]}
POST /api/v1/teams        {"slug": "netsec", "name": "Network Security"}
POST /api/v1/teams/{id}/members/{user_id}
```

Fourteen built-in roles map to operational personas rather than generic
tiers; each role's purpose and its full permission set are in
[Permissions and built-in roles](reference/permissions.md), and what
`platform-admin` opens is in [Platform pages](#platform-pages-platform-administrators).
Custom roles: `POST /api/v1/roles` with a permission list (API only; the
console's *Access → Roles* is read-only). `GET /permissions` returns the
complete `resource:action` registry. Since 0.93.0 nobody, `role:admin`
holders included, can create, extend or grant a role carrying a permission
they do not hold ([roles](functional/authentication-accounts.md#feature-roles-and-permissions)).

**Accounts in the console** (*Access → Users*, `user:write`): **Add user**
creates the account with one role (the (i) beside each says what it can do) and the password you type, active at once (it was called
*Invite user* before 0.42.2 and never sent an invitation; *Ask for a new
password at the first sign-in* sets `require_password_change`); **Edit**
changes the account, its roles, its per-account two-factor requirement and a
local password; **Require change** forces a new password at the next sign-in;
**Teams** in Add / Edit user sets *Member* or *Responsible* per team, while
*Scope…* limits what the person can see. What each action does and refuses:
[users](functional/authentication-accounts.md#feature-users) and
[teams and team scope](functional/authentication-accounts.md#feature-teams-departments-and-team-scope).
A locked account is lifted only on the host, with
`veyrs unlock --email ADDRESS --reason TEXT`
([lockout rules](functional/authentication-accounts.md#feature-password-login)).

**API keys** (*Access → API keys*): the console issues a key with the default
365-day expiry. Since 0.93.0 a key cannot be issued for longer, or without
expiry, unless the organization's policy allows it
(`PUT /api/v1/api-key-policy`, API only), and a key stops working when the
account that created it is deactivated
([API keys](functional/authentication-accounts.md#feature-api-keys)).

**Password policy and two-factor** (*Access → Password policy*): the policy,
the organization-wide two-factor switch and the methods people may set up are
specified in
[password policy](functional/authentication-accounts.md#feature-password-policy-forgotten-password-and-e-mail-change-0440)
and [multi-factor authentication](functional/authentication-accounts.md#feature-multi-factor-authentication-totp-e-mail-telegram).

**Organization** (*Platform → Organization*): name, locale and the sign-in
slug, whose old values stay valid as aliases
([organization record](functional/administration-platform.md#feature-organization-record)).
A platform administrator suspends and reopens the others under
*Platform → Organizations*; nothing deletes an organization with its data
([organizations](functional/administration-platform.md#feature-organizations-of-the-installation-01010)).

The direct *Accept risk* action on a finding or a whole CVE (the console button,
`POST /api/v1/findings/{id}/accept-risk`,
`POST /api/v1/vulnerabilities/{id}/accept-risk`) needs `risk:admin`, which among the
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

How the matching policy is chosen (lowest `priority` number first, a
`default` catch-all at 1000), what a change recomputes, and how a tenant gets
the built-in set (`bootstrap`, or `veyrs seed-defaults --org SLUG --apply`) are
in [Operator Reference §11](USER_MANUAL.md#sla-policies--how-long-may-this-stay-open).
Then attach an escalation ladder:

```
POST /api/v1/policies/escalation
{"slug": "critical", "name": "Critical", "levels": [
  {"level": 1, "after_hours": 4,  "notify": "team"},
  {"level": 2, "after_hours": 8,  "notify": "team_manager"},
  {"level": 3, "after_hours": 24, "notify": "security_manager"},
  {"level": 4, "after_hours": 48, "notify": "ciso"}]}
```

`after_hours` counts from the SLA **deadline**, not from detection, and each
`notify` name resolves to people as tabled in
[who is notified at each escalation level](functional/sla-escalation.md#who-is-notified-at-each-escalation-level).
`ciso` needs a tenant-defined role with that slug (there is no built-in one);
without it the level falls back to the `org-admin` users.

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

Every format, form field and default (`create_assets`, `target_asset`,
`dry_run`, `skip_records`/`review_hash`, `close_absent`/`absence_threshold`)
is in [Scanner import and connectors](integrations/scanners.md#submitting-a-file);
`GET /api/v1/integrations/importers` lists the parsers with their options. The
console's import review (*Data sources → Scanner import* or *Findings → Import
scan results*, 0.53.0) and the rules that close findings missing from a later
scan are explained in [Operator Reference §6](USER_MANUAL.md#6-getting-scan-results-in).

Leave **`create_assets=false`** unless you mean it: an import that invents
inventory quietly destroys the asset register's meaning. Records whose asset
cannot be identified are *rejected with a reason*, and the reasons plus a
sample are on the import run. Read them: a renamed hostname column silently
creating a 4,000-row blind spot is the classic failure.

## Asset sources (Administration → Asset sources)

Where VEYRS reads somebody else's inventory from. Three drivers
(`backend/veyrs/services/cmdb.py:941-949`):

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
`backend/veyrs/services/cmdb.py:1056-1064`).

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

An asset deleted in VEYRS that the source still has comes back when somebody
presses **Sync**, as a new asset; the scheduled sync leaves it deleted (0.110.1).

Since 0.68.0 Sync and Save run as background jobs (see *Jobs* below).
Routes: `backend/veyrs/api/v1/cmdb.py:345-1023`.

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
*Sync automatically* (0.106.0, under *Behaviour*) says how often VEYRS reads the
source on its own: every hour to every week, or only by hand; one day by
default. *Logs*, on the row of each source, lists every sync of that source with
who started it, what changed and why it failed. The syncs are run by the hourly
tick, so in Docker they need the `workers` profile; a source marked *Late* means
that the tick is not running. *Settings → Platform → Sync schedule* (0.107.0) lists
every automatic read, not only this one.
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
empty for them (`backend/veyrs/api/v1/cmdb.py:386`, `686`).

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
team. Several values can go to one team: choose the same team for each of them.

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
`backend/veyrs/services/itsm.py:376-380`). Credentials are sealed through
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
`frontend/console/app.js:8355-8481`). Since 0.80.0 remediation tickets are
grouped as sub-tickets of one parent per vulnerability and team, close when
their finding closes, and automatic ticketing has no per-run cap; since 0.108.0
an hourly pass also tickets the qualifying findings that have none; since
0.112.0 it is on for every open finding unless somebody saved another policy or
an external system owns the tickets, and *Tickets → Sync with CVE* does it now;
`veyrs group-tickets [--backfill] [--apply]` files older tickets (dry run by
default). See [Ticketing and ITSM](functional/ticketing-itsm.md).

## AI policy

The single most important admin setting. In the console it is *Settings →
Intelligence & AI → AI providers & policy* (`#/aiconfig`, since 0.43.0; tabs
Providers, Policy, AI audit). Since 0.42.3 an `openai` or `openai_compatible`
provider may sign in with an expiring token instead of a static key (a user
sign-in to a token URL, or OAuth 2.0 client credentials). **Test connection**
(`POST /api/v1/ai/providers/{id}/test`, `ai:admin`, since 0.110.0) signs in and asks
the model one word; after a 404 it finds and saves the right Base URL on the same
host, and when the outbound proxy is what fails it saves the direct connection
(0.117.0). A provider can be edited since 0.117.0. Defaults are restrictive (`backend/veyrs/models/ai.py:94-109`):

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
sensitive text back (`backend/veyrs/api/v1/ai.py:714-735`).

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

The `veyrs` commands an administrator runs (feed syncs, re-scoring,
`seed-defaults`, `secrets`, `prune`, `unlock`, ...) are listed once, in
[System manual §3](SYSTEM_MANUAL.md#3-command-line-reference); what the
installers schedule (the intelligence worker, the hourly tick and its
`veyrs maintenance` steps, retention pruning, the updater and backup timers)
is in [Services, units, vhosts and ports](operations/services.md). From the
console, a platform administrator can queue **Refresh all feeds now**
(optionally reloading the whole NVD history) under *Platform → Network access
→ Threat intelligence feeds*, or run `veyrs intel-refresh request [--full-nvd]`
(`backend/veyrs/api/v1/intel_refresh.py`); `GET /api/v1/intel/health` shows
feed freshness and the last tick ([Threat intelligence](integrations/threat-intel.md)).

## Secret storage: local or an external vault

VEYRS stores credentials for the systems it talks to (AI providers, ITSM
connectors and their inbound secrets, scanner connectors, asset sources,
threat sources, webhook endpoints, TIP feeds, SOAR webhooks, XDR connectors,
authenticator-app secrets, the LDAP service account, the RADIUS secret and the
OIDC client secret, and since 0.93.0 the optional modules' tokens and the
installation-wide secrets such as the web certificate key; the registry is
`COLUMNS`, `SETTINGS_SECRETS`, `GLOBAL_COLUMNS` and `INSTALLATION_SECRETS`,
`backend/veyrs/services/secret_storage.py:59-106`). By default they are
encrypted with `VEYRS_ENCRYPTION_KEY` — which lives in `.env` **on the same
host as the database**. Anyone who can read that disk can read every one of
them. Pointing VEYRS at HashiCorp Vault or OpenBao moves them off the host.
What is stored where is in [SECURITY.md §Secrets at rest](SECURITY.md#secrets-at-rest);
the settings are in [SYSTEM_MANUAL.md §2.2.1](SYSTEM_MANUAL.md#221-secret-storage-local-fernet-or-an-external-vault).

**Administration → Secret storage** shows the mode, the vault's health, how
many of this organization's credentials are still on the host and the next
command to run ([secret storage status](functional/administration-platform.md#feature-secret-storage-status)).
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
audit log it changed (`migrate`, `backend/veyrs/services/secret_storage.py:374-450`).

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
(`gc`, `backend/veyrs/services/secret_storage.py:519-571`).

## Audit

```
GET /api/v1/audit?action=finding.transition&limit=100
GET /api/v1/ai/audit?decision=blocked
```

The three logs (`audit_log`, `auth_events` for sign-in attempts,
`ai_audit_log`), their append-only guarantee and retention, the sign-in event
route no console page shows, and the changes that write no audit row are
specified once, in
[audit trail query](functional/authentication-accounts.md#feature-audit-trail-query).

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
Each node appears as an asset named after its IP (give it an *alias* in **Edit** on the
asset page to find it by name); the *Last report* line shows
when SATOM last reported. Turning the connection off disables the agent (SATOM
gets a 403); turning it back on re-enables it and the code SATOM holds keeps
working. **New pairing code** retires the old one at once. The connection needs
the *Scanning agents* module on (Administration → Modules).

API: `GET`/`PUT /api/v1/satom-link`, `POST /api/v1/satom-link/code`
(`agent:read` to read, `agent:admin` to change).

### WAF attacks from SATOM (0.124.0)

The same connection carries the attacks SATOM reads from its FortiWeb and FortiADC
appliances, Machine Learning detections included. There is nothing to configure: a SATOM
that supports it starts sending within 10 minutes, then every 2 minutes. The FortiWeb
does not send logs to VEYRS and needs no change.

| Where | What you see |
|---|---|
| *Security operations › Sources health* | The source **SATOM**, created with the first attack. It is reported silent after 7 days, because a quiet WAF is normal |
| *Security operations › Event search* | One event per attack, dataset `fortiweb.attack` or `fortiadc.attack` |
| *Security operations › Sentinel* | The incident, with *Reported by SATOM INC-…* |
| Timeline of the incident | The verdict of the SATOM operator: attack or false positive |

An incident whose detections are all false positives in SATOM is closed here as a false
positive. An incident that is already closed is not opened again by a verdict.

It needs the modules **Security events** and **Sentinel** on (*Administration › Modules*).
To stop only the attacks and keep the inventory, edit the source **SATOM** in *Sources
health* and untick *Enabled*, or pause the scheduled action *VEYRS WAF attacks* in
SATOM.

Blocking does not change: receiving attacks gives VEYRS no way to act on a SATOM
appliance. Who responds is decided in *Settings › Sentinel › SATOM peer*.

| Problem | Cause and fix |
|---|---|
| No source **SATOM** | SATOM has read no attack since it was connected, or its version does not send them. In SATOM, *Settings › Integrations › VEYRS* shows the last delivery |
| SATOM shows *the Events module is switched off in VEYRS* | Turn on **Security events** |
| SATOM shows *the SATOM event source is disabled in VEYRS* | Enable the source again. SATOM sends what is missing |
| Events arrive but there is no incident | Turn on **Sentinel**. Its sweep runs every 3 minutes |

API: `POST /api/v1/agents/self/satom/events` with the pairing code. Up to 500 attacks and
200 verdicts per call.

### Scanning agents (0.111.0)

*Settings → Scanning agents* runs the programs that scan for VEYRS. Reading it needs
`agent:read`, changing it `agent:admin`.

**Scanner on this server.** *Turn on* downloads nuclei and its templates from GitHub
(about 70 MB, through *Settings → Outbound proxy* if there is one), creates the agent
and starts it. The state goes from *Starting* to *Running* in under a minute after the
download. It needs active scanning on (*Settings → Scanning*). Then use *Edit* on its
row to choose the **Allowed targets**: the list starts empty and it scans nothing
outside it. *Scan now* on the same row starts a nuclei scan of one target (the target
must also be in the asset inventory, unless *Edit* says otherwise). *Nuclei scans of
SATOM* adds the SATOM addresses by itself.

- **No Internet on the server:** a platform administrator opens *This server has no
  Internet access*, downloads the two files on another computer and uploads them.
- **Templates** decide what the scanner sends, so VEYRS downloads the version chosen for
  each release and checks its SHA-256 (since 0.122.0; before, the newest one every week).
  A new VEYRS release brings newer ones within a day (Docker: with the `workers` profile).
  *Update templates* downloads the newest published version at once, on your decision, and
  VEYRS keeps it until a release brings a newer one. Templates you upload are never replaced.
- *Not answering*: the service that runs it is not up. It is `scanner` on Docker and
  `veyrs-scanner.service` on a native installation; `logs scanner` or `journalctl -u
  veyrs-scanner` says why.
- **Turn off** disables the agent and stops it, a scan in progress included.

**Agents on other machines**, for networks this server cannot reach: *Add an agent on
another machine* shows once the values that agent needs. The program is installed on
that machine as [integrations/agent.md](integrations/agent.md) says.

**Before a device can be scanned** all of this must be true. The page repeats it above the
list of devices:

| # | Condition | Where |
|---|---|---|
| 1 | Its IP address or network name is in the **asset inventory** | *Add devices* here, or *Assets* |
| 2 | That address or name is in the **Allowed targets** of the agent | *Add devices* here, or *Edit* on the agent |
| 3 | The agent accepts it on its own machine | Once per agent, see below |

An address that is not in the inventory is not in the list and is not scanned: its findings
would have no asset to belong to. This is also true when a rule such as `192.0.2.0/24`
allows its network: the rule gives permission, and each device still has to be registered.

**Condition 3.** An agent has a list on its own machine, `VEYRS_AGENT_ALLOW`, and refuses
what is not in it, whatever VEYRS asks. With the value `@console` (agent 1.6.0 or later) it
takes the allowed targets of this page and there is nothing else to edit there:

```bash
# on the machine of the agent, once: /etc/veyrs-agent/agent.env
VEYRS_AGENT_ALLOW=@console
```

```bash
systemctl restart veyrs-agent
```

Within a minute the page says *This agent takes its targets from this page*. The scanner on
the VEYRS server always works this way. Keep a list there, instead of `@console`, when the
people who run that machine must have the last word: with `@console`, whoever holds
`agent:admin` in VEYRS decides everything the agent may scan.

**Devices to scan** (0.125.0) lists the assets the chosen agent may scan. *Add devices*
(needs `agent:admin` and `asset:write`) takes one per line, the address or the network name
and then, if you want, a name for the inventory:

```
192.0.2.10 fw-branch-1
www.example.com
```

Each one is added to the asset inventory, or found there by address or name, and to the
allowed targets of the agent. All the lines are added or none, and the message says which
line is wrong. **Group** puts a tag on them, to filter the table and scan them together.
Tick the devices and press *Scan selected* (`agent:write`): one nuclei scan for each, and a
device that already has one waiting or running is skipped. To stop scanning a device, take
it out of the **Allowed targets** of the agent (*Edit*). An agent holds 200 rules: for more
devices, allow their network instead.

**Package inventory** (0.125.0) is for Linux servers that report their installed packages.
VEYRS scans nothing: the server sends the list, and it works with active scanning off.

1. *Add a Linux server*: the host name or the address. If it is not in the asset inventory,
   it is added.
2. Run the command VEYRS shows, once, on that server. It needs root, systemd, `curl`,
   Python 3.7 or later, and must trust the certificate of VEYRS. It creates the service
   `veyrs-inventory` with its own account, in `/opt/veyrs-inventory` and
   `/etc/veyrs-inventory.env`. If the first report fails, it says why and starts nothing.
3. The row changes to *Connected*, with the number of packages. The list is sent again every
   6 hours.

The command contains the credential of that server, which can only report the packages of
that server. *New install command* replaces it: the old one stops working. To remove the
service, run on the server:

```bash
systemctl disable --now veyrs-inventory
rm -r /opt/veyrs-inventory /etc/veyrs-inventory.env /etc/systemd/system/veyrs-inventory.service
userdel veyrs-inventory
```

The scanner service has no database credential. It reads the token, the allowlist and
the files VEYRS leaves in `var/agent/local`, and it cannot write there.

### Nuclei scans of SATOM (0.92.0)

On the same tab, under the connection, the **Nuclei scans of SATOM** card lets
VEYRS scan the SATOM nodes with nuclei. VEYRS asks; SATOM decides.

1. In VEYRS, tick *Enabled*, pick the **Scanner** (normally the scanner on this
   server; if there is none, the card has a button to turn it on), a **Profile**
   (Quick or Full) and a **Schedule** (Off = on demand, Daily, Weekly), and
   **Save**. The card shows *Waiting for SATOM to allow it*.
2. In SATOM, **Settings → Integrations → VEYRS** shows the request with the
   scanner's address; one click on **Allow nuclei scans** grants it. SATOM asks
   VEYRS every 10 minutes; if the request is not there yet, press **Send now**. SATOM can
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

## Connecting FORGE (Administration → FORGE)

FORGE designs the WAF protections and tests them. The connection works in both directions:

- **VEYRS → FORGE**: when an ARTEX finding can be stopped by a WAF, VEYRS sends FORGE the request for the
  signature. For this the key needs the FORGE permission `research.edit`.
- **FORGE → VEYRS**: *Compensating controls* shows which protections FORGE proved with its ARES tests, and
  which proofs no longer count. For this the key needs no permission. FORGE 0.32.0 or later.
- **FortiGate IPS → VEYRS** (0.129.0): SATOM reads every hour what the IPS of each FortiGate blocks, FORGE
  (0.35.0 or later) says it for each CVE, and the tick of VEYRS reads it every 15 minutes. An open finding is
  **covered** when every address of its asset is inside a network where the IPS blocks its CVE and nothing gets
  past; then the control `ips` counts in its risk. With a gap, or an address somewhere else, it is **partial**
  and counts for nothing. The finding is never closed by this. A reading more than 26 hours old, or a FORGE that
  is disconnected, ends it. Each change is an event in the history of the finding (`ips_coverage_changed`).

1. In FORGE, create a user for VEYRS and an API key for it.
2. In VEYRS, **Administration → FORGE**: write the `https://` address, paste the key and press *Test and save*.
   The connection is saved only if FORGE answers. The key is stored sealed and is never shown again; a stored
   key is not reused for another address.

VEYRS reads the proofs from FORGE when the page is opened and stores none. If FORGE does not answer, the page
says so; it does not show an empty list.

API: `GET`, `PUT` and `DELETE /api/v1/forge-link` (`agent:read` to read, `agent:admin` to change) and
`GET /api/v1/forge-link/protection` (`risk:read`) and `GET /api/v1/forge-link/ips` (`finding:read`), and
`ips_coverage` in every finding.

## Software update (Administration → Software update)

Platform administrators only: the installed version belongs to the
installation, not to one organization.

The tab shows the installed version, the latest release and its release notes,
whether that release is **signed** (it carries `SHA256SUMS.sig`), how this node
is installed, and the outcome of each past update with its steps. The check
runs at most once an hour (**Check now** forces it); with `VEYRS_UPDATE_URL`
empty — an air-gapped node — it is off and says so.

**Update method** (0.43.0): *Signed packages only*, *Git repository only* or
*Both*, stored installation-wide. Since 0.93.0 (SEC-01) the console sets only
the git repository's URL and sealed token: its tag must verify against signers
the **host** controls (`VEYRS_UPDATE_GIT_ALLOWED_SIGNERS` in `.env`, else the
installed release key), so whoever chooses the repository cannot also choose
who may sign it. A repository pinned in `.env` follows the same rule unless the
host also sets `VEYRS_UPDATE_GIT_ALLOW_UNSIGNED=1`.

**Apply** appears only when the selected source can be applied (native: a
newer signed release or tag, a pre-update backup arranged, no request queued;
Docker: an *uploaded* `veyrs-<v>-update.tar` with `veyrs-docker-updater` on the
host); otherwise the tab states which condition failed. A host that cannot
reach GitHub installs from release files in `VEYRS_UPDATE_LOCAL_DIR` or from
an upload. Every condition, the git rules and the upload are specified in
[Software update](functional/updates.md); the procedure and its failure
handling in [DEPLOYMENT.md](DEPLOYMENT.md#in-product-update-native-installs).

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
| Sync schedule (0.107.0) | Everything VEYRS reads on its own (asset sources, NVD, EPSS, KEV, CWE, scanner and ITSM connectors, module feeds and connectors): how often, last success, next, and what failed or is late; each row links to where it is changed (`GET /api/v1/system/schedule`) | [Automation](integrations/automation.md#settings--sync-schedule-01070) |
| Diagnostics (0.50.0) | Every app node's units judged against its role (`VEYRS_NODE_ROLE`), then the database, module jobs, the hourly tick and feeds, the notification queue, agents and the AI provider, each with the command that fixes it; deterministic, changes nothing (`GET /api/v1/system/diagnostics`, `veyrs diagnose`) | [Diagnostics](functional/diagnostics.md) |

## Jobs

Since 0.68.0 every write the console makes runs as a background job; the
**Jobs** page (icon beside Settings at the sidebar foot, `#/jobs`) lists them
and **Stop** ends one at its next checkpoint, rolling back what it did.
Holders of `settings:admin` see everybody's. How it works, and which requests
never become jobs: [background jobs](functional/administration-platform.md#feature-background-jobs-0680).
