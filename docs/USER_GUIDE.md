---
title: User Guide
purpose: Give security engineers, team leads and asset owners the short, API-level version of working in VEYRS: queue, risk score, lifecycle, risk acceptance, tickets, SLA, advisories, search and reports.
scope: Daily-use concepts and the API calls behind them; screen-by-screen console navigation is in frontend/console.md and APP_FLOW.md, the long explanations are in USER_MANUAL.md.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/api/v1/auth.py, backend/veyrs/api/v1/findings.py, backend/veyrs/models/vulnerability.py, backend/veyrs/services/sla.py, backend/veyrs/services/engagements.py, backend/veyrs/services/reporting.py, backend/veyrs/services/report_builder.py, backend/veyrs/api/v1/tickets.py, backend/veyrs/api/v1/exports.py, frontend/console/app.js, frontend/console/modules/xdr.js, frontend/console/modules/dashboards.js]
related: [USER_MANUAL.md, APP_FLOW.md, ADMIN_GUIDE.md, frontend/console.md, API.md]
---

# User Guide

For security engineers, team leads and asset owners working in VEYRS.

Each section names the API call behind the action. Where a screen exists, it is named by its menu path: **Work -> Recent changes**, **Reporting -> Schedule**. The console groups are Overview, Work, Estate, Intelligence and Reporting, and **Settings** (pinned at the foot of the sidebar, with the **Jobs** icon beside it since 0.85.1); optional modules add their own groups. Reporting lists *Audit Log* first (0.87.4), then *Compliance*, *Report catalogue* and *Schedule*. See [Console reference](frontend/console.md) for every screen.

**About this section** (0.91.0): every page you open from the menu or from Settings, and each Administration tab, has an ⓘ button right after its title. Hover it, focus it with the keyboard or tap it, and a panel opens with three short paragraphs: what the section is for, what it holds, and what you can do there. On a touch screen a tap pins the panel open; a tap elsewhere or Escape closes it. The button is left out of print-outs. A record's own page (a finding, an asset, a ticket) has none, because the record is the subject there. The texts are English in 0.91.0, whatever the console language (`PAGE_HELP`, `frontend/console/app.js:883`; `decoratePageHelp()`, `frontend/console/app.js:1277`).

## The idea in one paragraph

VEYRS does not show you a list of vulnerabilities. It shows you a list of
**findings** - a specific flaw, on a specific asset, at a specific location -
ranked by what that flaw would actually cost *you*, not by its CVSS score. A 9.8
on an isolated lab box outranked by a 6.5 on your internet-facing payment
gateway is the system working correctly.

## Logging in

```
POST /api/v1/auth/login
{"identifier": "you@example.com", "password": "...", "organization": "acme"}
```

`identifier` is a username or an email address (the older field name `email`
is still accepted in its place). `organization` is the organization slug and is
only required if your identifier exists in more than one tenant; the console
always sends it. You get an access token (30 min by default,
`VEYRS_ACCESS_TOKEN_MINUTES`) and a refresh token (14 days by default,
`VEYRS_REFRESH_TOKEN_DAYS`, rotates on use). In the console you do this on the
sign-in page, and it opens on Dashboards (`#/dashboard`).

- **Forgot your password?** on the sign-in page (0.44.0, local accounts, if
  your organization allows it) e-mails an 8-digit single-use code valid 15
  minutes (`POST /api/v1/auth/password/forgot`).
- When your password is about to expire under the organization's policy, the
  top bar says "Password expires in N days"; an expired password, or one an
  administrator asked you to change, opens only the change-password screen.
- **Your account** is the menu in the top-right corner (0.48.0): *My account*,
  the console **Style** (Current, Atlas, Mono, Sentinel), **Appearance**
  (Light, Dark, System) and **Language**, Documentation and Sign out. Style,
  appearance and language are stored on your account
  (`PATCH /api/v1/auth/me/preferences`, `PUT /api/v1/auth/me/locale`), so they
  follow you to any browser.
- If VEYRS is updated while your tab is open, a banner asks you to reload
  (0.69.2; the console re-reads `/healthz` every minute,
  `appVersion()`, `frontend/console/app.js:2980-2998`).

## Your queue

`GET /api/v1/findings?state=new&order=risk`

`order` is one of `risk` (default, highest risk first), `sla`, `detected`,
`severity`, `epss`, `cvss` or `oldest` (`backend/veyrs/api/v1/findings.py:293`).

Useful filters: `severity`, `risk_level`, `kev=true`, `min_epss=0.5`,
`sla_breached=true`, `assigned_team_id`, `exposure=internet`. Since 0.78.0
`risk_score`, `cvss_score`, `epss_score` and `age_days` take a short
comparison: `9.8`, `>=7`, `<5`, `7-9` (EPSS as the percent the column shows,
age in whole days; a finding with no score never matches a comparison, and a
malformed expression is a 422). `GET /api/v1/findings/groups?by=cve|asset|team|severity`
returns the same queue grouped, with every `/findings` filter and
`order=risk|epss|cvss|sla|oldest|count` (`backend/veyrs/api/v1/findings.py:335-340`).

### The Findings page in the console

- **Grouped** is the default layout (0.48.0): one row per CVE, asset, owning
  team or severity with its roll-up, opened in place, with *Expand all* /
  *Collapse all*. **List** is the flat table with its pager.
- **Every column filters from its header** (0.78.0 in List, 0.81.0 in
  Grouped): severity, the name column, risk, CVSS, EPSS, KEV, state, age,
  owner and SLA. On narrow screens the filters move back to the bar.
- **Saved view** is a select at the start of the filter bar (0.81.0): the
  starter views (*Critical, internet-facing*, *Known exploited (KEV)*, *Past its
  SLA*) and your own pinned views.
- **Save as my default** (0.83.0) stores what is on screen (filters, layout,
  group by, sort) in your profile, so the list opens that way from the menu on
  any browser; it reads *Remove my default* when the screen already matches.
  *Clear filters* still shows the bare list. The same button is on Assets,
  Vulnerabilities and the other lists; Tickets saves your picks on its own
  (see *Tickets*).
- **Import scan results** opens the import review (rows to untick before
  anything is written; 0.53.0). **Add advisory** opens *Adding an advisory by
  hand* below.

Or ask in plain language:

```
POST /api/v1/ai/search
{"question": "critical KEV findings on internet-facing systems with EPSS above 0.5"}
```

The response includes the **structured query it actually ran** (`query`) and a
one-sentence restatement (`explanation`); a question it could not map to its
closed grammar answers `understood: false` with an `error` and a `hint`
(`backend/veyrs/services/ai/capabilities.py:484-502`). If the interpretation is
wrong, rephrase the question: the endpoint takes only `question`
(`NlSearchRequest`, `backend/veyrs/api/v1/ai.py:121-122`), so there is no call
that runs an edited query. An opaque natural-language search in a security tool
is a liability - you must be able to prove what was asked.


### Sorting a table

Every table in the console sorts by its columns: click a column header, click
it again to reverse. Long lists (findings, vulnerabilities, assets, tickets,
the audit log) are sorted by the server, so the order covers every page, not
only the one on screen. Shorter tables, such as the ones in Settings, sort on
the spot. Numbers and dates sort high to low on the first click, words A to Z,
and empty cells always go last. Severity, priority and criticality sort by
rank (critical first), not alphabetically.

## Reading a risk score

Every finding carries five numbers:

| Score | Question |
|---|---|
| Technical | how bad is the flaw itself |
| Exploitability | how likely is it to be used against you |
| Business | what does it threaten |
| Exposure | how reachable is it |
| **VEYRS Risk** | the weighted result, plus policy floors |

`GET /api/v1/findings/{id}` returns `risk_explanation` with every contributing
factor, its raw value, its weight and the points it added - plus any policy
adjustment that fired (`kev_floor`, `age_penalty`, `control_credit`).

For a narrative version:

```
POST /api/v1/ai/findings/{id}/explain
```

The numbers come from VEYRS; only the prose comes from a model. If no model is
available you still get the facts, labelled `degraded`.

## The lifecycle

```
NEW -> TRIAGED -> RISK_ASSESSED -> ASSIGNED -> IN_PROGRESS -> MITIGATION ->
REMEDIATED -> VERIFICATION -> VERIFIED -> CLOSED
```

Side states: `FALSE_POSITIVE`, `DUPLICATE`, `ACCEPTED_RISK`, `EXCEPTION`,
`DEFERRED`. With the `intel_plus` module on, four more: `CONFIRMED`,
`EXPLOITABLE`, `MITIGATED` and `REOPENED` (`backend/veyrs/models/vulnerability.py:44-55`;
see [App Flow](APP_FLOW.md#work-a-finding-from-open-to-closed)).

```
POST /api/v1/findings/{id}/transition   {"state": "triaged", "note": "confirmed"}
```

An invalid transition is refused with `409` and the message
`<current> -> <target> is not an allowed transition`
(`backend/veyrs/services/correlation.py:383-384`); the legal edges are the
table in [App Flow](APP_FLOW.md#work-a-finding-from-open-to-closed). Every
transition writes a `finding_event` with actor and timestamp.

**A remediated finding that reappears in a later scan is reopened as a
regression**, not silently duplicated - and the SLA clock restarts. A failed
patch does not quietly vanish from the queue.

**Every close and reopen says why.** The finding's *Why did this change?*
panel (and `GET /api/v1/findings/{id}/attribution`) gives each transition a
cause - re-import absence with the run ids and who vouched for coverage, the
operator, the ticket closed in an external system, the workflow, the expired
acceptance, the installed version that changed - and, for a reopen, which scan
saw it again, how long after closure, and whether the installed version moved
in between. *Work -> Recent changes* lists them across your estate. A cause
that was not recorded is shown as such, naming the missing fact.

## Accepting risk

```
POST /api/v1/findings/{id}/accept-risk?reason=compensating%20WAF%20rule&until=2026-12-31
```

`reason` (at least 10 characters) and the optional `until` date are query
parameters, not a JSON body. Requires `risk:admin`. This direct acceptance
records `until` on the finding but does not reopen it on that date.

For an acceptance that expires on its own, request a formal one with
`POST /api/v1/engagements/risk-acceptances` (`risk:write`); a second named
user approves it, and when its `expires_on` date passes the hourly maintenance
tick expires it (step `expire-acceptances`, `backend/veyrs/services/tick.py:183-184`)
and its findings return to the queue rather than staying accepted by neglect. Accepted findings are
excluded from MTTR, because closing tickets is not fixing things.

## Tickets

```
POST /api/v1/tickets
{"finding_id": "...", "ticket_type": "remediation", "title": "...", "priority": "critical"}
```

Types follow ITIL: `incident`, `problem`, `change`, `remediation`,
`service_request`. **Change tickets require approval before they can move to
implementation** - the state graph enforces it.

For a starting point:

```
POST /api/v1/ai/findings/{id}/ticket-draft
```

Returns a *draft* with summary, description and acceptance criteria. AI never
creates the ticket; you do, through the normal endpoint with the normal audit
trail.

### Tickets in the console

- **Board first** (0.82.0): *Tickets* opens a board with one column per state
  (Open, In progress, On hold, Verifying, Done, Cancelled; changes add their
  approval columns). Drag a card, or use ⋯ *Move…*; only the moves the
  ticket's lifecycle allows are offered. Quick filters: search, type tabs,
  priority, team, *Show sub-tickets*. **List** (`#/tickets?view=list`) is the
  table.
- **Your picks are kept** (0.84.0): Board or List, type, priority, team, *Show
  sub-tickets* and, in the List, state and sort are saved on your account as
  you pick them and every Tickets page opens with them. Search text is not
  kept; *Clear filters* in the List clears them.
- **Grouped by vulnerability** (0.80.0): a finding's remediation ticket is a
  sub-ticket of one parent per vulnerability and team ("Remediate CVE-… on N
  assets"). Resolving or cancelling the parent does the same to its open
  sub-tickets; the last sub-ticket closing resolves the parent. A sub-ticket
  closes on its own when its finding does (re-import absence, version out of
  range, verification, a person's close), with the reason logged as
  `closed_by_finding`.
- **Ticket page** (0.85.0): the *Detail* card shows the ticket on the left and
  the **device** on the right (asset fields, then every field each asset
  source synced, raw payload folded); a group ticket lists its devices, one
  fold each. Links to Jira or ServiceNow appear folded under *External links (n)*
  only when the ticket was pushed there (`frontend/console/app.js:5788-5793`).
- **Comments** (0.87.0) are a card with a **+** and a count. The editor has
  bold, italic, strikethrough, code, lists and links (Ctrl+B, Ctrl+I;
  Ctrl+Enter sends); the body is stored as a small Markdown subset. Every
  comment has **Reply** (one level of threads; `parent_id` on
  `POST /api/v1/tickets/{id}/comments`). Typing **@** lists your organization's
  active users (`GET /api/v1/tickets/mentionable`, `ticket:write`); the person
  mentioned gets a `ticket.mentioned` notification once. You can edit or delete
  your own comments; other people's per the organization's comment policy
  (0.80.0). The previous text stays in the ticket history.

## SLA

Every finding gets a due date from the first matching SLA policy. Typical:

| Condition | Due |
|---|---|
| Critical + KEV + internet-facing | 4 hours |
| Critical | 24 hours |
| High | 7 days |
| Medium | 30 days |
| Low | 90 days |

Breaches escalate on a ladder: the built-in one notifies the team 4 hours past the
deadline, the team manager at 8 hours, the security manager at 24 hours and the
CISO at 48 hours (`backend/veyrs/services/sla.py:101-104`).
**Escalation notifications cannot be muted** - that is the point of them.

**Who sees a notification in the bell (0.92.1).** If you belong to one or
more teams, the bell shows notifications about your teams' work: the notified
team, or the team the finding or ticket is assigned to. If you belong to no
team, it shows every team's. Administrators also get the notices addressed to
administrators. Mentions, approvals and your daily digest always reach you.
Email is not filtered this way (`backend/veyrs/services/notifications.py`,
`_bell_audience`).

`GET /api/v1/dashboard/sla` shows attainment by severity, current breaches and
what is due within three days. On the posture dashboards (module `dashboards`)
the **Remediation SLA** widget (0.85.2) shows the on-time percentage and its
distance from the 90 % target, one bar split into on time and late, and one row
per severity with its own bar and late count; each late count opens the late
findings of that severity. See [Posture dashboards](functional/dashboards.md).

## Uploading an advisory

```
POST /api/v1/documents   (multipart)
```

PDF, DOCX, HTML, XML, CSV, JSON and plain text (`extract_text`,
`backend/veyrs/services/documents.py:80-101`). VEYRS extracts the text, classifies the
document, mines CVEs / products / affected and fixed versions / CVSS vectors, and
correlates against your inventory. A document only references CVEs that are
already in the VEYRS CVE database; for an advisory whose CVE is not published
yet, or to state the affected versions yourself, see *Adding an advisory by
hand* below.

Entity extraction is deterministic parsing, not a model - "which CVEs does this
mention" must be complete and reproducible.

## Adding an advisory by hand

Intelligence → **Vendor advisories** → **Add advisory** (the same button is on
Findings and on Documents & Advisories). Use it when a vendor warns you before
the CVE is public — an advance PSIRT e-mail under embargo — or when the advisory
only exists as an e-mail or a PDF.

1. Paste the whole e-mail (or the text of the PDF) and press **Read the text**.
   VEYRS fills the form with fixed rules, not with an AI model, so text under
   TLP never leaves the installation. Read the notes it shows: it warns when the
   published CVSS is the temporal score, when the advisory contradicts itself,
   or when it found no version table.
2. Check every field. The **Affected versions** table is what matters: one row
   per branch, *From* and *Through* inclusive, *Below* = the first version that
   is not affected, or *Every version*.
3. **Check the inventory** shows which assets run the product, read from their
   installed software, their operating system and version, or their hardware
   model, and says *affected*, *not affected* or *version unknown*. Nothing is
   written yet.
4. **Create advisory and findings** raises one finding per affected asset.

Things to know:

- An asset whose version VEYRS does not know never gets a finding. It is listed
  under *version unknown*: record the version in Inventory, then press **Check
  the inventory again** on the advisory page.
- If the CVE is not yet in the VEYRS CVE database, the findings hang off a
  provisional vulnerability with the advisory’s score. When NVD publishes the
  CVE, the hourly maintenance tick (step `relink-cves`) moves them onto it, with
  the NVD score, EPSS and KEV. Nothing to do by hand.
- After an upgrade, **Check the inventory again** closes the finding of every
  asset now running a version outside the affected ranges.
- A TLP:AMBER, AMBER+STRICT or RED advisory keeps its findings away from
  external AI providers; local models still answer.

## Host activity (XDR module)

With the XDR module on and `xdr:read`, the finding and asset pages carry a
**Host activity** panel (0.90.1): the signals the connected EDR or SIEM
reported on the asset's host in the last 7 days, grouped by alert, the XDR
detections that involve the host, and a link to its timeline. The host is the
asset's `hostname`, which must equal the SIEM agent name
(`frontend/console/modules/xdr.js:294-315`). See [XDR](functional/xdr.md).

## Search

`GET /api/v1/search?q=CVE-2021-44228` searches CVEs, vulnerabilities, products,
assets, findings, tickets, documents, knowledge and news - filtered by what you
are allowed to see (`backend/veyrs/services/search.py:37-47`). Matching
is a case-insensitive substring match (`ILIKE`). `GET /search/semantic` exists, but
no vector backend ships (Planned): it always answers with lexical results and
`mode: lexical` (`services/search.py`).

## Reports

`GET /api/v1/reports` lists what you can export. Each renders to JSON, CSV, XLSX,
PDF or, since 0.86.0, Word (`docx`) (`FORMATS`, `backend/veyrs/services/reporting.py:36`):

```
GET /api/v1/reports/executive/export?format=pdf
```

Every export carries a provenance header: organization, exact moment, VEYRS
version, and a note that figures are a snapshot. Re-generate before relying on
them.

### Exporting what you are looking at

Every section of the console exports where you are, since 0.86.0: each card
that holds a chart, a table or a list of fields has an **Export** menu in its
header, and every list page (Findings, Assets, Vulnerabilities, Tickets...)
has one next to its other buttons.

- **CSV, Excel, Word, JSON** carry the section's rows exactly as shown: the
  same columns, values and filters. A list exports every row its filters
  select, not only the page on screen (up to 10,000 rows; the message says
  when it stopped short). A chart exports its numbers (its *Show data* table
  when it has one). Each file starts with the provenance header and the
  export is recorded in the Audit Log (`report.exported`).
- **PDF** prints the section itself: your browser's print dialog opens on that
  card or list alone, and *Save as PDF* writes what you see, charts and
  colours included.

API: `POST /api/v1/exports/section` with `{title, format, source, sheets:
[{name, columns, rows}]}`; formats `csv`, `xlsx`, `json`, `docx`.

The former **Reporting -> Reports** page (fixed reports and the builder) is
gone from the console. `GET /api/v1/reports/{slug}/export` and the
`/api/v1/report-builder` routes still answer API clients.

### Scheduling a report to your mailbox

**Reporting -> Schedule** -> **New schedule**: pick a report from the
catalogue, a format (PDF, Excel, Word, CSV, JSON), daily / weekly / monthly
and a time in your own time zone, plus the report's filters. VEYRS generates
it on time, keeps the file under *History* and e-mails it to you with the file
attached (up to 10 MB; larger files arrive as a link).

- Anyone with `report:read` schedules reports for themselves and sees and
  manages only their own schedules and their history.
- `report:write` can add other people of the organization as recipients and
  manages every schedule.
- A schedule's report still needs its own read permission, and a
  team-restricted account cannot schedule estate-wide reports.

## Things that will surprise you

- **A dashboard number always shows its denominator.** "12 critical" is a
  number; "12 critical of 430 open, on 38 of 512 assets" is information.
- **MTTR over a small sample is flagged unreliable** rather than drawn as a
  confident line.
- **Top assets are ranked by peak risk, not by finding count.** Forty
  informational findings on a lab box do not outrank one KEV on the gateway.
- **A finding missing from a scan is not closed on the spot** (except in a
  `ci_cd` engagement, see below). It becomes a stale
  candidate; a host that was offline during the scan is not a remediated host.
  Only findings the *same scan test* reported before, on hosts the run
  covered, are counted, and only after consecutive misses: 1 for a `ci_cd`
  engagement, 2 for `scheduled` (including the default *Continuous scanning*
  engagement), never for `interactive`. Then the finding moves to `remediated`, not `closed`. The
  import options `close_absent=false` or `absence_threshold` override this. The defaults per engagement type are
  `DEFAULT_ABSENCE_THRESHOLD` (`backend/veyrs/services/engagements.py:48-52`).
