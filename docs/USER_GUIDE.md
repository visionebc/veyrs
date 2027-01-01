---
title: Daily tasks and their API calls
purpose: Give security engineers, team leads and asset owners the one-page map of daily work in VEYRS: each task, the API call behind it and the Operator Reference section that explains it.
scope: An index only. Every explanation lives once, in USER_MANUAL.md (behaviour), frontend/console.md (screens) and APP_FLOW.md (navigation and journeys); nothing is restated here.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/api/v1/auth.py, backend/veyrs/api/v1/findings.py, backend/veyrs/models/vulnerability.py, backend/veyrs/services/sla.py, backend/veyrs/services/engagements.py, backend/veyrs/services/reporting.py, backend/veyrs/services/report_builder.py, backend/veyrs/api/v1/tickets.py, backend/veyrs/api/v1/exports.py, frontend/console/app.js, frontend/console/modules/xdr.js, frontend/console/modules/dashboards.js]
related: [USER_MANUAL.md, APP_FLOW.md, ADMIN_GUIDE.md, frontend/console.md, API.md]
---

# Daily tasks and their API calls

For security engineers, team leads and asset owners working in VEYRS. This page
is the short path: each daily task, the call the console makes for it, and the
one place where its behaviour is explained. The explanations themselves live in
the [Operator Reference](USER_MANUAL.md); every screen is taught in the
[User manual](manual/README.md) and described for developers in the
[Console reference](frontend/console.md) and the journeys in [App Flow](APP_FLOW.md).

## The idea in one paragraph

VEYRS ranks **findings** (one flaw, on one asset) by what they would cost you,
not by CVSS: [Operator Reference §1](USER_MANUAL.md#1-what-veyrs-is-and-what-it-refuses-to-be).

## Daily tasks and the calls behind them

All paths are under `/api/v1`.

| Task | Call | Explained in |
|---|---|---|
| Sign in, second factor, single sign-on | `POST /auth/login` | [§3 Signing in](USER_MANUAL.md#3-signing-in) |
| Find your way around the console | menu groups, Settings, ⓘ *About this section* | [§2](USER_MANUAL.md#2-finding-your-way-around-the-console) |
| Work your queue | `GET /findings?state=new&order=risk`, `GET /findings/groups?by=…` | [§4 The API behind it](USER_MANUAL.md#the-api-behind-it) |
| Ask in plain language | `POST /ai/search` | [§4 The API behind it](USER_MANUAL.md#the-api-behind-it) |
| Search everything | `GET /search?q=…` (`Ctrl-K`) | [§4 The command palette](USER_MANUAL.md#the-command-palette) |
| Move a finding through its lifecycle | `POST /findings/{id}/transition` | [§4 States](USER_MANUAL.md#states-and-what-they-commit-you-to) |
| Accept a risk | `POST /findings/{id}/accept-risk?reason=…&until=…` (`risk:admin`), or a formal `POST /engagements/risk-acceptances` (`risk:write`) | [§4 States](USER_MANUAL.md#states-and-what-they-commit-you-to) |
| Get scan results in | `POST /integrations/imports` | [§6](USER_MANUAL.md#6-getting-scan-results-in) |
| Know why a finding closed or came back | `GET /findings/{id}/attribution`, *Work → Recent changes* | [§6 Why did this finding change?](USER_MANUAL.md#why-did-this-finding-change) |
| Read a risk score | `GET /findings/{id}` (`risk_explanation`), `POST /ai/findings/{id}/explain` | [§9](USER_MANUAL.md#9-how-the-risk-score-is-computed) |
| Know which version fixes it | `GET /findings/{id}/fix-plan` | [§9b](USER_MANUAL.md#9b-fix-plan--which-version-closes-this-and-how-far-away-it-is) |
| Open and work a ticket | `POST /tickets`, `POST /ai/findings/{id}/ticket-draft` | [§10](USER_MANUAL.md#10-tickets-opened-by-hand-and-opened-for-you) |
| Know your deadline and who is told | SLA policies, escalation ladders | [§11](USER_MANUAL.md#11-sla--policies-tab-by-tab) |
| Upload an advisory | `POST /documents` (multipart) | [§13](USER_MANUAL.md#13-documents-and-advisories) |
| Add an advisory by hand | *Intelligence → Vendor advisories → Add advisory* | [§13 Adding an advisory by hand](USER_MANUAL.md#adding-an-advisory-by-hand) |
| Read a dashboard, SLA attainment | `GET /dashboard/sla` | [§15 Reading a dashboard](USER_MANUAL.md#reading-a-dashboard) |
| Export what you are looking at, schedule a report | `POST /exports/section`, `GET /reports/{slug}/export?format=…`, *Reporting → Schedule* | [§15 Reporting](USER_MANUAL.md#15-reporting) |
| See host activity (XDR module) | the finding's and asset's *Host activity* panel | [XDR](functional/xdr.md) |
| Be notified | the bell, *Notifications → Preferences / Digest* | [§17b](USER_MANUAL.md#17b-being-told-instead-of-remembering-to-look) |

More one-line answers are in the manual's [quick reference](USER_MANUAL.md#18-quick-reference).
