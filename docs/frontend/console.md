---
title: Console reference
purpose: Describe every part of the VEYRS operator console (router, navigation, shared components, state, every screen, every API call) so it can be operated, debugged and extended from this page.
scope: The single-page console in frontend/console at 0.91.0 (app.js 15,796 lines); optional-module screens are only named (their own docs cover them); API contracts are in the generated API reference and the end-user task guides are USER_GUIDE.md and USER_MANUAL.md.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [frontend/console/app.js, frontend/console/index.html, frontend/console/console.css, frontend/console/theme-boot.js, backend/veyrs/engines/risk.py, site/devref/data/routes.json, tests/test_page_help_0910.py]
related: [frontend/README.md, APP_FLOW.md, USER_MANUAL.md, USER_GUIDE.md, ADMIN_GUIDE.md, DESIGN_SYSTEM.md, reference/permissions.md, api/reference/README.md]
---

# Console reference

> Re-verified at VEYRS 0.91.0 (2026-12-20, `app.js` 15,796 lines). Every line reference is `file:line` at 0.91.0. The console was read from source and not driven in a browser; **Verified** here means every statement was read in the code. The server-permission column of the [route matrix](#route-to-api-matrix) comes from the live route table (`site/devref/data/routes.json`, the permissions each route's dependency tree checks).

## Boot sequence

1. The last statement of `app.js` is the boot call (`app.js:15871`); a guard test keeps it last so a throw in the wiring above it cannot leave a blank page. Before it, `theme-boot.js` (loaded in `<head>`) has already set `data-theme`, `data-theme-pref` and `data-style` for the first paint.
2. `boot()` (`app.js:2879-2900`) re-applies the theme preference (`light | dark | system`, system when nothing is stored) and the console style through their setters, loads the language catalog (`i18nBoot()`), pre-fills the Organization field from `veyrs.org`, and if the hash starts with `#/sso` finishes an OpenID Connect sign-in (`ssoLanding()`). A pending two-factor enrolment (`veyrs.enroll`) or forced password change (`veyrs.pwchange`) opens only that screen.
3. With no access token it shows `#login` and asks `GET /auth/sso` whether to show the *Sign in with SSO* button (`ssoButton()`, `app.js:11538`).
4. With a token it calls `GET /auth/me`. On any failure it calls `logout()` (clears the session, shows the login form).
5. `enterApp(me)` (`app.js:2901-2944`) hides the login, shows `#shell`, sets the account menu and avatar initials, caches `me.permissions`, starts the version check (`appVersion()`), loads the optional modules and the language menu (`loadPlatform`), reads the tenant switches from `/auth/me` (see below), loads `GET /organization` for the footer name, shows the password-expiry notice, starts the 60-second notification poll and renders the current hash, defaulting to `#/dashboard`.

Tenant switches read **once** from `GET /auth/me` and held in module variables, because the menu is painted once and a menu that gains and loses entries reads as the console losing pages (module variables at `app.js:59-114`, assigned by enterApp at `app.js:2922-2929`):

| Variable | `/auth/me` field | Default when absent | Effect |
|---|---|---|---|
| `activeScanning` | `active_scanning` | `true` | Hides the *Vulnerability scanner* page and its palette entry when `false` |
| `ticketingMode` | `ticketing_mode` | `'internal'` | `internal` shows **Tickets**, `external` shows **Issues**; exactly one |
| `ticketingUsable` | `ticketing_usable` | `true` | Issues page warns when the connector is missing or disabled |
| `riskRegisterOn` | `risk_register_enabled` | `true` | Hides **Risk Register** from menu and palette (entries stay readable by URL) |
| `scope` | `scope` | `{restricted:false}` | Team-scoped identities see a "Team view" banner on aggregate screens |
| `prefs.dashboard_team_id` | `preferences.dashboard_team_id` | `null` | Remembered dashboard scope |

Every failure path leaves a switch at its permissive default: an unreadable answer must show a menu entry rather than hide it.

## Browser state

| Key / variable | Where | Holds | Cleared by |
|---|---|---|---|
| `veyrs.at` | localStorage | Access token (default lifetime 30 min, `VEYRS_ACCESS_TOKEN_MINUTES`) | `logout()` |
| `veyrs.rt` | localStorage | Refresh token (default 14 days, `VEYRS_REFRESH_TOKEN_DAYS`; rotates on use) | `logout()` |
| `veyrs.perms` | localStorage | JSON list of the permissions in the token; used by `can()` | `logout()` |
| `veyrs.org` | localStorage | Organization slug last signed in to (pre-fills the login form) | never |
| `veyrs.theme` | localStorage | Appearance preference `light`, `dark` or `system` (0.45.0); a cache of the account's `ui_appearance` | never |
| `veyrs.style` | localStorage | Console style `current`, `atlas`, `mono` or `sentinel` (0.48.0); a cache of the account's `ui_style` | never |
| `veyrs.lang` | localStorage | Console language (en, de, es, fr, it); the account's stored locale wins | never |
| `veyrs.enroll`, `veyrs.pwchange`, `veyrs.pwchange.reason` | localStorage | A sign-in that may only enrol a second factor or change the password | on completion |
| `veyrs.nav.rail` | localStorage | `1` when the sidebar is collapsed to an icon rail | toggled |
| `veyrs.cfg.rail` | localStorage | `1` when the Settings menu is folded to its icon rail (0.39.1, `CFG_RAIL_LS`, `app.js:2620`) | toggled |
| `veyrs.explain.dismissed.v1` | localStorage | Keys of the "?" explainer panels the operator collapsed; the `v1` suffix re-opens rewritten explainers (`EXPLAIN_LS`, `app.js:514`) | toggled |
| `teamCache`, `savedViews`, `palette` | memory | Team list, saved views, palette state | page reload |
| `window.__radiusChallenge` | memory | RADIUS Access-Challenge id between the password and code steps; single use | cleared on each login attempt |

Preferences that must follow a person across browsers (the dashboard team scope, style and appearance since 0.48.0, saved list defaults since 0.83.0 and ticket picks since 0.84.0, all keys of `PATCH /auth/me/preferences`: `dashboard_team_id`, `ui_style`, `ui_appearance`, `list_defaults`, `backend/veyrs/api/v1/auth.py:841`) are **not** kept in `localStorage` as the source of truth: they are written to the profile with `PATCH /auth/me/preferences` and read back from `/auth/me` (the prefs object at `app.js:69`, filled at `app.js:2923`; style and appearance are written at `app.js:3125` and read back at `app.js:3138-3143`).

`store.clear()` (`app.js:26`) removes `at`, `rt`, `perms`, `enroll`, `pwchange` and `pwchange.reason`; the slug, theme, style, language, nav and Settings-rail state survive sign-out.

## API client

`api(path, opts)` (`app.js:208-252`) wraps `rawFetch` (`app.js:140`) for every call to `/api/v1`. Helpers `get`, `post`, `patch`, `put`, `del` (`app.js:255-259`) call it; `post` accepts `FormData` (file uploads) without setting a content type.

| Behaviour | Detail |
|---|---|
| Authorization | `Authorization: Bearer <veyrs.at>` on every call except the token refresh |
| Language | `Accept-Language` is the active console language, so API messages follow it when the account has no stored language |
| Background jobs | Every non-GET call outside `/auth/` and `/background-jobs` is sent with `Prefer: respond-async` (0.68.0, `runsAsJob`, `app.js:181`); a `202` is polled (`awaitJob`) until the job ends and its stored response is returned, so callers see the same answer. After one second a sticky *Running as a job. Open in Jobs* toast links to the job (`app.js:196`); a cancelled or interrupted job throws `ApiError(409)` |
| JSON | `Content-Type: application/json` is set whenever there is a body that is not `FormData` |
| 401 handling | One shared `POST /auth/refresh` (a single in-flight promise, so a dashboard firing six requests rotates the refresh token once), then the call is retried once. If it still fails: `logout()` and `ApiError(401, 'Session expired')`, or `'Sign in to continue.'` when there was never a session |
| Auth-entry routes | `/auth/login`, `/auth/refresh`, `/auth/sso`, `/auth/oidc/exchange` (`AUTH_ENTRY`, `app.js:168`) never trigger refresh-then-logout: their 401 means *wrong credentials* and surfaces the API's own detail |
| Current-password checks | A 401 from `/auth/password`, `/auth/me/email`, `/auth/mfa/disable` or `/auth/mfa/recovery-codes` (after the refresh attempt) is reported as "The current password is not right." instead of signing out |
| 204 | Returns `null` |
| Errors | Non-2xx throws `ApiError(status, detail)`. `detail` is the string `detail`; for FastAPI validation errors an array is flattened to `field: message; ...`; a structured `detail` object keeps its fields on `e.data` and uses its `message`; otherwise the first 300 characters of the JSON |
| Success body | JSON when the response is JSON, else text |
| Downloads | `download(path, filename, opts)` (`app.js:15821-15835`) uses `rawFetch` and a blob URL (`<a download>`), because a bare link would carry no bearer token; the section export (`POST /exports/section`, `app.js:1315`) and module exports go through it |
| Pagination | The API has two dialects (`page`/`size` and `limit`/`offset`). `listView` sends **both**; the server ignores the one it does not know. `pageOf()` normalises arrays and `{items,total,limit,offset}` |

## Router

`render()` (`app.js:2794-2870`) is the only router; `window.addEventListener('hashchange', render)` (`app.js:14564`) is its only trigger (the *Retry* action and a palette jump to the hash you are already on call it directly).

1. Parse `location.hash` (default `#/dashboard`): `#/<name>/<part>/...?<query>` gives `name`, `parts` and `params` (`URLSearchParams`).
2. Return silently if there is no token or the shell is hidden: no view is ever painted behind the login screen.
3. Store `navCtx`, redraw the sidebar, close the mobile drawer and the tablet rail overlay. A new page shows a `Loading…` placeholder; a re-render of the same route (a filter, a list page, a tab) keeps the page on screen, dimmed (`is-refreshing`), and puts focus back on the control that caused it.
4. Look up `routes[name]`. An unknown name with no module behind it renders **Page not found** ("No page is registered for …") with a *Search for it* button that opens the palette. A route of a module switched off on this installation renders the module-off state instead (`routeModuleOff`, `moduleOffState`).
5. Set `aria-busy`. If the route belongs to the Settings group (or is the hub), `configureFrame()` draws the left menu and returns the frame body as the render target; otherwise the target is `#view`.
6. Call `fn(target, parts, params)`. On success `enhancePage()` (`app.js:2479`) runs the tab pattern on `.tabs` bars, sets the tab title (`<h1> · VEYRS Console`), adds the record's own title as the last breadcrumb for detail views and folds page descriptions longer than 180 characters behind a *More* button.
7. On error: `403` renders **Access denied** naming the missing permission when the API's detail contains one (`deniedPage`, `app.js:2757`); anything else renders **Could not load this page** with the error text and a *Retry* button (`data-act="retry"`). Both draw into the same target, so the Settings menu stays on screen.
8. When a new page has landed, focus moves to its `<h1>` (no overlay open).

After every change to `#view` (a `MutationObserver`) and on resize, `fitSoon` (`app.js:735-743`) runs `fitTables()`, `decorateExports()` and `decoratePageHelp()`; see [Shared components](#shared-components) and [About this section](#about-this-section-help-0910).

Routes are registered with `route()` (`app.js:2572`). List screens use the `listView()` factory, which returns a route function that renders the list, or the detail function when the hash has a second path part.

`MOVED` (`app.js:2740-2747`) holds old hashes that redirect with `location.replace`: `workflows` -> `#/automation?tab=workflows` and `configure` -> `#/settings` (0.49.0).

### Routes

| Route | Page | Detail hash | Tabs (`?tab=`) |
|---|---|---|---|
| `dashboard` | Dashboards | none | `executive` (default), `technical`, `sla`; `&days=` one of 30, 90, 180, 365; `&team=` an id or `all` |
| `search` | Search | none | `?q=` |
| `notifications` | Notifications | none | `inbox` (default), `preferences`, `digest` |
| `findings` | Findings | `#/findings/<id>` | filters, see below |
| `changes` | Recent changes | none | `?kind=` `closed` or `reopened`; `cause=`; `days=` one of 1, 7, 30, 90; `page=` |
| `tickets` | Tickets: the board by default since 0.82.0; `?view=list` is the table | `#/tickets/<id>` | `view`, filters |
| `ticket-board` | Old board hash (0.80.0), still opens the board | none | filters |
| `advisories` | Vendor advisories (0.63.0) | `#/advisories/<id>` | filters |
| `jobs` | Jobs (0.68.0) | `?id=<job>` opens one job | none |
| `issues` | Issues (external ITSM links) | none | filters |
| `vulnerabilities` | Vulnerabilities | `#/vulnerabilities/<id>` | filters |
| `risks` | Risk Register | `#/risks/<id>` | filters |
| `assets` | Inventory | `#/assets/<id>` | filters |
| `intel` | Threat Intel | `#/intel/cve/<id>`, `#/intel/cwe/<id>` | `cve`, `kev`, `news`; `&scope=` `exposed`, `estate` or `all`; `sources`, `runs`, `schedule` redirect to `feeds` |
| `feeds` | Settings → Threat intel feeds | none | `sources`, `runs`, `schedule` |
| `documents` | Documents & Advisories | `#/documents/<id>` | filters |
| `knowledge` | Knowledge Base | `#/knowledge/<id>` | filters |
| `cvss` | CVSS Calculator | none | `?v=` one of 2.0, 3.0, 3.1, 4.0 |
| `ai` | AI Assistant | none | `ask`, `search`; `policy`, `providers`, `audit` redirect to `aiconfig` |
| `aiconfig` | Settings → AI providers & policy | none | `providers`, `policy`, `audit` |
| `compliance` | Compliance | `#/compliance/<framework-id>` | none |
| `audit` | Audit Log | none | `?action=&object_type=` |
| `settings` | Settings overview (`configure` redirects here, 0.49.0) | none | none |
| `scanner` | Vulnerability scanner | none | none |
| `integrations` | Data sources | none | `import` (default), `scanners`, `runs`, `connectors`, `docs`; any other value renders the ITSM connectors body (see the note below) |
| `policies` | SLA & Policies | none | `sla` (default), `escalation`, `assignment`, `risk`, `events`, `upgrade` |
| `automation` | Automation | none | `tickets` (default), `workflows`, `runs` |
| `admin` | Administration | none | 26 tabs in the Settings sections, see [Administration](#administration-admin) |
| `account` | My account | none | none |

`#/sso` is not a route: it is the identity-provider landing, consumed by `ssoLanding()` before the shell opens (`#/sso?h=<handoff>` or `#/sso?error=<reason>`); the hash is removed from the address bar with `history.replaceState`.

> [!NOTE]
> Two links in the console point at `#/integrations?tab=itsm`: the *Configure the connector* setup step of the Issues list (`app.js:5264`) and the *Integrations → ITSM* link in the Administration Ticketing tab's warning (`app.js:13745`). `itsm` is not one of the page's tab keys (`app.js:7553`). The page dispatches `docs`, `import`, `runs` and `scanners` explicitly and renders the ITSM connector list in its final `else` branch (`app.js:7813`), so the links do open the ITSM connectors, but no tab button and no Settings-menu row is highlighted (the menu row is `tab=connectors`, `app.js:2097`) and the tab's explainer panel is not shown. The page's *About this section* help is shown (it is keyed by route).

## Navigation

### NAV

`NAV` (`app.js:1955-2172`) is the single description of the menu. The sidebar, the Configure frame, the breadcrumbs and the command palette are all built from it, so they cannot name a page differently. Item fields:

| Field | Meaning |
|---|---|
| `group`, `key`, `ico` | Group title, key, drawn icon name (`ICONS`, `app.js:2180`: 24-unit grid, 1.75 stroke, `currentColor`) |
| `path`, `label`, `ico` | Route name, menu text, icon |
| `perm` | Permission the **palette** requires before listing the page. The sidebar does **not** filter by permission: a page the role cannot read keeps its entry and answers *Access denied* |
| `children` | Sub-entries. `q` is the query string they apply; `def: true` marks the one active when the query is absent; `sec` prints a small heading above that entry |
| `hidden` | Registered route with no menu entry (`search`, `notifications`, `knowledge`) |
| `module` | Shown only while that optional module is on (`moduleOn`): for example `documents` and `knowledge` (`knowledge`), `ai` and `aiconfig` (`ai`), `compliance`, `scanner` (`agents`), Asset sources (`cmdb`), the risk register (`risk_register`) |
| `open: true` | Sub-entries always shown, no caret (Dashboards, 0.44.1) |
| `flat: true` | Administration: its sections are Settings-menu groups and every tab is a row |
| `side` | Icon links on the group's own row (Settings: Jobs, 0.85.1) |
| `scan: true` | Shown only while `activeScanning` |
| `reg: true` | Shown only while `riskRegisterOn` |
| `mode` | Shown only while it equals `ticketingMode` (`internal` Tickets, `external` Issues) |
| `pin: 'bottom'` | Group rendered in `#nav-pinned` at the foot of the sidebar |

`navShown(i)` (`app.js:2292-2295`) is the one visibility filter: `!hidden && !(scan && !activeScanning) && !(module && !moduleOn(module)) && !(reg && !riskRegisterOn) && !(mode && mode !== ticketingMode)`. The sidebar and the Settings frame share it, so a switched-off page disappears from both. The palette (`paletteCommands()`, `app.js:14704-14737`) does not call it: it applies `perm`, `scan` and `reg` only, so a page of the other ticketing mode or of a module switched off can still be listed there (opening it shows the module-off state or the page's own explanation).

### Sidebar structure (0.91.0)

Built-in groups only; optional modules add items or groups through `registerModule()` (`app.js:15518`; for example Posture dashboards with VuMa in Overview, Report catalogue and Schedule in Reporting, Governance, Security operations, Exposure management, Application security). Source: `NAV`, `app.js:1955-2172`.

| Group | Page (route) | Sub-entries | Palette gate (`perm`) |
|---|---|---|---|
| **Overview** | Dashboards (`dashboard`) | Executive, Technical, SLA | `report:read` |
| | Search, Notifications | hidden (top-bar search box and bell) | none |
| **Work** | Findings (`findings`) | All findings, Critical, New / untriaged, My teams' queue, No owner at all | `finding:read` |
| | Recent changes (`changes`) | none | `finding:read` |
| | Tickets (`tickets`, internal mode) | Board, List, Remediation, Changes, Incidents | `ticket:read` |
| | Issues (`issues`, external mode) | All, Critical, High, Unlinked | `ticket:read` |
| | Vulnerabilities (`vulnerabilities`) | All, Critical, High | `vulnerability:read` |
| | Risk Register (`risks`, when enabled; module `risk_register`) | All, Open only, Nobody accountable, Review overdue, Mine | `riskregister:read` |
| **Estate** | Inventory (`assets`) | All assets, Internet-exposed, Not internet-facing, Business-critical, Production, Non-production, No owning team | `asset:read` |
| **Intelligence** | Threat Intel (`intel`) | CVE, CISA KEV, News | `cve:read` |
| | Documents & Advisories (`documents`, module `knowledge`) | none | `document:read` |
| | Vendor advisories (`advisories`, 0.63.0) | none | `vulnerability:read` |
| | Knowledge Base (`knowledge`, module `knowledge`) | none; opened from the top bar (`#kb-btn`), not the menu (0.43.0) | `knowledge:read` |
| | CVSS Calculator (`cvss`) | none | none |
| | AI Assistant (`ai`, module `ai`) | Ask, Natural-language search | `ai:read` |
| **Reporting** | Audit Log (`audit`, first since 0.87.4) | none | `audit:read` |
| | Compliance (`compliance`, module `compliance`) | none | `compliance:read` |
| | Report catalogue, Schedule (module `dashboards`, 0.86.0) | none | `report:read` |
| **Settings** (pinned) | one sidebar entry, `#/settings`, with the **Jobs** icon link on the same row (0.85.1) | the pages below appear in the Settings frame, not in the sidebar | |

There is no *Tools* group any more (CVSS Calculator moved under Intelligence in 0.36.0), Settings is no longer a tree in the sidebar (0.39.0), and the *Reporting → Reports* page was removed in 0.86.0 (its API routes remain).

### Settings hub and frame (Configure until 0.49.0)

`NAV` group `settings` (`app.js:2070-2171`) holds Vulnerability scanner (`scanner`, `scan: true`, module `agents`, `agent:read`), Data sources (`integrations`, `importer:read`), Threat intel feeds (`feeds`, `cve:read`), AI providers & policy (`aiconfig`, module `ai`, `ai:read`), SLA & Policies (`policies`, `sla:read`), Automation (`automation`, `workflow:read`) and Administration (`admin`, `user:read`, `flat: true`). Each page and each Administration tab carries a `sec:` that places it in one menu group: **Data intake**, **Intelligence & AI**, **Policies & automation**, **Access**, **Platform** (0.43.0), plus groups registered by modules.

- The hub (`#/settings`, `app.js:2713`) renders one card per shown page with a one-line blurb (`CONFIGURE_BLURB`, `app.js:2582`).
- `configureFrame(view, name, params)` (`app.js:2629-2711`) wraps every Settings page and the hub in `.cfg`: a one-level left menu (0.42.0: every row a page or Administration tab with its own icon, under group headings) and a body the page draws into. Since 0.50.3 the groups are an accordion that follows the page: only the group holding the active link is open; nothing is persisted (the 0.49.0 key `veyrs.cfg.open` is removed once). Below 900 px the menu becomes a toggle button (`aria-expanded`).
- **Rail (0.39.1).** A button at the top of the menu (`.cfg-rail-btn`) folds it to an icon rail; the choice is stored per browser in `veyrs.cfg.rail` (`app.js:2620`, `app.js:2657`, `app.js:2708`). Its title and `aria-label` follow the state ("Collapse" / "Expand the Settings menu", `app.js:2706-2707`).

### Sidebar behaviour

- An accordion that **follows the page** (0.50.4): on every page only the group and item holding the current link are open, and the group header is lit (`.nav-group.here`, `console.css:653`). Opening another group or item folds the others (`navPick`, `app.js:2249`); the next navigation follows the page again (`navFollow`, `app.js:2250`). Open state is not persisted.
- A sub-entry with no `q` is the "All ..." entry and is active only while none of its siblings' filters are in the URL (`navChildActive`).
- The sidebar has three widths (`app.js:14307-14317`): below 768 px it is a modal drawer toggled by `#menu-btn` (scrim, page inert, Escape closes it); from 768 to 1199 px it is a 60 px icon rail by default and `#rail-btn` lays the full sidebar over the page until Escape, a click outside or a navigation; from 1200 px it is the full sidebar, or the 60 px rail when the operator chose it with `#rail-btn` (`veyrs.nav.rail`, `app.js:14369-14374`; `console.css:1312`).
- `renderNav` scrolls the nav (never the page) to bring the active entry into view (0.36.1).
- Since 0.48.0 the sidebar ends with the pinned Settings block (and, since 0.85.1, the Jobs icon on its row); the account moved to a menu button in the top-right corner of the top bar: My account, Style, Appearance, Language (submenus since 0.49.0), Documentation and Sign out (`index.html:122-158`).

### Breadcrumbs (0.37.0)

`renderCrumbs()` (`app.js:2380`) shows *Group / Page / Sub-view / Record* (for Administration: *Settings / section / tab*). The group crumb links to `#/settings` for the pinned group and is plain text otherwise; the record title is added by `enhancePage` from the page's `<h1>` when the hash has an id.

### Command palette and shortcuts

| Key | Where | Action |
|---|---|---|
| `Ctrl+K` / `Cmd+K` | anywhere inside the app, not on the sign-in screen and not over an open dialog | Open the palette (`app.js:14909-14919`) |
| `Esc` | palette, dialogs, drawer, menus, chart tooltip, pinned page help | Close the topmost layer |
| `Up` / `Down`, `Enter` | palette | Move, open |
| `Up` / `Down` (or `k` / `j`), `Enter` / `Space`, `Left` / `Right`, `Esc` | Findings grouped view | Move between groups and rows, open or fold, fold an expanded row (`app.js:3685-3695`) |

The palette lists permitted NAV pages and sub-entries, the operator's saved views of every list (0.45.0), *Theme: Light / Dark / System*, *Style: …* (0.48.0) and *Sign out* (`app.js:14727-14736`), and as you type adds `GET /search?q=&limit_per_type=5` hits (`app.js:14846`) of every type the search covers (CVE, vulnerability, finding, asset, product, ticket, document, knowledge article, threat news; `backend/veyrs/services/search.py:37-47`); an earlier, slower answer never overwrites a later keystroke's (`palette.seq`, `app.js:14844-14849`). Typing in the top-bar search box opens the palette with the text carried over.

## Shared components

| Component | Function | Notes |
|---|---|---|
| List screen | `listView()` `app.js:3701` | Title and blurb, filter toolbar (`select` for fixed options, `input` otherwise), optional saved-view chips, bulk-action bar, pager. Filter values live in the URL. Empty **and** unfiltered renders `notConfigured()` (setup steps); empty **and** filtered renders "No records match these filters" |
| Table | `table(cols, rows, opts)` `app.js:590` | `cols[].cell` returns HTML; optional checkbox column (`data-pick`) wired by `wireSelection()` to the bulk bar; `cols[].sort` names a server `order` value |
| Table format | `fitTables()` `app.js:668` / `sortableTable()` `app.js:684` (0.50.5) | Runs on every change to `#view` for every `.table-wrap`: sticky header or `.wide` named scroll region, and browser-side column sort for tables that hold all their rows (no `.pager` beside them, no merged cells, not `[data-no-sort]`) |
| Modal | `modal({title, body, actions, wide, dismiss})` `app.js:378` | Returns a promise of the form values (`name` attributes) or `null`. `Esc` closes the topmost dialog only, Tab is trapped, the page behind is `inert`, focus returns to the opener. An action with `run` keeps the dialog open until its request succeeds and shows a thrown error inside the dialog (`.modal-error`) |
| Toast | `toast()` / `ok()` / `err()` `app.js:344-370` | Status toasts in `#toast-status` disappear after 4 s (held while hovered or focused); errors go to `#toast-alerts`, stay until dismissed with their close button, and at most three are kept |
| Explainer | `explainer(key, {title, what, who, effect, warn, links})` `app.js:520` | The "?" panel on configuration screens: what it decides, who touches it, what changes. Collapse state in `veyrs.explain.dismissed.v1` |
| Page help | `decoratePageHelp()` `app.js:1277` | The ⓘ beside the page title; see [About this section](#about-this-section-help-0910) |
| Team scope banner | `scopeBanner()` `app.js:116` | "Team view" notice when `/auth/me` reports a restricted scope |
| Ownership dialog | `assignDialog()` `app.js:3949` | Team picker with *Leave unchanged* and *Clear the owner*; optional reason. Used for findings and assets |
| Saved views | `loadViews`, `viewChips`, `saveViewDialog`, `deleteViewDialog` `app.js:14607-14700` | Chips for pinned views per entity; applying a view replaces the filters wholesale and goes back through the normal list endpoint, so team scope still applies |
| Page enhancer | `enhancePage()` `app.js:2479` | Tab pattern, tab title, detail crumb, "More" fold |
| Chart tooltip | IIFE `app.js:2527` | One styled tooltip for every chart; marks keep `title` until first hover, then it moves to `data-tip` |
| Helpers | `esc`, `fmtNum`, `fmtPct`, `fmtScore`, `fmtDate`, `fmtDay`, `titleCase`, `sevPill`, `critPill`, `ladderSteps`, `matchChips`, `statePill`, `qs` | `esc` is the HTML-escape applied to every dynamic value; dates are joined with no-break spaces (0.39.1); `critPill` is the neutral asset-criticality pill, never a severity colour |

Global `window` functions exist for the buttons rendered by `listView` actions (`window.newAsset`, `newTicket`, `uploadDoc`, `newArticle`) and are reached through the delegated `data-act` listener (`ACTIONS`, `app.js:14549`); there are no inline handlers.

## About this section help (0.91.0)

Every menu page, every Settings page and each Administration tab has an ⓘ button right after its `<h1>`. Hovering it, focusing it or tapping it opens a panel with three short paragraphs: **Purpose**, **What you'll find**, **What you can do**.

| Part | Behaviour | Source |
|---|---|---|
| Texts | `PAGE_HELP` maps a route key to `[purpose, what you'll find, what you can do]`: 125 entries covering the core pages, the module pages (a module that is off has no menu entry, so its text is never shown) and `admin:<tab>` for each Administration tab | `app.js:883-1268` |
| Key | `pageHelpKey()` takes the first hash segment; a hash with more than one segment (a record's own page such as `#/findings/<id>`) gets no help, because the record is the subject there. `#/admin` is keyed `admin:<tab>`, default `admin:users` | `app.js:1269-1275` |
| Drawing | `decoratePageHelp()` finds `#view .page-head h1`, adds `.has-help` and inserts the button after the `<h1>` (not inside it: the `<h1>` text feeds the tab title, the breadcrumb and export titles). It runs from the fit pass after every change to `#view`, and does nothing if the page has no entry or already has the button | `app.js:1277-1290`, `app.js:739` |
| Accessibility | A real `<button>` named "About this section", `aria-describedby` pointing at the panel (`role="tooltip"`), `aria-expanded` tracking the pinned state; the panel shows on `:hover` and `:focus-within` | `app.js:1284-1285`, `console.css:782-799` |
| Touch and keyboard | A tap pins the panel open (`.open`); a tap elsewhere closes it; Escape closes any pinned panel and blurs the button | `app.js:1291-1301` |
| Layout | 24 px round button; panel up to 400 px wide; below 640 px it is fixed across the viewport under the top bar; hidden in print | `console.css:782-799` |
| Language | The texts are English in 0.91.0; the other console languages show them in English (`docs/CHANGELOG.md`, 0.91.0) | |
| Guard | `tests/test_page_help_0910.py` reads `NAV` and every module's `registerModule()` routes and fails when a menu or Settings path has no entry | |

## Charts

All charts are generated SVG or CSS-bar HTML strings, with the value in text so colour is never the only encoding. `chartData()` adds a *Show data* table behind a disclosure for keyboard and screen-reader users.

| Function | Draws | Used by |
|---|---|---|
| `bars(obj, palette)` `app.js:1402` | Horizontal bars with count and share in the tooltip | Technical dashboard lifecycle states |
| `stackBar(obj, order)` `app.js:1427` | One 100 % strip of a single total with a legend carrying every number; sub-0.5 % segments still get a 3 px sliver | No core screen; exported to modules on `window.VEYRS` (`app.js:15856`) |
| `donut(obj, order)` `app.js:1678` | Part-to-whole ring plus legend table (the Executive "Backlog composition") | Executive |
| `kpi(o)` / `delta(n, opts)` / `kpiSpark(vals, label)` `app.js:1463-1502` | KPI tile with signed window delta (`goodWhen` decides which direction is green; text says improved/worse) and a sparkline listing its values | Executive, Technical, SLA |
| `trendChart(points, opts)` `app.js:1596` | Line/area chart with snapped y range, gridlines, real gaps for empty buckets, per-bucket hover; fewer than two scored points fall back to `sparkline` | Risk trend |
| `smoothPath(pts)` `app.js:1653` | Monotone cubic (Fritsch-Carlson) path: smooth and never overshoots | `trendChart`, `flowColumns` |
| `flowColumns(points)` `app.js:1795` | Back-to-back columns around a zero baseline: detected up, remediated down | Detected vs remediated |
| `splitBars(left, right, opts)` `app.js:1741` | Scanner severity beside VEYRS risk level with signed deltas | Executive |
| `histogram(obj, unit)` `app.js:1773` | Ordered numeric bins, one hue | CVSS and EPSS distributions (Technical) |
| `rankedBars(rows, opts)` `app.js:1857` | Ranked list with one hue | Top assets, environments, products, teams |
| `ring(ratio, target)` `app.js:1503` | Radial gauge of one ratio against a target | SLA compliance (target 0.9, `app.js:3387`) |
| `meter(ratio)` `app.js:1725` | Bar showing where a ratio sits between 0 and 100 % | GRC module tables (`VEYRS.meter`, `modules/grc.js:146`) |
| `opsList(rows)` `app.js:1706` | Label, hint and value rows for figures not worth a tile | Executive "Exposure and operations" |
| `sparkline(points)` `app.js:1917` | Small uniformly scaled SVG line | The fallback of trendChart; Detection module (`modules/detection.js:707`) |
| `riskBand(score)` `app.js:1883` | Maps a 0-100 risk score to critical (90+), high (70+), medium (40+), low (10+) or informational; the cut points mirror `LEVEL_BANDS` in `backend/veyrs/engines/risk.py:42-48` | Ranked-bar colours |

Colour rules recorded in the code: severity colours mean severity only; the high/medium pair is nearly indistinguishable under deuteranopia, so every mark also carries its label and number (`app.js:1735-1740`).

## Themes

Two themes, selected by `<html data-theme>` (always `light` or `dark`; both palettes are scoped to the attribute; `console.css:406-412`):

| Value | Name |
|---|---|
| `dark` | Midnight: graphite surfaces, midnight sidebar |
| `light` | Porcelain: white panels on cool grey, light sidebar |

Since 0.45.0 the stored value is a preference, **Light**, **Dark** or **System** (the default, which follows the operating system live). Since 0.48.0 four **styles** (`data-style`: Current, Atlas, Mono, Sentinel) each bring their own light and dark palette. Style and appearance are saved on the account (`PATCH /auth/me/preferences`) and cached in `localStorage` for the first paint (`theme-boot.js`). The account menu, the Appearance card of My account and the palette all call `setThemePref()` (`app.js:3052`) / `setStylePref()` (`app.js:3114`); a change made in another tab of the same browser is applied through the `storage` event (`app.js:3087-3088`). Details: [Console UI reference](../design/console-ui.md). The login hero is always midnight whatever the theme (`console.css:1270-1273`).

## Error handling

| Situation | What the user sees | Source |
|---|---|---|
| `401` on a normal call | One shared silent refresh and retry; if that fails the sign-in page, error text **Session expired** (or *Sign in to continue.* when there was never a session) | `app.js:208-230` |
| `401` on `/auth/login` | The API's own detail (for example "invalid credentials") in the form's error line | `app.js:168`, `app.js:14271-14276` |
| `401 mfa_required` on login | The *Two-factor code* field appears, labelled by method (`totp`, `email`, `telegram`, `radius` with the server's challenge text); for e-mail and Telegram the code has already been sent; `throttled` says to wait `retry_after` seconds | `app.js:14258-14270` |
| `503 mfa_delivery_failed` | "Your sign-in code could not be sent ... Use a recovery code, or ask an administrator." | `app.js:14271-14273` |
| `403` while rendering a view | **Access denied** inside the same frame, naming the permission when the API's detail carries one | `app.js:2757-2768`, `app.js:2853-2854` |
| `403` on a tab that needs more than a role (Secret storage, Software update and the other platform tabs) | An explanatory card (Secret storage: `settings:admin` with an estate-wide grant; the platform tabs: platform administrator) | `app.js:9574-9576`, `app.js:9673-9675` |
| `422` from a create dialog | The flattened `field: message` text inside the dialog; dialogs that know a rule check it first (full name 2+ characters, risk-acceptance reason 10+ characters, passwords equal, valid JSON for SLA conditions, risk weights and other JSON fields) | `app.js:8920`, `app.js:4627`, `app.js:6883`; the JSON helper jsonField at `app.js:1325-1328` |
| Any other failure | Error toast (stays until dismissed) with the API detail; a view that fails shows **Could not load this page** with *Retry* | `app.js:2855-2861` |
| Optional data that fails | Swallowed on purpose: team list, notifications badge, saved views, fix plan, ITSM links, asset findings, `/policies/sla/summary`. The page renders without them rather than failing | `app.js:38-45`, `app.js:3000-3014`, `app.js:3255`, `app.js:5134`, `app.js:5758`, `app.js:14611-14614` |

The console never invents a permission failure: it shows what the server said.

## Loading, empty and not-configured states

| State | Rendering |
|---|---|
| Loading | `<div class="loading">Loading…</div>` in `#view` and in tab bodies; `aria-busy` on `#view` while a route runs |
| Empty list, no filters | `notConfigured({title, hint, steps})` (`app.js:14591`): a numbered list of setup links (for example Findings: load the estate, import a scanner export, check the feeds, enable the scanner or configure a connector) |
| Empty list, filters applied | "No records match these filters" / "The list itself is not empty — clear the filters to see it." (`app.js:3866-3867`) |
| Empty table inside a card | `table()` renders `emptyTitle` (default *Nothing here yet*) and `emptyHint` (`app.js:593-594`); with `keepHead` the header row stays so header filters remain editable |
| Scanning off | Scanner page stays registered and explains the mode; the menu entry and palette entry are removed |

## Screens

Every screen below lists its route, who can open it (palette gate; the server still decides), what it does and the API it calls. The consolidated call list is the [matrix](#route-to-api-matrix).

### Sign-in (`#login`)

Fields: **Organization** (slug), **Email or username** (`type=text`, because `type=email` would make a username impossible to type), **Password**, and a hidden **Two-factor code** (`maxlength 20`). Submit sends `POST /auth/login {identifier, password, organization, mfa_code?, radius_challenge?}` (`app.js:14228-14249`); the API also accepts the older spellings `email` and `organization_slug`. A token that requires two-factor enrolment or a password change opens only that screen. On success it stores the tokens and slug, reads `/auth/me` and enters the app. *Sign in with SSO* appears when `GET /auth/sso` reports `available`; it needs the Organization field and calls `GET /auth/oidc/<org>/start`, then navigates to the returned `authorization_url`. The return trip lands on `#/sso?h=...` and `POST /auth/oidc/exchange {handoff}` swaps it for tokens.


### Dashboards (`#/dashboard`)

Tabs **Executive**, **Technical**, **SLA**. A *Scope* selector (whole estate or one team) is remembered in the profile (`PATCH /auth/me/preferences {dashboard_team_id}`; a URL `team=` wins for that render and is not written back; `team=all` is the explicit estate token). A time-range control (**30 d, 90 d, 6 mo, 1 yr**) sets `days` (default 90, API range 7-730) on Executive and SLA; Technical is a snapshot of what is open now and hides it. The banner under the head is built from the payload's own `scope` block, not the cached token.

| Tab | Calls | Content |
|---|---|---|
| Executive | `GET /dashboard/executive?days=&team_id=` | Five KPI tiles (open findings with net flow and sparkline, critical, known exploited, average VEYRS risk with delta, SLA breached), risk trend, backlog donut, detected vs remediated, severity vs risk, exposure and operations (internet-facing, high EPSS, escalated, asset coverage, MTTR with a reliability flag), top assets by peak risk, risk by environment, top products, risk by team |
| Technical | `GET /dashboard/technical?team_id=` | Scored sample, known exploited, EPSS > 10 %, theoretical only, CVSS and EPSS histograms, top CWE (links to `#/intel/cwe/<id>`), lifecycle states, findings by scanner |
| SLA | `GET /dashboard/sla?days=&team_id=` and `GET /policies/sla/summary` | Under an SLA, due within 3 days, breached and open, escalated, compliance ring and meter (target 90 %), by-severity table |

Dashboards do not render a figure without its denominator ("12 critical of 430 open") and mark MTTR or SLA compliance over a small sample as unreliable.

### Findings (`#/findings`, `#/findings/<id>`)

List filters (`app.js:4330-4360`): `state`, `severity`, `owning_team_id`, `queue` (`my_teams`, `mine`, `unowned`; translated by `mapQuery` into the three boolean API flags), `exposure`, `kev`, `q`, and under *More* `risk_score`, `cvss_score`, `epss_score`, `age_days`, `sla_breached`; since 0.78.0 each column header carries its filter. Columns: title with port/protocol/path, severity, risk, CVSS, EPSS, KEV, state, age, owner (marks "via asset" when ownership is inherited), SLA. Saved views are enabled. Bulk bar (shown when rows are ticked, `app.js:4391-4394`): **Assign to team…** (`finding:write`) and **Create tickets…** / **Raise issues…** (`ticket:write`; one `GET /findings/<id>` plus `POST /findings/<id>/remediation` per finding, counting successes and failures). The list also has a grouped layout (by CVE, asset, owning team or severity, `GET /findings/groups`, `app.js:3432`).

Detail actions: **Transition...** (target state `select` of the 15 core states in `FINDING_STATES`, `app.js:4284-4285`, plus any states a module adds; note; the server refuses illegal edges with 409), **Create ticket / Raise issue**, **Re-score** (`POST /findings/<id>/rescore`), **Accept risk...** (reason 10+ characters, optional review date; triages a `new` finding first), **Explain** and **Remediation** (`POST /ai/findings/<id>/explain|remediation`, labelled AI output). Panels: Risk (VEYRS risk, CVSS, EPSS, technical/exploitability/business/exposure sub-scores, "Why this score" factors), Context (CVE, vulnerability, asset, criticality, exposure, owner, SLA, escalation level), Detail, Recommendation, Fix plan (`GET /findings/<id>/fix-plan`), History, and **Why did this change?** (`GET /findings/<id>/attribution`).

### Recent changes (`#/changes`)

Closed and reopened findings in a window with the recorded cause: `GET /findings/changes?since=&page=&size=50&kind=&cause=`. Filters: kind, cause (options from the payload), window 24 h / 7 d / 30 d / 90 d. Paged by page number.

### Vulnerabilities (`#/vulnerabilities`)

Filters `q`, `severity`. Columns: identifier, title, severity, CVSS with version, EPSS with percentile, KEV, risk, state. Detail: `GET /vulnerabilities/<id>` with risk, CVSS, EPSS, created and description; link to the CVE page.

### Inventory (`#/assets`)

The list is titled *Assets* (menu entry *Inventory*). Filters (`app.js:5070-5092`): `q`, `asset_type`, `criticality`, `exposure`, `environment`, `data_classification`, `exclude_environment`, `exclude_exposure`, `team_id`, `unowned`, plus one per synced field chosen under *Columns…* (`sf.<key>`). Bulk **Assign to team...** (`asset:write`) -> `POST /assets/bulk-assign {asset_ids, team_id | clear}`. **New asset** dialog (fields below). Detail: identity, business context, installed products, open findings (`GET /findings?asset_id=&size=25`), fix plan (`GET /assets/<id>/fix-plan`), **Re-correlate** (`POST /assets/<id>/rescan`) and **Delete** (confirmation; findings go with it).

### Tickets (`#/tickets`, internal mode) and Issues (`#/issues`, external mode)

Tickets (0.90.1): `#/tickets` opens the **board** (0.82.0; columns per state, drag or ⋯ *Move…* offering only `allowed_transitions`, quick filters search / type / priority / team / *Show sub-tickets*); `?view=list` is the table with filters `state`, `ticket_type` (`incident`, `problem`, `change`, `remediation`, `service_request`), `priority`, team (0.84.0). The picks are saved on the account as they change (`ticketPicks()`; 0.84.0). Remediation tickets are grouped under one parent per vulnerability and team (0.80.0; `GET /tickets` with `top_level`, `parent_id`). **New ticket** dialog. Detail (0.85.0): the *Detail* card spans the row with the ticket on the left and the device on the right (asset fields, then each source's synced fields, raw payload folded; a group lists its devices, loaded when opened); ITSM links fold under *External links (n)* only when the ticket was pushed (`app.js:5788-5793`). The **Comments** card (0.87.0) has a **+** and a count, a rich editor (stored as a Markdown subset), **Reply** threads (`parent_id`), **@** mentions from `GET /tickets/mentionable` (`app.js:5524`), and edit / delete per the comment policy (0.80.0, PATCH and DELETE on `/tickets/<id>/comments/<cid>`, `app.js:5830-5840`). **Push to ITSM** (`POST /integrations/connectors/<cid>/push/<ticket>`).

Issues: the relation between a finding and an issue raised in the external ITSM (`GET /integrations/links`). Filters `q`, `severity`, `remote_status`, `is_active` (`app.js:5268-5271`). Row actions **Refresh** (`POST /integrations/links/<id>/refresh`; a recorded remote failure is shown from `last_error` rather than thrown) and **Unlink** (`.../unlink`; the remote issue is not touched). Both need `ticket:write`.

### Risk Register (`#/risks`)

Risks that are not findings, with a RACI. Summary tiles from `GET /risks/summary` (open, critical and high, nobody accountable, review overdue). Filters `status`, `band`, `category`, `treatment`, `open_only`, `review_overdue`, `unassigned`, `mine`, `q`, page size 200 (`app.js:9186-9198`). **How a risk is scored** (a modal explaining likelihood x impact bands, `GET /risks/meta`) is shown to every reader; **Add a risk** needs `riskregister:write`. Detail: edit (`PATCH /risks/<id>`), RACI (`PUT /risks/<id>/raci`), links to assets/findings (`POST`/`DELETE /risks/<id>/links`), delete. People pickers use `GET /users?limit=200` (`user:read`).

### Threat Intel (`#/intel`)

A header strip from `GET /intel/health` (counts, freshest feed age, products resolved, an inventory warning when no installation is recorded) and a tick pill and, when the hourly maintenance tick is `never_run`, `stale` or `failing` (`tick` in the same response, 0.41.0), a banner with the last success and the stored detail, and a lens: `scope=exposed` (default: an open finding exists), `estate` (the CVE names a product you run, versions not compared), `all` (the catalogue), carried across tabs in the URL. Tabs: **CVE** (`GET /intel/cve`, search `q`), **CISA KEV** (`GET /intel/kev`), **News** (`GET /intel/news?limit=40`), Since 0.43.0 the feed settings are **Settings → Threat intel feeds** (`#/feeds`): **Sources** (`GET /intel/sources`, *Add source*: name, kind `rss|cert|vendor_advisory|misp|opencti`, URL; `POST /intel/sources`), **Feed runs** (`GET /intel/feeds/runs?size=40`), **Schedule** (`GET`/`PUT /intel/schedule`, editable with `intel:write`). CVE detail (`GET /intel/cve/<id>` plus `/exposure` and `/epss-history`, *AI analysis* via `POST /ai/cve/<id>/analysis`) and CWE detail (`GET /intel/cwe/<id>`).

### Documents & Advisories (`#/documents`) and Knowledge Base (`#/knowledge`)

Documents: filters `q`, `doc_class`, `status`, `team_id`, `cve_id`; **Upload document** sends a multipart `POST /documents` with the file in the body and `title`, `notes`, `team_id` in the **query string**; detail shows the extraction and allows edit (`PATCH`) and delete (`document:delete`). Vendor names come from `GET /intel/vendors`. Knowledge: list, **New article** (title, tags, body -> `POST /knowledge`), edit (`PATCH`), publish to Confluence (`POST /knowledge/<id>/publish`, with `GET /knowledge/<id>/publications` and `GET /knowledge-publishing`).

### CVSS Calculator (`#/cvss?v=`)

Tabs v2.0, v3.0, v3.1, v4.0. The metric form is built from `GET /cvss/metrics/<v>`; scoring and explanation call `POST /cvss/score`, `/cvss/explain`, `/cvss/validate`. **Analyse a bulletin...** posts text to `POST /cvss/assist` and fills the form with provenance chips. Scores come from the server engine; the page states it is validated against FIRST's reference vectors.

### AI Assistant (`#/ai`)

Tabs: **Ask** (`POST /ai/ask {question}`) and **Natural-language search** (`GET /ai/search/grammar`, then `POST /ai/search`; the tab explains what it does and offers example questions). Since 0.43.0 the settings are **Settings → AI providers & policy** (`#/aiconfig`): **Providers** (`GET /ai/providers`, `POST` to add, `DELETE`), **Policy** (`GET`/`PUT /ai/policy`; the form sends every PolicyWrite field except the two allow-lists and disabled_capabilities, `app.js:8723-8731`), *Test* per provider (`POST /ai/providers/<id>/test`), **AI audit** (`GET /ai/audit?limit=50`, `audit:read`). `GET /ai/capabilities` decides what is offered. Writes need `ai:admin`.

> Natural-language search posted `{ "query": ... }` until 0.40.x, which the API refused with 422 (`NlSearchRequest` requires `question`). Since 0.41.0 the tab posts `{ "question": ... }` and shows the API's `error` and `hint` when the question was not understood (`understood: false`). Guarded in `tests/test_console_dialog_payloads.py`.

### Compliance (`#/compliance`), Audit Log (`#/audit`) and section exports

The **Reports** page (`#/reports`: fixed reports and the builder) was removed in 0.86.0; `GET /reports/<slug>/export` and the `/report-builder` routes remain for API clients. With the `dashboards` module on, Reporting adds **Report catalogue** (`#/dashboards-reports`) and **Schedule** (`#/report-schedule`, 0.86.0: anyone with `report:read` schedules reports to their own mailbox; `report:write` adds recipients and manages every schedule; `frontend/console/modules/dashboards.js:497-498`). Compliance lists `GET /compliance/frameworks` as cards; a framework page (`/coverage`) shows applicable controls, implemented, partial and coverage, with per-control evidence chains (`GET /compliance/controls/<id>/chain`) and *Refresh signals* (`compliance:write`); with the GRC module on (0.90.0) a card opens the framework's GRC page instead. Audit Log is a read-only list of `GET /audit` with `action` and `object_type` filters, columns When, Actor, Action, Object, Changes, IP, sortable on the server since 0.50.5.

**Export on every section (0.86.0).** Every card with a chart, a table or a list of fields, and every list page, has an *Export* menu: CSV, Excel, Word and JSON go through `POST /exports/section` (a list exports every row its filters select, up to 10,000; audited `report.exported`); PDF prints that section through the browser. Since 0.87.1 any element whose class ends in `-row` counts as a chart row, so a new chart exports without being listed.

### Search (`#/search?q=`) and Notifications (`#/notifications`)

Search runs `GET /search?q=&limit_per_type=10` and `GET /search/semantic?q=&limit=10` in parallel and lists permission-aware hits; types the role cannot read are named under *Not searched*; a semantic fallback is labelled. Notifications: **Inbox** (`GET /notifications?page=1&size=50`, *Mark read* -> `POST /notifications/<id>/read`), **Preferences** (`GET`/`PUT /notifications/preferences`, one checkbox per event and channel; SLA breaches and escalations are listed as *always delivered*), **Digest** (policy `GET`/`PUT /notifications/digest`, preview `POST /notifications/digest/preview`, send `POST /notifications/digest/send`). The bell badge is `GET /notifications?size=1` every 60 seconds; it shows `9+` above nine and the button's accessible name carries the exact unread count (`app.js:3000-3014`).

### Vulnerability scanner (`#/scanner`)

The VEYRS runner, its queue and jobs: agents (`GET /agents?limit=50`), jobs (`GET /agents/jobs?limit=12`, `/agents/jobs/summary`), the technical dashboard counters, importers and the latest import, and the scanning mode (`GET /scanning`). The route stays registered when scanning is off and the page explains the mode and links to *Administration -> Scanning*.

### Data sources (`#/integrations`)

**Scanner import** (`app.js:7669-7790`): format (or detect), file, options *Create assets the scanner reports*, *Close findings this test previously reported and no longer does*, *Also record installed software*, *software read from plugin text output*, minimum severity. Since 0.53.0 every upload is first sent as a dry run (`POST /integrations/imports`, multipart, `dry_run=true`) and shown as *Review — nothing written yet*: each new row has a tick box, and *Import* sends the file again with `dry_run=false` plus the unticked rows (`skip_records`) and the reviewed file's hash (`review_hash`). **Scanner connectors**: drivers `GET /integrations/scanner-drivers`, connectors `GET`/`POST /integrations/scanners`, per-row *Test* (`.../test`), *Choose scans* (`GET .../scans`), *Sync* (`.../sync`), edit and delete; secrets are write-only. **Import runs**: `GET /integrations/imports?limit=50`. **ITSM connectors**: `GET`/`POST /integrations/connectors`, test, edit, delete. **Documentation**: Confluence connectors for one-way publishing (`GET /knowledge-publishing`).

### SLA & Policies (`#/policies`)

A page action **Evaluate SLA now** (`POST /policies/sla/evaluate`). Tabs: **SLA policies** (list, *New SLA policy*), **Escalation** (read-only list), **Assignment rules** (list and *Test a rule set* with a JSON context), **Risk profiles** (list, *New risk profile*, *Simulate*, *Re-score everything*), **SLA events**, **Upgrade paths** (create, edit, delete). Each tab starts with an explainer. Since 0.39.1 the JSON is rendered as text with the exact JSON kept in the cell's tooltip: escalation ladders as steps (`ladderSteps`, `app.js:314`, for example `L1 4 h → Team › L2 8 h → Team Manager`; `ciso`, `cio`, `cto`, `soc`, `it` print in capitals), SLA *Applies when*, assignment *Match* and risk-profile *Weights* as key/value chips (`matchChips`, `app.js:325`; an empty object reads *Matches everything*). The table columns are at `app.js:6868`, `app.js:6899`, `app.js:6907` and `app.js:6925`. In 0.39.0 they were raw JSON.

### Automation (`#/automation`)

**Automatic tickets** (`GET`/`PUT /tickets/automation`; fields `enabled`, `min_risk_score`, severity picker, `require_kev`, `internet_exposed_only`, `require_owner`; the per-run cap `max_per_run` was removed in 0.80.0; *Preview* and *Dry run the backfill* before opening for real) and, since 0.80.0, **Ticket comments** (`GET`/`PUT /tickets/comment-policy`: who may edit or delete other people's comments; `app.js:7249-7369`). **Workflows** (guided editor generated from `GET /workflows/actions`, with an Advanced JSON toggle; `POST /workflows`, `PATCH /workflows/<id>`, *Seed the built-in set* `POST /workflows/seed`). **Workflow runs** (`GET /workflows/runs?size=50`).

### Administration (`#/admin`)

| Section | Tab | Content | Calls |
|---|---|---|---|
| Access | `users` | List with source (Local or Directory), roles, teams (0.72.0), MFA, password state (0.45.0), last login; *Add user*, *Edit* (0.51.0: e-mail, username, name, roles, active, per-account two-factor, new password, teams), *Require change*, *Scope...* (`role:admin`) | `GET /users?limit=100`, `GET /roles`, `POST /users`, `GET`/`PATCH /users/<id>`, `POST /users/<id>/password`, `POST /users/<id>/require-password-change`, `PUT /users/<id>/scope {team_ids}`, team member routes |
| Access | `teams` | Teams with member counts and responsibles; *New team* (slug derived from the name); *Edit* with e-mails and members (0.71.0) | `GET /teams?limit=100`, `POST /teams`, `PATCH /teams/<id>`, `GET`/`PATCH /teams/<id>/members[/<uid>]` |
| Access | `roles` | Roles and the permission catalogue (read-only) | `GET /roles`, `GET /permissions` |
| Access | `departments` | List, *New department* | `GET`/`POST /departments` |
| Access | `passwords` | Password policy (0.44.0), two-factor requirement and allowed methods (0.52.0) | `GET`/`PUT /password-policy`, `GET`/`PUT /mfa-policy` |
| Access | `apikeys` | List, *Create API key* (secret shown once), *Revoke* | `GET`/`POST /api-keys`, `DELETE /api-keys/<id>` |
| Access | `directory` | LDAP / Active Directory settings and test | `GET`/`PUT /ldap`, `POST /ldap/test` |
| Access | `radius` | RADIUS servers, NAS id, role map, test with a code | `GET`/`PUT /radius`, `POST /radius/test` |
| Access | `sso` | OpenID Connect issuer, client, scopes, claims, group-role map, JIT, test | `GET`/`PUT /oidc`, `POST /oidc/test` |
| Data intake | `ticketing` | Which system owns remediation work (internal queue or an ITSM connector), with a required reason | `GET`/`PUT /ticketing`, `GET /integrations/connectors` |
| Data intake | `sources` | Asset sources (`file`, `http_json`, `netbox`): connection, field mapping (NetBox: template or explorer, 0.66.0-0.69.0), Test, Preview, Records and promotion (0.64.0), Clear data (0.62.0), Sync as a background job. Needs `importer:read`, writes `importer:admin` / `importer:write` | `GET /asset-sources`, `/asset-sources/drivers`, `/asset-sources/records[/facets]`, `POST`, `PATCH`, `DELETE /asset-sources/<id>`, `POST .../test`, `.../preview`, `.../sync`, `.../promote-batch`, `.../clear`, `/asset-sources/netbox-browse`, `.../netbox-template[/plan]` |
| Data intake | `teamimport` | Import teams from the NetBox template's teams list (explorer since 0.70.0, ticked records since 0.71.0) or LDAP (preview, run) and assign assets (dry run) | `GET /teams/import/providers`, `POST /teams/import/preview`, `POST /teams/import`, `POST /teams/import/assign-assets` |
| Data intake | `scanning` | The switch that decides whether VEYRS may probe anything | `GET`/`PUT /scanning` |
| Data intake | `satom` | SATOM connection: enabled, node addresses, pairing code (0.79.0) | `GET`/`PUT /satom-link`, `POST /satom-link/code` |
| Policies & automation | `riskregister` | Switch for the risk register | `GET`/`PUT /risk-register` |
| Platform | `secrets` | Secret storage mode (local, mirror, vault) and per-column counts, read-only | `GET /secret-storage` |
| Platform | `org` | Organization name, default locale, sign-in slug (0.52.0) | `GET`/`PATCH /organization`, `PUT /organization/slug` |
| Platform | `software` | Installed software and platform components | `GET /admin/system/software` |
| Platform | `network` | Network access requirements of this installation; *Refresh all feeds now* (0.59.0) | `GET /admin/system/network`, `GET`/`POST`/`DELETE /admin/intel-refresh` |
| Platform | `proxy` | Outbound proxy (0.58.0) | `GET`/`PUT /admin/outbound-proxy`, `POST .../test` |
| Platform | `truststore` | Trust store (0.40.0) | `GET`/`POST /admin/trust-store`, `GET`/`PATCH`/`DELETE /admin/trust-store/<id>`, `POST /admin/trust-store/probe` |
| Platform | `webcert` | Web certificate (0.42.0; Docker publish 0.57.0) | `/admin/web-certificate` routes |
| Platform | `updates` | Check, update method and git source (0.43.0 / 0.44.0), apply (native; Docker since 0.56.0), local-copy upload in chunks, history | `GET /admin/updates`, `PUT /admin/updates/methods`, `PUT /admin/updates/git`, `POST /admin/updates/apply`, `.../uploads`, `PUT .../uploads/<id>/<name>?offset=&total=`, `.../finish`, `DELETE .../uploads/<version>` |
| Platform | `modules`, `jobs` | Optional modules and their scheduled jobs (*Module jobs*, renamed in 0.74.0) (0.47.0) | `/admin/modules`, `/system/jobs` |
| Platform | `diagnostics` | Diagnostics (0.50.0) | `GET /system/diagnostics`, `DELETE /system/diagnostics/nodes/<name>` |

Platform-admin-only routes (`updates`, `software`, `network`, `proxy`, `truststore`, `webcert`, `modules`, `diagnostics`) answer 403 to anyone who is not a platform administrator and the tab explains who is: the Organization Administrators of the organization VEYRS was installed for, or a holder of the *Platform Administrator* role (`PLATFORM_HINT`, `app.js:9667`). Switching scanning, ticketing mode or the risk register opens a dialog describing exactly what the change does and asks for a **reason** (marked required when turning scanning or the register off); the reason is sent with the `PUT`.

### My account (`#/account`)

**Two-factor sign-in** card: with MFA off, choose `totp`, `email` or `telegram` (unavailable methods are disabled with the reason: no SMTP relay, no bot), *Continue* (`POST /auth/mfa/enroll`; a TOTP enrolment shows the server-generated QR SVG and the key), type the code and *Turn on* (`POST /auth/mfa/activate`), then the ten recovery codes are displayed once. With MFA on: *Send me a code* (`POST /auth/mfa/send-code`), *New recovery codes...* (`POST /auth/mfa/recovery-codes`) and *Turn off...* (`POST /auth/mfa/disable`); the last two ask for the password and a code. **E-mail address** card: a new address is confirmed with a code sent to it (`POST /auth/me/email`, then `/auth/me/email/confirm`, `app.js:11310-11319`). **Password** card: current, new (the organization's password rules; "at least 12 characters" when it sets none), repeat -> `POST /auth/password {current_password, new_password}`; success shows a toast and signs the browser out after 1.2 s because the server revokes every refresh token (`app.js:11334`). **Appearance** card: Light / Dark / System and the console style, through the same setters as the account menu.

## Forms and validation

Dialogs return the value of every field with a `name`. The console validates only what would otherwise be a guaranteed 422; everything else is the server's job.

| Form | Fields (`name`) | Console-side checks | Endpoint |
|---|---|---|---|
| Sign in | `organization`, `identifier`, `password`, `mfa_code`, `radius_challenge` | required inputs | `POST /auth/login` |
| New asset | `name`*, `hostname`, `ips` (comma list), `asset_type`, `environment`, `criticality`, `data_classification`, `exposure`, `location`, `tags` | `name` required | `POST /assets` |
| New ticket | `title`*, `ticket_type`, `priority`, `description` | `title` required | `POST /tickets` |
| Transition finding | `state`, `note` | none; server returns 409 for an illegal edge | `POST /findings/<id>/transition` |
| Accept risk | `reason`, `until` (date) | `reason` >= 10 characters; `new` findings are triaged first | `POST /findings/<id>/accept-risk?reason=&until=` |
| Add user (named *Invite user* before 0.42.2) | `email`*, `username` (letters, digits, `.`, `_`, `-`; no `@`), `full_name`* (>= 2), `password`*, `role` | full name length; empty username omitted | `POST /users` with `role_slugs:[role]` |
| New team | `name`*, `email` | slug derived by `slugify` (`^[a-z0-9][a-z0-9-]*$`, 2+ chars) | `POST /teams` |
| New SLA policy | `name`*, `hours`*, `priority`, `conditions` (JSON) | JSON must parse; slug derived | `POST /policies/sla` |
| New risk profile | `name`*, `weights` (JSON: technical, exploitability, business, exposure) | JSON must parse | `POST /risk/profiles` |
| Add intel source | `name`*, `kind`, `url`* | none | `POST /intel/sources` |
| Upload document | file*, `title`, `team_id`, `notes` | a file must be chosen | `POST /documents?title=&notes=&team_id=` (multipart) |
| Risk | `title`*, `description`, `category`, `source`, `status`, `treatment`, `likelihood` (1-5), `impact` (1-5), `review_due_at`, `external_ref`, `treatment_plan`, `closure_note` | server-validated | `POST`/`PATCH /risks` |
| Automatic tickets | `enabled`, `min_risk_score`, severity picker, `require_kev`, `internet_exposed_only`, `require_owner` | preview before save | `PUT /tickets/automation` |
| Directory (LDAP) | `host`, `port`, `timeout_seconds`, `use_ssl`, `start_tls`, `verify_certificate`, `bind_dn`, `bind_password` (write-only, `clear_bind_password`), `base_dn`, `user_filter`, `attr_username`, `attr_email`, `attr_full_name`, `attr_member_of`, `group_role_map`, `sync_roles_on_login`, `jit_provisioning`, `default_role_slugs` | none | `PUT /ldap`, `POST /ldap/test` |
| RADIUS | `servers`, `secret` (write-only), `nas_identifier`, `timeout_seconds`, `retries`, `role_attribute`, `value_role_map` | none | `PUT /radius`, `POST /radius/test` |
| Single sign-on | `issuer`, `client_id`, `client_secret`, `redirect_uri`, `scopes`, `email_claim`, `groups_claim`, `group_role_map`, `require_mfa_amr`, `jit_provisioning`, `button_label` | none | `PUT /oidc`, `POST /oidc/test` |
| Scanner / ITSM / Confluence connector | `name`, `slug`, `driver`, `base_url`, credentials (`username`/`password` or `access_key`/`secret_key` or `token`), `verify_tls`, `space_key`, `parent_page_id` | none | `POST /integrations/scanners`, `POST /integrations/connectors` |
| Digest policy | `enabled`, `hour`, `min_severity`, `window_hours`, `ch_in_app`, `ch_email` | none | `PUT /notifications/digest` |
| Saved view | `name`, `description`, `is_shared` | name required | `POST`/`PATCH /saved-views` |
| Change password | `current_password`, `new_password` (min 12), repeat | the two new values must match | `POST /auth/password` |

## Route to API matrix

Server permissions are the union of the `require(...)` permissions of the matched routes in `extract/routes.json`; routes with no permission need only an authenticated token (or are public, for the auth entry routes). Paths are relative to `/api/v1`; `{id}` is a record id. "Console gate" is the NAV `perm`.

| Route | Console gate | Reads (GET) | Writes | Server permissions |
|---|---|---|---|---|
| (all screens) | none | `/auth/me`, `/organization`, `/notifications?size=1`, `/teams`, `/saved-views`, `/search` | `POST /auth/login`, `/auth/logout`, `/auth/refresh`, `/auth/oidc/exchange`, `/notifications/{id}/read`, `/saved-views`; `PATCH`/`DELETE /saved-views/{id}`; `GET /auth/sso`, `/auth/oidc/{org}/start` | `team:read`, `organization:read`; others signed in or public |
| `settings` (hub; `configure` and `workflows` redirect) | none | none of its own | none | none |
| `dashboard` | `report:read` | `/dashboard/executive`, `/dashboard/technical`, `/dashboard/sla`, `/policies/sla/summary`, `/teams` | `PATCH /auth/me/preferences` | `report:read`, `sla:read`, `team:read` |
| `findings` | `finding:read` | `/findings`, `/findings/groups`, `/findings/{id}`, `/findings/{id}/fix-plan`, `/findings/{id}/attribution` | `POST /findings/bulk-assign`, `/findings/{id}/transition`, `/findings/{id}/rescore`, `/findings/{id}/accept-risk`, `/findings/{id}/remediation`, `/ai/findings/{id}/explain`, `/ai/findings/{id}/remediation` | `finding:read`, `finding:write`, `risk:write`, `risk:admin`, `ticket:write`, `risk:read` (explain) |
| `changes` | `finding:read` | `/findings/changes` | none | `finding:read` |
| `tickets` | `ticket:read` | `/tickets`, `/tickets/{id}`, `/tickets/mentionable`, `/integrations/tickets/{id}/links`, `/integrations/connectors` | `POST /tickets`, `/tickets/{id}/transition`, `/tickets/{id}/comments`, `/integrations/connectors/{id}/push/{id}`; `PATCH`/`DELETE /tickets/{id}/comments/{id}` | `ticket:read`, `ticket:write` |
| `jobs` | none | `/background-jobs`, `/background-jobs/{id}` | `POST /background-jobs/{id}/cancel` | signed in |
| `advisories` | `vulnerability:read` | `/advisories`, `/advisories/{id}` | `POST /advisories/parse`, `/advisories/preview`, `/advisories`, `/advisories/{id}/recheck` | `vulnerability:read`, `asset:read`, `finding:read`, `finding:write` |
| `issues` | `ticket:read` | `/integrations/links` | `POST /integrations/links/{id}/refresh`, `/integrations/links/{id}/unlink` | `ticket:read`, `ticket:write` |
| `vulnerabilities` | `vulnerability:read` | `/vulnerabilities`, `/vulnerabilities/{id}` | none | `vulnerability:read` |
| `risks` | `riskregister:read` | `/risks`, `/risks/{id}`, `/risks/meta`, `/risks/summary`, `/users` | `POST /risks`, `PATCH`/`DELETE /risks/{id}`, `PUT /risks/{id}/raci`, `POST /risks/{id}/links`, `DELETE /risks/{id}/links/{id}` | `riskregister:read`, `riskregister:write`, `riskregister:delete`, `user:read` |
| `assets` | `asset:read` | `/assets`, `/assets/{id}`, `/assets/{id}/fix-plan`, `/findings` | `POST /assets`, `/assets/bulk-assign`, `/assets/{id}/rescan`; `DELETE /assets/{id}` | `asset:read`, `asset:write`, `asset:delete`, `finding:read` |
| `intel` | `cve:read` | `/intel/health`, `/intel/cve`, `/intel/cve/{id}`, `/intel/cve/{id}/exposure`, `/intel/cve/{id}/epss-history`, `/intel/cwe/{id}`, `/intel/kev`, `/intel/news` | `POST /ai/cve/{id}/analysis` | `cve:read`, `intel:read`, `finding:read` (exposure) |
| `feeds` | `cve:read` | `/intel/sources`, `/intel/feeds/runs`, `/intel/schedule` | `POST /intel/sources`, `PUT /intel/schedule` | `intel:read`, `intel:write` |
| `documents` | `document:read` | `/documents`, `/documents/{id}`, `/intel/vendors` | `POST /documents`, `PATCH`/`DELETE /documents/{id}` | `document:read`, `document:write`, `document:delete`, `cve:read` |
| `knowledge` | `knowledge:read` | `/knowledge`, `/knowledge/{id}`, `/knowledge/{id}/publications`, `/knowledge-publishing` | `POST /knowledge`, `PATCH /knowledge/{id}`, `POST /knowledge/{id}/publish` | `knowledge:read`, `knowledge:write` |
| `cvss` | none | `/cvss/metrics/{version}` | `POST /cvss/score`, `/cvss/explain`, `/cvss/validate`, `/cvss/assist` | `vulnerability:read` |
| `ai` | `ai:read` | `/ai/capabilities`, `/ai/search/grammar` | `POST /ai/ask`, `/ai/search` | `ai:read` |
| `aiconfig` | `ai:read` | `/ai/policy`, `/ai/providers`, `/ai/audit` | `POST /ai/providers`, `/ai/providers/{id}/test`; `PUT /ai/policy`; `DELETE /ai/providers/{id}` | `ai:read`, `ai:admin`, `audit:read` |
| `compliance` | `compliance:read` | `/compliance/frameworks`, `/compliance/frameworks/{id}/coverage`, `/compliance/controls/{id}/chain` | `POST /compliance/frameworks/{id}/refresh-signals` | `compliance:read`, `compliance:write` |
| `audit` | `audit:read` | `/audit` | none | `audit:read` |
| `search` | none | `/search`, `/search/semantic` | none | signed in; each result type needs its own read permission |
| `notifications` | none | `/notifications`, `/notifications/preferences`, `/notifications/digest` | `POST /notifications/{id}/read`, `/notifications/digest/preview`, `/notifications/digest/send`; `PUT /notifications/preferences`, `/notifications/digest` | inbox and preferences: signed in; digest `notification:read` / `notification:admin`; preview `finding:read` |
| `scanner` | `agent:read` | `/agents`, `/agents/jobs`, `/agents/jobs/summary`, `/dashboard/technical`, `/integrations/importers`, `/integrations/imports`, `/scanning` | none | `agent:read`, `report:read`, `importer:read`, `settings:read` |
| `integrations` | `importer:read` | `/integrations/importers`, `/integrations/imports`, `/integrations/scanners`, `/integrations/scanner-drivers`, `/integrations/scanners/{id}/scans`, `/integrations/connectors`, `/knowledge-publishing` | `POST /integrations/imports`; `POST`/`PATCH`/`DELETE /integrations/scanners[/{id}]`, `.../{id}/test`, `.../{id}/sync`; `POST`/`PATCH`/`DELETE /integrations/connectors[/{id}]`, `.../{id}/test` | `importer:read`, `importer:write` (import, sync), `importer:admin` (scanner setup), `ticket:read`, `ticket:admin` (ITSM), `knowledge:read` |
| `policies` | `sla:read` | `/policies/sla`, `/policies/sla/events`, `/policies/escalation`, `/policies/assignment`, `/risk/profiles`, `/upgrade-path-rules` | `POST /policies/sla`, `/policies/sla/evaluate`, `/policies/assignment/test`, `/risk/profiles`, `/risk/simulate`, `/risk/rescore`, `/upgrade-path-rules`; `PATCH`/`DELETE /upgrade-path-rules/{id}` | `sla:read`, `sla:write`, `escalation:read`, `finding:read`, `riskprofile:read`, `riskprofile:write`, `risk:read`, `risk:admin` |
| `automation` | `workflow:read` | `/tickets/automation`, `/workflows`, `/workflows/actions`, `/workflows/runs` | `PUT /tickets/automation`; `POST /tickets/automation/preview`, `/tickets/automation/backfill`, `/workflows`, `/workflows/seed`; `PATCH /workflows/{id}` | `ticket:read`, `ticket:admin`, `workflow:read`, `workflow:write`, `workflow:admin` |
| `admin` (Access) | `user:read` | `/users`, `/users/{id}`, `/roles`, `/permissions`, `/teams`, `/departments`, `/api-keys`, `/ldap`, `/radius`, `/oidc` | `POST /users`, `/teams`, `/departments`, `/api-keys`; `PUT /users/{id}/scope`; `DELETE /api-keys/{id}`; `PUT /ldap`, `/radius`, `/oidc`; `POST /ldap/test`, `/radius/test`, `/oidc/test` | `user:read`, `user:write`, `role:read`, `role:admin` (scope), `team:read`, `team:write`, `apikey:read`, `apikey:write`, `apikey:delete`, `settings:admin` |
| `admin` (Data intake) | `user:read` | `/ticketing`, `/integrations/connectors`, `/asset-sources`, `/asset-sources/drivers`, `/teams/import/providers`, `/scanning` | `PUT /ticketing`, `/scanning`; `POST`/`PATCH`/`DELETE /asset-sources[/{id}]`, `.../{id}/test`, `.../{id}/sync`; `POST /teams/import/preview`, `/teams/import`, `/teams/import/assign-assets` | `settings:read`, `settings:admin`, `ticket:read`, `importer:read`, `importer:admin`, `importer:write`, `asset:read` / `asset:write` (records, promotion), `team:write` |
| `admin` (Platform) | `user:read` | `/risk-register`, `/secret-storage`, `/organization`, `/admin/system/software`, `/admin/system/network`, `/admin/updates` | `PUT /risk-register`; `PATCH /organization`; `POST /admin/updates/apply`, `/admin/updates/uploads`, `.../uploads/{id}/finish`; `PUT /admin/updates/uploads/{id}/{name}`; `DELETE /admin/updates/uploads/{version}` | `settings:read`, `settings:admin`, `organization:read`, `organization:write`; `/admin/*` routes require platform administrator |
| `account` | none | `/auth/mfa` | `POST /auth/mfa/enroll`, `/auth/mfa/send-code`, `/auth/mfa/activate`, `/auth/mfa/recovery-codes`, `/auth/mfa/disable`, `/auth/password`, `/auth/me/email`, `/auth/me/email/confirm`; `PATCH /auth/me/preferences` | signed in |

The Settings frame is the same set of calls as the page it wraps. Screens added by optional modules are not in this matrix. The `GET /reports/{slug}/export` and `/report-builder/*` routes have no console screen since 0.86.0.

### What the console does not call

The API exposes more than the console uses: for example engagements and formal risk acceptances (`/engagements/...`), scan agents' enrolment and job creation, user delete, role create/edit, SLA and escalation edit/delete, knowledge revisions, and `/auth/me/scope`. These are API-only; see the [API reference](../api/reference/README.md) and `../reference/inventory.md`.

## Changes from 0.42.0 to 0.91.0

Summary of the console changes since the audit round, from `docs/CHANGELOG.md`, each checked against `app.js` / `index.html` at 0.91.0. Screens with their own section above are already corrected there.

| Version | Change | Where (0.91.0) |
|---|---|---|
| 0.42.0 | Settings menu one level: Administration sections are menu groups, every tab a row with its icon | `configureFrame()`, `app.js:2629` |
| 0.43.0 | Threat intel feeds (`#/feeds`) and AI providers & policy (`#/aiconfig`) move to Settings; Knowledge Base opens from the top bar (`#kb-btn`); footer shows the running version | `NAV`, `app.js:2103-2111`; `#kb-btn` `app.js:2920-2921`; footer version `appVersion()` `app.js:2980` |
| 0.44.0-0.44.3 | Dashboards first and always expanded (`open: true`); Getting Started (`#/guide`) and the Triage queue (`#/triage`) removed; saved views moved to the Findings list | `NAV` Overview group, `app.js:1956-1964` |
| 0.45.0-0.46.0 | Light / Dark / System appearance (`theme-boot.js`), password expiry banner and forced change screen, charts redrawn, error toasts as alerts | `app.js:3017-3090`, `index.html:16` |
| 0.47.0 | Module loader `registerModule()` (nav, routes, Settings pages, panels on finding / CVE / asset pages); console in six languages, now five (Romansh withdrawn in 0.48.0) | `registerModule()`, `app.js:15518` |
| 0.48.0-0.49.0 | Account menu top right with Style / Appearance / Language submenus; four console styles; Findings grouped view (`GET /findings/groups`); Configure renamed Settings | `index.html:122-158`; redirect table `app.js:2740-2744` |
| 0.50.3-0.50.6 | Settings menu and sidebar accordions that follow the page; every table in the Findings format (`fitTables()`) with server sort on paged lists | `fitTables()` `app.js:668`; `listView()` `app.js:3701` |
| 0.53.0 | Import review before a scanner import | Data sources, Findings |
| 0.63.0 | Vendor advisories (`#/advisories`), *Add advisory* on Findings and Documents | `app.js:8448` |
| 0.68.0, 0.74.0 | Every write runs as a background job (`Prefer: respond-async`); Jobs page; *Running as a job. Open in Jobs* | `app.js:181-206`; Jobs route `app.js:4776` |
| 0.69.2 | A tab left open across an update shows a reload banner (re-reads `/healthz` every minute) | `appVersion()`, `app.js:2980-2998` |
| 0.75.0 | Assets: a filter in every column header, *Columns…* from synced fields, *Match to teams* | Inventory |
| 0.78.0-0.84.0 | Findings column filters (List, then Grouped), *Saved view* select, *Expand all*, *Save as my default*; ticket board, ticket picks saved | `app.js:3799-3860`; ticket picks `app.js:5593` |
| 0.84.2 | Posture dashboards entry *Vulnerability management* shown as *VuMa* in the sidebar | `modules/dashboards.js:493` |
| 0.85.0-0.85.1 | Ticket Detail with the device; external links folded; Jobs icon beside Settings | `app.js:5788-5793`; Jobs link `app.js:2071` |
| 0.86.0-0.87.4 | *Export* on every section; Reporting → Schedule; Reports page removed; ticket comments with threads, rich text and mentions; Audit Log first in Reporting | Reporting group `app.js:2055-2060`; comments `app.js:5560-5580`, `app.js:5830-5857`; section export in decorateExports, `app.js:860` |
| 0.90.1 | *Host activity* panel on finding and asset pages (XDR module); asset pages gained the `asset-detail` panel slot | `modules/xdr.js:294-315` |
| 0.91.0 | *About this section* ⓘ beside the title of every menu and Settings page and of each Administration tab | `PAGE_HELP` `app.js:883`; `decoratePageHelp()` `app.js:1277` |

## Changes in 0.41.0 (audit fix round)

At 0.41.0 `index.html` referenced `app.js?v=48` and `console.css?v=22` (at 0.91.0: `?v=126` and `?v=60`, `index.html:20`, `index.html:183`). The *Where* column names functions, which still exist at 0.91.0.

| Change | Where | Guard |
|---|---|---|
| List rows (`tr.clickable`) are focusable; Enter or Space opens the record; visible inset focus ring (TD-13) | `table()`; one delegated key handler; `console.css` `tr.clickable:focus-visible` | `tests/test_console_keyboard_a11y.py::test_clickable_rows_are_focusable_and_keyboard_operable` |
| Natural-language search posts `question` and reports `understood: false` (TD-21) | AI Assistant, search tab | `tests/test_console_dialog_payloads.py` (static and round trip) |
| `--text-muted`, the light semantic tokens, dark informational and dark primary hover raised to 4.5:1 or better; light pill `filter` removed (TD-40) | `console.css` theme blocks | `tests/test_console_contrast.py` |
| The Configure rail button's `aria-label` follows its state; `aria-pressed` dropped (TD-60) | `configureFrame()` | `::test_the_configure_rail_button_names_its_current_action` |
| `.tabs` bars get the tab pattern with arrow-key navigation (`enhanceTabs`, called from `enhancePage`) | `app.js` | `::test_tabs_get_the_tab_pattern_after_every_render` |
| Skip link to `main#view` (focus moved by script: the fragment is the router) | `index.html`, `console.css` | `::test_skip_link_precedes_the_navigation_and_targets_the_view` |
| `st-queued` and `st-cancelled` pills have the neutral style | `console.css` | `::test_job_state_pills_are_styled` |
| Threat Intelligence shows the tick health from `GET /intel/health` (`tick.status`, `minutes_since_success`, `last_detail`) | `route('intel')` | none (no browser harness); the API contract is tested by the SLA workstream |
| The organization two-factor policy was not in the 0.41.0 console; it is now the two-factor card of Administration → Password policy (`GET`/`PUT /mfa-policy`, `app.js:10960-10998`) | `mfaPolicyCard()`, `app.js:10962` | |

## Changes in 0.39.1

On 2026-11-17 the 0.39.1 `app.js` was byte-identical to the file both application nodes served, and `index.html` referenced `app.js?v=47` and `console.css?v=21`. What 0.39.1 changed in the console (`docs/CHANGELOG.md`, 0.39.1), with the code's place at 0.91.0:

| Change | Where | Guard |
|---|---|---|
| Dates never wrap: `fmtDate`/`fmtDay` replace spaces with no-break spaces (`nbsp`) | `nbsp`, `fmtDate`, `fmtDay`, `app.js:281-290` | `tests/test_console_readability_0391.py::test_dates_use_no_break_spaces` |
| Asset criticality is a neutral pill with a four-step level mark (`critPill`), not a severity colour; used in the asset list, asset detail, finding detail and the CVE exposure table | `critPill`, `app.js:303-309`; callers `app.js:4561`, `app.js:4920`, `app.js:5097`, `app.js:5137`, `app.js:5158`, `app.js:6517`; styles `console.css:1066-1071` | `::test_criticality_never_uses_severity_classes` |
| Policies render JSON as text: ladders and key/value chips (the `ladderSteps` and `matchChips` helpers) | `app.js:314-330`; their styles are the `.ladder` and `.cond` rules, `console.css:1073-1077` | `::test_policy_json_is_rendered_as_text` |
| Configure menu is 216 px and folds to an icon rail remembered in `veyrs.cfg.rail` | styles `console.css:839-848` and `console.css:881-883` (rail); the frame is drawn by configureFrame at `app.js:2629-2711` | `tests/test_console_configure_frame.py::test_the_menu_folds_to_a_rail_and_the_tabs_come_back` |
