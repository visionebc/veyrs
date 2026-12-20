---
title: Design system
purpose: Narrative rulebook for how the console and the sites apply the VEYRS brand: ownership of styles, token rules, component and format conventions, markup rules and the ledger of known deviations.
scope: Console design-system rules at 0.91.0 and the brand token file; the token and component tables are in design/console-ui.md, accessibility in design/accessibility.md, and the documentation portal and product site keep their own design systems in site/design-system/.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [frontend/console/console.css, frontend/console/app.js, frontend/console/index.html, frontend/console/theme-boot.js, frontend/console/modules/detection.css, site/static/veyrs-tokens.css, frontend/brand/logo, site/web/build_web.py, site/web/assets/web.css, site/build.py, docker/console.conf, infrastructure/nginx-veyrs-console.conf, install.sh, scripts/publish-sites.sh, backend/veyrs/services/reporting.py, tests/test_console_design_system.py, tests/test_console_redesign_0380.py, tests/test_console_configure_frame.py, tests/test_console_keyboard_a11y.py, tests/test_console_contrast.py, tests/test_page_help_0910.py, tests/test_docs_center.py]
related: [BRAND.md, design/console-ui.md, design/accessibility.md]
---

# Design System

Scope: VEYRS 0.91.0 (`pyproject.toml`). How the console and the brand token file apply the brand, and the rules for changing them.

[Brand](BRAND.md) defines the identity: the palette, the severity colours, the logo. This document is the **rulebook** for anyone who writes a view, a stylesheet, a chart or a value formatter: which file owns which style, which token rules apply, which components to reuse, how values are formatted, and which deviations are already in the code. The complete token tables per theme, the component catalogue with line references and the layout/breakpoint reference are in [Console UI reference](design/console-ui.md); the measured contrast and the open accessibility issues are in [Accessibility](design/accessibility.md). Every value was read from the stylesheets and from `frontend/console/app.js`; where this page and the code disagree, the code wins and this page is wrong.

**Status of the sections (re-verified 2026-12-20 against 0.91.0).** Every section describes the code as it is, except the ledger tables in section 12 headed by a release (0.36.0, 0.37.0, 0.38.0-0.39.1), which record what changed then. The documentation portal and the product site have their own design systems (`site/design-system/veyrs-docs/MASTER.md`, `site/design-system/veyrs-web/MASTER.md`); this page states only how they use the brand files.

When a rule here changes, this file changes in the same commit.

---

## 00. Console 0.46.0: appearance modes, data visualization, adaptive layout

0.46.0 keeps the Midnight Ops identity (section 0) and rebuilds what sits on it. Where this section and section 0 disagree, this one wins.

### 00.1 Three appearance modes

- **Light, Dark, System.** The stored preference is `localStorage['veyrs.theme']` = `light|dark|system`; nothing stored means **System**, which is the default. `data-theme` is always resolved to `light` or `dark` — never `system`, which no theme block matches.
- `frontend/console/theme-boot.js` is an external script in `<head>`, before the stylesheets (the CSP forbids inline scripts). It resolves the preference and sets `data-theme` and `data-theme-pref` before first paint, so a light user never sees a dark flash. `index.html` keeps `data-theme="dark"` only as the no-JavaScript fallback.
- One setter in `app.js` (`setThemePref`) serves the Appearance submenu of the account menu (three `menuitemradio`; in the sidebar until 0.48.0 moved the account to the top bar), the Appearance card on *My account*, and the palette actions *Theme: Light/Dark/System*. In System mode a `matchMedia('(prefers-color-scheme: light)')` listener follows OS changes live; other tabs follow through the `storage` event. Switching never reloads.
- Publishing the console is **four files plus `fonts/`**, and since 0.46 the `modules/` scripts and `i18n/` catalogs: `index.html`, `app.js`, `console.css`, `theme-boot.js` (`install.sh` installs them by name, `scripts/publish-sites.sh` copies the whole directory and refuses a build without the four files).

### 00.2 Colour: marks and text are separate tokens

- Severity **marks** (donut arcs, stack segments, bars, legend swatches, pill dots, ring and meter) use `--sev-critical|high|medium|low|info`. Severity **text** keeps `--veyrs-*`. One token used to do both jobs, which made the light chart marks olive and brown (`#815C0E`) and failed colour-blind separation (ΔE 1.5 medium↔high).
- Values, validated with the dataviz validator on the card surface (light `#FFFFFF`, dark `#0F131B`):

| Token | Light | Dark |
|---|---|---|
| `--sev-critical` | `#AC1922` | `#DE3B3D` |
| `--sev-high` | `#D55D05` | `#F58028` |
| `--sev-medium` | `#E8A200` | `#FAC131` |
| `--sev-low` | `#3280DD` | `#589AED` |
| `--sev-info` | `#525C69` | `#6D7580` |

  Light: CVD ΔE 14.0, normal-vision 15.5. Dark: CVD 11.9, normal 15.1. Severity is a status scale, so the categorical lightness band does not apply; amber's 2.19:1 in light is relieved by the label and number every severity mark carries. Light text tokens were de-olived: `--veyrs-medium`/`--veyrs-warning` `#8F5600`, `--veyrs-high` `#A14206` (both ≥4.5:1 on their own pill tint).
- **Categorical series** (identity, never severity or status): `--series-1` blue, `--series-2` teal, `--series-3` violet, `--series-4` magenta (light `#2F64D8 #0F8F6E #7A4FD6 #C2457E`, dark `#4F86EC #1FA383 #9085E9 #D55181`), assigned in that fixed order. `--chart-in`/`--chart-risk` = series 1, `--chart-out` = series 2. Red, orange, amber and green are reserved for severity and status.
- Text colour helper: `sevInk(k)`; mark colour helper: `sevColour(k)`. Never colour text with a mark token.

### 00.3 Charts

- **Drawn at real pixel size.** `chartHost(draw)` plus a `ResizeObserver` redraw each SVG chart at its container's width, so axis text stays 10.5 px from 390 to 2560 px (it used to scale from 4.7 to 15.2 px). Height follows width; x-labels are spaced by width. Line draw-in uses `pathLength="1"`.
- **Forms:** risk trend = area/line with clean y-ticks (5/10/20/25 steps) and a note when early buckets are empty. Detected vs remediated = per-bucket columns, detected up and remediated down on one scale; a side with zero total is not drawn and the note says so. CVSS/EPSS histograms read low → high. The Open-findings sparkline plots the backlog's path, not the net change; sparks with fewer than 4 points are hidden. The SLA card shows the ring only (no duplicate meter); compliance cell bars are banded like the ring.
- **Interaction:** every chart has a tooltip that leads with the value; line charts have a crosshair and point. Each chart is one tab stop and arrow keys, Home and End move between buckets. *Show data* tables remain.
- Forced-colors mode keeps every div-drawn mark (`forced-color-adjust: none`).

### 00.4 Adaptive layout

| Width | Navigation | Dashboard grid |
|---|---|---|
| < 768 | modal drawer: out of the tab order when closed, scrim, Esc, focus moves in and back | panels span 6 down to 641 px; at 640 px and below one column, KPI strip 2-up, an odd last tile spans the row |
| 768–1199 | 60 px rail by default; *Expand* overlays the full sidebar | panels span 6 (at 1200 px and below); five KPIs as 3 + 2 up to 1100 px |
| ≥ 1200 | full sidebar; the rail is the user's choice | 12-column `.dash` |
| ultrawide | since 0.49.0 the content follows the window width: no centred column, the gutter is the only padding (`console.css:703-707`) | unchanged grid, prose capped by `.measure` |

- `@media (pointer: coarse)` raises controls to 44 px. `scroll-padding` keeps focus clear of the sticky top bar. Tab bars that overflow fade at the clipped edge and scroll the active tab into view.
- Rail mode hides group headers and separates the groups with thin dividers; Sign out, Appearance and Documentation are in the account menu of the top bar since 0.48.0.

### 00.5 Lists, tables, dialogs

- `pager()` is the one pager: hidden when everything fits, real disabled ends (`aria-disabled`), Next stops at the end, an offset past the end redirects to the last page. Intel CVE, KEV and Notifications are paged; log tabs say *Showing the latest N*.
- **Sorting.** A paged list sorts on the server, through the `order` values the API accepts (findings: `risk|sla|detected|severity|epss|cvss|oldest`; CVEs: `risk|published|epss|cvss|id`; since 0.50.5 vulnerabilities `risk|cvss|epss|severity|id|kev`, assets `name|type|environment|criticality|exposure|classification`, tickets `due|priority|state|type|reference|created`, audit `newest|oldest|actor|action|object`); severity, priority, criticality and exposure sort by rank, not alphabetically. A table that holds ALL its rows (no pager beside it) sorts in the browser (0.50.5, `sortableTable()`): numbers and dates high to low on the first click, words A to Z, empty cells last. A page of a paged list is never sorted client-side. Headers carry `aria-sort` either way.
- Filter bars: every control is labelled, selects apply on change, *Clear filters* appears only when something is filtered, rare filters fold under *More filters*, and the "Also filtered by" line is removable chips.
- Every table's header is sticky (0.50.5: all tables, not only lists); a table wider than its column scrolls sideways in a named, focusable region.
- `modal()`: an action with `run` keeps the dialog open until the request answers and shows a refusal inside the dialog, input intact; fields are validated before closing; labels are linked to fields; the dialog has a max height with a scrolling body, is full-screen on phones, and makes the page behind inert.
- Toasts: errors are `role="alert"`, carry a dismiss button and stay until dismissed. A same-route change (filter, tab, page) keeps the page on screen, dimmed, instead of blanking it; a new page focuses its h1. 403/404/load-error pages have a heading and a next step.

### 00.6 Guards

`tests/test_console_redesign_0450_charts.py`, `…_shell.py`, `…_lists.py` pin the above (the file names carry the round's working number). `test_console_keyboard_a11y.py` now allows exactly two scripts, `theme-boot.js` then `app.js`.

## 0. Console: "Midnight Ops" (0.38.0)

**This section is the current console design.** It replaced the 0.36/0.37 presentation layer; the console-specific values that older sections of this file still carried (palette, chrome, card, stat-tile, pill and chart rules) have been removed or marked *Obsolete* below. The owner rejected two rounds of refinement inside the old rules ("it still looks just as ugly") and asked for a full replacement of the presentation layer: deep navy/midnight, graphite, cool blue accents, a subtle metallic gold, both themes designed separately. 0.39.0 added the Configure frame (section 0.6). The product site is unchanged.

### 0.1 Direction

Three concepts were weighed: *Midnight Ops* (dense, technical, hairline structure), *Ledger* (light, editorial, wide margins) and *Command Deck* (top navigation, full-width observability panels). Midnight Ops was chosen: it is the densest, it suits an operations console, and it carries the requested palette without decoration.

- **Structure over decoration.** Hairline borders and one step of surface tone separate things; there are no drop shadows on panels. Overlays (modal, tooltip, toast, mobile drawer) are the only things that float.
- **Gold means "you are here"**, nothing else: the active nav marker, the active tab underline, the avatar ring. Blue is interaction (buttons, links, focus). Semantic colours are meaning only.
- **Midnight (dark) was the default until 0.46.0**; since then the default is *System* (section 00.1). *Porcelain* (light) has its own light sidebar, darker semantic hues for 4.5:1 on tints, and a deeper gold.

### 0.2 Tokens

Both theme blocks sit at the top of Part 2 of `console.css` (`:root[data-theme="dark"]` at `console.css:445-490` and `[data-theme="light"]` at `console.css:496-544`), with later override blocks for the 0.46.0 mark and series tokens and the field border (`console.css:1377-1410`, `console.css:1486-1487`). Dark defines 43 custom properties, light the same 43 plus deeper `--veyrs-accepted-risk` and `--veyrs-ai`. The token blocks, `:root` and the login hero are the only places a colour literal may appear (`tests/test_console_design_system.py`); `test_both_themes_are_designed_on_their_own` fails if a pinned key is missing from either. The complete per-theme table, with the role of each token, is in [Console UI reference](design/console-ui.md) section 3. The excerpt below is the part most often needed.

| Token | Midnight | Porcelain | Use |
|---|---|---|---|
| `--background` | `#0A0D13` | `#F3F4F7` | canvas |
| `--surface` / `--surface-2` / `--surface-raised` | `#0F131B` / `#151B25` / `#19202C` | `#FFFFFF` / `#F6F7F9` / `#FFFFFF` | panels / tracks, inputs / overlays |
| `--border` / `--border-strong` | `#1E2633` / `#2B3546` | `#E2E5EB` / `#CBD1DA` | hairlines |
| `--text` / `--text-secondary` / `--text-muted` | `#E7EBF1` / `#98A3B5` / `#7F899A` | `#0D1524` / `#556076` / `#666F7E` | ink |
| `--primary` / `--link` | `#3D6FD6` / `#86ACF6` | `#2F5FCC` / `#2652BD` | buttons / links |
| `--gold` | `#C9A45C` | `#9A7430` | active markers only |
| `--nav-bg` | `#080B10` | `#FAFAFB` | sidebar |
| `--chart-risk` / `--chart-in` / `--chart-out` | `#4F86EC` / `#4F86EC` / `#1FA383` | `#2F64D8` / `#2F64D8` / `#0F8F6E` | risk score / risk arriving / risk leaving (series 1, 1, 2) |
| `--veyrs-critical` … `--veyrs-informational` | `#EF5D68` `#F08A4B` `#E3B341` `#6C9BE8` `#8B95A5` | `#B52B38` `#A14206` `#8F5600` `#3A62AA` `#5A6379` | severity text (marks use `--sev-*`, section 00.2) |

Radii are 4 / 6 / 8 px (`--radius-sm`, `--radius`, `--radius-lg`, defined in the console's `:root`, which overrides the token file's 3 / 5 / 8). Type: Inter 400–700 and JetBrains Mono 400/500, self-hosted (`frontend/console/fonts/`); body 13.5 px, page title 22 px / 600 / −0.025 em, panel titles 13 px / 600, metrics 26 px / 600.

### 0.3 Shell and page composition

- **Sidebar** (236 px; 60 px icon rail from 768 px, the default between 768 and 1199 px): the brand, then the categories (five built in, plus any group an optional module adds) as real rows with drawn icons and a rotating chevron (an accordion that follows the page since 0.50.4, guarded by `test_phase32_nav_collapsed.py`) and a tree line under an open category. **Settings** lives in its own block at the foot, `#nav-pinned` (0.38.2, reworked in 0.38.3): `pin: 'bottom'` in `NAV`, one link plus the Jobs icon link (0.85.1); `#nav` takes the free height, and the block is capped at 45% of the window (`console.css:642`). The account (avatar, My account, Style, Appearance, Language, Documentation, Sign out) is a menu in the top-right corner since 0.48.0.
- **Top bar** (48 px, translucent): breadcrumbs left; search (Ctrl K), the Knowledge Base link, notifications and the account menu right.
- **Page band:** `.page-head` is a full-width band welded to the top bar; when tabs follow it, they become its lower edge. Long descriptions fold behind *More*. Since 0.91.0 an ⓘ after the title of every menu and Settings page opens a short "About this section" panel (purpose, what you'll find, what you can do), see [Console UI reference](design/console-ui.md) section 7.9.
- **Metric strip:** `.kpis` (and any `.grid` of `.card.stat` anywhere in the console) renders as ONE strip divided by hairlines, never a row of floating tiles. A coloured dot before the label marks tone; the value carries it too.
- **Panels:** `.card` is a hairline panel with a 42 px header strip when its first child is an `h2`. `.card.flush` lets a table run edge to edge under the header.
- **Dashboard grid:** `.dash` is 12 columns; panels take `.span-4/5/6/7/8/12` (spans 4/5/7/8 become 6 at 1200 px and below, everything 12 at 640 px and below).
- **Theme:** `data-theme` on `<html>`, resolved from the Appearance preference (System by default; section 4); `data-style` carries the console style.

### 0.4 Charts

| Chart | Function | Rule |
|---|---|---|
| Risk trend | `trendChart()` | Monotone cubic line (`smoothPath()`, Fritsch–Carlson: never overshoots a measured value — `test_the_smoothed_curve_never_overshoots_a_measured_value`), a 10 % area, y-ticks on steps of 5, 10, 20 or 25 (`cleanStep()`, `app.js:1588`), latest value labelled, null buckets are gaps. |
| Detected vs remediated | `flowColumns()` | Per-bucket columns, detected up and remediated down on one scale (`niceMax()`), legend with totals and the net, per-bucket tooltip. |
| Backlog composition | `donut()` | Part-to-whole of one total with five ordered parts; the legend carries every number with a bar and a percentage. |
| Distributions | `histogram()` | One solid hue, every bin labelled, no gridlines, columns capped at 24 px (`console.css:1159-1169`). |
| SLA compliance | `ring()` | One ratio against the 90 % target. |
| KPI sparklines | `kpiSpark()` | Smoothed line with a faint area; only series the API returns; hidden with fewer than 4 points (`app.js:1463-1465`). |

Every chart keeps a *Show data* table (keyboard and screen-reader access) and the shared tooltip. Lines draw in once (0.9 s); nothing animates under `prefers-reduced-motion`.

### 0.5 Motion

Entry: views rise 4 px and fade in over 220 ms. State changes: 160 ms ease. Modals fade and lift, toasts slide in, the skeleton shimmers. Reduced motion turns all of it off (`console.css:1843-1846`).

### 0.6 Settings frame (Configure 0.39.0; rail 0.39.1; renamed 0.49.0)

Everything under Settings (the scanner, data sources, feeds, AI, policies, automation, Administration and the Settings pages of optional modules) lives on its own page: a menu of its own on the left, the page on the right. The sidebar carries one pinned **Settings** link (`.nav-solo`), lit on the hub and on every page it holds. The frame is built from the `NAV` group (`configureFrame()`, `app.js:2629`), so the frame, the breadcrumbs, the hub cards and the routes cannot disagree. Since 0.42.0 the menu is one level of rows with icons under group headings (Data intake, Intelligence & AI, Policies & automation, Access, Platform, and any group a module adds); since 0.50.3 the groups are an accordion that follows the page. Administration is a `flat` item: each of its tabs is a menu row, so its own tab bar is hidden. Under 900 px the menu collapses behind a button. The menu is 216 px and, above 900 px, folds to a 52 px icon rail from a button at its top; the choice is remembered per browser (`veyrs.cfg.rail`), and when folded the page's own tab bar comes back so no sub-view is stranded. Details and line references: [Console UI reference](design/console-ui.md) section 7.7; guard: `tests/test_console_configure_frame.py`.

---

## 1. Three surfaces, five stylesheets

| Surface | Stylesheets, in load order | Palette actually in use |
|---|---|---|
| Console (single-page app, `frontend/console/`) | `/static/veyrs-tokens.css?v=2`, then `/console.css?v=60` (`index.html:19-20`); module stylesheets for modules switched on | Two console themes (Midnight, Porcelain) defined in `console.css`, plus the Atlas, Mono and Sentinel style layers; the token file contributes the fonts, the spacing scale, the brand white and navy, the dark AI and accepted-risk hues |
| Documentation portal (`site/build.py`) | `/static/veyrs.css?v=<asset version>` only (`site/build.py:552`); the token file is not linked (`test_docs_pages_do_not_load_the_tokens_stylesheet`) | Its own light and dark tokens; design system in `site/design-system/veyrs-docs/` (section 15) |
| Product site (`site/web/build_web.py`) | `assets/fonts.css` and `assets/web.css`, both `?v=<hash of the two>` (`site/web/build_web.py:276`, `site/web/build_web.py:367`, `site/web/build_web.py:1038-1039`), static files in `site/web/assets/` | Its own variables, brand hex values copied by hand; design system in `site/design-system/veyrs-web/MASTER.md` |

### What each file owns

| File | Owns |
|---|---|
| `veyrs-tokens.css` | Every `--veyrs-*` brand and semantic colour, the semantic aliases (`--surface`, `--text`, `--primary`, `--nav-bg`...), shadows, radii, spacing, font stacks, type scale, a dark theme, the `.sev-*` / `.badge-*` / `.chip` / `.ai-mark` utility classes and the global `:focus-visible` outline. For the console, most colour aliases are dead values: `console.css` redefines them per theme (section 2). |
| `console.css` | All console layout and components, the two theme blocks (43 and 45 custom properties) with their override blocks, 14 theme-independent properties (radii, `--ease`, `--dur`, `--sidebar-w`, `--topbar-h`, `--gutter`, hero colours, `--scrim`, `--ring`), and the style layers. Part 1 (lines 9-401) holds the component layouts that read only tokens; Part 2 (from line 404) holds the design system and wins where both define a selector. |
| `veyrs.css` | The documentation portal. Not described here. |
| `web.css` (product site) | The product site. Defines its own palette, font, radius and shadow variables, duplicating brand hex values (`site/web/assets/web.css:4-10`). |

### Does the console use the tokens file?

Yes. `index.html` links `/static/veyrs-tokens.css` before `console.css`, and every colour in `console.css` outside the theme blocks, `:root` and the login hero is a `var()` of a token (`test_colour_literals_live_only_in_the_token_blocks`). The console never reads a `--veyrs-*` brand primitive for structure: it reads the **semantic aliases** (`--surface`, `--text`, `--border`, `--primary`, `--nav-*`) for structure and the `--veyrs-<severity>` / `--veyrs-<status>` tokens for meaning.

Three consequences:

- The tokens file reaches the console through `/static/`: `scripts/publish-sites.sh` copies it and the logos into the console's `static/`, and the Docker image bakes its own copy (`docker/Dockerfile:130`). A console served without the tokens loses the font stacks, the spacing scale, `--veyrs-white`, `--veyrs-navy` and the dark `--veyrs-ai` and `--veyrs-accepted-risk`; the theme colours survive because `console.css` defines them.
- The canonical copy of the logos is `frontend/brand/logo/`; `site/static/` is a mirror (byte-identical for every PNG, the `.ico` and `veyrs-favicon.svg`, compared 2026-12-20). Change both, or the next site build silently reverts the change.
- The console overrides the brand's neutral palette in both themes. Its light theme (Porcelain) is cool grey with white panels and a light sidebar, not the navy-sidebar light UI described in [Brand](BRAND.md); its dark theme (Midnight) is graphite, not the brand's navy-black.

---

## 2. Tokens

`veyrs-tokens.css` defines **65 distinct custom properties**. Since 0.38.0 `console.css` defines its own complete palette for both themes (43 and 45 properties, plus 14 theme-independent ones), so most colour values in sections 2.2 to 2.5 below are what the **token file** says, not what the console shows. **The console's values are in [Console UI reference](design/console-ui.md) section 3; the former "Console light" columns of this section held the retired 0.36/0.37 warm-grey values and were removed (Obsolete).** Columns:

- **Tokens default**: the value in `:root` of `veyrs-tokens.css`. This is what a page without `data-theme` gets, and what `.badge-*` and `.sev-*` fall back to.
- **Dark**: the value under `[data-theme="dark"]` in the token file (and under `prefers-color-scheme: dark` when no `data-theme="light"` is set); "same" if not re-declared. In the console, `console.css` loads later and overrides every one of these except `--veyrs-ai` and `--veyrs-accepted-risk`.

### 2.1 Brand primitives

| Token | Tokens default | Dark | Purpose / where used |
|---|---|---|---|
| `--veyrs-blue` | `#0064D8` | same | VEYRS Blue. Feeds the token file's `--primary`; read by no console, portal or site rule |
| `--veyrs-blue-rgb` | `0, 100, 216` | same | Triplet for `rgba()`; read only by the Detection module's coverage cells (`frontend/console/modules/detection.css:41-43`) |
| `--veyrs-electric` | `#0080FF` | same | Electric Blue. Feeds the token file's `--primary-hover` and `--focus-ring`; read by no rule directly |
| `--veyrs-electric-rgb` | `0, 128, 255` | same | Triplet; read by no rule |
| `--veyrs-navy` | `#001030` | same | Deep Navy. Feeds the token file's `--nav-bg`; the console mixes it into the dark `.pill-kev` and counter (`console.css:1079`, `console.css:1623`) |
| `--veyrs-navy-security` | `#002060` | same | Security Navy; read by no rule |
| `--veyrs-steel` | `#7080A0` | same | Steel; read by no rule |
| `--veyrs-steel-light` | `#A0B0C8` | same | Light Steel; read by no rule |
| `--veyrs-white` | `#FFFFFF` | same | Feeds `--surface`, `--primary-contrast`; the console reads it for text on `.pill-kev`, chips and the counter |
| `--veyrs-bg` | `#F5F7FA` | same | Feeds `--background` |
| `--veyrs-border` | `#D9E0EA` | same | Feeds `--border` |
| `--veyrs-text` | `#0B1220` | same | Feeds `--text` |
| `--veyrs-text-secondary` | `#526070` | same | Feeds `--text-secondary` |
| `--veyrs-gradient` | `linear-gradient(135deg, #001030 0%, #0064D8 55%, #0080FF 100%)` | same | Official gradient; read by no rule (the console login hairline is a gold gradient, `console.css:1285`; the product site writes its own gradients) |

### 2.2 Severity, status and AI

Severity and status hues are lifted in dark mode "for contrast on dark surfaces while keeping the same hue identity". The console overrides every one of them except `--veyrs-ai` and `--veyrs-accepted-risk` (its values are in [Console UI reference](design/console-ui.md) section 3.1); the "Purpose" column describes the roles, which are unchanged.

| Token | Tokens default | Dark | Purpose |
|---|---|---|---|
| `--veyrs-critical` | `#B91C1C` | `#EF4444` | Critical severity; `.pill-kev` fill; `.stat.crit`; `.split-delta.up` |
| `--veyrs-high` | `#EA580C` | `#F97316` | High severity only (warning-like states moved to `--veyrs-warning` in 0.36.0) |
| `--veyrs-medium` | `#D97706` | `#F59E0B` | Medium severity |
| `--veyrs-low` | `#2563EB` | `#3B82F6` | Low severity |
| `--veyrs-informational` | `#64748B` | `#94A3B8` | Informational severity |
| `--veyrs-remediated` | `#15803D` | `#22C55E` | Remediated and every "good" state pill |
| `--veyrs-accepted-risk` | `#7C3AED` | `#A78BFA` | Accepted risk, exception |
| `--veyrs-success` | `#15803D` | `#22C55E` | Success toast border |
| `--veyrs-warning` | `#D97706` | `#F59E0B` | Warning pill, stat and banner tone (console value differs) |
| `--veyrs-danger` | `#B91C1C` | `#EF4444` | Errors: `.form-error`, `.btn-danger`, error toast, required-field asterisk, notification counter |
| `--veyrs-info` | `#2563EB` | `#3B82F6` | In-progress pills (`.st-running`, `.st-leased`) |
| `--veyrs-neutral` | `#64748B` | same (not lifted) | Fallback series colour for a non-severity key (`sevColour()`) |
| `--veyrs-ai` | `#7C3AED` | `#A78BFA` | AI only: `.btn-ai`, `.pill-ai`, AI answers in the assistant panel |

### 2.3 Semantic aliases (what components read)

| Token | Tokens default | Dark | Purpose |
|---|---|---|---|
| `--background` | `#F5F7FA` | `#070D18` | Page canvas |
| `--surface` | `#FFFFFF` | `#0D1626` | Cards, inputs, tables, modals, toasts |
| `--surface-2` | `#EDF1F7` | `#111F33` | Wells, inputs, hover rows, chart tracks |
| `--surface-raised` | `#FFFFFF` | `#111F33` | Overlays and raised controls (the console defines its own) |
| `--border` | `#D9E0EA` | `#24344D` | Card, control and table borders |
| `--border-strong` | `#C2CDDB` | `#2F4463` | Hover borders, overlays, `details.why` rule |
| `--text` | `#0B1220` | `#F1F5F9` | Body text |
| `--text-secondary` | `#526070` | `#94A3B8` | Labels, hints, secondary text |
| `--text-inverse` | `#FFFFFF` | `#070D18` | Not read by `console.css` |
| `--primary` | `#0064D8` | `#0064D8` | Primary buttons, selected options, focus halo (the console redefines it per theme) |
| `--primary-hover` | `#0080FF` | same | Primary button hover |
| `--primary-contrast` | `#FFFFFF` | same | Text on `--primary` (`.btn-primary`, `.opt.on`) |
| `--nav-bg` | `#001030` | `#070D18` | Sidebar background |
| `--nav-text` | `#C9D6E8` | `#94A3B8` | Sidebar text |
| `--nav-text-active` | `#FFFFFF` | `#F1F5F9` | Active sidebar entry |
| `--focus-ring` | `#0080FF` | same | `:focus-visible` outline colour (2 px, offset 2 px) |

### 2.4 Shadows

The brand forbids glow; shadows are subtle and theme-specific.

| Token | Tokens default | Dark |
|---|---|---|
| `--shadow-sm` | `0 1px 2px rgba(11, 18, 32, 0.06)` | `0 1px 2px rgba(0, 0, 0, 0.4)` |
| `--shadow-md` | `0 2px 8px rgba(11, 18, 32, 0.08)` | `0 2px 8px rgba(0, 0, 0, 0.45)` |
| `--shadow-lg` | `0 8px 24px rgba(11, 18, 32, 0.10)` | `0 8px 24px rgba(0, 0, 0, 0.5)` |

Uses in the console (which defines its own three shadows per theme): `--shadow-sm` on the active segment, the light active nav row and the grouped-findings cards, `--shadow-md` on toasts, the tooltip, the bulk bar, menus and the page-help panel, `--shadow-lg` on modals, the palette and the mobile drawer. Panels have no shadow.

### 2.5 Radii

| Token | Tokens default | Dark | Used for |
|---|---|---|---|
| `--radius-sm` | `3px` | `3px` | Segmented buttons, pills, kbd, palette rows (console: 4 px) |
| `--radius` | `5px` | `5px` | Controls, buttons, explainer, workflow steps, segmented control (console: 6 px) |
| `--radius-lg` | `8px` | `8px` | Cards, tables, modals, command palette, triage card, "not configured" panel |

The console redefines the scale as 4 / 6 / 8 px (`console.css:428-430`); the Atlas style raises it to 8 / 10 / 14 px through the same tokens (`console.css:2027`). Nothing else in `console.css` is rounder than 8 px except `999px` chips and `50%` dots (`test_radii_stay_on_the_brand_scale`).

### 2.6 Spacing, fonts and type scale

| Token | Value | Console use |
|---|---|---|
| `--space-1` .. `--space-6`, `--space-8` | `4px`, `8px`, `12px`, `16px`, `24px`, `32px`, `48px` | `--space-2` to `--space-5` in the utility classes `.mt-*`, `.mb-*`, `.gap-*`, `hr.rule` and the Settings hub (`console.css:386-394`, `console.css:1849`); `--space-1`, `--space-6` and `--space-8` are read by no rule; everything else is written as literal pixels |
| `--font-sans` | `"Inter", "Segoe UI", system-ui, -apple-system, "Helvetica Neue", Arial, sans-serif` | `body` |
| `--font-mono` | `"JetBrains Mono", "SFMono-Regular", Menlo, Consolas, monospace` | `.mono`, textareas, vectors, `kbd` |
| `--text-xs`, `--text-sm`, `--text-base` | `11px`, `12.5px`, `14px` | None (literal sizes; the console body is 13.5 px) |
| `--text-lg`, `--text-xl`, `--text-2xl`, `--text-3xl` | `16px`, `20px`, `26px`, `34px` | `.t-lg` and `.t-xl` only; the rest are literal sizes |

### 2.7 Variables outside the tokens file

The documentation portal (`site/static/veyrs.css`) and the product site (`site/web/assets/web.css`) do not read the tokens for their own chrome; each defines its own variables, described in its design system (`site/design-system/veyrs-docs/MASTER.md`, `site/design-system/veyrs-web/MASTER.md`). The product site's palette carries the brand values by hand: `--blue #0064D8`, `--electric #0080FF`, `--navy #001030`, `--navy-2 #002060`, `--steel #7080A0`, `--steel-l #A0B0C8`, `--bg-2 #F5F7FA`, `--line #D9E0EA`, `--text #0B1220`, `--text-2 #526070`, `--crit #B91C1C`, `--high #EA580C`, `--med #D97706`, `--low #2563EB`, `--ok #15803D`, plus its own steps (`--ink`, `--navy-3`, `--sky`, `--blue-dark`, `--on-dark`, …) (`site/web/assets/web.css:4-10`). The product site copies `veyrs-tokens.css` into its assets (`site/web/build_web.py:1029`) but never links it.

### 2.8 Rules for tokens

- **Use the semantic alias for structure, the semantic token for meaning.** `var(--surface)`, `var(--text-secondary)`, `var(--border)`; `var(--veyrs-critical)` only when the thing *is* critical.
- **Never use a brand primitive for severity, and never a severity token for decoration.** Blue is interaction; red, orange and amber are claims that something is wrong.
- **Mark colours are not text colours.** Severity marks read `--sev-*`, severity text reads `--veyrs-*` (section 00.2).
- **Tints are `color-mix()`, not new colours.** Pills use `color-mix(in srgb, <token> 13%, transparent)` or 14 % for the fill and 28–32 % for the border; banners use 6 %. A new tint follows that pattern so it follows the theme.
- **A fallback inside `var()` must be the current value or absent.** One console rule still does: `var(--text-tertiary, var(--text-secondary))` (`console.css:2372`) names a token defined nowhere, so the fallback always applies (grep, 2026-12-20).
- **A console-only variable is a token, not a literal.** If the console needs a value the tokens do not have, add it to `veyrs-tokens.css` in both `frontend/brand/` and `site/static/`.

---

## 3. Contrast, measured

The measured contrast of the console's two themes (text, links, buttons, every pill, focus ring, field borders) is in [Accessibility](design/accessibility.md) section 2, computed on 2026-12-20 from the 0.91.0 values with a WCAG 2.x relative-luminance function.

What remains here are the **brand token colours** (the token file's defaults, copied by the product site and used by the `.badge-*` and `.sev-*` utility classes); the ratios below were recomputed on 2026-12-20. WCAG 2.1 relative luminance; AA is 4.5:1 for normal text and 3:1 for large text (24 px, or 18.66 px bold).

### 3.1 Brand severity colours (token-file defaults and dark block)

| Colour | On `#FFFFFF` (light default) | White text on it (`.badge-*` fill) | On dark surface `#0D1626` |
|---|---|---|---|
| Critical `#B91C1C` / dark `#EF4444` | 6.47:1 pass | 6.47:1 pass | 4.81:1 pass |
| High `#EA580C` / `#F97316` | 3.56:1 **fail** | 3.56:1 **fail** | 6.46:1 pass |
| Medium `#D97706` / `#F59E0B` | 3.19:1 **fail** | 3.19:1 **fail** | 8.43:1 pass |
| Low `#2563EB` / `#3B82F6` | 5.17:1 pass | 5.17:1 pass | 4.92:1 pass |
| Informational `#64748B` / `#94A3B8` | 4.76:1 pass | 4.76:1 pass | 7.06:1 pass |
| Remediated `#15803D` / `#22C55E` | 5.02:1 pass | 5.02:1 pass | 7.95:1 pass |
| Accepted risk / AI `#7C3AED` / `#A78BFA` | 5.70:1 pass | 5.70:1 pass | 6.65:1 pass |

The console does not use these hues for its pills: it redefines every severity and status colour per theme and tints them (see [Accessibility](design/accessibility.md)). The VEYRS gradient's bright end `#0080FF` gives white text 3.80:1, which is why a surface holding the logo stays navy-dominant (`#0064D8` gives white 5.51:1; `#001030` 18.80:1).

### 3.2 Other brand pairs

| Pair | Ratio | AA normal text |
|---|---|---|
| Secondary text `#526070` on white (product `--text-2`) | 6.43:1 | Pass |
| Light Steel `#A0B0C8` on Deep Navy `#001030` | 8.54:1 | Pass |
| Steel `#7080A0` on Deep Navy `#001030` | 4.73:1 | Pass |
| Tokens default `--text #0B1220` on `--background #F5F7FA` | 17.45:1 | Pass |
| Tokens default `--text-secondary #526070` on `#FFFFFF` | 6.43:1 | Pass |
| Tokens dark `--text #F1F5F9` on `--surface #0D1626` | 16.53:1 | Pass |

The documentation portal's contrast figures belong to its own design system (`site/design-system/`).

---

## 4. Light and dark theme

- **Selection.** The theme is the `data-theme` attribute on `<html>`, always the resolved `light` or `dark`. `theme-boot.js` sets it in `<head>` (`theme-boot.js:14-25`) before the stylesheets, from the stored preference (`light | dark | system`, nothing stored = `system`); `boot()` then re-applies it through `setThemePref()` (`app.js:2884`, `app.js:3040-3061`). `index.html` keeps `data-theme="dark"` as the no-JavaScript fallback (pinned by `test_midnight_is_the_default_theme`). Both themes are scoped to the attribute; there is no unscoped base.
- **The OS preference is followed in System mode**, live while the console is open (`app.js:3081-3084`); other tabs follow through the `storage` event. The token file's `@media (prefers-color-scheme: dark)` block never shows in the console, which always carries an explicit value.
- **Controls.** The Appearance submenu of the account menu, the Appearance card on My account and the palette actions "Theme: Light / Dark / System" all call `setThemePref()`, which applies the theme first and then tries to store it.
- **Persistence.** On the account (`ui_appearance`, with the console style in `ui_style`, through `PATCH /auth/me/preferences`), so the choice follows the person to any browser; `localStorage` `veyrs.theme` and `veyrs.style` cache it for the first paint.
- **What differs between themes.** The themes are designed separately, not inverted (`console.css:492-495`): *Midnight* (dark) has a graphite canvas and midnight sidebar; *Porcelain* (light) has white panels on a cool grey canvas, a light sidebar with ink type, darker severity and status hues so tinted text holds contrast, and a deeper gold. Radii, spacing, layout and component shapes are identical; the theme-specific rules are the 1 px ring on the active nav row and active Settings row in light (`console.css:672`, `console.css:857`) and, in dark, the lightened critical pill text and the navy-mixed `.pill-kev` and counter (`console.css:1356`, `console.css:1079`, `console.css:1623`). The Atlas, Mono and Sentinel styles each bring their own light and dark palette (`console.css:2001-2282`).
- **The documentation portal and the product site** have their own palettes; the portal's design system lives in `site/design-system/`.

---

## 5. Typography, spacing, radii, shadows, layout

The full reference (sizes in use with counts, weights, spacing utilities, breakpoints, stacking order) is [Console UI reference](design/console-ui.md) sections 4, 6 and 8. The rules:

### Type

- **Family.** `--font-sans`, Inter first. The console **serves Inter (400/500/600/700) and JetBrains Mono (400/500) from its own origin**: Latin-subset woff2 files in `frontend/console/fonts/` (six files, licences beside them), declared with `@font-face` at the top of Part 2 of `console.css` and two of them preloaded from `index.html`. That keeps the CSP at `font-src 'self'`.
- **Base.** `body` 13.5 px, line-height 1.5, antialiased; controls and table cells 13 px; captions and hints 11-12 px; page title 22 px; stat value 26 px.
- **Weights.** 400, 500, 600 (headings, labels, active nav; the most used), 700, 800 (CVSS score only).
- **Captions** are uppercase with 0.04-0.12 em tracking: table headers (.06 em), section captions (.07-.09 em), chain steps (.12 em).
- **Numbers** in numeric cells, ops values, deltas, scores and chart axes use `font-variant-numeric: tabular-nums`; the large stat value is `proportional-nums` (`console.css:989`).
- Sizes are literal pixels; only `.t-lg` and `.t-xl` use the token scale.

### Spacing, radii, shadows

- Spacing is on a 4 px base; the utility classes `.mt-*`, `.mb-*`, `.gap-*` read `--space-*`, everything else is literal pixels (grid gap 14 px, card padding 16 px, page gutter 28 px or 16 px under 900 px, table cell 9 px 12 px, modal body 18 px).
- Radii: `--radius-sm` 4 px, `--radius` 6 px, `--radius-lg` 8 px, plus `999px` (chips), `50%` (dots), `2-3 px` (small bars and tags).
- Shadows are the theme's three tokens. Panels have none: depth comes from the surface step.

### Layout

| Element | Value |
|---|---|
| Shell | Grid, sidebar 236 px + content; icon rail 60 px from 768 px (default between 768 and 1199 px); modal drawer `min(280px, 86vw)` under 768 px |
| Top bar | Sticky, 48 px, `z-index` 30; search field `clamp(200px, 28vw, 360px)` |
| Page | Full window width with the gutter as padding, 28 px (16 px under 900 px) |
| Breakpoints | 1200 px (dashboard spans; sticky table headers from 1200 px), 1100 px (KPI 3 + 2, cell bars), 1000 px (login single column, CVSS calculator stacks), 900 px (breadcrumbs off, gutter, Settings menu collapses), 768 px (drawer below, rail from), 640 px (KPI strip two columns, key/value editors stack, full-screen dialogs) |
| Grids | `.grid.cols-2` min 320 px, `.cols-3` min 240 px, `.cols-4` min 190 px, `.cols-5` min 168 px, `.grid2` min 260 px, `.form-grid` min 190 px |
| Stacking | Bulk bar 20, top bar 30, sidebar 40, drawer 50, modal and page-help panel 60, account menu 70, command palette 90, toasts 110, tooltip 120 |

---

## 6. Components

Reuse before writing CSS. `tests/test_console_layout_classes.py` fails if `app.js` uses a class that `console.css` does not define. The catalogue with measurements and line references is [Console UI reference](design/console-ui.md) section 7; this table says which class to reach for.

| Need | Use | Notes |
|---|---|---|
| Action button | `.btn`, `.btn-primary`, `.btn-danger`, `.btn-ai`, `.btn-sm`, `.btn-block` | 32 px high (28 px small), weight 500. `.btn-danger` and `.btn-ai` are outline-coloured, not filled |
| Quiet button | `.btn-ghost`, `.icon-btn` | Sidebar rail and drawer buttons, modal close, top bar |
| Text field, select | bare `input` / `select` / `textarea` | Full width, `--surface-2` fill, `--border-input` boundary (3:1); focus sets the border to `--primary` and adds the `--ring` halo. Textareas are monospace, min 96 px high |
| Long form | `.formsec` (ruled section, uppercase `h3`, `.lede`), `.field` with `.lbl`, `.hint`, `.req`; `details.why` for reasoning on demand | Inside `.grid2` / `.form-grid` a `.field` drops its own bottom margin |
| Toggles | `.switches` (one decision per row), `.checkgrid` + `.checkgroup` + `.pickbar` (field pickers), `label.inline`, `label.check` | |
| Key/value rows | `.kv-head`, `.kv-row`, `.vm-row` | |
| Filters | `.filters`, `.filter-inline`, `.view-chips` with `.chip` / `.chip-on` | `.pager` under a list |
| Table | `table()` helper in `app.js` | See below |
| Panel | `.card` | Hairline panel, `--radius-lg`, 16 px padding; an `h2` first child becomes a 42 px header strip |
| Number tile | `.kpis` strip or any grid of `.card.stat`, with `.label`, `.value`, `.hint`; `.crit` / `.warn` / `.ok` | Rendered as one strip. Tone only when the value is above zero: `tone()` keeps a zero neutral |
| Page header | `.page-head` (`h1` 22 px + lede), `.page-actions` | Full-width band; the page-help ⓘ is added after the `h1` automatically |
| Tabs | `.tabs` (buttons) | Active tab has a gold underline; `enhanceTabs()` adds the tab pattern. A `.tabs.tabs-inline` link-bar style is still defined (`console.css:310-316`) but no view, core or module, emits it |
| Segmented control | `.seg`, `.seg-sm` | |
| Status, severity | `.pill` + one class from section 7 | Built by `sevPill()`, `statePill()`, `jobStatePill()`, `riskBandPill()` |
| Explanation | `explainer(key, {...})` → `.explainer` | Collapsible; dismissal remembered in `veyrs.explain.dismissed.v1` |
| Scope notice | `.scope-banner` (`role="status"`) | Brand-accent tint, deliberately not a danger colour |
| Definition list | `dl.kv` (190 px label column) | |
| Code, identifiers | `.mono`, `kbd`, `.pre-wrap` | |
| AI content | `.ai-msg.veyrs`, `.pill-ai`, `.btn-ai` | AI purple only |
| Settings page | `configureFrame()`, `.cfg`, `.cfg-nav`, `.cfg-body`, `.cfg-cards` | Section 0.6 |

### Tables

- **One format for every table (0.50.5, owner request: "every table like Findings").** Built by `table(cols, rows, opts)` or written by hand in a module, a table sits in **`.table-wrap`** (border, `--radius-lg`, `--surface`). `fitTables()` runs after every change to `#view` (a `MutationObserver`), so module tables that arrive later are covered without a call in each module. It gives every table what the Findings list has: a **sticky header** under the top bar while the table fits its column (desktop, at least 1200 px; the wrap is `overflow: visible` so `sticky` works); a table wider than its column gets `.wide`, scrolls sideways (header static, first column sticky on phones) and becomes a named, focusable region (`role="region"`, `tabindex="0"`, `aria-label` from its caption or the nearest heading); and **sortable columns** (see 00.5). `.tablewrap` (no hyphen) is the **product site's** wrapper, not the console's.
- **A table in a panel is the panel's body** (0.50.5): a `.table-wrap` that is a direct child of `.card` runs to the card's edges (`margin: 0 -16px`, no side borders, the card's bottom radius when it is last, no top border under the card's header strip), not a second box inside the first. The style layers' `.table-wrap` rules are outranked there (`:root .card > div.table-wrap`).
- One density: 13 px cells, 9 px 12 px padding, middle-aligned. Headers are 36 px high, 11 px uppercase, `--text-muted`, on `--surface`.
- Opting out: `data-no-sort` on the table or an ancestor keeps the browser sort off; tables with merged cells (`colspan`/`rowspan`), uneven rows or chart *Show data* tables are left unsorted automatically.
- `num: true` on a column right-aligns it with tabular figures.
- `opts.onRow` makes rows `.clickable` (pointer, `tabindex="0"`, a 2 px inset `--primary` bar on hover and focus); the row opens its detail on click, Enter or Space (`app.js:635`, `app.js:2461-2468`). `opts.selectable` adds a checkbox column (`data-pick`, `data-pick-all`, each box named after its row) and `wireSelection()` drives the sticky `.bulk-bar`.
- Empty: `opts.emptyTitle` / `opts.emptyHint` render `.empty` inside the wrapper ("Nothing here yet" by default; list views say "No records match these filters" when a filter is applied).

### Modals and drawers

- `modal({ title, body, actions, wide, dismiss })` returns a promise with the form values. Width 620 px, 940 px with `wide`. Backdrop `--scrim` with a 3 px blur; a click on it cancels. The first field is focused.
- **Escape closes the topmost dialog only, Tab cycles inside it, focus returns to the opener, and the shell is `inert` while any dialog is open** (`app.js:394-421`). The command palette (`.pal`) closes on Escape too.
- **There are no content drawers.** The only off-canvas element is the sidebar below 768 px.

### Toasts

`toast(msg, kind)`, with `ok()` and `err()` shorthands. Stack bottom-right, max 400 px, 3 px left edge: `--primary` (plain), `--veyrs-success` (`ok`), `--veyrs-danger` (`err`). Errors go to a `role="alert"` region, carry a Dismiss button and stay until dismissed (at most three kept); plain and success toasts go to a polite `role="status"` region and leave after 4 s, paused while hovered or focused (`index.html:177-180`, `app.js:339-368`).

### Sidebar and navigation

- Defined by the `NAV` array in `app.js` (`app.js:1955`): groups (Overview, Work, Estate, Intelligence, Reporting, Settings — the last pinned to the foot with `pin: 'bottom'` and shown as one link), items with an icon key (`ico`) into the drawn `ICONS` set, an optional permission, and optional `children` (filtered sub-entries). Optional modules add items and groups through `registerModule()`. A `sec: '<label>'` groups the Settings menu and hub (Data intake, Intelligence & AI, Policies & automation, Access, Platform; `CONFIGURE_SECTION`, `app.js:2593-2599`) and opens a labelled block inside a long sidebar sub-menu.
- Icons: one drawn set in `app.js` (`ICONS`, 24-unit grid, 1.75 stroke, `currentColor`, `app.js:2180-2230`), rendered by `icon(name)`; the shell's inline icons in `index.html` use the same grid and stroke. No font glyph or emoji is used as an icon.
- A group may hold a single entry only when that entry has a sub-menu (Estate → Inventory).
- Groups and items with children collapse as an accordion that follows the page (0.50.4): only the group and item holding the current link are open, and the group header is lit; opening another one folds the rest until the next navigation. Open state is not persisted.
- Icon rail (`#rail-btn`): 60 px column, labels hidden; at 1200 px and wider the user's choice, persisted in `veyrs.nav.rail`; between 768 and 1199 px the default, with the button opening the full sidebar over the page; under 768 px the sidebar is a drawer instead.
- Active entry: `--nav-active` fill, bolder weight and a 2 px gold marker on the left edge; sub-entries take the marker and weight only. Hover: `--nav-hover`.
- Breadcrumbs (`#crumbs`) are derived from `NAV`, so the sidebar and the trail cannot name a page differently.
- Administration page: inside Settings, its section switch is replaced by the Settings menu rows; the `sec:` labels and the page's sections must agree, and `test_sidebar_section_labels_match_the_page` holds them together.

### Empty, loading and error states

| State | Rendering |
|---|---|
| Loading | `.loading` skeleton; the text "Loading…" stays in the DOM and `#view` carries `aria-busy` |
| Table with no rows | `.empty` inside `.table-wrap` |
| Module never set up | `notConfigured()` → `.not-configured` (dashed border, numbered steps) — distinct from "your filter matched nothing" |
| Chart with no data | A `p.muted.small` sentence saying why ("Every bucket is empty — nothing to plot.") |
| Unknown route | Page head "Page not found" with a "Search for it" button |
| 403 | Page head "Access denied", naming the missing permission when the server gives it |
| Any other failure | Page head "Could not load this page" with a Retry button (`data-act="retry"`) |
| Same-route refresh | The page stays on screen, dimmed and `aria-busy`, instead of the skeleton |

### CVSS calculator (`#/cvss`)

- Tabs for v2.0, v3.0, v3.1, v4.0; default v3.1. Metric definitions come from `/cvss/metrics/<version>`; scores from `/cvss/score`. The page computes nothing itself.
- `.cvss-layout`: metrics card + 330 px side column (stacks under 1000 px). Each `.metric` is a 210 px name column (`.abbr` in mono) and a row of `.opt` toggle buttons; the selected one is `.opt.on` (filled `--primary`). Optional metrics get a "Not defined" option unless the spec has its own.
- The side column (`.cvss-layout > .stack`) is sticky at `--topbar-h + 16px` above 1000 px (`console.css:136`). The score card shows `.score-big` 52 px weight 800 in the severity text colour (`sevInk()`), a severity pill, the vector in `.score-vector` (mono, breaks anywhere), and a 2×2 `.score-sub` grid (Base, Temporal / Threat, Environmental, Version), scores to one decimal. Each metric is a radio group (`role="radiogroup"`).
- "Analyse a bulletin…" fills metrics and marks each with a provenance chip: `.prov-bulletin` (green), `.prov-model` (blue); a metric the analyst changes loses its chip.

---

## 7. Severity and status pills

`.pill`: inline-flex, 20 px high, 7 px side padding, `--radius-sm`, 11 px weight 600, no wrap, 1 px border. A colour class adds a 13-14 % tint, the colour as text and a 28-32 % border. Severity pills lead with a 6 px dot in the `--sev-*` mark colour and capitalise the API's lower-case word; state pills carry their own casing (`console.css:1042-1079`, dots at `console.css:1413-1417`).

| Class | Colour token | Meaning |
|---|---|---|
| `.sev-critical`, `.sev-high`, `.sev-medium`, `.sev-low`, `.sev-informational` | matching `--veyrs-*` | Severity and the risk-register bands (asset criticality has its own neutral pill since 0.39.1, `.pill.crit`) |
| `.sev-none` | `--surface-2` / `--text-secondary` | Missing or unrecognised severity (label "none") |
| `.st-remediated`, `.st-verified`, `.st-closed`, `.st-resolved`, `.st-succeeded`, `.st-ok` | `--veyrs-remediated` | Done, good, enabled |
| `.st-accepted_risk`, `.st-exception` | `--veyrs-accepted-risk` | Accepted risk |
| `.st-failed`, `.st-expired` | `--veyrs-critical` | Job failed, or nothing is known about whether it ran |
| `.st-running`, `.st-leased` | `--veyrs-info` | In progress |
| `.st-warn` | `--veyrs-warning` | Attention |
| `.st-neutral`, `.st-queued`, `.st-cancelled` | `--surface-2` / `--text-secondary`, `--border` border (one rule with `.sev-none`, `console.css:1057`) | Any other state; queued and cancelled jobs |
| `.pill-kev` | white on `--veyrs-critical` (filled; dark mixes it toward navy) | CISA Known Exploited |
| `.pill-ai` | `--veyrs-ai` | AI-originated |
| `.pill-net` | outline: `--text` on `--border-strong` | Internet-exposed asset |

- **Severity order** is `SEV_ORDER`: critical, high, medium, low, informational (`app.js:1417`). Every severity chart and comparison follows it.
- **Severity classes only for severities.** A state that is not a severity never takes a `.sev-*` class; the only non-finding use is the risk-register bands, which are a risk severity on the same five-step scale. Asset criticality is a business rating, not a severity: since 0.39.1 `critPill()` (`app.js:303-309`) draws it as a neutral pill with a four-step level mark (`.pill.crit`, `console.css:1065-1072`), pinned by `tests/test_console_readability_0391.py::test_criticality_never_uses_severity_classes`.
- **Labels.** `sevPill()` prints the API value and CSS capitalises it; `statePill()` and `jobStatePill()` title-case the value (`accepted_risk` → "Accepted Risk").
- **Risk bands** for the continuous 0–100 VEYRS risk score (`riskBand()`, `app.js:1880-1890`, mirroring `LEVEL_BANDS` in the backend): ≥ 90 critical, ≥ 70 high, ≥ 40 medium, ≥ 10 low, else informational.
- **Never invent a status colour.** A new state maps to a class above, or gets a class added here and in `console.css` in the same commit. `jobStatePill()` emits `st-<state>` for its seven job states (`app.js:4010-4014`); `queued` and `cancelled` use the neutral rule (`tests/test_console_keyboard_a11y.py::test_job_state_pills_are_styled`).
- Contrast of every pill in both themes: [Accessibility](design/accessibility.md) section 2.2.

---

## 8. Charts

There is **no chart library**: every chart is hand-built HTML or inline SVG in `app.js`, styled by `console.css`. The current chart set (trend, detected vs remediated, donut, histogram, ring, sparklines) is listed in section 0.4; bars, ranked bars, split bars and the risk heat map are the remaining helpers (`bars()` at `app.js:1402`, `splitBars()` at `app.js:1741`, `rankedBars()` at `app.js:1857`, `riskMatrixModal()` at `app.js:9102`). Classes and lines are in [Console UI reference](design/console-ui.md) section 7.4. The former per-helper colour table of this section described the 0.36 charts (`--primary` bars, `--veyrs-high` for detected) and was removed (Obsolete).

- **Colour is never the only encoding:** every mark carries a label and a value, and a hover tip; every chart keeps a "Show data" table.
- **One series, one meaning:** `--chart-risk` is the risk score, `--chart-in` risk arriving, `--chart-out` risk leaving, all slots of the `--series-*` order; severity colours appear only where the categories *are* severities.
- `sevColour()` maps a severity to its `--sev-*` mark token and falls back to `--veyrs-neutral`, never to the brand blue (`app.js:1899-1902`).
- Bar widths and fills are set in `style` attributes (`width:…%;background:var(…)`), permitted by `style-src 'unsafe-inline'`.
- Two SVG presentation attributes hold `var()` (the ring and donut tracks, `stroke="var(…)"`, `app.js:1517`, `app.js:1694`); a `style` declaration or a class is the safer form for new drawings.
- Empty data is a sentence explaining why, not an empty chart.

---

## 9. Formats

The formatting helpers live near the top of `app.js` (`fmtNum`, `fmtPct`, `fmtScore`, `fmtDate`, `fmtDay`, `fmtShortDate`, `titleCase` at `app.js:270-292`) plus `scanDuration` and `scanBytes` in the scanner section (`app.js:3993-4005`). Examples are for an `en-US` browser in its local time zone.

| Value | How it is written | Example | Source |
|---|---|---|---|
| Absent value | Em dash | `—` | Every `fmt*` helper except `fmtShortDate()` returns `—` for `null` / `undefined` (section 9.1) |
| Count | Browser-locale grouping, no decimals | `12,408` | `fmtNum()` → `toLocaleString()` |
| Ratio as percent | × 100, one decimal by default, `.` decimal point always | `37.5%` | `fmtPct(n, d = 1)` |
| CVSS score | One decimal | `9.8` | `fmtScore()`; same in the calculator for base, temporal and environmental |
| CVSS vector | Monospace, as returned | `CVSS:3.1/AV:N/AC:L/…` | `.mono`, `.score-vector` |
| VEYRS risk score (0–100) | One decimal, never with a `/100` suffix | `87.4` | `fmtScore()`; hinted "Composite 0–100, not CVSS" on the executive dashboard |
| EPSS probability | `fmtPct()`: one decimal in lists, cards and dashboards; two decimals in EPSS history and the grouped-findings detail panel | `12.3%`, `0.04%` | Mixed (section 9.1) |
| EPSS percentile | Integer 0–100 | `percentile 94`, `p94`, `94` | Mixed (section 9.1) |
| Severity | API value, capitalised by the pill rule at `console.css:1049`, which turns the lower-case API word into a title | `Critical` | `sevPill()` |
| State | Title case (`titleCase()`); `.pill` does not change case (only `.pill-kev` is uppercase) | `Accepted Risk` | `statePill()` |
| Asset criticality (0.39.1) | Title case in a neutral pill with a four-step level mark | `High` | `critPill()` |
| CVE / CWE id | Monospace link to `#/intel/cve/<id>` or `#/intel/cwe/<id>` | `CVE-2024-3400` | Most lists and detail pages |
| Date and time | Locale date and time, no time-zone label; spaces are no-break spaces since 0.39.1, so the value never wraps in a narrow column | `Nov 01, 2026, 02:05 PM` | `fmtDate()` |
| Date only | Locale date, no-break spaces (0.39.1) | `Nov 01, 2026` | `fmtDay()` |
| Chart axis date | Month and day | `Nov 1` | `fmtShortDate()` |
| Feed age | Hours, `h ago` | `3 h ago`, `2.5 h ago` | Threat Intel feed pills and stat |
| Mean time to remediate | Hours, one decimal, no space | `12.3h` | Executive dashboard |
| Scan duration | Seconds, or minutes and zero-padded seconds | `42s`, `1m 05s` | `scanDuration()` |
| Refresh interval | Named, or minutes | `Weekly`, `Every 90 min` | Intel schedule |
| File size | 1024-based, one decimal, `B` / `kB` / `MB` | `512 B`, `3.4 kB`, `12.0 MB` | `scanBytes()`; software update shows `MB` inline |
| Sample size | `n=` prefix | `n=14` | MTTR, sparkline tooltip |
| Truncated UUID | First 8 characters | `3f2a9c1d` | Team, agent, finding fallbacks |
| Long text in a cell | Hard cut with `.slice(0, N)`, no ellipsis | — | 60–180 characters depending on the column |
| Never happened | Muted word | `never` | Feed last success, asset source last sync |

Time zone: every `fmt*` date is rendered in the **browser's** time zone with no label. Times sent by the API are ISO 8601.

### 9.1 Format defects

1. **EPSS below 0.05 % reads as `0.0%`.** Lists, cards and dashboards use `fmtPct()` with one decimal; most EPSS scores are below 1 %, so many distinct probabilities print identically as `0.0%`. EPSS history and the grouped-findings detail panel use two decimals for the same value.
2. **EPSS percentile is written three ways:** `percentile 94` (finding, vulnerability and CVE cards), `p94` (vulnerability list), bare `94` (EPSS history table).
3. **Mixed locales in one number set.** `fmtNum()` groups with the browser locale, but `fmtPct()`, `fmtScore()` and the duration helpers use `toFixed()`, which always writes `.`. In a German browser a count reads `1.234` and a score `9.8`.
4. **Raw timestamps bypass `fmtDate()`:** Administration › Asset sources "Last sync" and the asset-source "Promoted" column (`String(...).slice(0, 16)`, i.e. UTC text beside browser-local times elsewhere; `app.js:13179`, `app.js:12886`), the scanner-connector scan picker (finish time printed raw, `app.js:8065`), Risk Register "Review" column (the review date printed raw, `app.js:9259-9260`).
5. **Risk score printed unformatted** in the external Issues list (`app.js:5281`: `'risk ' + r.risk_score`); every other view formats the score to one decimal.
6. **The overdue review date is not highlighted.** The Risk Register wraps it in `class="err"` (`app.js:9260`), which has no rule of its own (the only `err` rule is the toast variant `.toast.err`, `console.css:1265`), so overdue and on-time dates look the same. The layout test does not catch it because the class name is interpolated.
7. **Durations have four spellings:** `12.3h`, `3 h ago`, `1m 05s` (scan durations) and `1 min 5 s` (job durations, `app.js:4770-4773`).
8. **Risk level case differs by place:** the raw API label (lowercase `critical`) under the score in finding and vulnerability lists, `Critical` in pills (CSS `capitalize`).
9. **CVE ids are sometimes plain text:** the Issues list and the upgrade-path plan print them without `.mono` or a link.
10. **Truncation is inconsistent:** text cells are cut at 60, 80, 90, 100, 110, 120, 160 or 200 characters (`.slice(0, N)`, counted 2026-12-20), with no ellipsis and no `title` carrying the full text. CSS ellipsis is used in the sidebar, menus, the check grid, ranked-bar labels and the grouped findings list.
11. **`fmtShortDate(null)` prints the epoch** (`Jan 1`, or `Dec 31` west of UTC) instead of `—`; it lacks the null guard the other two date helpers have.
12. Job states `queued` and `cancelled` were unstyled before 0.41.0; they now share the neutral pill rule (`console.css:1057`).

---

## 10. Brand assets in the UI

### What the files are

The real logo is the PNG set: one bitmap whose ink measures **1129 × 814 px** (alpha above 25 %, measured in `veyrs-logo.png` on 2026-12-20). There is no vector master and no larger raster. Measured in `frontend/brand/logo/`:

| File | Canvas | What it contains |
|---|---|---|
| `veyrs-logo.png` | 1240 × 925 | Stacked lockup: folded-ribbon V, navy VEYRS wordmark, descender, rule with a small shield glyph. Light backgrounds |
| `veyrs-logo-on-dark-gradient.png` | 1129 × 816 | Same lockup cropped to ink, gradient V and white wordmark |
| `veyrs-logo-on-dark.png`, `veyrs-logo-white.png` | 1240 × 925 | All-white lockup; the two files are byte-identical |
| `veyrs-logo-on-dark-tight.png` | 1129 × 815 | The white lockup cropped to ink |
| `veyrs-logo-black.png` | 1240 × 925 | All-black lockup; ships in both folders and is published to the console's `/static/`, referenced by no page, report or site |
| `veyrs.png` | 1254 × 1254 | Square master, navy wordmark |
| `veyrs-mark.png` | 852 × 852 | The V alone, padded; 11,157 distinct colours over 128,681 visible pixels |
| `veyrs-mark-gradient.png` | 706 × 450 | The V alone, cropped to ink |
| `veyrs-wordmark.png` | 1262 × 283 | Wordmark alone |
| `veyrs-favicon.png`, `veyrs-favicon.ico` | 256 × 256 | The V, full colour |

**Not for UI:**

- **Every `.svg`** (`veyrs-favicon.svg` and `veyrs-wordmark.svg`; the `veyrs-logo*.svg` and `veyrs-mark*.svg` names that older revisions listed are not in `frontend/brand/logo/`). They are early placeholders: a geometric shield path with a straight-cut white V, flat fills (`#0064D8`, `#002060`, `#7080A0`, the official gradient) and live-text wordmarks. They do not draw the real mark.
- **`veyrs-mark-white.png`, `veyrs-mark-black.png`, `veyrs-mark-on-dark.png`** (852 × 852, about 29 KB each). Inspected on 2026-12-20: each holds exactly one colour (white, `#0A0E16` and white respectively) over the same 128,681 visible pixels as `veyrs-mark.png`, i.e. a flat silhouette of the real V, without the fold and the two-tone shading that make the mark. `mark-white` and `mark-on-dark` are byte-identical. `frontend/brand/logo/README.md` calls them rasterisations of the placeholder SVGs; the pixels show silhouettes of the real outline instead. The rule is unchanged: they are not approved variants. The console sidebar shipped `veyrs-mark-white.png` once, for a day (README).

### Where each file is used

| Place | File | Size |
|---|---|---|
| Console sidebar (`.brand-mark`) | `/static/veyrs-mark-gradient.png`, `alt=""` beside the "VEYRS" text (`index.html:94`) | `width: 30px; height: auto` (`console.css:629`), also in rail mode |
| Console login hero (`.login-logo`) | `/static/veyrs-logo-on-dark-gradient.png` (`index.html:27`) | 248 px wide, max 70 % of the hero (`console.css:1286`), on the always-dark hero gradient (`--hero-deep` `#05070B` to `--hero-mid` `#0B1426` with a blue glow and a faint grid) and a gold hairline |
| Console favicon | `/static/veyrs-favicon.png` (`index.html:12`) | 256 × 256 PNG |
| Product site nav, footer, social card, favicon | `assets/veyrs-mark-gradient.png` (nav, 30 px), `assets/veyrs-logo-on-dark-gradient.png` (footer, 168 px; `og:image`), `assets/veyrs-favicon.ico` and `.png` | `site/web/build_web.py:292`, `site/web/build_web.py:363-374` |
| Documentation portal | `veyrs-mark-gradient.png` (28 px), `veyrs-logo-on-dark-gradient.png` (footer, 140 px), `veyrs-favicon.png` | `site/build.py:553`, `site/build.py:572`, `site/build.py:607`; the portal's own rules are in `site/design-system/veyrs-docs/` |
| PDF reports | No logo | Navy title and table header, VEYRS-blue tagline (`backend/veyrs/services/reporting.py:518-573`) |

Rules:

- The resolution ceiling is about 560 CSS px of width on a 2× display; larger looks soft.
- A surface that carries the logo stays navy-dominant. The official gradient's bright end `#0080FF` gives white 3.80:1 (computed 2026-11-17), so it is a hairline or accent there, never the backdrop. The console login hero is graphite-navy, not the brand gradient.
- A new asset goes into `frontend/brand/logo/` **and** `site/static/`.

---

## 11. Markup rules: CSP, actions, views, cache-busting

### What the Content-Security-Policy does to markup

The console is served with `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'` (`docker/console.conf:48`, `infrastructure/nginx-veyrs-console.conf:36` and `install.sh:1584` carry the same string; `tests/test_console_keyboard_a11y.py` pins its script, connect and frame directives).

- **No inline script and no `on*=` attributes**, including in HTML strings built by `app.js`. They would not fail loudly; the browser would simply not run them.
- `style="…"` attributes are allowed and used (80 on 80 lines of `app.js`, counted 2026-12-20, mostly chart geometry and a few banner overrides), but a class is preferred.
- No web font, script or stylesheet from another origin.
- Images: same origin or `data:` only (the TOTP QR code is inline SVG markup from the API, `app.js:11209`).
- Every interpolated value goes through `esc()`.

### Adding an action

1. For a button that opens a dialog from a list header, write `data-act="<name>"` on it and add `<name>` to the `ACTIONS` map in `app.js` (`app.js:14549`). One document-level listener dispatches every `[data-act]` click.
2. For a behaviour shared across re-renders, add a `data-*` hook and one delegated `document` listener, as `data-explain-toggle`, `data-read`, `data-risk-matrix` and `data-pick` do. The router replaces `#view` on every navigation, so per-element listeners on view content die with it.
3. For controls inside a view, assigning `el.onclick = …` after setting `innerHTML` is acceptable (a property, not an attribute).
4. Elements in `index.html` are wired with `on(selector, event, fn)`, which no-ops when the element is missing; `boot();` stays the last statement of `app.js`.

### Adding a view

1. Register it: `route('<name>', async (view, parts, params) => { … })`. URLs are hash routes, `#/<name>/<part>?<query>`; an unknown name renders "Not found".
2. Add it to `NAV` with `path`, `label`, `ico` and, if gated, `perm` (a module page goes through `registerModule()` instead). Filtered sub-entries go in `children` with a `q` object. Optional flags: `hidden`, `scan`, `reg`, `mode` (`navShown`, `app.js:2292-2295`). Add its "About this section" text to `PAGE_HELP` (`tests/test_page_help_0910.py` fails without it).
3. Build it from the components in section 6 and the formatters in section 9. Every class it uses must exist in `console.css`.
4. A route that moves keeps its old hash working through `MOVED`.

### Cache-busting

- `index.html` loads `/theme-boot.js?v=3`, `/static/veyrs-tokens.css?v=2`, `/console.css?v=60` and `/app.js?v=126` (0.91.0). **Bump the number of every file you change**, in the same commit. `tests/test_phase30_scanner_page.py` and `tests/test_console_keyboard_a11y.py::test_cache_busters_follow_the_assets` check that the parameters exist and stay above a floor, not that they moved.
- The token file's `?v=` was added after a token change sat behind a one-hour `/static/` cache; it is bumped by hand like the others.
- The product site appends a content hash to `web.css` automatically; the documentation portal handles its own asset versioning.

---

## 12. Known deviations and debt

The tables headed by a release record what that release changed, in the words of the time; where a later release changed the same thing, the sections above describe the current code. *Closed* items are fixed in the code (re-checked 2026-12-20); *Obsolete* items describe a mechanism that no longer exists; the *Open* table lists deviations present in 0.91.0.

### Closed in 0.36.0 (console)

| Former item | What changed | Status |
|---|---|---|
| Light theme was not the brand's light UI | Superseded: since 0.38.0 each theme is a separate palette (section 0); the "navy sidebar in light" rule no longer applies | Obsolete |
| Over-rounded surfaces (12–14 px) | Radii on 4/6/8 px in both themes (`test_radii_stay_on_the_brand_scale`) | Closed |
| Brand blue as a severity fallback | `sevColour()` falls back to `--veyrs-neutral` | Closed |
| Severity colours for non-severity meaning | Running jobs use `--veyrs-info`; `st-warn` uses `--veyrs-warning`; internet exposure is an ink outline; partner exposure, stale feeds, escalation levels and similar use `st-warn`; isolated assets, compensating controls and enabled feeds use `st-ok`. Only real severities and the risk-register bands use `sev-*` | Closed |
| Hard-coded colours in `console.css` | Every literal now lives in the two theme blocks, `:root` and the login hero. The `--chrome-*` tokens named in the 0.36 ledger no longer exist; `--scrim` and `--hero-*` do | Closed (tokens renamed) |
| `var(--line)` separator did not render | `<hr class="rule">` | Closed |
| Input focus shadow invalid | `--ring` (a real box-shadow) | Closed |
| Contrast failures | The 0.36 fixes were replaced by the 0.38.0 palettes; 0.41.0 and 0.46.0 brought every text token and pill to 4.5:1 and field borders to 3:1 ([Accessibility](design/accessibility.md) section 2) | Obsolete |
| `.badge` / `.chip` collisions with the tokens file | The console rules reset the leaking properties | Closed |
| `veyrs-tokens.css` not cache-busted | `?v=` on its link | Closed |
| Modals without Escape or focus trap; toasts without `aria-live` | Escape closes the topmost dialog, Tab cycles inside it, focus returns to the opener; toasts got a live region (since 0.46.0 errors are `role="alert"`) | Closed |
| Theme toggle wrote storage unguarded | Applies first, stores in a `try` | Closed |
| Unicode glyph icons | Drawn SVG set (section 6) | Closed |
| 310 inline `style="margin…"` attributes on eleven different spacings | Utility classes on the 4 px scale (`.mt-*`, `.mb-*`, `.gap-*`, `.measure`, `.row-split`, `.t-lg/xl`, `.grow`); 61 `style="` attributes remained in `app.js` then (80 at 0.91.0, section 11) | Closed |
| Breakpoints at 620/640/700/760/900/1000 | 640 / 900 / 1000 plus 1200 and the 901 rail query at the time; the current set is in section 5 | Closed |

### 0.37.0 additions

The patterns as 0.37.0 added them; 0.46.0 changed the trend ticks (steps of 5, 10, 20 or 25), the flow chart (columns), the pill dots (`--sev-*` mark colours) and the stat numerals (proportional), see sections 00 and 0.4.

| Pattern | Where | Rule |
|---|---|---|
| Breadcrumbs | topbar `#crumbs`, `renderCrumbs()` | Group / page / sub-view, read from `NAV` (the sidebar's own source); a detail view appends the record's title. The topbar holds where you are on the left and search on the right. |
| Page description fold | `enhancePage()` | A page-head description over ~180 characters folds to two lines behind **More**, only if the clamp actually clips; focusing a link inside it unfolds it. |
| KPI tile | `kpi()`, `delta()`, `kpiSpark()` | Label (12 px, sentence case), value (26 px, tabular), hint, then a footer with the signed change over the selected window and its shape. Deltas and sparklines come only from series the API returns (`finding_trend`, `risk_trend`); `delta()` states improved/worse in text for assistive tech. |
| Time range | Dashboards, `RANGES` | 30 d / 90 d / 6 mo / 1 yr, sent as `days` (API accepts 7-730). Hidden on Technical, which is a snapshot. Default 90 d. |
| Trend chart | `trendChart()` | y axis snapped to tens around the data (never stretched), gridlines, three date labels, a hover target per bucket. **A null bucket is a gap, never a zero or an interpolation.** "Show data" under the chart lists every bucket as a table. Same disclosure under Detected vs remediated. |
| Ring gauge | `ring()` | SLA compliance only: one ratio against one target (90 %, tick mark). Green at or above target, amber within 20 points, red below. |
| Tooltip | one `.tip` element | Chart marks keep their `title` until first hover, then it moves to `data-tip`. Esc dismisses it. |
| Skeleton loading | `.loading` | The "Loading…" text stays in the DOM (transparent) with `aria-busy` on the view; forced-colours mode shows the text instead of the blocks. |
| Empty state | `.empty::before` | A masked tray icon in `--text-muted`. |
| Pills | `.pill` | 11 px / 600; severity pills lead with a 6 px dot in the series colour (the word is the encoding). |
| `.stack` vs `.compo` | `console.css` | `.stack` is the vertical layout class. The composition strip is `.compo`. 0.36.0 reused `.stack` for the strip and collapsed six layouts; a guard now forbids a second `.stack` definition. |

### 0.38.0 ("Midnight Ops"), 0.39.0 and 0.39.1

The presentation layer was replaced (section 0). Closed by it: the light theme's navy-chrome rule (light now has its own sidebar; the guard requires two complete palettes), floating stat cards (now strips), the bare sparkline (now an axis chart), the plain severity strip on the executive dashboard (now a donut with a legend table). 0.39.0 added the Configure frame (section 0.6). 0.39.1 closed the "criticality painted as severity" inconsistency (neutral `critPill`), rendered policy JSON as text (escalation ladders and key/value chips, `ladderSteps`/`matchChips`), stopped dates wrapping (no-break spaces in `fmtDate`/`fmtDay`) and let the Configure menu fold to a rail.

### Open

| # | Item | Evidence |
|---|---|---|
| 1 | The tokens' OS-dark block re-declares colours but not shadows. Irrelevant to the console (it always sets `data-theme`). | `veyrs-tokens.css:135-147` |
| 2 | Two SVG colours sit in presentation attributes holding `var()` (ring and donut tracks); not verified across browsers. The icon set uses currentColor and is unaffected. | `app.js:1517`, `app.js:1694` |
| 3 | PDF reports carry no severity palette: every cell, severity included, is plain text. | `backend/veyrs/services/reporting.py:518-573` |
| 4 | The open accessibility issues (palette input focus outline, donut and small bar charts without focusable marks, fine-pointer target size, px font sizes, thin active-nav marker, page-help Escape blurring the button). | [Accessibility](design/accessibility.md) section 3 |
| 5 | The risk-register overdue review date uses `class="err"`, which has no rule (the only `err` rule is `.toast.err`), so overdue and on-time dates look the same (section 9.1, item 6). | `app.js:9260`; `console.css:1265` |
| 6 | `var(--text-tertiary, …)` names a token defined nowhere; the fallback always applies. | `console.css:2372` |

Closed since the 0.37 ledger: **no web font** (Inter and JetBrains Mono are self-hosted, guard `tests/test_console_redesign_0370.py`); **job states `queued` and `cancelled` unstyled** (0.41.0, `console.css:1057`); the 0.41.0 and 0.46.0 accessibility fixes listed in [Accessibility](design/accessibility.md) section 1.

### Documentation and product sites

1. **Fixed 2026-11-11:** the docs-site placeholder header mark, favicon and generic palette were replaced by the real brand assets; `tests/test_docs_center.py` guards the mark and favicon.
2. **The product site duplicates the palette by hand** instead of linking `veyrs-tokens.css` (which it copies but never references, section 2.7). Its buttons lift 1 px on hover when motion is allowed and its hero and rules use gradients (`site/web/assets/web.css:68`, `site/web/assets/web.css:155-160`); its design rules are `site/design-system/veyrs-web/MASTER.md`.
3. The documentation portal's own deviations are tracked in its design system (section 15).

---

## 13. Checklist for a UI change

1. Colours are `var(--…)`: semantic aliases for structure, `--veyrs-<severity>` / `--veyrs-<status>` only for meaning in text, `--sev-*` for severity marks, `--series-*` for other series, `--veyrs-ai` only for AI. No new hex literal in `console.css` or `app.js`.
2. Statuses are `.pill` + an existing class from section 7; a new state gets a class in `console.css` in the same commit.
3. Text contrast measured at 4.5:1 or better on the surface it sits on, **in both themes**; pills count as normal text.
4. Checked in light **and** dark: the palettes are designed separately, and a pair that passes in one can fail in the other (see the pill table in [Accessibility](design/accessibility.md)).
5. Components from section 6; every class used exists in `console.css`; wide tables sit in `.table-wrap`.
6. Values go through the section 9 formatters: `—` for absent, `fmtScore()` for CVSS and risk, `fmtDate()` / `fmtDay()` for times, `fmtNum()` for counts.
7. Charts label every mark; severity colours only for severities; empty data is a sentence, not an empty chart.
8. No `on*=` attribute, no inline script; actions through `data-act` or a delegated `data-*` hook; every interpolated value through `esc()`.
9. `?v=` bumped in `index.html` for each changed file (`app.js`, `console.css`, `theme-boot.js`).
10. A new menu or Settings page has its `PAGE_HELP` entry (purpose, what you'll find, what you can do).
11. Logos only from the PNG set in section 10; never an `.svg`, never a `mark-white/-black/-on-dark` PNG; new assets in both brand directories.
12. A token change made in both copies of `veyrs-tokens.css` (and, for a console colour, in both theme blocks of `console.css`), and this page, [Console UI reference](design/console-ui.md) and [Brand](BRAND.md) updated in the same commit.

---

## 14. Where it is enforced

| Test | Holds |
|---|---|
| `tests/test_console_layout_classes.py` | Every literal class `app.js` uses has a rule in `console.css`; modifier classes appear with their base; `st-ok`, `st-warn`, `st-neutral` and the form layout primitives exist |
| `tests/test_phase31_console_wiring.py` | Every top-level selector exists in `index.html`; handlers go through `on()`; `boot()` runs last |
| `tests/test_phase30_scanner_page.py` | `app.js` and `console.css` carry a `?v=` cache-buster; job states have their own pills |
| `tests/test_console_keyboard_a11y.py` | Focusable, keyboard-operable list rows; the tab pattern; the skip link; the Settings rail button names its action; queued and cancelled pills are styled; cache-busters above a floor; the console CSP forbids inline script and foreign origins and only `theme-boot.js` and `app.js` are loaded |
| `tests/test_console_contrast.py` | Every text token, the primary button, every tinted pill and the known-exploited pill reach 4.5:1 in both themes |
| `tests/test_console_redesign_0450_charts.py`, `…_shell.py`, `…_lists.py` | The 0.46.0 chart, shell and list rules (section 00.6) |
| `tests/test_page_help_0910.py` | Every menu and Settings page has an "About this section" entry |
| `tests/test_console_design_system.py` | No colour literal outside the token blocks; no radius above 8 px; both themes define the same pinned keys and differ in `--nav-bg`, with the retired warm greys banned; `sevColour()` never falls back to `--primary`; every menu icon is drawn; no glyph/emoji icon in the shell; Administration tabs, sections and sidebar agree; no one-entry menu group without a sub-menu |
| `tests/test_console_redesign_0380.py` | Midnight is the no-JavaScript fallback and the System answer without a light OS preference; dashboards open with one KPI strip and the 12-column grid; metric grids render as strips; chart series keep one meaning; every nav group has a drawn icon; the smoothed curve never overshoots |
| `tests/test_console_configure_frame.py` | 14 tests: the Settings group holds the setup pages; every hidden tab has a menu entry; the sidebar shows one link; `render()` draws into the frame; the hub lists the same pages; the menu is one level of rows, folds to a rail and brings the tabs back; the frame uses tokens only |
| `tests/test_docs_center.py` | BRAND and DESIGN_SYSTEM exist; every document is filed in a portal domain (these two under "Design & brand", `site/build.py:79-80`); the pages wear the real brand mark; `#0064D8` renders with a swatch |

No test runs a browser: layout, motion and keyboard behaviour are pinned in the source, not observed. Nothing tests which logo files the console uses.

## 15. Documentation portal

The documentation portal (`site/build.py`) has **its own design system in `site/design-system/veyrs-docs/`**, and the product site in `site/design-system/veyrs-web/`. This file does not describe their palettes, layouts or components; it states only which brand files they use (sections 1, 2.7 and 10).

Related: [Brand](BRAND.md) · [Console UI reference](design/console-ui.md) · [Accessibility](design/accessibility.md) · [Architecture](ARCHITECTURE.md) · [Security](SECURITY.md) · [Development](DEVELOPMENT.md).
