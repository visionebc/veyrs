---
title: Console UI reference
purpose: Reference for the console's visual system as shipped in 0.91.0 (Midnight Ops tokens, styles, typography, components, layouts, navigation, states) with line-level evidence.
scope: The vanilla-JS console in frontend/console/ and the shared token file it loads; excludes the documentation portal, the product site and the brand identity rules (see BRAND.md).
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [frontend/console/console.css, frontend/console/app.js, frontend/console/index.html, frontend/console/theme-boot.js, site/static/veyrs-tokens.css, frontend/console/fonts/README.txt, backend/veyrs/api/v1/auth.py, install.sh, tests/test_console_design_system.py, tests/test_console_redesign_0380.py, tests/test_console_configure_frame.py, tests/test_console_keyboard_a11y.py, tests/test_page_help_0910.py]
related: [DESIGN_SYSTEM.md, BRAND.md, design/accessibility.md]
---

# Console UI reference

This is the lookup document for the console's presentation layer. The narrative (why the system looks like this, how to change it, formats, markup rules) is in [Design System](../DESIGN_SYSTEM.md); the identity (palette, logo) is in [Brand](../BRAND.md); accessibility status and measured contrast are in [Accessibility](accessibility.md).

Every line reference is to the 0.93.0 tree (re-pointed on 2026-12-20; the behaviour was last re-read at 0.91.0): `console.css` 2,512 lines, `app.js` 15,958, `index.html` 185, `theme-boot.js` 33. Every `file:line` below is tested by `scripts/check-docs-refs.py`. Status words follow the documentation vocabulary; "Verified" means read in code (and, where a test is named, pinned by a test that was read), not observed in a running browser.

## 1. Files and load order

| Order | File | Role | Evidence |
|---|---|---|---|
| 0 | `/theme-boot.js?v=3` | Sets `data-theme`, `data-theme-pref` and `data-style` before the first paint (0.46.0 / 0.48.0) | `index.html:16`, `theme-boot.js:13-33` |
| 1 | `/static/veyrs-tokens.css?v=2` | Brand and semantic tokens (65 custom properties), `.sev-*`, `.badge-*`, `.chip`, global `:focus-visible` outline | `index.html:19`, `veyrs-tokens.css:15-92` |
| 2 | `/console.css?v=61` | Theme blocks, shell, components. Part 1 (lines 9-401) are component layouts that read tokens; Part 2 (from line 404) is the design system and wins where both define a selector; later blocks hold the 0.46.0 chart, shell and list rules (the code comments call that round 0.45.0) and, from line 2001, the console style layers | `index.html:20`, `console.css:1-7`, `console.css:404` |
| 3 | `/app.js?v=128` | Renders every view; its last statement is the boot call | `index.html:185`, `app.js:17647` |
| fonts | `/fonts/*.woff2` (6 files) | Self-hosted Inter 400/500/600/700 and JetBrains Mono 400/500; two Inter weights are preloaded | `console.css:419-424`, `index.html:17-18` |
| modules | `/modules/<key>.js` and `.css`, `/i18n/<lang>/*.json` | Fetched only for modules switched on and for the active language (0.46) | `install.sh:1577` |

`/static/` is served from the site static directory; the token file there is byte-identical to `frontend/brand/veyrs-tokens.css` (compared 2026-12-20). A console served without it loses `--font-sans`, `--font-mono`, `--veyrs-white`, `--veyrs-navy`, the dark values of `--veyrs-ai` and `--veyrs-accepted-risk`, the `--space-*` scale and `--text-lg`/`--text-xl`, because `console.css` does not define them.

## 2. Theme and style mechanism

- Two themes, both scoped to the `data-theme` attribute of `<html>`; neither is an unscoped base (`console.css:452`, `console.css:501`).
  - **Midnight** (dark): `:root[data-theme="dark"]`.
  - **Porcelain** (light): `[data-theme="light"]`.
  - Later blocks with the same selectors add the 0.46.0 mark and series tokens (`console.css:1404-1437`) and the form-field border `--border-input` (`console.css:1513-1514`).
- The stored value is a PREFERENCE, `light | dark | system`, under `localStorage` `veyrs.theme`; nothing stored means `system`, which follows the operating system (`prefers-color-scheme: light`), also live while the console is open. `data-theme` only ever receives the resolved `light` or `dark`; `data-theme-pref` mirrors the preference (`theme-boot.js:14-25`; `themePref()`, `resolveTheme()` and `setThemePref()` at `app.js:3427-3448`; the live listener at `app.js:3468-3471`). The `data-theme="dark"` on `<html>` (`index.html:2`) is only the no-JavaScript fallback; `test_midnight_is_the_default_theme` pins that fallback and the dark answer when the OS states no light preference.
- Since 0.48.0 the account also chooses a console style, `current | atlas | mono | sentinel` (`STYLES`, `app.js:3487`), applied as `data-style`. Each non-current style is one layer with its own light and dark palette (`console.css:2028-2309`: Atlas from line 2023, Mono from 2111, Sentinel from 2202). Style and appearance are stored on the account (`PATCH /auth/me/preferences`, keys `ui_style` and `ui_appearance`, `backend/veyrs/api/v1/auth.py:991-995`); `localStorage` (`veyrs.theme`, `veyrs.style`) only caches them for the first paint.
- Controls: the Style and Appearance submenus of the account menu (`#acct-menu [data-theme-set]` / `[data-style-set]`, `index.html:134-150`, handled at `app.js:16223-16229`), the Appearance card of the My account page (`app.js:12790-12791`) and command-palette actions (`app.js:16509-16513`) all call `setThemePref()` or `setStylePref()`. A storage failure is swallowed: the theme applies but is not remembered (`app.js:3442`).
- The dark block defines 43 custom properties, the light block 45: the same 43 plus `--veyrs-accepted-risk` and `--veyrs-ai`, which light deepens for pill contrast (`console.css:536-538`; counted by script 2026-12-20). `test_both_themes_are_designed_on_their_own` pins 16 keys in both, requires the two `--nav-bg` values to differ, and bans the retired warm greys.
- Colour literals are allowed only in the token blocks, `:root` and the login hero rules (`test_colour_literals_live_only_in_the_token_blocks`).

## 3. Token tables

### 3.1 Theme tokens defined by `console.css`

Values of the `current` style; the Atlas, Mono and Sentinel layers override them (section 2). "Role" says what the token is for in the console.

| Token | Midnight (dark) | Porcelain (light) | Role |
|---|---|---|---|
| `--background` | `#0A0D13` | `#F3F4F7` | Page canvas, translucent top bar base |
| `--surface` | `#0F131B` | `#FFFFFF` | Panels, tables, login form side |
| `--surface-2` | `#151B25` | `#F6F7F9` | Input fill, tracks, wells |
| `--surface-raised` | `#19202C` | `#FFFFFF` | Modal, toast, tooltip, menus, `.btn`, active segment |
| `--border` | `#1E2633` | `#E2E5EB` | Hairlines |
| `--border-strong` | `#2B3546` | `#CBD1DA` | Overlays, `.btn`, kbd |
| `--border-input` | `#626E82` | `#7F8898` | Form-field boundary at rest (0.46.0) |
| `--text` | `#E7EBF1` | `#0D1524` | Body ink |
| `--text-secondary` | `#98A3B5` | `#556076` | Labels, hints, muted copy |
| `--text-muted` | `#7F899A` | `#666F7E` | Table headers, placeholders, axis labels, field hover border |
| `--text-inverse` | `#0A0D13` | `#FFFFFF` | Defined; read by no rule |
| `--primary` | `#3D6FD6` | `#2F5FCC` | Buttons, selected option, focus halo base |
| `--primary-hover` | `#4772CC` | `#2752B3` | Primary button hover |
| `--primary-contrast` | `#FFFFFF` | `#FFFFFF` | Text on `--primary` |
| `--link` | `#86ACF6` | `#2652BD` | Links, "More" button, page-help hover |
| `--focus-ring` | `#86ACF6` | `#2F5FCC` | Outline colour of the token file's `:focus-visible` rule |
| `--gold` | `#C9A45C` | `#9A7430` | "You are here" marker: active nav, active tab underline, lit group caret, avatar, Settings card icon |
| `--gold-soft` | `rgba(201,164,92,.14)` | `rgba(154,116,48,.12)` | Fill behind gold marks |
| `--nav-bg` | `#080B10` | `#FAFAFB` | Sidebar |
| `--nav-border` | `#151B25` | `#E2E5EB` | Sidebar rules |
| `--nav-text` | `#A3AEC0` | `#3A4558` | Sidebar text |
| `--nav-text-active` | `#F2F4F8` | `#0D1524` | Active and hovered sidebar text |
| `--nav-active` | `rgba(255,255,255,.065)` | `#FFFFFF` | Active sidebar row |
| `--band` | `#0C1017` | `#FFFFFF` | Page-head band and tab strip |
| `--hover` | `#0080FF` | same | Under the pointer: rows, menus, submenus, tabs, buttons (0.120.0; the light blue of the logo, the same in every style) |
| `--hover-ink` | `#001030` | same | Text and icons on `--hover` |
| `--hover-panel` | `#FFFFFF` | same | Pills and small panels inside a hovered row |
| `--veyrs-critical` | `#EF5D68` | `#B52B38` | Severity text: critical |
| `--veyrs-high` | `#F08A4B` | `#A14206` | Severity text: high |
| `--veyrs-medium` | `#E3B341` | `#8F5600` | Severity text: medium |
| `--veyrs-low` | `#6C9BE8` | `#3A62AA` | Severity text: low |
| `--veyrs-informational` | `#8B95A5` | `#5A6379` | Severity text: informational |
| `--veyrs-remediated` / `--veyrs-success` | `#3FB68B` | `#187253` | State: done, good; success toast edge |
| `--veyrs-warning` | `#E3B341` | `#8F5600` | Warning pill, stat, banner |
| `--veyrs-danger` | `#EF5D68` | `#B52B38` | Errors, destructive button, notification counter |
| `--veyrs-info` | `#6C9BE8` | `#2C5DC9` | In-progress pills |
| `--veyrs-accepted-risk` / `--veyrs-ai` | token file (`#A78BFA`) | `#7738E4` / `#7637E1` | Accepted-risk pills; AI marks |
| `--veyrs-neutral` | `#5E6878` | `#8A93A3` | Fallback mark colour for a non-severity key (`sevColour()`) |
| `--sev-critical` / `-high` / `-medium` / `-low` / `-info` | `#DE3B3D` `#F58028` `#FAC131` `#589AED` `#6D7580` | `#AC1922` `#D55D05` `#E8A200` `#3280DD` `#525C69` | Severity MARKS: bars, arcs, swatches, pill dots |
| `--series-1` … `--series-4` | `#4F86EC` `#1FA383` `#9085E9` `#D55181` | `#2F64D8` `#0F8F6E` `#7A4FD6` `#C2457E` | Categorical series order |
| `--chart-risk` / `--chart-in` / `--chart-out` | series 1 / series 1 / series 2 | same | Risk score / risk arriving / risk leaving |
| `--chart-grid` | `#1A212D` | `#EDEFF3` | Chart gridlines |
| `--shadow-sm` | `0 1px 0 rgba(0,0,0,.3)` | `0 1px 2px rgba(13,21,36,.05)` | Segment, grouped-findings card |
| `--shadow-md` | `0 10px 30px rgba(0,0,0,.45)` | `0 10px 28px rgba(13,21,36,.09)` | Toast, bulk bar, tooltip, menus, page-help panel |
| `--shadow-lg` | `0 28px 70px rgba(0,0,0,.6)` | `0 28px 64px rgba(13,21,36,.18)` | Modal, palette, drawer |

Sources: dark block `console.css:452-495`, light block `console.css:501-547`, overrides `console.css:1404-1437` (light `--veyrs-high`, `--veyrs-medium` and `--veyrs-warning` are re-set there, "de-olived", at `console.css:1434-1436`), `--border-input` at `console.css:1513-1514`. The `--chart-*` values set in the first blocks (`console.css:488-490`, `537-539`) are overridden by the series aliases.

### 3.2 Theme-independent tokens (`:root` of `console.css`)

| Token | Value | Role | Line |
|---|---|---|---|
| `--radius-sm` / `--radius` / `--radius-lg` | `4px` / `6px` / `8px` | Radius scale (overrides the token file's 3/5/8) | `console.css:428-430` |
| `--ease` | `cubic-bezier(.2,.7,.2,1)` | Easing for every transition | `console.css:431` |
| `--dur` | `.16s` | State-change duration | `console.css:432` |
| `--sidebar-w` | `236px` | Sidebar column | `console.css:433` |
| `--topbar-h` | `48px` | Top bar height; sticky offsets | `console.css:434` |
| `--gutter` | `28px` (16 px under 900 px) | Horizontal page padding | `console.css:435`, `console.css:1359` |
| `--hero-ink` / `--hero-deep` / `--hero-mid` / `--hero-dim` | `#8FB4F8` / `#05070B` / `#0B1426` / `rgba(255,255,255,.55)` | Login hero (always dark) | `console.css:436-439` |
| `--scrim` | `rgba(3,6,12,.62)` | Modal, palette and drawer backdrop | `console.css:440` |
| `--ring` | `0 0 0 3px color-mix(in srgb, var(--primary) 26%, transparent)` | Form-control focus halo | `console.css:441` |

The Atlas layer changes the radius scale, sidebar, gutter and top bar (`console.css:2054`).

### 3.3 Tokens the console reads from `veyrs-tokens.css`

| Token | Value seen by the console | Used for |
|---|---|---|
| `--font-sans`, `--font-mono` | Inter / JetBrains Mono stacks (`veyrs-tokens.css:88-89`) | Body text, `.mono`, textareas, `kbd` |
| `--space-2`..`--space-5` | 8, 12, 16, 24 px | Utilities `.mt-*`, `.mb-*`, `.gap-*`, `hr.rule`, Settings hub spacing (`console.css:386-394`, `console.css:1878`) |
| `--text-lg`, `--text-xl` | 16px, 20px | `.t-lg`, `.t-xl` (`console.css:400-401`) |
| `--veyrs-white` | `#FFFFFF` | Text on `.pill-kev`, chips, counter; the dark critical-pill text mix |
| `--veyrs-navy` | `#001030` | Dark `.pill-kev` and counter background mix (`console.css:1106`, `console.css:1647`) |
| `--veyrs-ai`, `--veyrs-accepted-risk` (dark) | `#A78BFA` | AI marks; accepted-risk and exception pills |
| `--veyrs-blue-rgb` | `0, 100, 216` | Only the Detection module's coverage cells (`modules/detection.css:41-43`) |

The other token-file properties are read by no console rule: `--veyrs-blue`, `--veyrs-electric`, `--veyrs-electric-rgb`, `--veyrs-navy-security`, `--veyrs-steel`, `--veyrs-steel-light`, `--veyrs-bg`, `--veyrs-border`, `--veyrs-text`, `--veyrs-text-secondary`, `--veyrs-gradient`, `--text-inverse`, `--space-1`, `--space-6`, `--space-8`, and the type steps `--text-xs`, `--text-sm`, `--text-base`, `--text-2xl`, `--text-3xl` (grep of `var(--…)` over `frontend/` and `site/`, 2026-12-20). The token file's dark block and OS-dark block redefine `--surface` and friends, but `console.css` loads later with higher specificity (`:root[data-theme="dark"]`), so those values never show.

### 3.4 Token rules

1. Structure reads the semantic aliases (`--surface`, `--border`, `--text-secondary`); meaning reads `--veyrs-<severity|status>` for text and `--sev-*` for marks. `test_colour_literals_live_only_in_the_token_blocks`.
2. Tints are `color-mix(in srgb, <token> N%, transparent)`: pill fill 13-14 %, pill border 28-32 %, banner 6-9 %, delta 12 %. A new tint follows that pattern so it follows the theme.
3. Border radius never exceeds 8 px except `999px` chips, `50%` dots and the Atlas layer's own radius tokens (`test_radii_stay_on_the_brand_scale`).
4. Gold is a position marker, not a status; blue is interaction; red, orange and amber are severity only.

## 4. Typography

| Aspect | Value | Evidence |
|---|---|---|
| Families | Inter (sans) and JetBrains Mono (mono), Latin subsets, woff2, `font-display: swap`; CSP `font-src 'self'` | `console.css:419-424`, `fonts/README.txt` |
| Licences | Inter 4.0 under SIL OFL 1.1, JetBrains Mono 2.242 under Apache 2.0, both shipped in `fonts/` | `fonts/README.txt` |
| Body | 13.5 px / 1.5, antialiased, features `cv11`, `calt` | `console.css:552-557` |
| Headings | `h1-h3` weight 600, tracking -0.01 em; page title 22 px / -0.025 em (19 px under 640 px; 20 px inside the Settings frame) | `console.css:558`, `console.css:781`, `console.css:1366`, `console.css:925` |
| Mono | 12 px, -0.01 em (`.mono`); textareas 12.5 px mono | `console.css:566`, `console.css:584` |
| Captions | 10-11 px uppercase with 0.04-0.12 em tracking (table headers 11 px / .06 em; Settings and nav sub-heads 10.5 px / .08 em; chain steps 10 px / .12 em) | `console.css:1048-1050`, `console.css:684`, `console.css:869`, `console.css:200-202` |
| Numbers | `font-variant-numeric: tabular-nums` on table cells, axes, ops values and deltas; the stat value itself is `proportional-nums` | `console.css:1053`, `console.css:1124`, `console.css:1038`, `console.css:1017` |

Sizes in the whole stylesheet (style layers and module-section rules included), px and number of declarations: 12 (60), 13 (50), 11 (31), 12.5 (31), 11.5 (14), 10.5 (13), 10 (9), 15 (8), 14 (6), 13.5 (3), 9.5 (3), 22 (3), 16 (2), 18 (2), 30 (2), and one each of 8, 9, 19, 20, 24, 26, 28, 34, 40, 52. Weights: 600 (67), 500 (33), 700 (16), 400 (9), 800 (1, the CVSS score). Counted by script on 2026-12-20. Only `.t-lg` and `.t-xl` go through the token scale; every other size is a literal.

The three layers most readers meet: 13.5 px body, 13 px controls and table cells, 11-12 px captions and hints. Stat values are 26 px (22 px under 640 px), page titles 22 px.

## 5. Colour roles and severity rules

| Role | Tokens | Rule |
|---|---|---|
| Structure | `--background`, `--surface*`, `--border*` | One step of surface tone plus hairlines; panels have no shadow (`console.css:969-972`) |
| Ink | `--text`, `--text-secondary`, `--text-muted` | All three hold 4.5:1 on the page surfaces: see [Accessibility](accessibility.md) |
| Interaction | `--primary`, `--primary-hover`, `--link`, `--ring` | Buttons, links, selection, focus |
| Position | `--gold`, `--gold-soft` | Active nav, active tab, lit group caret, avatar, Settings card icon, login hairline. Nothing else |
| Severity text | `--veyrs-critical/high/medium/low/informational` | Classes `.sev-*` (`console.css:1079-1083`). Used only where the thing is a severity: finding and vulnerability severity, risk-register bands and the 5x5 heat map (cells reuse `.sev-*` so the map cannot disagree with the pills, `console.css:348-357`) |
| Severity marks | `--sev-*` | Bars, arcs, legend swatches, pill dots (`console.css:1440-1444`), grouped-findings rails |
| State | `--veyrs-remediated`, `--veyrs-warning`, `--veyrs-danger`, `--veyrs-info`, `--veyrs-accepted-risk` | Classes `.st-*` (`console.css:1084-1089`); a state that is not a severity never uses a `.sev-*` class |
| AI | `--veyrs-ai` | Only AI-originated content |
| Series | `--series-1..4`, `--chart-risk`, `--chart-in`, `--chart-out` | One meaning each, no red, orange or amber (`test_chart_series_have_one_meaning_each`) |

Severity colour is never the sole encoding. Severity pills carry the word and a 6 px dot (`console.css:1076-1078`), donut and split charts carry a label and number per mark, and `sevColour()` falls back to `--veyrs-neutral`, not to blue, for any key that is not a severity (`app.js:2072-2075`; guarded by `test_severity_never_falls_back_to_the_identity_colour`). Severity marks use `--sev-*` and severity text uses `--veyrs-*` through `sevInk()` (`app.js:2076-2079`); the comment at `app.js:2066-2071` records why: medium and high failed the colour-blind check when one token did both jobs.

`.pill[class*="sev-"]` capitalises the API's lower-case severity word (`console.css:1076`).

## 6. Spacing, utilities, density

| Item | Rule | Line |
|---|---|---|
| Scale | 4 px base from the token file: 4, 8, 12, 16, 24, 32, 48 px | `veyrs-tokens.css:85-86` |
| Margin utilities | `.mt-0` (`!important`), `.mt-1` 4 px, `.mt-2`/`-3`/`-4`/`-5` = 8/12/16/24 px; `.mb-2`/`-3` = 8/12 px; `.m-0` | `console.css:384-392` |
| Gap utilities | `.gap-2`, `.gap-3` | `console.css:393-394` |
| Layout helpers | `.grow`, `.spacer`, `.row` (flex, 8 px gap, wraps), `.stack` (grid, 14 px gap), `.row-between`, `.row-split`, `.right`, `.nowrap`, `.sr-only` | `console.css:395`, `console.css:399`, `console.css:567-572`, `console.css:282` |
| Reading measure | `.measure` 140 ch and `.measure-wide` 1180 px (0.44.0); page description max 160 ch; form lede and hints 78 ch | `console.css:397-398`, `console.css:782`, `console.css:20`, `console.css:25` |
| Size helpers | `.t-lg` 16 px, `.t-xl` 20 px, `.small` 12 px, `.muted` | `console.css:400-401`, `console.css:564-565` |
| Rule | `hr.rule`: 16 px vertical margin, 1 px `--border` | `console.css:1878` |
| Card | 16 px padding; a first-child `h2` (or `.row-between`) becomes a 42 px header strip | `console.css:969-979` |
| Table | Header 36 px high, cells 9 px 12 px | `console.css:1048-1053` |
| Page | Full width with the gutter as padding (no fixed max width since 0.49.0), 64 px bottom padding | `console.css:705-709`, `console.css:767` |
| Grid gaps | `.grid`, `.dash`, `.stack` 14 px; `.grid2`, `.form-grid`, `.cfg-cards` 12 px; Settings column gap 24 px | `console.css:994`, `console.css:1002`, `console.css:999`, `console.css:286`, `console.css:933`, `console.css:861` |

Spacing outside the utilities is written as literal pixels. `app.js` carries 80 `style="` attributes on 80 lines (counted 2026-12-20), mostly computed bar widths and series colours plus a few banner overrides.

## 7. Component catalogue

"Test" names the guard that pins the component, if any.

### 7.1 Controls

| Component | Classes | Behaviour and spec | Lines | Status |
|---|---|---|---|---|
| Text field, select, textarea | bare `input`, `select`, `textarea` | Full width, 7 px 10 px, 13 px, `--surface-2` fill, `--border-input` boundary, `--radius`. Hover sets the border to `--text-muted`; focus sets border `--primary`, `--ring` halo and fill `--surface`; `outline: none` | `console.css:575-584` | Implemented |
| Checkbox, radio | `input[type=checkbox]`, `input[type=radio]` | Native control, `accent-color: var(--primary)` | `console.css:585` | Implemented |
| Button | `.btn`, `.btn-primary`, `.btn-danger`, `.btn-ai`, `.btn-sm`, `.btn-block`, `.btn-ghost`, `.icon-btn` | 32 px high (28 px `-sm`, 38 px `-block`), 13 px / 500; `:active` shifts 1 px; disabled 45 % opacity. Danger and AI are outline-coloured, not filled. `.icon-btn` is 32 px square | `console.css:589-619` | Implemented |
| Key hint | `kbd` | Mono 10.5 px, 2 px bottom border | `console.css:620-623` | Implemented |
| Long form | `.formsec`, `.field` (`.lbl`, `.hint`, `.req`), `details.why` | Ruled sections with uppercase 11 px heading; reasoning folded behind a closed `details`; a `.field` inside a grid drops its own bottom margin | `console.css:14-47` | Implemented |
| Switch rows | `.switches` | One decision per row, 16 px checkbox column | `console.css:50-57` | Implemented |
| Field picker | `.checkgrid`, `.checkgroup`, `.pickbar` | `auto-fill` columns of 215 px; checked label tinted with `:has(input:checked)` | `console.css:62-85` | Implemented |
| Key/value editor | `.kv-head`, `.kv-row`, `.vm-row` | Two or three columns plus a 34 px remove column; header hidden under 640 px | `console.css:89-104` | Implemented |
| Filters | `.filters`, `.filter-inline`, `.more-filters`, `.extra-filters`, `.chip`/`.chip-on` | 32 px controls; rarely used filters fold under "More filters"; chips are 999 px pills | `console.css:1109-1112`, `console.css:1775-1796`, `console.css:300-307` | Implemented |
| Segmented control | `.seg`, `.seg-sm`, `.seg a.btn-seg` | Inline group in a `--surface-2` track; the active segment is raised with a 1 px strong border. The dashboard time range uses `aria-pressed` | `console.css:843-854`, `console.css:1799-1804`; `app.js:3586` | Implemented |
| Option toggle | `.opt`, `.opt.on` | CVSS metric options; selected fills `--primary`; visible focus outline | `console.css:126-131`, `console.css:1838` | Implemented |

### 7.2 Containers and metrics

| Component | Classes | Spec | Lines | Test |
|---|---|---|---|---|
| Panel | `.card`, `.card.flush` | Hairline border, `--radius-lg`, 16 px padding, no shadow; a `.table-wrap` that is a direct child runs to the card's edges | `console.css:969-990` | none |
| Metric strip | `.kpis`, `.grid:has(> .card.stat)` | One bordered strip divided by hairlines, never separate tiles; `auto-fit` columns of 190 px; two columns under 640 px (an odd last tile spans the row); five tiles as 3 + 2 between 641 and 1100 px | `console.css:1009-1014`, `console.css:1367`, `console.css:1487-1494` | two tests in `tests/test_console_redesign_0380.py` |
| Stat | `.stat` (`.label`, `.value`, `.hint`), tone `.crit`/`.warn`/`.ok` | Value 26 px / 600; tone colours the value and puts a 6 px dot before the label | `console.css:1015-1026` | none |
| KPI foot | `.kpi-foot`, `.kpi-spark`, `.delta` (`.good`/`.bad`) | Signed change over the window plus a 112 x 30 sparkline; `delta()` adds screen-reader text "(improved)" / "(worse)" | `console.css:1027-1031`; `app.js:1654-1662` | none |
| Ops list | `.ops`, `.ops-row`, `.ops-l`, `.ops-v` | Compact label/value rows | `console.css:1032-1040` | none |
| SLA ring | `.ring`, `.sla-ring` | 104 px gauge against the target (`ring()`) | `console.css:1041-1043`; `app.js:1676` | none |
| Dashboard grid | `.dash`, `.span-4/5/6/7/8/12` | 12 columns; spans 4/5/7/8 become 6 at 1200 px and below, everything 12 under 640 px | `console.css:1002-1004`, `console.css:1355-1357`, `console.css:1370` | test above |
| Auto grids | `.grid.cols-2/3/4/5`, `.grid2`, `.form-grid` | `auto-fit` / `minmax` columns: 320, 240, 190, 168, 260, 190 px | `console.css:995-999`, `console.css:286` | none |
| Definition list | `dl.kv` | 190 px label column, one column under 640 px | `console.css:107-112` | none |
| Page band | `.page-head`, `.page-actions`, `.page-foot` | Full-width band welded to the top bar; `h1` 22 px; a description over 180 characters (several paragraphs fold as one `.page-blurb`) folds to two lines behind "More", kept folded only if the clamp actually clips | `console.css:775-785`, `console.css:1655-1656`; `app.js:2663-2704` | none |
| Page help (0.91.0) | `.page-help`, `.page-help-btn`, `.page-help-pop` | An ⓘ button after the `h1` of every menu and Settings page; see 7.9 | `console.css:786-805`; `app.js:1414-1485` | `tests/test_page_help_0910.py` |
| Explainer | `.explainer` | Collapsible "what is this page for" panel, quiet surface, `aria-expanded` toggle, dismissal kept in `veyrs.explain.dismissed.v1` | `console.css:218-254`; `app.js:527-572` | none |
| Scope banner | `.scope-banner` | Informational strip: brand-accent tint and left rule, `role="status"`, deliberately not a danger colour | `console.css:160-169`; `app.js:119` | none |
| Bulk bar | `.bulk-bar` | Sticky 14 px above the bottom, z 20, strong border and `--shadow-md` | `console.css:174-181`; `app.js:1553` (selection wiring) | none |

### 7.3 Tables, pills, tabs

| Component | Spec | Lines |
|---|---|---|
| Table | `table()` emits `.table-wrap` with `thead`/`tbody`; with `opts.caption` the wrap is a named region and the caption is screen-reader text. Header 36 px, 11 px uppercase `--text-muted`; cell 9 px 12 px, tabular figures; first data cell weight 500; `.num` right-aligns; `tr.clickable` rows get `tabindex="0"`, a 2 px inset `--primary` bar on hover and a focus ring; `.cell-bar` is a 64 px inline meter. Selection column: `.pick` cells with a 32 px hit label, `data-pick` / `data-pick-all`, each box named after its row | `app.js:611-659`; `console.css:1046-1066`, `console.css:1769-1771` |
| One table format (0.50.5) | `fitTables()` runs after every change to `#view`: at 1200 px and wider the header is sticky under the top bar while the table fits; a table wider than its column gets `.wide`, scrolls sideways and becomes a named, focusable region. `sortableTable()` makes complete tables (no pager beside them, no merged cells, not a "Show data" table, no `data-no-sort`) sortable in the browser; paged lists sort on the server through `th.sortable` links with `aria-sort`. Below 1200 px the first column keeps 180 px; on phones the first or selection column stays put | `app.js:689-721`, `app.js:854-863`; `console.css:1737-1766`, `console.css:1829-1835` |
| Pager | `pager()`, or `pageTable()` for a table that holds all its rows (0.100.0): 12 px row, *Rows per page* at the start, count and page links at the end; disabled ends are `aria-disabled` | `app.js:1537`; `console.css:1066`, `console.css:1722-1725` |
| Pill | 20 px high, 7 px side padding, 11 px / 600, 1 px border, `--radius-sm` | `console.css:1069-1073` |
| Severity pills | `.sev-critical/high/medium/low/informational` (14 % tint, 28 % border, text in the severity token, dot in the `--sev-*` mark colour), `.sev-none` (neutral, no dot) | `console.css:1076-1083`, `console.css:1440-1444` |
| State pills | `.st-remediated/verified/closed/resolved/ok/succeeded` (remediated), `.st-accepted_risk/exception` (30 % border), `.st-warn`, `.st-failed/expired` (critical hue), `.st-running/leased` (info). `.st-neutral`, `.st-queued` and `.st-cancelled` share one neutral rule with `.sev-none`: `--surface-2` fill, `--text-secondary` text, `--border` border | `console.css:1084-1089` |
| Special pills | `.pill-kev` (solid critical, white 10 px uppercase text; dark mixes it 72 % toward navy), `.pill-ai`, `.pill-net` (outline) | `console.css:1090-1091`, `console.css:1105-1106` |
| Criticality pill | `critPill()` emits `.pill.crit.crit-<level>`: transparent fill, `--text-secondary` text (`--text` for high and critical, 600 weight for critical), `--border-strong` border, and a four-bar level mark (`.crit-mark`, bars at 25 % opacity unless `.on`). Asset criticality is a business rating, so it never takes a `.sev-*` class; unknown values render `.st-neutral` "—" | `console.css:1092-1099`; `app.js:316-322` |
| Ladder and chips | `ladderSteps()` emits `.ladder` / `.ladder-step` (level in `--gold`) / `.ladder-sep` (`›`, `aria-hidden`); `matchChips()` emits `.cond` key/value chips (999 px radius, `--border`, key in `.muted`). The exact JSON is in the title attribute | `console.css:1100-1104`; `app.js:327-343` |
| Tabs | `.tabs` row of `button`s; `enhanceTabs()` adds `role="tablist"`/`"tab"`, `aria-selected` and a roving `tabindex`, and Left, Right, Home and End move along the bar. 38 px high, 13 px / 500; active has `--text` and a 2 px gold underline; the row scrolls horizontally, fades at a clipped end and brings the active tab into view. When it follows `.page-head` it becomes the band's lower edge | `console.css:834-842`, `console.css:826-830`, `console.css:1660-1667`; `app.js:2608-2643` |
| Provenance chip | `.prov-bulletin/-model/-you` on prefilled CVSS fields | `console.css:260-264` |

`jobStatePill()` emits `st-<state>` for the seven job states, so `queued` and `cancelled` render as neutral pills with fill and border (`app.js:4475-4479`; pinned by `test_job_state_pills_are_styled`). `statePill()` styles only the good and accepted states and gives every other state `.st-neutral` (`app.js:344-350`).

### 7.4 Charts

Hand-built SVG and HTML in `app.js`; no chart library. Series colours are the `--series-*` / `--chart-*` tokens; severity marks are the `--sev-*` scale. Since 0.46.0 SVG charts are drawn at their container's real pixel width by `chartHost()` (`app.js:1703`).

| Chart | Helper | Classes | Lines |
|---|---|---|---|
| Risk trend and detected/remediated | `trendChart()`, `flowColumns()` | `.trend`, `.trend-line`, `.trend-area`, `.col-in`, `.col-out`, `.legend`, `.legend-net` | `app.js:1769`, `app.js:1968`; `console.css:1121-1140`, `console.css:1452-1465` |
| Severity donut | `donut()` | `.donut-wrap`, `.donut`, `.legend-table`, `.lt-row`; the legend moves under the ring when the card is narrower than 420 px | `app.js:1851`; `console.css:1142-1155`, `console.css:1474-1478` |
| Bars, ranked, split | `bars()`, `rankedBars()`, `splitBars()` | `.bars`, `.bar-row`, `.ranked`, `.split*` | `app.js:1575`, `app.js:2030`, `app.js:1914`; `console.css:1157-1184` |
| Histogram | `histogram()` | `.hist`, `.hist-col`, `.hist-bar` | `app.js:1946`; `console.css:1189-1196` |
| Legacy flow, composition, meter, sparkline | `meter()`, `sparkline()` | `.flow*`, `.compo`, `.stack-seg`, `.meter`, `.spark`, `.single-point` | `app.js:1898`, `app.js:2090`; `console.css:1199-1220` |
| KPI sparkline | `kpiSpark()` | `.kpi-spark` | `app.js:1636` |
| Risk 5x5 heat map | `.rm-*` | Cells carry `.sev-*`; `.rm-cell` sets border width and style only, never colour, so the severity class decides | `console.css:358-378` |
| Data disclosure | `chartData()` | `details.chart-data` "Show data" table: the keyboard and screen-reader route to per-point values | `app.js:1888-1894`; `console.css:1221-1228` |
| Tooltip | one `.tip` element | Chart marks keep `title` until first hover, then move it to `data-tip`; `role="tooltip"`; the value leads in bold. Shown on hover and on keyboard focus of a trend or flow bucket (the buckets are one roving tab stop); Escape, scroll and focus-out hide it | `app.js:2706-2754`; `console.css:1230-1235`, `console.css:1468-1469` |

Line charts draw in over 0.9 s (`stroke-dashoffset` animation with `pathLength="1"`, `console.css:1130-1133`); bars grow over 0.5 s. A null bucket is a gap, not a zero (narrative in [Design System](../DESIGN_SYSTEM.md) section 0.4). `test_the_smoothed_curve_never_overshoots_a_measured_value` runs the smoothing function under node.

### 7.5 Overlays and feedback

| Component | Spec | Lines |
|---|---|---|
| Modal | `modal({title, body, actions, wide, dismiss})` returns a promise. Backdrop z 60 with blur; dialog 620 px (940 px `.wide`), max 84 vh with a scrolling body, full screen under 640 px; `role="dialog"`, `aria-modal`, `aria-labelledby`. Escape closes the topmost dialog only, Tab cycles within it, focus returns to the opener, and the shell is `inert` while any dialog is open. Fields are validated before an action runs; an action with `run` keeps the dialog open and shows a refusal inside it (`role="alert"`). Header close button has `aria-label="Close"` | `app.js:391-483`; `console.css:1265-1281`, `console.css:1809-1820` |
| Command palette | `#pal-input` combobox (`aria-activedescendant` follows the highlighted option) over a `listbox`; Ctrl/Cmd+K opens it from anywhere inside the app; arrows, Enter, Esc. Backdrop z 90, 680 px, `role="dialog"` `aria-modal` | `app.js:16550-16556`, `app.js:16600-16615`, `app.js:16649-16655`; `console.css:320-346` |
| Toast | `toast(msg, kind)`, `ok()`, `err()`. Stack bottom-right, max 400 px (full width under 640 px), z 110. Two regions: errors go to `#toast-alerts` (`role="alert"`), carry a Dismiss button and stay until dismissed (at most three kept); other toasts go to `#toast-status` (`role="status"`, polite) and leave after 4 s, paused while the pointer or focus is on them. Left 3 px edge: primary, success, danger | `app.js:352-383`; `index.html:179-182`; `console.css:1286-1294`, `console.css:1670-1681` |
| Inline form error | `.form-error`: danger-tinted box | `console.css:1259-1262` |
| Empty | `.empty`: dashed box, masked tray icon, bold title plus hint; inside a table wrap or card it loses border and fill | `console.css:1251-1258` |
| Not configured | `notConfigured()` → `.not-configured` with numbered steps: "nothing was ever set up", distinct from "your filter matched nothing" (list views choose on whether a filter is applied) | `app.js:16330`, `app.js:4297-4300`; `console.css:291-297` |
| Loading skeleton | `.loading`: shimmering placeholder blocks; the text "Loading…" stays in the DOM (transparent); forced-colours mode shows the text; `aria-busy` is set on `#view` during render. A same-route refresh keeps the page, dimmed (`.is-refreshing`), instead of blanking it | `console.css:1238-1250`, `console.css:1652-1653`; `app.js:3110-3116`, `app.js:3140` |
| Access denied / failure | `render()` writes a page head "Access denied" (403, naming the missing permission when the server says it) or "Could not load this page" with a Retry button (`data-act="retry"`); both offer "Back to Dashboards" | `app.js:3051-3067`, `app.js:3152-3163` |
| Unknown route | Page head "Page not found" with a "Search for it" button that opens the palette | `app.js:3127-3138` |
| Stale-version banner | When `/healthz` reports a newer version than the page loaded, a fixed `role="alert"` banner asks to reload | `app.js:3367-3385`; `console.css:1282-1285` |

### 7.6 Shell, navigation, breadcrumbs

| Component | Spec | Lines |
|---|---|---|
| Shell | Grid `var(--sidebar-w) 1fr`; icon rail 60 px from 768 px; under 768 px a modal drawer (section 9) | `console.css:626`, `console.css:1338-1352`, `console.css:1525-1539` |
| Sidebar | Sticky full-height column: brand (56 px), `#nav` (free height, scrolls, fades at the foot while more is below), `#nav-pinned` (Settings plus the Jobs icon link). The account (avatar, My account, Style, Appearance, Language, Documentation, Sign out) is a menu in the top-right corner of the top bar since 0.48.0 | `index.html:92-103`, `index.html:124-161`; `console.css:627-646`, `console.css:1563-1566` |
| Nav group | 32 px button with icon, label and chevron; `aria-expanded`, `aria-controls`; the group holding the current page is lit (`.here`, gold caret) | `console.css:647-665`; `app.js:2522-2527` |
| Nav item | 30 px link; active has `--nav-active` fill, weight 600 and a 2 px gold marker; light adds a 1 px ring. An item with sub-pages has a separate 24 px `.nav-toggle` button beside the link (`aria-expanded`, `aria-controls`) | `console.css:667-688`, `console.css:1554-1561`; `app.js:2500-2520` |
| Sub-menu | Tree line, optional uppercase section heads (`sec`) | `console.css:683-688`; `app.js:2509-2515` |
| Top bar | Sticky 48 px, z 30, translucent `--background` 82 % with blur; breadcrumbs left; search, Knowledge Base link, notifications and the account menu right | `console.css:710-715`; `index.html:106-163` |
| Breadcrumbs | `<nav aria-label="Breadcrumb">`; group / page / sub-view from `NAV`, plus the record title on a detail view; current item `aria-current="page"` and not a link; separators `aria-hidden`; hidden under 900 px | `console.css:716-720`, `console.css:1360`; `app.js:2564-2589` |
| Search | `role="search"` form, input `aria-label="Search"`, `aria-keyshortcuts` | `index.html:110-114` |
| Notification counter | `.badge`: 16 px danger pill capped at "9+"; the exact count is in the button's `aria-label` | `console.css:726-731`, `console.css:1647`; `app.js:3387-3401` |
| Avatar | 28 px circle, gold ink and ring, in the account button | `console.css:699-703`; `index.html:126` |

### 7.7 Settings frame

Settings (called Configure until 0.49.0; NAV group key `settings`, an old `#/configure` link redirects through `MOVED`, `app.js:3039-3043`) is one pinned block at the sidebar foot that opens its own page: a left menu and a body (`configureFrame()`, `app.js:2900-3010`). The menu is one level of rows with icons under group headings (0.42.0); the groups are an accordion that follows the page: only the group holding the active link is open (0.50.3), and nothing is persisted per browser except the rail. The same foot row carries a Jobs icon link (`side:` of the `settings` group, `app.js:2245-2246`).

| Element | Spec | Lines |
|---|---|---|
| `.cfg` | Grid `216px minmax(0,1fr)`, gap 24 px, column width animated (`--ease`, 0.2 s) | `console.css:861` |
| `.cfg-nav` | Sticky at `--topbar-h + 16px`, max height viewport minus 32 px and top bar, scrolls on its own, hairline panel, `--radius-lg` | `console.css:862-867` |
| Menu head | `.cfg-head`: the title (10.5 px uppercase) and the rail button | `console.css:868-869`; `app.js:2935-2936` |
| Search | `.cfg-find` (0.98.5): sticky at the top of the menu; while it has text, `.cfg-links.finding` hides the rows and `.cfg-found` lists the hits with where each one is. On the rail `.cfg-find-btn` unfolds the menu and focuses the box | `console.css:870-875`; `app.js:2868` |
| Menu rows | "Overview" first, a separator, then `.cfg-grp` groups: a `.cfg-subhead` button (`aria-expanded`, `aria-controls`) over `.cfg-page` rows. The active row has `--surface-2` fill, weight 600 and a 2 px gold marker; the group holding it is lit | `console.css:876-897`; `app.js:2911-2923`, `app.js:2940-2942` |
| Rail button | `.cfg-rail-btn`: 26 px square, `--text-muted`, hover `--hover`; `title` and `aria-label` both say the action it will perform ("Collapse" / "Expand the Settings menu"); it is not also an `aria-pressed` toggle | `console.css:899-903`; `app.js:2975-2985` |
| Rail | `.cfg.rail`, above 900 px only: 52 px icon column, titles and labels hidden, group headings become hairlines, and the page's own tab bar / segmented control comes back. The state is kept per browser under `veyrs.cfg.rail` | `console.css:906-921`; `app.js:2891`, `app.js:2928-2930` |
| `.cfg-body` | Holds the page. Its `.page-head` loses the band; for a `flat` item (Administration, whose tabs are all menu rows) `data-subnav` hides the page's own tab bar and segmented control | `console.css:922-928`; `app.js:2945` |
| `.cfg-cards` | Hub cards on `#/settings`, `auto-fill` min 280 px, gold icon tile, in the same groups as the menu | `console.css:929-942`; `app.js:3012-3032` |
| Mobile | Under 900 px: one column, the menu becomes a collapsible panel opened by `.cfg-menu-btn` (`aria-expanded`, `aria-controls`) | `console.css:955-964`; `app.js:2932-2933`, `app.js:2955-2960` |
| Tests | `test_console_configure_frame.py` (14 tests): the group holds the setup pages, every hidden tab has a menu entry, the tab bar is hidden only where the menu replaces it, one sidebar link, `render()` draws into the frame, the hub lists the same pages, shared visibility filter, breadcrumb, tokens only, the rail brings the tabs back, one level of rows with icons, only a flat page hides its tab bar, every Administration tab has a title and description, sections reach the hub and the breadcrumb | `tests/test_console_configure_frame.py:37-145` |

Status: Verified (structure, by code and tests); visual layout not observed in a browser.

### 7.8 Login

Two columns, `1.2fr 1fr`. The left hero is always midnight (`--hero-*`, the lockup `veyrs-logo-on-dark-gradient.png` at 248 px and at most 70 %, a 40 px grid texture, a gold hairline); the right form follows the theme and uses 38 px inputs. Under 1000 px it is one column and the "V E Y R S" key descriptions are hidden (`console.css:1299-1335`, `index.html:25-87`).

### 7.9 Page help (0.91.0)

| Aspect | Behaviour | Evidence |
|---|---|---|
| Content | `PAGE_HELP` maps a route to three strings: purpose, what you'll find, what you can do. Administration is keyed per tab (`admin:<tab>`); module pages are in the same table | `app.js:995-1413` |
| Where | Every page with an entry, the page of one record included (0.128.0): `pageHelpKey()` gives `<route>:item` for a path with a second part | `app.js:1533` |
| Markup | `decoratePageHelp()` adds a `.page-help` span right after the page `h1` (not inside it, because the `h1` text feeds the tab title, crumbs and export titles): a `button.page-help-btn` with the drawn `info` icon, `aria-label="About this section"`, `aria-controls` pointing at the panel and `aria-expanded="false"`, and a `span.page-help-pop` with `role="group"` holding a `dl` (Purpose, What you'll find, What you can do) and the link *Open the manual of this screen* (0.128.0) | `app.js:1542` |
| When | Runs with the table fitter on every change to `#view` and on resize, so module pages that render later get it too | `app.js:854-862` |
| Opening | The panel shows on hover and on keyboard focus (`:hover`, `:focus-within`); a click or tap toggles `.open` and `aria-expanded` to pin it; a click elsewhere or Escape closes pinned panels, and Escape also blurs the button | `console.css:799`; `app.js:1475-1485` |
| Look | 24 px round button in `--text-secondary`, `--link` on hover or when open, a 2 px `--link` focus-visible outline; the panel is `--surface-raised` with a strong border and `--shadow-md`, 12.5 px text, uppercase 11 px terms, at most 400 px wide, z 60. Under 640 px it is fixed under the top bar across the screen; it is hidden in print | `console.css:786-805` |
| Guard | Every menu and Settings path (core `NAV` and every module's `registerModule` nav) must have an entry | `tests/test_page_help_0910.py` |

The texts are English only; the other console languages show them in English (CHANGELOG 0.91.0).

## 8. Layouts and breakpoints

| Query | Effect | Lines |
|---|---|---|
| `max-width: 640px` | KPI strip two columns; filters wrap; key/value editors and `dl.kv` stack; stat value 22 px; page title 19 px; search shortcut hidden; modals full screen; toasts full width; page-help panel fixed | `console.css:1363-1377`, `console.css:101-104`, `console.css:1814-1820`, `console.css:1679-1681`, `console.css:804` |
| `max-width: 767px` | Sidebar becomes a modal drawer (`min(280px, 86vw)`, z 50, scrim z 49, out of the tab order when closed) | `console.css:1525-1539` |
| `min-width: 768px` | Icon rail layout available (`.shell.rail`, 60 px); sidebar z 40 | `console.css:1338-1352`, `console.css:1542` |
| `768px`–`1199px` | Rail is the default; "Expand" lays the full sidebar over the page (`.shell.peek`) | `console.css:1545-1549` |
| `max-width: 900px` | Gutter 16 px; breadcrumbs hidden; search flexes; Settings menu collapses; guide chain and explainers stack | `console.css:1358-1362`, `console.css:955-964`, `console.css:207-210`, `console.css:250-254` |
| `max-width: 1000px` | Login single column; CVSS calculator stacks | `console.css:1329-1335`, `console.css:116` |
| `max-width: 1100px` | Cell bars narrow to 36 px; between 641 and 1100 px five KPI tiles sit as 3 + 2 | `console.css:1483`, `console.css:1490` |
| `max-width: 1200px` | `.span-4/5/7/8` become 6 columns | `console.css:1355-1357` |
| `min-width: 1200px` | Sticky table headers | `console.css:1754-1762` |
| `pointer: coarse` | Controls, nav rows, tabs and close buttons grow to 44 px (40 px for small buttons, segments, chips) | `console.css:1697-1712` |
| `forced-colors: active` | Skeleton text shows; div-drawn marks keep their fills; active markers, carets, selected controls, pills and the counter are drawn in system colours | `console.css:1250`, `console.css:1498-1503`, `console.css:1686-1694` |
| `prefers-reduced-motion: reduce` | Every transition and animation off; chart lines fully drawn | `console.css:1872-1875` |
| `print` | Page-help icon hidden | `console.css:805` |

Stacking order (z-index): bulk bar 20, top bar 30, sidebar 40 (768 px and up), drawer scrim 49, drawer and peek sidebar 50, modal and page-help panel 60, account menu 70/71, palette 90, toast stack 110, tooltip and stale banner 120, skip link 1000.

## 9. Navigation and interaction patterns

| Pattern | Behaviour | Evidence |
|---|---|---|
| Routing | Hash routes `#/<name>/<part>?<query>`; `render()` calls `renderNav()`, closes the drawer, swaps `#view` (or the Settings frame body), then `enhancePage()`; default route is `#/dashboard`; a new page moves focus to its `h1`, a same-route refresh restores focus to the control that caused it | `app.js:3093-3169` |
| Structure | `NAV` defines six built-in groups: Overview, Work, Estate, Intelligence, Reporting and Settings (pinned to the bottom); optional modules add items or whole groups through `registerModule()` (Governance, Security operations, Exposure management, Application security; the first module to register a group names it). The sidebar, breadcrumbs, Settings frame and palette are all built from it | `app.js:2128-2246`, `app.js:17256-17275` |
| Accordion | Follows the page (0.50.4): only the group and item holding the current link are open, the group header lit; opening another folds the rest until the next navigation. Nothing persisted except the rail | `app.js:2414-2437`, `app.js:2492-2527` |
| Icon rail | `#rail-btn`: at 1200 px and wider it toggles `.rail`, stored in `veyrs.nav.rail`; between 768 and 1199 px the rail is the default and the button opens a temporary overlay ("peek") instead; `aria-expanded` follows the state | `app.js:2425`, `app.js:16078-16112` |
| Mobile drawer | Under 768 px `#menu-btn` (`aria-expanded`) opens the drawer: focus moves to the current link, the main area and skip link become `inert`; Escape, the close button, a click outside or navigating closes it and focus returns to the menu button | `app.js:16059-16077`, `app.js:16114-16129`; `index.html:107` |
| Palette | Ctrl/Cmd+K opens a combobox of screens, saved views, actions and live search results (not over an open dialog, not on the login screen) | `app.js:16442`, `app.js:16600-16655` |
| Row navigation | `tr.clickable` rows are focusable and open the detail view on click, Enter or Space (one delegated key handler, only when the row itself has focus) | `app.js:656`, `app.js:2645-2652` |
| Skip link | "Skip to main content" is the first tab stop; it moves focus to `main#view` by script, because the fragment is the router | `index.html:91`; `app.js:2654-2661`; `console.css:763-765` |
| Entry animation | Views rise 4 px and fade over 220 ms; none on a same-route refresh | `console.css:768-770`, `console.css:1653` |

Motion budget: 160 ms eases on state change, 220 ms view entry, 0.9 s line draw, 1.4 s skeleton shimmer, modal fade and lift, toast slide. `@media (prefers-reduced-motion: reduce)` disables every transition and animation and shows chart lines fully drawn (`console.css:1872-1875`).

## 10. Interface states

| State | Treatment | Evidence |
|---|---|---|
| Default / hover / active / focus / disabled (buttons) | Hover fills `--hover` with `--hover-ink` text (`.btn-danger` stays red); active translates 1 px; disabled 45 % opacity and `not-allowed`; focus uses the token file's 2 px `:focus-visible` outline | `console.css:589-606`; `veyrs-tokens.css:191-194` |
| Focus (fields) | Border to `--primary` plus `--ring`; outline removed | `console.css:582` |
| Selected | Option `.opt.on`, chip `.chip-on`, segment `.active`, tab `.active`, checked label tint, nav `.active` | see 7.1-7.3 |
| Loading | Skeleton, `aria-busy`; same-route refresh dimmed | 7.5 |
| Empty | `.empty` or `.not-configured`; list views pick between them on whether a filter is applied | `app.js:4297-4300` |
| Error | `.form-error`, error toast (stays until dismissed), failure page with Retry, 403 page | 7.5 |
| Partial / scoped | `.scope-banner` (`role="status"`) names a narrowed view | `console.css:160-169` |
| Chart without data | A sentence explaining why ("Every bucket is empty — nothing to plot."), never an empty chart | `app.js:1578` |

## 11. Sources

- `frontend/console/console.css` (2,512 lines), `frontend/console/app.js` (15,958 lines), `frontend/console/index.html` (185 lines), `frontend/console/theme-boot.js`: every line reference above.
- `site/static/veyrs-tokens.css`, `frontend/console/fonts/README.txt`, `backend/veyrs/api/v1/auth.py`.
- Tests: `tests/test_console_design_system.py`, `tests/test_console_redesign_0380.py`, `tests/test_console_configure_frame.py`, `tests/test_console_keyboard_a11y.py`, `tests/test_console_layout_classes.py`, `tests/test_page_help_0910.py`.
