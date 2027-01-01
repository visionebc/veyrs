---
title: Console accessibility status
purpose: State what accessibility support the console implements today, with evidence, the measured contrast of its two themes, and the open issues against WCAG 2.2 AA.
scope: The console in frontend/console/ at 0.91.0 (current style, both themes); it is a code and calculation review, not an audit with assistive technology, and it does not cover the documentation portal, the product site or the Atlas, Mono and Sentinel style layers.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [frontend/console/console.css, frontend/console/app.js, frontend/console/index.html, site/static/veyrs-tokens.css, tests/test_console_contrast.py, tests/test_console_keyboard_a11y.py, tests/test_console_redesign_0450_charts.py]
related: [design/console-ui.md, DESIGN_SYSTEM.md, BRAND.md]
---

# Console accessibility status

The console implements a keyboard and semantics baseline: dialog focus handling with an inert page behind, live regions, a skip link, the tab pattern, focusable list rows, a modal mobile drawer, reduced motion, forced-colours rules, 44 px touch targets on coarse pointers and text alternatives for charts. Every text token and every pill holds 4.5:1 in both themes, and form-field boundaries hold 3:1. The issues still open are listed in section 3. Nothing here was tested with a screen reader or in a browser; every statement is read from the code or computed. The target is WCAG 2.2 level AA.

## 1. What is implemented

| Area | Implementation | Evidence | Status |
|---|---|---|---|
| Document language and title | `<html lang="en">`; `document.title` becomes "Page title · VEYRS Console" after each render | `index.html:2`; `app.js:2663-2668` | Implemented |
| Landmarks | `aside` sidebar, `nav` "Main" and "Settings", `header` top bar, `nav` "Breadcrumb", `main#view`, search form with `role="search"`; the account is a menu button (`aria-haspopup="menu"`) in the top bar with `menuitem` / `menuitemradio` entries | `index.html:90-164` | Implemented |
| Focus indicator, controls | Token file: `:where(a, button, input, select, textarea, [tabindex]):focus-visible` draws a 2 px outline with 2 px offset in `--focus-ring` (8.19:1 dark, 5.79:1 light on `--surface`) | `veyrs-tokens.css:191-194` | Implemented |
| Focus indicator, fields | `outline: none` is set on fields (it beats the zero-specificity `:where` rule) and replaced by a `--primary` border plus a 3 px `--ring` halo on `:focus` | `console.css:575-582` | Implemented |
| Focus after navigation | A new page moves focus to its `h1` (`tabindex="-1"`, no ring); a same-route refresh returns focus to the control that caused it; `scroll-padding` keeps focus clear of the sticky top bar and bottom bars | `app.js:3117-3122`, `app.js:3076-3090`; `console.css:1517-1520` | Implemented |
| Modal dialogs | `role="dialog"`, `aria-modal="true"`, `aria-labelledby`; the first field or action receives focus; Escape closes the topmost dialog only; Tab and Shift+Tab cycle inside it; the shell is `inert` while any dialog is open; focus returns to the opener on close; an invalid field gets `aria-invalid` and the focus before anything runs; a refusal is shown inside the dialog with `role="alert"` | `app.js:407-466` | Implemented |
| Command palette | `role="dialog"` `aria-modal`, input `role="combobox"` with `aria-expanded`, `aria-controls` and `aria-activedescendant` following the highlighted option, results `role="listbox"` / `role="option"` / `aria-selected`; arrows, Enter, Escape | `app.js:16550-16556`, `app.js:16600-16615` | Partial (section 3, item 2) |
| Live regions | Toasts use two regions: errors in `#toast-alerts` (`role="alert"`) stay until dismissed and carry a named Dismiss button; other toasts in `#toast-status` (`role="status"`, polite) leave after 4 s, paused while hovered or focused. Scope banners use `role="status"`; the stale-version banner `role="alert"` | `index.html:179-182`; `app.js:352-381`, `app.js:119`, `app.js:3379` | Implemented |
| Reduced motion | `prefers-reduced-motion: reduce` removes every transition and animation and shows chart lines fully drawn | `console.css:1872-1875`, `console.css:2020-2023` | Implemented |
| Forced colours | Skeleton text shows; div-drawn chart marks, swatches and pill dots keep their fills and tracks get a system-text border; active nav, tab, Settings and theme markers, carets, selected segments, chips, options, palette rows and theme cards are drawn in the system highlight colour; pills get a system-text border; the counter uses the system highlight pair | `console.css:1250`, `console.css:1498-1503`, `console.css:1686-1694`, `console.css:2024-2026` | Implemented |
| Colour is not the only signal | Severity and state pills carry the word; severity pills add a dot; donut, split and ranked charts print a label and number per mark; a `delta` adds screen-reader text "(improved)" or "(worse)"; the meter has `role="img"` and an `aria-label` with the percentage | `console.css:1076-1078`; `app.js:1654-1662`, `app.js:1902` | Implemented |
| Chart alternatives | `chartData()` adds a "Show data" disclosure with every bucket as a table; composition, sparkline, ring, donut and meter carry `role="img"` and an `aria-label`; trend and flow buckets are one roving tab stop (arrow keys, Home, End) with the same tooltip on focus as on hover | `app.js:1888-1894`, `app.js:1616`, `app.js:1650`, `app.js:1686`, `app.js:1866`, `app.js:1809`, `app.js:2006`, `app.js:1742-1744`, `app.js:2743-2749` | Implemented |
| Disclosures | Explainers, "More" for long descriptions, the Settings menu button and group headings, nav groups and the nav sub-page toggles use `aria-expanded` (and `aria-controls` where there is a target); focusing a link inside a folded description unfolds it | `app.js:536`, `app.js:2688-2699`, `app.js:2932`, `app.js:2921`, `app.js:2523`, `app.js:2506` | Implemented |
| Current page | Active nav items, sub-items, Settings rows, the Settings link and the breadcrumb leaf use `aria-current="page"`, one per nav | `app.js:2489`, `app.js:2513-2519`, `app.js:2906`, `app.js:2586` | Implemented |
| Pressed state | The time-range segmented control and the quick-filter chips use `aria-pressed`; the Settings rail button is not a toggle, its name follows the state | `app.js:3586`, `app.js:10543`, `app.js:2975-2982` | Implemented |
| Names for icon-only controls | Drawer close, sidebar rail, menu, notifications (the unread count is in the name), Dismiss and modal close carry `aria-label`; decorative SVGs are `aria-hidden` | `index.html:98-119`; `app.js:3395-3398`, `app.js:364`, `app.js:400` | Implemented |
| Table selection | Each row checkbox is named after its row ("Select <row>"), the header box "Select all on this page"; each sits in a 32 px hit area | `app.js:624-628`; `console.css:1769-1771` | Implemented |
| Loading | The text "Loading…" stays in the DOM; `#view` gets `aria-busy` while a route renders | `console.css:1238-1239`; `app.js:3140` | Implemented |
| List rows | `tr.clickable` has `tabindex="0"`; Enter or Space on the focused row opens the record exactly as a click; focus shows a 2 px inset ring in `--focus-ring` | `app.js:656`, `app.js:2645-2652`; `console.css:1057-1059` | Implemented |
| Tabs | `.tabs` bars get `role="tablist"`, `role="tab"`, `aria-selected` and a roving `tabindex` with Left/Right/Home/End after every render | `app.js:2608-2643` | Implemented |
| Skip link | "Skip to main content" is the first tab stop of the shell, visible on focus; it moves focus to `main#view` (`tabindex="-1"`) by script because the fragment is the router | `index.html:91`, `index.html:164`; `console.css:763-765`; `app.js:2654-2661` | Implemented |
| Mobile drawer | Under 768 px the sidebar is a modal drawer: `visibility: hidden` when closed (out of the tab order and the accessibility tree), the menu button carries `aria-expanded`, opening moves focus to the current link and makes the main area `inert`, Escape or the close button closes it and returns focus to the menu button | `console.css:1525-1539`; `app.js:16059-16077`, `app.js:16124-16128`; `index.html:107` | Implemented |
| Touch targets | Under `pointer: coarse` buttons, fields, nav rows, tabs, close buttons and toggles grow to 44 px (small buttons, segments and chips 40 px), checkboxes to 22 px | `console.css:1697-1712` | Implemented |
| Page help (0.91.0) | The ⓘ after each page title is a `button` named "About this section" with `aria-controls` pointing at a `role="group"` panel, which ends with a link to the manual (0.128.0); the panel shows on hover and on keyboard focus, a click pins it and sets `aria-expanded`; Escape or a click elsewhere closes it, and Escape also blurs the button (focus moves to the document); the button has a 2 px focus-visible outline | `app.js:1542`; `console.css:789-799` | Implemented |
| Zoom and reflow | Layout is fluid with `minmax` grids, a drawer under 768 px and single-column layouts under 640 px; the viewport meta does not disable zoom | `console.css:1363-1377`; `index.html:5` | Implemented |

## 2. Measured contrast

Method: WCAG 2.x relative luminance computed with a short Python function over the hex values of the console's theme blocks, including the later override blocks (`console.css:1404-1437`, `console.css:1513-1514`), with the token file for the values `console.css` does not redefine (the dark `--veyrs-ai` and `--veyrs-accepted-risk`). Tinted pills are composited as `p x colour + (1 - p) x surface` with the tint percentages of the pill rules (`console.css:1079-1091`, 13 % or 14 %). Normal text needs 4.5:1, large text (24 px, or 18.66 px bold) 3:1, non-text user-interface parts 3:1. Computed on 2026-12-20 for the `current` style; values rounded to two decimals. `tests/test_console_contrast.py` recomputes the text tokens and the tinted pills from the first two theme blocks and fails below 4.5:1; `tests/test_console_redesign_0450_charts.py` covers the light severity-text overrides.

### 2.1 Text and interaction

| Pair | Midnight (dark) | Porcelain (light) | AA normal text |
|---|---|---|---|
| `--text` on `--background` | 16.25 | 16.61 | Pass / Pass |
| `--text` on `--surface` | 15.54 | 18.26 | Pass / Pass |
| `--text` on `--surface-2` | 14.44 | 17.04 | Pass / Pass |
| `--text-secondary` on `--background` | 7.63 | 5.75 | Pass / Pass |
| `--text-secondary` on `--surface` | 7.30 | 6.32 | Pass / Pass |
| `--text-secondary` on `--surface-2` | 6.78 | 5.90 | Pass / Pass |
| `--text-secondary` on `--surface-raised` (page-help panel, menus) | 6.42 | 6.32 | Pass / Pass |
| `--text-muted` on `--background` | 5.51 | 4.61 | Pass / Pass |
| `--text-muted` on `--surface` | 5.27 | 5.07 | Pass / Pass |
| `--text-muted` on `--surface-2` | 4.89 | 4.73 | Pass / Pass |
| `--link` on `--background` | 8.56 | 6.31 | Pass / Pass |
| `--link` on `--surface` | 8.19 | 6.94 | Pass / Pass |
| `--primary-contrast` (white) on `--primary` (primary button, selected option, chip, palette row) | 4.73 | 5.79 | Pass / Pass |
| `--hover-ink` on `--hover` (row, menu, tab or button under the pointer) | 4.95 | 4.95 | Pass / Pass |
| `--nav-text` on `--nav-bg` | 8.80 | 9.27 | Pass / Pass |
| `--nav-text-active` on `--nav-bg` | 17.90 | 17.51 | Pass / Pass |
| `--veyrs-danger` on `--surface` (error text, destructive button) | 5.70 | 6.24 | Pass / Pass |

### 2.2 Pills (11 px, normal text)

Each pill is the severity or state colour as text on its own tint. One theme-specific override: in dark the critical, failed and expired text is mixed 78 % with white (`console.css:1383`). Values are on `--surface` / on `--surface-2`.

| Pill | Midnight (dark) | Porcelain (light) | AA |
|---|---|---|---|
| Critical (`.sev-critical`) | 6.25 / 5.75 | 4.98 / 4.67 | Pass / Pass |
| High (`.sev-high`) | 6.08 / 5.56 | 5.14 / 4.82 | Pass / Pass |
| Medium (`.sev-medium`) | 7.42 / 6.77 | 4.91 / 4.60 | Pass / Pass |
| Low (`.sev-low`) | 5.41 / 4.95 | 4.91 / 4.61 | Pass / Pass |
| Informational (`.sev-informational`) | 5.07 / 4.64 | 4.95 / 4.65 | Pass / Pass |
| Remediated and good states (`.st-remediated`...) | 6.03 / 5.51 | 4.89 / 4.58 | Pass / Pass |
| Warning (`.st-warn`) | 7.59 / 6.92 | 4.98 / 4.67 | Pass / Pass |
| Accepted risk (`.st-accepted_risk`) | 5.66 / 5.18 | 4.97 / 4.65 | Pass / Pass |
| Failed, expired (`.st-failed`) | 6.34 / 5.84 | 5.07 / 4.75 | Pass / Pass |
| Running, leased (`.st-running`) | 5.51 / 5.04 | 4.95 / 4.64 | Pass / Pass |
| AI (`.pill-ai`) | 5.56 / 5.08 | 4.98 / 4.66 | Pass / Pass |
| Neutral, queued, cancelled (`--text-secondary` on `--surface-2`) | 6.78 | 5.90 | Pass / Pass |
| Asset criticality (`.pill.crit`): transparent fill, `--text-secondary` on `--surface` (low, medium) / `--text` on `--surface` (high, critical) | 7.30 / 15.54 | 6.32 / 18.26 | Pass / Pass |
| Known exploited (`.pill-kev`, white on solid critical; dark mixes 72 % critical with navy) | 5.51 | 6.24 | Pass / Pass |

The light theme overrides `--veyrs-accepted-risk` and `--veyrs-ai` (deeper violet, `#7738E4` / `#7637E1`, `console.css:537-538`) and the severity text `--veyrs-high`, `--veyrs-medium` and `--veyrs-warning` (`console.css:1434-1436`); the shared token file keeps its values.

### 2.3 Large text and non-text parts

| Element | Midnight | Porcelain | Requirement | Result |
|---|---|---|---|---|
| Stat value (26 px, 600) in `--veyrs-critical` / `warning` / `remediated` on `--surface` | 5.70 / 9.56 / 7.33 | 6.24 / 6.00 / 5.88 | 3:1 large text | Pass |
| Focus outline `--focus-ring` on `--surface` | 8.19 | 5.79 | 3:1 | Pass |
| `--primary` on `--surface` (selected border, active bar) | 3.93 | 5.79 | 3:1 | Pass |
| `--gold` marker on `--background` | 8.29 | 3.89 | 3:1 | Pass |
| `--border-input` on `--surface` / `--surface-2` (text field boundary at rest) | 3.61 / 3.35 | 3.57 / 3.33 | 3:1 for a control boundary | Pass |
| `--border` on `--surface` (hairlines, panel edges) | 1.22 | 1.26 | decorative | n/a |

## 3. Open issues

Ordered by impact on a user. Everything not listed here is in section 1.

| # | Issue | Evidence | Severity | Success criterion |
|---|---|---|---|---|
| 1 | The command palette input removes its focus outline (`.pal input:focus { outline: none; }`) with no replacement; the input is the only field of an open palette, so focus is never elsewhere, but nothing draws it | `console.css:334` | Low | 2.4.7 |
| 2 | Donut and small bar charts have no focusable marks and no "Show data" table; their numbers are in the legend text beside them, which is the keyboard and screen-reader route | `app.js:1851-1866`, `app.js:1575` | Low | 2.1.1 |
| 3 | With a fine pointer, targets are 28 to 32 px high (buttons, icon buttons, nav rows 30 px); above the 24 px minimum, below the 44 px guideline (coarse pointers get 44 px, section 1) | `console.css:589-619`, `console.css:667-668` | Low | 2.5.8 (met) |
| 4 | Font sizes are px, not rem: browser zoom works, but a "text only" size preference does not scale the interface | `console.css:553` | Low | 1.4.4 |
| 5 | The active sidebar item is distinguished by fill, weight 600 and a 2 px gold marker (3.89:1 in light) as well as `aria-current`; the marker alone is thin | `console.css:673-677` | Low | 1.4.1 |
| 6 | Escape on the page-help button blurs it, so focus moves to the document rather than staying on the button | `app.js:1481-1485` | Low | 2.4.3 |

## 4. How to keep it from regressing

- `tests/test_console_contrast.py` computes WCAG ratios from the token values (text tokens on every surface, primary button, every tinted pill on `--surface` and `--surface-2`, the known-exploited pill, and that queued and cancelled pills are styled) and fails below 4.5:1. `tests/test_console_keyboard_a11y.py` pins the row, tab, skip-link and rail-button behaviour, the styled job-state pills, the cache-busters and the console CSP in the source. `tests/test_page_help_0910.py` pins a help entry for every menu page. None of them runs a browser.
- A colour change is checked by the first test; pills count as normal text. Section 2 can be regenerated with the same method.
- New interactive elements need a native control (`button`, `a`) or a role, a key handler and an accessible name. Rows that navigate should contain a real link.
