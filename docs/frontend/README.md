---
title: Frontend architecture
purpose: Explain how the VEYRS console and the two static sites are built, served, cached and secured, so an engineer can change or deploy them without surprises.
scope: Files, serving model, caching, CSP, libraries and guard tests of the console (frontend/console) and the two site builders; per-screen behaviour is in console.md and the site builders are detailed in sites.md.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [frontend/console/index.html, frontend/console/app.js, frontend/console/console.css, infrastructure/nginx-veyrs-console.conf, docker/console.conf, docker/Dockerfile, site/build.py, site/web/build_web.py, tests/test_console_redesign_0370.py, tests/test_phase31_console_wiring.py, tests/test_page_help_0910.py, install.sh]
related: [frontend/console.md, frontend/sites.md, DESIGN_SYSTEM.md, DEPLOYMENT.md, ARCHITECTURE.md, SECURITY.md]
---

# Frontend architecture

VEYRS has three browser-facing surfaces. None of them uses a JavaScript framework, a bundler or a package manager.

| Surface | Source | What it is | Rendered by |
|---|---|---|---|
| Console | `frontend/console/` | The single-page management UI operators sign in to | The browser, at run time (vanilla JS) |
| Docs Center | `site/build.py`, `site/static/` | The one documentation site: every Markdown file under `docs/` as static HTML plus a client-side search, served under `/docs-center/` of the product-site host | Python, at build time |
| Product site | `site/web/build_web.py` | Product pages (Overview, Capabilities, Architecture, Security, Download); its documentation links open the Docs Center. Only the `--public` build adds a documentation hub and the two manuals, linked to the public mirror | Python, at build time |

The console is the only surface that talks to the API. Both sites are plain HTML that is rebuilt into a document root on each node.

## The console in one page

| File | Lines | Role |
|---|---|---|
| `frontend/console/index.html` | 185 | Login form, application shell (sidebar, top bar with the account menu, `#view`), toast stack, modal root. No inline script and no inline event handler. |
| `frontend/console/theme-boot.js` | 33 | Head script (0.45.0): sets `data-theme`, `data-theme-pref` and `data-style` before the first paint (external because the CSP has no inline script). |
| `frontend/console/app.js` | 15,958 | The core application: API client, router, navigation, 29 core routes and two redirects (`workflows`, `configure`), chart renderers, dialogs, the *About this section* help texts (`PAGE_HELP`, 0.91.0), the module loader `registerModule()`. One file, `'use strict'`. |
| `frontend/console/console.css` | 2,512 | Design system: tokens for two themes and four styles (0.48.0), shell, components, responsive rules. |
| `frontend/console/modules/` | 21 `.js`, 18 `.css` | Optional-module screens (0.47.0); the loader fetches `/modules/<asset>?v=<version>` only for enabled modules (`app.js:15516`). |
| `frontend/console/i18n/` | `de`, `en`, `es`, `fr`, `it` | Console string catalogs (0.47.0; Romansh withdrawn in 0.48.0). |
| `frontend/console/fonts/` | 6 woff2 + licences | Inter (400, 500, 600, 700) and JetBrains Mono (400, 500), Latin subsets, served from the console's own origin. |

The stylesheet `veyrs-tokens.css` and every image (`veyrs-favicon.png`, `veyrs-logo-on-dark-gradient.png`, `veyrs-mark-gradient.png`) come from `/static/`, which is **not** part of `frontend/console/`: they live in `frontend/brand/`; see [Where `/static/` comes from](#where-static-comes-from).

### No build step, no libraries

- There is nothing to compile. The files in `frontend/console/` are the files nginx serves.
- There are no runtime dependencies. The header of `app.js` states the reason: a vulnerability-management console should not ship a dependency tree that its own SCA would have to flag.
- Charts (`trendChart`, `donut`, `stackBar`, ...) are hand-written SVG/HTML strings; icons are the `ICONS` map of inline SVG paths. Nothing is fetched from another origin.
- The console loads no third-party font, script or style. The self-hosted fonts exist so that `font-src 'self'` holds.

> [!NOTE]
> The product site and the Docs Center copy these same font files at build time (the repository holds one copy). Only a product-site build with `--webfonts google` links Google Fonts, for a host whose CSP does not yet admit `font-src 'self'`. See [sites.md](sites.md#known-differences-between-the-sites).

### Single page, hash routing

`index.html` is the only page. `app.js` registers one handler per top-level route (`route('findings', ...)`) and re-renders `#view` on every `hashchange`. An address such as `#/admin?tab=users` is route `admin`, query `tab=users`; `#/findings/<uuid>` is route `findings` with one extra path part (the detail view). Details are in [console.md](console.md#router).

State lives in three places only: JS module variables (current route, caches), `localStorage` (session and preferences, listed in [console.md](console.md#browser-state)) and the DOM. There is no client-side data store; every view fetches what it shows.

## How it is served

### Host install (native, `install.sh`)

nginx serves a **copy** of `frontend/console/` from `/var/www/veyrs-console` (`root`, `infrastructure/nginx-veyrs-console.conf:23`). `git pull` does not update it. `install.sh` (every run, upgrades included) copies `app.js`, `console.css`, `index.html` and `theme-boot.js`, the `fonts/` directory, the `modules/` and `i18n/` trees (replaced whole, so a removed asset disappears) and the brand files of `frontend/brand/` into `<console dir>/static/` (`install.sh:1499-1533`). It writes its own vhost for this host only when none exists yet (`install.sh:1542-1552`). Re-run the installer, or the console update in Software update, rather than copying files by hand: a hand copy of the three classic files leaves `theme-boot.js`, `modules/` and `i18n/` stale. Check a node with:

```bash
md5sum /opt/veyrs/frontend/console/app.js /var/www/veyrs-console/app.js     # must match
grep -o 'app.js?v=[0-9]*' /var/www/veyrs-console/index.html
ls /var/www/veyrs-console/fonts /var/www/veyrs-console/modules /var/www/veyrs-console/i18n
```

The shipped reference vhost (`infrastructure/nginx-veyrs-console.conf`) also has:

| Location | Behaviour | Source |
|---|---|---|
| `/` | `try_files $uri $uri/ /index.html; expires -1;` so any unknown path serves the SPA and `index.html` is never cached | `:44-47` |
| `/fonts/` | `expires 30d` | `:50-52` |
| `/modules/`, `/i18n/` | `expires 7d`; a missing file is a plain 404, never the `index.html` fallback | `:57-64` |
| `/static/` | `alias /var/www/veyrs/static/`; `expires 1h` (the vhost `install.sh` generates serves `/static/` from the console directory instead, `install.sh:1619-1626`) | `:77-82` |
| `/api/` (and the legacy Sentinel feed URL, proxied with `access_log off`) | Reverse proxy to the API on `127.0.0.1:8000`, `proxy_read_timeout 300s`, `client_max_body_size 128m` | `:87-104` |
| `= /documentation` | `302` to the Docs Center under `/docs-center/` of the product-site host (the console never links to `/`, which on this host is the console itself) | `:70-72` |
| `/healthz` and `/readyz` (regex location) | Proxied to the API with `Cache-Control: no-store`, the server headers repeated | `:106-117` |

The API is therefore **same-origin** with the console: the browser never makes a cross-origin authenticated request and no CORS configuration is required for this deployment.

### Container install (Docker Compose)

The `console` image target (`docker/Dockerfile`) is `nginx:1.28-alpine` running as uid 101 on port 8080 (and, since 0.57.0, 8443 inside the container once a tested web certificate is loaded by `docker/console-tls-watch.sh`). It copies `frontend/console/` to `/usr/share/nginx/html/`, copies `frontend/brand/logo/` and `frontend/brand/veyrs-tokens.css` into `/usr/share/nginx/html/static/`, and uses `docker/console.conf`. Differences from the host vhost (all documented in the file): no `Strict-Transport-Security` header (the stack terminates plain HTTP), `/static/` is a real directory instead of an alias, the API upstream is re-resolved through Docker DNS (`resolver 127.0.0.11 valid=10s`), `/docs` and `/redoc` are proxied (they only exist outside production), and `/metrics` is deliberately not proxied (`return 404`).

### Where `/static/` comes from

| Install | `/static/` content | Consequence |
|---|---|---|
| Host, vhost generated by `install.sh` | `<console dir>/static/`, filled by `install.sh` from `frontend/brand/` on every run | No cross-vhost dependency |
| Host, shipped reference vhost | `alias /var/www/veyrs/static/`: the **Docs Center** document root (the tree the product-site vhost serves under `/docs-center/`). `site/build.py` does a wholesale `copytree` of `site/static/` into `<out>/static/` | A console on a node whose Docs Center has never been built has no `veyrs-tokens.css`: every colour token resolves to its default and the theme looks broken. Build the Docs Center first. |
| Container | Brand files baked into the console image | No cross-vhost dependency |

## Cache busting

`index.html` names its assets with a version query: `/theme-boot.js?v=3`, `/static/veyrs-tokens.css?v=2`, `/console.css?v=61`, `/app.js?v=128` (`index.html:16-20,183`; at 0.39.1 they were `v=21` and `v=47`). The number is bumped by hand in the same commit that changes the asset. Because `index.html` itself is served with `expires -1` (`Cache-Control: no-cache`), a deploy is visible on the next page load. Before 0.37.0 the page was served with only `Last-Modified`, browsers cached it for days and a bumped `?v=` was invisible; the comment in both vhosts records this. `expires`, not `add_header`, is used on purpose: an `add_header` inside a location drops every server-level security header, the CSP included.

Fonts are not versioned (`expires 30d`, stable file names). `/static/` assets live one hour.

## Content-Security-Policy and what it forces

Both vhosts send the same policy (`infrastructure/nginx-veyrs-console.conf:36`, `docker/console.conf:48`):

```text
default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;
font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'
```

along with `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and `Permissions-Policy: geolocation=(), microphone=(), camera=()` (plus HSTS on the host vhost only).

Rules that follow for anyone editing the console:

1. **No inline script and no `on*=` attribute.** Clicks are wired by `addEventListener`, by element id after `innerHTML`, or by one delegated listener keyed on `data-act` / `data-*` attributes (the `ACTIONS` table). `grep -c 'onclick="' frontend/console/app.js` is `0`.
2. **Inline `style=` is allowed** (`style-src 'unsafe-inline'`) and is used for small layout values; colours should still come from tokens (`tests/test_console_design_system.py`).
3. **Same origin only.** `connect-src 'self'`: the console can only call `/api/v1`. Any link out (`target="_blank" rel="noopener"`) is a navigation, not a fetch.
4. **Images:** `data:` URIs are allowed, remote images are not.
5. **Escaping.** Every dynamic value goes through `esc()` before being placed in a template string that is assigned to `innerHTML` (271 `innerHTML` occurrences in `app.js` at 0.93.0). The one place in `app.js` that injects server HTML unescaped is the TOTP QR code (`r.qr_svg`, `app.js:11271`), produced by the API. The module scripts (387 `innerHTML` occurrences) are outside this page: their escaping is not covered here.

## Security-relevant behaviour

- The access token, refresh token, permission list and organization slug are kept in `localStorage` (`veyrs.at`, `veyrs.rt`, `veyrs.perms`, `veyrs.org`). That is readable by any script on the origin; the CSP above is the mitigation.
- Authorisation is **never** decided in the browser. `can(perm)` only decides what to *offer*; every API call is checked server-side and a refused call renders "Access denied" (see [console.md](console.md#error-handling)).
- The console clears its session on a `401` that survives a token refresh, then shows the sign-in page.

## Guard tests

| Test | What it keeps true |
|---|---|
| `tests/test_phase31_console_wiring.py` | Every top-level selector wired by `on()` exists in `index.html`; `boot()` is the last statement; no direct top-level `.onclick =` on a possibly missing node |
| `tests/test_console_layout_classes.py` | Every CSS class the JS emits is styled; layout primitives exist |
| `tests/test_console_redesign_0370.py` | `expires -1` and no `add_header` in `location /` of all vhosts; fonts present, declared and installed; no font from another origin |
| `tests/test_console_design_system.py`, `test_console_redesign_0380.py` | Both themes define the full token set; no colour literal outside token blocks; one drawn icon per nav group |
| `tests/test_console_configure_frame.py`, `test_console_nav_pin_bottom.py` | Settings (Configure until 0.49.0) is the only pinned group, with Jobs as an icon beside it; every tab a Configure page hides has a menu entry; sidebar and frame share `navShown` |
| `tests/test_console_readability_0391.py` | (0.39.1) dates use no-break spaces; asset criticality never uses a severity class; policy JSON is rendered as text; the export guard admits `.woff2` only under `frontend/console/fonts/` |
| `tests/test_console_dialog_payloads.py` | Each create dialog sends a body the API schema accepts (for example `accept-risk` sends `reason`/`until` in the query string) |
| `tests/test_console_docs_link.py`, `test_console_vhost_names.py` | The Documentation link targets the `/documentation` redirect; the vhost answers to every host name the proxy forwards |
| `tests/test_phase42_console_screens.py` | Asset sources and Import teams are registered, in the sidebar, gated on the right permission family, and call routes that exist |
| `tests/test_page_help_0910.py` | (0.91.0) every menu and Settings path, core and module, has an *About this section* entry in `PAGE_HELP` |

## Deployed state observed on 2026-11-17

This section is a dated observation of release 0.39.1, kept as history. On 2026-11-17 both application nodes served `frontend/console` files that were **identical to each other** (`app.js` md5 `518b361b278245175c86711eeb887abc`, `index.html` references `app.js?v=47`, `console.css?v=21`). They were also **identical to the source copy of that date**, release 0.39.1 (`ab8103e`): same `app.js` md5, same `?v=` numbers. 0.39.1 added no-break dates, a neutral asset-criticality pill (`critPill`), readable escalation ladders and assignment conditions on the Policies page (`ladderSteps`, `matchChips`) and a collapsible Configure menu rail (`veyrs.cfg.rail`); see [console reference](console.md#changes-in-0391). The 0.39.0 file (md5 `2ed290a9fa3207132a28f0542f126e7d`, `?v=46`, `?v=20`) was no longer deployed.
