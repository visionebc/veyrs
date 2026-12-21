---
title: Testing guide
purpose: Operator and developer guide to running, writing and verifying VEYRS tests, including the guardrail tests, console verification and post-deploy checks.
scope: The rules for testing a change, writing a test, the regression and mutation proof, flaky tests, console verification in a headless browser and deploy verification. How the suite is built (runner, test tooling, database, fixtures, markers, kinds, the guard inventory, documentation tooling) is in testing/strategy.md, coverage in testing/coverage-matrix.md, the critical flows in testing/critical-flows.md, and skips and defects in testing/known-issues.md; this page does not repeat them.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [scripts/test.sh, scripts/publish-sites.sh, frontend/console/app.js, tests/test_audit_rls.py, scripts/test-publish-github.sh, backend/veyrs/main.py, backend/veyrs/config.py, infrastructure/nginx-veyrs-web.conf]
related: [testing/strategy.md, testing/coverage-matrix.md, testing/critical-flows.md, testing/known-issues.md, DEVELOPMENT.md, CONTRIBUTING.md, DEPLOYMENT.md]
---

# Testing Guide

This guide covers how a change to VEYRS 0.93.0 is tested and verified: the rules, how to write a test and prove it, what to do with a flaky test, and how a change is verified in the browser and after a deploy. It is written for anyone who changes the code. Everything here was checked against the repository; where a step depends on tooling that is not in the repository, the guide says so.

## The short version

- **Always use `./scripts/test.sh`, never bare `pytest`.** The script points the suite at the separate `veyrs_test` database and a test Redis; bare `pytest` aborts in `tests/conftest.py` before any test runs. The test tooling comes from `requirements-dev.txt`, not the production lock ([Test strategy](testing/strategy.md#always-scriptstestsh-never-bare-pytest)).
- **Targeted by default.** Run only the test files for the code you changed. Run the full suite only when someone explicitly asks for it.
- **Every bug fix ships with a regression test.** Prove the test by mutation: revert the fix or break the code, watch the test go red for the right reason, then restore.
- **Guardrail tests are not negotiable.** The guard tests listed in [Test strategy](testing/strategy.md#the-guard-tests-and-what-they-protect) each encode an incident. Never loosen one to get green.
- **Green tests prove the code, not the deployment.** A console change is verified in a real headless browser. A deploy is verified with `/healthz`, `/readyz`, the commit on both nodes and the docroot fingerprints that `scripts/publish-sites.sh` prints.

## How the suite is built

The runner and what it exports, the test tooling, the test database and the guard that refuses anything else, the fixtures, `pytest.ini` and its one marker, the kinds of test with their counts, the guard inventory, the documentation scripts and how to run a targeted subset are described once, in [Test strategy](testing/strategy.md). The conditional skips are listed in [known issues](testing/known-issues.md#skips-and-conditional-tests). The last full run (2026-12-19, 0.90.1) is analysed in [Developer documentation: testing](dev/testing.md).

## Writing a test

1. Put it in the file of the feature it guards. If it encodes an incident that crosses features, create a topic file named after the guarantee.
2. Start the module with a docstring that says what is guaranteed and, for a regression, what broke.
3. Take `client` plus `org_a`/`admin_a` (and `org_b`/`admin_b` for any isolation claim). Never reuse another test's organisation.
4. Assert the behaviour a user or operator depends on: status code, response shape, the row that must or must not be visible. Do not assert implementation details.
5. Cover the failure shapes too: the 4xx for bad input, the 403 for a role without the permission, the 404 for another tenant's object.
6. Run the file with `./scripts/test.sh tests/<file>.py`, then mutate the code to prove the test bites (next section).

What a new route, table, setting, CLI command, module, unit or console screen must also touch (`LIST_ENDPOINTS`, `WRITE_PROBES`, the manuals the documentation guards read, the regenerated schema reference) is the table in [Development](DEVELOPMENT.md#adding-a-module-feature-component-or-integration). A security-relevant change names the test that proves the control still bites, and a default is never weakened to make a test pass ([Contributing](CONTRIBUTING.md#security-sensitive-changes)).

### Naming

- **Phase files.** Most modules are named after the development phase that introduced the feature: `test_phase<N>_<topic>.py`, for example `test_phase24_mfa.py` or `test_phase48_secret_vault.py`. The module docstring states what the phase guarantees.
- **Topic files.** Guards added after an incident are named after the guarantee, not the phase: `test_write_paths.py`, `test_audit_rls.py`, `test_cvss_official.py`, `test_docs_are_current.py`. Since 0.41.0 most new files carry the release that introduced them as a suffix (`test_background_jobs_0680.py`, `test_ticket_comment_threads_0870.py`); `test_fix_*.py` hold the 0.41.0 audit-round fixes and `test_mod_*.py` the optional feature modules.
- **Test functions state the guarantee.** `test_a_token_from_one_tenant_cannot_read_another` tells a reviewer what broke. `test_import_works` tells them nothing. [Contributing](CONTRIBUTING.md) makes this a rule.
- **Docstrings explain the incident.** When a test exists because something shipped broken, its docstring says what broke and when. Keep that habit.

## Bug fixes: regression test and mutation proof

Every bug fix ships with a regression test, and the test must be proven.

1. Reproduce the bug and note the exact error.
2. Write the smallest test that shows it. Run it on the unfixed code: it must fail, and the failure message must describe this bug, not an unrelated error.
3. Apply the fix. The test goes green.
4. **Mutation check:** revert the fix, or break the invariant the test claims to protect, and run the test again. It must go red for the right reason.
5. Restore the code and run the test once more. It must be green.
6. Run the targeted files around the change.

If the test stays green against the broken code, it is not a test of the fix. Rewrite it or delete it.

Two patterns in the repository are worth copying:

- **Refuse a vacuous pass.** `test_audit_rls.py` starts by asserting that the suite is not connected as a role that bypasses RLS. Without that, every isolation assertion after it would pass for the wrong reason. If your test can pass vacuously, add a precondition test like this.
- **Run a guard against a mutated copy.** `scripts/test-publish-github.sh` accepts `SCRIPT=/path/to/a/mutated/copy.sh` and runs its whole scenario set against that copy. The mutated copy must make cases fail.

## Guardrail tests

Guardrail tests encode incidents. Each one, what it reads and what it protects, is in [Test strategy: the guard tests](testing/strategy.md#the-guard-tests-and-what-they-protect); run the ones that touch the surface you change. Cutting a release (version in two places, CHANGELOG, the guard files, `scripts/ci.sh`, signing) is the [release process](operations/release.md).

## Flaky tests

The repository has no retry plugin, no `xfail` markers and no reruns, and it should stay that way. A test that passes and fails on the same code is a defect, either in the test or in shared state:

- **Suspect shared state first.** Run the failing file on its own. If it passes alone and fails in the suite, something earlier left rows in a global table, a limiter counter, or a module-level cache.
- **Fix the cause, never the symptom.** The rate-limit flush in `login()` and per probe in `test_every_route_is_protected` are fixes of this kind. Adding 429 to an accepted status set would have hidden a real unauthenticated route.
- **Never skip or delete a flaky guard to get green.** Quarantine is not a policy here. Until it is fixed, the test is a known red, and it is reported as one.

## Console verification in a headless browser

Server-side tests read the console's source; they do not run it. A console change is verified in a real browser.

The repository contains no browser-driving script: the screenshot walk and the interaction script below are run by hand, and this section describes the method. (`tests/js/console_platform.mjs` executes console code in Node, without a browser; `scripts/render-diagrams.py` uses a headless Chromium only to render Mermaid diagrams.) The console lives in `frontend/console/` (`index.html`, `app.js`, `console.css`, the optional-module scripts in `modules/` and the self-hosted `fonts/`). It is a single page with hash routes (`#/dashboard`, `#/assets`, and so on), and it keeps the session in `localStorage` under `veyrs.at`, `veyrs.rt`, `veyrs.org` and `veyrs.perms`.

### The setup

1. Start headless Chromium with remote debugging and a throwaway profile:
  ```bash
  chromium --headless=new --remote-debugging-port=9222 --user-data-dir="$(mktemp -d)" about:blank
  ```
2. Read the page target's `webSocketDebuggerUrl` from `http://127.0.0.1:9222/json`.
3. Drive it over the Chrome DevTools Protocol from a Node script that uses Node's built-in WebSocket client:
  ```bash
  node --experimental-websocket walk.mjs
  ```
4. Sign in through the login form (`#l-org`, `#l-email`, `#l-pass`), or post to `/api/v1/auth/login` and write the returned tokens and organisation slug into `localStorage` with `Runtime.evaluate`. Then call `Page.reload`.

### The screenshot walk

For each view, navigate to its hash, **reload**, wait for `Page.loadEventFired` and for `#view .loading` to disappear, check that `#login` is hidden and `#shell` is visible, then call `Page.captureScreenshot`. At 0.93.0 the core views registered with `route()` in `app.js` are `dashboard`, `findings`, `vulnerabilities`, `assets`, `issues`, `tickets`, `ticket-board`, `risks`, `intel`, `feeds`, `cvss`, `compliance`, `policies`, `integrations`, `automation`, `scanner`, `documents`, `knowledge`, `advisories`, `search`, `notifications`, `changes`, `audit`, `jobs`, `ai`, `aiconfig`, `admin`, `settings` and `account` (`reports` and `guide` are gone: report scheduling moved under Reporting in 0.86.0, Getting Started was removed in 0.44.2). Each optional module switched on adds its own views through `VEYRS.registerModule` (`frontend/console/modules/*.js`); a view of a module that is off renders a "switched off" page, not an error. Look at every screenshot. A view that says "Could not load this page", "Page not found" or "Access denied" is a finding, not a pass. Since 0.91.0 every menu and Settings view also has the *About this section* button (ⓘ) after its title; `tests/test_page_help_0910.py` guards its presence in source, so a screenshot only needs to show it is drawn.

### The interaction script

Create a probe asset through the UI and delete it again:

1. Open `#/assets`, click **New asset** (`data-act="newAsset"`), fill in a name that is unique to this run, and submit.
2. Confirm that the asset appears in the list and that its detail view opens.
3. Delete it through the **Delete asset** dialog, and confirm that it is gone from the list.
4. Take a screenshot after each step.

Run it against a test organisation, and always delete the probe, even when an earlier step fails.

### The reload gotcha

> **Warning:** `Page.navigate` to the same page with a different hash does not reload the page. It only fires `hashchange`, which runs the router (`render()`), not `boot()`. `boot()` is what reads the stored token, calls `/auth/me` and swaps the login screen for the shell. If you navigate by hash after writing the token, you photograph the login screen with the view painted underneath it, which looks almost right and proves nothing. Always follow a navigation with `Page.reload`.

The current `render()` refuses to paint while the shell is hidden, so on this version the same mistake gives a bare login screen instead. Either way, the screenshot is not of the view you asked for.

## Deploy verification

A deploy is done when the running nodes are proven to serve the commit you tested. The status code alone proves nothing: every surface still answers 200 when the console copy or `init-db` is skipped. The commands (`/healthz`, `/readyz`, the commit on every node, the console docroot and its cache-buster, failed units, a new endpoint) are in [Upgrade, rollback and restart: Verification](operations/upgrade-rollback.md#verification). What each check proves:

1. **Liveness.** `GET /healthz` returns `{"status": "ok", "app": "VEYRS", "version": "<version>"}`. The version comes from `Settings.version`, which is why `pyproject.toml` and `backend/veyrs/config.py` must be bumped together.
2. **Readiness.** `GET /readyz` returns 200 with `checks.database` and `checks.redis` both `ok`; either failing returns 503 with `"status": "degraded"`.
3. **Same commit.** `/healthz` reports the version, not the commit: compare `git rev-parse HEAD` on every node with the commit you tested.
4. **Docroots.** The console (`/var/www/veyrs-console`), the Docs Center (`/var/www/veyrs`, built by `site/build.py` and served under `/docs-center/` of the product-site host) and the product site (`/var/www/veyrs-web`, `site/web/build_web.py`) are local state on each app node. `scripts/publish-sites.sh` builds them beside the live directories, swaps them in atomically, keeps `<root>.prev` and prints one fingerprint per tree: run it on every node and compare the fingerprint lines.
5. **New endpoints.** A release deployed without `init-db` answers 500 on exactly the new tables while `/healthz` stays green.

[Deployment](DEPLOYMENT.md) and [High availability](HIGH_AVAILABILITY.md) describe the upgrade steps these checks verify.

## Related

- [Test strategy](testing/strategy.md), [coverage matrix](testing/coverage-matrix.md), [critical flows](testing/critical-flows.md) and [known issues](testing/known-issues.md): the structure of the suite, what each area is covered by, and what is known to be unreliable
- [Development](DEVELOPMENT.md): setup, layout, conventions and the traps that each became a guard
- [Contributing](CONTRIBUTING.md): ground rules, security-sensitive changes and the review checklist
- [Deployment](DEPLOYMENT.md): the upgrade procedure and the console copy
- [High availability](HIGH_AVAILABILITY.md): two app nodes, and why their docroots must match
- [Threat model](THREAT_MODEL.md): the threats the isolation and authorization tests defend against
