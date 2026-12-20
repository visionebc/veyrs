---
title: Failed tests and their analysis
purpose: Know why each of the 16 failing cases of the 2026-12-19 full run failed, which side (code, test, document, environment) is wrong, and what fixes it.
scope: The 16 failed cases (15 test functions) of the full pytest run on commit 07c93fe. Passing and skipped tests, coverage and test gaps are in testing.md and missing-tests.md. No fix was applied.
version: 0.91.0
verified: 2026-12-20
status: Partial          # 15 root causes confirmed in the code; 1 potential (publish harness)
sources: [tests/test_client_address.py, tests/test_console_design_system.py, tests/test_diagnostics.py, tests/test_docs_are_current.py, tests/test_docs_reference_is_current.py, tests/test_docs_worked_example.py, tests/test_inbox_si0018_0020.py, tests/test_mod_grc_evidence.py, tests/_module_helpers.py, tests/grc_support.py, tests/detection_support.py, tests/test_mod_detection_engine.py, tests/test_mod_cases.py, tests/conftest.py, tests/test_phase24_dependencies.py, tests/test_phase48_secret_vault.py, tests/test_phase52_release_signing.py, tests/test_phase53_system_inventory.py, tests/test_table_format_0505.py, tests/test_trust_store.py, backend/veyrs/api/v1/satom_link.py, backend/veyrs/services/diagnostics.py, backend/veyrs/features/grc/evidence.py, backend/veyrs/features/cases/__init__.py, backend/veyrs/modules.py, backend/veyrs/services/secret_storage.py, backend/veyrs/security/secrets.py, backend/veyrs/services/secret_mask.py, backend/veyrs/services/network_requirements.py, backend/veyrs/features/grc/catalog/swiss.py, backend/veyrs/services/netbox_template.py, backend/veyrs/services/team_import.py, backend/veyrs/services/cmdb.py, frontend/console/console.css, frontend/console/app.js, install.sh, docker/Dockerfile, docker/compose.yaml, docs/DOCKER_COMPOSE_MANUAL.md, infrastructure/systemd/veyrs-docker-updater.path, scripts/gen-schema-doc.py, scripts/gen-reference-docs.py, scripts/test-publish-github.sh, scripts/publish-github.sh, scripts/public-export.sh]
related: [dev/testing.md, dev/missing-tests.md, dev/security.md, dev/maintenance.md, DOCKER_COMPOSE_MANUAL.md, TESTING_GUIDE.md]
---

# Failed tests and their analysis

> Analysed at commit `8ab1dc5` (VEYRS 0.91.0, 2026-12-20). First written at `07c93fe` (0.90.1); re-checked against 8ab1dc5: every citation into a file that changed between the two commits was re-read, the other cited files are byte-identical. Method: each traceback from the run's FAILURES section was traced to the asserting line, then the test and the code under test were read in the source tree (application code identical to 07c93fe). Nothing was re-run except a pure-Python replay of two string/regex checks; pytest was not executed. "Confirmed" = the cause is shown by the quoted code; "Potential" = not established.

The run: commit `07c93fe9419d86cd770a7e444e0f9ff313e2ac19`, 2026-12-19 21:21:09-21:48:26 UTC, exit 1, 8,280 cases, **16 failed cases in 15 test functions** (one parametrised function, `test_console_sort_keys_are_ones_the_api_accepts`, failed for 2 of its 4 parameter sets), 0 errors. All 16 are assertion failures in the call phase; none is a crash, timeout or fixture error. The generated Test results page counts functions (15); this page counts cases (16).

## Summary

| # | Test (case) | Classification | One-line root cause | Cause |
|---|---|---|---|---|
| 1 | [test_the_routers_share_the_one_helper](#f01) | Test implementation problem | Hard-coded router set predates `satom_link.py` (0.79.0), which correctly uses the shared helper | Confirmed |
| 2 | [test_colour_literals_live_only_in_the_token_blocks](#f02) | Actual software defect | Ticket board CSS (0.80.0/0.82.0) and a sticky-header shadow use colour literals instead of tokens | Confirmed |
| 3 | [test_every_unit_veyrs_ships_is_known_to_diagnostics](#f03) | Actual software defect | `veyrs-docker-updater.path` ships without a Diagnostics `UnitRule` | Confirmed |
| 4 | [test_the_generated_schema_reference_matches_the_models](#f04) | Stale documentation-or-fixture | `docs/DATABASE_SCHEMA.md` not regenerated after ticket comment/thread columns were added; regenerated at 8ab1dc5 | Confirmed |
| 5 | [test_the_generated_reference_matches_the_code](#f05) | Stale documentation-or-fixture | API reference (compliance, grc) and inventory not regenerated after code moved; regenerated at 8ab1dc5 | Confirmed |
| 6 | [test_embedded_compose_yaml_is_byte_identical](#f06) | Stale documentation-or-fixture | DOCKER_COMPOSE_MANUAL §5.D embeds an older `compose.yaml` comment block (600 s jitter; file says 5 s); re-embedded at 8ab1dc5 | Confirmed |
| 7 | [test_findings_carries_the_import_button](#f07) | Test implementation problem | Literal string match broke when 0.63.0 prepended "Add advisory"; the gated button still exists | Confirmed |
| 8 | [test_incident_metrics_use_the_cases_contract_when_present](#f08) | Test implementation problem | `detection_support.enable()` persists `cases=false` (detection test files run earlier, no state restore); the stored switch beats the stub's default, so the collector is `unavailable` | Confirmed |
| 9 | [test_installers_require_hashes](#f09) | Test implementation problem | Line-based matcher sees the continuation line of a multi-line `pip install --require-hashes` | Confirmed |
| 10 | [test_every_encrypted_column_is_registered](#f10) | Actual software defect | 6 credential columns missing from `secret_storage.COLUMNS`: skipped by `veyrs secrets status/migrate/rekey/gc` | Confirmed |
| 11 | [test_every_writer_goes_through_the_envelope](#f11) | Test implementation problem | `"v1:"` in `secret_mask.py` is an HMAC fingerprint prefix, not the encryption envelope | Confirmed |
| 12 | [test_the_offline_publish_harness_passes](#f12) | Environment problem | `--release-build` produced no assets in the test worktree; first failing step not in the captured output | Potential |
| 13 | [test_every_host_in_the_code_is_accounted_for](#f13) | Stale documentation-or-fixture | Swiss catalogue reference links (`fedlex`, `sepos`) have no `DOCUMENTATION_ONLY` row | Confirmed |
| 14 | [test_console_sort_keys_are_ones_the_api_accepts, case /assets](#f14) | Test implementation problem | Column regex does not allow `filter:` between `label:` and `sort:` | Confirmed |
| 15 | [test_console_sort_keys_are_ones_the_api_accepts, case /tickets](#f14) | Test implementation problem | Ticket list is now `const ticketList = listView({…});`; the `}));` delimiter runs into other views | Confirmed |
| 16 | [test_every_module_that_opens_outbound_tls_goes_through_the_trust_store](#f16) | Test implementation problem | Both modules import `httpx` only for its exception class; connections go through `cmdb.netbox_signed_in` with the trust store | Confirmed |

By classification (cases): Test implementation problem 8 (7 functions), Stale documentation-or-fixture 4, Actual software defect 3, Environment problem 1 (potential). Configuration problem and Dependency problem: 0.

> [!IMPORTANT]
> Only one failure has security weight: **#10**. Six stored credentials are invisible to the secret-storage tooling, so the documented key rotation (`rekey --apply`, then drop `VEYRS_ENCRYPTION_KEY_PREVIOUS`) makes them undecryptable, and `migrate --to vault` leaves them on the host while reporting success. It is not among SEC-01..SEC-18 in [security.md](security.md).

> [!NOTE]
> Seven of the sixteen are guard tests whose heuristic (substring, regex, AST import) no longer matches code that still behaves correctly; one more (#8) fails because earlier test files leak module state. They are cheap to fix, but while they stay red the release gate's signal is diluted: a real regression in the same files would read as "the known failures".

---

<a id="f01"></a>
## 1. test_the_routers_share_the_one_helper

| | |
|---|---|
| Test | tests/test_client_address.py::test_the_routers_share_the_one_helper, defined at test_client_address.py:133 |
| Status | Failed (AssertionError, call phase), assertion at line 136 |
| Function involved | `audit_actor`; satom_link.py |
| Classification | Test implementation problem — **Confirmed** |

**Error**

```
AssertionError: assert {'admin', 'as...olicies', ...} == {'admin', 'as...olicies', ...}
  Extra items in the left set:
  'satom_link'
tests/test_client_address.py:136: AssertionError
```

**Expected vs actual.** Expected: exactly the eight routers `assets, admin, findings, risk_register, tickets, fix_plan, policies, knowledge` import `audit_actor as _actor`. Actual: nine; `satom_link` also does.

**Root cause (Confirmed).** satom_link.py:11 reads `from ...security.deps import Principal, TenantSession, audit_actor as _actor, require` and calls `_actor(request, principal)` at lines 49 and 70. The router arrived in 0.79.0 (CHANGELOG "Connect SATOM with a switch, its addresses and a pairing code"). It follows the rule the test protects (one shared helper; the sibling test `test_routers_do_not_define_their_own_actor_helper` passed); the test's set was never extended.

**Impact.** None on the product. The test's second assertion (only `deps.py` defines `audit_actor`) did not run.

**Recommended fix.** Assert the invariant instead of a list: every router that records audit context imports `audit_actor`, and no file but `deps.py` defines it. Minimal: add `"satom_link"` to the set.

<a id="f02"></a>
## 2. test_colour_literals_live_only_in_the_token_blocks

| | |
|---|---|
| Test | tests/test_console_design_system.py::test_colour_literals_live_only_in_the_token_blocks, line 62 |
| Status | Failed (AssertionError), assertion at line 70 |
| Code involved | console.css:1896, console.css:2398-2407 |
| Classification | Actual software defect (design-system drift, low severity) — **Confirmed** |

**Error**

```
AssertionError: colour literals outside the token blocks: ['#7C5CD6', '#2E9E6B', '#fff', '#3b82f6', '#8b5cf6', 'rgba(0, 0, 0, .35)'].
Name a token in the :root block at the top of console.css, or use one from veyrs-tokens.css.
```

**Expected vs actual.** Expected: no hex or `rgba()` literal outside `:root`, `[data-theme="light"]` and the login blocks (rule from docs/DESIGN_SYSTEM.md §12). Actual: six literals in ordinary rules.

**Root cause (Confirmed).** In `frontend/console/console.css`:

| Line | Rule | Literal |
|---|---|---|
| 1876 | `.fg-g.open > .fg-h` (grouped findings sticky header) | `box-shadow: 0 6px 10px -6px rgba(0, 0, 0, .35)` |
| 2378 | `.kb-key.kb-type-change` (ticket board) | `#7C5CD6` |
| 2380 | `.kb-key.kb-type-service_request` | `#2E9E6B` |
| 2387 | `.kb-avatar` | `color: #fff; background: linear-gradient(135deg, #3b82f6, #8b5cf6)` |

The `.kb-*` rules belong to the ticket board added in 0.80.0/0.82.0 (comments above line 2378). The neighbouring rules use tokens (`var(--primary)`, `var(--sev-critical)`), so these six are the exception.

**Impact.** Cosmetic: these colours ignore the theme and style switch (`[data-theme="light"]`, `data-style="atlas"`), so contrast is not tuned per theme. No functional effect.

**Recommended fix.** Define tokens in the `:root` block (e.g. `--ticket-change`, `--ticket-service`, `--avatar-from/--avatar-to`, reuse `--shadow-sm`) and reference them.

<a id="f03"></a>
## 3. test_every_unit_veyrs_ships_is_known_to_diagnostics

| | |
|---|---|
| Test | tests/test_diagnostics.py::test_every_unit_veyrs_ships_is_known_to_diagnostics, line 263 |
| Status | Failed (AssertionError raised at line 273) |
| Function involved | `rules_for`, `UNIT_RULES` at diagnostics.py:90 |
| Classification | Actual software defect (low) — **Confirmed** |

**Error**

```
AssertionError: veyrs-docker-updater.path is shipped but Diagnostics has no rule for it
```

**Expected vs actual.** Expected: every `infrastructure/systemd/veyrs-*` unit has a rule, or is the service of a ruled `.timer`/`.path`. Actual: `veyrs-docker-updater.path` has none (its `.service` is then also unruled).

**Root cause (Confirmed).** `UNIT_RULES` (diagnostics.py:90-114) ends with `UnitRule("veyrs-updater.path", "any", "any", …, optional=True)` and has no entry for the Docker variant; `rules_for` adds only module units. The unit exists: veyrs-docker-updater.path ("Docker installs (0.56.0): start the updater when the console … queues an update"). Diagnostics shipped in 0.50.0, the Docker updater later (0.56.0-0.65.1 in the CHANGELOG); the rule was never added. When the guard first failed is not recorded (Needs manual verification: the repository here has no history before 07c93fe).

**Impact.** The Diagnostics page cannot report a stopped or failed Docker updater; a console update queued on a Docker host would then wait silently.

**Recommended fix.** Add `UnitRule("veyrs-docker-updater.path", "any", "any", N_("the hand-off of update requests to the Docker host's updater"), optional=True)` next to the `veyrs-updater.path` rule.

<a id="f04"></a>
## 4. test_the_generated_schema_reference_matches_the_models

| | |
|---|---|
| Test | tests/test_docs_are_current.py::test_the_generated_schema_reference_matches_the_models, line 31 |
| Status | Failed (AssertionError at line 38) |
| Function involved | `gen-schema-doc.py main` (`--check`) |
| Classification | Stale documentation-or-fixture — **Confirmed** |

**Error**

```
AssertionError: docs/DATABASE_SCHEMA.md no longer describes the models.
  docs/DATABASE_SCHEMA.md is out of date with the models.
  Regenerate it: python3 scripts/gen-schema-doc.py
assert 1 == 0
```

**Expected vs actual.** Expected: `scripts/gen-schema-doc.py --check` exits 0. Actual: exit 1.

**Root cause (Confirmed).** `--check` (gen-schema-doc.py:290-306) renders the document from `Base.metadata` (no database connection, docstring line 16) and compares it byte for byte with the committed file; any difference returns 1. At 07c93fe the committed file lacked what the models declare: the regeneration commit made in this documentation effort (`c729b07`, on top of the 07c93fe baseline) adds to `ticket_comments` the columns `updated_at`, `edited_by_label`, `deleted_at`, `deleted_by_label`, `parent_id` and to `tickets` the indexes `ix_tickets_org_vulnerability`, `ix_tickets_parent_state`; both exist in models/ticketing.py. The diff contains nothing else, so the models are right and the document was stale.

**State now: fixed in the tree.** At `8ab1dc5` (0.91.0) `docs/DATABASE_SCHEMA.md` is the regenerated file: it lists `ticket_comments.edited_by_label` and the other four columns, and the `tickets` indexes `ix_tickets_org_vulnerability` and `ix_tickets_parent_state` (DATABASE_SCHEMA.md:1070); the model files it renders did not change between 07c93fe and 8ab1dc5. `--check` itself was not re-run (the documentation host has no SQLAlchemy/pydantic).

**Impact.** Documentation only: the schema reference omitted ticket comment edit/delete/threading.

**Recommended fix.** Done in the source tree by regeneration. Process: run both generators (or `scripts/ci.sh`) before committing a model change.

<a id="f05"></a>
## 5. test_the_generated_reference_matches_the_code

| | |
|---|---|
| Test | tests/test_docs_reference_is_current.py::test_the_generated_reference_matches_the_code, line 23 |
| Status | Failed (AssertionError at line 30) |
| Function involved | `gen-reference-docs.py main` (`--check`) |
| Classification | Stale documentation-or-fixture — **Confirmed** |

**Error**

```
stale: docs/api/reference/compliance.md
stale: docs/api/reference/grc.md
stale: docs/reference/inventory.md
Regenerate: python3 scripts/gen-reference-docs.py
assert 1 == 0
```

**Expected vs actual.** Expected: the code-derived files (API reference per tag, configuration, RBAC, inventory) equal what the generator produces. Actual: three differ.

**Root cause (Confirmed).** `--check` (gen-reference-docs.py:877-902) regenerates in memory and compares byte for byte; it writes nothing. The regeneration commit `c729b07` shows what had drifted: `compliance.md` handler lines moved by 5 (e.g. `compliance.py:484` → `:479`; compliance.py:478 is now `def list_assessments(`), `grc.md` likewise, `inventory.md` file counts. The code changed after the last regeneration.

**State now: fixed in the tree.** At `8ab1dc5` the three files are the regenerated ones: every handler line that `docs/api/reference/compliance.md` and `grc.md` cite is the `def` or decorator line of that handler in `api/v1/compliance.py` and `features/grc/api.py` (checked line by line; for example `def list_assessments(` is at compliance.py:480). `--check` itself was not re-run (no pydantic on the documentation host). Caveat: the inventory is built from `git ls-files --cached --others --exclude-standard` (line 530), so the regenerated `inventory.md` also counts the Developer Documentation port that is not part of 07c93fe (`scripts/devref-collect.py`, `site/devref/data/routes.json`, `schema.json`): it describes this source tree, not 07c93fe exactly. Any later untracked file outside `docs/` makes it stale again. Re-running `--check` here was not possible (no pydantic on the documentation host): **Needs manual verification**.

**Impact.** Documentation only (handler line references off by a few lines; file counts).

**Recommended fix.** Regenerated. Commit the regeneration together with the code change; consider excluding `--others` from the inventory so an untracked scratch file cannot fail the guard.

<a id="f06"></a>
## 6. test_embedded_compose_yaml_is_byte_identical

| | |
|---|---|
| Test | tests/test_docs_worked_example.py::test_embedded_compose_yaml_is_byte_identical, line 45 |
| Status | Failed (AssertionError at line 47) |
| Files involved | docker/compose.yaml:489-497, [DOCKER_COMPOSE_MANUAL.md §5.D](../DOCKER_COMPOSE_MANUAL.md) (embedded copy) |
| Classification | Stale documentation-or-fixture — **Confirmed** |

**Error**

```
AssertionError: §5.D's copy of docker/compose.yaml differs from the file: re-embed it
  Skipping 24824 identical leading characters in diff
  + nutely). Either way THE
  - nutely). Each minute the script runs a refresh asked for
  -     # in the console (Settings -> Network access) and otherwise exits at once;
```

**Expected vs actual.** Expected: the yaml fence after "#### The complete `docker/compose.yaml`" in §5.D equals `docker/compose.yaml`. Actual: one comment block of the `intel` tick service differs.

**Root cause (Confirmed).** Replaying the test's extraction (same regex) shows the only difference is the comment above `command: "/opt/veyrs/docker/tick.sh", "intel", "60", "5", …`. The file says "Each minute the script runs a refresh asked for in the console … 5s of jitter only" ([compose.yaml:495); the manual still says "600s of jitter for the same reason the host unit has its own". The command line itself is identical, so the manual's comment is not only stale but wrong about the jitter (600 s vs the 5 s the command passes).

**State now: fixed in the tree.** At `8ab1dc5` the §5.D copy equals `docker/compose.yaml` byte for byte (replay of the test's own extraction, `_section` and `_fence_after`, on 2026-12-20).

**Impact.** An operator copying §5.D gets a working file whose comment misdescribes the intel cadence and jitter.

**Recommended fix.** Re-embed `docker/compose.yaml` verbatim into §5.D.

<a id="f07"></a>
## 7. test_findings_carries_the_import_button

| | |
|---|---|
| Test | tests/test_inbox_si0018_0020.py::test_findings_carries_the_import_button, line 211 |
| Status | Failed (AssertionError at line 213) |
| Code involved | Findings list view, app.js:4310-4313 |
| Classification | Test implementation problem — **Confirmed** |

**Error**

```
assert "actions: () => can('importer:write')" in "route('findings', listView({\n  title: 'Findings', ...
```

**Expected vs actual.** Expected: the literal `actions: () => can('importer:write')` within the first 3,000 characters of the Findings route. Actual: the property now reads

```js
actions: () => (can('finding:write')
    ? '<a class="btn btn-sm" href="#/advisories/new">Add advisory</a> ' : '')
    + (can('importer:write')
    ? '<a class="btn btn-sm btn-primary" href="#/integrations?tab=import">Import scan results</a>' : ''),
```

**Root cause (Confirmed).** 0.63.0 ("Vendor advisories by hand or pasted from an e-mail") prepended an "Add advisory" button gated by `finding:write`. The behaviour the test protects is intact: the import link is still gated by `importer:write` and still points to `#/integrations?tab=import` (the test's second assertion text is present). Only the literal prefix changed.

**Impact.** None on the product.

**Recommended fix.** Assert the two facts separately: `can('importer:write')` and the import link both occur inside the `actions` property of the Findings view.

<a id="f08"></a>
## 8. test_incident_metrics_use_the_cases_contract_when_present

| | |
|---|---|
| Test | tests/test_mod_grc_evidence.py::test_incident_metrics_use_the_cases_contract_when_present, line 146 |
| Status | Failed (AssertionError at line 163) |
| Functions involved | `evaluate`, `modules_off`, `c_incident_response`, `modules.switch`, `restore_module_state` |
| Classification | Test implementation problem (module state leaked by earlier test files) — **Confirmed** (by code reading and run order; not re-executed) |

**Error**

```
r = _eval(org_a[0], "incident_response")
assert r.status == "measured" and r.outcome == "informational" and r.measurement["opened"] == 4
AssertionError: assert ('unavailable' == 'measured')
```

**Expected vs actual.** The test installs a stub `veyrs.features.cases.service` whose `metrics()` returns 4 opened cases, replaces the `cases` spec with one that has `default_enabled=True` and no dependencies, and expects `measured` / `informational`. Actual: `unavailable`.

**Analysis (what the code allows).** `evaluate` returns `unavailable` in exactly two ways (evidence.py:430-447):

1. `modules_off("incident_response")` is non-empty: `cases` is missing from the registry or `modules.is_enabled("cases")` is false. The registry is the patched one, so only the switch can be off. `switch` returns `bool(state.get(key, spec.default_enabled))`, where `state` is the **persisted** `installation_settings` row, so a stored `cases: false` beats the stub's `default_enabled=True`.
2. The collector raised. With the stub in `sys.modules`, `from ..cases import service` resolves to the stub and `metrics(session, org_id, days=90)` returns a dict; `c_incident_response` (evidence.py:320) has nothing left that can raise.

So the switch was off. **Where the stored `false` comes from (Confirmed).** `tests/detection_support.py:29` defines `def enable(detection: bool = True, cases: bool = False)` → `switch(events=True, detection=detection, cases=cases)`, which persists through `modules.set_state`. The autouse fixtures of `test_mod_detection_alerts.py`, `test_mod_detection_api.py` and `test_mod_detection_engine.py` call `enable(True)` before every test and are **not** wrapped in `restore_module_state`, so they leave `cases: false` in the row. In the run's execution order (JUnit) `test_mod_detection_engine` is file 91 and `test_mod_grc_evidence` file 102; the files between (`test_mod_detection_sigma`, `test_mod_easm_*`, `test_mod_events_*`) never mention `cases`. The GRC file's autouse fixture snapshots that row with `restore_module_state` and merges `grc=True` into it, so `cases: false` is still stored when the stub spec's `default_enabled=True` is consulted. Run alone, the test would see no stored `cases` key and pass (**Hypothesis**, not executed).

**Impact.** No product defect: with `cases` on, the collector reads `cases.service.metrics`. Two suite-hygiene defects: the detection fixtures leak module state into every later file, and this test depends on that state.

**Recommended fix.** In the test, call `switch(cases=True)` after patching the registry. In the suite, wrap the three detection fixtures (and `test_mod_cases.py`'s `_on`, which leaks `cases: true` the same way) in `restore_module_state`.

<a id="f09"></a>
## 9. test_installers_require_hashes

| | |
|---|---|
| Test | tests/test_phase24_dependencies.py::test_installers_require_hashes, line 159 |
| Status | Failed (AssertionError at line 166) |
| Code involved | install.sh:980, install.sh:946-952 (`venv_has_every_package`), docker/Dockerfile:55 |
| Classification | Test implementation problem — **Confirmed** |

**Error**

```
AssertionError: install.sh: ['              --disable-pip-version-check -r requirements.txt 2>&1)" || return 1',
  '    if ! venv/bin/pip install --require-hashes "${PIP_SRC[@]}" -r requirements.txt >"$PIP_LOG" 2>&1; then']
```

**Expected vs actual.** Expected: every non-comment line of `install.sh` and `docker/Dockerfile` that contains `pip` and `-r requirements.txt` also contains `--require-hashes`. Actual: the first listed line lacks it.

**Root cause (Confirmed).** The flagged line is the second half of a continued command:

```bash
out="$(venv/bin/pip install --dry-run --no-index --require-hashes \
          --disable-pip-version-check -r requirements.txt 2>&1)" || return 1
```

`--require-hashes` is on line 949; line 950 matches the test's filter only because `--disable-pip-version-check` contains the substring `pip`. The real install (line 980) and the Dockerfile (`RUN pip install --no-cache-dir --require-hashes -r requirements.txt`) both require hashes. The control holds.

**Impact.** None on the product.

**Recommended fix.** Join backslash-continued lines before matching (`re.sub(r"\\\n\s*", " ", text)`), or match `pip install` rather than `pip`.

<a id="f10"></a>
## 10. test_every_encrypted_column_is_registered

| | |
|---|---|
| Test | tests/test_phase48_secret_vault.py::test_every_encrypted_column_is_registered, line 411 |
| Status | Failed (AssertionError at line 416) |
| Functions involved | `COLUMNS` at secret_storage.py:58, `items`, `migrate`, `rekey` |
| Classification | Actual software defect (security-relevant) — **Confirmed** |

**Error**

```
AssertionError: not registered: [('bizservice_settings', 'metrics_token_enc'), ('cloud_clusters', 'token_enc'),
  ('identity_directories', 'secret_enc'), ('secret_repositories', 'token_enc'),
  ('sentinel_peers', 'token_enc'), ('sentinel_settings', 'metrics_token_enc')]
```

**Expected vs actual.** Expected: every model column ending in `_enc` (plus `users.mfa_secret`) is in `secret_storage.COLUMNS`. Actual: six are not.

**Root cause (Confirmed).** `COLUMNS` lists 12 columns (AI providers, ITSM, scanners, asset/threat sources, webhooks, TIP feeds, SOAR webhooks, XDR connectors, `users.mfa_secret`). The six missing columns belong to optional modules and are written through the same envelope (`security.secrets.encrypt`): `cloud_clusters.token_enc` (cloud/service.py:158), `identity_directories.secret_enc` (`svc.seal` → `secrets.encrypt`, identity/service.py:132), `secret_repositories.token_enc` (secrets_exposure/api.py:303), `sentinel_peers.token_enc` and `sentinel_settings.metrics_token_enc` (sentinel/api.py:563, :760), `bizservice_settings.metrics_token_enc` (bizservices/service.py:118).

`items()` (secret_storage.py:122) iterates `COLUMNS` only, and `status`, `migrate`, `rekey` and `gc` all read through `items()` (lines 148, 296, 365, 430). The module's own docstring states the consequence: "A column added later and missed here would silently stay on the host after a migration that reported success."

**Impact (Confirmed by reading; not exercised).**

- **Key rotation breaks these credentials.** The documented rotation (secrets.py:40-46) is: new key, old key in `VEYRS_ENCRYPTION_KEY_PREVIOUS`, `veyrs secrets rekey --apply`, then drop `..._PREVIOUS`. `rekey` never touches the six columns, so after the last step no configured key opens them: Kubernetes cluster tokens, identity-directory secrets, secret-scanning repository tokens, Sentinel peer tokens and both metrics bearer tokens fail to decrypt.
- **`migrate --to vault` leaves them on the host** while reporting success, defeating the point of vault mode for those values.
- `GET /secret-storage` and `veyrs secrets status` under-count stored credentials.

Every one of the six tables has `id` and `organization_id` (checked in the models), so `items()` handles them unchanged once listed.

**Recommended fix.** Add the six `Column(...)` entries to `COLUMNS`. Longer term, derive the registry from the metadata (`*_enc` columns) with an explicit exclusion list, so a new module cannot repeat this. Until fixed, do not drop `VEYRS_ENCRYPTION_KEY_PREVIOUS` after a rotation on an installation where cloud, identity, secrets-exposure, sentinel or bizservices is enabled.

<a id="f11"></a>
## 11. test_every_writer_goes_through_the_envelope

| | |
|---|---|
| Test | tests/test_phase48_secret_vault.py::test_every_writer_goes_through_the_envelope, line 432 |
| Status | Failed (AssertionError at line 441) |
| Code involved | secret_mask.py:43 (file page) |
| Classification | Test implementation problem — **Confirmed** |

**Error**

```
AssertionError: assert not ['<test worktree>/backend/veyrs/services/secret_mask.py']
```

**Expected vs actual.** Expected: no backend file except `secrets.py`/`secret_vault.py` contains `Fernet(` or `"v1:"`. Actual: `secret_mask.py` contains `"v1:"`.

**Root cause (Confirmed).** Line 43 is `FINGERPRINT_PREFIX = "v1:"`. `secret_mask.py` masks leaked credentials at ingest and stores `v1:` + HMAC-SHA256(installation key, secret) as a deduplication fingerprint (module docstring). It does not call `Fernet` and does not produce an encryption envelope; the same `v1:` prefix is a coincidence of versioning.

**Impact.** None on the product.

**Recommended fix.** Rename the prefix (e.g. `fp1:`) — the docstring notes that changing the key already starts new records, but a prefix change also would, so a migration note is needed — or narrow the guard to an assignment/`f"v1:` string build, or exclude `secret_mask.py` with a comment.

<a id="f12"></a>
## 12. test_the_offline_publish_harness_passes

| | |
|---|---|
| Test | tests/test_phase52_release_signing.py::test_the_offline_publish_harness_passes, line 402 (569 s) |
| Status | Failed (AssertionError at line 407): harness exit 1, "21 passed, 60 failed" |
| Code involved | scripts/test-publish-github.sh, scripts/publish-github.sh, scripts/public-export.sh |
| Classification | Environment problem — **Potential** |

**Error (excerpt; ANSI colours removed; the stub's account name omitted)**

```
FAIL tarball with a former 'example' LAN address rc=1 (expected 1, pattern: internal addresses)
      | ==> R1  Re-verifying the assets before uploading anything
      | FAILED: missing asset /tmp/veyrs-pubtest-rel.assets/veyrs-setup.sh.
FAIL release: happy path                      rc=1 (expected 0, pattern: one per name)
FAIL annotated tag v0.90.1 -> mirror commit
...
== 21 passed, 60 failed ==
KeyError: 'v0.90.1'
verify-release: DIR is required and must be a directory
TypeError: 'NoneType' object is not subscriptable
```

**Expected vs actual.** Expected: the harness drives `publish-github.sh` (`--update`, `--publish`, `--release-build`, `--release`) against a stubbed `gh`/`curl` and a local bare repository and every case passes. Actual: 60 of 81 checks fail.

**What is established.**

- Every release case in the captured tail stops at the same pre-upload check: `R1 … missing asset /tmp/veyrs-pubtest-rel.assets/veyrs-setup.sh`. The harness builds that directory with `--release-build` (test-publish-github.sh:374-411) and snapshots it into `assets.good`; `restore_assets` copies the snapshot back before each case. So the asset directory was empty or missing from the build step on: `--release-build` did not produce assets.
- The three Python/shell errors at the end are consequences, not causes: `KeyError: 'v0.90.1'` is the check at line 483 reading `s["tags"]["v0.90.1"]` from the stub state when no tag was ever created; `TypeError` is line 493 reading `["release"]["body"]` when no release was created; `verify-release: DIR is required` is `verify-release.sh` called on the missing asset directory.
- pytest kept only the last 4,000 characters of stdout (line 407: `r.stdout[-4000:]`), so the first failing step (the `--update`/`--publish` section and the "dry-run that leaves tree + commit" step) is not in the evidence. 60 failures out of 81 means the early `--update`/`--publish` cases failed too, i.e. a cause common to every invocation of `publish-github.sh`, before any release logic.

**Potential root causes (not established).** (a) The export step: every case runs `publish-github.sh`, which runs `public-export.sh` on the repository (publish-github.sh:879) and, for a release, `public-export.sh --check-only` on the tarball contents (line 608). A guard of the exporter (internal addresses/host names, the "documentation links resolve inside the export" sweep) refusing the 07c93fe tree would fail every case this way; the docs failures #4-#6 show the tree's documents were not in release state at that commit. (b) The environment: the run used a `git worktree` of 07c93fe on the primary app node under a coverage side-venv; the harness uses fixed paths under `/tmp` (`/tmp/pubtest`, `/tmp/veyrs-pubtest-rel*`) that a concurrent or leftover run could disturb.

**Impact.** The release-signing flow had no passing end-to-end proof in this run. It does not show that a published release is unsigned; the signing unit tests in the same file passed.

**Recommended fix / verification.** Re-run the harness alone and keep the whole output: `bash scripts/test-publish-github.sh 2>&1 | tee /tmp/pubtest.log` from a clean checkout of 07c93fe, and read the first `FAIL`. In the test, print the head as well as the tail of stdout (e.g. the first 4,000 characters too) so the first failure is always captured.

<a id="f13"></a>
## 13. test_every_host_in_the_code_is_accounted_for

| | |
|---|---|
| Test | tests/test_phase53_system_inventory.py::test_every_host_in_the_code_is_accounted_for, line 167 |
| Status | Failed (AssertionError at line 178) |
| Code involved | `DOCUMENTATION_ONLY` at network_requirements.py:370, grc/catalog/swiss.py |
| Classification | Stale documentation-or-fixture — **Confirmed** |

**Error**

```
AssertionError: hosts in the code with no row in services/network_requirements.py (REGISTRY, or DOCUMENTATION_ONLY if never contacted):
  {'www.fedlex.admin.ch': ['backend/veyrs/features/grc/catalog/swiss.py' x3], 'www.sepos.admin.ch': ['backend/veyrs/features/grc/catalog/swiss.py']}
```

**Expected vs actual.** Expected: every host in an `https?://` URL in the backend, agent and shipped scripts is either a contacted destination in `REGISTRY` or listed in `DOCUMENTATION_ONLY`. Actual: two hosts of the Swiss GRC catalogue are in neither.

**Root cause (Confirmed).** `swiss.py` lines 155, 217, 479 (`https://www.fedlex.admin.ch/eli/cc/…`) and 399 (`https://www.sepos.admin.ch/…`) are `"source_url"` values of catalogue entries. `source_url` is only stored and returned to the console as a reference link (`grc/service.py:99`, `grc/api.py:111,183,214`), and nothing fetches it. The documentation-only host set (`backend/veyrs/services/network_requirements.py:370`, `DOCUMENTATION_ONLY`) already lists comparable reference hosts (`eur-lex.europa.eu`, `www.pcisecuritystandards.org`) but not these two.

**Impact.** The operator-facing network requirements list stays correct (VEYRS does not contact these hosts); the inventory guard is red.

**Recommended fix.** Add `"www.fedlex.admin.ch", "www.sepos.admin.ch"` to `DOCUMENTATION_ONLY` with a comment "Swiss catalogue references (never fetched)".

<a id="f14"></a>
## 14-15. test_console_sort_keys_are_ones_the_api_accepts [/assets] and [/tickets]

| | |
|---|---|
| Test | tests/test_table_format_0505.py::test_console_sort_keys_are_ones_the_api_accepts, line 72; helper `_list_sorts` at line 59 |
| Status | 2 of 4 parameter sets failed (AssertionError at line 73); `/vulnerabilities` and `/audit` passed |
| Code involved | Assets list columns app.js:5094-5099; ticket list app.js:5719-5441 |
| Classification | Test implementation problem (both cases) — **Confirmed** |

**Errors**

```
[/assets-assets.py-keys1]   assert set() == {'classification', 'criticality', 'environment', 'exposure', 'name', 'type'}
[/tickets-tickets.py-keys2] assert {'created', ...} == {...}
                            Extra items in the left set: 'cvss' 'risk' 'id' 'published' 'epss'
```

`_list_sorts(endpoint)` takes the text from `  endpoint: '<endpoint>',\n` to the next `\n}));` and collects `sort:` keys with the regex `\{ label: '[^']+', (?:num: true, )?sort: '(\w+)'`. Replaying it on `app.js` gives exactly the failing values.

**[/assets] Root cause (Confirmed).** Each Assets column now carries a `filter:` property between `label` and `sort`, e.g. app.js:5094 `{ label: 'Name', filter: 'q', sort: 'name', dir: 'ascending', … }`. The regex allows only an optional `num: true, `, so it matches nothing: `set()`. All six expected keys are present in the block.

**[/tickets] Root cause (Confirmed).** Since 0.82.0 (`#/tickets` opens the board; comment at app.js:5871) the ticket table is `const ticketList = listView({ … });` (line 5290), closed by `\n});` at line 5441, not by `\n}));`. The helper's delimiter search runs on to line 7813 and swallows other views, adding their `risk`, `cvss`, `epss`, `id`, `published` sort keys. The six ticket keys are present.

**Impact.** None on the product. The API half of the contract is covered elsewhere and passed: `test_every_order_is_served_and_an_unknown_one_refused` (line 85) calls `/api/v1/assets` and `/api/v1/tickets` with every order key and an unknown one. The failed cases never reached their own API-pattern assertions (lines 74-76).

**Recommended fix.** Match `sort: '(\w+)'` inside any `{ label: … }` object (`\{ label: '[^']+'[^}]*?\bsort: '(\w+)'`), and end the block at the matching `}));` or `});` (or slice between the `endpoint:` line and the next `listView(`/`route(`).

<a id="f16"></a>
## 16. test_every_module_that_opens_outbound_tls_goes_through_the_trust_store

| | |
|---|---|
| Test | tests/test_trust_store.py::test_every_module_that_opens_outbound_tls_goes_through_the_trust_store, line 336 |
| Status | Failed (AssertionError at line 355) |
| Functions involved | `_netbox_counts`, `from_netbox`, `netbox_signed_in`, `httpx_verify` |
| Classification | Test implementation problem — **Confirmed** |

**Error**

```
AssertionError: outbound TLS without the trust store: ['backend/veyrs/services/netbox_template.py', 'backend/veyrs/services/team_import.py']
```

**Expected vs actual.** Expected: every backend module that imports `httpx`, `smtplib` or `ldap3` also mentions `trust_store`. Actual: two modules import `httpx` without mentioning it.

**Root cause (Confirmed).** Both import `httpx` locally only to catch its exception class:

- netbox_template.py:180 `import httpx` … line 187 `except httpx.HTTPError as exc:`; the requests run inside `with netbox_signed_in(spec) as (client, headers):` via `netbox_reader.get_json`.
- team_import.py:111 `import httpx  # local, like services/cmdb …` … line 149 `except httpx.HTTPError`; requests again through `cmdb.netbox_signed_in`. Its directory path goes through `ldap_auth`, which references `trust_store`.

`netbox_signed_in` builds the client with `outbound_proxy.client_kwargs(trust_store.httpx_verify(spec.verify_tls))` (cmdb.py:354-361). Neither module opens a connection of its own, so both already verify against the trust store.

**Impact.** None on the product.

**Recommended fix.** Catch the error through `cmdb` (re-export `httpx.HTTPError` as e.g. `cmdb.TransportError`) so the two modules no longer import `httpx`, or make the guard flag only client construction/calls (`httpx.Client`, `httpx.get/post/request`, `smtplib.SMTP*`, `ldap3.Server/Connection`).

## Verification limits

| Item | Status |
|---|---|
| #4, #5 pass on the regenerated files | `--check` needs the app venv (SQLAlchemy, pydantic), absent on the documentation host, so it was not run. Evidence used: the files at 8ab1dc5 contain the drifted content (sections 4 and 5); #6 was checked by replaying the test. |
| #8 passes when run alone | **Hypothesis**: `pytest tests/test_mod_grc_evidence.py::test_incident_metrics_use_the_cases_contract_when_present` on a fresh test database. |
| #12 first failing harness step | **Needs manual verification**: the captured output is the last 4,000 characters only. |
| #3 since when the guard fails | Not determinable: no repository history before 07c93fe in the documentation tree. |
