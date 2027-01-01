---
title: Documentation maintenance and automation
purpose: Regenerate the developer documentation for a new commit, see what changed, know which hand-written articles need review, and accept the result as the new baseline.
scope: How the generated reference (/docs-center/dev/dev-*.html) and the hand-written articles in docs/dev/ are produced, refreshed, checked and exported; the content of the articles themselves is out of scope.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [site/build.py, site/devref/analyze.py, site/devref/render.py, site/devref/explain.py, scripts/devref-collect.py, scripts/public-export.sh, scripts/check-docs-refs.py, scripts/check-docs-links.py, scripts/publish-sites.sh, infrastructure/nginx-veyrs-web.conf, infrastructure/nginx-veyrs-docs.conf, scripts/gen-reference-docs.py, scripts/gen-schema-doc.py, scripts/render-diagrams.py, scripts/ci.sh, tests/test_docs_are_current.py, tests/test_docs_center.py, tests/test_docs_diagrams.py, tests/test_docs_reference_is_current.py, tests/test_docs_worked_example.py, .coveragerc]
related: [dev/guide.md, dev/audit.md, dev/testing.md, reference/coverage.md]
---

# Documentation maintenance and automation

> Analysed at commit `61ba3b8` (VEYRS 0.92.2, 2026-12-20), the base of release 0.93.0; the release's own changes on top of it were checked in the 0.93.0 tree: every citation into a file they touch was re-read and re-numbered. First written at `07c93fe` (0.90.1). Read from the builder, the renderer and the collectors; the build and the link check were run in the documentation workspace, the collectors (which need an app node) were not.

## 1. How this documentation is produced

Two layers share the `dev/` folder of the Docs Center, served at `/docs-center/dev/` (see [Where it is served](#where-it-is-served)):

| Layer | Source | Produced by | Refreshed |
|---|---|---|---|
| Generated reference: one page per Python file, package, test file; inventories of modules, classes, functions, endpoints, tables, tests; ER diagram, coverage, traceability, findings, status, changes, search, source viewer | the source tree (AST) + collected facts in `site/devref/data/` | `site/devref/analyze.py` (AST) and `site/devref/render.py` (HTML), called by `build_devref` in `site/build.py` | on every build |
| Hand-written articles (16, including the index) | `docs/dev/*.md` with front matter | the Docs Center Markdown renderer; Mermaid rendered in the browser | by a person, when `dev-status.html` marks them **Pending update** |

```mermaid
flowchart LR
  subgraph node[App node, checkout of the documented commit]
    C[scripts/devref-collect.py]
  end
  subgraph ollama[Local Ollama]
    E[site/devref/explain.py]
  end
  C -->|routes.json, schema.json| D[(site/devref/data/)]
  C -->|results.json.gz, coverage.json.gz| D
  E -->|explanations.json.gz| D
  S[source tree] --> A[analyze.Analyzer]
  D --> R[render.Devref]
  A --> R
  M[docs/dev/*.md] --> B[site/build.py]
  R --> B
  B --> O[out/dev/*.html + dev-manifest.json]
  O -.accept baseline.-> D
  click C "dev-f-scripts-devref-collect-py.html#fn-main"
  click R "dev-f-site-devref-render-py.html#fn-Devref.analyze"
  click B "dev-f-site-build-py.html#fn-build_devref"
```

### Collected facts (`site/devref/data/`)

| File | Content | Producer |
|---|---|---|
| `routes.json` | the real FastAPI route table from `create_app()` in-process: methods, path, endpoint id, handler module/qualname/line, the permissions captured by each `require()` closure in the dependency tree, dependencies, middleware order, exception handlers, commit | `routes` |
| `schema.json` | the real PostgreSQL schema of the database the node's `.env` names, in a read-only transaction: columns, PKs, FKs, unique/check constraints, indexes, live row estimates, RLS flags, policies, server version | `schema` |
| `results.json.gz` | per-test outcome, duration and first 1,500 characters of the failure, from a JUnit XML of one full run | `results` |
| `coverage.json.gz` | coverage.py JSON of the same run, trimmed to executed/missing lines and branches | `coverage` |
| `explanations.json.gz` | per-function text by a local model, keyed by source hash | `site/devref/explain.py` |
| `manifest.json` | the accepted baseline manifest (absent until the first acceptance) | copied by hand, section 4 |

A build without `routes.json` skips the whole generated reference (`site/build.py:1012-1014`); the hand-written articles still build.

### Where it is served

Since 0.93.0 the Docs Center, and with it this developer documentation, is part of the product site: `https://veyrs-app-1.example.com/docs-center/`, developer pages under `/docs-center/dev/`. The build still goes into its own document root (`/var/www/veyrs`, swapped atomically by `scripts/publish-sites.sh`, which keeps it apart from the product-site root so neither swap removes the other), and the product-site vhost maps the prefix onto it with `location /docs-center/ { alias /var/www/veyrs/; }` and its own headers: a CSP with `script-src 'self'` and `style-src 'self' 'unsafe-inline'` (inline styles carry colour swatches and generated diagrams), HSTS and the usual frame, type and referrer headers (nginx-veyrs-web.conf:40-64). The old documentation host name lands on the nodes' `default_server`, which now only answers 301 to the same path under `/docs-center/` (including the Docs Center's own `api/guide.html`, `api/openapi.json` and `api/reference/` pages) and proxies the API (nginx-veyrs-docs.conf:29-36). The product site's former `docs.html`, `manual.html` and `install.html` pages (any locale) redirect into the Docs Center too.

`site/build.py` emits every root-absolute URL with the prefix `BASE` (`--base`, default `/docs-center`; `--base ''` for a site root), including the developer reference's `devref.css`/`devref.js` (`site/build.py:47-48`, `:811-812`); links between generated pages stay relative. Operating the vhosts is owned by [operations](../operations/services.md); the security headers by [security/hardening.md](../security/hardening.md).

## 2. Commands

**Collect on an app node** (from `scripts/devref-collect.py:17-20`):

```bash
cd <checkout of the documented commit>
set -a; . ./.env; set +a
PYTHONPATH=backend venv/bin/python scripts/devref-collect.py --only routes,schema
PYTHONPATH=backend venv/bin/python scripts/devref-collect.py --only results --results DIR
```

`DIR` must contain `junit.xml`, `coverage.json`, `started`, `finished`, `exit` and `commit`. The collector records the run's command as `pytest -rA --durations=0 --junitxml --cov=backend/veyrs --cov=scripts --cov=site --cov-branch` (`scripts/devref-collect.py:150`); no script in the repository produces `DIR`. A full run that matches it (**Needs manual verification**; needs `pytest-cov`, which is not in the lock; and the full suite runs only when requested):

```bash
D=$(mktemp -d); date -Is >"$D/started"; git rev-parse HEAD >"$D/commit"
./scripts/test.sh -rA --durations=0 --junitxml="$D/junit.xml" \
    --cov=backend/veyrs --cov=scripts --cov=site --cov-branch --cov-report=json:"$D/coverage.json"
echo $? >"$D/exit"; date -Is >"$D/finished"
```

**Explain changed functions** (`site/devref/explain.py:1-17`):

```bash
DEVREF_OLLAMA=<url of a local Ollama server> DEVREF_MODEL=qwen3:14b \
    python3 site/devref/explain.py --src <checkout> [--limit N]
```

Each application function (tests excluded) is keyed `<relpath>::<qualname>` with `h` = SHA-1 of its source. Items whose hash is already stored are skipped, entries of removed functions are deleted, and the renderer shows a text only while `h` equals the current source hash (`_explanations`), so only changed functions are re-explained and a stale text is never displayed. The job waits while another model is resident on the shared server and writes the gzip with `mtime=0` and sorted keys (byte-stable). Without `DEVREF_OLLAMA` the job talks to an Ollama server on loopback, `http://127.0.0.1:11434` (`site/devref/explain.py:38`); without `--src` it reads the checkout that contains the script (`site/devref/explain.py:147`). Source code is sent only to the configured server.

**Build and check** (run on 2026-12-20: 31 s):

```bash
VEYRS_DOCS_COMMIT=<sha> python3 site/build.py --out <dir> [--base /docs-center]
python3 scripts/check-docs-links.py <dir> [--base /docs-center]
```

The link checker uses the same default prefix: a root-absolute link that does not start with it leaves the Docs Center and is reported as broken (`scripts/check-docs-links.py:1-13`).

`VEYRS_DOCS_COMMIT` is the commit printed on every generated page and used by the status page; without it the renderer asks `git rev-parse HEAD` (`Devref.analyze`).

## 3. Change detection: manifest, Changes, Status

| Artifact | What it holds | Code |
|---|---|---|
| `dev-manifest.json` (written into the output on every build) | `commit`, `date`, `version`; `files` (SHA per file), `functions` (signature hash + body hash per application function), `endpoints` (`"METHODS path"` → endpoint id), `tables` (hash of the columns), `tests` (body hash per test) | `Devref.manifest`, `_write_manifest` |
| `dev-changes.html` | for files, functions, endpoints, tables and tests: **New**, **Modified**, **Removed** between `site/devref/data/manifest.json` and this build; "first analysis" while no baseline exists (still the state in the 0.93.0 tree: `site/devref/data/` has no `manifest.json`) | `_p_changes` |
| `dev-status.html` | documented commit, version, functions and tests documented, coverage, explanation counts; per article: the commit in its `Analysed at commit` line, its state, the changed sources | `_p_status` |

An article is **Pending update** when `git diff --name-only <Analysed at>..<documented commit>` lists a path equal to one of its `sources:` (or under one ending in `/`). Without the line the state is "No analysis commit stated"; without sources, "Not applicable". The comparison needs both commits in the git history of the tree being built.

## 4. Update procedure

1. Check out the new commit on an app node; run `devref-collect.py --only routes,schema`. Run the results step only when a full test run was requested.
2. Copy the produced files into `site/devref/data/` of the documentation tree.
3. Optional: run `explain.py` against the same checkout; only changed functions are sent.
4. Build with `VEYRS_DOCS_COMMIT=<new sha>` and run `check-docs-links.py`.
5. Open `dev-changes.html` for what moved and `dev-status.html` for the articles marked **Pending update**.
6. For each pending article: re-read the changed sources, fix the text, set `verified:` and the `Analysed at commit` line to the new commit, rebuild.
7. Run the checkers of section 6.
8. Accept the baseline: `cp <dir>/dev/dev-manifest.json site/devref/data/manifest.json`, then commit it with the data files. The next build's Changes page compares against it.

### What triggers which refresh

| Change in the code | Refresh | Otherwise |
|---|---|---|
| Any Python file | nothing: generated pages are rebuilt from the source on every build | — |
| Routes, dependencies, permissions on routes | `devref-collect.py --only routes` | endpoint inventory and permissions describe the old route table (the status page names its commit) |
| Models, `schema_steps`, RLS | `devref-collect.py --only schema` after `init-db` on the node | table pages describe the old live schema |
| Tests or tested code | a full run + `--only results` | test results and coverage stay at the old run |
| A function body | `explain.py` | its explanation is hidden (hash mismatch), not wrong |
| A file listed in an article's `sources:` | review the article | **Pending update** on the status page |
| `Settings`, routes, permissions, file list | `python3 scripts/gen-reference-docs.py` | `--check` fails the test |
| Models | `python3 scripts/gen-schema-doc.py` | `--check` fails the test |
| A Mermaid block outside `docs/dev/` | `python3 scripts/render-diagrams.py` | `test_docs_diagrams.py` fails |

## 5. Public export rule

`site/devref/data/` holds facts from the live production system (schema with row estimates and RLS policies, test output). It must not reach the public mirror; a build without it skips the generated reference by design (`site/build.py:1007-1014`). The export enforces it: `'site/devref/data/*'` is in its deny list (`scripts/public-export.sh:97-99`), and the step "excluded files really are absent" fails the export if any deny-list entry is present in the output (`scripts/public-export.sh:505-515`).

## 6. Existing checkers

| Checker | Catches | Wired into |
|---|---|---|
| `python3 scripts/check-docs-refs.py --baseline tests/docs_refs_baseline.txt` | a `path:line` citation in hand-written docs (including `docs/dev/`) whose file is missing or whose line is out of range; warns (non-fatal) when a backticked identifier next to it is no longer near the line; skips `docs/reference/`, `docs/api/`, `docs/CHANGELOG.md` | `scripts/ci.sh` step 2 |
| `python3 scripts/check-docs-links.py <built site> [--base /docs-center]` | every internal `href`/`src` that misses a file of the build, every `#fragment` absent from its target page, and every root-absolute link outside the `--base` prefix; external links are counted, not fetched | `scripts/ci.sh` (not with `--fast`) |
| `python3 scripts/gen-reference-docs.py --check` | stale code-derived files: `docs/api/openapi.json`, `docs/api/reference/*`, `docs/reference/configuration.md`, `permissions.md`, `inventory.md` (traceability and coverage are checked for presence only) | `tests/test_docs_reference_is_current.py` |
| `python3 scripts/gen-schema-doc.py --check` | `docs/DATABASE_SCHEMA.md` out of date with the models (no database needed) | `tests/test_docs_are_current.py:31` |
| `python3 scripts/render-diagrams.py --check` | a Mermaid block outside `docs/dev/` without its committed SVG | `tests/test_docs_diagrams.py`; run on 2026-12-20: 83 diagrams, every one rendered |
| `tests/test_docs_are_current.py` | undocumented or invented settings, CLI commands missing from `SYSTEM_MANUAL.md`, wrong table counts, units whose `ExecStart` does not exist, a task queue presented as real, the RLS backup-trap warning | `scripts/ci.sh` guard set |
| `tests/test_docs_center.py` | documents not filed in a domain, missing from home/sidebar/search, branding, themes, front matter rendering; that the decision records are retired (`test_decision_records_are_retired`: no decision-record folder under `docs/`, no `adr` domain in `site/build.py`, no decision-record page or search entry in the build) | `scripts/ci.sh` guard set |
| `tests/test_docs_worked_example.py` | the `compose.yaml` and `.env` copies in `DOCKER_COMPOSE_MANUAL.md` §5.D drifting from the shipped files | `scripts/ci.sh` guard set |

Not checked by any tool: whether an article's prose still matches the code. That is what **Pending update** and the `Analysed at commit` line are for.

## 7. Documentation coverage

From documentation coverage of a build of the 0.93.0 tree: every Python file of the maintained tree is analysed (737 files, 10,420 functions, 1,149 classes); 907 of 907 endpoints of the collected route table are joined to their handlers (the table was collected at 07c93fe: the routes added since, such as the 0.93.0 webhook, template, asset-group and engagement routes, appear in the function pages but not in the endpoint inventory until `devref-collect.py --only routes` runs on the new commit); 266 tables come from the live schema; 3,255 test functions are inventoried. Author-written docstrings cover 1,589 of 5,726 functions (27 %); generated explanations: 5,660 present, 146 stale, 100 missing. Line and branch coverage come from the full run of 2026-12-19 at 07c93fe; in a checkout whose history lacks that commit every measured file reads "measured on an older version". Figures from the build of 2026-12-20. JavaScript, HTML, shell, nginx and units are inventoried and readable in the source viewer, not analysed function by function. Per-file numbers: documentation coverage.

## 8. Documentation changelog

| Date | Change |
|---|---|
| 2026-12-19 | Developer documentation added (generated reference + 16 articles): `site/devref/` analyzer and renderer wired into `site/build.py`, collected facts for commit 07c93fe (907 routes, 266 tables), first 400 generated function explanations, articles in `docs/dev/` analysed at 07c93fe. No baseline manifest accepted yet; the first acceptance makes the Changes page meaningful. |
| 2026-12-20 | Decision records retired; page of features without documentation removed (each item now documented in its feature doc); full re-verification of every document at 0.91.0. |
| 2026-12-20 | Release 0.93.0: the Docs Center moved under `/docs-center/` of the console host (old host redirects 301; `site/build.py --base`, link checker prefix-aware); every article re-checked against the 0.93.0 tree (base `61ba3b8` plus the release's changes), findings statuses updated, duplicated narrative replaced by links to the owning documents. |
