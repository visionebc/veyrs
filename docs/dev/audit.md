---
title: Code audit and technical debt
purpose: Know which mechanically detected code findings are real, how severe they are, and what to do about each, before refactoring or deleting anything.
scope: Reviewed interpretation of the generated findings page (TODO markers, import cycles, duplicate bodies, dead-code candidates, complexity, module size, swallowed exceptions, missing docstrings) plus dependencies, logging consistency, validation and evidenced performance patterns at 07c93fe; no code was changed and nothing was run against a database. Security vulnerabilities are in the security article.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [site/devref/render.py, site/devref/analyze.py, site/devref/explain.py, site/build.py, scripts/public-export.sh, pyproject.toml, requirements.txt, backend/veyrs/main.py, backend/veyrs/observability.py, backend/veyrs/cli.py, backend/veyrs/intel/feeds.py, backend/veyrs/services/intel_refresh.py, backend/veyrs/api/v1/auth.py, backend/veyrs/api/v1/compliance.py, backend/veyrs/api/v1/ai.py, backend/veyrs/api/v1/policies.py, backend/veyrs/features/grc/api.py, backend/veyrs/features/sentinel/api.py, backend/veyrs/features/sbom/api.py, backend/veyrs/features/cases/api.py, backend/veyrs/features/cases/config.py, backend/veyrs/features/detection/api.py, backend/veyrs/features/events/buffer.py, backend/veyrs/features/events/hooks.py, backend/veyrs/features/events/syslog_receiver.py, backend/veyrs/features/events/worker.py, backend/veyrs/features/soar/worker.py, backend/veyrs/features/cloud/collector.py, backend/veyrs/services/trust_store.py, backend/veyrs/services/versions.py, backend/veyrs/services/dedupe.py, backend/veyrs/security/tenant_guard.py, integrations/veyrs-agent/veyrs_agent.py, frontend/console/app.js, INSTALL.md, docs/testing/known-issues.md, docs/audit/risks-and-debt.md]
related: [dev/guide.md, dev/maintenance.md, dev/security.md, dev/testing.md, audit/risks-and-debt.md, testing/known-issues.md]
---

# Code audit and technical debt

> Analysed at commit `8ab1dc5` (VEYRS 0.91.0, 2026-12-20). First written at `07c93fe` (0.90.1); re-checked against 8ab1dc5: every citation into a file that changed between the two commits was re-read, the other cited files are byte-identical. Raw evidence: the generated findings page (static AST analysis by `site/devref/analyze.py`); each item was re-checked with `grep` and by reading the cited lines. Runtime impact is not measured unless stated.

**Confirmed** = the defect is visible in the code as described. **Hypothesis** = the code makes it plausible; impact or intent needs a run or the owner's decision.

## 1. Generated finding categories, reviewed

| Category | Generated count | After review | Notes |
|---|---|---|---|
| TODO / FIXME / XXX / HACK | 0 | 0 | `grep -rnE "#\s*(TODO\|FIXME\|XXX\|HACK)"` over `backend scripts site tests integrations tools`: 0 outside the vendored, minified `site/devref/assets/mermaid-11.17.2.min.js`; console JS: 0. Deferred work is written as `shortcut:` comments instead (2, both in `site/devref/`) |
| Circular imports | 9 strongly connected groups (30, 22, 5, 3, and five of 2 modules) | 9, real | function-level imports included; most cycles are broken at runtime by importing inside the function (AUD-12) |
| Duplicate function bodies | 1 group | 1, deliberate copy | `services/versions.py:192` and `integrations/veyrs-agent/veyrs_agent.py:468` (AUD-10) |
| Potentially dead code | 26 functions | 13 unreferenced, 13 reachable or intentional | see section 2 (AUD-05) |
| Complexity ≥ 40 | 66 functions | 51 in `backend/veyrs`, 15 in `site/`, `scripts/`, `tools/` | the metric adds the branches of nested functions to their parent (`site/devref/analyze.py:148-160`), so a function with an inner closure is over-counted (AUD-13) |
| Largest modules | top 40 listed | `services/cmdb.py` 2,100 lines; `frontend/console/app.js` 15,796 lines (not in the Python list) | AUD-14 |
| Swallowed exceptions | 26 | 22 commented best-effort (teardown, optional enrichment, route matching); 1 security notice with no trace; 3 counters in the event buffer unreviewed | AUD-06, AUD-18 |
| Public functions without docstring | 2,556 | not reviewed one by one | per file on documentation coverage (AUD-15) |
| Security scanners | none in the gate | confirmed | `scripts/ci.sh` runs no SAST or secret scanner; dependency advisories only through `scripts/osv-check.py` |

## 2. Dead-code candidates, checked with grep

Search: `grep -rnw <name>` over `backend tests scripts frontend integrations infrastructure docs`, excluding the `def` line. The analyzer misses dotted strings `"module:function"` and names exported through `__all__`.

| Verdict | Functions |
|---|---|
| **Reachable** (registered by dotted string in a `JobSpec`) — false positive | `cases.service.sla_job`, `dashboards.jobs.history_retention`, `easm.jobs.cert_expiry`, `grc.jobs.collect_evidence`, `sentinel.jobs.peer_sync`, `soar.jobs.housekeeping`, `xdr.jobs.pull_connectors`, `xdr.jobs.correlate_all` (8) |
| **Exported, no caller** (listed in `__all__`) | `services.docs.publication_for`, `services.intelligence.kev_due_soon`, `services.notifications.webhook_targets` (3) |
| **Extension API with no registrant** | `features.events.hooks.enricher` (documented decorator, `hooks.py:13-16`), `features.remediation_plus.service.register_advisory_source` (documented seam) (2) |
| **Mentioned only in a docstring** | `features.detection.service.get_alert` (the API defines its own `get_alert`), `features.events.maintenance.active_windows` (2) |
| **No reference anywhere** | `data.attack.tactic_shortnames`, `features.attack_paths.service.relationship_kinds`, `features.attack_paths.service.compromise_kinds`, `features.bizservices.service.iter_ids`, `features.events.buffer.reset_client`, `features.grc.service.control_label`, `features.hunting.service.counts_for`, `services.agents.unregister_result_handler`, `services.mfa_policy.set_required`, `services.secret_mask.forget_key`, `services.ticketing.refresh_group` (11) |

Not reachable by `getattr` either: no `getattr(..., "<name>")` with these names exists. The 13 in the last two rows are unreferenced in the repository; the 5 above them are a deliberate public surface.

## 3. Findings

### Confirmed

| ID | Severity | Component | File:line | Description | Evidence | Impact | Recommended action |
|---|---|---|---|---|---|---|---|
| AUD-01 | Medium | Release tooling | `scripts/public-export.sh:99` | **Fixed.** The public export excludes `site/devref/data/` (the live route table, the production schema with row estimates and RLS policies, test output, generated explanations), as the builder docstring says (`site/build.py:954-958`) | the deny list ends with `'site/devref/data/*'` (`scripts/public-export.sh:97-99`), and the guard "excluded files really are absent" checks every entry of that list in the export (`scripts/public-export.sh:505-515`) | none now | none |
| AUD-02 | Low | Developer reference | `site/devref/explain.py:38`, `:147`, `:164-165` | **Fixed.** The defaults no longer name one deployment: the Ollama endpoint defaults to loopback `http://127.0.0.1:11434` unless `DEVREF_OLLAMA` is set, `--src` defaults to the checkout that contains the script, and the comment names no internal service | read | none now | none |
| AUD-03 | Medium | API, performance | `api/v1/compliance.py:134-138`, `features/grc/api.py:824-826`, `features/sentinel/api.py:245-247` | N+1 queries | one count query per framework in `list_frameworks`; two `session.get` per row in an unbounded `list_exceptions`; one query per action in `get_incident` | latency grows linearly with rows; not measured | One grouped `COUNT ... GROUP BY framework_id`; join controls and frameworks; one `IN (...)` query for action results |
| AUD-04 | Low | API, performance | `features/sbom/api.py:347-360` | `list_vulnerabilities` loads every vulnerability of an SBOM version and sorts in Python, no limit | read | a large image SBOM returns everything in one response | Push the order into SQL and add `limit`/`offset` like the core list endpoints |
| AUD-05 | Low | Several services | section 2 | 13 module-level functions have no reference in the repository | grep, section 2 | dead weight; misleading API surface | Delete, or give each a caller or a test; keep the 5 public/extension ones and say so in their docstrings |
| AUD-06 | Low | Authentication | `api/v1/auth.py:1134-1139` | The notice to the old mailbox after an e-mail change is sent in `try/except Exception: pass` with no log | read | a failed security notification leaves no trace | `log.warning("email change notice failed", exc_info=True)` and keep the change |
| AUD-07 | Low | Observability | `backend/veyrs/main.py:34`, `features/events/syslog_receiver.py:235`, `features/events/worker.py:201`, `features/soar/worker.py:33` | Logging is configured only in the API process | `setup_logging()` has one caller; three workers use `basicConfig` plain text; every other CLI command and timer configures nothing | timer/CLI `log.info` lines are dropped; WARNING+ reach the journal unformatted; JSON-only log parsing misses them | Call `setup_logging()` at the top of `cli.main()` |
| AUD-08 | Low | Intelligence | `intel/feeds.py:363`, `:374` | The NVD sync library function prints progress | also called from `services/intel_refresh.py:257` with `verbose=True` | progress bypasses the log pipeline | Use `log.info`; keep `print` in `run_cli` only |
| AUD-09 | Low | Dependencies | `requirements.txt` header, `pyproject.toml:18-70` | The production lock installs test tooling; two packages imported directly are not declared | `pytest`, `iniconfig`, `pluggy`, `Pygments` are in the lock "a production node runs"; `certifi` is imported in `features/cloud/collector.py:21`, `services/trust_store.py:39`, `services/web_tls.py:313`, and Starlette in seven modules, both only transitive | test code on production nodes; a fastapi/httpx upgrade could drop or move an imported package | Split a `requirements-dev.txt`; declare `certifi` (and `starlette`, already discussed in a comment) in `pyproject.toml` |
| AUD-10 | Low | Scan agent | `services/versions.py:192`, `integrations/veyrs-agent/veyrs_agent.py:468` | `upstream_version` is duplicated | identical AST; the agent is standard-library only by design (file header) | the two copies can drift; no test compares them | A test that runs both on the same vectors |
| AUD-11 | Low | API, validation | `api/v1/ai.py:685`, `api/v1/policies.py:254`, `features/cases/api.py:208`, `features/detection/api.py:1010`, `features/tip/api.py:691`, `features/ueba/api.py:247` | 6 handlers take a bare `dict` body | validation exists in the service for the settings writers (`features/cases/config.py:113`); the text-scan handler only truncates `text` | the OpenAPI schema shows an untyped object; malformed bodies reach service code | Pydantic models with `extra="forbid"` |
| AUD-12 | Medium | Architecture | generated cycles | 9 import cycles; the largest has 30 modules including `veyrs.cli`, `security.deps` and `security.tenant_guard`; the lifecycle cycle has 22 | `security/tenant_guard.py:53` imports from `cli` inside a function "to avoid a cycle" | import-order bugs, untestable units, slow refactors | Move `RLS_TABLES_*` from `cli.py` into `models/base.py`; break the lifecycle group with an event or registry seam |
| AUD-13 | Medium | Several | generated complexity | 51 application functions at complexity ≥ 40 | top: `features/easm/service.py` `ingest_document` 187 (285 lines), `features/identity/analysis.py` `analyze` 135, `features/attack_paths/builder.py` `build` 117, `api/v1/auth.py` `login` 58 | defects concentrate where branches are; `login` is security-critical | Split by input type or phase, one function per branch family; refactor `login` only with its tests (`test_fix_auth.py`, `test_account_security_0440.py`) |
| AUD-14 | Low | Several | generated largest modules | `services/cmdb.py` 2,100 lines / 67 functions; `api/v1/auth.py` 1,580; `api/v1/admin.py` 1,520; `frontend/console/app.js` 15,796 lines | `wc -l` | merge conflicts, regex-only console guards | `cmdb.py`: one module per driver; `admin.py`: per resource; `app.js`: continue moving sections into `modules/` |
| AUD-15 | Low | Documentation | doc coverage | 2,556 public functions without a docstring | generated | slower onboarding | Docstrings first on `services/` and `security/` public functions |
| AUD-16 | Low | Comments | `frontend/console/app.js:15227`, `backend/veyrs/cli.py:3-27` | Stale comments | `tests/js/console_i18n.mjs` does not exist (it is `console_platform.mjs`); the CLI docstring omits 15 of the 41 commands | readers are misled | Fix both comments |
| AUD-17 | Low | Documentation | `INSTALL.md:188` | **Fixed.** The section is now "The service runs as `veyrs`", matching `User=veyrs` in `infrastructure/systemd/veyrs-api.service:13` | read | none now | none |
| AUD-19 | Low | CLI | `backend/veyrs/cli.py:830-833` | Every CLI command, including `init-db` and `check`, imports every feature package's hooks first | `modules.load_hooks()` before argument parsing | one broken feature package disables the recovery tooling | Load hooks only for the commands that need them |

### Hypotheses

| ID | Severity | Component | File:line | Description | Evidence | Impact | Recommended action |
|---|---|---|---|---|---|---|---|
| AUD-18 | Low | Events module | `features/events/buffer.py:142`, `:152`, `:226`, `features/events/pipeline.py:92` | Drop/unknown counters and fingerprint release swallow every exception | generated list; comments not reviewed per site | ingestion metrics could undercount silently | Read each site; log at debug and count the failure |
| AUD-20 | Low | API, performance | 52 `router.get` handlers | `.all()` with no `limit`/`offset`/`Page` token in the handler | AST scan of `api/v1/*.py` and `features/*/api.py`; most are small configuration collections (roles, SLA policies, sources) and aggregates are `GROUP BY` counts | a few may grow with tenant data (for example `admin.list_members`) | Review the ones that return tenant data; add pagination where rows are unbounded |
| AUD-21 | Low | Developer reference | `site/devref/analyze.py:148-160` | Complexity metric counts nested-function branches in the parent | `ast.walk` descends into nested defs; `continue` skips only the def node; `tip.stix.import_bundle` 72 contains its nested `run` 67 | ranking overstates functions with closures | Walk with `own_nodes()` (already defined in the same file) |

## 4. Dependencies: declared versus imported

| Package (lock) | Imported by VEYRS code | Verdict |
|---|---|---|
| fastapi, pydantic, pydantic-settings, SQLAlchemy, redis, argon2-cffi, cryptography, PyJWT, email-validator, ldap3, httpx, reportlab, openpyxl, python-docx, pypdf, segno | yes (`backend/veyrs`) | declared and used |
| psycopg | `scripts/devref-collect.py`; the SQLAlchemy driver at runtime | used |
| uvicorn, python-multipart, pillow | not imported; server binary, FastAPI form parsing, reportlab images | declared on purpose (`pyproject.toml` comments) |
| certifi, starlette | imported directly | **undeclared** in `pyproject.toml` (AUD-09) |
| pytest, iniconfig, pluggy, Pygments | tests only | in the production lock (AUD-09) |
| lxml, python-dotenv, uvloop, httptools, watchfiles, websockets, anyio, h11, httpcore, idna, certifi, … | transitive | expected in a full lock |

Imports per file are on each generated file page; no third-party package outside the lock is imported by `backend/veyrs` (AST scan, standard library excluded). `pytest-cov` is used by the full documented run (`scripts/devref-collect.py`) but is not in the lock (`.coveragerc` says so).

## 5. Logging consistency

- 105 of 447 Python files under `backend/veyrs` create a logger; `print()` appears in 18 files (171 calls), almost all inside `run_cli` handlers whose output is the command's answer (`cli.py` 60, `services/secret_storage.py` 32, `services/mfa_admin.py` 14). The exceptions are AUD-08.
- API: JSON lines on stdout (`observability.py:56-82`). Workers: plain text. CLI and timers: unconfigured (AUD-07).

## 6. Risk assessment summary

| Area | Risk | Driving findings |
|---|---|---|
| Information exposure at release | Low (AUD-01 and AUD-02 fixed) | deployment-specific names in shipped files (risks-and-debt TD-31) |
| Performance at scale | Medium (not measured) | AUD-03, AUD-04, AUD-20 |
| Maintainability | Medium | AUD-12, AUD-13, AUD-14, AUD-05 |
| Operability (logs, recovery tooling) | Low | AUD-07, AUD-08, AUD-19, AUD-18 |
| Supply chain hygiene | Low | AUD-09, AUD-10 |
| API contract and validation | Low | AUD-11 |
| Documentation accuracy | Low | AUD-15, AUD-16 |

## 7. Relation to the risk and debt register

AUD-03 to AUD-11, AUD-13 to AUD-16 and AUD-18 to AUD-21 are code findings of this audit and are tracked here only. The [risk and technical-debt register](../audit/risks-and-debt.md) holds the items found by the 0.39.1 documentation audit and their fixes; its TD-39 (lifecycle import cycle) is the cycle AUD-12 measures at 22 modules, and its TD-31 lists the deployment-specific names still shipped in unit files, the console vhost, `site/build.py`, the `/metrics` docstring and the backup scripts.
