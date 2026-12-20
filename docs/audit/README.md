---
title: Documentation audit report
purpose: Know how the VEYRS documentation was audited against the code, what each round found and fixed, where the open results are tracked, and what could not be verified.
scope: Every hand-written document under docs/ and its Mermaid diagrams, audited on 2026-11-17 (release 0.39.1), re-read on 2026-12-19 (0.90.1), re-verified on 2026-12-20 (0.91.0) and consolidated for 0.93.0; the generated references are audited only for staleness, and no audit changed application behaviour.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [scripts/check-docs-refs.py, scripts/check-docs-links.py, scripts/render-diagrams.py, scripts/gen-reference-docs.py, scripts/gen-schema-doc.py, scripts/ip-guard.sh, tests/test_docs_center.py, tests/test_site_render.py, tests/docs_refs_baseline.txt]
related: [audit/risks-and-debt.md, security/risk-register.md, testing/known-issues.md, dev/audit.md, dev/maintenance.md, reference/coverage.md]
---

# Documentation audit report

The documentation is checked against the code, and the code wins: where a document and the code disagree, the document is rewritten to describe what the code does. Defects found in the code itself are not fixed by the audit; they go to the [risk and technical-debt register](risks-and-debt.md) or, for security, to the [security risk register](../security/risk-register.md).

## 1. Rounds

| Date | Release | What was done | Result |
|---|---|---|---|
| 2026-11-17 | 0.39.1 (`ab8103e`) | Nine domain agents rewrote the set against 0.39.0; the audit re-based it on 0.39.1 and checked it against the code (method in section 2) | 204 claims spot-checked, 48 wrong (24 %), 46 corrected in the documents; the other 2 were one code defect, `POST /risk/simulate` (TD-06). 60 diagrams checked, 17 corrected. 64 risk and debt items registered |
| 2026-11-17 | 0.41.0 | Fix round on both registers | 75 of 92 items fixed, 9 partially fixed, 2 accepted, 1 not a bug, 5 left for an owner decision (totals in the [risk register](risks-and-debt.md#3-totals)) |
| 2026-12-19 | 0.90.1 (`07c93fe`) | Developer documentation added (`docs/dev/`, with a generated code reference); the audit documents re-read and drifted `path:line` citations re-mapped | code findings AUD-01 to AUD-21 in the [code audit](../dev/audit.md) |
| 2026-12-20 | 0.91.0 (`8ab1dc5`) | Decision records retired; the reasons they gave are stated, with code evidence, where each design is described. The page of features without documentation and the inconsistencies register were removed: every item still true was documented in the feature's own document, statements that disagreed were resolved in the documents concerned, and the code-side items are tracked in the risk register (TD-31, TD-57). Every hand-written document re-verified against the code | front matter of every re-verified document says `version: 0.91.0`, `verified: 2026-12-20` |
| 2026-12-20 | 0.93.0 | One documentation site: the Docs Center moved under `/docs-center/` of the product site, and the product site's copies of the manuals (`docs.html`, `manual.html`, `install.html`) left its LAN build. Pages that restated another page's facts were reduced to pointers to the one home of each topic (for example the test runner, database and fixtures now live only in the test strategy, the release steps only in the release process), and the documents this release's code changes touch were re-verified | re-verified documents say `version: 0.93.0`, `verified: 2026-12-20`; citations and links checked with the tools of section 2 |

## 2. Method

Applied on 2026-11-17 and, for citations and code facts, again on 2026-12-20:

1. **Accuracy.** Claims were checked at the cited line, preferring numbers, defaults, permissions, routes and `path:line` citations; when a line was wrong, the real one was found. On 2026-11-17 this was a sample (at least 5 claims per folder, 10 per group of legacy manuals); on 2026-12-20 each writer re-read every claim of the documents they own.
2. **Contradictions.** Topics on which documents disagreed (closure by absence, token lifetimes, Redis contents, table and RLS counts, test and CLI counts, roles, ports, singleton units) were resolved by reading the code and aligning every document to it.
3. **Diagrams.** Every Mermaid block was read against the code it depicts; ER diagrams were compared by script with the collected schema and import graphs re-derived with `ast`. Diagrams outside `docs/dev/` are pre-rendered to SVG and `python3 scripts/render-diagrams.py --check` fails on a block without its SVG (on 2026-12-20: 83 diagrams, every one rendered).
4. **Unsupported claims.** Searches for features that are easy to over-claim (webhooks, Slack, SBOM, CI, vector search, RSS/Atom/MISP/OpenCTI polling, HMAC, Celery, Alembic, SAML, OCR). Each hit now states what exists and what does not, from the code.
5. **Citations by tool.** `python3 scripts/check-docs-refs.py --baseline tests/docs_refs_baseline.txt` fails on a `path:line` citation whose file is missing or whose line is out of range, and warns when a backticked identifier next to a citation is no longer near the cited line.
6. **Links by tool.** `python3 scripts/check-docs-links.py <built site>` checks every internal link and fragment of a build, and since 0.93.0 reports a root-absolute link that leaves the `/docs-center` prefix the site is served under (`--base`, default `/docs-center`). `tests/test_site_render.py` refuses a built page that links the retired decision-record pages, and `tests/test_docs_center.py::test_decision_records_are_retired` checks that their folder, domain, pages and search entries are gone.
7. **Hygiene.** Front matter and `related:` paths by script; internal addresses and host names with the pattern of `scripts/ip-guard.sh`; English only; no TODO or TBD.

## 3. Results of the 2026-11-17 audit

| Domain (folder) | Claims checked | Wrong | Fixed | Main corrections |
|---|---|---|---|---|
| Architecture | 11 | 0 | 0 | prose correct; 7 of 17 diagrams wrong (middleware order, Redis contents, import cycle, agent poll interval, job transitions, digest unit) |
| Database | 11 | 1 | 1 | RADIUS challenge lifetime; two diagram edges |
| Security | 16 | 2 | 2 | "RSS articles"; the install-time 60-minute token lifetime |
| Operations | 17 | 4 | 4 | font export, digest timer as a singleton, Redis contents in the HA guide |
| Troubleshooting | 6 | 1 | 1 | font export entry |
| Documents retired on 2026-12-20 | 7 | 0 | 0 | none |
| Functional | 36 | 4 | 4 | template locales; closure and console line numbers |
| Integrations | 14 | 0 | 0 | scanner closure text aligned with the code |
| API guide | 12 | 4 | 4 | line citations |
| Executive | 11 | 3 | 3 | test-file count, notification channels, "full-text" search |
| Glossary | 6 | 1 | 1 | digest definition |
| User and admin manuals | 18 | 8 | 6 | vector search, closure, escalation timing and recipient, importer holders, ladder seeding; `/risk/simulate` (a code defect) |
| Developer documents | 9 | 4 | 4 | vector search; a register written for 0.35.1; status version |
| Frontend | 11 | 6 | 6 | 0.39.1 console changes, site builder state |
| Design | 12 | 5 | 5 | pill case, inline-style count, logo files, criticality pill |
| Testing | 7 | 5 | 5 | counts, `test.sh`, `conftest.py` and RLS test lines |
| **Total** | **204** | **48** | **46** | |

Statements written from code reading were reliable (3 wrong of 38 in the architecture, database and security folders); statements inherited from older manuals and line citations carried most errors. The per-claim and per-diagram tables of this round, with their 0.39.1 citations, are in the git history of this file; the corrections they record are in the documents themselves.

## 4. Where the results are tracked now

| Register | Holds |
|---|---|
| [Risk and technical-debt register](risks-and-debt.md) | the 64 items of the 2026-11-17 audit (TD-01 to TD-64) and their status at 0.93.0, including the shipped names that still name one deployment (TD-31) |
| [Security risk register](../security/risk-register.md) | the 28 security risks R-01 to R-28, cross-referenced with the code-review findings SEC-01 to SEC-18 |
| [Code audit](../dev/audit.md) | code findings of the developer documentation work, AUD-01 to AUD-21 |
| [Test suite known issues](../testing/known-issues.md) | test-specific items with reproduction notes |

## 5. Hygiene

Checked on 2026-11-17 and again on 2026-12-20 for the re-verified documents: complete front matter, existing `related:` paths, no secrets, no Spanish, no TODO or TBD. Example networks use the RFC 5737 ranges. Two literal values are kept on purpose: the public GitHub organisation name in clone URLs and image names (it is the public distribution point, and `scripts/public-export.sh` maps the internal source URLs to it), and the Docker stack defaults of `VEYRS_SUBNET` and `VEYRS_CONSOLE_IP`, which are shipped product configuration that `scripts/ip-guard.sh` allow-lists. The generated `reference/configuration.md` and `reference/inventory.md` print code defaults, including the deployment-specific names of TD-31.

## 6. Limitations

- **Nothing was executed against the application.** The test suite was not run by the audits; statements about write paths come from reading the code. The test results quoted in `docs/dev/` are those of one full run on 2026-12-19 at 07c93fe.
- **The generators' `--check` modes were not run on 2026-12-20**: they import the application, and the documentation host has no application environment. Whether the generated references are current was judged by comparing their content with the code (see [failed tests](../dev/failed-tests.md) #4 and #5).
- **No live system was reachable** from the documentation host: replication, backup timers, installed unit files, actual RLS policies and row counts come from the code and from the facts collected on 2026-12-19 into `site/devref/data/`.
- **No browser session.** Console behaviour, focus order and rendering are read from code; contrast is computed, not measured on screen.
- **External systems** (ITSM, scanner consoles, Confluence, NetBox, LDAP, RADIUS, OIDC, vault, SMTP, Telegram) were not exercised.
- **Line numbers drift with every release.** `scripts/check-docs-refs.py` catches citations that leave the file and warns on likely drift; it cannot tell whether a sentence still describes its line.
