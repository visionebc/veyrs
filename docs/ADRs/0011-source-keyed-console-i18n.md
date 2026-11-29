---
title: ADR 0011: Source-keyed console i18n with a post-render pass
purpose: Record how the console is translated into six languages without rewriting its existing templates, and the limits of that choice.
scope: Console catalogs, VEYRS.t, the MutationObserver translation pass, data-no-i18n, the extraction and check scripts; the backend gettext uses the same keying.
version: 0.45.0
verified: 2026-11-29
status: Implemented
sources: [frontend/console/app.js, scripts/i18n-extract.py, scripts/i18n-check.py, backend/veyrs/i18n.py, tests/test_console_platform.py, tests/js/console_platform.mjs, tests/test_backend_i18n.py]
related: [functional/i18n.md, ADRs/README.md, ADRs/0010-optional-modules.md]
---

# ADR 0011 - Source-keyed console i18n with a post-render pass

**Status:** Accepted · **Date:** 2026-11-29 · **Implemented in:** 0.46 (platform branch)

## Context

The console is ~10,500 lines of plain JavaScript that renders English HTML
through template literals (roughly 2,600 distinct UI strings), with no build
step and no dependency by design. The owner required six languages (en, de,
es, fr, it, rm); Romansh (`rm`) was withdrawn in 0.48.0 at the owner's request,
leaving five. Rewriting every template to call a translation function is a
multi-week change that would conflict with every parallel feature branch and
regress the screens it touches.

## Decision

1. **Catalogs are keyed by the English source text**, not by synthetic ids:
   `{"Save changes": "Änderungen speichern"}`. English needs no catalog; any
   missing string falls back to English, string by string.
2. **New code calls `VEYRS.t(source, vars)`** with `{name}` placeholders.
3. **Existing code is translated after it renders**: one `MutationObserver`
   on the document translates text nodes and the `title`, `placeholder`,
   `aria-label`, `alt` attributes by exact whitespace-normalised match, plus
   pattern entries whose placeholders capture the values (numeric-named
   placeholders only match numbers). It runs only for a non-English language.
4. **Data is protected structurally**: `code/pre/textarea/.mono` and every
   `data-no-i18n` container (data table columns, record headings, account and
   organization names) are skipped; input values are never touched.
5. **The English catalog is generated** from the sources by a purpose-built
   lexer (`scripts/i18n-extract.py`), and a test fails when it is stale;
   `scripts/i18n-check.py` validates every translation (JSON, no unknown keys,
   placeholders preserved) and reports coverage.
6. Changing language reloads the console (text cannot be un-translated in
   place).

## Alternatives rejected

* **Rewrite every template with `t()` calls.** Correct but huge, conflicts with
  every branch, and new code would still need a fallback for strings someone
  forgot.
* **Synthetic message ids.** Need a second mapping for every string and make
  the English text in the code meaningless; source keys make the code the
  catalog.
* **A third-party i18n library or a build step.** Contradicts the
  zero-dependency console (its own SCA would flag the library).
* **Server-side rendering per language.** The console is static by design.

## Consequences

* A text node made of literal text and an interpolated value is matched as a
  pattern; one split by markup (`Click <strong>Save</strong> now`) is three
  separate strings to translate -- translators see fragments in that case.
* A piece of user data outside the marked containers that is exactly equal to
  a UI string would be displayed translated (never altered). The main data
  containers are marked; new pages should mark theirs.
* Cost: one observer callback per DOM change, O(1) map lookups per text node,
  pattern regexes only for nodes containing their literal fragment. Zero cost
  in English.

## Check against 0.45.0 (platform branch)

Implemented as described. English core catalog: 2,605 strings. Translations
for de/es/fr/it/rm: empty catalogs, delivered later; the fallback is tested
(`tests/js/console_platform.mjs`, `tests/test_backend_i18n.py`).
