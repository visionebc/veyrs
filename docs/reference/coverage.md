---
title: Documentation coverage index
purpose: Measures how much of the system the hand-written documentation covers.
scope: Routes, tags, tables, settings, modules, CLI commands, units and front matter. Each figure states how it was counted.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py]
related: [reference/traceability.md, audit/README.md]
---

# Documentation coverage index

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.
> Documentation-derived: rewritten by every run, not byte-checked by tests.


> [!IMPORTANT]
> The generated references (API, configuration, permissions, schema, inventory) cover 100% of their items **by construction** - they are produced from the code. The percentages below measure the **hand-written** documents only, by text search: a mention is counted, its quality is not. Read them as "where is nothing written", not as a quality score.

| Domain | Measure | Covered | Total | Coverage |
|---|---|---|---|---|
| API | Paths mentioned verbatim in hand-written docs | 439 | 715 | 61% |
| API | Tags named in functional docs / manuals | 41 | 41 | 100% |
| API | Operations in the generated reference | 906 | 906 | 100% (generated) |
| Database | Tables drawn in `database/er-diagrams.md` | 236 | 236 | 100% |
| Database | Tables named anywhere in hand-written docs | 236 | 236 | 100% |
| Database | Tables in the generated schema reference | 236 | 236 | 100% (generated) |
| Configuration | `VEYRS_*` settings named in hand-written docs | 84 | 84 | 100% |
| Backend | Modules mentioned by path or dotted name | 409 | 447 | 91% |
| Backend | Modules referenced by a test file | 327 | 447 | 73% |
| Operations | CLI commands named in hand-written docs | 52 | 54 | 96% |
| Operations | Shipped systemd units named in hand-written docs | 30 | 30 | 100% |
| Quality | Hand-written docs with complete front matter | 138 | 138 | 100% |

## Gaps

- **CLI commands never named** (2): `intel-sources due`, `intel-sources recompute`
