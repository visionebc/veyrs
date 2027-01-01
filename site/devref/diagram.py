"""Architecture diagram (GitDiagram-style) for the developer reference.

The graph is authored by hand in devref-data/diagram.json (groups, nodes with the
source paths they stand for, labelled edges). The build checks it against the code:
every path must exist, and every edge between two code nodes must be backed by an
import, call, getattr or reference from the analyser (``backing``). An edge to an
external node (appliances, databases, the operator) must say ``"kind": "runtime"``
and cite a ``file:line`` that exists. Anything else is a build error.
"""
from __future__ import annotations

import collections
import json
import pathlib


def files_of(paths: list[str], a) -> set[str]:
    """Analysed Python files covered by a node's paths (a path ending in / is a directory)."""
    out = set()
    for p in paths:
        out |= {f for f in a.files if f == p or (p.endswith("/") and f.startswith(p))}
    return out


def backing(src_files: set[str], dst_files: set[str], a) -> list[str]:
    """Evidence that code in src_files uses code in dst_files: imports first, then function edges."""
    ev = []
    for f in sorted(src_files):
        fi = a.files[f]
        hit = sorted(t for t in fi["import_targets"] if a.mods.get(t) in dst_files)
        if hit:
            ev.append(f"{f} imports {hit[0]}")
            if len(ev) >= 3:
                return ev
    if ev:
        return ev
    for f in sorted(src_files):
        for fid in a.files[f]["funcs"]:
            fn = a.funcs[fid]
            for key in ("calls", "getattr_calls", "refs"):
                hit = [c for c in fn.get(key, []) if a.funcs.get(c, {}).get("path") in dst_files]
                if hit:
                    return [f"{fid} {key} {hit[0]}"]
    return []


def validate(d: dict, a, src: pathlib.Path) -> tuple[list[str], dict]:
    """Errors (empty = valid) and, per edge index, its evidence."""
    errors, evidence = [], {}
    groups = {g["id"] for g in d["groups"]}
    nodes = {n["id"]: n for n in d["nodes"]}
    for n in d["nodes"]:
        if not n.get("external"):
            if n.get("group") not in groups:
                errors.append(f"diagram node {n['id']}: unknown group {n.get('group')!r}")
            for p in n.get("paths") or ["(none)"]:
                if not (src / p).exists():
                    errors.append(f"diagram node {n['id']}: path {p} does not exist in the source")
            if not files_of(n.get("paths", []), a):
                errors.append(f"diagram node {n['id']}: no analysed Python file under {n.get('paths')}")
    for i, e in enumerate(d["edges"]):
        s, t = nodes.get(e["from"]), nodes.get(e["to"])
        if not s or not t:
            errors.append(f"diagram edge {e['from']} -> {e['to']}: unknown node")
            continue
        if e.get("kind") == "runtime":
            path, _, line = e.get("cite", "").partition(":")
            ok = path and line.isdigit() and (src / path).is_file() and \
                int(line) <= (src / path).read_text(encoding="utf-8", errors="replace").count("\n") + 1
            if not ok:
                errors.append(f"diagram edge {e['from']} -> {e['to']}: runtime edge needs a valid cite file:line (got {e.get('cite')!r})")
            evidence[i] = [f"runtime, {e.get('cite')}"]
            continue
        if s.get("external") or t.get("external"):
            errors.append(f"diagram edge {e['from']} -> {e['to']}: an edge to an external node must be kind runtime with a cite")
            continue
        ev = backing(files_of(s["paths"], a), files_of(t["paths"], a), a)
        if not ev:
            errors.append(f"diagram edge {e['from']} -> {e['to']}: no import/call/reference from {s['paths']} into {t['paths']}")
        evidence[i] = ev
    return errors, evidence


SHAPES = {"rect": ('["', '"]'), "cyl": ('[("', '")]'), "circle": ('(("', '"))')}


def mermaid(d: dict) -> str:
    """flowchart LR (TD came out 5 500 px wide): one subgraph per group, externals outside, labelled edges, class per group."""
    q = lambda s: s.replace('"', "'")
    lines = ["flowchart LR"]
    by_g = collections.defaultdict(list)
    for n in d["nodes"]:
        by_g[n.get("group")].append(n)
    node = lambda n: "{}{}{}{}".format(n["id"], SHAPES[n.get("shape", "rect")][0], q(n["label"]), SHAPES[n.get("shape", "rect")][1])
    for n in by_g.get(None, []):
        lines.append("  " + node(n))
    for g in d["groups"]:
        lines.append(f'  subgraph G_{g["id"]}["{q(g["label"])}"]')
        lines.append("    direction TB")
        lines += ["    " + node(n) for n in by_g.get(g["id"], [])]
        lines.append("  end")
    for e in d["edges"]:
        arrow = "-.->" if e.get("kind") == "runtime" else "-->"
        lines.append(f'  {e["from"]} {arrow}|"{q(e["label"])}"| {e["to"]}')
    for g in d["groups"]:
        lines.append(f'  classDef c_{g["id"]} fill:{g["fill"]},stroke:{g["stroke"]},stroke-width:1.5px,color:#0f172a')
        ids = [n["id"] for n in by_g.get(g["id"], [])]
        if ids:
            lines.append(f'  class {",".join(ids)} c_{g["id"]}')
        lines.append(f'  style G_{g["id"]} fill:#ffffff,stroke:{g["stroke"]},stroke-dasharray:4 3')
    lines.append("  classDef c_ext fill:#e2e8f0,stroke:#334155,stroke-width:1.5px,color:#0f172a")
    ext = [n["id"] for n in by_g.get(None, [])]
    if ext:
        lines.append(f'  class {",".join(ext)} c_ext')
    return "\n".join(lines)


def group_mermaid(g: dict, d: dict, a, link) -> str:
    """Module-level drill-down of one group: its files and the imports between them (auto-generated)."""
    files = set()
    for n in d["nodes"]:
        if n.get("group") == g["id"]:
            files |= files_of(n["paths"], a)
    files = {f for f in files if not a.files[f]["is_test"]}
    edges = {(f, a.mods[t]) for f in files for t in a.files[f]["import_targets"] if a.mods.get(t) in files}
    if len(files) > 45:   # keep it readable: the most connected files
        deg = collections.Counter(x for e in edges for x in e)
        files = {f for f, _ in sorted(deg.items(), key=lambda kv: (-kv[1], kv[0]))[:45]}  # ties by name: stable builds
        edges = {e for e in edges if e[0] in files and e[1] in files}
    ids = {f: f"m{i}" for i, f in enumerate(sorted(files))}
    lines = ["flowchart LR"] + [f'  {ids[f]}["{a.files[f]["module"]}"]' for f in sorted(files)]
    lines += [f"  {ids[s]} --> {ids[t]}" for s, t in sorted(edges)]
    lines += [f'  click {ids[f]} "{link(f)}"' for f in sorted(files)]
    lines.append(f'  classDef c fill:{g["fill"]},stroke:{g["stroke"]},color:#0f172a')
    if files:
        lines.append("  class " + ",".join(ids[f] for f in sorted(files)) + " c")
    return "\n".join(lines)


def markdown(d: dict, mer: str, url_of) -> str:
    """The .md version of the page (like gitdiagram.com/<owner>/<repo>.md)."""
    out = [f"# {d['title']}", "", *[p + "\n" for p in d["overview"]], "## Diagram", "", "```mermaid", mer, "```", "", "## Components", ""]
    groups = {g["id"]: g for g in d["groups"]}
    for g in d["groups"]:
        out.append(f"### {g['label']}\n\n{g['tour']}\n")
        for n in d["nodes"]:
            if n.get("group") == g["id"]:
                out.append(f"- **{n['label']}** — " + ", ".join(f"[`{p}`]({url_of(p)})" for p in n["paths"]))
        out.append("")
    out.append("## Relationships\n")
    names = {n["id"]: n["label"] for n in d["nodes"]}
    out += [f"- {names[e['from']]} → {names[e['to']]}: {e['label']}" + (f" (runtime, `{e['cite']}`)" if e.get("kind") == "runtime" else "")
            for e in d["edges"]]
    return "\n".join(out) + "\n"
