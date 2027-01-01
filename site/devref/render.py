"""Developer reference — renders the static analysis (analyze.py) and the collected
runtime facts (data/) as Docs Center pages under /dev/. Port of the SATOM tool.

Called by site/build.py:
    dev = render.Devref(ROOT, data_dir).analyze()
    dev.render(out_dir / "dev", ctx, helpers)       # helpers: page(), articles
"""
from __future__ import annotations

import collections
import datetime
import gzip
import html
import json
import pathlib
import re
import urllib.parse

import ipaddress

import analyze as an
import diagram as dg

CAT = "dev"
LIMITS = ("Static analysis: calls are resolved by name (module functions, imported symbols, "
          "<code>self.</code>/<code>cls.</code> methods, <code>Class.method</code>). A function used as a value "
          "(callback argument, dispatch table, <code>target=</code>, <code>view_func=</code>, decorator) is a "
          "<i>reference</i>; <code>getattr(x, \"name\")</code> with a literal name is followed; <code>getattr</code> or "
          "<code>import_module</code> with a computed name is listed as <i>unresolved dynamic dispatch</i>. Calls through "
          "plain variables are not followed. Database, HTTP and filesystem operations are detected by call "
          "patterns. Docstrings are the author's statement and are shown as such, not as verified behaviour.")


def md_safe(t: str) -> str:
    """The markdown subset of a generated explanation, escaped: paragraphs, bullet lists,
    `code` and **bold**. No raw HTML, no links."""
    def inline(x):
        x = esc(x)
        x = re.sub(r"`([^`]+)`", r"<code>\1</code>", x)
        return re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", x)
    out = []
    for block in re.split(r"\n\s*\n", (t or "").strip()):
        lines = [ln.strip() for ln in block.splitlines() if ln.strip()]
        if lines and all(re.match(r"[-*] |\d+\. ", ln) for ln in lines):
            out.append("<ul>" + "".join("<li>" + inline(re.sub(r"^([-*]|\d+\.) ", "", ln)) + "</li>" for ln in lines) + "</ul>")
        elif lines:
            out.append(f"<p>{inline(' '.join(lines))}</p>")
    return "".join(out)


def esc(s) -> str:
    return html.escape(str(s if s is not None else ""), quote=True)


def anchor(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", s)


def strip_param(nodeid: str) -> str:
    return re.sub(r"\[.*\]$", "", nodeid)


def rule_regex(rule: str):
    """FastAPI path -> regex: {name:path} matches across segments, {name} one segment."""
    rx = re.escape(rule)
    rx = re.sub(r"\\\{[^}:]+:path\\\}", ".+", rx)
    rx = re.sub(r"\\\{[^}]+\\\}", "[^/]+", rx)
    return re.compile(rx + "/?$")



# tests/ is export-ignore in the product, so its literals never passed the release's
# deny-by-default address guard; the copy every node ships (and GitHub) carries this
# reference, so test-derived text keeps only the ranges that guard always allows.
# shortcut: a 4-part version tuple in a test (four dotted numbers) is masked too.
_KEEP_NETS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "127.0.0.0/8", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
    "198.18.0.0/15", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "::1/128", "2001:db8::/32", "ff00::/8")]
_IP_TOKEN = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])"
                       r"|(?<![\w.:])[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w.:])")


def mask_test_ips(text: str) -> str:
    def one(m):
        try:
            ip = ipaddress.ip_address(m.group(0))
        except ValueError:
            return m.group(0)
        if any(ip in n for n in _KEEP_NETS if n.version == ip.version):
            return m.group(0)
        return "x.x.x.x" if ip.version == 4 else "x:x::x"
    return _IP_TOKEN.sub(one, text)

class Devref:
    def __init__(self, src: pathlib.Path, data_dir: pathlib.Path, commit: str | None = None):
        self.src = pathlib.Path(src)
        self.data_dir = pathlib.Path(data_dir)
        self._commit = commit
        # build.py sets this to the publication redaction: page names and source
        # links are made from the REDACTED path, so the redaction of the page text
        # cannot turn a link into one that no longer matches its page.
        self.redact = lambda s: s

    # ================================================================ analysis
    def analyze(self):
        self.a = an.Analyzer(self.src).run()
        a = self.a
        self.commit = self._commit or self._git("rev-parse", "HEAD") or "unknown"
        self.commit_date = self._git("log", "-1", "--format=%cI") or ""
        m = re.search(r'^version\s*=\s*"([^"]+)"', (self.src / "pyproject.toml").read_text(), re.M)
        self.version = m.group(1) if m else "?"
        self.routes = self._json("routes.json")
        self.schema = self._json("schema.json")
        self.db_tables = {c["t"] for c in (self.schema or {}).get("columns") or []}
        p = self.data_dir / "results.json.gz"
        self.audit = json.load(gzip.open(p, "rt", encoding="utf-8")) if p.exists() else None
        if self.audit:
            self.audit.setdefault("trend", [self.audit["run"]])
            self.audit.setdefault("findings", [])
        self.prev_manifest = self._json("manifest.json")
        # --- routes -> handlers
        self.endpoints = []
        by_fid = collections.defaultdict(list)
        for r in (self.routes or {}).get("routes", []):
            fid = f"{r['module']}:{r['qualname']}" if r.get("module") else None
            if fid not in a.funcs:
                fid = None
            ep = dict(r, fid=fid, bp=(r.get("tags") or [None])[0])
            self.endpoints.append(ep)
            if fid:
                by_fid[fid].append(ep)
        self.routes_by_fid = by_fid
        self.ep_rx = [(ep, rule_regex(ep["rule"])) for ep in self.endpoints]
        # --- tests -> results
        self.results = {}
        if self.audit:
            agg = collections.defaultdict(lambda: {"passed": 0, "failed": 0, "error": 0, "skipped": 0, "dur": 0.0, "msgs": []})
            for r in self.audit["results"]:
                k = strip_param(r["nodeid"])
                x = agg[k]
                x[r["outcome"]] = x.get(r["outcome"], 0) + 1
                x["dur"] += r["duration"] or 0
                if r["outcome"] in ("failed", "error") and r["message"]:
                    x["msgs"].append((r["nodeid"], r["message"]))
            self.results = agg
        for t in a.tests.values():
            r = self.results.get(t["id"])
            if r is None:
                t["status"] = "Not Executed" if self.audit else "Discovered"
            elif r["failed"] or r["error"]:
                t["status"] = "Failed"
            elif r["passed"]:
                t["status"] = "Passed"
            else:
                t["status"] = "Skipped"
            t["result"] = r
            # endpoints hit by literal URL / endpoint name
            hits = set()
            for u in t["urls"]:
                path = u.split("?")[0]
                for ep, rx in self.ep_rx:
                    if rx.match(path):
                        hits.add(ep["endpoint"])
            t["endpoints"] = sorted(hits)
        # --- function <- tests
        self.tests_of = collections.defaultdict(list)
        self.ep_tests = collections.defaultdict(list)
        self.table_tests = collections.defaultdict(set)
        model_tables = {k: v["table"] for k, v in a.models.items()}
        for t in a.tests.values():
            for fid in t["targets"]:
                self.tests_of[fid].append(t["id"])
            for e in t["endpoints"]:
                self.ep_tests[e].append(t["id"])
                for ep in self.endpoints:
                    if ep["endpoint"] == e and ep["fid"]:
                        self.tests_of[ep["fid"]].append(t["id"])
            for m in t["models"]:
                self.table_tests[model_tables[m]].add(t["id"])
        for k in self.tests_of:
            self.tests_of[k] = sorted(set(self.tests_of[k]))
        # reachable from directly tested functions (static)
        seen = set(self.tests_of)
        stack = list(seen)
        while stack:
            f = a.funcs.get(stack.pop())
            for c in (f or {}).get("calls", []) + (f or {}).get("getattr_calls", []) + (f or {}).get("refs", []):
                if c not in seen and c in a.funcs:
                    seen.add(c)
                    stack.append(c)
        self.reached = seen
        # --- packages
        self.pkgs = collections.defaultdict(list)
        for path in a.files:
            self.pkgs[self.pkg_of(path)].append(path)
        self.app_funcs = [f for f in a.funcs.values() if not f["path"].startswith("tests/")]
        self.cycles = self._cycles()
        self.dupes = self._dupes()
        self.dead = self._dead()
        self.migrations = self._migrations()
        self.cov = self._coverage()
        self.expl = self._explanations()
        # the architecture diagram is checked against the code: build.py fails on these
        self.diagram = self._json("diagram.json")
        self.errors, self.diagram_ev = dg.validate(self.diagram, a, self.src) if self.diagram else ([], {})
        return self

    def _coverage(self):
        """Measured line/branch coverage (devref-data/coverage.json.gz) mapped onto functions.
        Only for files identical at the measured and the documented commit; f["cov"] is
        None (file not measured), "older" (file changed since) or a dict of counts."""
        p = self.data_dir / "coverage.json.gz"
        if not p.exists():
            return None
        c = json.load(gzip.open(p, "rt", encoding="utf-8"))
        if c["commit"] and self.commit.startswith(c["commit"][:12]):
            changed = set()
        else:
            known = self._git("cat-file", "-t", c["commit"]) == "commit"
            changed = set(self._git("diff", "--name-only", c["commit"], self.commit).splitlines()) if known else None
        nested = collections.defaultdict(list)
        for f in self.a.funcs.values():
            if f["parent_fn"]:
                nested[f["parent_fn"]].append((f["line"], f["end"]))
        c["same"], c["older"] = set(), set()
        for path, fc in c["files"].items():
            if path in self.a.files:
                (c["older"] if changed is None or path in changed else c["same"]).add(path)
        for f in self.app_funcs:
            fc = c["files"].get(f["path"])
            if fc is None:
                f["cov"] = None
                continue
            if f["path"] in c["older"]:
                f["cov"] = "older"
                continue
            own = set(range(f["body_line"], f["end"] + 1))
            for lo, hi in nested.get(f["id"], []):
                own -= set(range(lo, hi + 1))      # a nested def's body is its own entry
            e, m = own & set(fc["e"]), own & set(fc["m"])
            f["cov"] = {"l": len(e), "n": len(e) + len(m),
                        "be": sum(1 for x, _ in fc["eb"] if x in own), "bn": sum(1 for x, _ in fc["eb"] + fc["mb"] if x in own)}
        return c

    def _explanations(self):
        p = self.data_dir / "explanations.json.gz"
        st = collections.Counter()
        if not p.exists():
            return None
        d = json.load(gzip.open(p, "rt", encoding="utf-8"))
        items = d.get("items") or {}
        for f in self.a.funcs.values():
            it = items.get(f"{f['path']}::{f['qual']}")
            f["expl"] = it["t"] if it and it.get("h") == f["src_sha1"] else None
            if not f["path"].startswith("tests/"):
                st["present" if f["expl"] else "stale" if it else "missing"] += 1
        d["state"] = st
        return d

    def file_cov(self, path: str) -> str:
        fc = (self.cov or {}).get("files", {}).get(path)
        if fc is None:
            return "—"
        if path in self.cov["older"]:
            return '<span class="muted">older version</span>'
        n = len(fc["e"]) + len(fc["m"])
        return f'{100 * len(fc["e"]) // n} %' if n else "—"

    def _measured_cov_html(self) -> str:
        c = self.cov
        if not c:
            return ('<div class="callout callout-warning"><p class="callout-title">Line and branch coverage: not measured</p>'
                    '<p>No <code>coverage.json.gz</code> in <code>site/devref/data/</code>: run the whole suite with coverage and '
                    '<code>scripts/devref-collect.py --results</code> (see <a href="testing.html">Testing</a>).</p></div>')
        t = c.get("totals") or {}
        g = collections.defaultdict(lambda: [0, 0, 0, 0])
        frows = []
        for path in sorted(c["same"] | c["older"]):
            fc = c["files"][path]
            fi = self.a.files[path]
            if fi["is_test"]:
                continue
            k = g[self.group_of(fi["module"])]
            n, be, bn = len(fc["e"]) + len(fc["m"]), len(fc["eb"]), len(fc["eb"]) + len(fc["mb"])
            k[0] += len(fc["e"]); k[1] += n; k[2] += be; k[3] += bn
            frows.append(f'<tr><td><a href="{self.file_page(path)}"><code>{esc(path)}</code></a></td><td class="c">{len(fc["e"])}/{n}</td>'
                         f'<td class="c">{self.file_cov(path)}</td><td class="c">{f"{100 * be // bn} %" if bn else "—"}</td></tr>')
        grows = "".join(f'<tr><td><code>{esc(k)}</code></td><td class="c">{v[0]:,}/{v[1]:,}</td><td class="c">{100 * v[0] // max(1, v[1])} %</td>'
                        f'<td class="c">{f"{100 * v[2] // v[3]} %" if v[3] else "—"}</td></tr>' for k, v in sorted(g.items(), key=lambda kv: -kv[1][1]))
        mapped = [f for f in self.app_funcs if isinstance(f.get("cov"), dict) and f["cov"]["n"]]
        never = [f for f in mapped if not f["cov"]["l"]]
        full = [f for f in mapped if f["cov"]["l"] == f["cov"]["n"]]
        return ('<h2 id="measured">Measured line and branch coverage</h2>'
                f'<p>coverage.py (pytest-cov, line + branch) over the whole suite, full run of {esc(c["run"])} on <code>{esc(c["commit"][:9])}</code> (finished {esc(c.get("finished_at") or "")}). '
                f'Mapped onto functions only for the {len(c["same"]):,} files identical at that commit and the documented one; {len(c["older"]):,} files changed since are shown '
                'as "older version". A function\'s lines are its body without nested functions (the <code>def</code> line runs at import, not when the function runs). '
                'Line coverage says a line ran during some test, not that an assertion checked what it did.</p>'
                '<div class="dv-tiles">' + "".join(f"<div><b>{v}</b><span>{k}</span></div>" for k, v in [
                    ("Lines", f'{100 * t.get("covered_lines", 0) / max(1, t.get("num_statements", 0)):.1f} %'), ("Lines + branches (coverage.py total)", f'{t.get("percent_covered", 0):.1f} %'), ("Statements", f'{t.get("covered_lines", 0):,}/{t.get("num_statements", 0):,}'),
                    ("Branches", f'{t.get("covered_branches", 0):,}/{t.get("num_branches", 0):,}'), ("Functions fully covered", f"{len(full):,}"),
                    ("Functions partly covered", f"{len(mapped) - len(full) - len(never):,}"), ("Functions never executed", f"{len(never):,}")]) + "</div>"
                '<h3 id="measured-module">By module</h3><div class="dc-table"><table><thead><tr><th>Group</th><th>Lines</th><th>Line %</th><th>Branch %</th></tr></thead><tbody>' + grows + "</tbody></table></div>"
                '<h3 id="measured-files">By file</h3><input class="dv-filter" data-target="#covftbl" placeholder="Filter files…"><div class="dc-table"><table id="covftbl"><thead><tr><th>File</th><th>Lines</th><th>Line %</th><th>Branch %</th></tr></thead><tbody>' + "".join(frows) + "</tbody></table></div>"
                f'<h3 id="never">Functions never executed by the suite ({len(never):,})</h3><input class="dv-filter" data-target="#nevertbl" placeholder="Filter…"><div class="dc-table"><table id="nevertbl"><thead><tr><th>Function</th><th>Statements</th><th>Where</th></tr></thead><tbody>'
                + "".join(f'<tr><td>{self.fn_link(f["id"])}</td><td class="c">{f["cov"]["n"]}</td><td>{self.src_link(f["path"], f["line"])}</td></tr>' for f in never[:2000]) + "</tbody></table></div>"
                '<h2 id="static">Static reachability (not line coverage)</h2>')

    def cov_text(self, f) -> str:
        c = f.get("cov")
        if not self.cov:
            return "Not measured (no coverage run yet; see <a href=\"dev-coverage.html\">Test coverage</a>)."
        run = f'full run {esc(self.cov["run"])} on <code>{esc(self.cov["commit"][:9])}</code>'
        if c is None:
            return f"Not in the coverage report ({run})."
        if c == "older":
            return f"Measured on an older version of this file ({run}): not mapped."
        if not c["n"]:
            return f"No executable statements of its own ({run})."
        br = f' · branches {c["be"]}/{c["bn"]} ({100 * c["be"] // c["bn"]} %)' if c["bn"] else ""
        bad = ' <b class="dv-bad-t">never executed by the suite</b>' if not c["l"] else ""
        return f'Lines {c["l"]}/{c["n"]} ({100 * c["l"] // c["n"]} %){br}{bad} · measured, {run}.'

    def _git(self, *args) -> str:
        import subprocess
        return subprocess.run(["git", "-C", str(self.src), *args], capture_output=True, text=True).stdout.strip()

    def _json(self, name):
        p = self.data_dir / name
        return json.loads(p.read_text()) if p.exists() else None

    @staticmethod
    def pkg_of(path: str) -> str:
        d = path.rpartition("/")[0]
        return d or "(root)"

    def group_of(self, module: str) -> str:
        """veyrs.features.<feature>, veyrs.<package>, else the top directory."""
        parts = module.split(".")
        if parts[0] != "veyrs":
            return parts[0]
        if len(parts) >= 3 and parts[1] == "features":
            return f"veyrs.features.{parts[2]}"
        if len(parts) >= 2 and (self.src / "backend" / "veyrs" / parts[1]).is_dir():
            return f"veyrs.{parts[1]}"
        return "veyrs (core)"

    def _cycles(self):
        a = self.a
        graph = {fi["module"]: sorted(fi["import_targets"]) for fi in a.files.values() if not fi["is_test"]}
        index, low, onstack, st, out, i = {}, {}, set(), [], [], [0]

        def strong(v):
            index[v] = low[v] = i[0]; i[0] += 1; st.append(v); onstack.add(v)
            for w in graph.get(v, []):
                if w not in graph:
                    continue
                if w not in index:
                    strong(w); low[v] = min(low[v], low[w])
                elif w in onstack:
                    low[v] = min(low[v], index[w])
            if low[v] == index[v]:
                comp = []
                while True:
                    w = st.pop(); onstack.discard(w); comp.append(w)
                    if w == v:
                        break
                if len(comp) > 1:
                    out.append(sorted(comp))
        import sys
        sys.setrecursionlimit(10000)
        for v in graph:
            if v not in index:
                strong(v)
        return sorted(out, key=len, reverse=True)

    def _dupes(self):
        groups = collections.defaultdict(list)
        for f in self.app_funcs:
            if f["hash"]:
                groups[f["hash"]].append(f["id"])
        return sorted([g for g in groups.values() if len(g) > 1], key=len, reverse=True)

    def _dead(self):
        a = self.a
        allstrings = set()
        for f in a.funcs.values():
            allstrings.update(f["strings"])
        allnames = collections.Counter()
        for fi in a.files.values():
            tree = fi.get("_tree")
            if tree is None:
                continue
            for n in ast_walk_names(tree):
                allnames[n] += 1
        out = []
        for f in self.app_funcs:
            if f["callers"] or f["id"] in self.routes_by_fid or f["decorators"] or f["vis"].startswith("dunder"):
                continue
            if f["type"] in ("nested function",) or f["cls"]:
                continue
            if f["path"].startswith(("scripts/", "tools/", "site/", "integrations/")):
                continue
            if f["name"] in allstrings or allnames[f["name"]] >= 1 or self.tests_of.get(f["id"]):
                continue
            out.append(f["id"])
        return out

    def _migrations(self):
        """VEYRS has no Alembic: the models are the schema (init-db / sync-schema). The
        ordered, hand-written exceptions are the schema steps in veyrs/schema_steps/."""
        out = []
        for p in sorted((self.src / "backend" / "veyrs" / "schema_steps").glob("*.py")):
            t = p.read_text(encoding="utf-8", errors="replace")
            doc = re.match(r'\s*"""(.*?)(?:\n\n|""")', t, re.S)
            tables = sorted(set(re.findall(r"(?:ALTER|CREATE|UPDATE|INSERT INTO|DELETE FROM|ON)\s+(?:TABLE\s+)?(?:IF\s+(?:NOT\s+)?EXISTS\s+)?([a-z_]{3,})\b", t)) & self.db_tables)
            out.append({"file": f"backend/veyrs/schema_steps/{p.name}", "rev": p.stem, "down": "",
                        "doc": " ".join((doc.group(1) if doc else "").split())[:200], "tables": tables})
        return out

    # ================================================================== links
    def page_slugs(self) -> set[str]:
        s = {f"dev-{n}" for n in FIXED_PAGES}
        for path in self.a.files:
            s.add(self.file_page(path)[:-5])
        for pkg in self.pkgs:
            s.add(self.pkg_page(pkg)[:-5])
        return s

    def file_page(self, path: str) -> str:
        pre = "t" if path.startswith("tests/") and pathlib.PurePosixPath(path).name.startswith("test_") else "f"
        # redact the slug itself: "seed-<device>-py" is what the page text redaction would make of it
        return f"dev-{pre}-{an.file_slug(self.redact(an.file_slug(path)))}.html"

    def pkg_page(self, pkg: str) -> str:
        return f"dev-p-{an.file_slug(pkg)}.html"

    def fn_url(self, fid: str) -> str:
        f = self.a.funcs[fid]
        return f"{self.file_page(f['path'])}#fn-{anchor(f['qual'])}"

    def cls_url(self, cid: str) -> str:
        c = self.a.classes[cid]
        return f"{self.file_page(c['path'])}#cls-{anchor(c['qual'])}"

    def test_url(self, tid: str) -> str:
        t = self.a.tests[tid]
        return f"{self.file_page(t['path'])}#fn-{anchor(self.a.funcs[t['fid']]['qual'])}"

    def src_url(self, path: str, line: int | None = None) -> str:
        return f"dev-source.html?f={urllib.parse.quote(self.redact(path))}" + (f"#L{line}" if line else "")

    def fn_link(self, fid: str, short: bool = False) -> str:
        if fid not in self.a.funcs:
            return f"<code>{esc(fid)}</code>"
        f = self.a.funcs[fid]
        label = f["qual"] if short else f"{f['module']}.{f['qual']}"
        return f'<a href="{self.fn_url(fid)}"><code>{esc(label)}</code></a>'

    def src_link(self, path, line=None, label=None) -> str:
        lab = label or (f"{path}:{line}" if line else path)
        return f'<a class="dv-src" href="{self.src_url(path, line)}" title="View source"><code>{esc(lab)}</code></a>'

    def table_link(self, t: str) -> str:
        if self.schema and t not in self.db_tables:
            return f'<code>{esc(t)}</code> <span class="muted">(not in the database)</span>'
        return f'<a href="dev-tables.html#tbl-{anchor(t)}"><code>{esc(t)}</code></a>'

    def ep_link(self, ep: dict) -> str:
        return f'<a href="dev-endpoints.html#ep-{anchor(ep["endpoint"])}"><code>{esc(" ".join(ep["methods"]))} {esc(ep["rule"])}</code></a>'

    def status_badge(self, s: str) -> str:
        cls = {"Passed": "ok", "Failed": "bad", "Skipped": "warn", "Not Executed": "muted", "Discovered": "muted"}.get(s, "muted")
        return f'<span class="dv-badge dv-{cls}">{esc(s)}</span>'

    # ================================================================ render
    def render(self, out: pathlib.Path, ctx: dict, h: dict):
        """h: page(), redact(), scan(), md_to_html()."""
        self.out, self.ctx, self.h = out, ctx, h
        self.leaks: list[str] = []
        self.h.setdefault("redact", lambda x: x)
        self.h.setdefault("scan", lambda x, n: [])
        self.raw_index = {}
        self.search: list[dict] = []
        self.pages_written = 0
        self._render_files()
        self._render_packages()
        for name in FIXED_PAGES:
            getattr(self, "_p_" + name.replace("-", "_"))()
        self._raw_sources()
        self._write_search()
        self._write_manifest()
        return {"pages": self.pages_written, "leaks": self.leaks, "search": len(self.search)}

    ARTICLES = ("overview", "architecture", "execution-flow", "data-flow", "code-reference", "api", "database", "security",
                "processes", "testing", "failed-tests", "missing-tests", "guide", "audit", "maintenance")

    def write(self, fname: str, title: str, desc: str, body: str, crumbs: list[tuple[str, str]], toc=None, active=""):
        """One generated page in the Docs Center's own chrome (h["page"] from site/build.py)."""
        if fname.startswith("dev-t-"):
            body = mask_test_ips(body)
        # SATOM's generated markup -> the Docs Center's components
        body = (body.replace('class="dc-table"', 'class="tablewrap" tabindex="0"').replace('class="dc-eyebrow"', 'class="eyebrow"')
                .replace('<span class="dc-co-ico">ℹ️</span>', "").replace('<span class="dc-co-ico">⚠️</span>', "")
                .replace('class="dc-co dc-co-', 'class="callout callout-').replace('class="dc-co-title"', 'class="callout-title"'))
        body = re.sub(r'href="dev-(%s)\.html' % "|".join(self.ARTICLES), r'href="\1.html', body)
        body = body.replace('href="dev.html"', 'href="index.html"').replace('href="permissions.html"', 'href="../reference/permissions.html"')
        eyebrow, h1 = "", esc(title)
        m = re.match(r'\s*<p class="eyebrow">(.*?)</p>\s*<h1[^>]*>(.*?)</h1>', body, re.S) or re.match(r"\s*()<h1[^>]*>(.*?)</h1>", body, re.S)
        if m:
            eyebrow, h1, body = m.group(1), m.group(2), body[m.end():]
        if toc is None:
            toc = [{"id": i, "name": re.sub(r"<[^>]+>", "", t), "level": 2} for i, t in re.findall(r'<h2 id="([^"]+)">(.*?)</h2>', body)]
        crumbs = [(t, re.sub(r"^dev-(%s)\.html" % "|".join(self.ARTICLES), r"\1.html", u) if u else u) for t, u in crumbs]
        key = "dev/README" if active in ("dev", "") else ("dev/architecture" if active == "dev-diagram" else "dev/" + active[4:])
        page = self.h["page"](title=title, eyebrow=eyebrow, h1=h1, body=body, crumbs=crumbs, toc=toc, active=key, desc=desc,
                              extra_head=f'<link rel="stylesheet" href="assets/devref.css?v={self.ctx["devref_v"]}">'
                                         f'<script src="assets/devref.js?v={self.ctx["devref_v"]}" defer></script>')
        (self.out / fname).write_text(page, encoding="utf-8")
        self.pages_written += 1

    def idx(self, kind, name, url, path="", mod="", desc="", **kw):
        e = {"k": kind, "n": name, "u": url}
        if path:
            e["p"] = path
        if mod:
            e["m"] = mod
        if desc:
            e["x"] = desc[:110]
        e.update({k: v for k, v in kw.items() if v})
        self.search.append(e)

    # ------------------------------------------------------------ file pages
    def _render_files(self):
        a = self.a
        for path, fi in sorted(a.files.items()):
            is_test_file = self.file_page(path).startswith("dev-t-")
            grp = self.group_of(fi["module"])
            parts, toc = [], []
            parts.append(f'<p class="dc-eyebrow">{esc(fi["kind"])} · {esc(fi["lang"])}</p><h1>{esc(path)}</h1>')
            parts.append('<div class="dv-grid">' + "".join(f"<div><span>{k}</span><b>{v}</b></div>" for k, v in [
                ("Module", f"<code>{esc(fi['module'])}</code>"), ("Group", esc(grp)),
                ("Package", f'<a href="{self.pkg_page(self.pkg_of(path))}">{esc(self.pkg_of(path))}</a>'),
                ("Lines", f"{fi['loc']:,} ({fi['sloc']:,} code)"), ("Functions", len(fi["funcs"])),
                ("Classes", len(fi["classes"])), ("Source", self.src_link(path, None, "view source")),
                ("Blob", f"<code>{fi['sha']}</code>")]) + "</div>")
            parts.append(f'<p class="dv-purpose"><b>Purpose (module docstring):</b> {esc(fi["doc"]) if fi["doc"] else "<i>No module docstring.</i>"}</p>')
            # imports
            ins = sorted(fi["import_targets"])
            ins_html = ", ".join(f'<a href="{self.file_page(a.mods[m])}"><code>{esc(m)}</code></a>' for m in ins) or "—"
            ext = ", ".join(f"<code>{esc(x)}</code>" for x in sorted(fi["external"])) or "—"
            by = ", ".join(f'<a href="{self.file_page(a.mods[m])}"><code>{esc(m)}</code></a>' for m in sorted(fi["imported_by"])[:80]) or "—"
            more = f" … and {len(fi['imported_by']) - 80} more" if len(fi["imported_by"]) > 80 else ""
            parts.append('<h2 id="deps">Dependencies</h2>')
            toc.append({"id": "deps", "name": "Dependencies", "level": 2})
            parts.append(f'<dl class="dv-dl"><dt>Imports (internal)</dt><dd>{ins_html}</dd><dt>Imports (external libraries / stdlib)</dt><dd>{ext}</dd>'
                         f'<dt>Imported by</dt><dd>{by}{more}</dd></dl>')
            if not fi["is_test"]:
                tfiles = sorted({self.a.tests[t]["path"] for fid in fi["funcs"] for t in self.tests_of.get(fid, [])})
                parts.append(f'<dl class="dv-dl"><dt>Test files that call into this file</dt><dd>' +
                             (", ".join(f'<a href="{self.file_page(p)}"><code>{esc(p)}</code></a>' for p in tfiles) or "<b>None found</b> (static)") + "</dd></dl>")
            if fi["todos"]:
                parts.append('<h3 id="todos">TODO / FIXME</h3><ul>' + "".join(
                    f"<li>{self.src_link(path, ln, f'L{ln}')} <b>{esc(k)}</b> {esc(t)}</li>" for ln, k, t in fi["todos"]) + "</ul>")
            # in-file call graph
            mer = self._file_mermaid(fi)
            if mer:
                parts.append('<h2 id="callgraph">Call graph (within this file)</h2>' + mer)
                toc.append({"id": "callgraph", "name": "Call graph", "level": 2})
            if fi["classes"]:
                parts.append('<h2 id="classes">Classes</h2>')
                toc.append({"id": "classes", "name": "Classes", "level": 2})
                for cid in fi["classes"]:
                    parts.append(self._class_html(a.classes[cid]))
            fns = [a.funcs[x] for x in fi["funcs"]]
            if fns:
                parts.append(f'<h2 id="functions">{"Tests and helpers" if is_test_file else "Functions and methods"} ({len(fns)})</h2>')
                toc.append({"id": "functions", "name": "Functions", "level": 2})
                parts.append('<p class="dv-limits">' + LIMITS + "</p>")
                for f in fns:
                    parts.append(self._test_html(f) if f["type"] == "test" and self._tid(f) else self._fn_html(f))
            self.write(self.file_page(path), path, fi["doc"] or path, "".join(parts),
                       [("Code reference", "dev-modules.html"), (self.pkg_of(path), self.pkg_page(self.pkg_of(path))), (pathlib.PurePosixPath(path).name, "")],
                       toc=toc, active="dev-code-reference")
            self.idx("file", path, self.file_page(path), path, grp, fi["doc"], l=fi["lang"])
            for cid in fi["classes"]:
                c = a.classes[cid]
                self.idx("class", c["qual"], self.cls_url(cid), path, grp, c["doc"])
            for f in fns:
                if f["type"] == "test" and self._tid(f):
                    t = a.tests[self._tid(f)]
                    self.idx("test", f["qual"], self.fn_url(f["id"]), path, grp, f["doc"].split("\n")[0] if f["doc"] else "",
                             s=t["status"], ty=t["types"][0])
                elif f["type"] != "nested function":
                    self.idx("function", f["qual"], self.fn_url(f["id"]), path, grp,
                             f["doc"].split("\n")[0] if f["doc"] else "", v=f["vis"][0], t=f["type"])

    def _tid(self, f):
        cls = self.a.classes.get(f["cls"]) if f["cls"] else None
        tid = f"{f['path']}::{cls['name']}::{f['name']}" if cls else f"{f['path']}::{f['name']}"
        return tid if tid in self.a.tests else None

    def _file_mermaid(self, fi):
        a = self.a
        nodes = [x for x in fi["funcs"] if a.funcs[x]["type"] not in ("test", "nested function")]
        edges = [(x, c, k) for x in nodes for k, key in (("", "calls"), ("getattr", "getattr_calls"), ("ref", "refs"))
                 for c in a.funcs[x].get(key, []) if c in nodes]
        if not edges or len(nodes) > 45:
            if edges:
                return f'<p class="muted">{len(nodes)} functions, {len(edges)} internal calls: too many for a readable diagram; use the per-function <i>Calls</i> / <i>Called by</i> links below.</p>'
            return ""
        used = sorted({x for e in edges for x in e[:2]})
        ids = {x: f"n{i}" for i, x in enumerate(used)}
        lines = ["flowchart LR"]
        for x in used:
            lines.append(f'  {ids[x]}["{a.funcs[x]["qual"].replace(chr(34), "")}"]')
        for s, d, k in sorted(set(edges)):
            lines.append(f"  {ids[s]} -.->|ref| {ids[d]}" if k == "ref" else f"  {ids[s]} -->|getattr| {ids[d]}" if k else f"  {ids[s]} --> {ids[d]}")
        for x in used:
            lines.append(f'  click {ids[x]} "{self.fn_url(x)}"')
        return f'<pre class="mermaid">{esc(chr(10).join(lines))}</pre>'

    def _class_html(self, c):
        a = self.a
        tbl = f'<dt>Database table</dt><dd>{self.table_link(c["table"])}</dd>' if c["table"] else ""
        meths = ", ".join(self.fn_link(m, short=True) for m in c["methods"]) or "—"
        return (f'<section class="dv-fn" id="cls-{anchor(c["qual"])}"><h3>class <code>{esc(c["qual"])}</code></h3>'
                f'<dl class="dv-dl"><dt>Defined at</dt><dd>{self.src_link(c["path"], c["line"])} (to line {c["end"]})</dd>'
                f'<dt>Bases</dt><dd>{", ".join(f"<code>{esc(b)}</code>" for b in c["bases"]) or "—"}</dd>'
                + (f'<dt>Decorators</dt><dd>{", ".join(f"<code>@{esc(d)}</code>" for d in c["decorators"])}</dd>' if c["decorators"] else "")
                + f'<dt>Docstring</dt><dd>{esc(c["doc"]) or "<i>none</i>"}</dd>{tbl}<dt>Methods</dt><dd>{meths}</dd></dl></section>')

    def _fn_html(self, f):
        a = self.a
        fid = f["id"]
        kind = f["type"] + (" (async)" if f["async"] else "")
        o = [f'<section class="dv-fn" id="fn-{anchor(f["qual"])}"><h3><code>{esc(f["qual"])}</code>'
             f'<span class="dv-pill">{esc(kind)}</span><span class="dv-pill">{esc(f["vis"])}</span></h3>']
        dl = []
        cls_html = (' · class <a href="%s"><code>%s</code></a>' % (self.cls_url(f["cls"]), esc(a.classes[f["cls"]]["qual"]))) if f["cls"] else ""
        dl.append(("Identification", f'{self.src_link(f["path"], f["line"])} → line {f["end"]} · module <code>{esc(f["module"])}</code>{cls_html}'
                   f' · Python · {f["loc"]} lines · cyclomatic complexity {f["cx"]}'))
        if f["decorators"]:
            dl.append(("Decorators", " ".join(f"<code>@{esc(d)}</code>" for d in f["decorators"])))
        dl.append(("Docstring (author's statement)", f'<div class="dv-doc-s">{esc(f["doc"])}</div>' if f["doc"] else "<i>No docstring.</i>"))
        if f.get("expl"):
            dl.append((f'Explanation <span class="muted">(generated by {esc(self.expl.get("model", "?"))} from the source, not reviewed)</span>',
                       f'<div class="dv-expl">{md_safe(f["expl"])}</div>'))
        # derived behaviour summary
        beh = []
        if f["calls"]:
            beh.append(f"calls {len(f['calls'])} resolved project function(s)")
        if f["db"]:
            beh.append("database: " + ", ".join(f["db"]))
        if f["http"]:
            beh.append("outbound HTTP")
        if f["subprocess"]:
            beh.append("runs subprocesses")
        if f["fs"]:
            beh.append("filesystem I/O")
        if f["raises"] or f["aborts"]:
            beh.append("raises/aborts")
        if f["logs"]:
            beh.append("logs (" + ", ".join(f["logs"]) + ")")
        dl.append(("Derived behaviour (static)", "; ".join(beh) + "." if beh else "Pure computation over its arguments: no detected I/O, database, logging or project calls."))
        # inputs
        if f["params"]:
            rows = "".join(
                f'<tr><td><code>{esc(p["name"])}</code>{" 🔒" if an.SENSITIVE.search(p["name"]) else ""}</td><td><code>{esc(p["ann"]) or "—"}</code></td>'
                f'<td>{"optional" if p["default"] is not None or p["kind"].startswith("var") else "required"}</td>'
                f'<td><code>{esc(p["default"]) if p["default"] is not None else "—"}</code></td><td>{esc(p["kind"])}</td></tr>' for p in f["params"])
            dl.append(("Inputs", f'<div class="dc-table"><table><thead><tr><th>Parameter</th><th>Type (annotation)</th><th>Required</th><th>Default</th><th>Kind</th></tr></thead><tbody>{rows}</tbody></table></div>'))
        else:
            dl.append(("Inputs", "No parameters" + (" (besides self/cls)" if f["cls"] else "") + "."))
        if f["request_inputs"]:
            dl.append(("HTTP request inputs read", ", ".join(f"<code>request.{esc(x)}</code>" for x in f["request_inputs"])))
        # outputs
        outp = f'Return annotation: <code>{esc(f["returns"]) or "none"}</code> · {f["n_return"]} return statement(s)' + \
               ("" if f["returns_value"] else " (returns None)")
        if f["renders"]:
            outp += " · renders " + ", ".join(f"<code>{esc(t)}</code>" for t in f["renders"])
        dl.append(("Outputs", outp))
        if f["raises"] or f["aborts"]:
            dl.append(("Exceptions / error responses", " ".join(f"<code>{esc(r)}</code>" for r in f["raises"]) +
                       (" · HTTP aborts: " + ", ".join(f"<code>{esc(x)}</code>" for x in f["aborts"]) if f["aborts"] else "")))
        if f["broad_except"]:
            dl.append(("Swallowed exceptions", ", ".join(f'{self.src_link(f["path"], ln, f"L{ln}")} <code>except {esc(t)}: pass</code>' for ln, t in f["broad_except"])))
        # relationships
        calls = f["calls"]
        dl.append(("Calls", (", ".join(self.fn_link(c) for c in calls[:60]) + (f" … +{len(calls) - 60}" if len(calls) > 60 else "")) if calls else "—"))
        ext = [e for e in f["ext"] if "()." not in e and not e.startswith(("str.", "list.", "dict."))]
        if ext:
            dl.append(("External / unresolved calls", ", ".join(f"<code>{esc(e)}</code>" for e in ext[:40]) + (f" … +{len(ext) - 40}" if len(ext) > 40 else "")))
        lst = lambda xs: ", ".join(self.fn_link(c) for c in xs[:60]) + (f" … +{len(xs) - 60}" if len(xs) > 60 else "")
        if f["getattr_calls"]:
            dl.append(("Calls via <code>getattr</code> (literal name)", lst(f["getattr_calls"])))
        if f["refs"]:
            dl.append(("References (uses as a value: callback, dispatch table, decorator)", lst(f["refs"])))
        if f["dynamic"]:
            dl.append(("Unresolved dynamic dispatch", ", ".join(f'{self.src_link(f["path"], ln, f"L{ln}")} <code>{esc(x)}</code>' for ln, x in f["dynamic"][:20])))
        cb = f["callers"]
        users = f["getattr_by"] + f["ref_by"]
        dl.append(("Called by", lst(cb) if cb else
                   ("No static call (see <i>Referenced by</i>)" if users or f["module_refs"] else
                    "No static caller (entry point, callback or registered handler)" if fid in self.routes_by_fid or f["decorators"] else "No static caller found")))
        if f["getattr_by"]:
            dl.append(("Called via <code>getattr</code> by", lst(f["getattr_by"])))
        if f["ref_by"]:
            dl.append(("Referenced by (as a value)", lst(f["ref_by"])))
        if f["module_refs"]:
            dl.append(("Referenced at import time", ", ".join(self.src_link(pth, ln) for pth, ln in f["module_refs"][:30]) +
                       (f" … +{len(f['module_refs']) - 30}" if len(f["module_refs"]) > 30 else "")))
        # routes
        eps = self.routes_by_fid.get(fid)
        if eps:
            dl.append(("HTTP endpoints served", "<br>".join(self.ep_link(e) + f' <span class="muted">endpoint <code>{esc(e["endpoint"])}</code></span>' for e in eps)))
        # db
        if f["db"] or f["tables_read"] or f["tables_write"]:
            dbs = []
            if f["tables_write"]:
                dbs.append("modifies " + ", ".join(self.table_link(t) for t in f["tables_write"]))
            if f["tables_read"]:
                dbs.append("references " + ", ".join(self.table_link(t) for t in f["tables_read"]))
            if f["db"]:
                dbs.append("operations: " + ", ".join(esc(x) for x in f["db"]))
            dl.append(("Database", " · ".join(dbs)))
        if f["http"]:
            dl.append(("Outbound HTTP", ", ".join(f"<code>{esc(x)}</code>" for x in f["http"][:20])))
        if f["subprocess"] or f["fs"]:
            dl.append(("Process / filesystem", ", ".join(f"<code>{esc(x)}</code>" for x in (f["subprocess"] + f["fs"])[:20])))
        # security
        sec = []
        live = sorted({p for e in (eps or []) for p in e.get("perms", [])})
        if live:
            sec.append("route checks permission " + ", ".join(f'<a href="permissions.html"><code>{esc(p)}</code></a>' for p in live)
                       + ' <span class="muted">(live dependency tree)</span>')
        elif f["perms"]:
            sec.append("requires " + ", ".join(f'<a href="permissions.html"><code>{esc(p)}</code></a>' for p in f["perms"]))
        auth = sorted({d.rsplit(".", 2)[-2] + "." + d.rsplit(".", 1)[-1] if "<locals>" in d else d.rsplit(".", 1)[-1]
                       for e in (eps or []) for d in e.get("deps", []) if not d.endswith(("get_session", "HTTPBearer"))})
        if auth:
            sec.append("dependencies " + ", ".join(f"<code>{esc(d)}</code>" for d in auth))
        elif f["auth_decos"]:
            sec.append("uses " + ", ".join(f"<code>{esc(d)}</code>" for d in f["auth_decos"]))
        if f["sensitive_params"]:
            sec.append("handles sensitive input " + ", ".join(f"<code>{esc(x)}</code>" for x in f["sensitive_params"]))
        if eps and not live and not any("get_principal" in d or "get_agent" in d for e in eps for d in e.get("deps", [])):
            sec.append('<b class="dv-bad-t">route without an authenticated principal in its dependency tree</b> (public, or protected by middleware: see <a href="dev-security.html">Security</a>)')
        if sec:
            dl.append(("Security", "; ".join(sec)))
        # tests
        tl = self.tests_of.get(fid, [])
        if tl:
            st = collections.Counter(a.tests[t]["status"] for t in tl)
            dl.append(("Tests (direct)", f'{len(tl)} test(s) — ' + ", ".join(f"{v} {k.lower()}" for k, v in st.items()) + ": " +
                       ", ".join(f'<a href="{self.test_url(t)}"><code>{esc(a.tests[t]["name"])}</code></a>' for t in tl[:25]) + (f" … +{len(tl) - 25}" if len(tl) > 25 else "")))
        elif fid in self.reached:
            dl.append(("Tests", "No test calls it directly; it is statically reachable from a tested function (indirect)."))
        else:
            dl.append(("Tests", '<b class="dv-bad-t">No test reaches it (static).</b>'))
        dl.append(("Line coverage", self.cov_text(f)))
        o.append('<dl class="dv-dl">' + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in dl) + "</dl></section>")
        return "".join(o)

    def _test_html(self, f):
        a = self.a
        t = a.tests[self._tid(f)]
        r = t["result"]
        dl = [("Test ID", f"<code>{esc(t['id'])}</code>"),
              ("Location", self.src_link(f["path"], f["line"]) + f" · framework pytest · {f['loc']} lines"),
              ("Type (heuristic)", ", ".join(esc(x) for x in t["types"])),
              ("Purpose (docstring)", f'<div class="dv-doc-s">{esc(t["doc"])}</div>' if t["doc"] else "<i>No docstring; read the assertions below.</i>")]
        if t["fixtures"]:
            dl.append(("Fixtures / preconditions", ", ".join(f"<code>{esc(x)}</code>" for x in t["fixtures"])))
        if t["params"] > 1 or t["marks"]:
            dl.append(("Parametrisation / marks", f"{t['params']} parameter set(s)" + (" · marks " + ", ".join(f"<code>{esc(m)}</code>" for m in t["marks"]) if t["marks"] else "")))
        dl.append(("Functions under test", ", ".join(self.fn_link(x) for x in t["targets"][:30]) or "— (no direct call into the application resolved)"))
        if t["endpoints"]:
            eps = [e for e in self.endpoints if e["endpoint"] in t["endpoints"]]
            dl.append(("Endpoints exercised", ", ".join(self.ep_link(e) for e in eps[:20])))
        if t["models"]:
            dl.append(("Tables referenced", ", ".join(self.table_link(a.models[m]["table"]) for m in t["models"])))
        if t["mocks"]:
            dl.append(("Mocks / patches", ", ".join(f"<code>{esc(m)}</code>" for m in t["mocks"])))
        dl.append(("Assertions", f"{t['n_assert']} <code>assert</code> statement(s), {t['n_raises']} <code>pytest.raises</code>" +
                   ("<ul class='dv-asserts'>" + "".join(f"<li><code>{esc(s)}</code></li>" for s in t["assert_src"]) + "</ul>" if t["assert_src"] else "")))
        res = self.status_badge(t["status"])
        if r:
            res += f' · passed {r["passed"]}, failed {r["failed"]}, error {r["error"]}, skipped {r["skipped"]} · {r["dur"]:.2f} s'
            if r["msgs"]:
                res += "".join(f'<details class="dv-fail"><summary><code>{esc(n)}</code></summary><pre>{esc(m)}</pre></details>' for n, m in r["msgs"][:5])
        if self.audit:
            run = self.audit["run"]
            res += f'<br><span class="muted">full pytest run of {esc(run["id"])} on <code>{esc(run["commit_sha"][:9])}</code>, finished {esc(run["finished_at"])}</span>'
        dl.append(("Actual result", res))
        return (f'<section class="dv-fn" id="fn-{anchor(f["qual"])}"><h3><code>{esc(f["qual"])}</code>{self.status_badge(t["status"])}</h3>'
                '<dl class="dv-dl">' + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in dl) + "</dl></section>")

    # ---------------------------------------------------------- package pages
    def _render_packages(self):
        a = self.a
        for pkg, paths in sorted(self.pkgs.items()):
            fis = [a.files[p] for p in sorted(paths)]
            funcs = [a.funcs[x] for fi in fis for x in fi["funcs"]]
            appf = [f for f in funcs if f["type"] not in ("test",)]
            init = next((fi for fi in fis if fi["path"].endswith("__init__.py")), None)
            rows = []
            for fi in fis:
                n = len(fi["funcs"])
                tested = sum(1 for x in fi["funcs"] if self.tests_of.get(x))
                reach = sum(1 for x in fi["funcs"] if x in self.reached)
                rows.append(f'<tr><td><a href="{self.file_page(fi["path"])}"><code>{esc(pathlib.PurePosixPath(fi["path"]).name)}</code></a></td>'
                            f'<td>{esc(fi["kind"])}</td><td class="c">{fi["loc"]:,}</td><td class="c">{n}</td><td class="c">{len(fi["classes"])}</td>'
                            f'<td class="c">{tested}/{reach}</td><td class="c">{self.file_cov(fi["path"])}</td><td>{esc(fi["doc"][:140])}</td></tr>')
            deps_out = collections.Counter(self.pkg_of(a.mods[t]) for fi in fis for t in fi["import_targets"] if self.pkg_of(a.mods[t]) != pkg)
            deps_in = collections.Counter(self.pkg_of(a.mods[m]) for fi in fis for m in fi["imported_by"] if self.pkg_of(a.mods[m]) != pkg)
            tables_w = collections.Counter(t for f in appf for t in f.get("tables_write", []))
            tables_r = collections.Counter(t for f in appf for t in f.get("tables_read", []))
            eps = [e for f in appf for e in self.routes_by_fid.get(f["id"], [])]
            perms = collections.Counter(p for f in appf for p in f.get("perms", []))
            raises = sum(len(f.get("raises", [])) for f in appf)
            broad = sum(len(f.get("broad_except", [])) for f in appf)
            logs = collections.Counter(l for f in appf for l in f.get("logs", []))
            todos = [(fi["path"], t) for fi in fis for t in fi["todos"]]
            http = [f for f in appf if f.get("http")]
            body = [f'<p class="dc-eyebrow">Package</p><h1>{esc(pkg)}</h1>',
                    f'<p class="dv-purpose"><b>Overview (package docstring):</b> {esc(init["doc"]) if init and init["doc"] else "<i>No package docstring.</i>"}</p>',
                    '<div class="dv-grid">' + "".join(f"<div><span>{k}</span><b>{v}</b></div>" for k, v in [
                        ("Files", len(fis)), ("Lines", f"{sum(fi['loc'] for fi in fis):,}"), ("Functions", len(appf)),
                        ("Classes", sum(len(fi["classes"]) for fi in fis)), ("Endpoints", len(eps)),
                        ("Tested directly", f"{sum(1 for f in appf if self.tests_of.get(f['id']))}/{len(appf)}"),
                        ("Reached (static)", f"{sum(1 for f in appf if f['id'] in self.reached)}/{len(appf)}")]) + "</div>",
                    '<h2 id="files">Files</h2><div class="dc-table"><table><thead><tr><th>File</th><th>Kind</th><th>Lines</th><th>Functions</th><th>Classes</th><th>Tested direct/reached</th><th>Line coverage</th><th>Purpose</th></tr></thead><tbody>' + "".join(rows) + "</tbody></table></div>",
                    '<h2 id="deps">Dependencies</h2><dl class="dv-dl"><dt>Uses packages</dt><dd>' +
                    (", ".join(f'<a href="{self.pkg_page(p)}"><code>{esc(p)}</code></a> ({n})' for p, n in deps_out.most_common()) or "—") +
                    '</dd><dt>Used by packages</dt><dd>' + (", ".join(f'<a href="{self.pkg_page(p)}"><code>{esc(p)}</code></a> ({n})' for p, n in deps_in.most_common(40)) or "—") + "</dd></dl>",
                    '<h2 id="db">Database interactions</h2><dl class="dv-dl"><dt>Tables modified</dt><dd>' +
                    (", ".join(f"{self.table_link(t)} ({n})" for t, n in tables_w.most_common()) or "—") +
                    '</dd><dt>Tables referenced</dt><dd>' + (", ".join(f"{self.table_link(t)} ({n})" for t, n in tables_r.most_common()) or "—") + "</dd></dl>",
                    '<h2 id="api">API interactions</h2><dl class="dv-dl"><dt>Endpoints defined</dt><dd>' +
                    ("<br>".join(self.ep_link(e) for e in eps[:80]) + (f"<br>… +{len(eps) - 80}" if len(eps) > 80 else "") if eps else "—") +
                    '</dd><dt>Functions with outbound HTTP</dt><dd>' + (", ".join(self.fn_link(f["id"], True) for f in http[:60]) or "—") + "</dd></dl>",
                    '<h2 id="security">Security controls</h2><dl class="dv-dl"><dt>Permission keys required by routes here</dt><dd>' +
                    (", ".join(f"<code>{esc(p)}</code> ({n})" for p, n in perms.most_common()) or "—") + "</dd></dl>",
                    f'<h2 id="errors">Error handling and logging</h2><p>{raises} raise sites · {broad} swallowed broad exceptions (<code>except Exception: pass</code>) · logging calls by level: ' +
                    (", ".join(f"{k} {v}" for k, v in logs.most_common()) or "none") + ".</p>",
                    '<h2 id="limits">Known limitations (TODO / FIXME in code)</h2>' +
                    ("<ul>" + "".join(f"<li>{self.src_link(p, ln)} <b>{esc(k)}</b> {esc(t)}</li>" for p, (ln, k, t) in todos[:100]) + "</ul>" if todos else "<p>None marked in code.</p>")]
            self.write(self.pkg_page(pkg), f"Package {pkg}", f"Package {pkg}", "".join(body),
                       [("Code reference", "dev-modules.html"), (pkg, "")], active="dev-code-reference")
            self.idx("module", pkg, self.pkg_page(pkg), pkg, "", init["doc"] if init else "")

    # ------------------------------------------------------------ fixed pages
    def _p_modules(self):
        a = self.a
        groups = collections.defaultdict(list)
        for pkg in self.pkgs:
            mod = an.modname_of(self.pkgs[pkg][0])
            groups[self.group_of(mod)].append(pkg)
        rows = []
        for pkg, paths in sorted(self.pkgs.items()):
            fis = [a.files[p] for p in paths]
            nf = sum(len(fi["funcs"]) for fi in fis)
            rows.append(f'<tr data-g="{esc(pkg.split("/")[0])}"><td><a href="{self.pkg_page(pkg)}"><code>{esc(pkg)}</code></a></td><td class="c">{len(fis)}</td>'
                        f'<td class="c">{sum(fi["loc"] for fi in fis):,}</td><td class="c">{nf}</td><td class="c">{sum(len(fi["classes"]) for fi in fis)}</td></tr>')
        mer = self._module_mermaid()
        body = ('<p class="dc-eyebrow">Code reference</p><h1>Modules and packages</h1>'
                f'<p>Every Python package of the maintained source at commit <code>{self.commit[:9]}</code>. A package page lists its files, '
                'dependencies, database and API interactions, security controls, error handling and TODOs; a file page documents every class and '
                'function in it. Excluded from the inventory: see <a href="dev-files.html#exclusions">exclusions</a>.</p>'
                '<h2 id="graph">Module dependency diagram</h2><p class="muted">Groups of packages; an arrow A → B means modules in A import modules in B '
                '(edge label = number of importing modules). Imports inside functions are included. Edges below 3 are hidden.</p>' + mer +
                '<h2 id="inventory">Package inventory</h2><input class="dv-filter" data-target="#pkgtbl" placeholder="Filter packages…">'
                '<div class="dc-table"><table id="pkgtbl"><thead><tr><th>Package</th><th>Files</th><th>Lines</th><th>Functions</th><th>Classes</th></tr></thead><tbody>'
                + "".join(rows) + "</tbody></table></div>")
        self.write("dev-modules.html", "Modules and packages", "Module inventory", body, [("Code reference", "")], active="dev-code-reference")

    def _module_mermaid(self):
        a = self.a
        edges = collections.Counter()
        for fi in a.files.values():
            if fi["is_test"]:
                continue
            g = self.group_of(fi["module"])
            for t in fi["import_targets"]:
                tg = self.group_of(t)
                if tg != g and not a.files[a.mods[t]]["is_test"]:
                    edges[(g, tg)] += 1
        edges = {k: v for k, v in edges.items() if v >= 3}
        nodes = sorted({x for e in edges for x in e})
        ids = {n: f"g{i}" for i, n in enumerate(nodes)}
        lines = ["flowchart LR"] + [f'  {ids[n]}["{n}"]' for n in nodes]
        lines += [f"  {ids[s]} -->|{n}| {ids[d]}" for (s, d), n in sorted(edges.items())]
        return f'<pre class="mermaid">{esc(chr(10).join(lines))}</pre>'

    def _p_files(self):
        a = self.a
        rows = []
        for path, fi in sorted(a.files.items()):
            n = len(fi["funcs"])
            doc_n = sum(1 for x in fi["funcs"] if a.funcs[x]["doc"])
            tested = sum(1 for x in fi["funcs"] if self.tests_of.get(x) or x in self.reached)
            rows.append(f'<tr><td><a href="{self.file_page(path)}"><code>{esc(path)}</code></a></td><td>{esc(fi["kind"])}</td><td>Python</td>'
                        f'<td><code>{esc(self.group_of(fi["module"]))}</code></td><td class="c">{fi["loc"]:,}</td><td class="c">{n}</td><td class="c">{len(fi["classes"])}</td>'
                        f'<td class="c">{doc_n}/{n}</td><td class="c">{"—" if fi["is_test"] else f"{tested}/{n}"}</td><td>{esc(fi["doc"][:120])}</td></tr>')
        for path, o in sorted(a.other.items()):
            extra = ""
            if o.get("functions"):
                extra = f'{len(o["functions"])} JS functions'
            if o.get("unit"):
                extra = esc(o["unit"].get("Description", ""))
            rows.append(f'<tr><td>{self.src_link(path)}</td><td>{esc(o["kind"])}</td><td>{esc(o["lang"])}</td><td>—</td><td class="c">{o["loc"]:,}</td>'
                        f'<td class="c">{len(o.get("functions", []))}</td><td class="c">—</td><td class="c">—</td><td class="c">—</td><td>{extra}</td></tr>')
            self.idx("file", path, self.src_url(path), path, "", o["kind"], l=o["lang"])
        excl = "".join(f"<tr><td><code>{esc(p)}</code></td><td>{esc(w)}</td></tr>" for p, w in an.EXCLUSIONS)
        langs = collections.Counter(fi["lang"] for fi in a.files.values()) + collections.Counter(o["lang"] for o in a.other.values())
        body = ('<p class="dc-eyebrow">Inventory</p><h1>Source file inventory</h1>'
                f'<p>{len(a.files) + len(a.other):,} maintained source files at <code>{self.commit[:9]}</code>: ' +
                ", ".join(f"{v} {k}" for k, v in langs.most_common()) + '. Python files are analysed function by function; templates, scripts, '
                'stylesheets and units are inventoried and readable in the source viewer.</p>'
                '<h2 id="exclusions">Exclusion criteria</h2><div class="dc-table"><table><thead><tr><th>Excluded</th><th>Why</th></tr></thead><tbody>' + excl + '</tbody></table></div>'
                + (f'<p><b>Could not be parsed:</b> {", ".join(esc(p) for p, _ in a.parse_errors)}</p>' if a.parse_errors else "<p>Every Python file parsed (0 syntax errors).</p>") +
                '<h2 id="inventory">Files</h2><p class="muted">Docstring column = functions with a docstring / all. Tests column = functions tested directly or statically reached / all.</p>'
                '<input class="dv-filter" data-target="#filetbl" placeholder="Filter by path, kind, language…">'
                '<div class="dc-table"><table id="filetbl"><thead><tr><th>File</th><th>Kind</th><th>Language</th><th>Group</th><th>Lines</th><th>Functions</th><th>Classes</th><th>Docstrings</th><th>Tests</th><th>Purpose</th></tr></thead><tbody>'
                + "".join(rows) + "</tbody></table></div>")
        self.write("dev-files.html", "Source file inventory", "Every maintained source file", body, [("Inventories", "")], active="dev-code-reference")

    def _p_classes(self):
        a = self.a
        rows = "".join(f'<tr><td><a href="{self.cls_url(c["id"])}"><code>{esc(c["qual"])}</code></a></td><td>{self.src_link(c["path"], c["line"])}</td>'
                       f'<td>{esc(", ".join(c["bases"]))}</td><td class="c">{len(c["methods"])}</td><td>{self.table_link(c["table"]) if c["table"] else ""}</td><td>{esc(c["doc"][:120])}</td></tr>'
                       for c in sorted(a.classes.values(), key=lambda c: (c["path"], c["line"])) if not c["path"].startswith("tests/"))
        body = ('<p class="dc-eyebrow">Inventory</p><h1>Class reference</h1>'
                f'<p>{sum(1 for c in a.classes.values() if not c["path"].startswith("tests/")):,} classes outside <code>tests/</code>. Each links to its section on the file page (methods, bases, table).</p>'
                '<input class="dv-filter" data-target="#clstbl" placeholder="Filter classes…"><div class="dc-table"><table id="clstbl"><thead><tr><th>Class</th><th>Defined at</th><th>Bases</th><th>Methods</th><th>Table</th><th>Docstring</th></tr></thead><tbody>' + rows + "</tbody></table></div>")
        self.write("dev-classes.html", "Class reference", "Every class", body, [("Code reference", "dev-modules.html"), ("Classes", "")], active="dev-code-reference")

    def _p_functions(self):
        a = self.a
        fs = self.app_funcs
        by_type = collections.Counter(f["type"] for f in fs)
        by_vis = collections.Counter(f["vis"] for f in fs)
        fanin = sorted(fs, key=lambda f: len(f["callers"]), reverse=True)[:60]
        fanout = sorted(fs, key=lambda f: len(f["calls"]), reverse=True)[:40]
        cx = sorted(fs, key=lambda f: f["cx"], reverse=True)[:80]
        tr = lambda f, v: f'<tr><td>{self.fn_link(f["id"])}</td><td class="c">{v}</td><td>{self.src_link(f["path"], f["line"])}</td></tr>'
        body = ('<p class="dc-eyebrow">Code reference</p><h1>Function reference and call graph</h1>'
                f'<p>{len(fs):,} functions and methods outside <code>tests/</code> are documented individually on their file pages '
                f'(identification, docstring, derived behaviour, inputs, outputs, exceptions, calls, callers, endpoints, database, HTTP, security, tests). '
                f'Find one with the <a href="dev-search.html">developer search</a>. Types: ' + ", ".join(f"{v:,} {k}" for k, v in by_type.most_common()) +
                ". Visibility: " + ", ".join(f"{v:,} {k}" for k, v in by_vis.most_common()) + ".</p>"
                f'<div class="dc-co dc-co-note"><p class="dc-co-title"><span class="dc-co-ico">ℹ️</span>How the call graph is built</p><p>{LIMITS} '
                f'{sum(len(f["calls"]) for f in fs):,} calls resolved to project functions, {sum(len(f["getattr_calls"]) for f in fs):,} through a literal <code>getattr</code>, '
                f'{sum(len(f["refs"]) for f in fs):,} references from function bodies and decorators and {sum(len(f["module_refs"]) for f in fs):,} at import time '
                f'(dispatch tables, registrations); {sum(len(f["dynamic"]) for f in fs):,} unresolved dynamic dispatch sites (<a href="#dynamic">listed below</a>); '
                f'{sum(len(f["ext"]) for f in fs):,} call sites go to libraries or could not be resolved statically.</p></div>'
                '<h2 id="fanin">Most-called functions (fan-in)</h2><p class="muted">Changing one of these affects many callers: check its <i>Called by</i> list first.</p><div class="dc-table"><table><thead><tr><th>Function</th><th>Callers</th><th>Where</th></tr></thead><tbody>'
                + "".join(tr(f, len(f["callers"])) for f in fanin) + '</tbody></table></div>'
                '<h2 id="fanout">Largest fan-out</h2><div class="dc-table"><table><thead><tr><th>Function</th><th>Calls</th><th>Where</th></tr></thead><tbody>'
                + "".join(tr(f, len(f["calls"])) for f in fanout) + '</tbody></table></div>'
                '<h2 id="complex">Most complex functions</h2><p class="muted">Cyclomatic complexity (1 + branches, loops, boolean operators, handlers, comprehensions) counted over the function body only: a nested function counts for itself, not for its parent.</p><div class="dc-table"><table><thead><tr><th>Function</th><th>Complexity</th><th>Where</th></tr></thead><tbody>'
                + "".join(tr(f, f["cx"]) for f in cx) + "</tbody></table></div>"
                '<h2 id="dynamic">Unresolved dynamic dispatch</h2><p class="muted"><code>getattr</code> with a computed name and <code>import_module</code>/<code>__import__</code> '
                'of a computed module: the target is decided at run time, so these edges are missing from the call graph. Read the code at each site.</p>'
                '<input class="dv-filter" data-target="#dyntbl" placeholder="Filter…"><div class="dc-table"><table id="dyntbl"><thead><tr><th>In function</th><th>Site</th><th>Expression</th></tr></thead><tbody>'
                + "".join(f'<tr><td>{self.fn_link(f["id"])}</td><td>{self.src_link(f["path"], ln)}</td><td><code>{esc(x)}</code></td></tr>' for f in fs for ln, x in f["dynamic"])
                + "</tbody></table></div>")
        self.write("dev-functions.html", "Function reference and call graph", "Functions, fan-in, fan-out, complexity", body,
                   [("Code reference", "dev-modules.html"), ("Functions", "")], active="dev-code-reference")

    def _p_endpoints(self):
        a = self.a
        rt = self.routes or {}
        rows = []
        for ep in sorted(self.endpoints, key=lambda e: (e["rule"], e["methods"])):
            f = a.funcs.get(ep["fid"]) if ep["fid"] else None
            perms = ", ".join(f"<code>{esc(p)}</code>" for p in ep.get("perms", []))
            deps = ", ".join(f"<code>{esc(d.rsplit('.', 1)[-1] if '<locals>' not in d else d.split('.<locals>')[0].rsplit('.', 1)[-1])}</code>"
                             for d in ep.get("deps", []) if not d.endswith(("get_session", "HTTPBearer", "_dependency")))
            ntests = len(set(self.ep_tests.get(ep["endpoint"], [])) | set(self.tests_of.get(ep["fid"], []) if ep["fid"] else set()))
            handler = self.fn_link(ep["fid"], True) if ep["fid"] else f'<code>{esc(ep.get("module"))}.{esc(ep.get("qualname"))}</code>'
            rows.append(f'<tr id="ep-{anchor(ep["endpoint"])}"><td><code>{esc(", ".join(ep["methods"]))}</code></td><td><code>{esc(ep["rule"])}</code></td>'
                        f'<td>{handler}<br><span class="muted">{esc(ep.get("summary", ""))}</span></td><td>{perms or "—"}</td><td>{deps or "—"}</td>'
                        f'<td>{esc(", ".join(ep.get("tags", [])))}</td><td class="c">{ntests or "<b class=dv-bad-t>0</b>"}</td></tr>')
            self.idx("endpoint", f'{" ".join(ep["methods"])} {ep["rule"]}', f'dev-endpoints.html#ep-{anchor(ep["endpoint"])}', f["path"] if f else "",
                     ep["bp"] or "", ep.get("summary") or ep["endpoint"])
        meth = collections.Counter(m for e in self.endpoints for m in e["methods"])
        untested = sum(1 for e in self.endpoints if not (self.ep_tests.get(e["endpoint"]) or (e["fid"] and self.tests_of.get(e["fid"]))))
        noauth = [e for e in self.endpoints if not any("get_principal" in d or "get_agent" in d or "lease_token" in d for d in e.get("deps", []))]
        perm_n = collections.Counter(p for e in self.endpoints for p in e.get("perms", []))
        body = ('<p class="eyebrow">API &amp; Data</p><h1>Endpoint inventory</h1>'
                f'<p>The <b>real</b> FastAPI route table, built by <code>veyrs.main.create_app()</code> at <code>{esc(rt.get("commit", "")[:9])}</code>: '
                f'{len(self.endpoints):,} operations (' + ", ".join(f"{v} {k}" for k, v in meth.most_common()) + f'), {rt.get("openapi_paths", "?")} OpenAPI paths. '
                '<i>Permissions</i> are the strings the route\'s dependency tree really checks (the closures made by <code>security.deps.require</code>, '
                'router-level dependencies included); <i>Dependencies</i> lists the other callables in that tree (authentication, tenant binding, module guard). '
                '<i>Tests</i> = tests that request a matching URL (literal or f-string with a module constant) or call the handler. '
                f'<b>{untested}</b> operations have no test found by either rule.</p>'
                '<h2 id="gates">What runs around every request</h2><p>Middleware, outermost first as Starlette applies them (from the live app):</p><ol>'
                + "".join(f"<li><code>{esc(m)}</code></li>" for m in reversed(rt.get("middleware", []))) + '</ol>'
                '<p>Exception handlers registered on the app: ' + ", ".join(f"<code>{esc(x)}</code>" for x in rt.get("exception_handlers", [])) + '. '
                'See <a href="dev-security.html">Security</a> for what each control enforces.</p>'
                f'<h2 id="public">Operations without an authenticated principal ({len(noauth)})</h2><p class="muted">No <code>get_principal</code> / agent '
                'authentication in the dependency tree: public by design (health, login, password reset, OIDC callback, enrolment) or authenticated another way inside the handler. '
                'Each one is reviewed in <a href="dev-security.html">Security</a>.</p><div class="tablewrap" tabindex="0"><table><thead><tr><th>Operation</th><th>Handler</th></tr></thead><tbody>'
                + "".join(f'<tr><td>{self.ep_link(e)}</td><td>{self.fn_link(e["fid"], True) if e["fid"] else ""}</td></tr>' for e in noauth) + "</tbody></table></div>"
                '<h2 id="perm-map">Endpoint-to-permission mapping</h2><p class="muted">How many operations check each permission.</p><div class="tablewrap" tabindex="0"><table><thead><tr><th>Permission</th><th>Operations</th></tr></thead><tbody>'
                + "".join(f'<tr><td><a href="permissions.html"><code>{esc(p)}</code></a></td><td class="c">{n}</td></tr>' for p, n in sorted(perm_n.items())) + "</tbody></table></div>"
                '<h2 id="all">All operations</h2><input class="dv-filter" data-target="#eptbl" placeholder="Filter by method, path, handler, permission, tag…">'
                '<div class="tablewrap" tabindex="0"><table id="eptbl"><thead><tr><th>Methods</th><th>Path</th><th>Handler</th><th>Permissions</th><th>Dependencies</th><th>Tag</th><th>Tests</th></tr></thead><tbody>'
                + "".join(rows) + "</tbody></table></div>")
        self.write("dev-endpoints.html", "Endpoint inventory", "Every HTTP operation", body, [("API & Data", "api.html")], active="dev-api")

    def _p_frontend(self):
        rows = []
        api_eps = [(e, rx) for e, rx in self.ep_rx if e["rule"].startswith("/api/v1")]
        unmatched = 0
        for path, o in sorted(self.a.other.items()):
            calls = o.get("api_calls", [])
            if not calls:
                continue
            tgt = []
            for meth, u in calls:
                url = "/api/v1" + re.sub(r"\$\{[^}]*\}", "1", u.split("?")[0])
                hits = [e for e, rx in api_eps if rx.match(url) and (meth in e["methods"] or meth == "GET")]
                hit = next((e for e in hits if meth in e["methods"]), hits[0] if hits else None)
                if not hit:
                    unmatched += 1
                tgt.append((self.ep_link(hit) if hit else f"<code>{esc(meth)} {esc(u)}</code> <i>(no route matched statically)</i>"))
            rows.append(f"<tr><td>{self.src_link(path)}</td><td>{esc(o['kind'])}</td><td class=\"c\">{len(calls)}</td><td>{'<br>'.join(tgt[:60])}{'<br>…' if len(tgt) > 60 else ''}</td></tr>")
        body = ('<p class="eyebrow">API &amp; Data</p><h1>Frontend-to-backend mapping</h1>'
                '<p>The console is a single-page application (<code>frontend/console/app.js</code> plus feature modules under <code>modules/</code>) served '
                'by the node\'s nginx as static files; every screen reads and writes through the JSON API with the helpers <code>api(path)</code> (GET) and '
                '<code>call(method, path, body)</code>, both relative to <code>/api/v1</code>. Each literal call below is resolved against the live route table '
                f'(a <code>${{…}}</code> placeholder stands for one path segment). {unmatched} literal calls did not match a route statically (computed paths, '
                'or a placeholder spanning segments).</p>'
                '```mermaid\nflowchart LR\n  B["Browser: console SPA"] -->|"static files"| N["node nginx"]\n  B -->|"api() / call(): JSON + Bearer token"| N\n'
                '  N -->|"/api/v1, /healthz"| U["uvicorn x4: FastAPI"]\n  U --> M["middleware: request context, rate limit, background jobs, CORS"]\n'
                '  M --> R["route + dependencies: principal, require(perm), tenant session"]\n  R --> S["services / features"] --> DB[("PostgreSQL (RLS)")]\n  S --> RD[("Redis")]\n```\n'
                '<h2 id="links">Console scripts → operations</h2><input class="dv-filter" data-target="#fetbl" placeholder="Filter…">'
                '<div class="tablewrap" tabindex="0"><table id="fetbl"><thead><tr><th>File</th><th>Kind</th><th>Calls</th><th>Operations referenced</th></tr></thead><tbody>' + "".join(rows) + "</tbody></table></div>")
        body = body.replace("```mermaid\n", '<pre class="mermaid">').replace("\n```\n", "</pre>")
        self.write("dev-frontend.html", "Frontend-to-backend mapping", "Console calls to API operations", body, [("API & Data", "api.html")], active="dev-api")

    # ------------------------------------------------------------- database
    def _tables(self):
        s = self.schema or {}
        cols = collections.defaultdict(list)
        for c in s.get("columns") or []:
            cols[c["t"]].append(c)
        pks = collections.defaultdict(set)
        for p in s.get("pks") or []:
            pks[p["t"]].add(p["c"])
        fks = collections.defaultdict(list)
        for f in s.get("fks") or []:
            m = re.match(r"FOREIGN KEY \(([^)]+)\) REFERENCES (\w+)\(([^)]+)\)(.*)", f["def"])
            fks[f["t"]].append({"cols": m.group(1) if m else "", "ref": m.group(2) if m else "", "refcols": m.group(3) if m else "", "rest": (m.group(4) if m else f["def"]).strip()})
        idx = collections.defaultdict(list)
        for i in s.get("indexes") or []:
            idx[i["t"]].append(i)
        uq = collections.defaultdict(list)
        for u in s.get("uniq") or []:
            uq[u["t"]].append(u)
        rows = {r["t"]: r["n"] for r in (s.get("rows") or [])}
        return cols, pks, fks, idx, uq, rows

    def _p_tables(self):
        a = self.a
        cols, pks, fks, idx, uq, nrows = self._tables()
        model_of = {v["table"]: v["cid"] for v in a.models.values()}
        writers = collections.defaultdict(list)
        readers = collections.defaultdict(list)
        for f in self.app_funcs:
            for t in f["tables_write"]:
                writers[t].append(f["id"])
            for t in f["tables_read"]:
                readers[t].append(f["id"])
        mig = collections.defaultdict(list)
        for m in self.migrations:
            for t in m["tables"]:
                mig[t].append(m)
        parts = ['<p class="dc-eyebrow">API &amp; Data</p><h1>Table reference and usage matrix</h1>',
                 f'<p>The <b>real</b> PostgreSQL schema of the production database ({esc((self.schema or {}).get("version", "")[:40])}; there is no Alembic: '
                 f'the models are the schema, see <a href="dev-database.html">Database</a>): {len(cols)} tables. Columns, types, defaults, keys, '
                 'constraints and indexes are read from <code>information_schema</code>/<code>pg_catalog</code>; the model class, the functions that '
                 'reference or modify the table, the migrations that touch it and the tests that use its model come from the code. '
                 '"Modifies" = the function references the model AND calls an ORM add/delete/merge or an INSERT/UPDATE/DELETE builder (pattern).</p>',
                 '<p>ER diagrams: <a href="dev-er.html">Database ER diagrams</a>. Row counts are live estimates (<code>n_live_tup</code>) at collection time.</p>',
                 '<input class="dv-filter dv-filter-sec" data-target=".dv-tbl" placeholder="Filter tables…">']
        rls = {r["t"]: r for r in (self.schema or {}).get("rls", [])}
        pol = collections.defaultdict(list)
        for x in (self.schema or {}).get("policies", []):
            pol[x["t"]].append(x)
        orphan_models = sorted(set(model_of) - set(cols))
        if orphan_models:
            parts.append(f'<p><b>Models whose table is not in the database:</b> {", ".join(f"<code>{esc(t)}</code>" for t in orphan_models)}</p>')
        for t in sorted(cols):
            crow = "".join(
                f'<tr><td><code>{esc(c["c"])}</code>{" 🔑" if c["c"] in pks[t] else ""}</td><td><code>{esc(c["udt"])}{f"({c[chr(108)+chr(101)+chr(110)]})" if c["len"] else ""}</code></td>'
                f'<td>{"yes" if c["null"] == "YES" else "no"}</td><td><code>{esc(c["default"] or "")}</code></td></tr>' for c in cols[t])
            fk = "".join(f'<li><code>({esc(x["cols"])})</code> → {self.table_link(x["ref"])}<code>({esc(x["refcols"])})</code> {esc(x["rest"])}</li>' for x in fks[t])
            refby = [(o, x) for o in fks for x in fks[o] if x["ref"] == t]
            ix = "".join(f'<li><code>{esc(i["def"].split(" USING ")[-1] if " USING " in i["def"] else i["def"])}</code> <span class=muted>{esc(i["name"])}</span>{" unique" if "UNIQUE" in i["def"] else ""}</li>' for i in idx[t])
            cons = "".join(f"<li><code>{esc(u['def'])}</code></li>" for u in uq[t])
            cid = model_of.get(t)
            tests = sorted(self.table_tests.get(t, []))
            parts.append(
                f'<section class="dv-fn dv-tbl" id="tbl-{anchor(t)}"><h3><code>{esc(t)}</code><span class="dv-pill">{nrows.get(t, "?")} rows</span></h3>'
                f'<dl class="dv-dl"><dt>Model</dt><dd>{f"<a href={chr(34)}{self.cls_url(cid)}{chr(34)}><code>{esc(a.classes[cid][chr(113)+chr(117)+chr(97)+chr(108)])}</code></a> — {esc(a.classes[cid][chr(100)+chr(111)+chr(99)])}" if cid else "<i>No SQLAlchemy model (created by a migration or an extension)</i>"}</dd>'
                f'<dt>Columns</dt><dd><div class="dc-table"><table><thead><tr><th>Column</th><th>Type</th><th>Null</th><th>Default</th></tr></thead><tbody>{crow}</tbody></table></div></dd>'
                f'<dt>Foreign keys</dt><dd>{"<ul>" + fk + "</ul>" if fk else "—"}</dd>'
                f'<dt>Referenced by</dt><dd>{", ".join(f"{self.table_link(o)}({esc(x[chr(99)+chr(111)+chr(108)+chr(115)])})" for o, x in refby) or "—"}</dd>'
                f'<dt>Indexes</dt><dd>{"<ul>" + ix + "</ul>" if ix else "—"}</dd>'
                + (f'<dt>Unique / check constraints</dt><dd><ul>{cons}</ul></dd>' if cons else "")
                + f'<dt>Row-level security</dt><dd>{"<b>FORCED</b>" if rls.get(t, {}).get("forced") else "enabled" if rls.get(t, {}).get("enabled") else "off"}'
                + "".join(f' · policy <code>{esc(x["name"])}</code> ({esc(x["cmd"])}): <code>{esc((x["using"] or "")[:160])}</code>' for x in pol[t][:3]) + "</dd>"
                + f'<dt>Modified by</dt><dd>{", ".join(self.fn_link(x, True) for x in writers[t][:40]) or "—"}{f" … +{len(writers[t]) - 40}" if len(writers[t]) > 40 else ""}</dd>'
                f'<dt>Referenced by functions</dt><dd>{", ".join(self.fn_link(x, True) for x in readers[t][:40]) or "—"}{f" … +{len(readers[t]) - 40}" if len(readers[t]) > 40 else ""}</dd>'
                f'<dt>Migrations</dt><dd>{", ".join(self.src_link(m["file"], None, m["rev"]) for m in mig[t]) or "—"}</dd>'
                f'<dt>Tests using its model</dt><dd>{len(tests)}{": " + ", ".join(f"<a href={chr(34)}{self.test_url(x)}{chr(34)}><code>{esc(a.tests[x][chr(110)+chr(97)+chr(109)+chr(101)])}</code></a>" for x in tests[:15]) if tests else " — <b class=dv-bad-t>none found</b>"}</dd></dl></section>')
            self.idx("table", t, f"dev-tables.html#tbl-{anchor(t)}", a.classes[cid]["path"] if cid else "", "", a.classes[cid]["doc"] if cid else "")
        mrows = "".join(f'<tr><td>{self.src_link(m["file"], None, m["rev"])}</td><td><code>{esc(m["down"])}</code></td><td>{esc(m["doc"])}</td><td>{", ".join(f"<code>{esc(t)}</code>" for t in m["tables"][:10])}</td></tr>' for m in self.migrations)
        parts.append(f'<h2 id="migrations">Schema steps ({len(self.migrations)} files)</h2><p class="muted">No migration files: <code>init-db</code> creates tables from the models and <code>sync-schema</code> reconciles columns additively. The ordered exceptions live in <code>backend/veyrs/schema_steps/</code>: file, docstring and the tables its SQL names.</p>'
                     '<input class="dv-filter" data-target="#migtbl" placeholder="Filter migrations…"><div class="dc-table"><table id="migtbl"><thead><tr><th>Step file</th><th>—</th><th>Description</th><th>Tables</th></tr></thead><tbody>' + mrows + "</tbody></table></div>")
        self.write("dev-tables.html", "Table reference", "Every database table", "".join(parts), [("API & Data", "")], active="dev-database")

    def _p_er(self):
        a = self.a
        cols, pks, fks, idx, uq, _ = self._tables()
        model_of = {v["table"]: v["cid"] for v in a.models.values()}
        groups = collections.defaultdict(list)
        for t in cols:
            cid = model_of.get(t)
            groups[a.classes[cid]["path"] if cid else "(no model)"].append(t)
        parts = ['<p class="dc-eyebrow">API &amp; Data</p><h1>Database ER diagrams</h1>',
                 '<p>One diagram per model file (the code\'s own grouping), drawn from the live schema: every table of the group with its key columns '
                 '(PK, FK) and the foreign keys between them; a foreign key to a table of another group is drawn with that table as a stub. '
                 'Full column lists are in the <a href="dev-tables.html">table reference</a>. Some relations in VEYRS are soft references '
                 '(an <code>*_id</code> column without a foreign key): those do not appear here, by design of the schema, not of the diagram.</p>']
        for g, ts in sorted(groups.items()):
            lines = ["erDiagram"]
            stubs = set()
            for t in sorted(ts):
                keycols = [c for c in cols[t] if c["c"] in pks[t] or any(c["c"] in x["cols"].split(", ") for x in fks[t])]
                show = cols[t] if len(ts) <= 6 and len(cols[t]) <= 14 else keycols
                lines.append(f"  {t} {{")
                for c in show:
                    tag = " PK" if c["c"] in pks[t] else (" FK" if any(c["c"] in x["cols"].split(", ") for x in fks[t]) else "")
                    lines.append(f'    {re.sub(r"[^A-Za-z0-9_]", "_", c["udt"])} {c["c"]}{tag}')
                lines.append("  }")
            for t in sorted(ts):
                for x in fks[t]:
                    if x["ref"] not in ts:
                        stubs.add(x["ref"])
                    lines.append(f'  {x["ref"]} ||--o{{ {t} : "{x["cols"].replace(chr(34), "")}"')
            parts.append(f'<h2 id="g-{anchor(g)}">{esc(g)} ({len(ts)} tables)</h2>' +
                         (f'<p class="muted">Stubs from other groups: {", ".join(self.table_link(s) for s in sorted(stubs))}</p>' if stubs else "") +
                         f'<pre class="mermaid">{esc(chr(10).join(lines))}</pre>')
        self.write("dev-er.html", "Database ER diagrams", "Entity relationship diagrams", "".join(parts), [("API & Data", "")], active="dev-database")

    # ---------------------------------------------------------------- tests
    def _p_tests(self):
        a = self.a
        files = collections.defaultdict(list)
        for t in a.tests.values():
            files[t["path"]].append(t)
        rows = []
        for p, ts in sorted(files.items()):
            st = collections.Counter(t["status"] for t in ts)
            ty = collections.Counter(t["types"][0] for t in ts)
            rows.append(f'<tr data-st="{" ".join(st)}"><td><a href="{self.file_page(p)}"><code>{esc(p)}</code></a></td><td class="c">{len(ts)}</td>'
                        f'<td class="c">{st.get("Passed", 0)}</td><td class="c">{st.get("Failed", 0) or ""}</td><td class="c">{st.get("Skipped", 0) or ""}</td>'
                        f'<td class="c">{st.get("Not Executed", 0) or ""}</td><td>{esc(", ".join(f"{k} {v}" for k, v in ty.most_common(3)))}</td><td>{esc(a.files[p]["doc"][:100])}</td></tr>')
        types = collections.Counter(x for t in a.tests.values() for x in t["types"])
        prim = collections.Counter(t["types"][0] for t in a.tests.values())
        trows = "".join(f'<tr><td>{esc(k)}</td><td class="c">{prim.get(k, 0)}</td><td class="c">{v}</td></tr>' for k, v in types.most_common())
        support = [p for p, fi in a.files.items() if fi["is_test"] and not self.file_page(p).startswith("dev-t-")]
        fixtures = [f for f in a.funcs.values() if f["type"] == "pytest fixture"]
        ini = (self.src / "pytest.ini").read_text() if (self.src / "pytest.ini").exists() else ""
        body = ('<p class="dc-eyebrow">Testing &amp; QA</p><h1>Test inventory</h1>'
                f'<p><b>{len(a.tests):,}</b> test functions discovered by AST in {len(files)} files under <code>tests/</code> ({sum(t["params"] for t in a.tests.values()):,} cases counting literal '
                f'<code>@pytest.mark.parametrize</code> lists). Every test has its own section on its file page: ID, location, type, docstring, fixtures, '
                'functions under test, endpoints, tables, mocks, assertions and the actual result of the full run. Framework: <b>pytest</b> '
                f'(configuration <code>pytest.ini</code>), {len(fixtures)} fixtures, {len(support)} support modules ({", ".join(self.src_link(p) for p in sorted(support)[:12])}).</p>'
                f'<pre>{esc(ini)}</pre>'
                '<h2 id="types">By type</h2><p class="muted">Classified by keywords of the file name, test name and fixtures (heuristic; a test can carry several types). '
                'There are no browser end-to-end (Selenium/Playwright) tests in the suite: API tests use FastAPI\'s <code>TestClient</code> against a real PostgreSQL test database; console and docs tests read the static files.</p>'
                '<div class="dc-table"><table><thead><tr><th>Type</th><th>Primary</th><th>Tagged (any)</th></tr></thead><tbody>' + trows + '</tbody></table></div>'
                '<h2 id="files">Test files</h2><input class="dv-filter" data-target="#ttbl" placeholder="Filter test files…">'
                '<div class="dc-table"><table id="ttbl"><thead><tr><th>File</th><th>Tests</th><th>Passed</th><th>Failed</th><th>Skipped</th><th>Not executed</th><th>Main types</th><th>Docstring</th></tr></thead><tbody>'
                + "".join(rows) + "</tbody></table></div>")
        self.write("dev-tests.html", "Test inventory", "Every test", body, [("Testing & QA", "")], active="dev-testing")

    def _p_test_results(self):
        a = self.a
        if not self.audit:
            self.write("dev-test-results.html", "Test results", "No run collected", "<h1>Test results</h1><p>No full run was collected (site/devref/data/results.json.gz is missing).</p>", [("Testing & QA", "")], active="dev-testing")
            return
        run = self.audit["run"]
        ts = run["summary"]
        st = collections.Counter(t["status"] for t in a.tests.values())
        executed = sum(1 for t in a.tests.values() if t["result"])
        unmatched = set(self.results) - set(a.tests)
        by_type = collections.defaultdict(collections.Counter)
        for t in a.tests.values():
            by_type[t["types"][0]][t["status"]] += 1
        by_grp = collections.defaultdict(collections.Counter)
        for t in a.tests.values():
            by_grp[t["path"].split("/")[1].split("_")[1] if "_" in t["path"].split("/")[1] else "other"]
        trend = "".join(
            f'<tr><td>{esc(r["id"])}</td><td><code>{esc(r["commit_sha"][:9])}</code></td><td>{esc(r.get("host", ""))}</td><td>{esc(r["finished_at"])}</td>'
            f'<td class="c">{r["summary"]["total"]:,}</td><td class="c">{r["summary"]["passed"]:,}</td><td class="c">{r["summary"]["failed"] + r["summary"]["error"]}</td>'
            f'<td class="c">{r["summary"]["skipped"]}</td><td class="c">{round(r["summary"]["seconds"] / 60)} min</td></tr>'
            for r in self.audit["trend"])
        failed = [t for t in a.tests.values() if t["status"] == "Failed"]
        frows = "".join(f'<tr><td><a href="{self.test_url(t["id"])}"><code>{esc(t["id"])}</code></a></td><td>{esc(t["types"][0])}</td>'
                        f'<td><code>{esc((t["result"]["msgs"][0][1] if t["result"]["msgs"] else "")[:220])}</code></td></tr>' for t in sorted(failed, key=lambda t: t["id"]))
        trows = "".join(f'<tr><td>{esc(k)}</td>' + "".join(f'<td class="c">{v.get(s, 0)}</td>' for s in ("Passed", "Failed", "Skipped", "Not Executed")) + "</tr>"
                        for k, v in sorted(by_type.items(), key=lambda kv: -sum(kv[1].values())))
        mods = collections.defaultdict(collections.Counter)
        for t in a.tests.values():
            for fid in t["targets"][:1]:
                mods[self.group_of(a.funcs[fid]["module"])][t["status"]] += 1
        mrows = "".join(f'<tr><td><code>{esc(k)}</code></td>' + "".join(f'<td class="c">{v.get(s, 0)}</td>' for s in ("Passed", "Failed", "Skipped", "Not Executed")) + "</tr>"
                        for k, v in sorted(mods.items(), key=lambda kv: -sum(kv[1].values())))
        tiles = [("Discovered (AST)", f"{len(a.tests):,}"), ("Documented", f"{len(a.tests):,}"), ("Executed", f"{executed:,}"),
                 ("Passed", f"{st.get('Passed', 0):,}"), ("Failed", f"{st.get('Failed', 0):,}"), ("Skipped", f"{st.get('Skipped', 0):,}"),
                 ("Not executed", f"{st.get('Not Executed', 0):,}"), ("Blocked", "0"),
                 ("Line coverage", f'{100 * self.cov["totals"]["covered_lines"] / max(1, self.cov["totals"]["num_statements"]):.1f} %' if self.cov else "not measured")]
        same = bool(run["commit_sha"]) and (self.commit.startswith(run["commit_sha"][:12]) or not [
            f for f in self._git("diff", "--name-only", run["commit_sha"], self.commit).splitlines()
            if not f.startswith("site/devref/data/")] and self._git("cat-file", "-t", run["commit_sha"]) == "commit")
        # a later commit that only refreshes site/devref/data/ documents the same code
        body = ('<p class="dc-eyebrow">Testing &amp; QA</p><h1>Test results</h1>'
                f'<div class="dc-co dc-co-{"note" if same else "warning"}"><p class="dc-co-title"><span class="dc-co-ico">{"ℹ️" if same else "⚠️"}</span>Source of these results</p>'
                f'<p>Full pytest run of <b>{esc(run["id"])}</b> (whole suite, line + branch coverage, on the {esc(run.get("host", ""))} against a dedicated <code>*_test</code> database) on commit <code>{esc(run["commit_sha"][:9])}</code> — '
                f'{"the same commit this documentation describes" if same else f"NOT the documented commit {self.commit[:9]}: results of tests changed since then may differ"}. '
                f'Started {esc(run["started_at"])}, finished {esc(run["finished_at"])}, pytest exit code <b>{esc(run.get("exit", "?"))}</b>. Command: <code>{esc(run.get("command", ""))}</code>. '
                f'JUnit counted {ts.get("total", 0):,} cases ({ts.get("passed", 0):,} passed, {ts.get("failed", 0)} failed, {ts.get("error", 0)} errors, {ts.get("skipped", 0)} skipped) in '
                f'{round((ts.get("seconds") or 0) / 60)} min. Cases are folded into test functions below (a parametrised test fails if any case fails).</p></div>'
                '<div class="dv-tiles">' + "".join(f"<div><b>{v}</b><span>{k}</span></div>" for k, v in tiles) + "</div>"
                + (f'<p class="muted">{len(unmatched)} executed node ids have no AST-discovered function (tests generated by fixtures/classes outside the <code>Test*</code> convention).</p>' if unmatched else "") +
                '<p>"Not executed": discovered here but absent from the run (deselected, or collected under another id). "Blocked": no test was blocked by the environment in this run.</p>'
                f'<h2 id="failed">Failed tests ({len(failed)})</h2><p>Analysis of each failure: <a href="dev-failed-tests.html">Failed tests &amp; analysis</a>.</p>'
                '<div class="dc-table"><table><thead><tr><th>Test</th><th>Type</th><th>First error line</th></tr></thead><tbody>' + frows + "</tbody></table></div>"
                '<h2 id="by-type">Results by test type</h2><div class="dc-table"><table><thead><tr><th>Type</th><th>Passed</th><th>Failed</th><th>Skipped</th><th>Not executed</th></tr></thead><tbody>' + trows + "</tbody></table></div>"
                '<h2 id="by-module">Results by module under test</h2><p class="muted">Module of the first application function the test calls.</p><div class="dc-table"><table><thead><tr><th>Module group</th><th>Passed</th><th>Failed</th><th>Skipped</th><th>Not executed</th></tr></thead><tbody>' + mrows + "</tbody></table></div>"
                f'<h2 id="trend">History</h2><p class="muted">Only full runs collected into this reference are listed; VEYRS has no scheduled full-suite run (the release gate <code>scripts/ci.sh</code> runs a targeted guard set), so there is no longer trend. The release history notes the last full run before this one: 0.26.0, 5,474 collected, 1 failure.</p><div class="dc-table"><table><thead><tr><th>Run</th><th>Commit</th><th>Where</th><th>Finished</th><th>Cases</th><th>Passed</th><th>Failed</th><th>Skipped</th><th>Duration</th></tr></thead><tbody>' + trend + "</tbody></table></div>")
        self.write("dev-test-results.html", "Test results", "Actual results of the full run", body, [("Testing & QA", "")], active="dev-testing")

    def _p_coverage(self):
        a = self.a
        fs = [f for f in self.app_funcs if f["type"] != "nested function" and not f["path"].startswith(("migrations/",))]
        direct = [f for f in fs if self.tests_of.get(f["id"])]
        reach = [f for f in fs if f["id"] in self.reached and not self.tests_of.get(f["id"])]
        none = [f for f in fs if f["id"] not in self.reached]
        g = collections.defaultdict(lambda: [0, 0, 0])
        for f in fs:
            k = self.group_of(f["module"])
            g[k][0 if self.tests_of.get(f["id"]) else 1 if f["id"] in self.reached else 2] += 1
        rows = "".join(f'<tr><td><code>{esc(k)}</code></td><td class="c">{sum(v)}</td><td class="c">{v[0]}</td><td class="c">{v[1]}</td><td class="c">{v[2]}</td>'
                       f'<td class="c">{100 * (v[0] + v[1]) // max(1, sum(v))} %</td></tr>' for k, v in sorted(g.items(), key=lambda kv: -sum(kv[1])))
        # critical untested: write endpoints and DB writers/subprocess with no reach
        crit = []
        for f in none:
            why = []
            for e in self.routes_by_fid.get(f["id"], []):
                if set(e["methods"]) & {"POST", "PUT", "DELETE", "PATCH"}:
                    why.append("write endpoint " + " ".join(e["methods"]) + " " + e["rule"])
            if f["tables_write"]:
                why.append("modifies " + ", ".join(f["tables_write"][:3]))
            if f["subprocess"]:
                why.append("runs a subprocess")
            if f["perms"]:
                why.append("permission-gated")
            if why:
                crit.append((f, why))
        crow = "".join(f'<tr><td>{self.fn_link(f["id"])}</td><td>{esc("; ".join(w))}</td><td>{self.src_link(f["path"], f["line"])}</td></tr>' for f, w in crit[:400])
        ep_untested = [e for e in self.endpoints if not (self.ep_tests.get(e["endpoint"]) or (e["fid"] and (self.tests_of.get(e["fid"]) or e["fid"] in self.reached)))]
        body = ('<p class="dc-eyebrow">Testing &amp; QA</p><h1>Test coverage</h1>' + self._measured_cov_html() +
                '<p><b>Static, function-level reachability</b> (below) is a different measure: which functions a test calls, and which are reachable from '
                'those through the static call graph (calls, literal <code>getattr</code> and references such as callbacks). It says that a test COULD reach a '
                'function, not that a line ran, and nothing about whether the assertions check its behaviour.</p>'
                '<div class="dv-tiles">' + "".join(f"<div><b>{v}</b><span>{k}</span></div>" for k, v in [
                    ("Functions", f"{len(fs):,}"), ("Called directly by a test", f"{len(direct):,}"), ("Reached indirectly", f"{len(reach):,}"),
                    ("Not reached", f"{len(none):,}"), ("Reachable share", f"{100 * (len(direct) + len(reach)) // max(1, len(fs))} %"),
                    ("Endpoints with no test", f"{len(ep_untested):,} / {len(self.endpoints):,}")]) + "</div>"
                '<h2 id="by-module">By module</h2><div class="dc-table"><table><thead><tr><th>Group</th><th>Functions</th><th>Direct</th><th>Indirect</th><th>None</th><th>Reachable</th></tr></thead><tbody>' + rows + "</tbody></table></div>"
                f'<h2 id="critical">Critical functions no test reaches ({len(crit)})</h2><p class="muted">Not reached statically AND (serve a write endpoint, modify a table, run a subprocess or are permission-gated). '
                'Callbacks registered at runtime (scheduler actions, signal handlers) can be exercised by tests through paths the static graph does not see: verify before writing a test.</p>'
                '<input class="dv-filter" data-target="#crittbl" placeholder="Filter…"><div class="dc-table"><table id="crittbl"><thead><tr><th>Function</th><th>Why critical</th><th>Where</th></tr></thead><tbody>' + crow + "</tbody></table></div>"
                f'<h2 id="endpoints">Endpoints with no test ({len(ep_untested)})</h2><div class="dc-table"><table><thead><tr><th>Endpoint</th><th>Handler</th></tr></thead><tbody>'
                + "".join(f'<tr><td>{self.ep_link(e)}</td><td>{self.fn_link(e["fid"], True) if e["fid"] else ""}</td></tr>' for e in ep_untested) + "</tbody></table></div>")
        self.write("dev-coverage.html", "Test coverage", "Static reachability coverage", body, [("Testing & QA", "")], active="dev-testing")

    def _p_traceability(self):
        a = self.a
        g = collections.defaultdict(lambda: collections.Counter())
        for f in self.app_funcs:
            k = self.group_of(f["module"])
            tl = self.tests_of.get(f["id"], [])
            g[k]["functions"] += 1
            g[k]["tested"] += bool(tl)
            g[k]["tests"] += len(tl)
            for t in tl:
                g[k][a.tests[t]["status"]] += 1
        rows = "".join(f'<tr><td><code>{esc(k)}</code></td><td class="c">{v["functions"]}</td><td class="c">{v["tested"]}</td><td class="c">{v["tests"]}</td>'
                       f'<td class="c">{v["Passed"]}</td><td class="c">{v["Failed"]}</td><td class="c">{v["Skipped"]}</td></tr>' for k, v in sorted(g.items(), key=lambda kv: -kv[1]["functions"]))
        db = []
        cols, *_ = self._tables()
        for t in sorted(cols):
            tl = self.table_tests.get(t, set())
            db.append(f'<tr><td>{self.table_link(t)}</td><td class="c">{len(tl) or "<b class=dv-bad-t>0</b>"}</td></tr>')
        body = ('<p class="dc-eyebrow">Testing &amp; QA</p><h1>Test-to-code traceability</h1>'
                '<p>Navigation path: <b>module</b> (package page) → <b>function</b> (its <i>Tests</i> field lists the tests that call it) → <b>test</b> (its section lists '
                'assertions and the actual result) → <b>result</b> (failure message, run). The matrices below aggregate the same links.</p>'
                '<ul><li><b>Function → tests</b>: on every function section (field <i>Tests (direct)</i>).</li>'
                '<li><b>API → tests</b>: column <i>Tests</i> of the <a href="dev-endpoints.html">endpoint inventory</a>.</li>'
                '<li><b>Database → tests</b>: field <i>Tests using its model</i> of each <a href="dev-tables.html">table</a>, summarised below.</li></ul>'
                '<h2 id="module">Module → tests matrix</h2><p class="muted">Test counts are test-function links (a test calling three functions of a module counts three times).</p>'
                '<div class="dc-table"><table><thead><tr><th>Module group</th><th>Functions</th><th>With a direct test</th><th>Test links</th><th>Passed</th><th>Failed</th><th>Skipped</th></tr></thead><tbody>' + rows + "</tbody></table></div>"
                '<h2 id="db">Database → tests matrix</h2><input class="dv-filter" data-target="#dbt" placeholder="Filter tables…"><div class="dc-table"><table id="dbt"><thead><tr><th>Table</th><th>Tests referencing its model</th></tr></thead><tbody>' + "".join(db) + "</tbody></table></div>")
        self.write("dev-traceability.html", "Test-to-code traceability", "Matrices", body, [("Testing & QA", "")], active="dev-testing")

    # ---------------------------------------------------------------- audit
    def _p_findings(self):
        a = self.a
        todos = [(p, x) for p, fi in a.files.items() for x in fi["todos"]] + [(p, x) for p, o in a.other.items() for x in o.get("todos", [])]
        big = sorted(a.files.values(), key=lambda fi: fi["loc"], reverse=True)[:40]
        cx = [f for f in self.app_funcs if f["cx"] >= 40]
        swallow = [(f, ln, t) for f in self.app_funcs for ln, t in f["broad_except"]]
        nodoc = [f for f in self.app_funcs if f["vis"] == "public" and not f["doc"] and f["type"] in ("function", "method")]
        dead = self.dead
        body = ['<p class="dc-eyebrow">Audit &amp; Quality</p><h1>Code audit — generated findings</h1>',
                '<p>Findings extracted mechanically from the code. Each is evidence for a hypothesis, not a verdict: '
                'the reviewed conclusions, severities and recommended actions are in <a href="dev-audit.html">Code audit &amp; technical debt</a>.</p>',
                '<h2 id="sast">Security scanners</h2><p>No SAST or secret scanner is part of the release gate (<code>scripts/ci.sh</code>) or of this reference. '
                'Dependency advisories: <code>scripts/osv-check.py</code> (OSV database). The reviewed security analysis is in '
                '<a href="dev-security.html">Security</a>.</p>',
                f'<h2 id="todo">TODO / FIXME / XXX / HACK ({len(todos)})</h2><div class="dc-table"><table><thead><tr><th>Where</th><th>Marker</th><th>Text</th></tr></thead><tbody>' +
                "".join(f'<tr><td>{self.src_link(p, ln)}</td><td>{esc(k)}</td><td>{esc(t)}</td></tr>' for p, (ln, k, t) in todos) + "</tbody></table></div>",
                f'<h2 id="cycles">Circular imports ({len(self.cycles)} groups)</h2><p class="muted">Strongly connected components of the module import graph (application code, function-level imports included). '
                'Most cycles in this codebase are broken at runtime by importing inside the function; they still couple the modules.</p><ol>' +
                "".join(f"<li>{len(c)} modules: " + ", ".join(f'<a href="{self.file_page(a.mods[m])}"><code>{esc(m)}</code></a>' for m in c[:30]) + (" …" if len(c) > 30 else "") + "</li>" for c in self.cycles[:40]) + "</ol>",
                f'<h2 id="dupes">Duplicate function bodies ({len(self.dupes)} groups)</h2><p class="muted">Identical AST (names included, docstring excluded), at least ~15 statements.</p><ul>' +
                "".join("<li>" + ", ".join(self.fn_link(x) for x in g) + "</li>" for g in self.dupes[:120]) + "</ul>",
                f'<h2 id="dead">Potentially dead code ({len(dead)} functions) — hypothesis</h2><p class="muted">Module-level functions with no static caller, no route, no decorator, '
                'no test, whose name appears nowhere else in the code as an identifier or string. Plugins, CLI entry points and <code>getattr</code> lookups can still '
                'reach them: confirm with a search before deleting anything.</p><ul>' + "".join(f"<li>{self.fn_link(x)} {self.src_link(a.funcs[x]['path'], a.funcs[x]['line'], 'source')}</li>" for x in dead[:300]) + "</ul>",
                f'<h2 id="complex">High complexity (≥ 40, {len(cx)} functions)</h2><div class="dc-table"><table><thead><tr><th>Function</th><th>Complexity</th><th>Lines</th></tr></thead><tbody>' +
                "".join(f'<tr><td>{self.fn_link(f["id"])}</td><td class="c">{f["cx"]}</td><td class="c">{f["loc"]}</td></tr>' for f in sorted(cx, key=lambda f: -f["cx"])) + "</tbody></table></div>",
                '<h2 id="large">Largest modules</h2><div class="dc-table"><table><thead><tr><th>File</th><th>Lines</th><th>Functions</th></tr></thead><tbody>' +
                "".join(f'<tr><td><a href="{self.file_page(fi["path"])}"><code>{esc(fi["path"])}</code></a></td><td class="c">{fi["loc"]:,}</td><td class="c">{len(fi["funcs"])}</td></tr>' for fi in big) + "</tbody></table></div>",
                f'<h2 id="swallowed">Swallowed exceptions ({len(swallow)})</h2><p class="muted"><code>except Exception: pass</code> / bare <code>except: pass</code> / <code>continue</code>: the error leaves no trace. '
                'Many are deliberate (best-effort cleanup); each one hides a failure if it is not.</p><input class="dv-filter" data-target="#swtbl" placeholder="Filter…"><div class="dc-table"><table id="swtbl"><thead><tr><th>Function</th><th>Where</th></tr></thead><tbody>' +
                "".join(f'<tr><td>{self.fn_link(f["id"], True)}</td><td>{self.src_link(f["path"], ln)}</td></tr>' for f, ln, t in swallow) + "</tbody></table></div>",
                f'<h2 id="nodoc">Public functions without a docstring ({len(nodoc):,})</h2><p>Listed per file on the <a href="dev-doc-coverage.html">documentation coverage</a> page.</p>']
        self.write("dev-findings.html", "Code audit — generated findings", "Scanners, TODOs, cycles, duplicates, dead code", "".join(body), [("Audit & Quality", "")], active="dev-audit")

    def _p_units(self):
        a = self.a
        units = {p: o for p, o in a.other.items() if o["kind"].startswith("systemd")}
        rows = "".join(f'<tr><td>{self.src_link(p)}</td><td>{esc(o["unit"].get("Description", ""))}</td><td><code>{esc(o["unit"].get("ExecStart", "") or o["unit"].get("Unit", "") or o["unit"].get("PathChanged", "") or o["unit"].get("PathModified", "") or o["unit"].get("PathExists", ""))}</code></td>'
                       f'<td>{esc(o["unit"].get("User", "root (no User=)" if o["kind"] == "systemd unit" else ""))}</td><td><code>{esc(o["unit"].get("OnCalendar", "") or o["unit"].get("OnUnitActiveSec", "") or o["unit"].get("OnBootSec", ""))}</code></td>'
                       f'<td>{esc(o["unit"].get("Restart", ""))}</td></tr>' for p, o in sorted(units.items()))
        body = ('<p class="dc-eyebrow">Processes &amp; Integrations</p><h1>systemd units (inventory)</h1>'
                f'<p>The {len(units)} unit files shipped in <code>infrastructure/</code>, read from the repository (the installed copy in <code>/etc/systemd/system</code> can differ: deploys do not reinstall units). Which units run on which node, and how, is explained in '
                '<a href="dev-processes.html">Background processes</a>.</p><div class="dc-table"><table><thead><tr><th>Unit</th><th>Description</th><th>ExecStart / trigger</th><th>User</th><th>Schedule</th><th>Restart</th></tr></thead><tbody>' + rows + "</tbody></table></div>")
        self.write("dev-units.html", "systemd units", "Unit inventory", body, [("Processes", "")], active="dev-processes")

    def _p_doc_coverage(self):
        a = self.a
        rows = []
        for path, fi in sorted(a.files.items()):
            if fi["is_test"]:
                continue
            fs = [a.funcs[x] for x in fi["funcs"] if a.funcs[x]["type"] != "nested function"]
            if not fs:
                continue
            d = sum(1 for f in fs if f["doc"])
            rows.append(f'<tr><td><a href="{self.file_page(path)}"><code>{esc(path)}</code></a></td><td class="c">{len(fs)}</td><td class="c">{d}</td><td class="c">{100 * d // len(fs)} %</td><td class="c">{"yes" if fi["doc"] else "<b>no</b>"}</td></tr>')
        fs = [f for f in self.app_funcs if f["type"] != "nested function"]
        d = sum(1 for f in fs if f["doc"])
        body = ('<p class="dc-eyebrow">Audit &amp; Quality</p><h1>Documentation coverage</h1>'
                '<h2 id="status">Analysis status</h2><div class="dc-table"><table><thead><tr><th>Layer</th><th>How it was produced</th><th>Coverage</th></tr></thead><tbody>'
                f'<tr><td>Function / class / file reference</td><td>Generated from the AST at <code>{self.commit[:9]}</code> (this build)</td><td>{len(a.funcs):,} functions, {len(a.classes):,} classes, {len(a.files):,} Python files: 100 %</td></tr>'
                f'<tr><td>Endpoints</td><td>Live FastAPI route table + AST</td><td>{len(self.endpoints):,} / {len(self.endpoints):,}</td></tr>'
                f'<tr><td>Database</td><td>Live schema of the production database + AST</td><td>{len(self._tables()[0])} tables</td></tr>'
                f'<tr><td>Tests</td><td>AST + full run {esc((self.audit or {}).get("run", {}).get("id", "—"))}</td><td>{len(a.tests):,} test functions</td></tr>'
                '<tr><td>Architecture, flows, security, processes, developer guide, audit</td><td>Written by reading the code; each article lists its sources and the commit it was checked against</td><td>see the article list on <a href="dev.html">Developer docs</a></td></tr>'
                f'<tr><td>Docstrings in the code</td><td>Author-written</td><td>{d:,} of {len(fs):,} functions ({100 * d // max(1, len(fs))} %)</td></tr>'
                f'<tr><td>Call graph</td><td>AST, by name + references + literal <code>getattr</code></td><td>{sum(len(f["calls"]) for f in self.app_funcs):,} calls · '
                f'{sum(len(f["getattr_calls"]) for f in self.app_funcs):,} getattr · {sum(len(f["refs"]) + len(f["module_refs"]) for f in self.app_funcs):,} references · '
                f'<a href="dev-functions.html#dynamic">{sum(len(f["dynamic"]) for f in self.app_funcs):,} unresolved dynamic dispatch sites</a></td></tr>'
                + (f'<tr><td>Per-function explanations</td><td>Generated by {esc(self.expl.get("model", "?"))} from each function\'s source ({esc(str(self.expl.get("generated_at", ""))[:10])}), not reviewed</td>'
                   f'<td>{self.expl["state"]["present"]:,} present · {self.expl["state"]["stale"]:,} stale (code changed since) · {self.expl["state"]["missing"]:,} missing</td></tr>'
                   if self.expl else '<tr><td>Per-function explanations</td><td>Not generated yet</td><td>0</td></tr>')
                + (f'<tr><td>Line / branch coverage</td><td>pytest-cov, full run {esc(self.cov["run"])} on <code>{esc(self.cov["commit"][:9])}</code></td>'
                   f'<td>{len(self.cov["same"]):,} files mapped · {len(self.cov["older"]):,} measured on an older version</td></tr>'
                   if self.cov else '<tr><td>Line / branch coverage</td><td>Not measured yet</td><td>—</td></tr>') +
                '</tbody></table></div><p><b>Not analysed function by function:</b> JavaScript (inventoried: functions and the console\'s <code>api()</code>/<code>call()</code> API calls), HTML, '
                'shell scripts, nginx configuration and units (inventoried, readable in the source viewer). Per-function behaviour beyond '
                'what the AST shows (the meaning of a branch, a business rule) is in the docstring when the author wrote one, in the hand-written articles for '
                'the critical paths, and in the generated per-function explanation when one exists (labelled as generated and not reviewed).</p>'
                '<h2 id="files">Docstrings per file</h2><input class="dv-filter" data-target="#dctbl" placeholder="Filter…"><div class="dc-table"><table id="dctbl"><thead><tr><th>File</th><th>Functions</th><th>With docstring</th><th>Share</th><th>Module docstring</th></tr></thead><tbody>' + "".join(rows) + "</tbody></table></div>")
        self.write("dev-doc-coverage.html", "Documentation coverage", "What is documented and how", body, [("Audit & Quality", "")], active="dev-audit")

    def _p_changes(self):
        a = self.a
        prev = self.prev_manifest
        cur = self.manifest()
        if not prev:
            body = (f'<h1>Changes since the last analysis</h1><p>This is the first analysis (commit <code>{self.commit[:9]}</code>); the next build compares against it.</p>')
        else:
            def diff(k):
                p, c = prev.get(k, {}), cur.get(k, {})
                return sorted(set(c) - set(p)), sorted(k2 for k2 in set(c) & set(p) if c[k2] != p[k2]), sorted(set(p) - set(c))
            secs = []
            for k, label in (("files", "Source files"), ("functions", "Functions"), ("endpoints", "Endpoints"), ("tables", "Database tables"), ("tests", "Tests")):
                new, mod, gone = diff(k)
                lst = lambda xs: ", ".join(f"<code>{esc(x)}</code>" for x in xs[:150]) + (f" … +{len(xs) - 150}" if len(xs) > 150 else "") if xs else "—"
                secs.append(f'<h2 id="{k}">{label}</h2><dl class="dv-dl"><dt>New ({len(new)})</dt><dd>{lst(new)}</dd><dt>Modified ({len(mod)})</dt><dd>{lst(mod)}</dd><dt>Removed ({len(gone)})</dt><dd>{lst(gone)}</dd></dl>')
            body = (f'<p class="dc-eyebrow">Maintenance</p><h1>Changes since the last analysis</h1><p>From <code>{esc(prev.get("commit", "")[:9])}</code> '
                    f'({esc(prev.get("date", ""))}) to <code>{self.commit[:9]}</code>. Generated pages are always rebuilt; this page says which hand-written '
                    'articles may need a review: see <i>Pending updates</i> on <a href="dev.html">Developer docs</a>.</p>' + "".join(secs))
        self.write("dev-changes.html", "Changes since the last analysis", "What changed", body, [("Maintenance", "")], active="dev")

    def manifest(self):
        a = self.a
        return {"commit": self.commit, "date": self.commit_date, "version": self.version,
                "files": {p: fi["sha"] for p, fi in a.files.items()} | {p: o["sha"] for p, o in a.other.items()},
                "functions": {f["id"]: f["sig_hash"] + f["body_hash"] for f in self.app_funcs},
                "endpoints": {f'{" ".join(e["methods"])} {e["rule"]}': e["endpoint"] for e in self.endpoints},
                "tables": {t: hashlib_cols(c) for t, c in self._tables()[0].items()},
                "tests": {t["id"]: a.funcs[t["fid"]]["body_hash"] for t in a.tests.values()}}

    def _write_manifest(self):
        m = self.manifest()
        (self.out / "dev-manifest.json").write_text(json.dumps(m, separators=(",", ":")))
        self.new_manifest = m

    def _p_status(self):
        rows, pending = [], 0
        for art in self.ctx.get("articles", []):
            m = re.search(r"Analysed at commit `([0-9a-f]{7,40})`", art.get("body", ""))
            base = m.group(1) if m else None
            srcs = [x for x in art.get("sources", []) if not x.startswith("docs-center/")]
            if not base:
                state, changed = ("Not applicable" if not srcs or art["slug"] in ("dev",) else "No analysis commit stated"), []
            else:
                names = self._git("diff", "--name-only", f"{base}..{self.commit}").splitlines() if base != self.commit[:len(base)] else []
                changed = sorted({n for n in names for sp in srcs if n == sp or (sp.endswith("/") and n.startswith(sp))})
                state = "Pending update" if changed else "Current"
            pending += state == "Pending update"
            rows.append(f'<tr><td><a href="{art["slug"]}.html">{esc(art["title"])}</a></td><td><code>{esc(base or "—")}</code></td>'
                        f'<td>{PENDING if state == "Pending update" else esc(state)}</td>'
                        f'<td>{", ".join(f"<code>{esc(c)}</code>" for c in changed[:20]) or "—"}</td></tr>')
        a = self.a
        run = (self.audit or {}).get("run", {})
        now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        site = self._git_site()
        tiles = [("Documented commit", f"<code>{self.commit[:9]}</code>"), ("VEYRS version", esc(self.version)), ("Commit date", esc(self.commit_date[:10])),
                 ("Analysis run", now), ("Documentation version", f"<code>{esc(site)}</code>"), ("Test run", esc(run.get("id", "—"))),
                 ("Functions documented", f"{len(self.app_funcs):,}"), ("Tests documented", f"{len(a.tests):,}"), ("Pending updates", pending),
                 ("Line coverage", f'{100 * self.cov["totals"]["covered_lines"] / max(1, self.cov["totals"]["num_statements"]):.1f} % (run {self.cov["run"]})' if self.cov and self.cov.get("totals") else "not measured"),
                 ("Explanations", f'{self.expl["state"]["present"]:,} current · {self.expl["state"]["stale"]:,} stale · {self.expl["state"]["missing"]:,} missing' if self.expl else "none yet")]
        body = ('<p class="dc-eyebrow">Maintenance</p><h1>Documentation status</h1>'
                '<div class="dv-tiles">' + "".join(f"<div><b>{v}</b><span>{k}</span></div>" for k, v in tiles) + "</div>"
                '<p><b>Analysis status:</b> the generated reference is complete for every Python file of the maintained source (see '
                '<a href="dev-doc-coverage.html">documentation coverage</a> for what is inventoried rather than analysed). '
                f'Endpoints from the live route table at <code>{esc((self.routes or {}).get("commit", "")[:9])}</code>; schema from the production database '
                f'({len(self._tables()[0])} tables); test results from the full run {esc(run.get("id", "—"))} on '
                f'<code>{esc(str(run.get("commit_sha", ""))[:9])}</code>. Changes against the accepted analysis: <a href="dev-changes.html">Changes</a>.</p>'
                '<h2 id="articles">Analysis articles</h2><p class="muted">An article is <b>Pending update</b> when a file in its <code>sources:</code> changed between the commit it was analysed at and the documented commit.</p>'
                '<div class="dc-table"><table><thead><tr><th>Article</th><th>Analysed at</th><th>State</th><th>Changed sources</th></tr></thead><tbody>' + "".join(rows) + "</tbody></table></div>")
        self.write("dev-status.html", "Documentation status", "Commit, versions, pending updates", body, [("Maintenance", "")], active="dev-maintenance")

    def _git_site(self) -> str:
        # the documentation lives in the same repository as the code: same commit
        dirty = self._git("status", "--porcelain", "--", "docs/dev", "site/devref")
        return f"docs {self.commit[:9]}" + ("+local" if dirty else "")

    def _p_search(self):
        body = ('<p class="dc-eyebrow">Developer docs</p><h1>Developer search</h1>'
                '<p>Search every function, class, file, package, test, endpoint and table. Filters narrow by kind, module group, language, test type and status. '
                'Prefix with <code>re:</code> for a regular expression.</p>'
                '<div class="dv-search"><input id="dv-q" type="search" placeholder="e.g. capacity current_count, /api/v1/, Appliance, test_login…" autocomplete="off" autofocus>'
                '<select id="dv-k"><option value="">All kinds</option><option value="function">Functions</option><option value="class">Classes</option><option value="file">Files</option>'
                '<option value="module">Packages</option><option value="test">Tests</option><option value="endpoint">Endpoints</option><option value="table">Tables</option></select>'
                '<select id="dv-m"><option value="">All modules</option></select><select id="dv-l"><option value="">All languages</option></select>'
                '<select id="dv-ty"><option value="">All test types</option></select><select id="dv-s"><option value="">Any test status</option><option>Passed</option><option>Failed</option><option>Skipped</option><option>Not Executed</option></select></div>'
                '<p id="dv-count" class="muted">Loading the index…</p><ol id="dv-res" class="dv-res"></ol>')
        self.write("dev-search.html", "Developer search", "Search the developer reference", body, [("Search", "")], active="dev")

    def path_url(self, p: str) -> str:
        """Where a diagram path links: a Python file's page, a package page, else the source viewer."""
        if p in self.a.files:
            return self.file_page(p)
        if p.rstrip("/") in self.pkgs:
            return self.pkg_page(p.rstrip("/"))
        return self.src_url(p)

    def _p_diagram(self):
        d = self.diagram
        if not d:
            self.write("dev-diagram.html", "Architecture diagram", "No diagram.json", "<h1>Architecture diagram</h1><p>site/devref/data/diagram.json is missing.</p>",
                       [("Architecture", "")], active="dev-architecture")
            return
        mer = dg.mermaid(d)
        nodes = {n["id"]: n for n in d["nodes"]}
        mer += "\n" + "\n".join(f'  click {n["id"]} "{self.path_url(n["paths"][0])}"' for n in d["nodes"] if not n.get("external"))
        link = lambda f: self.file_page(f)
        groups = [{"id": g["id"], "label": g["label"], "tour": g["tour"], "nodes": [n["id"] for n in d["nodes"] if n.get("group") == g["id"]],
                   "drill": dg.group_mermaid(g, d, self.a, link)} for g in d["groups"]]
        data = json.dumps({"title": d["title"], "main": mer, "groups": groups, "commit": self.commit[:9]}, ensure_ascii=False).replace("</", "<\\/")
        comp = "".join(
            f'<tr><td>{esc(next(g["label"] for g in d["groups"] if g["id"] == n["group"]))}</td><td><b>{esc(n["label"])}</b></td><td>'
            + ", ".join(f'<a href="{self.path_url(pth)}"><code>{esc(pth)}</code></a>' for pth in n["paths"]) + "</td></tr>"
            for n in d["nodes"] if not n.get("external"))
        evid = "".join(
            f'<tr><td>{esc(nodes[e["from"]]["label"])} → {esc(nodes[e["to"]]["label"])}</td><td>{esc(e["label"])}</td><td>'
            + ("runtime: " + self.src_link(e["cite"].split(":")[0], int(e["cite"].split(":")[1])) if e.get("kind") == "runtime"
               else "<br>".join(f"<code>{esc(x)}</code>" for x in self.diagram_ev.get(i, []))) + "</td></tr>"
            for i, e in enumerate(d["edges"]))
        btn = lambda attr, label: f'<button type="button" {attr}>{label}</button>'
        body = ('<p class="dc-eyebrow">Architecture</p><h1>Architecture diagram</h1>'
                f'<p class="muted">Like <a href="https://gitdiagram.com/" rel="noopener">GitDiagram</a>: an overview, an interactive diagram whose components open their code, exports and a guided tour. '
                f'Unlike it, the graph is not generated by a model: it is written in <code>site/devref/data/diagram.json</code> from reading the code, and the build checks it at '
                f'<code>{self.commit[:9]}</code> — every path exists, and every one of the {len(d["edges"])} relationships is backed by an import, call or reference the analyser found '
                '(or, for links to systems outside the code, by a cited line). The evidence is in the table at the end.</p>'
                '<div class="dg-overview">' + "".join(md_safe(x) for x in d["overview"]) + "</div>"
                '<div class="dg-tools" role="toolbar" aria-label="Diagram tools">'
                + btn('data-a="zin" aria-label="Zoom in"', "Zoom +") + btn('data-a="zout" aria-label="Zoom out"', "Zoom −") + btn('data-a="fit"', "Fit")
                + btn('data-a="tour"', "▶ Guided tour") + btn('data-a="video"', "Record tour video") + btn('data-a="png"', "Export PNG")
                + btn('data-a="svg"', "Download SVG") + btn('data-a="copy"', "Copy Mermaid")
                + '<a href="dev-diagram.md" download>Markdown</a><a href="dev-diagram.json" download>JSON</a></div>'
                '<div id="dg-cap" class="dg-cap" aria-live="polite" hidden></div>'
                '<div id="dg-view" class="dg-view" tabindex="0" aria-label="Architecture diagram: drag to pan, Ctrl + wheel to zoom"><div id="dg-canvas" class="dg-canvas"><p class="muted">Rendering…</p></div></div>'
                '<p class="muted">Click a component to open its code documentation; click a group (or a button below) for a module-level diagram of that group, generated from the import graph. '
                'Drag to pan, Ctrl + wheel or the buttons to zoom.</p>'
                '<div class="dg-groups">' + "".join(f'<button type="button" data-g="{esc(g["id"])}">{esc(g["label"])}</button>' for g in d["groups"]) + "</div>"
                '<section id="dg-drill" class="dg-drill" hidden><h2 id="drill"></h2><p class="muted">Files of this group and the imports between them (auto-generated from the code; at most the 45 most connected files). Click a module to open it.</p>'
                '<div class="dg-view dg-view-sm"><div id="dg-drill-canvas" class="dg-canvas"></div></div></section>'
                '<p id="dg-video" class="muted" hidden></p>'
                f'<script type="application/json" id="dg-data">{data}</script>'
                '<h2 id="components">Components</h2><div class="dc-table"><table><thead><tr><th>Group</th><th>Component</th><th>Code</th></tr></thead><tbody>' + comp + "</tbody></table></div>"
                '<h2 id="evidence">Relationship evidence</h2><p class="muted">Why each arrow is there: the first import, call or reference found from the source component into the target (up to three).</p>'
                '<div class="dc-table"><table><thead><tr><th>Relationship</th><th>Label</th><th>Evidence</th></tr></thead><tbody>' + evid + "</tbody></table></div>"
                '<p class="muted">Not reproduced from GitDiagram: its MCP server and the private-repository token, which have no use on a static documentation site; '
                'the same graph is available as Markdown and JSON above.</p>'
                '<script src="assets/devref-diagram.js" defer></script>')
        self.write("dev-diagram.html", "Architecture diagram", "Interactive architecture diagram of VEYRS", body,
                   [("Architecture", "dev-architecture.html"), ("Diagram", "")], active="dev-diagram")
        md = self.h["redact"](dg.markdown(d, mer, self.path_url))
        js = self.h["redact"](json.dumps({"commit": self.commit, **d, "evidence": {str(k): v for k, v in self.diagram_ev.items()}}, indent=1, ensure_ascii=False))
        self.leaks += self.h["scan"](md, "dev-diagram.md") + self.h["scan"](js, "dev-diagram.json")
        (self.out / "dev-diagram.md").write_text(md, encoding="utf-8")
        (self.out / "dev-diagram.json").write_text(js, encoding="utf-8")
        self.idx("page", "Architecture diagram", "dev-diagram.html", "", "", "Interactive component diagram (GitDiagram-style), exports, guided tour")

    def _p_source(self):
        body = ('<p class="dc-eyebrow">Source viewer</p><h1 id="dv-src-title">Source</h1>'
                f'<p class="muted">Files as of commit <code>{self.commit[:9]}</code> (v{esc(self.version)}), read-only, exactly as in the repository '
                '(addresses in <code>tests/</code> outside the documentation ranges are masked). Click a line number to link to it.</p>'
                '<p id="dv-src-doc"></p><pre id="dv-src" class="dv-src-pre"></pre>')
        self.write("dev-source.html", "Source viewer", "Read the source", body, [("Source", "")], active="dev-code-reference")

    def _raw_sources(self):
        d = self.out / "dev-raw"
        d.mkdir(exist_ok=True)
        for path in list(self.a.files) + list(self.a.other):
            text = (self.src / path).read_text(encoding="utf-8", errors="replace")
            text = self.h["redact"](text)
            if path.startswith("tests/"):
                text = mask_test_ips(text)
            p = d / (self.redact(path) + ".txt")
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            fp = self.file_page(path) if path in self.a.files else ""
            self.raw_index[path] = fp

    def _write_search(self):
        groups = sorted({e.get("m", "") for e in self.search if e.get("m")})
        data = {"commit": self.commit[:9], "docs": self.search, "groups": groups,
                "types": sorted({e["ty"] for e in self.search if e.get("ty")}),
                "langs": sorted({e["l"] for e in self.search if e.get("l")}), "pages": self.raw_index}
        txt = self.h["redact"](json.dumps(data, separators=(",", ":"), ensure_ascii=False))
        self.leaks += self.h["scan"](txt, "dev-search.json")
        (self.out / "dev-search.json").write_text(txt, encoding="utf-8")

    raw_index: dict = {}


def hashlib_cols(cols):
    import hashlib
    return hashlib.sha1(json.dumps([(c["c"], c["udt"], c["null"], c["default"]) for c in cols]).encode()).hexdigest()[:10]


def ast_walk_names(tree):
    import ast
    for n in ast.walk(tree):
        if isinstance(n, ast.Name):
            yield n.id
        elif isinstance(n, ast.Attribute):
            yield n.attr
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield "def:" + n.name


PENDING = '<span class="dv-badge dv-bad">Pending update</span>'
FIXED_PAGES = ["status", "modules", "files", "classes", "functions", "endpoints", "frontend", "tables", "er", "tests", "test-results",
               "coverage", "traceability", "findings", "units", "doc-coverage", "changes", "search", "source", "diagram"]
