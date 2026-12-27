"""Developer reference — static analysis of a VEYRS source checkout (port of the SATOM tool).

Everything here is EXTRACTED from the code with Python's ``ast`` module; nothing
is inferred from names or comments except where a field says so
("heuristic"). The renderer (devref.py) turns the result into Docs Center
pages. Collected runtime facts (the real FastAPI route table, the real PostgreSQL
schema, a full pytest + coverage run) come from site/devref/data/ (scripts/devref-collect.py).

Limits, stated on every page that uses them:
* the call graph resolves calls by NAME (module functions, imported symbols,
  ``self.``/``cls.`` methods, ``Class.method``); a function used as a VALUE
  (callback argument, dispatch table, ``target=``, ``view_func=``, decorator) is a
  "ref" edge, ``getattr(x, "literal")`` a "getattr" edge; ``getattr`` with a
  computed name and ``import_module``/``__import__`` of a computed name are listed
  as unresolved dynamic dispatch; calls through plain variables are not resolved;
* database / HTTP / filesystem operations are detected by call patterns;
* test types are classified by keywords (file, test name, fixtures).
"""
from __future__ import annotations

import ast
import hashlib
import io
import pathlib
import re
import tokenize

# What is maintained source. Everything else is excluded, with the reason.
INCLUDE_PY_DIRS = ("backend", "scripts", "tools", "integrations", "site", "tests")
INCLUDE_PY_FILES = ()
EXCLUDE_PARTS = {"__pycache__", "vendor", "node_modules", ".git", "venv", ".venv"}
EXCLUSIONS = [
    ("venv/, **/__pycache__/", "virtual environment and interpreter caches"),
    ("site/devref/assets/mermaid-*.min.js", "third-party library (Mermaid, MIT) vendored for the diagrams"),
    ("site/devref/data/", "collected runtime data of this reference (routes, schema, test results), not source"),
    ("docs/", "documentation (Markdown), rendered by the Docs Center, not application code"),
    ("docs/api/openapi.json, backend/veyrs/data/**/*.json", "generated or vendored data files (OpenAPI export, catalogues, CWE list)"),
    ("frontend/console/i18n/*.json, backend/veyrs/i18n/**/*.json", "translation catalogues (data)"),
    ("frontend/console/fonts/, brand/, *.png, *.svg, *.woff2", "binary assets (fonts, logos, rendered diagrams)"),
    ("var/", "runtime data directory of a node (only var/.gitkeep is tracked)"),
]
OTHER_SOURCE_GLOBS = [
    ("frontend/console/*.js", "Console script", "JavaScript"),
    ("frontend/console/modules/*.js", "Console module script", "JavaScript"),
    ("frontend/console/*.css", "Stylesheet", "CSS"),
    ("frontend/console/modules/*.css", "Stylesheet", "CSS"),
    ("frontend/console/*.html", "Console page", "HTML"),
    ("site/static/*.js", "Docs Center script", "JavaScript"),
    ("site/static/*.css", "Stylesheet", "CSS"),
    ("site/web/static/*.js", "Product site script", "JavaScript"),
    ("site/web/static/*.css", "Stylesheet", "CSS"),
    ("site/devref/assets/devref*.js", "Developer reference script", "JavaScript"),
    ("site/devref/assets/devref*.css", "Stylesheet", "CSS"),
    ("infrastructure/systemd/*.service", "systemd unit", "systemd"),
    ("infrastructure/systemd/*.timer", "systemd timer", "systemd"),
    ("infrastructure/systemd/*.path", "systemd path unit", "systemd"),
    ("infrastructure/backup/*.service", "systemd unit", "systemd"),
    ("infrastructure/backup/*.timer", "systemd timer", "systemd"),
    ("infrastructure/**/*.sh", "Shell script", "Shell"),
    ("infrastructure/*.conf", "nginx configuration", "Config"),
    ("scripts/*.sh", "Shell script", "Shell"),
    ("docker/**/Dockerfile*", "Container build file", "Docker"),
    ("docker/**/*.yml", "Compose file", "YAML"),
    ("docker/**/*.sh", "Shell script", "Shell"),
    ("integrations/**/*.sh", "Shell script", "Shell"),
    ("*.sh", "Installer script", "Shell"),
]

DB_SESSION_OPS = {"add": "INSERT/UPDATE (ORM add)", "add_all": "INSERT/UPDATE (ORM add)", "delete": "DELETE",
                  "merge": "UPSERT (ORM merge)", "commit": "COMMIT", "flush": "FLUSH", "rollback": "ROLLBACK",
                  "execute": "SQL execute", "query": "SELECT", "get": "SELECT by PK", "scalar": "SELECT",
                  "scalars": "SELECT", "begin_nested": "SAVEPOINT", "bulk_save_objects": "INSERT/UPDATE",
                  "bulk_insert_mappings": "INSERT", "bulk_update_mappings": "UPDATE"}
SQL_BUILDERS = {"select": "SELECT", "insert": "INSERT", "update": "UPDATE", "delete": "DELETE", "text": "raw SQL text()"}
HTTP_VERBS = {"get", "post", "put", "patch", "delete", "request", "head", "options", "stream"}
LOG_LEVELS = {"debug", "info", "warning", "warn", "error", "exception", "critical"}
SENSITIVE = re.compile(r"pass(word|wd|phrase)?|secret|token|api_?key|private|fernet|credential|cookie|otp|totp", re.I)

TEST_TYPES = [  # (label, regex over "file test-name fixtures"), first match is the primary type
    ("Security", r"csrf|xss|secur|rbac|permission|scope|leak|redact|sanit|inject|privilege|forbidden|ip_guard|confidential"),
    ("Authentication", r"login|logout|auth|password|token|session|mfa|totp|sso|oidc|ldap"),
    ("Scheduler & background", r"schedul|timer|sweep|cron|job|worker|runner|reconcil|queue|background|tick"),
    ("Database", r"migration|alembic|schema|model|db_|_db|sql|postgres|orm|unique|constraint"),
    ("Certificate", r"cert|tls|acme|pki|x509|ssl"),
    ("Plugin", r"plugin|studio|builder|package_|bundle"),
    ("Performance", r"perf|load|benchmark|budget|slow|latency|throughput|stress"),
    ("Regression", r"regress|_si_|si\d{4}|sa\d{4}|fa\d{4}|bug|issue"),
    ("UI", r"template|render|page|css|_js|html|nav|sidebar|menu|theme|i18n|translation|gui"),
    ("API", r"api|endpoint|route|rest|openapi|json"),
    ("Smoke", r"smoke|healthz|sanity"),
]


def _rel(p: pathlib.Path, root: pathlib.Path) -> str:
    return p.relative_to(root).as_posix()


def file_slug(path: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "-", path).strip("-").lower()


def modname_of(path: str) -> str:
    # the backend package root is backend/ (pytest.ini pythonpath, PYTHONPATH of the units): veyrs.x
    p = path[:-3] if path.endswith(".py") else path
    p = p[len("backend/"):] if p.startswith("backend/") else p
    parts = p.split("/")
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def py_files(root: pathlib.Path) -> list[str]:
    out = []
    for d in INCLUDE_PY_DIRS:
        base = root / d
        if not base.is_dir():
            continue
        for p in base.rglob("*.py"):
            if EXCLUDE_PARTS & set(p.relative_to(root).parts):
                continue
            out.append(_rel(p, root))
    for f in INCLUDE_PY_FILES:
        if (root / f).is_file():
            out.append(f)
    return sorted(out)


def comments_of(text: str) -> list[tuple[int, str]]:
    try:
        return [(t.start[0], t.string) for t in tokenize.generate_tokens(io.StringIO(text).readline)
                if t.type == tokenize.COMMENT]
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return []


def dotted(node) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return f"{base}.{node.attr}" if base else None
    if isinstance(node, ast.Call):
        base = dotted(node.func)
        return f"{base}()" if base else None
    return None


def complexity(fn) -> int:
    """Cyclomatic complexity of fn's own code: branches of nested defs/classes count for them."""
    n = 1
    for node in own_nodes(fn):
        if isinstance(node, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.IfExp, ast.ExceptHandler,
                             ast.Assert, ast.match_case)):
            n += 1
        elif isinstance(node, ast.BoolOp):
            n += len(node.values) - 1
        elif isinstance(node, ast.comprehension):
            n += 1 + len(node.ifs)
    return n


def own_nodes(fn):
    """Nodes of fn's body, without descending into nested defs/classes."""
    stack = list(fn.body) + list(getattr(fn.args, "defaults", [])) + list(getattr(fn.args, "kw_defaults", []) or [])
    while stack:
        n = stack.pop()
        if n is None:
            continue
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue  # a def/class statement directly in the body is nested too
        yield n
        for c in ast.iter_child_nodes(n):
            if isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                if isinstance(c, ast.Lambda):
                    stack.append(c.body)
                continue
            stack.append(c)


def _const_str(node) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def module_nodes(tree):
    """Nodes that run at import: module and class bodies, without function bodies.
    Decorators of functions are left out: they are attributed to the decorated function."""
    stack = list(tree.body)
    while stack:
        n = stack.pop()
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if isinstance(n, ast.ClassDef):
            stack += n.decorator_list + n.bases + [k.value for k in n.keywords] + n.body
            continue
        if isinstance(n, ast.Lambda):
            stack.append(n.body)
            continue
        yield n
        stack += list(ast.iter_child_nodes(n))


def first_para(doc: str | None) -> str:
    if not doc:
        return ""
    return re.split(r"\n\s*\n", doc.strip(), maxsplit=1)[0].strip()


def norm_body_hash(fn) -> str | None:
    body = fn.body
    if body and isinstance(body[0], ast.Expr) and _const_str(body[0].value) is not None:
        body = body[1:]
    if sum(1 for _ in ast.walk(ast.Module(body=body, type_ignores=[]))) < 60:
        return None
    dump = ast.dump(ast.Module(body=body, type_ignores=[]), annotate_fields=False, include_attributes=False)
    return hashlib.sha1(dump.encode()).hexdigest()


class Analyzer:
    def __init__(self, root: pathlib.Path):
        self.root = root
        self.files: dict[str, dict] = {}       # path -> file info
        self.mods: dict[str, str] = {}         # module name -> path
        self.funcs: dict[str, dict] = {}       # fid -> function info
        self.classes: dict[str, dict] = {}     # cid -> class info
        self.tests: dict[str, dict] = {}       # test id (nodeid w/o params) -> info
        self.models: dict[str, dict] = {}      # class name -> {table, cid}
        self.parse_errors: list[tuple[str, str]] = []

    # ------------------------------------------------------------------ parse
    def run(self):
        for path in py_files(self.root):
            self.mods[modname_of(path)] = path
        for path in py_files(self.root):
            self._parse_file(path)
        self._collect_models()
        for path, fi in self.files.items():
            self._resolve_file(path, fi)
        self._reverse()
        self._tests()
        self._other_sources()
        # sets iterate in hash order, which changes per process: freeze them so two builds of
        # the same commit produce byte-identical pages (the app nodes compare docroots)
        for fi in self.files.values():
            for k in ("import_targets", "imported_by", "external"):
                fi[k] = sorted(fi.get(k, ()))
        for f in self.funcs.values():
            f["strings"] = sorted(f.get("strings", ()))
            f["module_refs"] = sorted(f.get("module_refs", []))
        return self

    def _parse_file(self, path: str):
        text = (self.root / path).read_text(encoding="utf-8", errors="replace")
        fi = {"path": path, "module": modname_of(path), "lang": "Python", "loc": text.count("\n") + 1,
              "sloc": sum(1 for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")),
              "doc": "", "imports": {}, "import_targets": set(), "external": set(), "funcs": [], "classes": [],
              "todos": [], "is_test": path.startswith("tests/"), "sha": hashlib.sha1(text.encode()).hexdigest()[:12],
              "kind": self._kind(path)}
        for ln, c in comments_of(text):
            m = re.search(r"\b(TODO|FIXME|XXX|HACK)\b[:\s]*(.*)", c)
            if m:
                fi["todos"].append((ln, m.group(1), m.group(2).strip()[:200]))
        self.files[path] = fi
        try:
            tree = ast.parse(text, filename=path)
        except SyntaxError as exc:
            self.parse_errors.append((path, str(exc)))
            return
        fi["doc"] = first_para(ast.get_docstring(tree))
        fi["consts"] = {t.id: st.value.value for st in tree.body if isinstance(st, ast.Assign)
                        and isinstance(st.value, ast.Constant) and isinstance(st.value.value, str)
                        for t in st.targets if isinstance(t, ast.Name)}
        fi["_tree"] = tree
        fi["_text"] = text
        self._imports(fi, tree)
        self._defs(fi, tree.body, prefix="", cls=None, parent_fn=None)

    def _kind(self, path: str) -> str:
        if path.startswith("tests/"):
            return "Test" if pathlib.PurePosixPath(path).name.startswith("test_") else "Test support"
        rules = [("backend/veyrs/api/", "API (routes)"), ("backend/veyrs/features/", "Feature module"),
                 ("backend/veyrs/services/", "Service"), ("backend/veyrs/models/", "Data model"),
                 ("backend/veyrs/security/", "Security"), ("backend/veyrs/engines/", "Scoring engine"),
                 ("backend/veyrs/intel/", "Threat-intel feed"), ("backend/veyrs/schema_steps/", "Schema step"),
                 ("backend/veyrs/i18n", "Localisation"), ("scripts/", "Script"), ("tools/", "Tool"),
                 ("site/", "Documentation builder"), ("integrations/", "Integration / agent")]
        for pre, kind in rules:
            if path.startswith(pre):
                if kind == "Feature module" and path.endswith(("/api.py", "/routes.py")):
                    return "Feature module (routes)"
                if kind == "Feature module" and "/models" in path:
                    return "Data model"
                return kind
        return "Application core"

    def _imports(self, fi, tree):
        pkg = fi["module"] if fi["path"].endswith("__init__.py") else fi["module"].rpartition(".")[0]
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    tgt = a.name
                    fi["imports"][a.asname or a.name.split(".")[0]] = (a.name if a.asname else a.name.split(".")[0])
                    self._note_target(fi, tgt)
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    base = pkg.split(".")
                    base = base[:len(base) - (node.level - 1)] if node.level > 1 else base
                    mod = ".".join(base + ([node.module] if node.module else []))
                else:
                    mod = node.module or ""
                for a in node.names:
                    if a.name == "*":
                        self._note_target(fi, mod)
                        continue
                    full = f"{mod}.{a.name}"
                    fi["imports"][a.asname or a.name] = full
                    self._note_target(fi, full if full in self.mods else mod)

    def _note_target(self, fi, name: str):
        n = name
        while n:
            if n in self.mods:
                if n != fi["module"]:
                    fi["import_targets"].add(n)
                return
            n = n.rpartition(".")[0]
        fi["external"].add(name.split(".")[0])

    def _defs(self, fi, body, prefix, cls, parent_fn):
        for node in body:
            if isinstance(node, ast.ClassDef):
                qual = f"{prefix}{node.name}"
                cid = f"{fi['module']}:{qual}"
                ci = {"id": cid, "name": node.name, "qual": qual, "path": fi["path"], "module": fi["module"],
                      "line": node.lineno, "end": node.end_lineno, "bases": [ast.unparse(b) for b in node.bases],
                      "doc": first_para(ast.get_docstring(node)), "methods": [], "decorators":
                      [ast.unparse(d) for d in node.decorator_list], "table": None, "_node": node}
                for st in node.body:
                    if isinstance(st, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "__tablename__" for t in st.targets):
                        ci["table"] = _const_str(st.value)
                self.classes[cid] = ci
                fi["classes"].append(cid)
                self._defs(fi, node.body, prefix=qual + ".", cls=ci, parent_fn=parent_fn)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._func(fi, node, prefix, cls, parent_fn)

    def _func(self, fi, node, prefix, cls, parent_fn):
        qual = f"{prefix}{node.name}"
        fid = f"{fi['module']}:{qual}"
        decos = [ast.unparse(d) for d in node.decorator_list]
        a = node.args
        params = []
        pos = a.posonlyargs + a.args
        defaults = [None] * (len(pos) - len(a.defaults)) + list(a.defaults)
        for arg, df in zip(pos, defaults):
            params.append({"name": arg.arg, "ann": ast.unparse(arg.annotation) if arg.annotation else "",
                           "default": ast.unparse(df) if df is not None else None, "kind": "positional"})
        if a.vararg:
            params.append({"name": "*" + a.vararg.arg, "ann": ast.unparse(a.vararg.annotation) if a.vararg.annotation else "",
                           "default": None, "kind": "var-positional"})
        for arg, df in zip(a.kwonlyargs, a.kw_defaults):
            params.append({"name": arg.arg, "ann": ast.unparse(arg.annotation) if arg.annotation else "",
                           "default": ast.unparse(df) if df is not None else None, "kind": "keyword-only"})
        if a.kwarg:
            params.append({"name": "**" + a.kwarg.arg, "ann": ast.unparse(a.kwarg.annotation) if a.kwarg.annotation else "",
                           "default": None, "kind": "var-keyword"})
        if cls is not None and params and params[0]["name"] in ("self", "cls") and "staticmethod" not in decos:
            params = params[1:]
        name = node.name
        if name.startswith("__") and name.endswith("__"):
            vis = "dunder (special)"
        elif name.startswith("_"):
            vis = "private"
        else:
            vis = "public"
        if parent_fn is not None:
            ftype = "nested function"
        elif cls is not None:
            ftype = ("static method" if "staticmethod" in decos else "class method" if "classmethod" in decos
                     else "property" if any(d.endswith("property") or d.endswith(".setter") for d in decos) else "method")
        else:
            ftype = "function"
        if fi["is_test"] and name.startswith("test"):
            ftype = "test"
        elif fi["is_test"] and any("fixture" in d for d in decos):
            ftype = "pytest fixture"
        rets = [n for n in own_nodes(node) if isinstance(n, ast.Return)]
        f = {"id": fid, "name": name, "qual": qual, "path": fi["path"], "module": fi["module"],
             "cls": cls["id"] if cls else None, "line": node.lineno, "end": node.end_lineno,
             "async": isinstance(node, ast.AsyncFunctionDef), "decorators": decos, "params": params,
             "returns": ast.unparse(node.returns) if node.returns else "", "doc": ast.get_docstring(node) or "",
             "vis": vis, "type": ftype, "cx": complexity(node), "loc": (node.end_lineno or node.lineno) - node.lineno + 1,
             "n_return": len(rets), "returns_value": any(r.value is not None for r in rets),
             "parent_fn": parent_fn, "_node": node, "hash": norm_body_hash(node),
             # first body line: the def/decorator lines run at import, not when the function runs
             "body_line": node.body[0].lineno,
             # key of an explanation (devref-data/explanations.json.gz): sha1 of the exact source segment
             "src_sha1": hashlib.sha1((ast.get_source_segment(fi["_text"], node) or "").encode()).hexdigest(),
             "sig_hash": hashlib.sha1((ast.unparse(node.args) + "|" + "|".join(decos)).encode()).hexdigest()[:10],
             "body_hash": hashlib.sha1(ast.dump(node, include_attributes=False).encode()).hexdigest()[:10]}
        self.funcs[fid] = f
        fi["funcs"].append(fid)
        if cls is not None and parent_fn is None:
            cls["methods"].append(fid)
        # nested defs
        self._defs(fi, node.body, prefix=qual + ".<locals>.", cls=None, parent_fn=fid)

    def _collect_models(self):
        for cid, c in self.classes.items():
            if c["table"]:
                self.models.setdefault(c["name"], {"table": c["table"], "cid": cid})

    # --------------------------------------------------------------- resolve
    def _lookup(self, fi, name: str, f: dict) -> str | None:
        """Resolve a dotted call name to a function/class id, or None."""
        parts = name.split(".")
        mod = fi["module"]
        # nested function defined in this function
        if len(parts) == 1:
            nid = f"{mod}:{f['qual']}.<locals>.{name}"
            if nid in self.funcs:
                return nid
            if f.get("parent_fn"):
                pq = self.funcs[f["parent_fn"]]["qual"]
                nid = f"{mod}:{pq}.<locals>.{name}"
                if nid in self.funcs:
                    return nid
            for cand in (f"{mod}:{name}",):
                if cand in self.funcs:
                    return cand
                if cand in self.classes:
                    return self._ctor(cand)
            tgt = fi["imports"].get(name)
            if tgt:
                return self._resolve_full(tgt)
            return None
        head, rest = parts[0], parts[1:]
        if head in ("self", "cls") and f.get("cls") and len(rest) == 1:
            c = self.classes[f["cls"]]
            hit = self._method(c, rest[0])
            return hit
        if f"{mod}:{head}" in self.classes and len(rest) == 1:
            return self._method(self.classes[f"{mod}:{head}"], rest[0])
        tgt = fi["imports"].get(head)
        if tgt:
            return self._resolve_full(".".join([tgt] + rest))
        return None

    def _ctor(self, cid):
        init = cid + ".__init__"
        return init if init in self.funcs else cid

    def _method(self, c: dict, meth: str, depth: int = 0) -> str | None:
        mid = f"{c['id']}.{meth}"
        if mid in self.funcs:
            return mid
        if depth > 3:
            return None
        for b in c["bases"]:
            bc = self._class_by_name(c, b)
            if bc:
                hit = self._method(bc, meth, depth + 1)
                if hit:
                    return hit
        return None

    def _class_by_name(self, c, base: str):
        fi = self.files[c["path"]]
        cand = f"{c['module']}:{base}"
        if cand in self.classes:
            return self.classes[cand]
        tgt = fi["imports"].get(base.split(".")[0])
        if tgt:
            full = ".".join([tgt] + base.split(".")[1:])
            mod, _, nm = full.rpartition(".")
            return self.classes.get(f"{mod}:{nm}")
        return None

    def _resolve_full(self, full: str) -> str | None:
        # longest module prefix, the rest is a qualname inside it
        parts = full.split(".")
        for i in range(len(parts), 0, -1):
            mod = ".".join(parts[:i])
            if mod in self.mods:
                rest = parts[i:]
                if not rest:
                    return None
                qual = ".".join(rest)
                if f"{mod}:{qual}" in self.funcs:
                    return f"{mod}:{qual}"
                if f"{mod}:{qual}" in self.classes:
                    return self._ctor(f"{mod}:{qual}")
                # re-export through a package __init__
                fi = self.files.get(self.mods[mod])
                if fi and rest[0] in fi["imports"] and fi["imports"][rest[0]] != full:
                    return self._resolve_full(".".join([fi["imports"][rest[0]]] + rest[1:]))
                return None
        return None

    def _resolve_file(self, path, fi):
        model_names = set(self.models)
        for fid in fi["funcs"]:
            f = self.funcs[fid]
            node = f["_node"]
            calls, ext, raises, logs, db, http, fsops, subp, aborts = set(), set(), set(), set(), set(), set(), set(), set(), set()
            tables_r, tables_w, req_in, renders, strings = set(), set(), set(), set(), set()
            broad_except = []
            locks = False
            names_used = set()
            writes = False
            body = list(own_nodes(node))
            refs = self._refs(fi, f, body) | self._refs(fi, f, [x for d in node.decorator_list for x in ast.walk(d)], calls=True)
            refs.discard(fid)
            getattrs, dynamic = set(), []
            for n in body:
                if isinstance(n, ast.Call):
                    fn = dotted(n.func)
                    if fn == "getattr" and len(n.args) >= 2:
                        lit, base = _const_str(n.args[1]), dotted(n.args[0])
                        t = self._lookup(fi, f"{base}.{lit}", f) if lit and base else None
                        if t in self.funcs and t != fid:
                            getattrs.add(t)
                        elif not lit:
                            dynamic.append((n.lineno, ast.unparse(n)[:120]))
                    elif fn in ("importlib.import_module", "import_module", "__import__") and n.args \
                            and _const_str(n.args[0]) is None:
                        dynamic.append((n.lineno, ast.unparse(n)[:120]))
            for n in body:
                if isinstance(n, ast.Name):
                    names_used.add(n.id)
                elif isinstance(n, ast.Constant) and isinstance(n.value, str) and 1 < len(n.value) < 200:
                    # "/x/%s/y" % v and "/x/{}/y".format(v): a placeholder stands for one path segment
                    strings.add(re.sub(r"%[sdr]|\{[^{}]*\}", "1", n.value) if n.value.startswith("/") else n.value)
                elif isinstance(n, ast.JoinedStr) and n.values:
                    # f"/assets/{a.id}/tags" -> "/assets/1/tags" (a sample URL to match the routes); a leading
                    # module constant (API = "/api/v1") is substituted: f"{API}/assets" -> "/api/v1/assets"
                    vals = list(n.values)
                    head = vals[0]
                    if isinstance(head, ast.FormattedValue) and isinstance(head.value, ast.Name) \
                            and str(fi.get("consts", {}).get(head.value.id, "")).startswith("/"):
                        vals[0] = ast.Constant(fi["consts"][head.value.id])
                    if isinstance(vals[0], ast.Constant) and str(vals[0].value).startswith("/"):
                        strings.add("".join(str(v.value) if isinstance(v, ast.Constant) else "1" for v in vals)[:200])
                elif isinstance(n, ast.Raise) and n.exc is not None:
                    e = n.exc.func if isinstance(n.exc, ast.Call) else n.exc
                    raises.add(dotted(e) or ast.unparse(e)[:60])
                    if isinstance(n.exc, ast.Call) and (dotted(n.exc.func) or "").endswith("HTTPException"):
                        sc = next((k.value for k in n.exc.keywords if k.arg == "status_code"), n.exc.args[0] if n.exc.args else None)
                        if sc is not None:
                            aborts.add(ast.unparse(sc).replace("status.HTTP_", "").replace("HTTPStatus.", ""))
                elif isinstance(n, ast.ExceptHandler):
                    tname = ast.unparse(n.type) if n.type else "BaseException (bare except)"
                    if (n.type is None or tname in ("Exception", "BaseException")) and len(n.body) == 1 and \
                            isinstance(n.body[0], (ast.Pass, ast.Continue)):
                        broad_except.append((n.lineno, tname))
                elif isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "request":
                    if n.attr in ("query_params", "path_params", "headers", "cookies", "json", "body", "form", "client", "url", "stream"):
                        req_in.add(n.attr)
                elif isinstance(n, ast.Call):
                    name = dotted(n.func)
                    if not name:
                        continue
                    last = name.rsplit(".", 1)[-1]
                    tgt = self._lookup(fi, name, f)
                    if tgt and tgt != fid:
                        calls.add(tgt)
                    elif not tgt:
                        ext.add(name)
                    if last == "HTTPException" and (n.args or n.keywords):
                        sc = next((k.value for k in n.keywords if k.arg == "status_code"), n.args[0] if n.args else None)
                        if sc is not None:
                            aborts.add(ast.unparse(sc).replace("status.HTTP_", "").replace("HTTPStatus.", ""))
                    if last in LOG_LEVELS and re.search(r"log|logger|logging", name, re.I):
                        logs.add(last)
                    if ".session." in f".{name}" or name.startswith(("session.", "db.session", "db.")):
                        if last in DB_SESSION_OPS:
                            db.add(DB_SESSION_OPS[last])
                            if last in ("add", "add_all", "delete", "merge", "bulk_save_objects",
                                        "bulk_insert_mappings", "bulk_update_mappings"):
                                writes = True
                    if last in SQL_BUILDERS and (name in SQL_BUILDERS or name.startswith(("sa.", "sqlalchemy.", "db."))):
                        db.add(SQL_BUILDERS[last])
                        if last in ("insert", "update", "delete"):
                            writes = True
                    if last == "with_for_update":
                        locks = True
                        db.add("row lock (FOR UPDATE)")
                    if ".query." in f".{name}." or name.endswith(".query"):
                        db.add("SELECT")
                    if name.startswith(("httpx.", "requests.", "urllib.request.", "urlopen")) or \
                            (last in HTTP_VERBS and re.search(r"(client|http|session|api|_c)\b", name.rsplit(".", 1)[0], re.I)
                             and not name.startswith(("db.", "request.", "session.", "os.", "dict"))):
                        http.add(name)
                    if name.startswith("subprocess.") or name in ("os.system", "os.popen", "os.execv", "os.execvp"):
                        subp.add(name)
                    if name in ("open", "io.open") or last in ("write_text", "write_bytes", "unlink", "rmtree", "rename",
                                                                "replace", "mkdir", "chmod", "chown", "makedirs",
                                                                "remove", "copy2", "copyfile", "move", "read_text", "read_bytes"):
                        if name != "str.replace" and not (last == "replace" and not re.search(r"os\.|path|Path|tmp|dst|src", name)):
                            fsops.add(name)
                    if last == "render_template" and n.args and _const_str(n.args[0]):
                        renders.add(_const_str(n.args[0]))
                    if name.split(".")[0] in model_names:
                        names_used.add(name.split(".")[0])
            for mn in names_used & model_names:
                (tables_w if writes else tables_r).add(self.models[mn]["table"])
            if db and not (tables_r or tables_w):
                pass
            f.update(calls=sorted(calls), ext=sorted(ext), raises=sorted(raises), logs=sorted(logs), db=sorted(db),
                     http=sorted(http), fs=sorted(fsops), subprocess=sorted(subp), aborts=sorted(aborts),
                     tables_read=sorted(tables_r), tables_write=sorted(tables_w), request_inputs=sorted(req_in),
                     renders=sorted(renders), broad_except=broad_except, locks=locks,
                     strings=strings, models_used=sorted(names_used & model_names),
                     refs=sorted(refs - calls), getattr_calls=sorted(getattrs - calls), dynamic=sorted(dynamic))
            # FastAPI: Depends(require("asset:write", ...)) in a parameter default or annotation, or in the
            # route decorator's dependencies=[...]. The live route table (data/routes.json) carries the
            # resolved list per endpoint, router-level dependencies included; this is the per-function view.
            deps_src = [d for d in f["decorators"]] + [p["default"] or "" for p in f["params"]] + [p["ann"] for p in f["params"]]
            f["perms"] = sorted({x for src_ in deps_src for m in re.finditer(r"\brequire\(([^)]*)\)", src_)
                                 for x in re.findall(r"['\"]([a-z_]+:[a-z_*]+)['\"]", m.group(1))})
            f["auth_decos"] = sorted({m.group(0) for src_ in deps_src for m in re.finditer(
                r"\b(CurrentPrincipal|TenantSession|AdminPrincipal|SuperuserPrincipal|require_superuser|require_agent|AgentPrincipal|"
                r"get_current_principal|current_principal|verify_agent_token|require_module|module_enabled)\b", src_)})
            f["sensitive_params"] = [p["name"] for p in f["params"] if SENSITIVE.search(p["name"])]
        # module and class bodies: dispatch tables, registrations, class attributes
        tree = fi.get("_tree")
        if tree is not None:
            top = {"qual": "<module>", "parent_fn": None, "cls": None}
            for t, ln in self._refs(fi, top, list(module_nodes(tree)), lines=True):
                self.funcs[t].setdefault("module_refs", []).append((path, ln))

    def _refs(self, fi, f, nodes, calls=False, lines=False):
        """Project functions named as a VALUE among nodes (not called, not the base of a longer name).
        calls=True also counts called names (decorator factories)."""
        skip = {id(n.value) for n in nodes if isinstance(n, ast.Attribute)}
        if not calls:
            skip |= {id(n.func) for n in nodes if isinstance(n, ast.Call)}
        out = set()
        for n in nodes:
            if isinstance(n, (ast.Name, ast.Attribute)) and isinstance(n.ctx, ast.Load) and id(n) not in skip:
                name = dotted(n)
                t = self._lookup(fi, name, f) if name else None
                # the name must be the function's own (a class name resolves to its __init__: not a reference to it)
                if t in self.funcs and self.funcs[t]["name"] == name.rsplit(".", 1)[-1]:
                    out.add((t, n.lineno) if lines else t)
        return out

    def _reverse(self):
        for f in self.funcs.values():
            f["callers"], f["ref_by"], f["getattr_by"] = [], [], []
            f.setdefault("module_refs", [])
            f.setdefault("refs", []), f.setdefault("getattr_calls", []), f.setdefault("dynamic", [])
        for fid, f in self.funcs.items():
            for key, back in (("calls", "callers"), ("refs", "ref_by"), ("getattr_calls", "getattr_by")):
                for c in f.get(key, []):
                    if c in self.funcs:
                        self.funcs[c][back].append(fid)
        for path, fi in self.files.items():
            fi["imported_by"] = set()
        for path, fi in self.files.items():
            for t in fi["import_targets"]:
                tp = self.mods.get(t)
                if tp:
                    self.files[tp]["imported_by"].add(fi["module"])

    # ----------------------------------------------------------------- tests
    def _tests(self):
        for path, fi in self.files.items():
            if not fi["is_test"]:
                continue
            for fid in fi["funcs"]:
                f = self.funcs[fid]
                if f["type"] != "test":
                    continue
                cls = self.classes.get(f["cls"]) if f["cls"] else None
                if f["parent_fn"]:
                    continue
                if cls and not cls["name"].startswith("Test"):
                    continue
                nodeid = f"{path}::{cls['name']}::{f['name']}" if cls else f"{path}::{f['name']}"
                node = f["_node"]
                params = 1
                marks = []
                for d in node.decorator_list:
                    s = ast.unparse(d)
                    if "parametrize" in s and isinstance(d, ast.Call) and len(d.args) >= 2:
                        v = d.args[1]
                        if isinstance(v, (ast.List, ast.Tuple)):
                            params *= max(1, len(v.elts))
                    m = re.match(r"pytest\.mark\.(\w+)", s)
                    if m:
                        marks.append(m.group(1))
                asserts = [n for n in ast.walk(node) if isinstance(n, ast.Assert)]
                raises_ctx = [n for n in ast.walk(node) if isinstance(n, ast.Call) and dotted(n.func) in ("pytest.raises", "raises")]
                mocks = sorted({_const_str(n.args[0]) or ast.unparse(n.args[0])[:80]
                                for n in ast.walk(node) if isinstance(n, ast.Call) and n.args and
                                (dotted(n.func) or "").endswith(("setattr", "mock.patch", "patch", "patch.object"))
                                and "monkeypatch" in (dotted(n.func) or "") + "mock.patch"})
                fixtures = [p["name"] for p in f["params"]]
                text = f"{path} {f['name']} {' '.join(fixtures)}".lower()
                types = [lab for lab, rx in TEST_TYPES if re.search(rx, text)]
                if "client" in fixtures or any(s.startswith("/") for s in f["strings"]):
                    if "API" not in types:
                        types.append("API")
                if not types:
                    types = ["Unit"]
                targets = [c for c in f["calls"] if c in self.funcs and not self.funcs[c]["path"].startswith("tests/")]
                self.tests[nodeid] = {
                    "id": nodeid, "fid": fid, "path": path, "name": f["name"], "cls": cls["name"] if cls else None,
                    "line": f["line"], "doc": f["doc"], "fixtures": fixtures, "params": params, "marks": marks,
                    "n_assert": len(asserts), "n_raises": len(raises_ctx),
                    "assert_src": [ast.unparse(x.test)[:160] for x in asserts[:6]],
                    "targets": targets, "mocks": mocks[:12], "types": types,
                    "urls": sorted(s for s in f["strings"] if s.startswith("/") and len(s) < 160 and " " not in s)[:30],
                    "models": f["models_used"],
                }

    # -------------------------------------------------------- other sources
    def _other_sources(self):
        seen = set(self.files)
        self.other: dict[str, dict] = {}
        for pat, kind, lang in OTHER_SOURCE_GLOBS:
            for p in sorted(self.root.glob(pat)):
                rel = _rel(p, self.root)
                if rel in seen or EXCLUDE_PARTS & set(pathlib.PurePosixPath(rel).parts) or not p.is_file():
                    continue
                seen.add(rel)
                text = p.read_text(encoding="utf-8", errors="replace")
                info = {"path": rel, "kind": kind, "lang": lang, "loc": text.count("\n") + 1, "sha": hashlib.sha1(text.encode()).hexdigest()[:12]}
                if lang == "JavaScript":
                    info["functions"] = [(text.count("\n", 0, m.start()) + 1, m.group(1) or m.group(2))
                                         for m in re.finditer(r"function\s+([A-Za-z_$][\w$]*)\s*\(|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function|\([^)]*\)\s*=>)", text)]
                    info["fetches"] = sorted({m.group(1) for m in re.finditer(r"""fetch\(\s*[`'"]([^`'"]+)""", text)})
                    # the console's helpers: api('/x') (GET) and call('POST', '/x', ...), both relative to /api/v1
                    info["api_calls"] = sorted({(m.group(1) or "GET", m.group(2)) for m in re.finditer(
                        r"""\b(?:api|call|apiGet|apiPost)\(\s*(?:'([A-Z]+)'\s*,\s*)?[`'"](/[^`'"]*)""", text)})
                if kind.startswith("systemd"):
                    info["unit"] = {k: v.strip() for k, v in re.findall(r"^(ExecStart|User|OnCalendar|OnBootSec|OnUnitActiveSec|PathChanged|PathExists|PathModified|Description|After|Requires|Restart|Type|WantedBy|Unit|Persistent|RandomizedDelaySec|OnActiveSec|TimeoutStartSec|Environment|EnvironmentFile|WorkingDirectory|NoNewPrivileges|ProtectSystem|PrivateTmp)=(.*)$", text, re.M)}
                for ln, c in ((i + 1, l) for i, l in enumerate(text.splitlines())):
                    m = re.search(r"\b(TODO|FIXME|XXX|HACK)\b[:\s]*(.*)", c)
                    if m and lang in ("JavaScript", "Shell", "HTML", "CSS"):
                        info.setdefault("todos", []).append((ln, m.group(1), m.group(2).strip()[:200]))
                self.other[rel] = info
