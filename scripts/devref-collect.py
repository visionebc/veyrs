#!/usr/bin/env python3
"""Collect the runtime facts of the Developer Documentation into site/devref/data/.

* routes.json      -- the REAL FastAPI route table: veyrs.main.create_app() in this
                      process (what every uvicorn worker does at boot; nothing is
                      written), with the permissions each route's dependency tree
                      really checks (the closures made by security.deps.require).
* schema.json      -- the REAL PostgreSQL schema of the database the node's .env
                      names (information_schema / pg_catalog, read-only transaction),
                      including row-level security flags and policies.
* results.json.gz  -- a full pytest run: JUnit XML of the run turned into per-test
                      outcomes (node id, outcome, duration, first 1500 chars of the
                      failure), with the run's start/end, exit code and commit.
* coverage.json.gz -- the same run's coverage.py JSON (line + branch), trimmed to
                      executed/missing lines and branches per file.

Usage, on an app node, from a checkout of the documented commit:
    set -a; . ./.env; set +a
    PYTHONPATH=backend venv/bin/python scripts/devref-collect.py [--results DIR] [--only routes,schema,results]
DIR holds junit.xml, coverage.json, started, finished, exit and commit written by the run.
"""
from __future__ import annotations

import argparse
import gzip
import inspect
import json
import os
import pathlib
import subprocess
import sys
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA = ROOT / "site" / "devref" / "data"


def _qual(fn) -> str:
    fn = inspect.unwrap(fn)
    if not hasattr(fn, "__qualname__"):     # an instance used as a dependency (HTTPBearer()): its class
        fn = type(fn)
    return f"{getattr(fn, '__module__', '?')}.{fn.__qualname__}"


def _walk(dep, perms: set, deps: list):
    """Depth-first over a FastAPI Dependant: every callable, and the permission
    strings captured by require(*needed) closures."""
    for sub in dep.dependencies:
        call = sub.call
        if call is not None:
            q = _qual(call)
            if q not in deps:
                deps.append(q)
            if getattr(call, "__qualname__", "").startswith("require.<locals>"):
                for cell in call.__closure__ or ():
                    v = cell.cell_contents
                    if isinstance(v, tuple) and all(isinstance(x, str) for x in v):
                        perms.update(v)
        _walk(sub, perms, deps)


def routes() -> dict:
    sys.path.insert(0, str(ROOT / "backend"))
    from fastapi.routing import APIRoute
    from veyrs.main import create_app
    app = create_app()
    out = []
    for r in app.routes:
        item = {"rule": getattr(r, "path", ""), "methods": sorted((getattr(r, "methods", None) or set()) - {"HEAD", "OPTIONS"}),
                "endpoint": getattr(r, "name", ""), "kind": type(r).__name__}
        ep = getattr(r, "endpoint", None)
        if ep is not None:
            g = inspect.unwrap(ep)
            item["module"], item["qualname"] = getattr(g, "__module__", None), getattr(g, "__qualname__", None)
            try:
                item["line"] = inspect.getsourcelines(g)[1]
            except (OSError, TypeError):
                item["line"] = None
        if isinstance(r, APIRoute):
            perms, deps = set(), []
            _walk(r.dependant, perms, deps)
            item.update(endpoint=r.unique_id, name=r.name, perms=sorted(perms), deps=deps,
                        tags=[str(t) for t in (r.tags or [])], summary=r.summary or "",
                        status_code=r.status_code, in_schema=r.include_in_schema,
                        response_model=getattr(r.response_model, "__name__", None) if r.response_model else None)
        out.append(item)
    mw = [getattr(m.cls, "__module__", "") + "." + getattr(m.cls, "__name__", str(m.cls)) for m in app.user_middleware]
    handlers = sorted(getattr(k, "__name__", str(k)) for k in app.exception_handlers)
    return {"routes": out, "middleware": mw, "exception_handlers": handlers,
            "openapi_paths": len(app.openapi().get("paths", {})), "title": app.title, "version": app.version}


SCHEMA_SQL = """
select json_build_object(
 'columns',(select json_agg(json_build_object('t',table_name,'c',column_name,'type',data_type,'udt',udt_name,'len',character_maximum_length,'null',is_nullable,'default',column_default,'pos',ordinal_position) order by table_name,ordinal_position) from information_schema.columns where table_schema='public'),
 'pks',(select json_agg(json_build_object('t',tc.table_name,'c',kcu.column_name)) from information_schema.table_constraints tc join information_schema.key_column_usage kcu on tc.constraint_name=kcu.constraint_name and tc.table_schema=kcu.table_schema where tc.constraint_type='PRIMARY KEY' and tc.table_schema='public'),
 'fks',(select json_agg(json_build_object('t',cl.relname,'name',co.conname,'def',pg_get_constraintdef(co.oid))) from pg_constraint co join pg_class cl on cl.oid=co.conrelid join pg_namespace n on n.oid=cl.relnamespace where co.contype='f' and n.nspname='public'),
 'uniq',(select json_agg(json_build_object('t',cl.relname,'name',co.conname,'def',pg_get_constraintdef(co.oid))) from pg_constraint co join pg_class cl on cl.oid=co.conrelid join pg_namespace n on n.oid=cl.relnamespace where co.contype in ('u','c') and n.nspname='public'),
 'indexes',(select json_agg(json_build_object('t',tablename,'name',indexname,'def',indexdef)) from pg_indexes where schemaname='public'),
 'rows',(select json_agg(json_build_object('t',relname,'n',n_live_tup)) from pg_stat_user_tables where schemaname='public'),
 'rls',(select json_agg(json_build_object('t',c.relname,'enabled',c.relrowsecurity,'forced',c.relforcerowsecurity)) from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname='public' and c.relkind in ('r','p')),
 'policies',(select json_agg(json_build_object('t',tablename,'name',policyname,'cmd',cmd,'roles',roles,'using',qual,'check',with_check)) from pg_policies where schemaname='public'),
 'version',version()
)
"""


def schema() -> dict:
    import psycopg
    url = os.environ["VEYRS_DATABASE_URL"].replace("+psycopg", "")
    with psycopg.connect(url) as conn:
        conn.read_only = True
        with conn.cursor() as cur:
            cur.execute(SCHEMA_SQL)
            d = cur.fetchone()[0]
    for k in ("columns", "pks", "fks", "uniq", "indexes", "rows", "rls", "policies"):
        d[k] = d.get(k) or []
    return d


def _nodeid(classname: str, name: str) -> str:
    """JUnit classname 'tests.test_x.TestY' + name -> 'tests/test_x.py::TestY::name'."""
    parts = classname.split(".")
    for i in range(len(parts), 0, -1):
        if (ROOT / ("/".join(parts[:i]) + ".py")).is_file():
            return "::".join(["/".join(parts[:i]) + ".py", *parts[i:], name])
    return f"{classname}::{name}"


def results(d: pathlib.Path) -> dict:
    root = ET.parse(d / "junit.xml").getroot()
    suite = root if root.tag == "testsuite" else root.find("testsuite")
    out = []
    for tc in suite.iter("testcase"):
        outcome, msg = "passed", ""
        for tag in ("failure", "error", "skipped"):
            el = tc.find(tag)
            if el is not None:
                outcome = {"failure": "failed", "error": "error", "skipped": "skipped"}[tag]
                msg = ((el.get("message") or "") + "\n" + (el.text or "")).strip()[:1500]
                break
        out.append({"nodeid": _nodeid(tc.get("classname", ""), tc.get("name", "")), "outcome": outcome,
                    "duration": float(tc.get("time") or 0), "message": msg})
    rd = lambda n: (d / n).read_text().strip() if (d / n).exists() else ""
    summary = {"total": int(suite.get("tests", 0)), "failed": int(suite.get("failures", 0)), "error": int(suite.get("errors", 0)),
               "skipped": int(suite.get("skipped", 0)), "seconds": float(suite.get("time", 0))}
    summary["passed"] = summary["total"] - summary["failed"] - summary["error"] - summary["skipped"]
    return {"run": {"id": rd("finished")[:10] or "run", "commit_sha": rd("commit"), "started_at": rd("started"),
                    "finished_at": rd("finished"), "exit": rd("exit"), "host": "primary app node",
                    "command": "pytest -rA --durations=0 --junitxml --cov=backend/veyrs --cov=scripts --cov=site --cov-branch",
                    "status": "passed" if rd("exit") == "0" else "failed", "summary": summary},
            "results": out}


def coverage(d: pathlib.Path, commit: str, finished: str) -> dict:
    c = json.loads((d / "coverage.json").read_text())
    files = {}
    for path, fc in c["files"].items():
        p = path[len(str(ROOT)) + 1:] if path.startswith(str(ROOT)) else path
        files[p] = {"e": fc["executed_lines"], "m": fc["missing_lines"],
                    "eb": fc.get("executed_branches", []), "mb": fc.get("missing_branches", [])}
    return {"run": finished[:10], "commit": commit, "finished_at": finished, "totals": c["totals"], "files": files}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default="", help="directory of a full pytest run (junit.xml, coverage.json, ...)")
    ap.add_argument("--only", default="routes,schema,results")
    args = ap.parse_args()
    only = set(args.only.split(","))
    DATA.mkdir(parents=True, exist_ok=True)
    commit = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    if "routes" in only:
        r = routes()
        r["commit"] = commit
        (DATA / "routes.json").write_text(json.dumps(r, indent=0, sort_keys=True))
        print(f"routes: {len(r['routes'])}")
    if "schema" in only:
        s = schema()
        (DATA / "schema.json").write_text(json.dumps(s, indent=0, sort_keys=True))
        print(f"schema: {len({c['t'] for c in s['columns']})} tables")
    if "results" in only and args.results:
        d = pathlib.Path(args.results)
        res = results(d)
        with gzip.open(DATA / "results.json.gz", "wt", encoding="utf-8") as fh:
            json.dump(res, fh, separators=(",", ":"))
        print(f"results: {len(res['results'])} cases, {res['run']['summary']}")
        if (d / "coverage.json").exists():
            cov = coverage(d, res["run"]["commit_sha"] or commit, res["run"]["finished_at"])
            with gzip.open(DATA / "coverage.json.gz", "wt", encoding="utf-8") as fh:
                json.dump(cov, fh, separators=(",", ":"))
            print(f"coverage: {cov['totals'].get('percent_covered', 0):.1f} % lines")


if __name__ == "__main__":
    main()
