"""Developer documentation generator (site/devref): the parts that would silently
lie if they broke. Pure static analysis over a tiny synthetic tree, no database."""
import pathlib
import sys
import textwrap

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "site" / "devref"))

import analyze as an  # noqa: E402
from render import rule_regex  # noqa: E402


def _tree(tmp_path):
    pkg = tmp_path / "backend" / "veyrs"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("")
    (pkg / "svc.py").write_text(textwrap.dedent('''
        def helper(x):
            return x + 1

        def work(x):
            return helper(x)
    '''))
    (pkg / "api.py").write_text(textwrap.dedent('''
        from fastapi import Depends, HTTPException
        from veyrs.svc import work
        from veyrs.security.deps import require

        def get_thing(thing_id: str, principal=Depends(require("asset:read", "asset:write"))):
            if not thing_id:
                raise HTTPException(status_code=404, detail="no")
            return work(1)
    '''))
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_api.py").write_text(textwrap.dedent('''
        API = "/api/v1"

        def test_get(client):
            assert client.get(f"{API}/things/abc").status_code == 200
    '''))
    return tmp_path


def test_calls_permissions_errors_and_test_urls_are_extracted(tmp_path):
    a = an.Analyzer(_tree(tmp_path)).run()
    # backend/ is the package root: modules are veyrs.*, and imports resolve across files
    get = a.funcs["veyrs.api:get_thing"]
    assert "veyrs.svc:work" in get["calls"]
    assert "veyrs.api:get_thing" in a.funcs["veyrs.svc:work"]["callers"]
    assert get["perms"] == ["asset:read", "asset:write"]
    assert "404" in get["aborts"]
    # a module constant at the head of an f-string becomes part of the sample URL
    t = a.tests["tests/test_api.py::test_get"]
    assert "/api/v1/things/abc" in t["urls"]


def test_fastapi_path_templates_match_concrete_urls():
    rx = rule_regex("/api/v1/assets/{asset_id}/tags")
    assert rx.match("/api/v1/assets/1/tags")
    assert not rx.match("/api/v1/assets/1/2/tags")
    assert rule_regex("/files/{rest:path}").match("/files/a/b/c")


def test_complexity_counts_only_the_functions_own_branches():
    """AUD-21: a nested function's branches are its own, not its parent's."""
    import ast

    mod = ast.parse(textwrap.dedent('''
        def outer(x):
            if x:
                pass

            def inner(y):
                if y and x:
                    return 1
                for i in y:
                    pass
                return 0

            class Local:
                def method(self):
                    while True:
                        break
            return inner(x)
    '''))
    outer = mod.body[0]
    inner = next(n for n in outer.body if isinstance(n, ast.FunctionDef))
    assert an.complexity(outer) == 2          # 1 + its own `if`
    assert an.complexity(inner) == 4          # 1 + if + `and` + for
    # own_nodes itself: the nested def's `return 1` / `return 0` are not outer's.
    assert sum(isinstance(n, ast.Return) for n in an.own_nodes(outer)) == 1
