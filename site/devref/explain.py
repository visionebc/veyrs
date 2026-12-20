"""Developer reference — per-function explanations written by a LOCAL model.

For every application function/method (tests excluded) of a VEYRS checkout, asks
a local Ollama model to explain the code and stores the text, keyed
``<relpath>::<qualname>`` (qualname as analyze.py builds it), with ``h`` =
sha1 of the function's source. Items whose source hash is already stored are
skipped, so the job is resumable and only re-explains changed code. The
renderer shows a text only when ``h`` still matches the documented source.

The text is MACHINE-GENERATED from the code alone and labelled as such; it is
not a review. Source never leaves the LAN (a local Ollama, DEVREF_OLLAMA).

Model choice (2026-12-18): qwen3:14b, 2.0 s/function vs 4.4 s for qwen2.5-coder:32b at similar accuracy
in a 15-function spot check; it also fits beside the 32b models other services keep resident.

Usage: site/devref/explain.py --src <checkout> [--limit N] [--out FILE]
Output: site/devref/data/explanations.json.gz
  {"model", "generated_at", "items": {key: {"h", "t"}}}   (gzip mtime=0, sorted keys)
"""
from __future__ import annotations

import argparse
import ast
import datetime
import gzip
import hashlib
import json
import os
import pathlib
import sys
import time
import urllib.request

import analyze as an

HERE = pathlib.Path(__file__).resolve().parent
OUT = HERE / "data" / "explanations.json.gz"
OLLAMA = os.environ.get("DEVREF_OLLAMA", "http://127.0.0.1:11434")
MODEL = os.environ.get("DEVREF_MODEL", "qwen3:14b")
ORDER = ("backend/veyrs/security/", "backend/veyrs/api/", "backend/veyrs/services/", "backend/veyrs/features/", "backend/veyrs/")
FLUSH_EVERY = 25
MAX_SRC = 12000  # chars of function source sent; longer bodies are cut (said in the prompt)

PROMPT = """You document a Python code base (VEYRS, a FastAPI + SQLAlchemy application on PostgreSQL with row-level security). Explain the function below
for a senior engineer who has not seen the code. Use ONLY what the code shows; where behaviour depends on
code that is not shown, say "unclear from this code" instead of guessing.

Write at most 120 words of markdown, English, no heading, no preamble, in this order: purpose; inputs
(parameters and what they must contain); return value; side effects (database reads/writes, HTTP calls, files,
subprocesses, logging, global state); error handling (what is raised or swallowed); notable conditions.
Mention ONLY what applies. Rules: claim logging only if a log call is in the code; claim that errors are
caught or swallowed only if a `try`/`except` is in the code; a call to another function whose body is not
shown is "via `name()` (effects not shown)", never "none"; network, device or peer calls are side effects.
Name real identifiers in backticks. Do not restate the docstring verbatim.

File: {path}
{cls}Imports of the file:
{imports}

Function `{qual}` (lines {line}-{end}){cut}:
```python
{src}
```"""


def key_of(f: dict) -> str:
    return f"{f['path']}::{f['qual']}"


def source_of(text: str, node) -> str:
    return ast.get_source_segment(text, node) or ""


def hash_of(src: str) -> str:
    return hashlib.sha1(src.encode("utf-8")).hexdigest()


def priority(path: str) -> tuple:
    for i, p in enumerate(ORDER):
        if path.startswith(p):
            return (i, path)
    return (len(ORDER), path)


def collect(src: pathlib.Path) -> list[dict]:
    """Application functions with key, hash, source and prompt context, in priority order."""
    a = an.Analyzer(src).run()
    texts, imports, out = {}, {}, []
    for f in a.funcs.values():
        if f["path"].startswith("tests/"):
            continue
        p = f["path"]
        if p not in texts:
            texts[p] = (src / p).read_text(encoding="utf-8", errors="replace")
            tree = a.files[p].get("_tree")
            imports[p] = "\n".join(ast.get_source_segment(texts[p], n) or "" for n in (tree.body if tree else [])
                                   if isinstance(n, (ast.Import, ast.ImportFrom)))
        s = source_of(texts[p], f["_node"])
        cls = a.classes.get(f["cls"]) if f["cls"] else None
        out.append({"key": key_of(f), "h": hash_of(s), "src": s, "path": p, "qual": f["qual"],
                    "line": f["line"], "end": f["end"], "imports": imports[p],
                    "cls": cls["name"] if cls else None})
    out.sort(key=lambda x: (priority(x["path"]), x["line"]))
    return out


def ask(item: dict) -> str:
    src = item["src"]
    cut = ""
    if len(src) > MAX_SRC:
        src, cut = src[:MAX_SRC], " (source cut after 12000 characters)"
    prompt = PROMPT.format(path=item["path"], cls=f"Class: {item['cls']}\n" if item["cls"] else "",
                           imports=item["imports"] or "(none)", qual=item["qual"], line=item["line"],
                           end=item["end"], cut=cut, src=src)
    body = {"model": MODEL, "prompt": prompt, "stream": False, "think": False, "keep_alive": "5m",
            "options": {"temperature": 0.2, "num_predict": 240, "num_ctx": 8192}}
    req = urllib.request.Request(OLLAMA + "/api/generate", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=600) as r:
        return json.load(r)["response"].strip()


def others_loaded() -> list[str]:
    """Models other than ours resident on the shared Ollama (someone else is using the GPUs)."""
    try:
        with urllib.request.urlopen(OLLAMA + "/api/ps", timeout=10) as r:
            return [m["name"] for m in json.load(r).get("models", []) if m["name"] != MODEL]
    except OSError:
        return []


def load(path: pathlib.Path) -> dict:
    if path.exists():
        return json.loads(gzip.decompress(path.read_bytes()))
    return {"model": MODEL, "generated_at": None, "items": {}}


def save(path: pathlib.Path, data: dict):
    data["generated_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    tmp = path.with_suffix(".tmp")
    tmp.write_bytes(gzip.compress(json.dumps(data, sort_keys=True).encode(), mtime=0))
    os.replace(tmp, path)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default=str(HERE.parent.parent))
    ap.add_argument("--out", default=str(OUT))
    ap.add_argument("--limit", type=int, default=0, help="stop after N new explanations (0 = all)")
    args = ap.parse_args()
    out = pathlib.Path(args.out)
    data = load(out)
    data["model"] = MODEL
    items = collect(pathlib.Path(args.src))
    have = {k: v["h"] for k, v in data["items"].items()}
    todo = [i for i in items if have.get(i["key"]) != i["h"] and i["src"]]
    live = {i["key"] for i in items}
    for k in [k for k in data["items"] if k not in live]:
        del data["items"][k]  # function removed or renamed
    print(f"{len(items)} functions, {len(todo)} to explain with {MODEL} @ {OLLAMA}", flush=True)
    done, t0 = 0, time.monotonic()
    for item in todo:
        while others_loaded():
            # shortcut: yields while another model is resident on the Ollama server; a busy GPU
            # all day stalls the job -- then move it to an idle host
            print("other model resident, waiting", flush=True)
            time.sleep(120)
        try:
            text = ask(item)
        except (OSError, ValueError, KeyError) as exc:
            print(f"ERR {item['key']}: {exc}", flush=True)
            time.sleep(30)
            continue
        if not text:
            continue
        data["items"][item["key"]] = {"h": item["h"], "t": text}
        done += 1
        if done % FLUSH_EVERY == 0:
            save(out, data)
            rate = done / max(time.monotonic() - t0, 1)
            print(f"{done}/{len(todo)} ({rate * 3600:.0f}/h, eta {(len(todo) - done) / max(rate, 1e-9) / 3600:.1f} h)",
                  flush=True)
        if args.limit and done >= args.limit:
            break
    save(out, data)
    print(f"done: {done} new, {len(data['items'])} stored", flush=True)


if __name__ == "__main__":
    sys.exit(main())
