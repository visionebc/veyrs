#!/usr/bin/env python3
"""Pictures of the user manual (docs/manual/img/*.webp), from a VEYRS with example data, never from a real one:

    manual-shots.py <base url> <password file> [--ids ids.json] [name...]

The pictures are listed in docs/manual/shots/*.json: {"name": {"path": "#/findings", "marks": [...], options}}.
A mark is "css" or "css|text": the first visible element that matches and contains the text; alternatives are
separated by " || ". Their order gives the red numbers of the picture, the same numbers the page explains.
Options: h = height of the picture; w = width of the window (1360); js = run before the picture (may be async);
wait = extra seconds; full = the whole window with the menu; rows = rows kept
in each table (12); user = e-mail of who is signed in; anon = signed out. {name} in a path comes from ids.json.
A picture that shows an address or a name that is not an example is refused (NOT AN EXAMPLE)."""
import argparse, base64, json, os, pathlib, re, subprocess, sys, tempfile, time, urllib.request
import websocket

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "docs/manual/img"
# Only the documentation networks of RFC 5737 may be seen: no private address, no host of a real installation.
BAD = re.compile(r"\b(?:10|127|192\.168|172\.(?:1[6-9]|2\d|3[01]))(?:\.\d{1,3}){2,3}\b|visionebc|manual-demo", re.I)
MARK = r"""(marks, full) => { const miss = [], used = [], vis = e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0 && getComputedStyle(e).visibility !== 'hidden' };
 const st = document.createElement('style'); st.textContent = '.mm{position:fixed;z-index:2147483647;width:25px;height:25px;border-radius:50%;background:#c8102e;color:#fff;font:700 14px/25px system-ui;text-align:center;box-shadow:0 0 0 2.5px #fff,0 1px 5px #0007}'; document.head.append(st);
 const modal = [...document.querySelectorAll('.modal, dialog[open]')].filter(vis).pop();
 marks.forEach((m, i) => { let el = null; for (const alt of m.split(' || ')) { const k = alt.indexOf('|'), css = k < 0 ? alt : alt.slice(0, k), txt = k < 0 ? '' : alt.slice(k + 1);
   el = [...(modal || document).querySelectorAll(css)].find(e => vis(e) && (!txt || e.textContent.includes(txt)) && (full || modal || e.closest('#view'))); if (el) break }
  if (!el) { miss.push((i + 1) + ': ' + m); return }
  if (/^(INPUT|SELECT|TEXTAREA)$/.test(el.tagName) && !/checkbox|radio/.test(el.type) && el.closest('label') && el.closest('label').firstChild !== el) el = el.closest('label');
  const r = el.getBoundingClientRect(); let x = r.left - 29, y = r.top + Math.min(r.height / 2, 16) - 13;
  if (/^(A|BUTTON|TH|SUMMARY)$/.test(el.tagName) || x < 3) { x = Math.max(3, r.left - 13); y = r.top - 17 }
  if (el.closest('td') || full && el.closest('nav, aside')) { x = Math.max(3, r.left - 24); y = r.top + r.height / 2 - 13 }
  y = Math.max(3, y); while (used.some(u => Math.abs(u[0] - x) < 27 && Math.abs(u[1] - y) < 27)) x += 29; used.push([x, y]);
  const b = document.createElement('b'); b.className = 'mm'; b.textContent = i + 1; b.style.left = x + 'px'; b.style.top = y + 'px'; ((el.closest('dialog[open]')) || document.body).append(b) }); return miss }"""


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("base"); ap.add_argument("password_file"); ap.add_argument("--ids"); ap.add_argument("names", nargs="*")
    a = ap.parse_intermixed_args(); base, pw = a.base.rstrip("/"), open(a.password_file).read().strip()
    ids = json.load(open(a.ids)) if a.ids else {}
    shots = {}
    for f in sorted((ROOT / "docs/manual/shots").glob("*.json")): shots.update(json.loads(f.read_text()))
    unknown = [n for n in a.names if n not in shots]
    if unknown: sys.exit(f"not in docs/manual/shots: {unknown}")
    OUT.mkdir(parents=True, exist_ok=True)
    prof = tempfile.mkdtemp()
    proc = subprocess.Popen(["chromium", "--headless=new", "--no-sandbox", "--disable-gpu", "--hide-scrollbars", "--lang=en-GB", "--remote-debugging-port=0",
                             "--remote-allow-origins=*", f"--user-data-dir={prof}", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wrong = 0
    try:
        for _ in range(80):
            try: port = open(prof + "/DevToolsActivePort").readline().strip(); break
            except OSError: time.sleep(.15)
        tab = [t for t in json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/json")) if t["type"] == "page"][0]
        ws = websocket.create_connection(tab["webSocketDebuggerUrl"], timeout=60); n = 0

        def cdp(method, **params):
            nonlocal n; n += 1; ws.send(json.dumps({"id": n, "method": method, "params": params}))
            while (m := json.loads(ws.recv())).get("id") != n: pass
            return m.get("result", {})

        def js(e):
            r = cdp("Runtime.evaluate", expression=e, returnByValue=True, awaitPromise=True, userGesture=True)
            if "exceptionDetails" in r: raise RuntimeError(r["exceptionDetails"].get("exception", {}).get("description", "")[:300])
            return r["result"].get("value")

        def settle(extra=0):   # the page is quiet: no skeleton, and its text did not change for 0.5 s
            last, same = None, 0
            for _ in range(60):
                time.sleep(.15); now = js("(document.querySelector('.skeleton, .loading, [aria-busy=true]') ? 'busy' : '') + (document.querySelector('#view')?.innerText.length ?? -1)")
                same = same + 1 if now == last and "busy" not in now else 0; last = now
                if same >= 3: break
            time.sleep(extra)
        size = lambda w, h: cdp("Emulation.setDeviceMetricsOverride", width=w, height=h, deviceScaleFactor=1.3, mobile=False)
        cdp("Page.enable"); size(1360, 900); who = 0

        def login(user):
            nonlocal who
            if who == user: return
            cdp("Page.navigate", url=base + "/"); time.sleep(.8)
            js("localStorage.clear(); sessionStorage.clear(); 0")
            if user:
                req = urllib.request.Request(base + "/api/v1/auth/login", data=json.dumps({"email": user, "password": pw}).encode(), headers={"Content-Type": "application/json"})
                tok = json.load(urllib.request.urlopen(req))
                js("localStorage.setItem('veyrs.at', %s); localStorage.setItem('veyrs.rt', %s); localStorage.setItem('veyrs.perms', %s); 0" % tuple(
                    json.dumps(v) for v in (tok["access_token"], tok["refresh_token"], json.dumps(tok.get("permissions") or []))))
            who = user
        todo = a.names or list(shots)
        for name in sorted(todo, key=lambda k: (bool(shots[k].get("anon")), shots[k].get("user", ""))):
            o = shots[name]; full, w = o.get("full") or o.get("anon"), o.get("w", 1360)
            try:
                login(None if o.get("anon") else o.get("user", "alex.morgan@example.com"))
                size(w, 1000); cdp("Page.navigate", url="about:blank"); path = re.sub(r"\{(\w+)\}", lambda m: str(ids[m[1]]), o.get("path", "#/dashboard"))
                cdp("Page.navigate", url=base + "/" + path.lstrip("/")); time.sleep(.6); settle(o.get("wait", 0))
                js(f"document.querySelectorAll('#view table tbody').forEach(b => [...b.rows].slice({o.get('rows', 12)}).forEach(r => r.remove()))")
                if o.get("js"): js("(async () => {" + o["js"] + "})()"); settle(.3)
                if not full: js("const y = document.createElement('style'); y.textContent = '#sidebar, .topbar, .app-foot, .cfg-nav { display: none !important } .shell, .cfg { display: block !important } * { transition: none !important; animation: none !important }'; document.head.append(y); 0")
                h = o.get("h", 900)
                modal = js("!!document.querySelector('.modal, dialog[open]')")
                size(w, h if full or modal else max(h + 60, 700)); time.sleep(.25)
                miss = js(f"({MARK})({json.dumps(o.get('marks', []))}, {json.dumps(bool(full))})")
                box = js("(() => { const v = document.querySelector('#view'); if (!v) return [0, 0, innerWidth, innerHeight]; const r = v.getBoundingClientRect(); return [r.left, Math.max(0, r.top), r.width, r.bottom] })()")
                dlg = js("(() => { const m = [...document.querySelectorAll('.modal, dialog[open]')].pop(); if (!m) return null; const r = m.getBoundingClientRect(); return [r.left - 24, Math.max(0, r.top - 20), r.width + 48, r.height + 40] })()")
                clip = [0, 0, w, h] if full else dlg if dlg and dlg[2] > 100 else [max(0, box[0] - 14), max(0, box[1] - 4), min(w, box[2] + 28), min(h, box[3] - max(0, box[1]) + 12)]
                seen = js("[...document.querySelectorAll('.modal, #view, .topbar')].map(e => e.innerText).join(' ') + ' ' + [...document.querySelectorAll('input:not([type=password]), textarea')].map(e => e.value + ' ' + e.placeholder).join(' ')")
                hit = sorted(set(BAD.findall(seen)) and {m[0] for m in BAD.finditer(seen)})
                img = cdp("Page.captureScreenshot", format="webp", quality=80, clip=dict(x=clip[0], y=clip[1], width=clip[2], height=clip[3], scale=1))["data"]
                (OUT / f"{name}.webp").write_bytes(base64.b64decode(img)); wrong += bool(miss or hit)
                print(f"{name:32} {len(img) * 3 // 4096:4} KB {int(clip[2])}x{int(clip[3])}", *(["MISSING " + "; ".join(miss)] if miss else []), *([f"NOT AN EXAMPLE {hit}"] if hit else []), flush=True)
            except Exception as e: wrong += 1; print(f"{name:32} FAILED {str(e)[:200]}", flush=True)
    finally: proc.terminate()
    sys.exit(bool(wrong))


main()
