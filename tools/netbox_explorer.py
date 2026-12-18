#!/usr/bin/env python3
"""NetBox API Explorer: connect to a NetBox REST API, browse it and pick out field values.

Standard library only (tkinter + urllib), Python 3.8+. Nothing is written to disk
except a CSV or a template you save yourself; the token lives only in memory and is
never put in a template.

Template tab: fields picked anywhere in the API are collected into one JSON template
(kind `veyrs.netbox-template/1`) that says what VEYRS should sync: per asset collection
(dcim.devices, virtualization.virtual-machines) a NetBox filter and VEYRS field -> path,
and one NetBox list (any) as the source of teams.

    python3 netbox_explorer.py             open the GUI
    python3 netbox_explorer.py --selftest  check the non-GUI logic (no NetBox needed)

Field paths use the syntax VEYRS reads in an asset source field map:
dots for objects, [N] for list positions, e.g. `site.name`, `custom_fields.vmid`,
`tags[0].name`, `primary_ip4.address`.
"""
import csv
import json
import queue
import re
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

PAGE = 100  # rows per request when exporting; NetBox's MAX_PAGE_SIZE default is 1000


# ---------------------------------------------------------------- logic (testable)

def auth_header(token):
    """v2 tokens (nbt_…) go as Bearer, v1 tokens as Token; a full 'Token x'/'Bearer x' is kept."""
    t = (token or "").strip()
    if not t:
        return {}
    if t.lower().startswith(("token ", "bearer ")):
        return {"Authorization": t}
    return {"Authorization": ("Bearer " if t.startswith("nbt_") else "Token ") + t}


def api_base(url):
    """Accept https://nb, https://nb/, https://nb/api, https://nb/api/ -> https://nb/api"""
    u = url.strip().rstrip("/")
    if not re.match(r"^https?://", u):
        u = "https://" + u
    return u if u.endswith("/api") else u + "/api"


def is_directory(body):
    """/api/ and /api/<app>/ answer {name: url, ...}; real endpoints answer data."""
    return (isinstance(body, dict) and bool(body) and "results" not in body
            and all(isinstance(v, str) and v.startswith(("http://", "https://")) for v in body.values()))


def leaf_paths(value, path=""):
    """Every leaf of a JSON value as (path, value). Empty dicts/lists count as leaves
    so a field that is empty in the sample is still visible."""
    if isinstance(value, dict) and value:
        for k, v in value.items():
            yield from leaf_paths(v, f"{path}.{k}" if path else str(k))
    elif isinstance(value, list) and value:
        for i, v in enumerate(value):
            yield from leaf_paths(v, f"{path}[{i}]")
    else:
        yield path, value


def dig(obj, path):
    """Same rules as VEYRS cmdb.dig: `a.b[0].c`; anything missing -> None."""
    cur = obj
    for part in path.split("."):
        if cur is None:
            return None
        name, _, idx = part.partition("[")
        if name:
            cur = cur.get(name) if isinstance(cur, dict) else None
        for i in re.findall(r"(\d+)", idx):
            cur = cur[int(i)] if isinstance(cur, list) and int(i) < len(cur) else None
    return cur


def field_summary(rows):
    """[(path, types, filled, examples)] over all rows, in NetBox's own key order."""
    seen = {}
    for row in rows:
        for path, val in leaf_paths(row):
            s = seen.setdefault(path, [set(), 0, []])
            s[0].add(type(val).__name__)
            if val not in (None, "", [], {}):
                s[1] += 1
                text = cell(val)
                if text not in s[2] and len(s[2]) < 3:
                    s[2].append(text)
    return [(p, "/".join(sorted(t)), n, ex) for p, (t, n, ex) in seen.items()]


def encode_query(query):
    """'name__regex=^web.+$&q=a b' as typed -> URL-safe; a raw '+' would reach NetBox as a space."""
    parts = []
    for part in query.strip().lstrip("?").split("&"):
        if part:
            k, _, v = part.partition("=")
            parts.append(urllib.parse.quote(k.strip(), safe="") + "=" + urllib.parse.quote(v.strip(), safe=""))
    return "&".join(parts)


TEMPLATE_KIND = "veyrs.netbox-template/1"
#: The only NetBox lists VEYRS turns into assets (cmdb.NETBOX_COLLECTIONS).
ASSET_COLLECTIONS = ("dcim.devices", "virtualization.virtual-machines")
#: VEYRS cmdb.KNOWN_FIELDS minus external_id: re-keying a record duplicates the asset.
ASSET_TARGETS = ("name", "hostname", "fqdn", "serial", "asset_type", "operating_system",
                 "os_version", "environment", "criticality", "exposure", "data_classification",
                 "location", "owner_label", "team_label", "status_label", "ip_addresses",
                 "mac_addresses", "tags")
EXTRA_TARGET_RE = re.compile(r"^extra\.[a-z][a-z0-9_]{0,49}$")  # same rule as VEYRS api/v1/cmdb.py
TEAM_TARGETS = ("name", "slug", "description", "email")
PATH_RE = re.compile(r"^[A-Za-z0-9_-]+(\[\d+\])*(\.[A-Za-z0-9_-]+(\[\d+\])*)*$")
LIST_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*(\.[a-z0-9][a-z0-9_-]*){1,2}$")
#: What VEYRS already makes of a NetBox path with no field map (cmdb.NETBOX_DEFAULT_PATHS).
DEFAULT_TARGETS = {"name": "hostname", "serial": "serial", "role.slug": "asset_type",
                   "platform.name": "operating_system", "site.name": "location",
                   "cluster.name": "location", "tenant.name": "team_label",
                   "status.value": "status_label", "primary_ip4.address": "ip_addresses",
                   "primary_ip6.address": "ip_addresses", "oob_ip.address": "ip_addresses"}


def collection_key(url):
    """https://nb/api/dcim/devices/?x=1 -> dcim.devices (VEYRS' name for a NetBox list)."""
    path = urllib.parse.urlsplit(url).path
    at = path.find("/api/")
    return ".".join(p for p in path[at + 5:].split("/") if p) if at >= 0 else ""


def guess_target(path, section):
    if section == "teams":
        last = path.split(".")[-1]
        return last if last in TEAM_TARGETS else ("name" if path in ("display", "name") else "")
    if path in DEFAULT_TARGETS:
        return DEFAULT_TARGETS[path]
    name = re.sub(r"[^a-z0-9_]+", "_", re.sub(r"\[\d+\]", "", path).lower().replace(".", "_")).strip("_")
    name = name if name[:1].isalpha() else "f_" + name
    return "extra." + name[:50]


def new_template(netbox_url="", version=""):
    return {"kind": TEMPLATE_KIND, "netbox_url": netbox_url, "netbox_version": version,
            "assets": {}, "teams": None}


def template_put(tpl, section, collection, query, mapping):
    """-> a NEW template with {target: path} merged for one collection (a target holds one
    path; the collection's filter becomes `query`). The input is left untouched on error."""
    tpl = json.loads(json.dumps(tpl))
    if section == "assets":
        if collection not in ASSET_COLLECTIONS:
            raise ValueError(f"VEYRS only builds assets from {', '.join(ASSET_COLLECTIONS)}; "
                             f"{collection} can be the teams list instead")
        entry = tpl["assets"].setdefault(collection, {"filter": "", "fields": {}})
    else:
        if tpl["teams"] and tpl["teams"]["collection"] != collection:
            tpl["teams"] = None  # one teams list per template; the caller confirmed the swap
        entry = tpl["teams"] = tpl["teams"] or {"collection": collection, "filter": "", "fields": {}}
    entry["filter"] = query.strip()
    entry["fields"].update({t: p for t, p in mapping.items() if t})
    validate_template(tpl)
    return tpl


def validate_template(tpl):
    """Raise ValueError naming every problem; VEYRS applies the same checks on import."""
    bad = []
    if not isinstance(tpl, dict) or tpl.get("kind") != TEMPLATE_KIND:
        raise ValueError(f"not a VEYRS NetBox template (kind must be {TEMPLATE_KIND})")
    for coll, entry in (tpl.get("assets") or {}).items():
        if coll not in ASSET_COLLECTIONS:
            bad.append(f"assets: {coll} is not one of {', '.join(ASSET_COLLECTIONS)}")
            continue
        if not isinstance(entry.get("filter", ""), str):
            bad.append(f"assets.{coll}.filter must be text")
        for target, path in (entry.get("fields") or {}).items():
            if target not in ASSET_TARGETS and not EXTRA_TARGET_RE.match(target):
                bad.append(f"assets.{coll}: '{target}' is not a VEYRS field (or extra.<lowercase_name>)")
            if not isinstance(path, str) or not PATH_RE.match(path):
                bad.append(f"assets.{coll}.{target}: '{path}' is not a field path")
    teams = tpl.get("teams")
    if teams is not None:
        if not LIST_KEY_RE.match(str(teams.get("collection", ""))):
            bad.append(f"teams.collection '{teams.get('collection')}' is not a NetBox list")
        fields = teams.get("fields") or {}
        if "name" not in fields:
            bad.append("teams: map the team 'name'")
        for target, path in fields.items():
            if target not in TEAM_TARGETS:
                bad.append(f"teams: '{target}' is not one of {', '.join(TEAM_TARGETS)}")
            if not isinstance(path, str) or not PATH_RE.match(path):
                bad.append(f"teams.{target}: '{path}' is not a field path")
    if bad:
        raise ValueError("\n".join(bad))


def cell(value):
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)
    return str(value)


class Client:
    def __init__(self, url, token, verify=True, timeout=60):
        self.base = api_base(url)
        self.headers = {"Accept": "application/json", "User-Agent": "netbox-explorer/1.0",
                        **auth_header(token)}
        self.ctx = ssl.create_default_context() if verify else ssl._create_unverified_context()
        self.timeout = timeout
        self.rewrites = 0  # how many `next`/endpoint URLs pointed at another host or scheme

    def url(self, path_or_url):
        if not path_or_url.startswith(("http://", "https://")):
            return self.base + "/" + path_or_url.lstrip("/")
        # NetBox builds absolute URLs from the request it saw; behind a proxy they can carry
        # an internal host or http://. Keep talking to the address the user typed.
        mine, theirs = urllib.parse.urlsplit(self.base), urllib.parse.urlsplit(path_or_url)
        if (theirs.scheme, theirs.netloc) != (mine.scheme, mine.netloc):
            self.rewrites += 1
            return urllib.parse.urlunsplit((mine.scheme, mine.netloc, theirs.path, theirs.query, ""))
        return path_or_url

    def get(self, path_or_url, query=""):
        """-> (json body, info dict). Raises RuntimeError with NetBox's own error text."""
        url = self.url(path_or_url)
        if query:
            url += ("&" if "?" in url else "?") + encode_query(query)
        req = urllib.request.Request(url, headers=self.headers)
        t0 = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self.ctx) as r:
                raw = r.read()
                info = {"url": url, "status": r.status, "ms": int((time.monotonic() - t0) * 1000),
                        "api_version": r.headers.get("API-Version", "")}
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", "replace")[:600]
            raise RuntimeError(f"HTTP {e.code} {e.reason} on {url}\n{body}") from None
        except urllib.error.URLError as e:
            raise RuntimeError(f"Cannot reach {url}: {e.reason}") from None
        try:
            return json.loads(raw), info
        except ValueError:
            raise RuntimeError(f"{url} did not answer JSON (login page or proxy?):\n"
                               f"{raw[:400].decode('utf-8', 'replace')}") from None

    def every_row(self, path_or_url, query="", progress=None):
        """Follow `next` until the end; yields rows."""
        q = "&".join(x for x in (re.sub(r"(^|&)(limit|offset)=[^&]*", "", query).strip("&"),
                                 f"limit={PAGE}") if x)
        body, _ = self.get(path_or_url, q)
        done = 0
        while True:
            rows = body.get("results", []) if isinstance(body, dict) else []
            yield from rows
            done += len(rows)
            if progress:
                progress(done, body.get("count") if isinstance(body, dict) else None)
            nxt = body.get("next") if isinstance(body, dict) else None
            if not nxt or not rows:
                return
            body, _ = self.get(nxt)


# ---------------------------------------------------------------- GUI

def run_gui():
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    root = tk.Tk()
    root.title("NetBox API Explorer")
    root.geometry("1400x850")
    jobs = queue.Queue()
    st = {"client": None, "rows": [], "url": None, "nodes": {}, "obj_paths": {},
          "tpl": new_template(), "version": ""}

    # top bar
    top = ttk.Frame(root, padding=6)
    top.pack(fill="x")
    ttk.Label(top, text="NetBox URL").pack(side="left")
    url_v = tk.StringVar(value="https://")
    url_e = ttk.Entry(top, textvariable=url_v, width=40)
    url_e.pack(side="left", padx=4)
    ttk.Label(top, text="Token").pack(side="left")
    tok_v = tk.StringVar()
    tok_e = ttk.Entry(top, textvariable=tok_v, width=44, show="•")
    tok_e.pack(side="left", padx=4)
    verify_v = tk.BooleanVar(value=True)
    ttk.Checkbutton(top, text="Verify TLS", variable=verify_v).pack(side="left", padx=4)
    ttk.Label(top, text="Sample rows").pack(side="left")
    limit_v = tk.IntVar(value=10)
    ttk.Spinbox(top, from_=1, to=1000, textvariable=limit_v, width=5).pack(side="left", padx=4)
    conn_b = ttk.Button(top, text="Connect")
    conn_b.pack(side="left", padx=4)
    ver_l = ttk.Label(top, text="not connected", foreground="#666")
    ver_l.pack(side="left", padx=8)

    status_v = tk.StringVar(value="Enter the NetBox URL and an API token, then Connect.")
    ttk.Label(root, textvariable=status_v, relief="sunken", anchor="w", padding=3).pack(side="bottom", fill="x")

    panes = ttk.PanedWindow(root, orient="horizontal")
    panes.pack(fill="both", expand=True, padx=6, pady=(0, 6))

    # left: API tree
    left = ttk.Frame(panes)
    panes.add(left, weight=1)
    ttk.Label(left, text="API (expand to list, click to load)").pack(anchor="w")
    api_t = ttk.Treeview(left, show="tree", selectmode="browse")
    api_t.pack(fill="both", expand=True)

    # right: tabs
    nb = ttk.Notebook(panes)
    panes.add(nb, weight=4)

    # tab 1: records + object
    rec_tab = ttk.Frame(nb)
    nb.add(rec_tab, text="Records")
    fbar = ttk.Frame(rec_tab, padding=(0, 4))
    fbar.pack(fill="x")
    ttk.Label(fbar, text="Filter (query string, e.g. q=router&site=zrh&status=active)").pack(side="left")
    filt_v = tk.StringVar()
    filt_e = ttk.Entry(fbar, textvariable=filt_v, width=50)
    filt_e.pack(side="left", padx=4)
    load_b = ttk.Button(fbar, text="Reload")
    load_b.pack(side="left")
    count_l = ttk.Label(fbar, text="")
    count_l.pack(side="left", padx=8)
    split = ttk.PanedWindow(rec_tab, orient="vertical")
    split.pack(fill="both", expand=True)
    rec_t = ttk.Treeview(split, columns=("id", "display"), show="headings", selectmode="browse", height=8)
    rec_t.heading("id", text="id")
    rec_t.heading("display", text="display / name")
    rec_t.column("id", width=80, stretch=False)
    split.add(rec_t, weight=1)
    objf = ttk.Frame(split)
    split.add(objf, weight=3)
    obar = ttk.Frame(objf)
    obar.pack(fill="x")
    ttk.Label(obar, text="Selected record (double-click a row to copy its path)").pack(side="left")
    copy_obj_b = ttk.Button(obar, text="Copy path")
    copy_obj_b.pack(side="right")
    obj_t = ttk.Treeview(objf, columns=("value", "type", "path"), selectmode="browse")
    obj_t.heading("#0", text="field")
    obj_t.heading("value", text="value")
    obj_t.heading("type", text="type")
    obj_t.heading("path", text="path")
    obj_t.column("#0", width=230)
    obj_t.column("value", width=380)
    obj_t.column("type", width=70, stretch=False)
    obj_sb = ttk.Scrollbar(objf, command=obj_t.yview)
    obj_t.configure(yscrollcommand=obj_sb.set)
    obj_sb.pack(side="right", fill="y")
    obj_t.pack(fill="both", expand=True)

    # tab 2: fields
    fld_tab = ttk.Frame(nb)
    nb.add(fld_tab, text="Fields")
    fb2 = ttk.Frame(fld_tab, padding=(0, 4))
    fb2.pack(fill="x")
    ttk.Label(fb2, text="Every field path in the loaded sample. Search:").pack(side="left")
    fsearch_v = tk.StringVar()
    ttk.Entry(fb2, textvariable=fsearch_v, width=30).pack(side="left", padx=4)
    exp_b = ttk.Button(fb2, text="Export selected -> CSV (all pages)")
    exp_b.pack(side="right")
    add_tpl_b = ttk.Button(fb2, text="Add selected to template…")
    add_tpl_b.pack(side="right", padx=4)
    copy_fld_b = ttk.Button(fb2, text="Copy selected paths")
    copy_fld_b.pack(side="right", padx=4)
    fld_t = ttk.Treeview(fld_tab, columns=("path", "type", "filled", "examples"), show="headings",
                         selectmode="extended")
    for c, w in (("path", 300), ("type", 90), ("filled", 70), ("examples", 600)):
        fld_t.heading(c, text=c)
        fld_t.column(c, width=w, stretch=(c == "examples"))
    fld_sb = ttk.Scrollbar(fld_tab, command=fld_t.yview)
    fld_t.configure(yscrollcommand=fld_sb.set)
    fld_sb.pack(side="right", fill="y")
    fld_t.pack(fill="both", expand=True)
    ttk.Label(fld_tab, text="Ctrl/Shift-click to select several. 'filled' = rows of the sample where "
                            "the field has a value. Fields empty in every sampled row show filled 0.",
              foreground="#666").pack(anchor="w")

    # tab 3: template for VEYRS
    tpl_tab = ttk.Frame(nb)
    nb.add(tpl_tab, text="Template (VEYRS)")
    tb = ttk.Frame(tpl_tab, padding=(0, 4))
    tb.pack(fill="x")
    ttk.Label(tb, text="What VEYRS will sync. Add fields from the Fields tab of any endpoint; "
                       "the Records filter of that endpoint is saved with them.").pack(side="left")
    tpl_save_b = ttk.Button(tb, text="Save template…")
    tpl_save_b.pack(side="right")
    tpl_load_b = ttk.Button(tb, text="Open template…")
    tpl_load_b.pack(side="right", padx=4)
    tpl_del_b = ttk.Button(tb, text="Remove selected")
    tpl_del_b.pack(side="right")
    tpl_t = ttk.Treeview(tpl_tab, columns=("section", "collection", "target", "path", "filter"),
                         show="headings", selectmode="extended")
    for c, w in (("section", 70), ("collection", 230), ("target", 180), ("path", 260), ("filter", 300)):
        tpl_t.heading(c, text={"target": "VEYRS field", "path": "NetBox path"}.get(c, c))
        tpl_t.column(c, width=w, stretch=(c == "filter"))
    tpl_t.pack(fill="both", expand=True)
    ttk.Label(tpl_tab, text="Assets come only from dcim/devices and virtualization/virtual-machines. "
                            "Teams come from ONE list of your choice (tenants, contacts, groups…).",
              foreground="#666").pack(anchor="w")

    # tab 4: raw
    raw_tab = ttk.Frame(nb)
    nb.add(raw_tab, text="Raw JSON")
    raw_x = tk.Text(raw_tab, wrap="none", font=("Courier", 10))
    raw_sb = ttk.Scrollbar(raw_tab, command=raw_x.yview)
    raw_x.configure(yscrollcommand=raw_sb.set)
    raw_sb.pack(side="right", fill="y")
    raw_x.pack(fill="both", expand=True)

    # ---- plumbing: network work runs in a thread, results come back through `jobs`
    def background(work, done):
        status_v.set("Working…")
        root.config(cursor="watch")

        def target():
            try:
                jobs.put((done, work(), None))
            except Exception as e:  # shown to the user, nothing is swallowed
                jobs.put((done, None, e))
        threading.Thread(target=target, daemon=True).start()

    def pump():
        try:
            while True:
                done, res, err = jobs.get_nowait()
                if done is None:  # progress message
                    status_v.set(res)
                    continue
                root.config(cursor="")
                if err:
                    status_v.set("Error: " + str(err).splitlines()[0])
                    messagebox.showerror("NetBox", str(err))
                else:
                    done(res)
        except queue.Empty:
            pass
        root.after(100, pump)

    def info_text(info, extra=""):
        c = st["client"]
        warn = (f"  |  ⚠ {c.rewrites} URL(s) from NetBox pointed at another host/scheme "
                "(proxy / BASE_URL misconfigured); rewritten to yours") if c and c.rewrites else ""
        return f"HTTP {info['status']}  {info['ms']} ms  {info['url']}{extra}{warn}"

    def show_raw(body, info):
        raw_x.delete("1.0", "end")
        raw_x.insert("1.0", f"GET {info['url']}\nHTTP {info['status']}  {info['ms']} ms  "
                            f"API-Version: {info['api_version']}\n\n"
                            + json.dumps(body, indent=2, ensure_ascii=False))

    def copy(text):
        root.clipboard_clear()
        root.clipboard_append(text)
        status_v.set(f"Copied: {text[:200]}")

    # ---- connect
    def connect(*_):
        try:
            client = Client(url_v.get(), tok_v.get(), verify_v.get())
        except Exception as e:
            messagebox.showerror("NetBox", str(e))
            return
        if not tok_v.get().strip():
            if not messagebox.askyesno("NetBox", "No token given. Try anonymously?"):
                return

        def work():
            try:
                status, _ = client.get("status/")
            except RuntimeError:
                status = None
            body, info = client.get("")
            return client, status, body, info

        def done(res):
            client, status, body, info = res
            st["client"] = client
            api_t.delete(*api_t.get_children())
            st["nodes"].clear()
            fill_dir("", body)
            nbv = (status or {}).get("netbox-version", "?") if isinstance(status, dict) else "?"
            st["version"] = "" if nbv == "?" else nbv
            ver_l.config(text=f"NetBox {nbv}  ·  API {info['api_version'] or '?'}  ·  {client.base}",
                         foreground="#0a0")
            show_raw(body, info)
            status_v.set(info_text(info))
        background(work, done)

    def fill_dir(parent, body):
        for name, url in body.items():
            iid = api_t.insert(parent, "end", text=name)
            st["nodes"][iid] = url
            api_t.insert(iid, "end", text="…", tags=("dummy",))

    # ---- load a node: a directory fills the tree, an endpoint fills the records
    def load_node(iid, query=None):
        url = st["nodes"].get(iid)
        client = st["client"]
        if not url or not client:
            return
        q = "&".join(x for x in ((query if query is not None else filt_v.get()).strip(),
                                 f"limit={max(1, int(limit_v.get() or 10))}") if x)

        def work():
            return client.get(url, q)

        def done(res):
            body, info = res
            show_raw(body, info)
            kids = api_t.get_children(iid)
            if is_directory(body):
                if kids and "dummy" in api_t.item(kids[0], "tags"):
                    api_t.delete(*kids)
                    fill_dir(iid, body)
                api_t.item(iid, open=True)
                status_v.set(info_text(info))
                return
            for k in kids:
                if "dummy" in api_t.item(k, "tags"):
                    api_t.delete(k)
            st["url"] = url
            rows = body.get("results") if isinstance(body, dict) and isinstance(body.get("results"), list) \
                else (body if isinstance(body, list) else [body])
            st["rows"] = rows
            total = body.get("count") if isinstance(body, dict) else None
            count_l.config(text=f"{api_t.item(iid, 'text')}: showing {len(rows)}"
                                + (f" of {total}" if total is not None else ""))
            fill_records()
            fill_fields()
            status_v.set(info_text(info))
            nb.select(rec_tab)
        background(work, done)

    def on_api_select(_):
        sel = api_t.selection()
        if sel and "dummy" not in api_t.item(sel[0], "tags"):
            load_node(sel[0])

    def on_api_open(_):
        iid = api_t.focus()
        kids = api_t.get_children(iid)
        if kids and "dummy" in api_t.item(kids[0], "tags"):
            load_node(iid, query="")

    def fill_records():
        rec_t.delete(*rec_t.get_children())
        obj_t.delete(*obj_t.get_children())
        for i, r in enumerate(st["rows"]):
            r = r if isinstance(r, dict) else {"display": cell(r)}
            rec_t.insert("", "end", iid=str(i),
                         values=(r.get("id", ""), r.get("display") or r.get("name") or ""))
        if st["rows"]:
            rec_t.selection_set("0")

    def fill_object(_=None):
        sel = rec_t.selection()
        obj_t.delete(*obj_t.get_children())
        st["obj_paths"].clear()
        if not sel:
            return

        def add(parent, key, val, path):
            if isinstance(val, dict):
                summary = val.get("display") or val.get("name") or ("{}" if not val else f"{{{len(val)} keys}}")
                iid = obj_t.insert(parent, "end", text=key, values=(summary, "object", path))
                for k, v in val.items():
                    add(iid, k, v, f"{path}.{k}" if path else k)
            elif isinstance(val, list):
                iid = obj_t.insert(parent, "end", text=key, values=(f"[{len(val)} items]", "list", path))
                for i, v in enumerate(val):
                    add(iid, f"[{i}]", v, f"{path}[{i}]")
            else:
                iid = obj_t.insert(parent, "end", text=key,
                                   values=("null" if val is None else str(val), type(val).__name__, path))
            st["obj_paths"][iid] = path

        row = st["rows"][int(sel[0])]
        if isinstance(row, dict):
            for k, v in row.items():
                add("", k, v, k)
        else:
            add("", "(value)", row, "")

    def copy_obj_path(_=None):
        sel = obj_t.selection()
        if sel and st["obj_paths"].get(sel[0]):
            copy(st["obj_paths"][sel[0]])

    def fill_fields(*_):
        fld_t.delete(*fld_t.get_children())
        needle = fsearch_v.get().strip().lower()
        n = len(st["rows"])
        for path, types, filled, ex in field_summary(st["rows"]):
            if needle and needle not in path.lower() and not any(needle in e.lower() for e in ex):
                continue
            fld_t.insert("", "end", iid=path, values=(path, types, f"{filled}/{n}", "  |  ".join(ex)))

    def copy_fields():
        paths = list(fld_t.selection())
        if paths:
            copy("\n".join(paths))

    def export_csv():
        paths = list(fld_t.selection())
        client, url = st["client"], st["url"]
        if not paths or not client or not url:
            messagebox.showinfo("Export", "Load an endpoint and select one or more fields first.")
            return
        out = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV", "*.csv")])
        if not out:
            return
        query = filt_v.get().strip()

        def work():
            def progress(done, total):
                jobs.put((None, f"Exporting… {done}" + (f" / {total}" if total else "") + " rows", None))
            n = 0
            # utf-8-sig so Excel opens accents correctly
            with open(out, "w", newline="", encoding="utf-8-sig") as f:
                w = csv.writer(f)
                w.writerow(paths)
                for row in client.every_row(url, query, progress):
                    w.writerow([cell(dig(row, p)) for p in paths])
                    n += 1
            return n

        background(work, lambda n: status_v.set(f"Exported {n} rows × {len(paths)} fields to {out}"))

    # ---- template
    def fill_template():
        tpl_t.delete(*tpl_t.get_children())
        t = st["tpl"]
        for coll, entry in t["assets"].items():
            for target, path in entry["fields"].items():
                tpl_t.insert("", "end", iid=f"assets|{coll}|{target}",
                             values=("assets", coll, target, path, entry["filter"]))
        if t["teams"]:
            for target, path in t["teams"]["fields"].items():
                tpl_t.insert("", "end", iid=f"teams|{t['teams']['collection']}|{target}",
                             values=("teams", t["teams"]["collection"], target, path, t["teams"]["filter"]))

    def add_to_template():
        paths = list(fld_t.selection())
        coll = collection_key(st["url"] or "")
        if not paths or not coll:
            messagebox.showinfo("Template", "Load an endpoint and select one or more fields first.")
            return
        section = "assets" if coll in ASSET_COLLECTIONS else "teams"
        cur = st["tpl"]["teams"]
        if section == "teams" and cur and cur["collection"] != coll and not messagebox.askyesno(
                "Template", f"{coll} is not an asset list, so it would become the TEAMS list.\n"
                            f"The template already takes teams from {cur['collection']}. Replace it?"):
            return
        dlg = tk.Toplevel(root)
        dlg.title(f"{coll} -> VEYRS {section}")
        dlg.transient(root)
        ttk.Label(dlg, padding=8, text=(
            "Pick the VEYRS field each NetBox path fills. Type extra.<name> for a field of your own."
            if section == "assets" else
            "Pick the team attribute each NetBox path fills ('name' is required). Leave empty to skip."
        )).grid(row=0, column=0, columnspan=2, sticky="w")
        choices = list(ASSET_TARGETS) + ["extra.…"] if section == "assets" else [""] + list(TEAM_TARGETS)
        boxes = {}
        for i, p in enumerate(paths, start=1):
            ttk.Label(dlg, text=p).grid(row=i, column=0, sticky="w", padx=8)
            v = tk.StringVar(value=guess_target(p, section))
            ttk.Combobox(dlg, textvariable=v, values=choices, width=34,
                         state="normal" if section == "assets" else "readonly").grid(row=i, column=1, padx=8, pady=2)
            boxes[p] = v
        ttk.Label(dlg, text=f"Filter saved with it: {filt_v.get().strip() or '(none: every record)'}",
                  foreground="#666").grid(row=len(paths) + 1, column=0, columnspan=2, sticky="w", padx=8)

        def ok():
            mapping = {}
            for p, v in boxes.items():
                target = v.get().strip()
                if not target:
                    continue
                if target in mapping:
                    messagebox.showerror("Template", f"'{target}' is chosen twice; one path per field.",
                                         parent=dlg)
                    return
                mapping[target] = p
            try:
                st["tpl"] = template_put(st["tpl"], section, coll, filt_v.get(), mapping)
            except ValueError as e:
                messagebox.showerror("Template", str(e), parent=dlg)
                return
            dlg.destroy()
            fill_template()
            status_v.set(f"Template: {len([t for t in mapping if t])} field(s) of {coll} added as {section}")

        bar = ttk.Frame(dlg, padding=8)
        bar.grid(row=len(paths) + 2, column=0, columnspan=2, sticky="e")
        ttk.Button(bar, text="Cancel", command=dlg.destroy).pack(side="right")
        ttk.Button(bar, text="Add", command=ok).pack(side="right", padx=4)
        dlg.grab_set()

    def remove_from_template():
        t = st["tpl"]
        for iid in tpl_t.selection():
            section, coll, target = iid.split("|", 2)
            entry = t["assets"].get(coll) if section == "assets" else t["teams"]
            if entry:
                entry["fields"].pop(target, None)
                if not entry["fields"]:
                    if section == "assets":
                        t["assets"].pop(coll)
                    else:
                        t["teams"] = None
        fill_template()

    def save_template():
        t = dict(st["tpl"], netbox_url=st["client"].base if st["client"] else st["tpl"]["netbox_url"],
                 netbox_version=st.get("version") or st["tpl"]["netbox_version"])
        try:
            validate_template(t)
            if not t["assets"] and not t["teams"]:
                raise ValueError("the template is empty")
        except ValueError as e:
            messagebox.showerror("Template", str(e))
            return
        out = filedialog.asksaveasfilename(defaultextension=".json", initialfile="veyrs-netbox-template.json",
                                           filetypes=[("JSON", "*.json")])
        if out:
            with open(out, "w", encoding="utf-8") as f:
                json.dump(t, f, indent=2, ensure_ascii=False)
            status_v.set(f"Template saved to {out}")

    def load_template():
        src = filedialog.askopenfilename(filetypes=[("JSON", "*.json")])
        if not src:
            return
        try:
            with open(src, encoding="utf-8") as f:
                t = json.load(f)
            validate_template(t)
        except (OSError, ValueError) as e:
            messagebox.showerror("Template", str(e))
            return
        t.setdefault("assets", {})
        t.setdefault("teams", None)
        st["tpl"] = t
        fill_template()
        nb.select(tpl_tab)

    # bindings
    add_tpl_b.config(command=add_to_template)
    tpl_del_b.config(command=remove_from_template)
    tpl_save_b.config(command=save_template)
    tpl_load_b.config(command=load_template)
    conn_b.config(command=connect)
    url_e.bind("<Return>", connect)
    tok_e.bind("<Return>", connect)
    load_b.config(command=lambda: api_t.selection() and load_node(api_t.selection()[0]))
    filt_e.bind("<Return>", lambda _: api_t.selection() and load_node(api_t.selection()[0]))
    api_t.bind("<<TreeviewSelect>>", on_api_select)
    api_t.bind("<<TreeviewOpen>>", on_api_open)
    rec_t.bind("<<TreeviewSelect>>", fill_object)
    obj_t.bind("<Double-1>", copy_obj_path)
    copy_obj_b.config(command=copy_obj_path)
    fsearch_v.trace_add("write", fill_fields)
    copy_fld_b.config(command=copy_fields)
    exp_b.config(command=export_csv)

    url_e.focus_set()
    root.after(100, pump)
    root.mainloop()


# ---------------------------------------------------------------- self-test

def selftest():
    import http.server

    assert auth_header("abc") == {"Authorization": "Token abc"}
    assert auth_header("nbt_k.s") == {"Authorization": "Bearer nbt_k.s"}
    assert auth_header("Bearer x") == {"Authorization": "Bearer x"}
    assert auth_header("  ") == {}
    for u in ("nb.example", "https://nb.example", "https://nb.example/", "https://nb.example/api/"):
        assert api_base(u) == "https://nb.example/api", u
    assert is_directory({"dcim": "https://x/api/dcim/"})
    assert not is_directory({"count": 1, "results": []})
    assert not is_directory({"netbox-version": "4.2", "plugins": {}})

    row = {"id": 1, "site": {"name": "ZRH"}, "tags": [{"name": "a"}, {"name": "b"}],
           "custom_fields": {"vmid": None}, "comments": "", "ips": []}
    paths = dict(leaf_paths(row))
    assert paths == {"id": 1, "site.name": "ZRH", "tags[0].name": "a", "tags[1].name": "b",
                     "custom_fields.vmid": None, "comments": "", "ips": []}, paths
    for p, v in paths.items():  # every path we show is readable back with VEYRS' rules
        assert dig(row, p) == v, p
    assert dig(row, "tags[5].name") is None and dig(row, "nope.x") is None
    summ = {p: (n, ex) for p, _, n, ex in field_summary([row, {"id": 2, "site": None}])}
    assert summ["id"] == (2, ["1", "2"]) and summ["custom_fields.vmid"] == (0, []), summ

    # template: the contract VEYRS will import
    assert collection_key("https://nb/api/dcim/devices/?limit=5") == "dcim.devices"
    assert collection_key("https://nb/api/plugins/acme/things/") == "plugins.acme.things"
    assert guess_target("site.name", "assets") == "location"
    assert guess_target("custom_fields.Rack-Unit", "assets") == "extra.custom_fields_rack_unit"
    assert guess_target("tags[0].name", "assets") == "extra.tags_name"
    assert guess_target("display", "teams") == "name" and guess_target("email", "teams") == "email"
    t0 = new_template("https://nb/api", "4.6.7")
    t1 = template_put(t0, "assets", "dcim.devices", " status=active ",
                      {"hostname": "name", "extra.rack": "rack.name", "": "ignored"})
    assert t0["assets"] == {} and t1["assets"]["dcim.devices"] == {
        "filter": "status=active", "fields": {"hostname": "name", "extra.rack": "rack.name"}}, t1
    t2 = template_put(t1, "teams", "tenancy.tenants", "", {"name": "name", "slug": "slug"})
    t3 = template_put(t2, "teams", "tenancy.contact-groups", "q=sec", {"name": "display"})
    assert t3["teams"] == {"collection": "tenancy.contact-groups", "filter": "q=sec",
                           "fields": {"name": "display"}}, t3["teams"]
    for bad_put in (("assets", "ipam.ip-addresses", {"hostname": "dns_name"}),   # not an asset list
                    ("assets", "dcim.devices", {"external_id": "id"}),           # identity is not mappable
                    ("assets", "dcim.devices", {"extra.Rack": "rack.name"}),     # VEYRS extra rule
                    ("assets", "dcim.devices", {"hostname": "name; drop"}),      # not a path
                    ("teams", "tenancy.tenants", {"slug": "slug"})):             # name is required
        try:
            template_put(t1, bad_put[0], bad_put[1], "", bad_put[2])
            raise AssertionError(f"accepted {bad_put}")
        except ValueError:
            pass
    validate_template(json.loads(json.dumps(t3)))  # survives a save/open round trip

    # fake NetBox: 3 devices, 2 per page, `next` pointing at a wrong internal host
    seen_auth, seen_query = [], []

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            seen_auth.append(self.headers.get("Authorization"))
            u = urllib.parse.urlsplit(self.path)
            q = dict(urllib.parse.parse_qsl(u.query))
            seen_query.append(q)
            if u.path == "/api/":
                body = {"dcim": f"http://{self.headers['Host']}/api/dcim/"}
            elif u.path == "/api/dcim/devices/":
                off, lim = int(q.get("offset", 0)), int(q.get("limit", 50))
                rows = [{"id": i, "name": f"dev{i}"} for i in range(1, 4)][off:off + lim]
                nxt = f"https://internal-nb:8443/api/dcim/devices/?limit={lim}&offset={off + lim}" \
                    if off + lim < 3 else None
                body = {"count": 3, "next": nxt, "results": rows}
            else:
                self.send_response(404)
                self.end_headers()
                self.wfile.write(b'{"detail":"Not found."}')
                return
            data = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("API-Version", "4.2")
            self.end_headers()
            self.wfile.write(data)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        c = Client(f"http://127.0.0.1:{srv.server_port}", "tok")
        body, info = c.get("")
        assert is_directory(body) and info["api_version"] == "4.2"
        global PAGE
        PAGE, saved = 2, PAGE
        try:
            names = [r["name"] for r in c.every_row("dcim/devices/", "limit=7&name__ic=dev")]
        finally:
            PAGE = saved
        assert names == ["dev1", "dev2", "dev3"], names
        assert c.rewrites == 1 and set(seen_auth) == {"Token tok"}
        c.get("dcim/devices/", "name__regex=^web.+$&q=a b&limit=5")
        assert seen_query[-1] == {"name__regex": "^web.+$", "q": "a b", "limit": "5"}, seen_query[-1]
        try:
            c.get("nothing/")
            raise AssertionError("404 not raised")
        except RuntimeError as e:
            assert "HTTP 404" in str(e) and "Not found" in str(e)
    finally:
        srv.shutdown()
    print("selftest ok")


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        selftest()
    else:
        run_gui()
