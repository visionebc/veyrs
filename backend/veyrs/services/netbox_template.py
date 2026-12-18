"""NetBox templates (0.66.0): what a NetBox source syncs, picked field by field.

A template is a JSON document of kind `veyrs.netbox-template/1`, made by the
standalone NetBox explorer (`tools/netbox_explorer.py`) or by Browse NetBox in
the console, and applied to one NetBox asset source:

    {"kind": "veyrs.netbox-template/1",
     "assets": {"dcim.devices": {"filter": "status=active",
                                 "fields": {"hostname": "name", "extra.rack": "rack.name"}}},
     "teams": {"collection": "tenancy.tenants", "filter": "",
               "fields": {"name": "name", "slug": "slug"}}}

* **assets** -- per asset collection a NetBox filter (NetBox's own query
  syntax) and `{VEYRS field: NetBox path}`. When a template has assets it is
  the WHOLE field map of the source: only the fields it names are reported
  (plus `asset_type`, which is what the collection itself says). Applying it
  replaces the source's collections, field overrides and field allowlist, so
  there is one answer to "what does this source sync".
* **teams** -- the NetBox list teams are imported from, its filter, and which
  path holds the team name / slug / description / email.

A record a filter leaves out is OUT OF SCOPE, never absent: a sync asks
NetBox which of the unseen records still exist and marks absent only the
ones NetBox no longer has. Narrowing a filter must not read as "half the
estate was decommissioned overnight".
"""
from __future__ import annotations

import re
import uuid
from collections import Counter
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models.cmdb import AssetSource, AssetSourceRecord
from . import audit

KIND = "veyrs.netbox-template/1"
#: cmdb.KNOWN_FIELDS minus `external_id`: the record key is NetBox's own id,
#: and re-keying a record files the same host twice.
ASSET_TARGETS: tuple[str, ...] = (
    "name", "hostname", "fqdn", "serial", "asset_type", "operating_system",
    "os_version", "environment", "criticality", "exposure", "data_classification",
    "location", "owner_label", "team_label", "status_label", "ip_addresses",
    "mac_addresses", "tags",
)
EXTRA_TARGET_RE = re.compile(r"^extra\.[a-z][a-z0-9_]{0,49}$")
TEAM_TARGETS: tuple[str, ...] = ("name", "slug", "description", "email")
#: `a.b[0].c` -- exactly what cmdb.dig reads.
PATH_RE = re.compile(r"^[A-Za-z0-9_-]{1,80}(\[\d{1,4}\])*(\.[A-Za-z0-9_-]{1,80}(\[\d{1,4}\])*){0,9}$")
#: A NetBox list key: `tenancy.tenants`, `plugins.<plugin>.<list>`.
LIST_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,59}(\.[a-z0-9][a-z0-9_-]{0,59}){1,2}$")
FILTER_KEY_RE = re.compile(r"^[A-Za-z0-9_]{1,80}$")
#: Paging and rendering are VEYRS's to decide; a filter that set them would
#: silently read one page or a different shape.
FILTER_RESERVED = frozenset({"limit", "offset", "fields", "exclude", "brief", "format", "ordering"})
MAX_FILTER = 1000
MAX_FIELDS = 100


class TemplateInvalid(ValueError):
    """The document is not a template VEYRS can apply; the message names every problem."""


def filter_params(query: str | None) -> list[tuple[str, str]]:
    """`status=active&site=zrh&site=bsl` -> [(k, v), ...] as typed.

    Split on `&` and the first `=` only, with no URL decoding: the operator
    types `name__regex=^web.+$` and a `+` must stay a `+`. Repeated keys are
    kept, NetBox ORs them.
    """
    out: list[tuple[str, str]] = []
    for part in (query or "").strip().lstrip("?").split("&"):
        if part.strip():
            key, _, value = part.partition("=")
            out.append((key.strip(), value.strip()))
    return out


def _filter_problems(where: str, query: Any) -> list[str]:
    if not isinstance(query, str):
        return [f"{where}.filter must be text"]
    if len(query) > MAX_FILTER:
        return [f"{where}.filter is longer than {MAX_FILTER} characters"]
    bad = []
    for key, _ in filter_params(query):
        if not FILTER_KEY_RE.match(key):
            bad.append(f"{where}.filter: {key!r} is not a NetBox filter name")
        elif key.lower() in FILTER_RESERVED:
            bad.append(f"{where}.filter: {key!r} is set by VEYRS itself; remove it")
    return bad


def _field_problems(where: str, fields: Any, allowed) -> list[str]:
    if not isinstance(fields, dict):
        return [f"{where}.fields must be an object of field: path"]
    if len(fields) > MAX_FIELDS:
        return [f"{where}.fields has more than {MAX_FIELDS} entries"]
    bad = []
    for target, path in fields.items():
        if not allowed(target):
            bad.append(f"{where}: {target!r} is not a field VEYRS accepts here")
        if not isinstance(path, str) or not PATH_RE.match(path):
            bad.append(f"{where}.{target}: {path!r} is not a field path (a.b[0].c)")
    return bad


def validate(doc: Any) -> dict[str, Any]:
    """The template as VEYRS stores it, or TemplateInvalid naming every problem."""
    if not isinstance(doc, dict) or doc.get("kind") != KIND:
        raise TemplateInvalid(f"not a VEYRS NetBox template (\"kind\" must be {KIND!r})")
    from .cmdb import NETBOX_COLLECTIONS

    bad: list[str] = []
    assets_in = doc.get("assets") or {}
    teams_in = doc.get("teams")
    if not isinstance(assets_in, dict):
        raise TemplateInvalid("\"assets\" must be an object keyed by NetBox collection")
    assets: dict[str, Any] = {}
    for collection, entry in assets_in.items():
        where = f"assets.{collection}"
        if collection not in NETBOX_COLLECTIONS:
            bad.append(f"{where}: VEYRS builds assets only from {', '.join(NETBOX_COLLECTIONS)}")
            continue
        if not isinstance(entry, dict):
            bad.append(f"{where} must be an object with filter and fields")
            continue
        query = entry.get("filter") or ""
        fields = entry.get("fields") or {}
        bad += _filter_problems(where, query)
        bad += _field_problems(where, fields,
                               lambda t: t in ASSET_TARGETS or bool(EXTRA_TARGET_RE.match(str(t))))
        if not fields:
            bad.append(f"{where} names no field")
        assets[collection] = {"filter": query.strip() if isinstance(query, str) else "",
                              "fields": dict(fields) if isinstance(fields, dict) else {}}
    teams = None
    if teams_in is not None:
        if not isinstance(teams_in, dict):
            bad.append("\"teams\" must be an object with collection, filter and fields")
        else:
            collection = str(teams_in.get("collection") or "")
            if not LIST_KEY_RE.match(collection):
                bad.append(f"teams.collection {collection!r} is not a NetBox list (app.list)")
            query = teams_in.get("filter") or ""
            fields = teams_in.get("fields") or {}
            bad += _filter_problems("teams", query)
            bad += _field_problems("teams", fields, lambda t: t in TEAM_TARGETS)
            if isinstance(fields, dict) and "name" not in fields:
                bad.append("teams: map the team \"name\"")
            teams = {"collection": collection,
                     "filter": query.strip() if isinstance(query, str) else "",
                     "fields": dict(fields) if isinstance(fields, dict) else {}}
    if not assets and teams is None and not bad:
        bad.append("the template is empty: it names no asset field and no teams list")
    if bad:
        raise TemplateInvalid("\n".join(bad))
    return {"kind": KIND, "assets": assets, "teams": teams}


def export(source: AssetSource) -> dict[str, Any]:
    """The source's template as a file the explorer opens (no credentials, ever)."""
    stored = source.netbox_template or {}
    return {"kind": KIND, "netbox_url": source.base_url or "", "netbox_version": "",
            "assets": stored.get("assets") or {}, "teams": stored.get("teams")}


def _reported_now(source: AssetSource) -> list[str]:
    """The fields the source reports today, as the operator would name them."""
    from .cmdb import NETBOX_DEFAULT_PATHS

    stored = (source.netbox_template or {}).get("assets") or {}
    if stored:
        names = {t for entry in stored.values() for t in entry["fields"]} | {"asset_type"}
    else:
        names = {t.strip() for v in NETBOX_DEFAULT_PATHS.values() for t in v.split(",")}
        names |= set(source.field_map or {})
        if source.include_fields:
            names = {n for n in names if n in source.include_fields or n.startswith("extra.")}
    return sorted(names)


def _netbox_counts(source: AssetSource, assets: dict[str, Any]) -> dict[str, Any]:
    """{collection: {"total": n, "in_filter": m}} -- two one-row reads each."""
    import httpx

    from .cmdb import spec_for, unreachable

    spec = spec_for(source)
    try:
        return _count(spec, assets)
    except httpx.HTTPError as exc:
        raise unreachable(spec, exc) from exc


def _count(spec, assets: dict[str, Any]) -> dict[str, Any]:
    from .cmdb import NETBOX_COLLECTIONS, _json_body, netbox_signed_in

    out: dict[str, Any] = {}
    with netbox_signed_in(spec) as (client, headers):
        for collection, entry in assets.items():
            url = NETBOX_COLLECTIONS[collection]
            total = _json_body(client.get(url, params={"limit": 1, "brief": 1}, headers=headers),
                               f"counting NetBox {collection}").get("count")
            matched = total
            if entry["filter"]:
                params = [("limit", "1"), ("brief", "1"), *filter_params(entry["filter"])]
                matched = _json_body(client.get(url, params=params, headers=headers),
                                     f"counting NetBox {collection} with its filter").get("count")
            out[collection] = {"total": total, "in_filter": matched}
    return out


def plan(session: Session, source: AssetSource, doc: Any, *, count: bool = True) -> dict[str, Any]:
    """What applying `doc` to `source` changes. Writes nothing."""
    from .cmdb import CmdbError

    template = validate(doc)
    if source.driver != "netbox":
        raise TemplateInvalid("a NetBox template applies to a NetBox source only")
    assets = template["assets"]
    before = _reported_now(source)
    after = (sorted({t for e in assets.values() for t in e["fields"]} | {"asset_type"})
             if assets else before)
    staged = Counter(key.split(":", 1)[0] for key in session.execute(
        select(AssetSourceRecord.external_key)
        .where(AssetSourceRecord.organization_id == source.organization_id,
               AssetSourceRecord.source_id == source.id,
               AssetSourceRecord.is_absent.is_(False))
    ).scalars())
    counts: dict[str, Any] | None = None
    count_error = None
    if count and assets:
        try:
            counts = _netbox_counts(source, assets)
        except CmdbError as exc:
            count_error = str(exc)
    prefix = {"dcim.devices": "dcim.device", "virtualization.virtual-machines": "virtualization.vm"}
    dropped = [c for c in (source.collections or []) if assets and c not in assets]
    return {
        "template": template,
        "governs_assets": bool(assets),
        "collections": {"before": list(source.collections or []),
                        "after": list(assets) if assets else list(source.collections or [])},
        "fields": {"before": before, "after": after,
                   "lost": [f for f in before if f not in after],
                   "added": [f for f in after if f not in before]},
        "cleared": ({"field_overrides": sorted(source.field_map or {}),
                     "include_fields": list(source.include_fields or [])} if assets else None),
        "netbox": counts,
        "netbox_error": count_error,
        "staged": {c: int(staged.get(prefix[c], 0)) for c in prefix},
        #: Records of a collection the template no longer reads stay as they
        #: are (out of scope), like the ones its filter leaves out.
        "out_of_scope_collections": dropped,
        "teams": template["teams"],
    }


def apply(session: Session, source: AssetSource, doc: Any, *,
          actor_id: uuid.UUID | None, actor_label: str = "system") -> dict[str, Any]:
    outcome = plan(session, source, doc, count=False)
    template = outcome["template"]
    source.netbox_template = template
    if template["assets"]:
        source.collections = list(template["assets"])
        source.field_map = {}
        source.include_fields = []
    session.flush()
    audit.record(
        session, action="cmdb.source.template_applied", object_type="asset_source",
        object_id=source.id, object_label=source.slug,
        organization_id=source.organization_id, actor_id=actor_id, actor_label=actor_label,
        changes={"collections": outcome["collections"]["after"],
                 "fields": outcome["fields"]["after"],
                 "filters": {c: e["filter"] for c, e in template["assets"].items()},
                 "teams": (template["teams"] or {}).get("collection")},
    )
    return outcome


def remove(session: Session, source: AssetSource, *, actor_id: uuid.UUID | None,
           actor_label: str = "system") -> None:
    """Back to NetBox's own schema (collections are kept as they are)."""
    if source.netbox_template is None:
        return
    source.netbox_template = None
    session.flush()
    audit.record(
        session, action="cmdb.source.template_removed", object_type="asset_source",
        object_id=source.id, object_label=source.slug,
        organization_id=source.organization_id, actor_id=actor_id, actor_label=actor_label, changes={},
    )
