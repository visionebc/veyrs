"""Reading somebody else's asset inventory, and telling two of them apart.

    AssetSource -> ASSET_DRIVERS[driver] -> SourceRecord[] -> sync()
       (a row)      file | http_json | netbox     (no DB)    (the only writer)

The driver contract is the one `services/scanners.py` already established:
**drivers speak HTTP (or parse one uploaded file) and return records. They do
not touch the session, they do not create assets, and they never decide
scope.** Everything that writes is in `sync()` and `promote()`.

The drivers, and why they are not one
-------------------------------------
* **`file`** -- a CSV/TSV/JSON/XLSX export somebody produced from a CMDB and
  uploaded by hand. The only driver that works for a customer whose CMDB VEYRS
  will never be allowed to reach.
* **`http_json`** -- any JSON API, driven by a declared `field_map`. This is
  what "connect a generic CMDB" can honestly mean: there is no such thing as
  *the* CMDB API. ServiceNow exposes a Table API, GLPI its own REST, i-doit
  **JSON-RPC**; the auth, the pagination and every field name differ. So the
  operator brings the URL and declares which path is the hostname.
* **`netbox`** -- a dedicated driver, because NetBox's schema *is* known.
  Making an operator hand-map `primary_ip4.address` when we can read the
  OpenAPI ourselves would be ceremony, not configurability.
* **`satom`** -- the devices SATOM manages. SATOM sends the list and VEYRS keeps
  it on the source (`services/satom_fleet`); the driver only reads that list.

What a sync may not do
----------------------
It may not write to `assets`. It writes staging rows and links them to assets
it recognised. Copying values into the asset register is `promote()`, a
separate and explicit act -- which is the only reason two sources can be
compared at all (see `models/cmdb.py`).
"""
from __future__ import annotations

import contextlib
import csv
import dataclasses
import datetime as dt
import hashlib
import io
import ipaddress
import json
import logging
import re
import uuid
import zipfile
from typing import Any, Iterable, Sequence

from sqlalchemy import Integer, cast, delete, func, select
from sqlalchemy.dialects.postgresql import array
from sqlalchemy.orm import Session, defer
from sqlalchemy.orm.attributes import set_committed_value

from ..db import id_in
from ..models import Asset, AssetProduct, Cve, CveCpeMatch
from ..models.cmdb import (
    COMPARABLE_FIELDS, PROMOTABLE_FIELDS, SET_FIELDS, AssetSource, AssetSourceRecord,
    AssetSourceRun, MatchStatus, SourceRunStatus,
)
from ..models.assets import AssetType, Criticality, DataClassification, Environment, Exposure
from ..models.ticketing import OPEN_TICKET_STATES, Ticket
from ..models.vulnerability import OPEN_STATES, Finding
from ..security.secrets import SecretError, decrypt
from .sync_schedule import next_at
from urllib.parse import urlsplit

from . import audit, inventory, net_guard, synced_fields

log = logging.getLogger("veyrs.cmdb")

#: Ceiling on one uploaded export and on one pulled collection. A CMDB with
#: more hosts than this is real, but it is not something to discover inside a
#: request: the cap fails loudly instead of timing out halfway through.
MAX_RECORDS = 50_000
MAX_UPLOAD_BYTES = 64 * 1024 * 1024
MAX_XLSX_BYTES = 256 * 1024 * 1024     # a workbook is a zip: its size once unpacked
MAX_PAGES = 500
HTTP_TIMEOUT_S = 60
PAGE_SIZE = 200
#: Bounded sample of the rows a run refused, so "12 rejected" can be acted on.
MAX_REJECT_SAMPLES = 20

#: Fields whose value must be one of VEYRS's own enums. A value that is not is
#: kept (under `extra["unmapped"]`) and reported, never silently coerced: a
#: CMDB that says "PROD" and an import that guesses "production" agree by luck.
ENUM_FIELDS: dict[str, frozenset[str]] = {
    "asset_type": frozenset(m.value for m in AssetType),
    "criticality": frozenset(m.value for m in Criticality),
    "data_classification": frozenset(m.value for m in DataClassification),
    "exposure": frozenset(m.value for m in Exposure),
    "environment": frozenset(m.value for m in Environment),
}

#: Every normalised field a driver or a field_map may produce.
KNOWN_FIELDS: tuple[str, ...] = (
    "external_id", "name", "hostname", "fqdn", "serial", "asset_type",
    "operating_system", "os_version", "environment", "criticality", "exposure",
    "data_classification", "location", "owner_label", "team_label",
    "status_label", "ip_addresses", "mac_addresses", "tags",
)
LIST_FIELDS: frozenset[str] = frozenset({"ip_addresses", "mac_addresses", "tags"})


class CmdbError(RuntimeError):
    """A source could not be reached, authenticated, read or understood."""


@dataclasses.dataclass(frozen=True)
class SourceRecord:
    """One thing a source reported, before anything has been written."""

    external_key: str
    fields: dict[str, Any]
    raw: dict[str, Any]


@dataclasses.dataclass(frozen=True)
class SourceSpec:
    """Everything a driver needs, and nothing that touches the database."""

    driver: str
    base_url: str
    credentials: dict[str, Any]
    collections: list[str]
    field_map: dict[str, str]
    value_maps: dict[str, dict[str, str]]
    record_path: str | None = None
    verify_tls: bool = True
    timeout: int = HTTP_TIMEOUT_S
    #: Allowlist of normalised fields this source is permitted to report.
    #: **Empty means every field**, which is what every source did before the
    #: allowlist existed -- an operator who configures nothing keeps the old
    #: behaviour exactly.
    include_fields: tuple[str, ...] = ()
    #: Stop paging once this many records are held. A connection test lowers it
    #: to one page; a sync keeps the full cap.
    max_records: int = MAX_RECORDS
    #: NetBox template, asset part (0.66.0): {collection: {"filter", "fields"}}.
    #: None = NetBox's own schema plus `field_map`.
    template: dict[str, Any] | None = None
    #: Read this one record (0.109.0). A driver that cannot ask for one reads
    #: everything and `sync` keeps the one.
    only_key: str | None = None
    #: The list SATOM reported (0.131.0), `satom` only.
    catalog: list[dict[str, Any]] | None = None


# ---------------------------------------------------------------------------
# Normalisation
# ---------------------------------------------------------------------------
def dig(obj: Any, path: str) -> Any:
    """Read `a.b[0].c` out of parsed JSON.

    A tiny subset of JSONPath on purpose: an expression language in a config
    field is a debugging surface nobody signed up for, and every CMDB payload
    seen so far is reachable with dots and indices.
    """
    if not path:
        return None
    current = obj
    for part in path.split("."):
        if current is None:
            return None
        name, _, indices = part.partition("[")
        if name:
            current = current.get(name) if isinstance(current, dict) else None
        for index in re.findall(r"(\d+)", indices):
            if not isinstance(current, (list, tuple)):
                return None
            position = int(index)
            current = current[position] if position < len(current) else None
    return current


def _text(value: Any) -> str | None:
    if value is None or isinstance(value, (dict, list)):
        return None
    text = str(value).strip()
    return text or None


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        items = list(value)
    else:
        items = re.split(r"[,;\s]+", str(value))
    out: list[str] = []
    for item in items:
        if isinstance(item, dict):
            item = item.get("address") or item.get("name") or item.get("value")
        text = _text(item)
        if text and text not in out:
            out.append(text)
    return out


def _ip_list(value: Any) -> list[str]:
    """IPs, without the CIDR mask a network source almost always appends.

    `198.18.50.23/24` and `198.18.50.23` are the same host, and keeping both spellings
    makes every comparison between a network source and a CMDB read as a
    conflict on every row.
    """
    out: list[str] = []
    for item in _as_list(value):
        candidate = item.split("/")[0].strip()
        try:
            normalised = str(ipaddress.ip_address(candidate))
        except ValueError:
            continue
        if normalised not in out:
            out.append(normalised)
    return out


def _mac_list(value: Any) -> list[str]:
    out: list[str] = []
    for item in _as_list(value):
        digits = re.sub(r"[^0-9a-fA-F]", "", item)
        if len(digits) != 12:
            continue
        mac = ":".join(digits[i:i + 2] for i in range(0, 12, 2)).lower()
        if mac not in out:
            out.append(mac)
    return out


def normalize(
    row: dict[str, Any],
    field_map: dict[str, str],
    value_maps: dict[str, dict[str, str]],
) -> tuple[dict[str, Any], list[str]]:
    """Apply a tenant's mapping to one raw row.

    Returns the normalised fields and the list of complaints -- an enum value
    that does not exist, a mapped path that resolved to nothing. Complaints do
    NOT reject the row: an asset recorded with a missing environment is worth
    more than an asset that was dropped.
    """
    fields: dict[str, Any] = {}
    extra: dict[str, Any] = {}
    unmapped: dict[str, Any] = {}
    complaints: list[str] = []

    for target, path in (field_map or {}).items():
        if not path:
            continue
        raw_value = dig(row, path) if ("." in path or "[" in path) else row.get(path)
        if raw_value is None and path in row:
            raw_value = row[path]
        mapping = (value_maps or {}).get(target) or {}
        if mapping and _text(raw_value) is not None:
            key = str(raw_value).strip()
            raw_value = mapping.get(key, mapping.get(key.lower(), raw_value))

        if target == "ip_addresses":
            fields[target] = _ip_list(raw_value)
        elif target == "mac_addresses":
            fields[target] = _mac_list(raw_value)
        elif target == "tags":
            fields[target] = _as_list(raw_value)
        elif target in ENUM_FIELDS:
            text = (_text(raw_value) or "").lower().replace(" ", "_")
            if not text:
                continue
            if text in ENUM_FIELDS[target]:
                fields[target] = text
            else:
                unmapped[target] = _text(raw_value)
                complaints.append(f"{target} value {_text(raw_value)!r} is not a VEYRS "
                                  f"{target}; add it to this source's value_maps")
        elif target in KNOWN_FIELDS:
            text = _text(raw_value)
            if text is not None:
                fields[target] = text
        else:
            # `extra.vmid` -> extra["vmid"]. The prefix is how the operator
            # says "VEYRS has no field for this and I mean to keep it anyway";
            # the router refuses any other unknown target, so a typo cannot
            # arrive here and disappear into a blob.
            # A list (NetBox tags, say) is kept as its names, comma-joined.
            text = (", ".join(_as_list(raw_value)) or None) if isinstance(raw_value, list) \
                else _text(raw_value)
            if text is not None:
                extra[target.split(".", 1)[1] if target.startswith("extra.") else target] = text

    if extra:
        fields.setdefault("extra", {}).update(extra)
    if unmapped:
        fields.setdefault("extra", {})["unmapped"] = unmapped
    return fields, complaints


def apply_include_fields(
    fields: dict[str, Any], include: Sequence[str] | None
) -> dict[str, Any]:
    """Drop every normalised field this source was not asked to report.

    Applied to the driver's OUTPUT rather than inside each driver, so the three
    drivers cannot drift on what "the operator only wants these columns" means,
    and so a driver added later inherits it without knowing it exists.

    `extra` and `raw` survive: `raw` is the audit trail of what the source
    actually said, and dropping it would make a narrowed source impossible to
    debug against the source it came from. What the allowlist governs is what
    VEYRS *reports and promotes*, not what it saw.
    """
    if not include:
        return fields
    keep = {f for f in include if f in KNOWN_FIELDS}
    out = {k: v for k, v in fields.items() if k in keep or k == "extra"}
    return out


def narrow(records: Iterable[SourceRecord], spec: SourceSpec) -> list[SourceRecord]:
    """`apply_include_fields` over a whole fetch."""
    if not spec.include_fields:
        return list(records)
    return [
        dataclasses.replace(r, fields=apply_include_fields(r.fields, spec.include_fields))
        for r in records
    ]


def identity_of(fields: dict[str, Any]) -> tuple[str | None, list[str]]:
    """The key a record is grouped by, and every key it answers to.

    The group key is the FIRST rung available, so two sources that both know a
    serial group by it; the full list exists so a serial-keyed CMDB row and an
    IP-keyed network row can still find each other through a sibling.
    """
    keys: list[str] = []
    for prefix, value in (
        ("serial", _text(fields.get("serial"))),
        ("fqdn", (_text(fields.get("fqdn")) or "").lower() or None),
        ("hostname", (_text(fields.get("hostname")) or "").lower() or None),
    ):
        if value:
            keys.append(f"{prefix}:{value.lower()}")
    for address in fields.get("ip_addresses") or []:
        keys.append(f"ip:{address}")
    for mac in fields.get("mac_addresses") or []:
        keys.append(f"mac:{mac}")
    name = (_text(fields.get("name")) or "").lower()
    if name:
        keys.append(f"name:{name}")
    return (keys[0] if keys else None), keys


def _hash(fields: dict[str, Any]) -> str:
    payload = json.dumps(fields, sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------
def _client(spec: SourceSpec):
    """A configured httpx client, imported locally so `import veyrs` stays free
    of network libraries (same rule as services/scanners)."""
    import httpx

    from . import net_guard, outbound_proxy, trust_store
    try:
        net_guard.check_url(spec.base_url)
    except net_guard.OutboundBlocked as exc:
        raise CmdbError(f"outbound connection refused: {exc}") from None
    return httpx.Client(
        base_url=spec.base_url.rstrip("/"),
        **outbound_proxy.client_kwargs(trust_store.httpx_verify(spec.verify_tls), guard=True),
        timeout=spec.timeout,
        follow_redirects=False,
    )


def _check(response, what: str) -> None:
    if response.status_code in (401, 403):
        raise CmdbError(
            f"{what}: the source rejected these credentials (HTTP "
            f"{response.status_code}). The token may be rotated, or may not "
            f"have read permission on this collection."
        )
    if response.status_code >= 400:
        raise CmdbError(f"{what}: remote returned HTTP {response.status_code}")


def _json_body(response, what: str) -> Any:
    _check(response, what)
    try:
        return response.json()
    except ValueError as exc:
        raise CmdbError(f"{what}: remote returned a non-JSON body") from exc


def _auth_headers(credentials: dict[str, Any]) -> dict[str, str]:
    """Build the auth header the operator declared.

    `scheme` is explicit rather than sniffed: sending a bearer token to an API
    that wanted `Token ` fails as 401, and a 401 sends people to rotate a key
    that was never wrong.
    """
    scheme = str(credentials.get("scheme") or ("bearer" if credentials.get("token") else "")).lower()
    token = credentials.get("token") or credentials.get("api_key")
    if scheme == "bearer" and token:
        return {"Authorization": f"Bearer {token}"}
    if scheme == "token" and token:
        return {"Authorization": f"Token {token}"}
    if scheme == "header" and token:
        return {str(credentials.get("header_name") or "X-API-Key"): str(token)}
    if scheme == "basic":
        import base64

        pair = f"{credentials.get('username', '')}:{credentials.get('password', '')}"
        encoded = base64.b64encode(pair.encode("utf-8")).decode("ascii")
        return {"Authorization": f"Basic {encoded}"}
    if token:
        return {"Authorization": f"Bearer {token}"}
    return {}


# ---------------------------------------------------------------------------
# Drivers
# ---------------------------------------------------------------------------
class FileDriver:
    """A CMDB export somebody uploaded: CSV, TSV, JSON or XLSX."""

    driver = "file"
    credential_fields: tuple[str, ...] = ()
    needs_field_map = True
    default_base_url = ""

    def fetch(self, spec: SourceSpec) -> list[SourceRecord]:
        raise CmdbError(
            "this source is fed by upload: POST the export to "
            "/asset-sources/{id}/upload. VEYRS does not know where to fetch it."
        )

    # -- parsing ----------------------------------------------------------
    def rows(self, blob: bytes, filename: str | None, spec: SourceSpec) -> list[dict]:
        if len(blob) > MAX_UPLOAD_BYTES:
            raise CmdbError(f"export exceeds {MAX_UPLOAD_BYTES // (1024 * 1024)} MB")
        name = (filename or "").lower()
        if name.endswith(".xlsx") or blob[:2] == b"PK":
            return self._xlsx(blob)
        head = blob.lstrip()[:1]
        if name.endswith(".json") or head in (b"{", b"["):
            return self._json(blob, spec.record_path)
        return self._delimited(blob)

    def _delimited(self, blob: bytes) -> list[dict]:
        text = blob.decode("utf-8-sig", errors="replace")
        sample = text[:8192]
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
        except csv.Error:
            dialect = csv.excel
        reader = csv.DictReader(io.StringIO(text), dialect=dialect)
        if not reader.fieldnames:
            raise CmdbError("the export has no header row, so no column can be mapped")
        out: list[dict] = []
        for row in reader:
            out.append({(k or "").strip(): v for k, v in row.items() if k is not None})
            if len(out) >= MAX_RECORDS:
                break
        return out

    def _json(self, blob: bytes, record_path: str | None) -> list[dict]:
        try:
            body = json.loads(blob.decode("utf-8-sig", errors="replace"))
        except ValueError as exc:
            raise CmdbError(f"the export is not readable JSON: {exc}") from exc
        return _records_in(body, record_path)

    def _xlsx(self, blob: bytes) -> list[dict]:
        try:
            from openpyxl import load_workbook
        except ImportError as exc:  # pragma: no cover - dependency present in prod
            raise CmdbError("XLSX support needs openpyxl on the server") from exc
        try:
            with zipfile.ZipFile(io.BytesIO(blob)) as archive:
                unpacked = sum(m.file_size for m in archive.infolist())
        except zipfile.BadZipFile as exc:
            raise CmdbError(f"the export is not a readable XLSX workbook: {exc}") from exc
        if unpacked > MAX_XLSX_BYTES:
            raise CmdbError(f"the workbook unpacks to more than {MAX_XLSX_BYTES // (1024 * 1024)} MB; "
                            "export it as CSV instead")
        workbook = load_workbook(io.BytesIO(blob), read_only=True, data_only=True)
        sheet = workbook[workbook.sheetnames[0]]
        rows = sheet.iter_rows(values_only=True)
        try:
            header = [str(cell).strip() if cell is not None else "" for cell in next(rows)]
        except StopIteration:
            raise CmdbError("the workbook's first sheet is empty") from None
        out: list[dict] = []
        for row in rows:
            out.append({header[i]: row[i] for i in range(min(len(header), len(row)))
                        if header[i]})
            if len(out) >= MAX_RECORDS:
                break
        return out


class HttpJsonDriver:
    """Any JSON API, described by the operator rather than by VEYRS."""

    driver = "http_json"
    credential_fields = ("scheme", "token", "username", "password", "header_name")
    needs_field_map = True
    default_base_url = ""

    def fetch(self, spec: SourceSpec) -> list[SourceRecord]:
        if not spec.collections:
            raise CmdbError("this source has no collections configured, so it is inert")
        headers = _auth_headers(spec.credentials)
        out: list[SourceRecord] = []
        with _client(spec) as client:
            for path in spec.collections:
                out.extend(self._collection(client, spec, path, headers))
        return out

    def _collection(self, client, spec: SourceSpec, path: str,
                    headers: dict[str, str]) -> list[SourceRecord]:
        url = "/" + str(path).lstrip("/")
        params: dict[str, Any] = {}
        page_style = str(spec.credentials.get("page_style") or "next").lower()
        if page_style == "offset":
            params = {"limit": PAGE_SIZE, "offset": 0}
        out: list[SourceRecord] = []
        for _ in range(MAX_PAGES):
            body = _json_body(client.get(url, params=params, headers=headers),
                              f"reading {path}")
            rows = _records_in(body, spec.record_path)
            for index, row in enumerate(rows):
                record = _record_from_row(row, spec, collection=str(path),
                                          position=len(out) + index)
                if record is not None:
                    out.append(record)
            if len(out) >= spec.max_records:
                log.warning("cmdb: %s stopped at %d records", path, spec.max_records)
                break
            following = body.get("next") if isinstance(body, dict) else None
            if page_style == "offset":
                if len(rows) < PAGE_SIZE:
                    break
                params["offset"] = int(params["offset"]) + PAGE_SIZE
            elif following:
                following = str(following)
                # Credentials ride on every request of this client, so a `next`
                # link may only lead back to the configured origin.
                if urlsplit(following).netloc and not net_guard.same_origin(
                        spec.base_url, following):
                    raise CmdbError(
                        f"reading {path}: the source returned a pagination link to a "
                        "different origin; refusing to send credentials there")
                url, params = following, {}
            else:
                break
        return out


#: NetBox collection -> API path. A closed map rather than free text: a typo in
#: a path returns 404, and a 404 from a source an operator just configured
#: reads as "NetBox is down".
NETBOX_COLLECTIONS: dict[str, str] = {
    "dcim.devices": "/api/dcim/devices/",
    "virtualization.virtual-machines": "/api/virtualization/virtual-machines/",
}

#: 0.67.0: a NetBox source syncs exactly what its NetBox template names, read
#: page by page the way tools/netbox_explorer.py reads it (services/netbox_reader).
#: Without a template there is nothing to sync: the operator picks it in the
#: source form (or loads the file netbox-explorer.py saves) and saves.
NO_TEMPLATE = ("nothing is selected to sync from this NetBox source: Edit it, and under "
               "What to sync use a template or tick fields of a NetBox list (By API selection), "
               "then Save")


def _netbox_prefix(collection: str) -> str:
    """`dcim.devices` -> `dcim.device`: the external-key prefix of its records."""
    return collection.split(".")[0] + "." + ("device" if "dcim" in collection else "vm")


#: NetBox device role -> VEYRS asset type, used only when the template does not
#: map `asset_type` itself. Everything unlisted is `server` for a device and
#: `vm` for a virtual machine, which is what NetBox means by the endpoint.
NETBOX_ROLE_TYPES: dict[str, str] = {
    "firewall": "firewall", "router": "router", "switch": "switch",
    "access-switch": "switch", "core-switch": "switch", "load-balancer": "network_device",
    "access-point": "network_device", "wireless-ap": "network_device",
    "storage": "server", "server": "server", "workstation": "workstation",
    "laptop": "laptop", "printer": "iot", "camera": "iot", "pdu": "iot",
}


def netbox_record_fields(collection: str, row: dict, entry: dict[str, Any],
                         value_maps: dict[str, dict[str, str]] | None = None) -> dict[str, Any]:
    """One NetBox row as the template maps it: `{VEYRS field: NetBox path}`
    and nothing else, plus `asset_type` from the collection and the device
    role when the template does not name it."""
    fields, _ = normalize(row, entry.get("fields") or {}, value_maps or {})
    if "asset_type" not in fields:
        role = (_text(dig(row, "role.slug")) or _text(dig(row, "device_role.slug")) or "").lower()
        declared = {str(k).strip().lower(): v
                    for k, v in ((value_maps or {}).get("asset_type") or {}).items()}.get(role)
        fields["asset_type"] = (declared if declared in ENUM_FIELDS["asset_type"] else None) or (
            "vm" if "virtual" in collection else NETBOX_ROLE_TYPES.get(role, "server"))
    return fields


@contextlib.contextmanager
def netbox_signed_in(spec: SourceSpec):
    """(client, headers) for one NetBox conversation: a stored token as is, or a
    username + password exchanged for one read-only token, revoked at the end."""
    from .netbox_reader import auth_header

    token = _text(spec.credentials.get("token"))
    username = _text(spec.credentials.get("username"))
    password = str(spec.credentials.get("password") or "")
    if not token and not (username and password):
        raise CmdbError("NetBox needs an API token, or a username and password")
    with _client(spec) as client:
        # A token, when stored, wins: it is what the operator scoped.
        issued = None if token else netbox_provision(client, username, password)
        authorization = issued["authorization"] if issued else auth_header(token)
        headers = {"Authorization": authorization, "Accept": "application/json"}
        try:
            yield client, headers
        finally:
            if issued:
                netbox_revoke(client, issued, headers)


#: Ids per request when listing which records NetBox still has (brief rows).
NETBOX_ID_PAGE = 1000


def netbox_existing_keys(spec: SourceSpec, collections: Iterable[str]) -> set[str]:
    """The external keys of EVERY record NetBox has in `collections`, filter or
    not -- what tells a record a filter left out from one NetBox deleted."""
    import httpx

    from .netbox_reader import every_row

    keys: set[str] = set()
    try:
        with netbox_signed_in(spec) as (client, headers):
            for collection in collections:
                prefix = _netbox_prefix(collection)
                keys.update(f"{prefix}:{r.get('id')}" for r in every_row(
                    client, headers, spec.base_url, NETBOX_COLLECTIONS[collection],
                    page=NETBOX_ID_PAGE, extra=[("brief", "1")],
                    what=f"listing which NetBox {collection} still exist"))
    except httpx.HTTPError as exc:
        # Unreadable is not "nothing exists": the sync fails, marking nothing absent.
        raise unreachable(spec, exc) from exc
    return keys


def out_of_scope(session: Session, source: AssetSource, spec: SourceSpec,
                 seen: set[str]) -> set[str]:
    """Staged records a template run did not see but that are NOT gone: a filter
    left them out, or the template no longer reads their collection. They are
    left as they are instead of being marked absent."""
    if source.driver == "satom":        # still in SATOM, no longer selected
        return {d["key"] for d in spec.catalog or []} - seen
    if source.driver != "netbox" or not spec.template:
        return set()
    read = {_netbox_prefix(c) for c in spec.template}
    filtered = [c for c, e in spec.template.items() if e.get("filter")]
    # NetBox first: no transaction stays idle across the read.
    still = netbox_existing_keys(spec, filtered) if filtered else set()
    staged = session.execute(
        select(AssetSourceRecord.external_key).where(
            AssetSourceRecord.organization_id == source.organization_id,
            AssetSourceRecord.source_id == source.id,
            AssetSourceRecord.is_absent.is_(False),
        )
    ).scalars().all()
    return {k for k in staged if k not in seen
            and (k.split(":", 1)[0] not in read or k in still)}


class NetBoxDriver:
    """NetBox, read through the source's NetBox template (0.67.0)."""

    driver = "netbox"
    #: Either `token`, or `username` + `password`. NetBox has no per-request
    #: password auth: the pair is exchanged for a short-lived read-only token.
    credential_fields = ("token", "username", "password")
    needs_field_map = False
    default_base_url = ""

    def fetch(self, spec: SourceSpec) -> list[SourceRecord]:
        from .netbox_reader import every_row
        from .netbox_template import filter_params

        if not spec.template:
            raise CmdbError(NO_TEMPLATE)
        out: list[SourceRecord] = []
        with netbox_signed_in(spec) as (client, headers):
            for collection, entry in spec.template.items():
                if spec.collections and collection not in spec.collections:
                    continue   # a preview of one section
                prefix = _netbox_prefix(collection)
                params = filter_params(entry.get("filter"))
                if spec.only_key:
                    kind, _, number = spec.only_key.partition(":")
                    if kind != prefix:
                        continue
                    # The list, not `/<id>/`: same row shape as a full sync, same hash.
                    params = [*params, ("id", number)]
                for row in every_row(client, headers, spec.base_url, NETBOX_COLLECTIONS[collection],
                                     params, what=f"reading NetBox {collection}"):
                    key = f"{prefix}:{row.get('id')}"
                    if spec.only_key and key != spec.only_key:
                        continue   # the template's filter names ids too: NetBox ORs them
                    out.append(SourceRecord(
                        external_key=key,
                        fields=netbox_record_fields(collection, row, entry, spec.value_maps),
                        raw=row))
                    if len(out) >= spec.max_records:
                        return out
        return out

    def probe(self, spec: SourceSpec) -> dict[str, Any]:
        """Connection test: sign in, read ONE record of each templated collection."""
        from .netbox_reader import get_json
        from .netbox_template import filter_params

        if not spec.template:
            raise CmdbError(NO_TEMPLATE)
        found: list[dict[str, Any]] = []
        sample = None
        with netbox_signed_in(spec) as (client, headers):
            for collection, entry in spec.template.items():
                body = get_json(client, NETBOX_COLLECTIONS[collection], headers,
                                f"reading NetBox {collection}",
                                [*filter_params(entry.get("filter")), ("limit", 1)])
                rows = (body.get("results") if isinstance(body, dict) else body) or []
                count = body.get("count") if isinstance(body, dict) else None
                found.append({"collection": collection,
                              "count": count if isinstance(count, int) else len(rows)})
                if sample is None and rows:
                    sample = {"external_key": f"{_netbox_prefix(collection)}:{rows[0].get('id')}",
                              "fields": netbox_record_fields(collection, rows[0], entry,
                                                             spec.value_maps)}
        return {
            "ok": True,
            "auth": "token" if _text(spec.credentials.get("token")) else "username_password",
            "collections": found,
            "records": sum(c["count"] for c in found),
            "sample": sample,
        }


#: `dcim`, `dcim/devices`, `plugins/<plugin>/<list>`: what the browser may open.
NETBOX_BROWSE_PATH_RE = re.compile(r"^[a-z0-9_-]{1,60}(/[a-z0-9_-]{1,60}){0,2}$")
NETBOX_BROWSE_MAX_ROWS = 200
#: Nesting a field path may reach (`a.b[0].c` is 3); NetBox objects stop far sooner.
NETBOX_BROWSE_DEPTH = 8
#: Items of a list walked into (`tags[0]` .. `tags[9]`); the list itself is always a path.
NETBOX_BROWSE_LIST_ITEMS = 10


def netbox_field_paths(rows: list[dict]) -> list[dict[str, Any]]:
    """Every field path of `rows` (the explorer's Fields tab): up to three
    distinct examples, how many rows hold a value, and the JSON types seen, in
    NetBox's own order. Lists are walked too (`tags[0].name`); the list itself
    stays a path whose examples are its names comma-joined."""
    seen: dict[str, list] = {}

    def note(path: str, value: Any) -> None:
        entry = seen.setdefault(path, [[], 0, set()])
        entry[2].add("null" if value is None else type(value).__name__)
        text = (", ".join(_as_list(value)) or None) if isinstance(value, list) else _text(value)
        if text:
            entry[1] += 1
            if text[:120] not in entry[0] and len(entry[0]) < 3:
                entry[0].append(text[:120])

    def walk(value: Any, path: str, depth: int) -> None:
        if isinstance(value, dict) and value and depth < NETBOX_BROWSE_DEPTH:
            for key, child in value.items():
                walk(child, f"{path}.{key}" if path else str(key), depth + 1)
            return
        note(path, value)
        if isinstance(value, list) and depth < NETBOX_BROWSE_DEPTH:
            for i, item in enumerate(value[:NETBOX_BROWSE_LIST_ITEMS]):
                if isinstance(item, (dict, list)):
                    walk(item, f"{path}[{i}]", depth + 1)

    for row in rows:
        if isinstance(row, dict):
            walk(row, "", 0)
    return [{"path": p, "examples": ex, "filled": n, "types": sorted(t)}
            for p, (ex, n, t) in seen.items() if p]


def netbox_browse(spec: SourceSpec, path: str = "", query: str = "",
                  limit: int = 10) -> dict[str, Any]:
    """One level of the NetBox REST API, the way netbox-explorer.py shows it.

    `""` lists the apps (dcim, ipam, ...), `dcim` its endpoints, and an
    endpoint (`dcim/devices`) its first `limit` records matching `query`
    (NetBox's own filter syntax, sent as typed) with every field path they
    carry. One GET, `<list>?<filter>&limit=N`, nothing else added; writes nothing.
    """
    import httpx

    from .netbox_template import _filter_problems, filter_params

    path = (path or "").strip().strip("/")
    if path and not NETBOX_BROWSE_PATH_RE.match(path):
        raise CmdbError(f"not a NetBox API path: {path!r}")
    query = (query or "").strip()
    problems = _filter_problems("filter", query)
    if problems:
        raise CmdbError("; ".join(problems))
    limit = max(1, min(int(limit or 10), NETBOX_BROWSE_MAX_ROWS))
    url = "/api/" + (path + "/" if path else "")
    params = [*(filter_params(query) if path else []), ("limit", limit)]
    try:
        with netbox_signed_in(spec) as (client, headers):
            response = client.get(url, params=params, headers=headers)
            version = response.headers.get("API-Version")
            body = _json_body(response, f"reading NetBox {url}")
            netbox_version = None
            if not path:  # Connect names the NetBox, as the explorer's top bar does
                answer = client.get("/api/status/", headers=headers)
                try:  # optional: a NetBox that hides status still connects
                    netbox_version = answer.json().get("netbox-version") if answer.status_code == 200 else None
                except (ValueError, AttributeError):
                    netbox_version = None
    except httpx.HTTPError as exc:
        raise unreachable(spec, exc) from exc
    if isinstance(body, dict) and isinstance(body.get("results"), list):
        rows = [r for r in body["results"] if isinstance(r, dict)][:limit]
        key = path.replace("/", ".")
        return {"path": path, "kind": "list", "api_version": version,
                "count": body.get("count"), "list_key": key, "filter": query,
                "asset_collection": key if key in NETBOX_COLLECTIONS else None,
                "fields": netbox_field_paths(rows), "rows": rows}
    if isinstance(body, dict):
        children = [{"path": f"{path}/{name}" if path else str(name), "name": str(name)}
                    for name, link in body.items()
                    if isinstance(link, str) and link.startswith(("http://", "https://", "/"))]
        return {"path": path, "kind": "index", "api_version": version,
                "netbox_version": netbox_version, "children": children}
    raise CmdbError(f"reading NetBox {url}: the answer is not a NetBox API listing")


#: Lifetime of a token VEYRS provisions from a username and password. One sync
#: fits in it with room for clock skew, and a token whose clean-up failed is
#: dead within the hour instead of living on in NetBox.
NETBOX_ISSUED_TOKEN_TTL = dt.timedelta(minutes=30)
NETBOX_PROVISION_PATH = "/api/users/tokens/provision/"
NETBOX_TOKEN_PREFIX = "nbt_"


def netbox_provision(client, username: str, password: str) -> dict[str, Any]:
    """Exchange a NetBox username and password for a read-only token.

    NetBox (3.0+) has no other password route into its REST API: the
    non-authenticated provision endpoint checks the pair against its login
    backends and issues a token. It is requested read-only and expiring, so a
    token that outlives a crashed sync can neither write nor last.
    """
    expires = dt.datetime.now(dt.timezone.utc) + NETBOX_ISSUED_TOKEN_TTL
    payload = {
        "username": username,
        "password": password,
        "write_enabled": False,
        "expires": expires.isoformat(timespec="seconds"),
        "description": "VEYRS asset source (read-only, expires in 30 min)",
    }
    accept = {"Accept": "application/json"}
    response = client.post(NETBOX_PROVISION_PATH, json=payload, headers=accept)
    # NetBox 4.5+ issues v2 tokens, which need API_TOKEN_PEPPERS; an
    # installation that never set it can still issue a v1 token.
    if response.status_code == 400 and "API_TOKEN_PEPPERS" in response.text:
        response = client.post(NETBOX_PROVISION_PATH, json={**payload, "version": 1},
                               headers=accept)
    if response.status_code in (401, 403):
        raise CmdbError(
            f"NetBox rejected this username and password (HTTP {response.status_code}). "
            "NetBox checks them against its own login backends (local or LDAP): an "
            "account that only signs in through SSO has no password NetBox can "
            "check, so use an API token for it."
        )
    if response.status_code == 404:
        raise CmdbError(
            "this NetBox has no token provisioning endpoint (a username and password "
            "need NetBox 3.0 or later); use an API token"
        )
    if response.status_code == 400:
        raise CmdbError(f"NetBox refused to issue a token: {response.text[:300]}")
    body = _json_body(response, "signing in to NetBox")
    if not isinstance(body, dict):
        raise CmdbError("signing in to NetBox: the response is not a token")
    secret = _text(body.get("token")) or ""
    key = _text(body.get("key")) or ""
    if body.get("version") == 2:
        if not (key and secret):
            raise CmdbError("signing in to NetBox: the issued v2 token came back incomplete")
        authorization = f"Bearer {NETBOX_TOKEN_PREFIX}{key}.{secret}"
    else:
        # v1: NetBox 4.5+ returns the plaintext as `token`, older releases as `key`.
        secret = secret or key
        if not secret:
            raise CmdbError("signing in to NetBox: the response carries no token")
        authorization = f"Token {secret}"
    return {"id": body.get("id"), "authorization": authorization}


def netbox_revoke(client, issued: dict[str, Any], headers: dict[str, str]) -> None:
    """Delete a token `netbox_provision` issued. Best effort, never raises.

    Deleting a token needs `users.delete_token` in NetBox, which a read-only
    account usually lacks. The expiry is the guarantee; this only keeps the
    token list short when it is allowed, and must never mask the sync result.
    """
    token_id = issued.get("id")
    if not token_id:
        return
    try:
        response = client.delete(f"/api/users/tokens/{token_id}/", headers=headers)
    except Exception as exc:  # noqa: BLE001 -- clean-up only
        log.info("NetBox token %s not revoked (%s); it expires on its own", token_id, exc)
        return
    if response.status_code not in (200, 204, 404):
        log.info("NetBox token %s not revoked (HTTP %s); it expires on its own",
                 token_id, response.status_code)


#: What may be selected of a SATOM source: everything, one ADOM (its future devices
#: too) or one device.
SATOM_SELECTION_RE = re.compile(r"^(\*|adom:[a-z0-9_-]+|(appliance|server):[A-Za-z0-9_.-]+)$")
_DOTTED_VERSION = re.compile(r"\d+(?:\.\d+)+")


def satom_selected(catalog: Iterable[dict], selection: Iterable[str]) -> list[dict]:
    chosen = set(selection or ())
    return [d for d in catalog
            if "*" in chosen or f"adom:{d['adom']}" in chosen or d["key"] in chosen]


class SatomDriver:
    """The devices SATOM reported, narrowed to the ones selected here."""

    driver = "satom"
    credential_fields: tuple[str, ...] = ()
    needs_field_map = False
    default_base_url = ""

    def fetch(self, spec: SourceSpec) -> list[SourceRecord]:
        catalog = spec.catalog or []
        # Unlicensed VMs share one serial: a serial two devices have identifies neither.
        serials = [d["serial"] for d in catalog if d["serial"]]
        out = []
        for d in satom_selected(catalog, spec.collections):
            fields: dict[str, Any] = {
                "name": d["name"],
                "asset_type": {"linux": "server", "fortigate": "firewall"}.get(
                    d["adom"], "network_device"),
                "location": d["zone"],
                "operating_system": _FIRMWARE.get(d["adom"]),
                "extra": {k: d[k] for k in ("model", "firmware") if d[k]} | {"adom": d["adom_name"]},
            }
            if d["serial"] and serials.count(d["serial"]) == 1 and "UNLICENSED" not in d["serial"].upper():
                fields["serial"] = d["serial"]
            version = _DOTTED_VERSION.search(d["firmware"])
            if version and fields["operating_system"]:
                fields["os_version"] = version.group(0)
            if addresses := _ip_list(d["host"]):
                fields["ip_addresses"] = addresses
            elif d["host"]:
                fields["fqdn" if "." in d["host"] else "hostname"] = d["host"].lower()
            out.append(SourceRecord(external_key=d["key"], raw=d,
                                    fields={k: v for k, v in fields.items() if v}))
        return out[:spec.max_records]


ASSET_DRIVERS: dict[str, Any] = {
    "file": FileDriver(),
    "http_json": HttpJsonDriver(),
    "netbox": NetBoxDriver(),
    "satom": SatomDriver(),
}

DRIVER_LABELS = {
    "file": "CMDB export (CSV / TSV / JSON / XLSX upload)",
    "http_json": "Generic JSON API (declare the field mapping)",
    "netbox": "NetBox (DCIM / IPAM)",
    "satom": "SATOM (the devices it manages)",
}

#: Shown under the credential inputs, for drivers that take alternatives.
CREDENTIAL_HINTS = {
    "netbox": "Enter an API token, or a username and password. A password is "
              "exchanged on every run for a read-only NetBox token that expires "
              "within 30 minutes. NetBox accounts that sign in only through SSO "
              "have no password it can check: use a token for those. Saving "
              "replaces every stored credential, so type the username and "
              "password together.",
}


def fetch_records(driver: str, spec: SourceSpec) -> list[SourceRecord]:
    """Run a driver, turning a network failure into a `CmdbError`.

    Without this an unreachable host (no route, refused, timeout, TLS failure)
    escaped as a bare httpx exception: Test, Preview and Sync answered 500
    "internal server error" and the source kept no `last_error`, so the one
    fact the operator needed (the URL does not answer) was only in the log.
    """
    import httpx

    try:
        return ASSET_DRIVERS[driver].fetch(spec)
    except httpx.HTTPError as exc:
        raise unreachable(spec, exc) from exc


def unreachable(spec: SourceSpec, exc: Exception) -> CmdbError:
    """The one wording for "the source did not answer" (no route, refused, timeout, TLS)."""
    host = urlsplit(spec.base_url).netloc or spec.base_url
    return CmdbError(f"could not reach {host}: {exc or type(exc).__name__}. Check the base URL "
                     f"and that VEYRS can route to it.")


def describe_drivers() -> list[dict[str, Any]]:
    """What the console renders in the source form."""
    return [
        {
            "driver": key,
            "label": DRIVER_LABELS.get(key, key),
            "credential_fields": list(driver.credential_fields),
            "credential_hint": CREDENTIAL_HINTS.get(key),
            "needs_field_map": driver.needs_field_map,
            "is_upload": key == "file",
            "collections": sorted(NETBOX_COLLECTIONS) if key == "netbox" else None,
            "fields": list(KNOWN_FIELDS),
            # Every driver ACCEPTS a field map. Only some require one, and the
            # console has to be able to tell the two apart: a form that hides
            # the mapping whenever it is not mandatory is how the NetBox
            # custom fields stayed unreachable.
            "accepts_field_map": True,
            "field_map_is_override": not driver.needs_field_map,
        }
        for key, driver in sorted(ASSET_DRIVERS.items())
    ]


def _records_in(body: Any, record_path: str | None) -> list[dict]:
    if record_path:
        body = dig(body, record_path)
    if isinstance(body, dict):
        for key in ("results", "data", "items", "records", "value"):
            if isinstance(body.get(key), list):
                body = body[key]
                break
        else:
            body = [body]
    if not isinstance(body, list):
        raise CmdbError(
            "the response holds no array of records; set record_path to the "
            "path of the list (for example 'result.items')"
        )
    return [row for row in body if isinstance(row, dict)]


def _record_from_row(row: dict, spec: SourceSpec, *, collection: str,
                     position: int) -> SourceRecord | None:
    fields, _ = normalize(row, spec.field_map, spec.value_maps)
    key = _external_key(fields, collection=collection, position=position)
    if key is None:
        return None
    return SourceRecord(external_key=key, fields=fields, raw=row)


def _external_key(fields: dict[str, Any], *, collection: str,
                  position: int) -> str | None:
    """The source's own id, or the most stable thing the row carries.

    Falling back to the row NUMBER is deliberately refused: a re-export with
    one row inserted at the top would renumber every host and the next sync
    would report the entire estate as new and the entire estate as absent.
    """
    explicit = _text(fields.get("external_id"))
    if explicit:
        return f"{collection}:{explicit}" if collection else explicit
    identity, _ = identity_of(fields)
    if identity:
        return f"{collection}:{identity}" if collection else identity
    return None


# ---------------------------------------------------------------------------
# Source -> spec
# ---------------------------------------------------------------------------
def auto_promotes(source: AssetSource) -> bool:
    """0.68.0: a NetBox source has no promotion step -- what its template
    selects IS the asset register (owner: "en automático debe sincronizar").
    The same for the devices selected of SATOM."""
    return source.driver in ("netbox", "satom") or bool(source.auto_promote)


def creates_assets(source: AssetSource) -> bool:
    """A NetBox or SATOM record that matches no asset creates one (same 0.68.0 rule)."""
    return source.driver in ("netbox", "satom") or bool(source.promote_creates_assets)


def credentials_of(source: AssetSource) -> dict[str, Any]:
    """Decrypt this source's credentials, or fail loudly.

    Fails closed, exactly as `scanners.credentials_of` does: falling back to an
    unauthenticated request turns "the encryption key changed" into a 401 that
    reads as a rotated token.
    """
    if not source.credentials_enc:
        return {}
    try:
        raw = decrypt(source.credentials_enc)
    except SecretError as exc:
        raise CmdbError(
            "stored credentials cannot be decrypted with the current "
            "VEYRS_ENCRYPTION_KEY; re-enter them"
        ) from exc
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except ValueError as exc:
        raise CmdbError("stored credentials are not readable JSON") from exc
    return parsed if isinstance(parsed, dict) else {}


def spec_for(source: AssetSource) -> SourceSpec:
    driver = ASSET_DRIVERS.get(source.driver)
    if driver is None:
        raise CmdbError(f"unknown driver {source.driver!r}")
    base_url = (source.base_url or "").strip()
    if not base_url and source.driver not in ("file", "satom"):
        raise CmdbError("this source has no base URL")
    return SourceSpec(
        driver=source.driver,
        base_url=base_url,
        credentials=credentials_of(source),
        collections=list(source.collections or []),
        field_map=dict(source.field_map or {}),
        value_maps=dict(source.value_maps or {}),
        record_path=source.record_path,
        verify_tls=source.verify_tls,
        include_fields=tuple(source.include_fields or ()),
        template=(((getattr(source, "netbox_template", None) or {}).get("assets") or None)
                  if source.driver == "netbox" else None),
        catalog=(source.sync_state or {}).get("catalog") if source.driver == "satom" else None,
    )


def test_connection(source: AssetSource) -> dict[str, Any]:
    """Reachability check. Touches no VEYRS row. Fetches only the first page
    (`PAGE_SIZE` records) from the remote source, so `records` is a lower bound
    for the source's size, not its total."""
    if source.driver == "file":
        return {"ok": True, "detail": "upload-fed source; nothing to reach"}
    spec = dataclasses.replace(spec_for(source), max_records=PAGE_SIZE)
    probe = getattr(ASSET_DRIVERS.get(source.driver), "probe", None)
    if probe is not None:
        import httpx

        try:
            return probe(spec)
        except httpx.HTTPError as exc:   # same wording as fetch_records
            host = urlsplit(spec.base_url).netloc or spec.base_url
            raise CmdbError(
                f"could not reach {host}: {exc or type(exc).__name__}. Check the base URL "
                f"and that VEYRS can route to it."
            ) from exc
    records = narrow(fetch_records(source.driver, spec), spec)
    sample = records[0] if records else None
    return {
        "ok": True,
        "records": len(records),
        "sample": {"external_key": sample.external_key, "fields": sample.fields}
        if sample else None,
    }


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------
def resolve_asset(
    session: Session, organization_id: uuid.UUID, fields: dict[str, Any],
    match_order: Sequence[str],
) -> tuple[Asset | None, str | None]:
    """Walk the ladder and return the first asset that answers.

    Returns the rung as well: "why is this the same host" needs an answer an
    operator can disagree with, and `matched_by="hostname"` is one.
    """
    for rung in match_order or ():
        asset = None
        if rung == "external_id" and _text(fields.get("external_id")):
            asset = _first(session, organization_id,
                           Asset.external_id == _text(fields["external_id"]))
        elif rung == "serial" and _text(fields.get("serial")):
            asset = _first(session, organization_id,
                           Asset.attributes["serial"].astext == _text(fields["serial"]))
        elif rung == "fqdn" and _text(fields.get("fqdn")):
            asset = _first(session, organization_id,
                           func.lower(Asset.fqdn) == _text(fields["fqdn"]).lower())
        elif rung == "hostname" and _text(fields.get("hostname")):
            asset = _first(session, organization_id,
                           func.lower(Asset.hostname) == _text(fields["hostname"]).lower())
        elif rung == "ip":
            for address in fields.get("ip_addresses") or []:
                asset = _first(session, organization_id,
                               Asset.ip_addresses.contains([address]))
                if asset is not None:
                    break
        elif rung == "name" and _text(fields.get("name")):
            asset = _first(session, organization_id,
                           func.lower(Asset.name) == _text(fields["name"]).lower())
        if asset is not None:
            return asset, rung
    return None, None


def _first(session: Session, organization_id: uuid.UUID, predicate):
    return session.execute(
        select(Asset).where(
            Asset.organization_id == organization_id,
            Asset.deleted_at.is_(None),
            predicate,
        ).limit(1)
    ).scalars().first()


def _live_assets(session: Session, rows: Iterable[AssetSourceRecord]) -> set[uuid.UUID]:
    """The assets these records are linked to that still exist (0.110.1). A record whose
    asset is not here was linked to one deleted since."""
    ids = {row.asset_id for row in rows if row.asset_id is not None}
    return set(session.execute(select(Asset.id).where(
        id_in(Asset.id, ids), Asset.deleted_at.is_(None))).scalars()) if ids else set()


def _sibling(
    session: Session, organization_id: uuid.UUID, source_id: uuid.UUID,
    match_keys: Sequence[str],
) -> AssetSourceRecord | None:
    """A record from ANOTHER source that shares any key with this one."""
    if not match_keys:
        return None
    # `?|` (JSONB "has any of these top-level keys"), not `@>`: containment
    # would demand the sibling carry EVERY key this record does, which is
    # exactly the case that never happens between two different sources.
    return session.execute(
        select(AssetSourceRecord).where(
            AssetSourceRecord.organization_id == organization_id,
            AssetSourceRecord.source_id != source_id,
            AssetSourceRecord.match_keys.has_any(array(tuple(match_keys))),
        ).order_by(AssetSourceRecord.asset_id.is_(None)).limit(1)
    ).scalars().first()


# ---------------------------------------------------------------------------
# Sync -- the only writer
# ---------------------------------------------------------------------------
def _leave_transaction(session: Session) -> None:
    """Commit before a long network read, so no transaction is open during it.

    `db._harden_connection` sets `idle_in_transaction_session_timeout = 60s`
    on every connection. Reading a large NetBox takes minutes, and the request
    already holds a transaction (binding the tenant opens one): the server
    terminated it mid-read and the first query afterwards failed with
    `OperationalError` -- a 500 "internal_error" with no failed run recorded
    (0.62.0). The tenant is re-bound by the `after_begin` hook of
    `db.set_tenant` and `expire_on_commit=False` keeps loaded objects usable.
    Same rule as the NVD pager in `services.intelligence`.
    """
    if session.in_transaction():
        session.commit()


def sync(
    session: Session,
    source: AssetSource,
    *,
    records: Iterable[SourceRecord] | None = None,
    blob: bytes | None = None,
    filename: str | None = None,
    actor_id: uuid.UUID | None = None,
    dry_run: bool = False,
    mark_absent: bool | None = None,
    trigger: str = "manual",
    only_keys: Iterable[str] | None = None,
    include_fields: Sequence[str] | None = None,
) -> AssetSourceRun:
    """Read a source and write staging rows. Never writes to `assets`.

    `mark_absent` defaults to True for a pull driver and **False for an
    upload**: a connector reading a whole collection is making a statement
    about that collection, while an operator uploading a file may well have
    exported a filtered extract. Same reasoning as `close_absent` needing an
    engagement in the finding importers.

    `only_keys` restricts the run to the records an operator ticked in a
    preview; such a run never marks anything absent (leaving a host out of one
    import says nothing about whether it still exists). `include_fields`
    overrides the source allowlist for this run only.

    One key (0.109.0) is one device: NetBox is asked for that record alone, and
    the state of the SOURCE (last sync, last error) stays as it was, or the
    button on an asset would postpone the scheduled sync of all the others.
    """
    if not source.is_enabled:
        raise CmdbError(
            f"source {source.slug!r} is disabled. A source that reads the "
            f"moment it is saved is a connection nobody decided to make; "
            f"enable it first."
        )
    spec = spec_for(source)
    if include_fields is not None:
        spec = dataclasses.replace(spec, include_fields=tuple(include_fields))
    subset = set(only_keys) if only_keys is not None else None
    single = subset is not None and len(subset) == 1
    if single:
        spec = dataclasses.replace(spec, only_key=next(iter(subset)))
    is_upload = blob is not None
    if mark_absent is None:
        mark_absent = not is_upload
    if subset is not None:
        mark_absent = False

    # 0.62.0: read the remote BEFORE writing anything, with no transaction
    # open (`_leave_transaction`). The run row is created afterwards and
    # carries the time the read started; a failed read is still recorded.
    started = dt.datetime.now(dt.timezone.utc)
    fetched: list[SourceRecord] | None = None
    fetch_error: CmdbError | None = None
    keep: set[str] = set()
    if records is None and not is_upload:
        _leave_transaction(session)
        try:
            fetched = fetch_records(source.driver, spec)
            if mark_absent:
                # 0.66.0: what a template's filter left out is out of scope, not gone.
                keep = out_of_scope(session, source, spec, {r.external_key for r in fetched})
        except CmdbError as exc:
            fetch_error = exc

    # One sync of a source writes at a time: two at once (the schedule and a
    # person) would each create the assets that are new.
    if not dry_run and session.execute(
        select(AssetSource.id).where(AssetSource.id == source.id)
        .with_for_update(key_share=True, skip_locked=True)
    ).first() is None:
        raise CmdbError("another sync of this source is being saved; try again in a few minutes")

    run = AssetSourceRun(
        organization_id=source.organization_id,
        source_id=source.id,
        started_at=started,
        trigger=trigger,
        dry_run=dry_run,
        filename=filename,
        started_by_id=actor_id,
        status=(SourceRunStatus.PREVIEW if dry_run else SourceRunStatus.RUNNING).value,
    )
    # Column defaults are applied by the INSERT, and a dry run never issues
    # one: without this the first `run.records_seen += 1` is None + 1. The
    # preview and the commit must count identically or the preview is a lie.
    for counter in ("records_seen", "records_created", "records_updated",
                    "records_unchanged", "records_rejected", "assets_matched",
                    "assets_unmatched", "assets_promoted", "assets_created",
                    "records_absent", "size_bytes"):
        setattr(run, counter, 0)
    run.reject_reasons = {}
    run.reject_samples = []
    if not dry_run:
        session.add(run)
        session.flush()

    try:
        if records is None:
            if is_upload:
                run.size_bytes = len(blob)
                run.content_hash = hashlib.sha256(blob).hexdigest()
                rows = ASSET_DRIVERS["file"].rows(blob, filename, spec)
                records = []
                for position, row in enumerate(rows):
                    record = _record_from_row(row, spec, collection="", position=position)
                    if record is None:
                        _reject(run, "no identifier: the row carries no external id, "
                                     "serial, fqdn, hostname, IP or name", row)
                        continue
                    records.append(record)
            else:
                if fetch_error is not None:
                    raise fetch_error
                records = fetched
            records = narrow(records, spec)
        if subset is not None:
            records = [r for r in records if r.external_key in subset]
            if single and not records:
                raise CmdbError(
                    f"{source.name} did not return {spec.only_key}: it was deleted there, or what "
                    "this source selects no longer includes it. Nothing was changed")
        _ingest(session, source, run, list(records), dry_run=dry_run,
                mark_absent=mark_absent, actor_id=actor_id, keep=keep)
    except CmdbError as exc:
        run.status = SourceRunStatus.FAILED.value
        run.error = str(exc)
        run.finished_at = dt.datetime.now(dt.timezone.utc)
        if not dry_run:
            if not single:
                source.last_error = str(exc)
            session.flush()
        raise

    run.finished_at = dt.datetime.now(dt.timezone.utc)
    if not dry_run:
        run.status = SourceRunStatus.COMPLETE.value
        if not single:
            source.last_sync_at = run.finished_at
            source.last_error = None
            source.last_run_id = run.id
        if spec.template and subset is None:
            source.sync_state = {**(source.sync_state or {}), "out_of_scope": len(keep)}
        session.flush()
        audit.record(
            session, action="cmdb.source.synced", object_type="asset_source",
            object_id=source.id, object_label=source.slug,
            organization_id=source.organization_id, actor_id=actor_id,
            changes={"seen": run.records_seen, "created": run.records_created,
                     "updated": run.records_updated, "matched": run.assets_matched,
                     "unmatched": run.assets_unmatched, "absent": run.records_absent,
                     "promoted": run.assets_promoted,
                     "out_of_scope": len(keep) if spec.template else None,
                     "selected": len(subset) if subset is not None else None,
                     "record": spec.only_key,
                     "fields": list(spec.include_fields) or None},
        )
        # (0.75.0) a saved "field -> team" rule pairs the new devices too.
        synced_fields.reapply(session, source, actor_id=actor_id)
        # (0.77.0) the OS the source reports, matched against CVEs now.
        correlate_os_changes(session)
    return run


# ---------------------------------------------------------------------------
# Schedule (0.106.0): the hourly tick syncs the sources whose time has come
# ---------------------------------------------------------------------------
#: Ticks are 55-60 minutes apart: a source this close to its time runs now, not an hour late.
SCHEDULE_SLACK = dt.timedelta(minutes=10)


def is_inert(source: AssetSource) -> bool:
    """True when a sync would do nothing: no collections on a pull driver, no
    template with assets on NetBox, or no field map where one is required."""
    if source.driver == "netbox" and not (source.netbox_template or {}).get("assets"):
        return True
    needs_map = bool(getattr(ASSET_DRIVERS.get(source.driver), "needs_field_map", False))
    return (source.driver != "file" and not source.collections) or (needs_map and not source.field_map)


def next_sync_at(source: AssetSource) -> dt.datetime | None:
    """When the schedule syncs this source next; None when it never does.

    Counted from the last SUCCESSFUL sync, so a failed one is tried again on
    the next tick. A source that was just created or cleared counts from then:
    clearing it must not bring everything back minutes later. A SATOM source
    syncs when SATOM reports.
    """
    if (source.driver in ("file", "satom") or not source.is_enabled or not source.sync_interval_hours
            or is_inert(source)):
        return None
    return next_at(source.last_sync_at, source.updated_at, source.sync_interval_hours, source.last_error)


def run_due(now: dt.datetime | None = None) -> int:
    """`veyrs asset-sources sync-due`: sync every source whose time has come.

    A source that fails is recorded in its own log and on the source; it stops
    neither the others nor the tick (somebody's NetBox being down is not a
    fault of this installation).
    """
    from .. import modules
    from ..db import SessionLocal, set_tenant
    from ..models import Organization

    if not modules.is_enabled("cmdb"):
        print("asset sources: skipped (module switched off)")
        return 0
    limit = (now or dt.datetime.now(dt.timezone.utc)) + SCHEDULE_SLACK
    with SessionLocal() as session:
        orgs = session.execute(select(Organization.id, Organization.slug).where(
            Organization.is_active.is_(True))).all()
    for org_id, org_slug in orgs:
        with SessionLocal() as session:
            set_tenant(session, org_id)
            due = [s.id for s in session.execute(select(AssetSource).where(
                AssetSource.organization_id == org_id)
                .order_by(AssetSource.priority.desc(), AssetSource.slug)).scalars()
                if (at := next_sync_at(s)) is not None and at <= limit]
        for source_id in due:
            with SessionLocal() as session:
                set_tenant(session, org_id)
                source = session.get(AssetSource, source_id)
                if source is None:
                    continue
                started = dt.datetime.now(dt.timezone.utc)
                try:
                    run = sync(session, source, trigger="scheduled")
                    session.commit()
                    print(f"{org_slug}: {source.slug}: {run.records_seen} read, "
                          f"{run.records_created} new, {run.records_updated} changed")
                except Exception as exc:  # noqa: BLE001 - isolated per source
                    session.rollback()
                    if isinstance(exc, CmdbError):
                        why = str(exc)
                    else:
                        log.exception("scheduled sync of %s failed", source_id)
                        why = f"unexpected error ({type(exc).__name__}); the server log has the detail"
                    session.add(AssetSourceRun(
                        organization_id=org_id, source_id=source_id, trigger="scheduled",
                        status=SourceRunStatus.FAILED.value, error=why, started_at=started,
                        finished_at=dt.datetime.now(dt.timezone.utc)))
                    source.last_error = why
                    session.commit()
                    print(f"{org_slug}: {source.slug}: failed: {why}")
    return 0


#: Rows a preview returns. Its counts always cover the whole fetch.
PREVIEW_ROWS = 2000


def previewable_collections(source: AssetSource) -> list[str]:
    """The sections a preview may read: the closed list of the driver when it
    has one (NetBox), otherwise whatever the source is configured with."""
    if source.driver == "netbox":
        return list(NETBOX_COLLECTIONS)
    return list(source.collections or [])


def preview(
    session: Session,
    source: AssetSource,
    *,
    include_fields: Sequence[str] | None = None,
    collections: Sequence[str] | None = None,
) -> dict[str, Any]:
    """What a sync would stage, record by record. Writes nothing.

    Reads at most `PREVIEW_ROWS` records per collection (0.60.0): a preview is
    for deciding, and reading a 20,000-device NetBox to list 2,000 of them
    outlived the request timeout of the console. `collections` narrows the
    read to those sections; any section the driver knows may be previewed,
    configured or not. When the read stopped early, the counts cover what was
    read and nothing is reported absent.

    Each record comes back with EVERY field the source reported, so the
    operator can decide which to keep; its state (new / changed / unchanged)
    and the asset it would link to are computed exactly as `_ingest` would,
    with the narrowing the import will use (`include_fields`, or the source
    allowlist). Disabled sources may be previewed: reading is not importing.
    """
    if source.driver == "file":
        raise CmdbError("an upload-fed source is previewed by uploading with dry_run")
    spec = dataclasses.replace(spec_for(source), max_records=PREVIEW_ROWS)
    if include_fields is not None:
        spec = dataclasses.replace(spec, include_fields=tuple(include_fields))
    if collections:
        known = previewable_collections(source)
        unknown = [c for c in collections if c not in known]
        if unknown:
            raise CmdbError(f"unknown collections {unknown}; expected any of {known}")
        spec = dataclasses.replace(spec, collections=list(dict.fromkeys(collections)))
    _leave_transaction(session)   # 0.62.0: no transaction idle across the read
    fetched = fetch_records(source.driver, spec)
    per_section: dict[str, int] = {}
    for record in fetched:
        section = record.external_key.split(":", 1)[0]
        per_section[section] = per_section.get(section, 0) + 1
    whole_source = set(spec.collections) >= set(source.collections or ())
    complete = whole_source and all(n < PREVIEW_ROWS for n in per_section.values())
    # Before any query: no transaction stays idle across this NetBox read.
    keep = (out_of_scope(session, source, spec, {r.external_key for r in fetched})
            if complete else set())

    existing = {
        row.external_key: row
        for row in session.execute(
            select(AssetSourceRecord).where(
                AssetSourceRecord.organization_id == source.organization_id,
                AssetSourceRecord.source_id == source.id,
            )
        ).scalars()
    }
    live = _live_assets(session, existing.values())
    counts = {"new": 0, "changed": 0, "unchanged": 0, "duplicate": 0,
              "matched": 0, "unmatched": 0}
    coverage = {field: 0 for field in KNOWN_FIELDS}
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for record in fetched:
        if record.external_key in seen:
            counts["duplicate"] += 1
            continue
        seen.add(record.external_key)
        full = record.fields
        for field in KNOWN_FIELDS:
            if full.get(field) not in (None, "", []):
                coverage[field] += 1
        fields = apply_include_fields(full, spec.include_fields)
        digest = _hash({"fields": fields, "raw": record.raw})
        row = existing.get(record.external_key)
        asset = (session.get(Asset, row.asset_id)
                 if row is not None and row.asset_id in live else None)
        matched_by = row.matched_by if asset is not None else None
        lost = row is not None and row.asset_id is not None and asset is None
        if (row is not None and row.content_hash == digest and not row.is_absent
                and not lost):
            state = "unchanged"
        else:
            state = "new" if row is None else "changed"
            if asset is None:
                asset, matched_by = resolve_asset(
                    session, source.organization_id, fields, source.match_order or ())
            if asset is None:
                _, keys = identity_of(fields)
                sibling = _sibling(session, source.organization_id, source.id, keys)
                if sibling is not None and sibling.asset_id is not None:
                    asset = session.get(Asset, sibling.asset_id)
                    if asset is not None and asset.deleted_at is not None:
                        asset = None
                    matched_by = f"sibling:{sibling.source_id}"
        counts[state] += 1
        counts["matched" if asset is not None else "unmatched"] += 1
        if len(rows) < PREVIEW_ROWS:
            rows.append({
                "external_key": record.external_key,
                "state": state,
                "fields": {k: v for k, v in full.items() if k in KNOWN_FIELDS},
                "extra": sorted((full.get("extra") or {}).keys()),
                "asset": {"id": str(asset.id), "name": asset.name} if asset is not None else None,
                "matched_by": matched_by if asset is not None else None,
            })
    absent = (sum(1 for key, row in existing.items()
                  if key not in seen and not row.is_absent and key not in keep)
              if complete else 0)
    return {
        "total": len(seen),
        "complete": complete,
        "collections": list(spec.collections),
        "read_limit": PREVIEW_ROWS,
        "shown": len(rows),
        "truncated": len(seen) > len(rows),
        "counts": {**counts, "absent": absent, "out_of_scope": len(keep)},
        "template": bool(spec.template),
        "coverage": coverage,
        "include_fields": list(spec.include_fields),
        "auto_promote": auto_promotes(source),
        "records": rows,
    }


def _reject(run: AssetSourceRun, reason: str, row: Any) -> None:
    run.records_rejected += 1
    reasons = dict(run.reject_reasons or {})
    reasons[reason] = reasons.get(reason, 0) + 1
    run.reject_reasons = reasons
    samples = list(run.reject_samples or [])
    if len(samples) < MAX_REJECT_SAMPLES:
        samples.append({"reason": reason, "row": _truncate(row)})
        run.reject_samples = samples


def _truncate(row: Any) -> Any:
    text = json.dumps(row, default=str)[:800]
    try:
        return json.loads(text)
    except ValueError:
        return text


def _ingest(
    session: Session, source: AssetSource, run: AssetSourceRun,
    records: list[SourceRecord], *, dry_run: bool, mark_absent: bool,
    actor_id: uuid.UUID | None, keep: set[str] | frozenset = frozenset(),
) -> None:
    now = dt.datetime.now(dt.timezone.utc)
    seen_keys: set[str] = set()

    staged = select(AssetSourceRecord).where(
        AssetSourceRecord.organization_id == source.organization_id,
        AssetSourceRecord.source_id == source.id,
    )
    if len(records) == 1 and not mark_absent:   # one device: not the 20,000 beside it
        staged = staged.where(AssetSourceRecord.external_key == records[0].external_key)
    # Without `raw` (0.110.1): the run already holds what the source sent, and a second
    # copy of 20,000 NetBox devices is hundreds of MB.
    existing_rows = session.execute(staged.options(defer(AssetSourceRecord.raw))).scalars().all()
    existing = {row.external_key: row for row in existing_rows}
    live = _live_assets(session, existing_rows)

    from .background_jobs import checkpoint

    for record in records:
        run.records_seen += 1
        if run.records_seen % 250 == 1:
            checkpoint(f"staging records: {run.records_seen - 1:,} of {len(records):,}")
        if record.external_key in seen_keys:
            _reject(run, "duplicate external key within one export", record.raw)
            continue
        seen_keys.add(record.external_key)

        fields = dict(record.fields)
        identity, keys = identity_of(fields)
        digest = _hash({"fields": fields, "raw": record.raw})
        row = existing.get(record.external_key)

        # (0.110.1) A record keeps the asset it was linked to: matched again by name,
        # an asset renamed here got a duplicate. One whose asset was deleted here is
        # not "unchanged" when a person syncs: they are asking for it. The schedule
        # is not, or every deletion would be undone within a day.
        asset = (session.get(Asset, row.asset_id)
                 if row is not None and row.asset_id in live else None)
        matched_by = row.matched_by if asset is not None else None
        lost = row is not None and row.asset_id is not None and asset is None
        stays_deleted = lost and run.trigger == "scheduled"

        if (row is not None and row.content_hash == digest and not row.is_absent
                and (not lost or stays_deleted)):
            run.records_unchanged += 1
            if not dry_run:
                row.last_seen_at = now
                row.last_run_id = run.id
            if row.asset_id is not None:
                run.assets_matched += 1
                # (0.77.1) unchanged still installs the OS: records synced before 0.77.0 never did.
                if (not dry_run and auto_promotes(source)
                        and row.match_status != MatchStatus.IGNORED.value):
                    if asset is not None:
                        set_committed_value(row, "raw", record.raw)   # same hash, same value
                        install_os(session, asset, source, row)
            else:
                run.assets_unmatched += 1
            continue

        if asset is None:
            asset, matched_by = resolve_asset(
                session, source.organization_id, fields, source.match_order or ())
        if asset is None:
            sibling = _sibling(session, source.organization_id, source.id, keys)
            if sibling is not None and sibling.asset_id is not None:
                asset = session.get(Asset, sibling.asset_id)
                if asset is not None and asset.deleted_at is not None:
                    asset = None
                else:
                    matched_by = f"sibling:{sibling.source_id}"
            elif sibling is not None and sibling.identity_key:
                identity = sibling.identity_key
        stays_deleted = stays_deleted and asset is None

        if row is None:
            run.records_created += 1
        else:
            run.records_updated += 1
        if asset is not None:
            run.assets_matched += 1
        else:
            run.assets_unmatched += 1

        if dry_run:
            continue

        if row is None:
            row = AssetSourceRecord(
                organization_id=source.organization_id,
                source_id=source.id,
                external_key=record.external_key,
                first_seen_at=now,
            )
            session.add(row)
        for field in KNOWN_FIELDS:
            if field == "external_id":
                continue
            if field in fields:
                setattr(row, field, fields[field])
            elif field in LIST_FIELDS and getattr(row, field, None) is None:
                setattr(row, field, [])
        row.extra = dict(fields.get("extra") or {})
        row.raw = record.raw
        row.identity_key = identity
        row.match_keys = keys
        row.content_hash = digest
        row.last_seen_at = now
        row.last_run_id = run.id
        row.is_absent = False
        row.absent_since = None
        if row.match_status != MatchStatus.IGNORED.value and not stays_deleted:
            row.asset_id = asset.id if asset is not None else None
            row.matched_by = matched_by
            row.match_status = (MatchStatus.MATCHED if asset is not None
                                else MatchStatus.UNMATCHED).value
        session.flush()

        if (auto_promotes(source) and row.match_status != MatchStatus.IGNORED.value
                and not stays_deleted):
            created = promote_record(
                session, row, source, actor_id=actor_id,
                create_assets=creates_assets(source))
            if created is not None:
                run.assets_promoted += 1
                if created:
                    run.assets_created += 1

    if mark_absent:
        for key, row in existing.items():
            if key in seen_keys or row.is_absent or key in keep:
                continue
            run.records_absent += 1
            if not dry_run:
                row.is_absent = True
                row.absent_since = now
    if not dry_run:
        session.flush()


# ---------------------------------------------------------------------------
# Clear -- empty a source and keep its configuration (0.62.0)
# ---------------------------------------------------------------------------
def _created_assets(session: Session, source: AssetSource) -> tuple[list[Asset], int]:
    """Live assets this source created that no other source describes.

    Provenance is `assets.source == source.slug`, set once at birth by
    `promote_record`. An asset another source also describes (a record of
    that source points at it, or its `attributes.sources` names another feed)
    is kept: removing it would undo what that other source says. Assets a
    scanner, an agent or an operator created carry another `source` and never
    qualify. Returns (the assets, how many were kept as shared).
    """
    candidates = session.execute(select(Asset).where(
        Asset.organization_id == source.organization_id,
        Asset.source == source.slug,
        Asset.deleted_at.is_(None),
    )).scalars().all()
    if not candidates:
        return [], 0
    shared_ids = set(session.execute(select(AssetSourceRecord.asset_id).where(
        AssetSourceRecord.organization_id == source.organization_id,
        AssetSourceRecord.source_id != source.id,
        AssetSourceRecord.asset_id.in_([a.id for a in candidates]),
    )).scalars())
    own: list[Asset] = []
    shared = 0
    for asset in candidates:
        others = set(((asset.attributes or {}).get("sources") or {})) - {source.slug}
        if asset.id in shared_ids or others:
            shared += 1
        else:
            own.append(asset)
    return own, shared


def clear_summary(session: Session, source: AssetSource) -> dict[str, int]:
    """What clearing this source would remove. Writes nothing."""
    org = source.organization_id
    records = session.scalar(select(func.count()).select_from(AssetSourceRecord).where(
        AssetSourceRecord.organization_id == org,
        AssetSourceRecord.source_id == source.id)) or 0
    runs = session.scalar(select(func.count()).select_from(AssetSourceRun).where(
        AssetSourceRun.organization_id == org,
        AssetSourceRun.source_id == source.id)) or 0
    own, shared = _created_assets(session, source)
    ids = [a.id for a in own]
    open_findings = open_tickets = 0
    if ids:
        open_findings = session.scalar(select(func.count()).select_from(Finding).where(
            Finding.organization_id == org, Finding.asset_id.in_(ids),
            Finding.state.in_(sorted(OPEN_STATES)))) or 0
        open_tickets = session.scalar(select(func.count()).select_from(Ticket).where(
            Ticket.organization_id == org, Ticket.asset_id.in_(ids),
            Ticket.state.in_(sorted(OPEN_TICKET_STATES)))) or 0
    return {"records": int(records), "runs": int(runs), "assets": len(own),
            "assets_shared": shared, "open_findings": int(open_findings),
            "open_tickets": int(open_tickets)}


def clear(
    session: Session, source: AssetSource, *, delete_assets: bool = False,
    actor_id: uuid.UUID | None = None, actor_label: str = "system",
) -> dict[str, int]:
    """Remove what a source brought in; keep the source and its configuration.

    Always: its staged records and its run history. With `delete_assets`: the
    assets it created that no other source describes (`_created_assets`),
    soft-deleted exactly like Assets -> Delete (hidden and inactive; their
    findings and tickets close and stay as the record). The next sync starts
    from an empty staging area.
    """
    from . import correlation

    summary = clear_summary(session, source)
    org = source.organization_id
    deleted = 0
    if delete_assets:
        own, _ = _created_assets(session, source)
        now = dt.datetime.now(dt.timezone.utc)
        for asset in own:
            asset.deleted_at = now
            asset.is_active = False
            correlation.retire_asset(session, asset, actor_id=actor_id, actor_label=actor_label)
            audit.record(session, action="asset.delete", object_type="asset",
                         object_id=str(asset.id), object_label=asset.name,
                         organization_id=org, actor_id=actor_id, actor_label=actor_label,
                         changes={"name": asset.name, "cleared_source": source.slug})
        deleted = len(own)
    source.last_run_id = None
    source.last_sync_at = None
    source.last_error = None
    session.flush()
    session.execute(delete(AssetSourceRecord).where(
        AssetSourceRecord.organization_id == org,
        AssetSourceRecord.source_id == source.id,
    ).execution_options(synchronize_session=False))
    session.execute(delete(AssetSourceRun).where(
        AssetSourceRun.organization_id == org,
        AssetSourceRun.source_id == source.id,
    ).execution_options(synchronize_session=False))
    audit.record(session, action="cmdb.source.cleared", object_type="asset_source",
                 object_id=source.id, object_label=source.slug, organization_id=org,
                 actor_id=actor_id, actor_label=actor_label,
                 changes={"records": summary["records"], "runs": summary["runs"],
                          "delete_assets": delete_assets, "assets_deleted": deleted,
                          "assets_kept_shared": summary["assets_shared"]})
    session.flush()
    return {**summary, "assets_deleted": deleted}


# ---------------------------------------------------------------------------
# Promotion -- the only place staging becomes the asset register
# ---------------------------------------------------------------------------
def promote_record(
    session: Session, row: AssetSourceRecord, source: AssetSource, *,
    actor_id: uuid.UUID | None = None, create_assets: bool = False,
) -> bool | None:
    """Copy one record's facts into the asset register.

    Returns True if it created the asset, False if it updated one, None if it
    declined (nothing matched and `create_assets` is off). Declining is the
    normal case for a first import and is not an error: inventing assets is how
    an asset register stops meaning anything.
    """
    if row.match_status == MatchStatus.IGNORED.value:
        return None
    if row.asset_id is None and not create_assets:
        return None

    spec: dict[str, Any] = {}
    if row.asset_id is not None:
        asset = session.get(Asset, row.asset_id)
        if asset is None or asset.organization_id != source.organization_id:
            return None
    for field in PROMOTABLE_FIELDS:
        value = getattr(row, field, None)
        if value not in (None, "", []):
            spec[field] = value
    if not spec.get("name"):
        spec["name"] = row.name or row.hostname or row.fqdn
    if not spec.get("name"):
        return None
    # Route through the asset the record already resolved to, rather than
    # letting upsert_asset re-run its own ladder: the record's link is what an
    # operator reviewed in the comparative, and silently matching something
    # else here would promote into a host nobody agreed to.
    if row.asset_id is not None:
        asset = session.get(Asset, row.asset_id)
        created = False
        for field in PROMOTABLE_FIELDS:
            if field in spec and hasattr(asset, field):
                setattr(asset, field, spec[field])
    else:
        asset, created = inventory.upsert_asset(session, source.organization_id, spec)
        row.asset_id = asset.id
        row.match_status = MatchStatus.MATCHED.value
        row.matched_by = row.matched_by or "promotion"
    attributes = dict(asset.attributes or {})
    if row.serial:
        attributes["serial"] = row.serial
    sources = dict(attributes.get("sources") or {})
    sources[source.slug] = row.external_key
    attributes["sources"] = sources
    asset.attributes = attributes
    if created:
        # Provenance is set once, at birth. Rewriting it on every promotion
        # would make `assets.source` mean "whichever feed synced most
        # recently", which is not a fact about the asset.
        asset.source = source.slug
    asset.last_seen_at = row.last_seen_at or dt.datetime.now(dt.timezone.utc)
    install_os(session, asset, source, row)
    row.promoted_at = dt.datetime.now(dt.timezone.utc)
    row.promoted_by_id = actor_id
    session.flush()
    audit.record(
        session, action="cmdb.record.promoted", object_type="asset",
        object_id=asset.id, object_label=asset.name,
        organization_id=source.organization_id, actor_id=actor_id,
        changes={"source": source.slug, "external_key": row.external_key,
                 "created": created, **{k: str(v) for k, v in spec.items()}},
    )
    return created


#: session.info key: {organization_id: {product_id}} whose CMDB OS install moved.
_OS_CHANGED = "veyrs.cmdb_os_changed"


def install_os(session: Session, asset: Asset, source: AssetSource,
               row: AssetSourceRecord) -> None:
    """(0.77.0) The OS a source reports becomes installed software, so CVEs reach it.

    CVE correlation reads `asset_products` only; before this a NetBox
    `os_version` sat on the asset and no CVE could ever match it. One row per
    asset and source (`detected_by="cmdb:<slug>"`), replaced when the OS moves
    and removed when the source stops reporting one. Uses the RECORD's values,
    never the asset's (a scanner may have written those). A product a scanner
    or agent already reports on the asset is left to it: what was observed
    beats what was declared, and one product is one row.
    """
    from .advisories import _FIELD_VERSION, _split_os  # same split the advisory matcher uses

    name, embedded = _split_os(row.operating_system)
    hit = _FIELD_VERSION.search(row.os_version or "")
    version = hit.group(0) if hit else embedded
    raw = row.raw if isinstance(row.raw, dict) else {}
    if not version:
        # (0.77.1) the NetBox custom field, also when the template sent it to an extra column.
        custom = raw.get("custom_fields") if isinstance(raw.get("custom_fields"), dict) else {}
        hit = _FIELD_VERSION.search(str(custom.get("os_version") or ""))
        version = hit.group(0) if hit else None
    if not name and version:
        name = _device_type_product(session, raw)
    if name and not asset.operating_system:
        asset.operating_system = name
    if name and version and not asset.os_version:
        asset.os_version = version
    detected_by = f"cmdb:{source.slug}"

    def mine() -> set[tuple[uuid.UUID, str | None]]:
        return {(r.product_id, r.version) for r in session.execute(select(AssetProduct).where(
            AssetProduct.asset_id == asset.id,
            AssetProduct.detected_by == detected_by)).scalars()}

    before = mine()
    specs: list[dict[str, Any]] = []
    if name:
        product = inventory.resolve_identity(session, product=name, version=version).product
        observed = session.execute(select(AssetProduct.id).where(
            AssetProduct.asset_id == asset.id, AssetProduct.product_id == product.id,
            AssetProduct.detected_by != detected_by)).first()
        if observed is None:
            specs.append({"product": name, "version": version})
            # (0.106.0) `os_version` is not mapped, so promotion never moves the one on
            # the asset: after an upgrade it kept the first version it was given.
            if (version and not row.os_version
                    and _split_os(asset.operating_system)[0].lower() == name.lower()):
                asset.os_version = version
    inventory.install(session, asset, specs, detected_by=detected_by, replace=True,
                      source={"asset_source": source.slug})
    changed = {product_id for product_id, _ in before ^ mine()}
    if changed:
        session.info.setdefault(_OS_CHANGED, {}).setdefault(
            asset.organization_id, set()).update(changed)


#: (0.77.2) Appliance family (the device type minus its model, "FortiGate-101F") -> the
#: firmware the CVE dictionary names. Curated, not a generic model strip: "Catalyst
#: 9300" -> cisco:catalyst would raise findings against the wrong product.
_FIRMWARE = {"fortigate": "FortiOS", "fortiwifi": "FortiOS", "fortiweb": "FortiWeb",
             "fortianalyzer": "FortiAnalyzer", "fortimanager": "FortiManager",
             "fortimail": "FortiMail", "fortiadc": "FortiADC", "fortiproxy": "FortiProxy",
             "fortiauthenticator": "FortiAuthenticator"}
_FAMILY = re.compile(r"forti[a-z]+", re.I)


def _device_type_product(session: Session, raw: dict[str, Any]) -> str:
    """(0.77.1) An appliance NetBox gives no platform (a FortiWeb): the device type is the product.

    Only a name the CVE dictionary already cites, so a hardware model ("Catalyst
    9300") never becomes an invented product.
    """
    from .advisories import _split_os
    dtype = raw.get("device_type")
    if not isinstance(dtype, dict):
        return ""
    name = _split_os(dtype.get("display") or dtype.get("model"))[0]
    family = _FAMILY.match(name)
    name = _FIRMWARE.get(family.group(0).lower(), name) if family else name
    if not name:
        return ""
    hit, _ = inventory._by_evidence(session, name)
    if hit is None:
        return ""
    # A software/OS CPE some CVE calls vulnerable; hardware ("cisco:catalyst 9300", cpe:h) never.
    software = session.execute(select(CveCpeMatch.id).where(
        CveCpeMatch.product_id == hit.id, CveCpeMatch.vulnerable.is_(True),
        ~CveCpeMatch.cpe23.like("cpe:2.3:h:%")).limit(1)).first()
    return name if software is not None else ""


def correlate_os_changes(session: Session) -> dict[str, int]:
    """Re-match every CVE of the OS products `install_os` moved in this transaction.

    `close_missing` because an upgrade or a removed OS must close what it no
    longer explains, exactly as an intel refresh would.
    """
    from . import correlation, risk
    from .background_jobs import checkpoint

    totals = {"cves": 0, "created": 0, "updated": 0, "closed": 0}
    for organization_id, product_ids in (session.info.pop(_OS_CHANGED, None) or {}).items():
        cve_ids = session.execute(select(CveCpeMatch.cve_id).where(
            CveCpeMatch.product_id.in_(list(product_ids)),
            CveCpeMatch.vulnerable.is_(True)).distinct()).scalars().all()
        profile = risk.resolve_profile(session, organization_id)
        for position, cve_id in enumerate(cve_ids):
            if position % 50 == 0:
                checkpoint(f"matching CVEs to the synced OS: {position:,} of {len(cve_ids):,}")
            cve = session.get(Cve, cve_id)
            if cve is None:
                continue
            stats = correlation.correlate_cve(session, organization_id, cve,
                                              profile=profile, close_missing=True)
            totals["cves"] += 1
            for key in ("created", "updated", "closed"):
                totals[key] += stats[key]
        # (0.77.1) the last word a finished job shows; "550 of 563" read as a hang.
        checkpoint(f"matched {len(cve_ids):,} CVEs to the synced OS")
    return totals


def promote(
    session: Session, organization_id: uuid.UUID, record_ids: Sequence[uuid.UUID], *,
    actor_id: uuid.UUID | None = None, create_assets: bool = False,
) -> dict[str, Any]:
    """Promote a set of records, lowest `AssetSource.priority` last.

    Order matters and is the whole of phase-1 precedence: the lowest-priority
    number is applied LAST, so it is the one whose values survive. Reversing
    this is the difference between "NetBox owns the network facts" and "the
    last source to sync owns everything".
    """
    rows = session.execute(
        select(AssetSourceRecord, AssetSource)
        .join(AssetSource, AssetSourceRecord.source_id == AssetSource.id)
        .where(
            AssetSourceRecord.organization_id == organization_id,
            AssetSourceRecord.id.in_(list(record_ids)),
        )
    ).all()
    ordered = sorted(rows, key=lambda pair: -int(pair[1].priority or 100))
    promoted = created = declined = 0
    for row, source in ordered:
        outcome = promote_record(session, row, source, actor_id=actor_id,
                                 create_assets=create_assets)
        if outcome is None:
            declined += 1
        else:
            promoted += 1
            created += 1 if outcome else 0
    correlate_os_changes(session)
    return {"promoted": promoted, "created": created, "declined": declined,
            "requested": len(record_ids)}


# ---------------------------------------------------------------------------
# The comparative
# ---------------------------------------------------------------------------
def _comparable(field: str, value: Any) -> Any:
    if value in (None, "", []):
        return None
    if field in SET_FIELDS:
        return sorted({str(v).strip().lower() for v in value})
    return str(value).strip().lower()


def compare(
    session: Session, organization_id: uuid.UUID, *,
    source_ids: Sequence[uuid.UUID] | None = None,
    mode: str = "conflicts",
    include_absent: bool = False,
    limit: int = 100, offset: int = 0,
) -> dict[str, Any]:
    """What two or more sources say about the same thing, side by side.

    `mode`:
      * `conflicts` -- groups where two sources disagree on a comparable field.
      * `gaps`      -- groups a selected source does not know about at all.
      * `all`       -- every group.

    Grouping is by `asset_id` when the records resolved, and by `identity_key`
    when they did not. Both halves matter: an estate that has just connected
    two sources for the first time has no assets yet, and a comparative that
    could only compare promoted records would be empty exactly when it is most
    useful.
    """
    query = select(AssetSourceRecord, AssetSource).join(
        AssetSource, AssetSourceRecord.source_id == AssetSource.id
    ).where(
        AssetSourceRecord.organization_id == organization_id,
        AssetSourceRecord.match_status != MatchStatus.IGNORED.value,
    )
    if source_ids:
        query = query.where(AssetSourceRecord.source_id.in_(list(source_ids)))
    if not include_absent:
        query = query.where(AssetSourceRecord.is_absent.is_(False))
    rows = session.execute(query).all()

    selected: dict[uuid.UUID, AssetSource] = {}
    groups: dict[str, dict[str, Any]] = {}
    for record, source in rows:
        selected.setdefault(source.id, source)
        if record.asset_id is not None:
            key = f"asset:{record.asset_id}"
        elif record.identity_key:
            key = f"key:{record.identity_key}"
        else:
            key = f"record:{record.id}"
        group = groups.setdefault(key, {
            "key": key,
            "asset_id": record.asset_id,
            "label": None,
            "records": [],
        })
        group["label"] = group["label"] or (
            record.fqdn or record.hostname or record.name or record.serial
        )
        group["records"].append((record, source))

    source_slugs = {s.id: s.slug for s in selected.values()}
    out: list[dict[str, Any]] = []
    conflict_total = gap_total = 0
    for group in groups.values():
        by_source: dict[str, dict[str, Any]] = {}
        for record, source in group["records"]:
            by_source[source.slug] = {
                "record_id": str(record.id),
                "external_key": record.external_key,
                "matched_by": record.matched_by,
                "is_absent": record.is_absent,
                "promoted_at": record.promoted_at.isoformat() if record.promoted_at else None,
                "facts": {f: getattr(record, f, None) for f in COMPARABLE_FIELDS},
            }
        conflicts: dict[str, dict[str, Any]] = {}
        for field in COMPARABLE_FIELDS:
            stated = {
                slug: entry["facts"][field] for slug, entry in by_source.items()
                if _comparable(field, entry["facts"][field]) is not None
            }
            normalised = {_comparable(field, value) if field not in SET_FIELDS
                          else tuple(_comparable(field, value))
                          for value in stated.values()}
            if len(stated) > 1 and len(normalised) > 1:
                conflicts[field] = stated
        missing = sorted(slug for sid, slug in source_slugs.items()
                         if slug not in by_source)
        if conflicts:
            conflict_total += 1
        if missing:
            gap_total += 1
        if mode == "conflicts" and not conflicts:
            continue
        if mode == "gaps" and not missing:
            continue
        out.append({
            "key": group["key"],
            "asset_id": str(group["asset_id"]) if group["asset_id"] else None,
            "label": group["label"],
            "present_in": sorted(by_source),
            "missing_from": missing,
            "conflicts": conflicts,
            "sources": by_source,
        })

    out.sort(key=lambda g: (-len(g["conflicts"]), g["label"] or ""))
    return {
        "sources": [{"id": str(s.id), "slug": s.slug, "name": s.name,
                     "driver": s.driver, "priority": s.priority}
                    for s in sorted(selected.values(), key=lambda s: s.priority)],
        "total_groups": len(groups),
        "groups_with_conflicts": conflict_total,
        "groups_with_gaps": gap_total,
        "returned": len(out[offset:offset + limit]),
        "groups": out[offset:offset + limit],
    }


def summary(session: Session, organization_id: uuid.UUID) -> dict[str, Any]:
    """Counters the console leads with, per source."""
    rows = session.execute(
        select(
            AssetSource,
            func.count(AssetSourceRecord.id),
            func.count(AssetSourceRecord.asset_id),
            func.sum(cast(AssetSourceRecord.is_absent, Integer)),
        )
        .outerjoin(AssetSourceRecord, AssetSourceRecord.source_id == AssetSource.id)
        .where(AssetSource.organization_id == organization_id)
        .group_by(AssetSource.id)
        .order_by(AssetSource.priority, AssetSource.slug)
    ).all()
    return {
        "sources": [
            {
                "id": str(source.id), "slug": source.slug, "name": source.name,
                "driver": source.driver, "is_enabled": source.is_enabled,
                "priority": source.priority,
                "records": int(total or 0),
                "matched": int(matched or 0),
                "unmatched": int((total or 0) - (matched or 0)),
                "absent": int(absent or 0),
                "last_sync_at": source.last_sync_at.isoformat() if source.last_sync_at else None,
                "last_error": source.last_error,
            }
            for source, total, matched, absent in rows
        ]
    }
