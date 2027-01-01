"""OSV advisories: the local store, the intel seam, range evaluation, online fill.

THE SEAM
--------
Matching reads advisories through ONE function, ``local_advisories(session,
packages)``. It asks, in order:

1. the threat-intelligence module, when it is installed and ON:
   ``veyrs.features.intel_plus.service.osv_lookup(session, packages)`` with
   ``packages = [{"ecosystem": "npm", "name": "lodash"}, ...]``, expected to
   return ``{"<ecosystem>:<name>": [<OSV JSON advisory>, ...]}`` (OSV schema
   https://ossf.github.io/osv-schema/). A missing module/function, the module
   being off, or any exception from it means "absent". intel answers only for
   the ecosystems its OSV source covers: a key present in the answer (even
   with no advisory) is intel's verdict, an absent key falls through to 2.;
2. otherwise this module's own global tables ``sbom_osv_advisories`` /
   ``sbom_osv_packages``, filled by ``import_osv()`` (an OSV export: one JSON
   advisory, a JSON array, JSON Lines, or a zip of JSON files such as the
   per-ecosystem ``all.zip``) and, only when a tenant switched ``osv_online``
   on, by ``query_online()`` (OSV ``/v1/querybatch`` then ``/v1/vulns/{id}``,
   through the trust store and the outbound guard).

Either way an advisory comes back as the same dict (see ``_as_result``), so
nothing downstream knows which source answered.
"""
from __future__ import annotations

import datetime as dt
import io
import json
import logging
import zipfile
from typing import Any, Iterable

from sqlalchemy import select, tuple_
from sqlalchemy.orm import Session

from ... import modules
from ...services import net_guard, trust_store
from ...services import outbound_proxy
from ...services.versions import compare
from .models import SbomOsvAdvisory, SbomOsvPackage
from .purl import normalize_name

log = logging.getLogger("veyrs.sbom.osv")

OSV_API = "https://api.osv.dev"
MAX_IMPORT_MEMBERS = 200_000
MAX_MEMBER_BYTES = 5 * 1024 * 1024
MAX_IMPORT_BYTES = 2 * 1024 * 1024 * 1024      # unpacked, all members
MAX_ONLINE_QUERIES = 1000
MAX_ONLINE_FETCHES = 500
SEVERITY_WORDS = {"LOW": "low", "MODERATE": "medium", "MEDIUM": "medium", "HIGH": "high",
                  "CRITICAL": "critical"}


class OsvError(ValueError):
    pass


def key(ecosystem: str | None, name: str | None) -> str:
    return f"{ecosystem}:{normalize_name(ecosystem, name)}"


# --------------------------------------------------------------------------
# advisory -> stored row
# --------------------------------------------------------------------------
def _ts(value: Any) -> dt.datetime | None:
    if not value:
        return None
    try:
        parsed = dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.timezone.utc)


def severity_of(adv: dict) -> tuple[str | None, float | None, str | None]:
    """(severity word, CVSS base score, vector) of an OSV advisory."""
    if str(adv.get("id", "")).startswith("MAL-"):
        return "critical", None, None
    vector = score = None
    for entry in adv.get("severity") or []:
        if not isinstance(entry, dict):
            continue
        if str(entry.get("type", "")).startswith("CVSS") and entry.get("score"):
            candidate = str(entry["score"])
            if candidate.startswith("CVSS:") or entry.get("type") == "CVSS_V2":
                try:
                    from ...engines import cvss

                    result = cvss.score(candidate)
                    if score is None or entry.get("type") in ("CVSS_V3", "CVSS_V4"):
                        vector, score = candidate, result.base_score
                except Exception:  # noqa: BLE001 - an unparseable vector is just absent
                    continue
    word = None
    dbs = adv.get("database_specific") or {}
    if isinstance(dbs, dict) and dbs.get("severity"):
        word = SEVERITY_WORDS.get(str(dbs["severity"]).upper())
    if word is None and score is not None:
        word = ("critical" if score >= 9 else "high" if score >= 7 else
                "medium" if score >= 4 else "low" if score > 0 else "informational")
    return word, score, vector


def store_advisory(session: Session, adv: dict, origin: str = "import") -> bool:
    """Upsert one OSV advisory. False if it is not an OSV record."""
    adv_id = adv.get("id") if isinstance(adv, dict) else None
    if not adv_id or not isinstance(adv.get("affected", []), list):
        return False
    word, score, vector = severity_of(adv)
    affected = []
    for entry in adv.get("affected") or []:
        pkg = (entry or {}).get("package") or {}
        if not pkg.get("ecosystem") or not pkg.get("name"):
            continue
        # Ecosystem names may carry a release ("Debian:12"); the package match
        # is on the base ecosystem, the release is kept for display.
        affected.append({"ecosystem": str(pkg["ecosystem"]), "name": str(pkg["name"]),
                         "purl": pkg.get("purl"), "ranges": entry.get("ranges") or [],
                         "versions": [str(v) for v in entry.get("versions") or []][:5000]})
    row = session.get(SbomOsvAdvisory, str(adv_id)[:120])
    if row is None:
        row = SbomOsvAdvisory(id=str(adv_id)[:120])
        session.add(row)
    row.aliases = [str(a) for a in adv.get("aliases") or []][:50]
    row.summary = (adv.get("summary") or None) and str(adv["summary"])[:2000]
    row.details = (adv.get("details") or None) and str(adv["details"])[:20000]
    row.severity, row.cvss_score, row.cvss_vector = word, score, vector
    row.affected = affected
    row.published, row.modified, row.withdrawn = (_ts(adv.get("published")), _ts(adv.get("modified")),
                                                  _ts(adv.get("withdrawn")))
    row.origin = origin
    row.fetched_at = dt.datetime.now(dt.timezone.utc)
    session.flush()
    wanted = {(a["ecosystem"].split(":")[0], normalize_name(a["ecosystem"].split(":")[0], a["name"]))
              for a in affected}
    existing = session.execute(select(SbomOsvPackage).where(SbomOsvPackage.advisory_id == row.id)).scalars().all()
    have = {(p.ecosystem, p.name): p for p in existing}
    for k, p in have.items():
        if k not in wanted:
            session.delete(p)
    for eco, name in wanted - set(have):
        session.add(SbomOsvPackage(advisory_id=row.id, ecosystem=eco[:60], name=(name or "")[:500]))
    return True


def _iter_documents(payload: bytes) -> Iterable[Any]:
    if payload[:2] == b"PK":
        try:
            archive = zipfile.ZipFile(io.BytesIO(payload))
        except zipfile.BadZipFile as exc:
            raise OsvError(f"not a valid zip archive: {exc}") from exc
        members = [m for m in archive.infolist() if not m.is_dir() and m.filename.endswith(".json")]
        if len(members) > MAX_IMPORT_MEMBERS:
            raise OsvError(f"the archive holds more than {MAX_IMPORT_MEMBERS} advisories")
        # zipfile never reads past the declared size, so the declared sizes can be trusted.
        if sum(m.file_size for m in members) > MAX_IMPORT_BYTES:
            raise OsvError(f"the archive unpacks to more than {MAX_IMPORT_BYTES} bytes; import one ecosystem at a time")
        for member in members:
            if member.file_size > MAX_MEMBER_BYTES:
                continue
            try:
                yield json.loads(archive.read(member).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                continue
        return
    text = payload.decode("utf-8-sig", errors="replace").strip()
    if not text:
        raise OsvError("empty file")
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        for line in text.splitlines():
            line = line.strip()
            if line:
                try:
                    yield json.loads(line)
                except json.JSONDecodeError as exc:
                    raise OsvError(f"invalid JSON Lines input: {exc}") from exc
        return
    if isinstance(doc, list):
        yield from doc
    elif isinstance(doc, dict) and isinstance(doc.get("vulns"), list):
        yield from doc["vulns"]
    else:
        yield doc


def import_osv(session: Session, payload: bytes, origin: str = "import") -> dict[str, int]:
    """Load an OSV export into the local store (installation-wide)."""
    stored = skipped = 0
    for doc in _iter_documents(payload):
        if isinstance(doc, dict) and store_advisory(session, doc, origin):
            stored += 1
        else:
            skipped += 1
    session.flush()
    return {"stored": stored, "skipped": skipped}


# --------------------------------------------------------------------------
# lookup (the seam)
# --------------------------------------------------------------------------
def _as_result(adv: dict | SbomOsvAdvisory, source: str) -> dict[str, Any]:
    if isinstance(adv, SbomOsvAdvisory):
        return {"id": adv.id, "aliases": list(adv.aliases or []), "summary": adv.summary,
                "severity": adv.severity, "cvss_score": adv.cvss_score, "cvss_vector": adv.cvss_vector,
                "affected": list(adv.affected or []), "withdrawn": adv.withdrawn is not None,
                "source": source}
    word, score, vector = severity_of(adv)
    affected = [{"ecosystem": ((a or {}).get("package") or {}).get("ecosystem"),
                 "name": ((a or {}).get("package") or {}).get("name"),
                 "ranges": (a or {}).get("ranges") or [], "versions": (a or {}).get("versions") or []}
                for a in adv.get("affected") or []]
    return {"id": adv.get("id"), "aliases": list(adv.get("aliases") or []), "summary": adv.get("summary"),
            "severity": word, "cvss_score": score, "cvss_vector": vector, "affected": affected,
            "withdrawn": bool(adv.get("withdrawn")), "source": source}


def _intel_lookup(session: Session, packages: list[dict]) -> dict[str, list[dict]] | None:
    try:
        if not modules.is_enabled("intel_plus"):
            return None
        from ..intel_plus import service as intel  # type: ignore[import-not-found]

        answer = intel.osv_lookup(session, packages)
    except (ImportError, AttributeError, KeyError):
        return None
    except Exception:  # noqa: BLE001 - a failing intel module must not break SBOM matching
        log.exception("intel OSV lookup failed; falling back to the local OSV store")
        return None
    if not isinstance(answer, dict):
        return None
    out: dict[str, list[dict]] = {}
    for k, advisories in answer.items():
        if isinstance(k, tuple) and len(k) == 2:
            k = key(k[0], k[1])
        out[str(k)] = [_as_result(a, "intel") for a in advisories or [] if isinstance(a, dict)]
    return out


def local_advisories(session: Session, packages: list[dict]) -> dict[str, list[dict]]:
    """Advisories per package, keyed ``key(ecosystem, name)``. See the module docstring."""
    wanted = {key(p["ecosystem"], p["name"]): (p["ecosystem"], normalize_name(p["ecosystem"], p["name"]))
              for p in packages if p.get("ecosystem") and p.get("name")}
    if not wanted:
        return {}
    intel = _intel_lookup(session, [{"ecosystem": e, "name": n} for e, n in wanted.values()]) or {}
    # intel answers for the ecosystems its OSV source covers (a present key, even
    # with no advisory); everything else comes from this module's own store.
    out: dict[str, list[dict]] = {k: intel[k] for k in wanted if k in intel}
    rest = {k: v for k, v in wanted.items() if k not in out}
    if not rest:
        return out
    out.update({k: [] for k in rest})
    pairs = list(set(rest.values()))
    for i in range(0, len(pairs), 500):
        chunk = pairs[i:i + 500]
        rows = session.execute(
            select(SbomOsvPackage.ecosystem, SbomOsvPackage.name, SbomOsvAdvisory)
            .join(SbomOsvAdvisory, SbomOsvAdvisory.id == SbomOsvPackage.advisory_id)
            .where(tuple_(SbomOsvPackage.ecosystem, SbomOsvPackage.name).in_(chunk))
        ).all()
        for eco, name, adv in rows:
            out.setdefault(key(eco, name), []).append(_as_result(adv, "osv"))
    return out


# --------------------------------------------------------------------------
# range evaluation (OSV schema "Evaluation")
# --------------------------------------------------------------------------
def _event_version(event: dict) -> tuple[str, str] | None:
    for kind in ("introduced", "fixed", "last_affected", "limit"):
        if kind in event and event[kind] is not None:
            return kind, str(event[kind])
    return None


def _cmp_key(version: str):  # noqa: ANN202
    import functools

    return functools.cmp_to_key(lambda a, b: -1 if a == "0" and b != "0" else
                                1 if b == "0" and a != "0" else compare(a, b))(version)


def affects(entry: dict, version: str | None) -> bool:
    """Does one OSV `affected[]` entry cover `version`? Unknown version -> False."""
    if not version:
        return False
    if version in (entry.get("versions") or []):
        return True
    for rng in entry.get("ranges") or []:
        if not isinstance(rng, dict) or rng.get("type") not in ("SEMVER", "ECOSYSTEM"):
            continue  # GIT ranges name commits, not versions
        events = [e for e in (_event_version(ev) for ev in rng.get("events") or [] if isinstance(ev, dict)) if e]
        events.sort(key=lambda e: _cmp_key(e[1]))
        vulnerable = False
        for kind, ev_version in events:
            if kind == "introduced":
                if ev_version == "0" or compare(version, ev_version) >= 0:
                    vulnerable = True
            elif kind in ("fixed", "limit"):
                if compare(version, ev_version) >= 0:
                    vulnerable = False
            elif kind == "last_affected":
                if compare(version, ev_version) > 0:
                    vulnerable = False
        if vulnerable:
            return True
    return False


def fixed_versions(entry: dict) -> list[str]:
    out: list[str] = []
    for rng in entry.get("ranges") or []:
        for ev in (rng or {}).get("events") or []:
            if isinstance(ev, dict) and ev.get("fixed"):
                out.append(str(ev["fixed"]))
    return sorted(set(out), key=_cmp_key)


def entries_for(advisory: dict, ecosystem: str, name: str) -> list[dict]:
    target = normalize_name(ecosystem, name)
    return [a for a in advisory.get("affected") or []
            if a.get("ecosystem") and str(a["ecosystem"]).split(":")[0] == ecosystem
            and normalize_name(ecosystem, a.get("name")) == target]


# --------------------------------------------------------------------------
# online fill (off unless a tenant enables `osv_online`)
# --------------------------------------------------------------------------
def _client(transport=None):  # noqa: ANN001, ANN202
    import httpx

    kwargs: dict[str, Any] = {"timeout": 20.0, "headers": {"User-Agent": "VEYRS-SBOM"}}
    if transport is not None:
        kwargs["transport"] = transport
    else:
        kwargs.update(outbound_proxy.client_kwargs(trust_store.httpx_verify(), guard=True))
    return httpx.Client(**kwargs)


def query_online(session: Session, packages: list[dict], *, transport=None) -> dict[str, int]:  # noqa: ANN001
    """OSV querybatch for `packages` ({purl} or {ecosystem,name,version}), then
    fetch every advisory not yet stored (or modified since) into the local store."""
    queries = []
    for p in packages[:MAX_ONLINE_QUERIES]:
        if p.get("purl"):
            queries.append({"package": {"purl": p["purl"]}})
        elif p.get("ecosystem") and p.get("name") and p.get("version"):
            queries.append({"package": {"ecosystem": p["ecosystem"], "name": p["name"]},
                            "version": p["version"]})
    if not queries:
        return {"queried": 0, "fetched": 0}
    net_guard.check_url(OSV_API + "/v1/querybatch")
    wanted: dict[str, str | None] = {}
    with _client(transport) as client:
        resp = client.post(OSV_API + "/v1/querybatch", json={"queries": queries})
        resp.raise_for_status()
        for result in (resp.json() or {}).get("results") or []:
            for vuln in (result or {}).get("vulns") or []:
                if vuln.get("id"):
                    wanted[str(vuln["id"])] = vuln.get("modified")
        fetched = 0
        for adv_id, modified in list(wanted.items())[:MAX_ONLINE_FETCHES]:
            row = session.get(SbomOsvAdvisory, adv_id)
            if row is not None and row.modified and modified and _ts(modified) and _ts(modified) <= row.modified:
                continue
            detail = client.get(f"{OSV_API}/v1/vulns/{adv_id}")
            if detail.status_code != 200:
                continue
            if store_advisory(session, detail.json(), origin="online"):
                fetched += 1
    session.flush()
    return {"queried": len(queries), "fetched": fetched, "referenced": len(wanted)}
