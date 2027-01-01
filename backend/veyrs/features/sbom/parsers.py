"""SBOM document readers, written from the published specifications only.

* CycloneDX 1.4 / 1.5 / 1.6 -- JSON (``bomFormat: CycloneDX``) and XML
  (namespace ``http://cyclonedx.org/schema/bom/1.x``).
  https://cyclonedx.org/specification/overview/
* SPDX 2.2 / 2.3 -- JSON (``spdxVersion: SPDX-2.x``) and tag-value.
  https://spdx.github.io/spdx-spec/v2.3/

Every reader returns a ``ParsedSbom``: the document's components, the
dependency edges (parent -> child) and the validation outcome. Errors make the
document unusable (raised as ``SbomError`` with every error found, not the
first); warnings are kept on the stored version (a dependency that names an
unknown component is a warning: the graph is still useful without that edge).

XML is parsed with entity declarations refused (``services.xmlsafe``).
"""
from __future__ import annotations

import dataclasses
import json
import re
from typing import Any
from xml.etree import ElementTree

from ...services import xmlsafe

MAX_COMPONENTS = 50_000
MAX_DEPENDENCIES = 500_000
SUPPORTED_CYCLONEDX = ("1.4", "1.5", "1.6")
SUPPORTED_SPDX = ("SPDX-2.2", "SPDX-2.3")
FORMATS = ("cyclonedx-json", "cyclonedx-xml", "spdx-json", "spdx-tag")

#: SPDX checksum algorithm -> CycloneDX hash alg (the stored spelling).
HASH_ALG = {
    "SHA1": "SHA-1", "SHA224": "SHA-224", "SHA256": "SHA-256", "SHA384": "SHA-384",
    "SHA512": "SHA-512", "SHA3-256": "SHA3-256", "SHA3-384": "SHA3-384",
    "SHA3-512": "SHA3-512", "MD5": "MD5", "BLAKE2B-256": "BLAKE2b-256",
    "BLAKE2B-384": "BLAKE2b-384", "BLAKE2B-512": "BLAKE2b-512", "BLAKE3": "BLAKE3",
}
#: SPDX relationship -> direction of the dependency edge it states.
_FORWARD = {"DEPENDS_ON", "CONTAINS", "HAS_PREREQUISITE"}
_REVERSE_SUFFIX = "_DEPENDENCY_OF"
_REVERSE = {"DEPENDENCY_OF", "CONTAINED_BY", "PREREQUISITE_FOR"}


class SbomError(ValueError):
    """The document cannot be imported. ``errors`` lists every reason."""

    def __init__(self, errors: list[str], warnings: list[str] | None = None):
        self.errors = errors
        self.warnings = warnings or []
        super().__init__("; ".join(errors[:5]))


@dataclasses.dataclass
class ParsedSbom:
    format: str
    spec_version: str
    serial_number: str | None = None
    document_name: str | None = None
    root_ref: str | None = None
    metadata: dict[str, Any] = dataclasses.field(default_factory=dict)
    components: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    dependencies: list[tuple[str, str]] = dataclasses.field(default_factory=list)
    errors: list[str] = dataclasses.field(default_factory=list)
    warnings: list[str] = dataclasses.field(default_factory=list)

    def finish(self) -> "ParsedSbom":
        """Cross-checks every format shares, then raise if anything is fatal."""
        refs: set[str] = set()
        for comp in self.components:
            ref = comp["bom_ref"]
            if ref in refs:
                self.errors.append(f"duplicate component reference {ref!r}")
            refs.add(ref)
        if len(self.components) > MAX_COMPONENTS:
            self.errors.append(f"more than {MAX_COMPONENTS} components")
        if len(self.dependencies) > MAX_DEPENDENCIES:
            self.errors.append(f"more than {MAX_DEPENDENCIES} dependency edges")
        if self.root_ref and self.root_ref not in refs:
            self.warnings.append(f"the described root {self.root_ref!r} is not a component")
            self.root_ref = None
        kept: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()
        dangling = 0
        for parent, child in self.dependencies:
            if parent not in refs or child not in refs:
                dangling += 1
                if dangling <= 20:
                    missing = parent if parent not in refs else child
                    self.warnings.append(f"dependency names an unknown component {missing!r}")
                continue
            if parent == child or (parent, child) in seen:
                continue
            seen.add((parent, child))
            kept.append((parent, child))
        if dangling > 20:
            self.warnings.append(f"{dangling - 20} more dangling dependency references")
        self.dependencies = kept
        if self.errors:
            raise SbomError(self.errors, self.warnings)
        return self


def _clean(value: Any, limit: int = 500) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.upper() in ("NOASSERTION", "NONE"):
        return None
    return text[:limit]


def _synth_ref(comp: dict[str, Any], index: int) -> str:
    return (comp.get("purl") or
            "/".join(x for x in (comp.get("group"), comp.get("name")) if x) + (
                f"@{comp['version']}" if comp.get("version") else "") or f"component-{index}")


# --------------------------------------------------------------------------
# detection
# --------------------------------------------------------------------------
def detect(payload: bytes) -> str:
    head = payload[:4096].lstrip(b"\xef\xbb\xbf \t\r\n")
    if head.startswith(b"{"):
        window = payload[:200_000]
        if b'"bomFormat"' in window:
            return "cyclonedx-json"
        if b'"spdxVersion"' in window:
            return "spdx-json"
        raise SbomError(["JSON document is neither CycloneDX (bomFormat) nor SPDX (spdxVersion)"])
    if head.startswith(b"<"):
        if b"cyclonedx.org/schema/bom" in payload[:20_000]:
            return "cyclonedx-xml"
        raise SbomError(["XML document is not a CycloneDX BOM"])
    if b"SPDXVersion:" in payload[:20_000]:
        return "spdx-tag"
    raise SbomError(["unrecognised SBOM format (expected CycloneDX JSON/XML or SPDX JSON/tag-value)"])


def parse(payload: bytes, fmt: str | None = None) -> ParsedSbom:
    fmt = fmt or detect(payload)
    reader = {"cyclonedx-json": parse_cyclonedx_json, "cyclonedx-xml": parse_cyclonedx_xml,
              "spdx-json": parse_spdx_json, "spdx-tag": parse_spdx_tag}.get(fmt)
    if reader is None:
        raise SbomError([f"unknown format {fmt!r}; expected one of {', '.join(FORMATS)}"])
    return reader(payload).finish()


def _text(payload: bytes) -> str:
    try:
        return payload.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise SbomError(["the document is not UTF-8 text"]) from exc


def _json(payload: bytes) -> Any:
    try:
        return json.loads(_text(payload))
    except json.JSONDecodeError as exc:
        raise SbomError([f"invalid JSON: {exc}"]) from exc


# --------------------------------------------------------------------------
# CycloneDX JSON
# --------------------------------------------------------------------------
def _cdx_licenses(items: Any) -> str | None:
    if not isinstance(items, list):
        return None
    parts: list[str] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        if item.get("expression"):
            parts.append(str(item["expression"]).strip())
            continue
        lic = item.get("license") or {}
        if not isinstance(lic, dict):
            continue
        if lic.get("id"):
            parts.append(str(lic["id"]).strip())
        elif lic.get("name"):
            parts.append(license_ref(str(lic["name"])))
    parts = [p for p in parts if p]
    if not parts:
        return None
    if len(parts) == 1:
        return parts[0]
    # Several entries: every one applies (the conservative reading).
    return " AND ".join(f"({p})" if " " in p else p for p in parts)


def license_ref(name: str) -> str:
    """A free-text license name as an SPDX `LicenseRef-`, unless it IS an id."""
    from .licenses import known_id

    known = known_id(name)
    if known:
        return known
    return "LicenseRef-" + (re.sub(r"[^A-Za-z0-9.\-]+", "-", name).strip("-")[:80] or "unknown")


def _cdx_component(raw: dict, out: list[dict], errors: list[str], index_base: list[int],
                   is_root: bool = False, depth: int = 0) -> str | None:
    index_base[0] += 1
    name = _clean(raw.get("name"), 400)
    comp = {
        "type": _clean(raw.get("type"), 40) or "library",
        "name": name,
        "group": _clean(raw.get("group"), 400),
        "version": _clean(raw.get("version"), 200),
        "purl": _clean(raw.get("purl"), 4000),
        "cpe": _clean(raw.get("cpe"), 600),
        "supplier": _clean((raw.get("supplier") or {}).get("name") if isinstance(raw.get("supplier"), dict)
                           else None, 300) or _clean(raw.get("publisher"), 300),
        "scope": _clean(raw.get("scope"), 20),
        "hashes": [{"alg": str(h.get("alg")), "content": str(h.get("content")).lower()}
                   for h in (raw.get("hashes") or []) if isinstance(h, dict) and h.get("alg") and h.get("content")],
        "license": _cdx_licenses(raw.get("licenses")),
        "is_root": is_root,
    }
    if not name:
        errors.append(f"component #{index_base[0]} has no name")
        return None
    comp["bom_ref"] = (_clean(raw.get("bom-ref"), 500) or _synth_ref(comp, index_base[0]))
    out.append(comp)
    if depth < 20:
        for child in raw.get("components") or []:
            if isinstance(child, dict):
                _cdx_component(child, out, errors, index_base, depth=depth + 1)
    return comp["bom_ref"]


def parse_cyclonedx_json(payload: bytes) -> ParsedSbom:
    doc = _json(payload)
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        raise SbomError(["not a CycloneDX JSON document (bomFormat must be 'CycloneDX')"])
    spec = str(doc.get("specVersion") or "")
    result = ParsedSbom(format="cyclonedx-json", spec_version=spec,
                        serial_number=_clean(doc.get("serialNumber"), 200))
    if spec not in SUPPORTED_CYCLONEDX:
        result.errors.append(f"unsupported CycloneDX specVersion {spec!r}; supported: "
                             f"{', '.join(SUPPORTED_CYCLONEDX)}")
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    counter = [0]
    root = meta.get("component")
    if isinstance(root, dict):
        result.root_ref = _cdx_component(root, result.components, result.errors, counter, is_root=True)
        result.document_name = _clean(root.get("name"), 300)
    components = doc.get("components", [])
    if not isinstance(components, list):
        result.errors.append("'components' must be an array")
        components = []
    for raw in components:
        if isinstance(raw, dict):
            _cdx_component(raw, result.components, result.errors, counter)
        else:
            result.errors.append("a component entry is not an object")
    for dep in doc.get("dependencies") or []:
        if not isinstance(dep, dict) or not dep.get("ref"):
            result.warnings.append("a dependency entry has no 'ref'")
            continue
        for child in dep.get("dependsOn") or []:
            result.dependencies.append((str(dep["ref"]), str(child)))
    result.metadata = _cdx_meta(meta)
    return result


def _cdx_meta(meta: dict) -> dict:
    tools = meta.get("tools")
    names: list[str] = []
    if isinstance(tools, list):           # 1.4 form
        names = [" ".join(x for x in (t.get("vendor"), t.get("name"), t.get("version")) if x)
                 for t in tools if isinstance(t, dict)]
    elif isinstance(tools, dict):         # 1.5+ form
        for kind in ("components", "services"):
            names += [" ".join(x for x in (t.get("group"), t.get("name"), t.get("version")) if x)
                      for t in tools.get(kind) or [] if isinstance(t, dict)]
    return {"timestamp": _clean(meta.get("timestamp"), 60), "tools": [n for n in names if n][:20]}


# --------------------------------------------------------------------------
# CycloneDX XML
# --------------------------------------------------------------------------
_CDX_NS = re.compile(r"^\{http://cyclonedx\.org/schema/bom/(\d+\.\d+)\}bom$")


def parse_cyclonedx_xml(payload: bytes) -> ParsedSbom:
    text = _text(payload)
    try:
        xmlsafe.reject_entity_declarations(text)
    except xmlsafe.UnsafeXmlError as exc:
        raise SbomError([str(exc)]) from exc
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError as exc:
        raise SbomError([f"invalid XML: {exc}"]) from exc
    match = _CDX_NS.match(root.tag)
    if not match:
        raise SbomError([f"not a CycloneDX XML BOM (root element {root.tag!r})"])
    spec = match.group(1)
    ns = {"c": f"http://cyclonedx.org/schema/bom/{spec}"}
    result = ParsedSbom(format="cyclonedx-xml", spec_version=spec,
                        serial_number=_clean(root.get("serialNumber"), 200))
    if spec not in SUPPORTED_CYCLONEDX:
        result.errors.append(f"unsupported CycloneDX version {spec!r}; supported: "
                             f"{', '.join(SUPPORTED_CYCLONEDX)}")

    def text(el, path):  # noqa: ANN001, ANN202
        found = el.find(path, ns)
        return found.text.strip() if found is not None and found.text and found.text.strip() else None

    def to_dict(el) -> dict:  # noqa: ANN001
        lic_parts = []
        for lic in el.findall("c:licenses/*", ns):
            tag = lic.tag.split("}")[-1]
            if tag == "expression" and lic.text:
                lic_parts.append({"expression": lic.text.strip()})
            elif tag == "license":
                lid, lname = text(lic, "c:id"), text(lic, "c:name")
                lic_parts.append({"license": {"id": lid} if lid else {"name": lname}})
        return {
            "type": el.get("type"), "bom-ref": el.get("bom-ref"),
            "name": text(el, "c:name"), "group": text(el, "c:group"), "version": text(el, "c:version"),
            "purl": text(el, "c:purl"), "cpe": text(el, "c:cpe"), "scope": text(el, "c:scope"),
            "publisher": text(el, "c:publisher"),
            "supplier": {"name": text(el, "c:supplier/c:name")},
            "hashes": [{"alg": h.get("alg"), "content": (h.text or "").strip()}
                       for h in el.findall("c:hashes/c:hash", ns)],
            "licenses": lic_parts,
            "components": [to_dict(c) for c in el.findall("c:components/c:component", ns)],
        }

    counter = [0]
    meta_comp = root.find("c:metadata/c:component", ns)
    if meta_comp is not None:
        as_dict = to_dict(meta_comp)
        result.root_ref = _cdx_component(as_dict, result.components, result.errors, counter, is_root=True)
        result.document_name = _clean(as_dict.get("name"), 300)
    for el in root.findall("c:components/c:component", ns):
        _cdx_component(to_dict(el), result.components, result.errors, counter)
    for dep in root.findall("c:dependencies/c:dependency", ns):
        ref = dep.get("ref")
        if not ref:
            result.warnings.append("a dependency element has no 'ref'")
            continue
        for child in dep.findall("c:dependency", ns):
            if child.get("ref"):
                result.dependencies.append((ref, child.get("ref")))
    tools = [" ".join(x for x in (text(t, "c:vendor"), text(t, "c:name"), text(t, "c:version")) if x)
             for t in root.findall("c:metadata/c:tools/c:tool", ns)]
    tools += [" ".join(x for x in (text(t, "c:name"), text(t, "c:version")) if x)
              for t in root.findall("c:metadata/c:tools/c:components/c:component", ns)]
    result.metadata = {"timestamp": text(root, "c:metadata/c:timestamp"),
                       "tools": [t for t in tools if t][:20]}
    return result


# --------------------------------------------------------------------------
# SPDX (shared)
# --------------------------------------------------------------------------
def _spdx_supplier(value: Any) -> str | None:
    text = _clean(value, 300)
    if text and ":" in text and text.split(":", 1)[0] in ("Organization", "Person", "Tool"):
        text = text.split(":", 1)[1].strip()
        text = re.sub(r"\s*\([^)]*@[^)]*\)\s*$", "", text) or None   # drop "(email)"
    return text


def _spdx_license(concluded: Any, declared: Any) -> str | None:
    return _clean(concluded, 2000) or _clean(declared, 2000)


_PURPOSE_TYPE = {"APPLICATION": "application", "FRAMEWORK": "framework", "LIBRARY": "library",
                 "CONTAINER": "container", "OPERATING-SYSTEM": "operating-system",
                 "DEVICE": "device", "FIRMWARE": "firmware", "FILE": "file", "SOURCE": "library",
                 "ARCHIVE": "library", "INSTALL": "application", "OTHER": "library"}


def _spdx_edges(result: ParsedSbom, relationships: list[tuple[str, str, str]], describes: list[str]) -> None:
    for left, kind, right in relationships:
        kind = kind.upper()
        if kind == "DESCRIBES" and left == "SPDXRef-DOCUMENT":
            describes.append(right)
        elif kind == "DESCRIBED_BY" and right == "SPDXRef-DOCUMENT":
            describes.append(left)
        elif kind in _FORWARD:
            result.dependencies.append((left, right))
        elif kind in _REVERSE or kind.endswith(_REVERSE_SUFFIX):
            result.dependencies.append((right, left))
    refs = {c["bom_ref"] for c in result.components}
    roots = [d for d in describes if d in refs]
    if roots:
        result.root_ref = roots[0]
        for comp in result.components:
            if comp["bom_ref"] == roots[0]:
                comp["is_root"] = True
        # Other described packages hang off the first root.
        for extra in roots[1:]:
            result.dependencies.append((roots[0], extra))


def _spdx_component(spdxid: str | None, name: str | None, version: Any, supplier: Any,
                    concluded: Any, declared: Any, checksums: list[tuple[str, str]],
                    refs: list[tuple[str, str, str]], purpose: Any, result: ParsedSbom, index: int) -> None:
    if not spdxid:
        result.errors.append(f"package #{index} has no SPDXID")
        return
    if not _clean(name):
        result.errors.append(f"package {spdxid} has no name")
        return
    purl = cpe = None
    for category, rtype, locator in refs:
        category = category.upper().replace("_", "-")
        if rtype == "purl" and category in ("PACKAGE-MANAGER", "PACKAGE_MANAGER") and not purl:
            purl = locator
        elif rtype in ("cpe23Type", "cpe22Type") and category == "SECURITY" and not cpe:
            cpe = locator
    result.components.append({
        "bom_ref": spdxid[:500], "type": _PURPOSE_TYPE.get(str(purpose or "").upper(), "library"),
        "name": _clean(name, 400), "group": None, "version": _clean(version, 200),
        "purl": _clean(purl, 4000), "cpe": _clean(cpe, 600), "supplier": _spdx_supplier(supplier),
        "scope": None, "license": _spdx_license(concluded, declared), "is_root": False,
        "hashes": [{"alg": HASH_ALG.get(alg.upper(), alg.upper()), "content": value.lower()}
                   for alg, value in checksums if alg and value],
    })


def parse_spdx_json(payload: bytes) -> ParsedSbom:
    doc = _json(payload)
    if not isinstance(doc, dict) or "spdxVersion" not in doc:
        raise SbomError(["not an SPDX JSON document (no spdxVersion)"])
    spec = str(doc.get("spdxVersion"))
    result = ParsedSbom(format="spdx-json", spec_version=spec,
                        serial_number=_clean(doc.get("documentNamespace"), 200),
                        document_name=_clean(doc.get("name"), 300))
    if spec not in SUPPORTED_SPDX:
        result.errors.append(f"unsupported spdxVersion {spec!r}; supported: {', '.join(SUPPORTED_SPDX)}")
    if doc.get("SPDXID") != "SPDXRef-DOCUMENT":
        result.errors.append("the document SPDXID must be 'SPDXRef-DOCUMENT'")
    packages = doc.get("packages") or []
    if not isinstance(packages, list):
        result.errors.append("'packages' must be an array")
        packages = []
    for i, pkg in enumerate(packages, 1):
        if not isinstance(pkg, dict):
            result.errors.append(f"package #{i} is not an object")
            continue
        _spdx_component(
            pkg.get("SPDXID"), pkg.get("name"), pkg.get("versionInfo"), pkg.get("supplier"),
            pkg.get("licenseConcluded"), pkg.get("licenseDeclared"),
            [(str(c.get("algorithm") or ""), str(c.get("checksumValue") or ""))
             for c in pkg.get("checksums") or [] if isinstance(c, dict)],
            [(str(r.get("referenceCategory") or ""), str(r.get("referenceType") or ""),
              str(r.get("referenceLocator") or "")) for r in pkg.get("externalRefs") or []
             if isinstance(r, dict)],
            pkg.get("primaryPackagePurpose"), result, i)
    rels = [(str(r.get("spdxElementId") or ""), str(r.get("relationshipType") or ""),
             str(r.get("relatedSpdxElement") or ""))
            for r in doc.get("relationships") or [] if isinstance(r, dict)]
    _spdx_edges(result, rels, [str(x) for x in doc.get("documentDescribes") or []])
    info = doc.get("creationInfo") or {}
    result.metadata = {"timestamp": _clean(info.get("created"), 60),
                       "tools": [c.split(":", 1)[1].strip() for c in info.get("creators") or []
                                 if isinstance(c, str) and c.startswith("Tool:")][:20]}
    return result


_TAG_LINE = re.compile(r"^([A-Za-z][A-Za-z0-9]*):\s?(.*)$")


def parse_spdx_tag(payload: bytes) -> ParsedSbom:
    text = _text(payload)
    pairs: list[tuple[str, str]] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = _TAG_LINE.match(line)
        if not m:
            continue
        tag, value = m.group(1), m.group(2).strip()
        if value.startswith("<text>"):
            body = value[len("<text>"):]
            while "</text>" not in body and i < len(lines):
                body += "\n" + lines[i]
                i += 1
            value = body.split("</text>", 1)[0].strip()
        pairs.append((tag, value))

    doc: dict[str, str] = {}
    for k, v in pairs:
        if k == "PackageName":
            break
        if k in ("SPDXVersion", "DocumentName", "DocumentNamespace", "SPDXID"):
            doc.setdefault(k, v)
    spec = doc.get("SPDXVersion", "")
    result = ParsedSbom(format="spdx-tag", spec_version=spec,
                        serial_number=_clean(doc.get("DocumentNamespace"), 200),
                        document_name=_clean(doc.get("DocumentName"), 300))
    if spec not in SUPPORTED_SPDX:
        result.errors.append(f"unsupported SPDXVersion {spec!r}; supported: {', '.join(SUPPORTED_SPDX)}")
    if doc.get("SPDXID") != "SPDXRef-DOCUMENT":
        result.errors.append("the document SPDXID must be 'SPDXRef-DOCUMENT'")

    rels: list[tuple[str, str, str]] = []
    created = None
    tools: list[str] = []
    current: dict[str, Any] | None = None
    count = 0

    def flush() -> None:
        if current is not None:
            _spdx_component(current.get("SPDXID"), current.get("PackageName"),
                            current.get("PackageVersion"), current.get("PackageSupplier"),
                            current.get("PackageLicenseConcluded"), current.get("PackageLicenseDeclared"),
                            current["checksums"], current["refs"], current.get("PrimaryPackagePurpose"),
                            result, count)

    for tag, value in pairs:
        if tag == "PackageName":
            flush()
            count += 1
            current = {"PackageName": value, "checksums": [], "refs": []}
        elif tag in ("FileName", "SnippetSPDXID", "LicenseID"):
            flush()
            current = None
        elif tag == "Relationship":
            parts = value.split()
            if len(parts) >= 3:
                rels.append((parts[0], parts[1], parts[2]))
        elif tag == "Created":
            created = value
        elif tag == "Creator" and value.startswith("Tool:"):
            tools.append(value.split(":", 1)[1].strip())
        elif current is not None:
            if tag == "PackageChecksum" and ":" in value:
                alg, val = value.split(":", 1)
                current["checksums"].append((alg.strip(), val.strip()))
            elif tag == "ExternalRef":
                parts = value.split()
                if len(parts) >= 3:
                    current["refs"].append((parts[0], parts[1], parts[2]))
            elif tag not in current:
                current[tag] = value
    flush()
    _spdx_edges(result, rels, [])
    result.metadata = {"timestamp": created, "tools": tools[:20]}
    return result
