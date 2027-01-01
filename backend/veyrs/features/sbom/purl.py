"""Package URLs (https://github.com/package-url/purl-spec), parsed from the spec.

Only what the SBOM module needs: split a purl into type / namespace / name /
version / qualifiers / subpath, map its type to the OSV ecosystem, and spell
the package name the way OSV does for that ecosystem.
"""
from __future__ import annotations

import dataclasses
import re
from urllib.parse import quote, unquote


@dataclasses.dataclass(frozen=True)
class Purl:
    type: str
    namespace: str | None
    name: str
    version: str | None
    qualifiers: dict[str, str]
    subpath: str | None

    def without_version(self) -> str:
        ns = "/".join(quote(p, safe="") for p in self.namespace.split("/")) + "/" if self.namespace else ""
        return f"pkg:{self.type}/{ns}{quote(self.name, safe='')}"


#: purl type -> OSV ecosystem (https://ossf.github.io/osv-schema/#affectedpackage-field)
OSV_ECOSYSTEM = {
    "npm": "npm", "pypi": "PyPI", "maven": "Maven", "golang": "Go", "cargo": "crates.io",
    "gem": "RubyGems", "nuget": "NuGet", "composer": "Packagist", "hex": "Hex",
    "pub": "Pub", "swift": "SwiftURL", "cocoapods": "CocoaPods", "conan": "ConanCenter",
    "cran": "CRAN", "hackage": "Hackage", "deb": "Debian", "apk": "Alpine", "rpm": "Red Hat",
    "github": "GitHub Actions", "bitnami": "Bitnami",
}

_PEP503 = re.compile(r"[-_.]+")


def parse(value: str | None) -> Purl | None:
    """None for anything that is not a well-formed purl."""
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if not text.lower().startswith("pkg:"):
        return None
    text = text[4:].lstrip("/")
    subpath = None
    if "#" in text:
        text, subpath = text.split("#", 1)
        subpath = unquote(subpath.strip("/")) or None
    qualifiers: dict[str, str] = {}
    if "?" in text:
        text, query = text.split("?", 1)
        for pair in query.split("&"):
            if "=" in pair:
                key, val = pair.split("=", 1)
                if key and val:
                    qualifiers[key.lower()] = unquote(val)
    version = None
    if "@" in text:
        # The version separator is the LAST '@'; a scope '@' is %40-encoded.
        text, version = text.rsplit("@", 1)
        version = unquote(version) or None
    parts = [p for p in text.split("/") if p]
    if len(parts) < 2:
        return None
    ptype = parts[0].lower()
    name = unquote(parts[-1])
    namespace = "/".join(unquote(p) for p in parts[1:-1]) or None
    if not name:
        return None
    if ptype in ("pypi",):
        name = _PEP503.sub("-", name).lower()
    return Purl(ptype, namespace, name, version, qualifiers, subpath)


def ecosystem(p: Purl | None) -> str | None:
    if p is None:
        return None
    return OSV_ECOSYSTEM.get(p.type)


def package_name(p: Purl | None) -> str | None:
    """The package name as OSV spells it in the purl's ecosystem."""
    if p is None:
        return None
    if p.type == "maven":
        return f"{p.namespace}:{p.name}" if p.namespace else p.name
    if p.type == "npm":
        return f"{p.namespace}/{p.name}" if p.namespace else p.name
    if p.type == "pypi":
        return normalize_name("PyPI", p.name)
    if p.type in ("golang", "composer", "github", "swift"):
        return f"{p.namespace}/{p.name}" if p.namespace else p.name
    return p.name


def normalize_name(eco: str | None, name: str | None) -> str | None:
    """The comparison key of a package name within its ecosystem."""
    if name is None:
        return None
    if eco == "PyPI":
        return _PEP503.sub("-", name).lower()
    if eco in ("npm", "NuGet", "crates.io", "RubyGems", "Packagist"):
        return name.lower()
    return name
