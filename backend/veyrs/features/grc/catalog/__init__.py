"""The GRC framework library: what the `grc` module adds to the compliance catalogue.

Two kinds of source, one shape:

* hand-written catalogues (`iso`, `cis`, `regulatory`) for documents whose text
  VEYRS may not redistribute -- identifiers plus our own descriptions;
* hand-written Swiss federal catalogues (`swiss`: ISA, CSO, Si001, FADP/DPO) --
  official numbering plus VEYRS English summaries and who each row binds;
* generated catalogues (`generated/*.json`) built by
  `scripts/grc-build-catalogs.py` from public machine-readable publications
  (NIST SP 800-53 Rev. 5 OSCAL, NIST CSF 2.0 CPRT, OWASP ASVS 4.0.3).

Every catalogue is a dict: slug, name, version, publisher, description,
source_url, licence_note, is_partial, official_control_count and `controls`
= [{ref, title, theme, parent, text, meta}]. `text` is the normative text and
is only ever set for public-domain or openly licensed sources.

MITRE ATT&CK is not a catalogue here: techniques are referenced by ID from
the mapping table (`mapping.CONCEPTS[*].attack`).
"""
from __future__ import annotations

import functools
import json
import pathlib
from typing import Any

GENERATED = pathlib.Path(__file__).resolve().parent / "generated"
GENERATED_SLUGS = ("nist-800-53", "nist-csf", "owasp-asvs")

#: Bump when any catalogue content changes: the seed job re-applies the
#: library only when the stored version differs.
LIBRARY_VERSION = "2026.12.1"


@functools.lru_cache(maxsize=None)
def _generated(slug: str) -> dict[str, Any]:
    return json.loads((GENERATED / f"{slug}.json").read_text(encoding="utf-8"))


def catalogues() -> list[dict[str, Any]]:
    from .cis import CIS_V8
    from .iso import ISO_27001, ISO_27002
    from .regulatory import DORA, GDPR, NIS2, PCI_DSS
    from .swiss import CSO, FADP, ISA, SI001

    return [ISO_27001, ISO_27002, _generated("nist-csf"), _generated("nist-800-53"),
            CIS_V8, _generated("owasp-asvs"), PCI_DSS, DORA, NIS2, GDPR,
            ISA, CSO, SI001, FADP]


def by_slug() -> dict[str, dict[str, Any]]:
    return {c["slug"]: c for c in catalogues()}


@functools.lru_cache(maxsize=None)
def control_meta() -> dict[tuple[str, str], dict[str, Any]]:
    """(slug, ref) -> meta, for attributes/IG levels/baselines shown by the API."""
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for cat in catalogues():
        for row in cat["controls"]:
            out[(cat["slug"], row["ref"])] = row.get("meta") or {}
    return out
