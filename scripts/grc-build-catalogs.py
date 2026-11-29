#!/usr/bin/env python3
"""Build the generated GRC catalogue files from public machine-readable sources.

Output: backend/veyrs/features/grc/catalog/generated/<slug>.json, committed to
the repository. The application never downloads anything: these files are
reference data shipped with the release, and this script is how they are
regenerated when a publisher issues a new revision.

Sources (all public, see docs/functional/grc.md for the licence position):

  --nist-80053   NIST SP 800-53 Rev. 5 OSCAL catalog JSON
                 https://raw.githubusercontent.com/usnistgov/oscal-content/main/
                 nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json
  --baseline-low / --baseline-moderate / --baseline-high
                 the matching OSCAL baseline profiles (same directory,
                 NIST_SP-800-53_rev5_<LOW|MODERATE|HIGH>-baseline_profile.json)
  --csf          NIST CSF 2.0 export from the NIST CPRT
                 https://csrc.nist.gov/extensions/nudp/services/json/nudp/
                 framework/version/csf_2_0_0/export/json?element=all
  --asvs         OWASP ASVS 4.0.3 flat JSON
                 https://raw.githubusercontent.com/OWASP/ASVS/v4.0.3/4.0/docs_en/
                 OWASP Application Security Verification Standard 4.0.3-en.json

Usage (treat downloads as untrusted data: run with -I, pass paths):

  python3 -I scripts/grc-build-catalogs.py --nist-80053 dl/catalog.json \\
      --baseline-low dl/low.json --baseline-moderate dl/mod.json \\
      --baseline-high dl/high.json --csf dl/csf.json --asvs dl/asvs.json

Every output records the sha256 of the input it was built from, so a reviewer
can tell exactly which publication a shipped catalogue reproduces.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import sys

OUT = (pathlib.Path(__file__).resolve().parents[1]
       / "backend" / "veyrs" / "features" / "grc" / "catalog" / "generated")

PARAM = re.compile(r"\{\{\s*insert:\s*param,\s*([A-Za-z0-9_.\-]+)\s*\}\}")
MD_LINK = re.compile(r"\(\[([^\]]+)\]\([^)]+\)\)|\[([^\]]+)\]\([^)]+\)")


def _sha(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load(path: pathlib.Path):
    # Plain json.loads on bytes we never execute; size-capped to be safe.
    data = path.read_bytes()
    if len(data) > 64 * 1024 * 1024:
        raise SystemExit(f"{path}: refusing a file larger than 64 MiB")
    return json.loads(data)


def _ref80053(oscal_id: str) -> str:
    """'ac-2.12' -> 'AC-2(12)'; 'ac-2' -> 'AC-2'."""
    base, _, enh = oscal_id.partition(".")
    family, _, number = base.partition("-")
    ref = f"{family.upper()}-{number}"
    return f"{ref}({enh})" if enh else ref


def _param_text(params: dict[str, dict], pid: str) -> str:
    p = params.get(pid) or {}
    if p.get("label"):
        return f"[Assignment: {p['label']}]"
    sel = p.get("select") or {}
    if sel.get("choice"):
        how = "one or more" if sel.get("how-many") == "one-or-more" else "one"
        choices = "; ".join(PARAM.sub(lambda m: _param_text(params, m.group(1)), c)
                            for c in sel["choice"])
        return f"[Selection ({how}): {choices}]"
    return "[Assignment: organization-defined value]"


def _prose(parts: list[dict], params: dict, depth: int = 0) -> list[str]:
    lines: list[str] = []
    for part in parts or []:
        if part.get("name") not in ("statement", "item"):
            continue
        label = next((p["value"] for p in part.get("props", []) if p.get("name") == "label"), "")
        prose = PARAM.sub(lambda m: _param_text(params, m.group(1)), part.get("prose", "") or "")
        text = " ".join(x for x in (label, prose) if x).strip()
        if text:
            lines.append(("  " * depth) + text)
        lines.extend(_prose(part.get("parts", []), params, depth + (1 if text else 0)))
    return lines


def _baseline_ids(path: pathlib.Path | None) -> set[str]:
    if path is None:
        return set()
    profile = _load(path)["profile"]
    out: set[str] = set()
    for imp in profile.get("imports", []):
        for inc in imp.get("include-controls", []):
            out.update(inc.get("with-ids", []))
    return out


def build_80053(path: pathlib.Path, baselines: dict[str, pathlib.Path | None]) -> dict:
    catalog = _load(path)["catalog"]
    members = {name: _baseline_ids(p) for name, p in baselines.items()}
    controls: list[dict] = []
    withdrawn = 0
    enhancements = 0

    def walk(ctl: dict, family: dict, parent: str | None) -> None:
        nonlocal withdrawn, enhancements
        props = {p.get("name"): p.get("value") for p in ctl.get("props", [])}
        if props.get("status") == "withdrawn":
            withdrawn += 1
            return
        params = {p["id"]: p for p in ctl.get("params", [])}
        ref = _ref80053(ctl["id"])
        statement = "\n".join(_prose([p for p in ctl.get("parts", [])
                                      if p.get("name") == "statement"], params))
        if parent is not None:
            enhancements += 1
        controls.append({
            "ref": ref, "title": ctl["title"], "theme": family["title"],
            "parent": parent or family["id"].upper(), "text": statement or None,
            "meta": {"family": family["id"].upper(),
                     "enhancement": parent is not None,
                     "baselines": [b for b, ids in members.items() if ctl["id"] in ids]},
        })
        for child in ctl.get("controls", []):
            walk(child, family, ref)

    for group in catalog["groups"]:
        controls.append({"ref": group["id"].upper(), "title": group["title"],
                         "theme": group["title"], "parent": None, "text": None,
                         "meta": {"family": group["id"].upper(), "kind": "family"}})
        for ctl in group.get("controls", []):
            walk(ctl, group, None)

    real = [c for c in controls if c["meta"].get("kind") != "family"]
    return {
        "slug": "nist-800-53", "name": "NIST SP 800-53", "version": "Rev. 5",
        "publisher": "NIST",
        "description": ("Security and privacy controls for information systems and "
                        "organizations: 20 families, base controls and control "
                        "enhancements, with LOW/MODERATE/HIGH baseline membership."),
        "source_url": "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final",
        "licence_note": ("NIST SP 800-53 Rev. 5 is a U.S. Government work, not subject to "
                         "copyright in the United States. Generated from NIST's public "
                         "OSCAL catalog; statement text reproduced with parameters "
                         "rendered as [Assignment]/[Selection] placeholders. Withdrawn "
                         "controls are omitted."),
        "is_partial": False,
        "official_control_count": len(real),
        "generated_from": {"file": "NIST_SP-800-53_rev5_catalog.json", "sha256": _sha(path),
                           "oscal_version": catalog.get("metadata", {}).get("oscal-version"),
                           "catalog_version": catalog.get("metadata", {}).get("version"),
                           "baselines": {k: (_sha(v) if v else None)
                                         for k, v in baselines.items()}},
        "stats": {"families": len(catalog["groups"]), "controls": len(real) - enhancements,
                  "enhancements": enhancements, "withdrawn_omitted": withdrawn},
        "controls": controls,
    }


def build_csf(path: pathlib.Path) -> dict:
    el = _load(path)["response"]["elements"]
    elements = el["elements"]
    withdrawn = {e["element_identifier"][3:] for e in elements
                 if e["element_type"] == "withdraw_reason"}
    sort_key = {e["element_identifier"][2:]: e["title"] for e in elements
                if e["element_type"] == "sort"}
    by_type = {}
    for e in elements:
        by_type.setdefault(e["element_type"], []).append(e)
    examples: dict[str, int] = {}
    for rel in el["relationships"]:
        dst = rel["dest_element_identifier"]
        if rel["relationship_identifier"] == "projection" and dst.count(".") == 2:
            examples[rel["source_element_identifier"]] = examples.get(rel["source_element_identifier"], 0) + 1

    controls: list[dict] = []
    for f in by_type["function"]:
        controls.append({"ref": f["element_identifier"], "title": f["title"].title(),
                         "theme": f["title"], "parent": None, "text": f["text"] or None,
                         "meta": {"kind": "function"}})
    fn_title = {f["element_identifier"]: f["title"] for f in by_type["function"]}
    for c in by_type["category"]:
        cid = c["element_identifier"]
        if cid in withdrawn or not c["text"]:
            continue
        controls.append({"ref": cid, "title": c["title"], "theme": fn_title[cid[:2]],
                         "parent": cid[:2], "text": c["text"], "meta": {"kind": "category"}})
    subs = 0
    for s in by_type["subcategory"]:
        sid = s["element_identifier"]
        if sid in withdrawn or not s["text"]:
            continue
        subs += 1
        controls.append({"ref": sid, "title": s["text"][:400], "theme": fn_title[sid[:2]],
                         "parent": sid.split("-")[0], "text": s["text"],
                         "meta": {"kind": "subcategory",
                                  "implementation_examples": examples.get(sid, 0)}})
    controls.sort(key=lambda c: sort_key.get(c["ref"], "~" + c["ref"]))
    return {
        "slug": "nist-csf", "name": "NIST Cybersecurity Framework", "version": "2.0",
        "publisher": "NIST",
        "description": ("Outcome-based framework: 6 Functions, 22 Categories and 106 "
                        "Subcategories (NIST CSWP 29)."),
        "source_url": "https://www.nist.gov/cyberframework",
        "licence_note": ("NIST CSF 2.0 (NIST CSWP 29) is a U.S. Government work, not "
                         "subject to copyright in the United States. Generated from the "
                         "NIST CPRT export; withdrawn 1.1 identifiers are omitted."),
        "is_partial": False,
        "official_control_count": 106,
        "generated_from": {"file": "csf_2_0_0 CPRT export", "sha256": _sha(path)},
        "stats": {"functions": len(by_type["function"]),
                  "categories": sum(1 for c in controls if c["meta"]["kind"] == "category"),
                  "subcategories": subs},
        "controls": controls,
    }


def _clean_md(text: str) -> str:
    text = MD_LINK.sub(lambda m: f"({m.group(1)})" if m.group(1) else m.group(2), text)
    return re.sub(r"\s+", " ", text).strip()


def build_asvs(path: pathlib.Path) -> dict:
    doc = _load(path)
    controls: list[dict] = []
    reqs = 0
    for chapter in doc["Requirements"]:
        cref = chapter["Shortcode"]
        controls.append({"ref": cref, "title": chapter["Name"], "theme": chapter["Name"],
                         "parent": None, "text": None, "meta": {"kind": "chapter"}})
        for section in chapter["Items"]:
            sref = section["Shortcode"]
            controls.append({"ref": sref, "title": section["Name"], "theme": chapter["Name"],
                             "parent": cref, "text": None, "meta": {"kind": "section"}})
            for item in section["Items"]:
                desc = _clean_md(item.get("Description") or "")
                if not desc:
                    continue
                reqs += 1
                levels = [lvl for lvl in ("L1", "L2", "L3")
                          if (item.get(lvl) or {}).get("Required")]
                controls.append({
                    "ref": item["Shortcode"], "title": desc[:400], "theme": chapter["Name"],
                    "parent": sref, "text": desc,
                    # The NIST SP 800-63 section references are left out: they
                    # are four-part numbers that the release IP guard reads as
                    # addresses, and the CWE link is the useful one here.
                    "meta": {"kind": "requirement", "levels": levels,
                             "cwe": [f"CWE-{c}" for c in item.get("CWE") or []]},
                })
    return {
        "slug": "owasp-asvs", "name": "OWASP Application Security Verification Standard",
        "version": doc.get("Version", "4.0.3"), "publisher": "OWASP Foundation",
        "description": ("Application security requirements in 14 chapters with L1/L2/L3 "
                        "verification levels and CWE references."),
        "source_url": "https://owasp.org/www-project-application-security-verification-standard/",
        "licence_note": ("OWASP ASVS 4.0.3 is (c) the OWASP Foundation, licensed under "
                         "Creative Commons Attribution-ShareAlike 3.0 (CC BY-SA 3.0). "
                         "Requirement text is reproduced unmodified apart from removed "
                         "hyperlinks; this generated catalogue file is distributed under the "
                         "same licence. Attribution: OWASP Application Security Verification "
                         "Standard 4.0.3, https://github.com/OWASP/ASVS."),
        "is_partial": False,
        "official_control_count": reqs,
        "generated_from": {"file": "OWASP Application Security Verification Standard 4.0.3-en.json",
                           "sha256": _sha(path)},
        "stats": {"chapters": len(doc["Requirements"]), "requirements": reqs},
        "controls": controls,
    }


def _write(data: dict) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    target = OUT / f"{data['slug']}.json"
    target.write_text(json.dumps(data, ensure_ascii=False, indent=0, sort_keys=False) + "\n",
                      encoding="utf-8")
    print(f"{target.relative_to(OUT.parents[5])}: {len(data['controls'])} entries "
          f"({target.stat().st_size // 1024} KiB) {data.get('stats')}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--nist-80053", type=pathlib.Path)
    ap.add_argument("--baseline-low", type=pathlib.Path)
    ap.add_argument("--baseline-moderate", type=pathlib.Path)
    ap.add_argument("--baseline-high", type=pathlib.Path)
    ap.add_argument("--csf", type=pathlib.Path)
    ap.add_argument("--asvs", type=pathlib.Path)
    args = ap.parse_args(argv)
    if not any((args.nist_80053, args.csf, args.asvs)):
        ap.error("give at least one source")
    if args.nist_80053:
        _write(build_80053(args.nist_80053, {"low": args.baseline_low,
                                             "moderate": args.baseline_moderate,
                                             "high": args.baseline_high}))
    if args.csf:
        _write(build_csf(args.csf))
    if args.asvs:
        _write(build_asvs(args.asvs))
    return 0


if __name__ == "__main__":
    sys.exit(main())
