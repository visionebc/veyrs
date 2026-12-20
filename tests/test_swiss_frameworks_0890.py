"""0.89.0: Swiss federal catalogues (ISA/ISG, CSO/CSV, Si001, FADP/DPO) in the GRC library."""
from __future__ import annotations

import pathlib

import pytest

from _module_helpers import restore_module_state
from grc_support import GRC, framework_id, seed_library, switch
from veyrs.features.grc import catalog, service
from veyrs.features.grc.catalog import mapping

SWISS = ("ch-isa", "ch-cso", "ch-si001", "ch-fadp")


@pytest.fixture(autouse=True)
def _grc():
    with restore_module_state():
        switch(grc=True)
        seed_library()
        yield


def _leaves(slug: str) -> list[dict]:
    return [r for r in catalog.by_slug()[slug]["controls"] if service.is_leaf(slug, r["ref"])]


def test_catalogues_follow_the_official_texts():
    # Leaf counts pin the selection; a change here is a deliberate catalogue edit.
    assert {s: len(_leaves(s)) for s in SWISS} == {
        "ch-isa": 29, "ch-cso": 13, "ch-si001": 73, "ch-fadp": 25}
    for slug in SWISS:
        cat = catalog.by_slug()[slug]
        assert all(r["text"] is None for r in cat["controls"]), slug
        assert all(r["meta"].get("applies") for r in _leaves(slug)), slug
    si = {r["ref"]: r for r in catalog.by_slug()["ch-si001"]["controls"]}
    # Si001 v5.1 chapter 4: exactly these carry the (*) deviation mark.
    starred = {ref for ref, r in si.items() if "(*)" in r["meta"].get("applies", "")}
    assert starred == {"T7.1", "T7.2", "T7.3", "T7.4", "T7.6", "I1", "S3.2"}
    assert si["S5.2"]["meta"]["applies"] == "Where IT systems are in scope"
    assert si["O1"]["meta"]["applies"] == "Always required"
    assert "3.7" not in si                       # the official chapter 3 has no paragraph 7
    isa = {r["ref"]: r for r in catalog.by_slug()["ch-isa"]["controls"]}
    assert "24 hours" in isa["Art.74e"]["title"] and "100,000" in isa["Art.74h"]["title"]
    assert "Art. 74b" in isa["Art.74e"]["meta"]["applies"]
    assert "Art. 2(1)" in isa["Art.8"]["meta"]["applies"]
    cso = {r["ref"]: r for r in catalog.by_slug()["ch-cso"]["controls"]}
    assert "14 days" in cso["Art.16"]["title"] and "90 days" in cso["Art.14(3)"]["title"]


def test_swiss_rows_join_the_crosswalk_and_evidence():
    eq = mapping.equivalents("ch-si001", "T4")
    assert "RA-5" in eq["nist-800-53"] and "A.8.8" in eq["iso-27001"]
    assert ("ch-si001", "T4") in mapping.controls_for_collector("vulnerability_scan_coverage")
    assert "Art.74e" in mapping.equivalents("nis2", "Art.23")["ch-isa"]


def test_api_lists_them_with_applicability(client, admin_a):
    body = client.get(f"{GRC}/library", headers=admin_a).json()
    installed = {c["slug"]: c["installed"] for c in body["catalogues"]}
    assert all(installed.get(s) for s in SWISS), installed
    r = client.get(f"{GRC}/frameworks/{framework_id('ch-si001')}/controls", headers=admin_a,
                   params={"q": "T7.1", "leaf": True})
    assert r.status_code == 200, r.text
    item = r.json()["items"][0]
    assert item["ref"] == "T7.1" and "(*)" in item["meta"]["applies"]


def test_console_shows_the_applies_chip():
    js = (pathlib.Path(__file__).resolve().parents[1]
          / "frontend/console/modules/grc.js").read_text(encoding="utf-8")
    assert "if (m.applies) out.push(m.applies);" in js
