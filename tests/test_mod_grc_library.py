"""GRC framework library: catalogues, licensing honesty, mapping, seeding, module switch."""
from __future__ import annotations

import pytest
from sqlalchemy import func, select

from _module_helpers import restore_module_state
from grc_support import GRC, control_id, framework_id, seed_library, switch
from veyrs.db import SessionLocal
from veyrs.features.grc import catalog, service
from veyrs.features.grc.catalog import mapping
from veyrs.models import ComplianceControl, ComplianceFramework
from veyrs.services import compliance as core


@pytest.fixture(autouse=True)
def _grc():
    with restore_module_state():
        switch(grc=True)
        seed_library()
        yield


def _leaves(slug: str) -> list[dict]:
    cat = catalog.by_slug()[slug]
    return [r for r in cat["controls"] if service.is_leaf(slug, r["ref"])]


def test_catalogue_sizes_match_the_publications():
    assert len(_leaves("iso-27001")) == 93
    assert len(_leaves("iso-27002")) == 93
    assert len(_leaves("cis-controls")) == 153
    assert len(_leaves("nist-csf")) == 106
    assert len(_leaves("owasp-asvs")) == 286
    s = catalog.by_slug()["nist-800-53"]["stats"]
    assert s["families"] == 20 and s["controls"] > 250 and s["enhancements"] > 600
    # IG levels: 56 safeguards in IG1, 23 only in IG3 (CIS v8).
    cis = _leaves("cis-controls")
    assert sum(1 for r in cis if r["meta"]["ig"] == 1) == 56
    assert sum(1 for r in cis if r["meta"]["ig"] == 3) == 23
    for slug in ("pci-dss", "dora", "nis2", "gdpr"):
        assert _leaves(slug), slug


def test_copyrighted_catalogues_ship_no_normative_text():
    for slug in ("iso-27001", "iso-27002", "cis-controls", "pci-dss"):
        cat = catalog.by_slug()[slug]
        assert all(r["text"] is None for r in cat["controls"]), slug
        assert cat["is_partial"] is True
        assert "VEYRS" in cat["licence_note"]
    assert "CC BY-NC-ND" in catalog.by_slug()["cis-controls"]["licence_note"]
    assert "CC BY-SA" in catalog.by_slug()["owasp-asvs"]["licence_note"]
    # ISO descriptions are ours, not the standard's control titles.
    iso = {r["ref"]: r["title"] for r in catalog.by_slug()["iso-27001"]["controls"]}
    assert iso["A.8.8"] != "Management of technical vulnerabilities"
    # Public-domain / open catalogues do carry text.
    assert any(r["text"] for r in catalog.by_slug()["nist-800-53"]["controls"])
    assert all(r["text"] for r in _leaves("owasp-asvs"))


def test_generated_files_record_their_source():
    for slug in catalog.GENERATED_SLUGS:
        gen = catalog.by_slug()[slug]["generated_from"]
        assert len(gen["sha256"]) == 64


def test_every_mapping_reference_exists_and_is_installed():
    refs = {s: {r["ref"] for r in c["controls"]} for s, c in catalog.by_slug().items()}
    for concept in mapping.CONCEPTS:
        assert concept["basis"]
        for slug, rr in concept["members"].items():
            for ref in rr:
                assert ref in refs[slug], (concept["key"], slug, ref)
        for t in concept["attack"]:
            assert t.startswith("T") and t[1:5].isdigit()
    eq = mapping.equivalents("iso-27001", "A.8.8")
    assert "RA-5" in eq["nist-800-53"] and "7.7" in eq["cis-controls"] and "6.3" in eq["pci-dss"]
    assert "ID.RA-01" in eq["nist-csf"]
    with SessionLocal() as session:
        c = service.resolve_control(session, None, "nist-800-53:RA-5")
        assert c is not None and "A.8.8" in c.crosswalk["iso-27001"]


def test_seeding_is_idempotent_and_adopts_builtins():
    with SessionLocal() as session:
        before = session.execute(select(func.count(ComplianceControl.id))).scalar_one()
        assert service.seed_library(session)["skipped"] is True
        again = service.seed_library(session, force=True)
        session.commit()
        after = session.execute(select(func.count(ComplianceControl.id))).scalar_one()
        assert before == after and again["controls"] == 0
        assert {"iso-27001@2022", "cis-controls@8", "nist-csf@2.0"} <= core.adopted_frameworks(session)
        # The core seed now leaves the adopted frameworks alone (no flip-flop).
        stats = core.seed_frameworks(session)
        session.commit()
        assert stats["updated"] == 0
        iso = session.execute(select(ComplianceFramework).where(
            ComplianceFramework.slug == "iso-27001")).scalars().first()
        n = session.execute(select(func.count(ComplianceControl.id)).where(
            ComplianceControl.framework_id == iso.id)).scalar_one()
        assert n == 97                       # 93 controls + 4 themes, still partial (no text)
        assert iso.is_partial is True


def test_library_and_controls_api(client, admin_a):
    r = client.get(f"{GRC}/library", headers=admin_a)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["installed_version"] == catalog.LIBRARY_VERSION
    slugs = {c["slug"]: c for c in body["catalogues"]}
    assert set(slugs) >= {"iso-27001", "iso-27002", "nist-csf", "nist-800-53", "cis-controls",
                          "owasp-asvs", "pci-dss", "dora", "nis2", "gdpr"}
    assert all(c["installed"] for c in slugs.values())
    assert "T1190" in body["attack"]["techniques"]
    fw = framework_id("cis-controls")
    r = client.get(f"{GRC}/frameworks/{fw}/controls", headers=admin_a,
                   params={"ig": 1, "leaf": True, "limit": 500})
    assert r.status_code == 200 and r.json()["total"] == 56
    fw53 = framework_id("nist-800-53")
    r = client.get(f"{GRC}/frameworks/{fw53}/controls", headers=admin_a,
                   params={"baseline": "low", "q": "RA-5"})
    assert {i["ref"] for i in r.json()["items"]} >= {"RA-5", "RA-5(2)"}
    detail = client.get(f"{GRC}/controls/{control_id('iso-27001', 'A.8.8')}", headers=admin_a).json()
    assert detail["mapping"]["label"].startswith("VEYRS mapping")
    assert any(e["framework"] == "nist-800-53" and e["ref"] == "RA-5" and e["control_id"]
               for e in detail["mapping"]["equivalents"])
    r = client.get(f"{GRC}/attack/T1190/controls", headers=admin_a)
    assert any(c["ref"] == "A.8.8" for c in r.json()["controls"])
    assert client.get(f"{GRC}/attack/DROP%20TABLE/controls", headers=admin_a).status_code == 422


def test_seed_route_requires_platform_admin(client, admin_a):
    # Fixture tenants are not the installation's home organization.
    assert client.post(f"{GRC}/library/seed", headers=admin_a).status_code == 403


def test_module_off_answers_404(client, admin_a):
    switch(grc=False)
    r = client.get(f"{GRC}/library", headers=admin_a)
    assert r.status_code == 404 and r.json()["detail"] == "module_disabled"
    # The built-in Compliance section keeps working.
    assert client.get("/api/v1/compliance/frameworks", headers=admin_a).status_code == 200
    with SessionLocal() as session:
        assert service.record_evidence(session, __import__("uuid").uuid4(), "iso-27001:A.8.8",
                                       source="x", summary="x", payload={}) is None


def test_grc_cannot_be_on_without_compliance():
    from veyrs import modules

    with pytest.raises(modules.DependencyConflict):
        modules.check_change("grc", True, {"compliance": False})
