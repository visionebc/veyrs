"""TIP: STIX 2.1 bundle validation, import mapping, export with the TLP sharing rule."""
from __future__ import annotations

import copy

import pytest
from sqlalchemy import func, select

from _module_helpers import restore_module_state
from tip_support import enable, fixture, reset_tip
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.tip import service as svc
from veyrs.features.tip import stix
from veyrs.features.tip.models import TipIndicator, TipObject, TipRelationship, TipSighting


@pytest.fixture(autouse=True)
def _tip():
    with restore_module_state():
        enable(tip=True)
        reset_tip()
        yield


def _import(org, bundle=None, **kw):  # noqa: ANN001, ANN003
    with SessionLocal() as s:
        res = stix.import_bundle(s, org, bundle or fixture("stix_bundle.json"), **kw)
        s.commit()
        return res


def _count(org, model) -> int:  # noqa: ANN001
    with SessionLocal() as s:
        set_tenant(s, org)
        return s.execute(select(func.count()).select_from(model).where(model.organization_id == org)).scalar_one()


@pytest.mark.parametrize("mutate,fragment", [
    (lambda b: b.update(type="collection"), "type must be 'bundle'"),
    (lambda b: b.update(id="bundle-1"), "bundle--<uuid>"),
    (lambda b: b.update(objects={}), "must be a list"),
    (lambda b: b["objects"][2].update(id="campaign--1a2b3c4d-0000-4000-8000-000000000010"), "threat-actor--<uuid>"),
    (lambda b: b["objects"][9].pop("pattern"), "needs pattern"),
    (lambda b: b["objects"][2].update(spec_version="2.0"), "only 2.1"),
    (lambda b: b["objects"][16].pop("target_ref"), "needs relationship_type"),
])
def test_validation_names_the_problem(mutate, fragment):
    b = copy.deepcopy(fixture("stix_bundle.json"))
    mutate(b)
    with pytest.raises(stix.StixError) as e:
        stix.validate_bundle(b)
    assert fragment in str(e.value)


def test_import_maps_every_object_kind(org_a):
    a = org_a[0]
    res = _import(a)
    c = res["counts"]
    # identity, threat-actor, campaign, malware, intrusion-set, attack-pattern, infrastructure,
    # vulnerability, report
    assert c["objects_created"] == 9
    assert c["indicators_created"] == 5                   # ip, domain + url (OR), sha256, red /32
    assert c["unsupported_pattern"] == 2                  # AND pattern + sigma
    assert c["observables_skipped"] == 1 and c["sightings"] == 1
    assert c["relationships_created"] == 6 and c["relationships_skipped"] == 1   # unknown tool ref
    with SessionLocal() as s:
        set_tenant(s, a)
        ind = {(i.type, i.value_norm): i for i in s.execute(select(TipIndicator)
                                                            .where(TipIndicator.organization_id == a)).scalars()}
        assert set(ind) == {("ip", "203.0.113.66"), ("domain", "c2.evil-harbour.example"),
                            ("url", "http://evil-harbour.example/gate.php"), ("sha256", "aabbccddeeff00112233445566778899" * 2),
                            ("ip", "198.51.100.99")}
        c2 = ind[("ip", "203.0.113.66")]
        assert c2.stix_id == "indicator--1a2b3c4d-0000-4000-8000-000000000020" and c2.tlp == "amber"
        assert c2.base_confidence == 90 and c2.valid_until.year == 2027
        dom = ind[("domain", "c2.evil-harbour.example")]
        assert dom.technique_ids == ["T1071.001"] and dom.kill_chain_phases[0]["phase_name"] == "command-and-control"
        url = ind[("url", "http://evil-harbour.example/gate.php")]
        assert url.stix_id != dom.stix_id                      # one STIX indicator, two values, two ids
        assert ind[("ip", "198.51.100.99")].tlp == "red"
        objs = {o.type: o for o in s.execute(select(TipObject).where(TipObject.organization_id == a)).scalars()}
        assert objs["attack-pattern"].technique_ids == ["T1566"]
        assert objs["threat-actor"].aliases == ["EXAMPLE-01"] and "crime-syndicate" in objs["threat-actor"].labels
        assert objs["malware"].properties["is_family"] is True
        refs = objs["report"].properties["object_refs"]
        assert dom.stix_id in refs and c2.stix_id in refs
        sighting = s.execute(select(TipSighting).where(TipSighting.organization_id == a)).scalar_one()
        assert sighting.count == 4 and sighting.where_value == "Example Sharing Community"
        assert sighting.origin == "manual"


def test_import_is_idempotent_and_merges(org_a):
    a = org_a[0]
    _import(a)
    again = _import(a)["counts"]
    assert again["indicators_created"] == 0 and again["objects_created"] == 0
    assert again["relationships_created"] == 0
    assert _count(a, TipIndicator) == 5 and _count(a, TipRelationship) == 6


def test_dry_run_writes_nothing(org_a):
    a = org_a[0]
    res = _import(a, dry_run=True)
    assert res["dry_run"] and res["counts"]["indicators_created"] == 5
    assert _count(a, TipIndicator) == 0 and _count(a, TipObject) == 0


def test_export_applies_the_tlp_rule_and_round_trips(org_a, org_b):
    a, b = org_a[0], org_b[0]
    _import(a)
    with SessionLocal() as s:
        green, withheld = stix.export_bundle(s, a, types=["indicator", "campaign", "malware", "report"],
                                             max_tlp="green")
        amber, withheld_amber = stix.export_bundle(s, a, types=["indicator", "campaign", "malware", "report"],
                                                   max_tlp="amber")
    ids = {o["id"] for o in green["objects"]}
    assert "indicator--1a2b3c4d-0000-4000-8000-000000000020" not in ids     # amber
    assert withheld >= 2 and withheld_amber >= 1                            # red always withheld below red
    assert "indicator--1a2b3c4d-0000-4000-8000-000000000020" in {o["id"] for o in amber["objects"]}
    kinds = {o["type"] for o in amber["objects"]}
    assert {"identity", "indicator", "campaign", "malware", "report", "relationship", "marking-definition"} <= kinds
    report = next(o for o in amber["objects"] if o["type"] == "report")
    assert all(r in {o["id"] for o in amber["objects"]} for r in report["object_refs"])
    for o in amber["objects"]:
        if o["type"] not in ("identity", "marking-definition"):
            assert o["spec_version"] == "2.1" and o["object_marking_refs"]
    stix.validate_bundle(amber)
    # Round trip: the exported bundle imports cleanly into another tenant.
    res = _import(b, amber)
    assert res["counts"]["invalid"] == 0 and res["counts"]["indicators_created"] >= 3
    with SessionLocal() as s:
        set_tenant(s, b)
        tlps = dict(s.execute(select(TipIndicator.value_norm, TipIndicator.tlp)
                              .where(TipIndicator.organization_id == b)).all())
    assert tlps["203.0.113.66"] == "amber"
    with pytest.raises(stix.StixError):
        with SessionLocal() as s:
            stix.export_bundle(s, a)


def test_export_skips_expired_and_revoked_when_active_only(org_a):
    a = org_a[0]
    with SessionLocal() as s:
        svc.upsert_many(s, a, [svc.IndicatorInput(type="ip", value="192.0.2.200", valid_from="2020-01-01",
                                                  valid_until="2020-02-01", confidence=90),
                               svc.IndicatorInput(type="domain", value="old.example", revoked=True,
                                                  confidence=90),
                               svc.IndicatorInput(type="domain", value="live.example", confidence=90)])
        s.commit()
        bundle, _ = stix.export_bundle(s, a, types=["indicator"], max_tlp="red")
        everything, _ = stix.export_bundle(s, a, types=["indicator"], max_tlp="red", active_only=False)
    names = {o["pattern"] for o in bundle["objects"] if o["type"] == "indicator"}
    assert names == {"[domain-name:value = 'live.example']"}
    assert len([o for o in everything["objects"] if o["type"] == "indicator"]) == 3
