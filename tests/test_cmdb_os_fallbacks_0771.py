"""0.77.1 -- the OS reaches CVE matching without editing the NetBox template.

A Docker install upgraded to 0.77.0 still showed 0 findings: (1) a record whose
content had not changed since the last sync was skipped BEFORE `install_os`, so
nothing synced before 0.77.0 ever got its OS; (2) its FortiWeb had no NetBox
platform -- the product sat in the device type -- and the explorer had put
`custom_fields.os_version` in an extra column, so the record carried a version
with no OS and no version at all. Pinned here: an unchanged record installs its
OS; the device type and the `os_version` custom field stand in, but only for a
product the CVE dictionary already cites.

0.77.2: the same install's devices were "FortiGate-101F" -- a hardware model whose
firmware the dictionary calls FortiOS. A Fortinet family maps to its firmware; no
generic model stripping ("Catalyst 9300" -> cisco:catalyst would be a false hit).
"""
from __future__ import annotations

from sqlalchemy import select

from veyrs.db import SessionLocal, set_tenant
import random

from veyrs.models import Asset, AssetProduct, Cve, CveCpeMatch, Finding, Product
from veyrs.models.cmdb import AssetSource
from veyrs.models.vulnerability import OPEN_STATES
from veyrs.services import cmdb, intelligence
from test_cmdb_os_cve_0770 import _state, world  # noqa: F401  (fixture)


def _sync(w, fields, raw):
    with SessionLocal() as session:
        set_tenant(session, w["org"])
        cmdb.sync(session, session.get(AssetSource, w["source_id"]), records=[
            cmdb.SourceRecord(external_key="dcim.devices:1", raw=raw,
                              fields={"name": w["host"], "hostname": w["host"], **fields})])
        session.commit()


def test_an_unchanged_record_still_installs_its_os(world, monkeypatch):
    fields = {"operating_system": world["os"], "os_version": "7.2.4"}
    monkeypatch.setattr(cmdb, "install_os", lambda *a, **k: None)  # a sync made before 0.77.0
    _sync(world, fields, {})
    assert _state(world)[1] == []
    monkeypatch.undo()
    _sync(world, fields, {})  # same content: "unchanged"
    _, products, findings = _state(world)
    assert [p.version for p in products] == ["7.2.4"]
    assert len(findings) == 1 and findings[0].state in OPEN_STATES


def test_the_device_type_and_the_os_version_custom_field_stand_in(world):
    _sync(world, {}, {"device_type": {"display": world["os"] + " "},
                      "custom_fields": {"os_version": "7.2.4"}})
    asset, products, findings = _state(world)
    assert [p.version for p in products] == ["7.2.4"]
    assert len(findings) == 1
    assert (asset.operating_system, asset.os_version) == (world["os"], "7.2.4")


def test_a_hardware_model_the_dictionary_does_not_cite_installs_nothing(world):
    model = "catalystzz" + world["host"][3:]
    _sync(world, {}, {"device_type": {"display": model}, "custom_fields": {"os_version": "17.9.4"}})
    with SessionLocal() as session:
        set_tenant(session, world["org"])
        asset = session.execute(select(Asset).where(Asset.hostname == world["host"])).scalar_one()
        assert session.execute(select(AssetProduct).where(AssetProduct.asset_id == asset.id)).first() is None
        assert session.execute(select(Product).where(Product.name == model)).first() is None
        assert session.execute(select(Finding).where(Finding.asset_id == asset.id)).first() is None


def test_a_fortigate_model_is_matched_as_fortios(world):
    cve_id = f"CVE-2095-{random.randint(10**6, 10**7 - 1)}"
    with SessionLocal() as session:
        set_tenant(session, world["org"])
        fortios = intelligence.upsert_product(session, "fortinet", "fortios")
        session.add(Cve(id=cve_id, title="FortiOS flaw", description="test", cvss3_base_score=9.8))
        session.flush()
        session.add(CveCpeMatch(cve_id=cve_id, product_id=fortios.id, vulnerable=True,
                                cpe23="cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*",
                                version_start_including="7.2.0", version_end_excluding="7.2.12"))
        session.commit()
        fortios_id = fortios.id
    _sync(world, {}, {"device_type": {"display": "FortiGate-101F"},
                      "custom_fields": {"os_version": "v7.2.11,build1740,250210 (GA.M)"}})
    with SessionLocal() as session:
        set_tenant(session, world["org"])
        asset = session.execute(select(Asset).where(Asset.hostname == world["host"])).scalar_one()
        installed = session.execute(select(AssetProduct).where(AssetProduct.asset_id == asset.id)).scalars().all()
        assert [(i.product_id, i.version) for i in installed] == [(fortios_id, "7.2.11")]
        hits = session.execute(select(Finding).join(Finding.vulnerability).where(
            Finding.asset_id == asset.id)).scalars().all()
        assert cve_id in {f.vulnerability.cve_id for f in hits}  # the test DB keeps FortiOS CVEs of earlier runs


def test_a_hardware_product_the_dictionary_knows_is_not_an_os(world):
    model = "switchzz" + world["host"][3:]
    with SessionLocal() as session:
        set_tenant(session, world["org"])
        hw = intelligence.upsert_product(session, "acmehw", model)
        cve_id = f"CVE-2094-{random.randint(10**6, 10**7 - 1)}"
        session.add(Cve(id=cve_id, title="platform", description="test"))
        session.flush()
        session.add(CveCpeMatch(cve_id=cve_id, product_id=hw.id, vulnerable=False,
                                cpe23=f"cpe:2.3:h:acmehw:{model}:-:*:*:*:*:*:*:*"))
        session.commit()
    _sync(world, {}, {"device_type": {"display": model}, "custom_fields": {"os_version": "17.9.4"}})
    with SessionLocal() as session:
        set_tenant(session, world["org"])
        asset = session.execute(select(Asset).where(Asset.hostname == world["host"])).scalar_one()
        assert session.execute(select(AssetProduct).where(AssetProduct.asset_id == asset.id)).first() is None
        assert asset.operating_system is None
