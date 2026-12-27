"""0.77.0 -- the OS a CMDB (NetBox) reports is matched against CVEs, with no duplicates.

Before 0.77.0 `operating_system`/`os_version` from a sync sat on the asset and
CVE correlation, which reads `asset_products` only, never saw them: every
NetBox-only device showed 0 findings. Pinned here: the OS becomes one installed
product per asset and source; an upgrade closes; a re-sync adds nothing; a
product a scanner or agent already reports is not doubled; and a scanner finding
(keyed by port) and the inventory finding (no port) for the same CVE on the same
asset are ONE finding, whichever arrives first.
"""
from __future__ import annotations

import random
import uuid

import pytest
from sqlalchemy import select

from veyrs.db import SessionLocal, set_tenant
from veyrs.models import Asset, AssetProduct, Cve, CveCpeMatch, Finding
from veyrs.models.cmdb import AssetSource
from veyrs.models.vulnerability import OPEN_STATES
from veyrs.services import cmdb, intelligence, inventory
from veyrs.services.importers import run_import


@pytest.fixture()
def world(org_a):
    org_id = org_a[0]
    # Letters only: a digit in the product name would read as its version.
    tag = "".join(chr(97 + int(c, 16)) for c in uuid.uuid4().hex[:10])
    cve_id = f"CVE-2096-{random.randint(10**6, 10**7 - 1)}"
    with SessionLocal() as session:
        set_tenant(session, org_id)
        product = intelligence.upsert_product(session, f"acme{tag}", f"fwos{tag}")
        session.add(Cve(id=cve_id, title="Acme FWOS flaw", description="test",
                        cvss3_base_score=9.1, cvss3_severity="critical"))
        session.flush()
        session.add(CveCpeMatch(cve_id=cve_id, product_id=product.id, vulnerable=True,
                                cpe23=f"cpe:2.3:o:acme{tag}:{product.name}:*:*:*:*:*:*:*:*",
                                version_end_excluding="7.2.5"))
        source = AssetSource(organization_id=org_id, slug=f"nb-{tag}", name="NetBox",
                             driver="file", is_enabled=True, auto_promote=True,
                             promote_creates_assets=True, field_map={})
        session.add(source)
        session.commit()
        return {"org": org_id, "host": f"fw-{tag}", "cve": cve_id, "os": product.name,
                "product_id": product.id, "source_id": source.id, "slug": source.slug}


def _sync(w, os_version):
    with SessionLocal() as session:
        set_tenant(session, w["org"])
        cmdb.sync(session, session.get(AssetSource, w["source_id"]), records=[
            cmdb.SourceRecord(external_key="dcim.devices:1", raw={}, fields={
                "name": w["host"], "hostname": w["host"],
                "operating_system": w["os"], "os_version": os_version})])
        session.commit()


def _scan(w, port=443):
    payload = (b"Host,Vulnerability,Severity,CVE,Port\n"
               + f"{w['host']},Acme FWOS flaw,Critical,{w['cve']},{port}\n".encode())
    with SessionLocal() as session:
        set_tenant(session, w["org"])
        run = run_import(session, w["org"], payload, source="csv", filename="nessus.csv")
        session.commit()
        assert run.status == "complete", run.error


def _state(w):
    with SessionLocal() as session:
        set_tenant(session, w["org"])
        asset = session.execute(select(Asset).where(
            Asset.organization_id == w["org"], Asset.hostname == w["host"])).scalar_one()
        products = session.execute(select(AssetProduct).where(
            AssetProduct.asset_id == asset.id,
            AssetProduct.product_id == w["product_id"])).scalars().all()
        findings = session.execute(select(Finding).where(
            Finding.asset_id == asset.id)).scalars().all()
        return asset, products, findings


def test_the_os_a_cmdb_reports_raises_the_cve_finding(world):
    _sync(world, "v7.2.4,build1234")
    _, products, findings = _state(world)
    assert [(p.version, p.detected_by) for p in products] == [("7.2.4", f"cmdb:{world['slug']}")]
    assert len(findings) == 1 and findings[0].state in OPEN_STATES
    assert findings[0].scanner == "veyrs-correlation"


def test_a_resync_adds_nothing_and_an_upgrade_closes(world):
    _sync(world, "7.2.4")
    _sync(world, "7.2.4")
    _, products, findings = _state(world)
    assert len(products) == 1 and len(findings) == 1
    _sync(world, "7.2.6")
    _, products, findings = _state(world)
    assert [p.version for p in products] == ["7.2.6"]
    assert len(findings) == 1 and findings[0].state == "remediated"


def _device(w, agent_version=None):
    with SessionLocal() as session:
        set_tenant(session, w["org"])
        asset = Asset(organization_id=w["org"], name=w["host"], hostname=w["host"],
                      asset_type="network")
        session.add(asset)
        session.flush()
        if agent_version:
            inventory.install(session, asset, [{"product": w["os"], "version": agent_version}],
                              detected_by="agent:probe")
        session.commit()


def test_software_an_agent_already_reports_is_not_doubled(world):
    _device(world, agent_version="7.2.3")
    _sync(world, "7.2.4")
    _, products, _ = _state(world)
    assert [(p.version, p.detected_by) for p in products] == [("7.2.3", "agent:probe")]


def test_a_scanner_finding_adopts_the_inventory_one(world):
    _sync(world, "7.2.4")
    _scan(world)
    _, _, findings = _state(world)
    assert len(findings) == 1
    assert (findings[0].scanner, findings[0].port) == ("csv", 443)
    _sync(world, "7.2.3")  # the OS moves: correlation runs again
    _, _, findings = _state(world)
    assert len(findings) == 1


def test_a_scanner_finding_first_means_no_second_one(world):
    _device(world)  # an import never creates assets on its own
    _scan(world)
    assert len(_state(world)[2]) == 1
    _sync(world, "7.2.4")
    _, products, findings = _state(world)
    assert len(products) == 1  # the OS is recorded...
    assert len(findings) == 1 and findings[0].scanner == "csv"  # ...the finding is not doubled
