"""0.63.0: vendor advisories entered by hand or pasted from an e-mail.

The sample below is invented (product, identifiers and numbers): it copies
the LAYOUT of a PSIRT notice -- heading lines, a tab-separated version table,
a temporal CVSS score -- never the text of a real one, which may be under TLP.
"""
from __future__ import annotations

import uuid

from sqlalchemy import func, select

from veyrs.db import SessionLocal, set_tenant
from veyrs.models import Asset, AssetProduct, Cve, Finding, Product, Ticket, Vendor, Vulnerability
from veyrs.services import advisories, autoticket, correlation, ingest_admin, intelligence
from veyrs.services.ai import capabilities

API = "/api/v1"

SAMPLE = "\n".join([
    "ProbeMail - Heap overflow in the web console",
    "Revision 1",
    "",
    "TLP:AMBER+STRICT",
    "Summary",
    "An out-of-bounds write in ProbeMail may allow an unauthenticated attacker to run code.",
    "",
    "FG-IR",
    "FG-IR-99-001",
    "Severity",
    "High",
    "CVSS: 7.7 AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:X/RC:C",
    "CVE",
    "CVE-2097-11111",
    "CWE",
    "CWE-787 - Out-of-bounds write",
    "Attack Type",
    "Unauthenticated",
    "Known Exploited",
    "No",
    "Impact detail",
    "A remote authenticated administrator could corrupt the heap.",
    "",
    "Version\tAffected\tSolution",
    "ProbeMail 8.0\t8.0.0\tUpgrade to 8.0.2 or above",
    "ProbeMail 7.6\t7.6.0 through 7.6.5\tUpgrade to 7.6.6 or above",
    "ProbeMail 7.4\t7.4.0 through 7.4.7\tUpgrade to 7.4.8 or above",
    "ProbeMail 7.2\t7.2 all versions\tMigrate to a fixed release",
    "ProbeMail 6.4\tNot affected\tNot Applicable",
])


def _cve() -> str:
    return f"CVE-2097-{uuid.uuid4().int % 90000 + 10000}"


# --- parsing -----------------------------------------------------------------
def test_a_psirt_notice_is_read_into_an_editable_draft():
    out = advisories.parse_text(SAMPLE)
    d = out["draft"]
    assert d["reference"] == "FG-IR-99-001" and d["vendor"] == "Fortinet"
    assert d["title"].startswith("ProbeMail - Heap overflow")
    assert d["product"] == "ProbeMail"
    assert d["cve_ids"] == ["CVE-2097-11111"] and d["cwe_ids"] == ["CWE-787"]
    assert d["severity"] == "high" and d["tlp"] == "AMBER+STRICT"
    assert d["known_exploited"] is False
    assert "authenticated administrator" in d["summary"]
    rows = {r["affected_from"] or r["exact"]: r for r in d["affected"]}
    assert len(d["affected"]) == 4                       # "Not affected" row dropped
    assert rows["8.0.0"]["exact"] == "8.0.0" and rows["8.0.0"]["fixed_in"] == "8.0.2"
    assert rows["7.6.0"]["affected_to"] == "7.6.5" and rows["7.6.0"]["fixed_in"] == "7.6.6"
    assert rows["7.2"]["fixed_below"] == "7.3" and rows["7.2"]["fixed_in"] is None
    # The published 7.7 is temporal; the vulnerability ranks on the base 8.1.
    assert out["cvss"]["base_score"] == 8.1 and out["cvss"]["published_score"] == 7.7
    assert out["cvss"]["base_vector"] == "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"
    notes = " ".join(out["notes"])
    assert "temporal" in notes and "contradicts itself" in notes


def test_a_table_whose_tabs_the_mail_client_collapsed_still_reads():
    flat = SAMPLE.replace("\t", " ")
    rows = advisories.parse_text(flat)["draft"]["affected"]
    assert {(r.get("affected_from"), r.get("affected_to")) for r in rows} >= {
        ("7.6.0", "7.6.5"), ("7.4.0", "7.4.7")}


def test_affected_cells():
    cell = advisories.parse_affected_cell
    assert cell("7.0 all versions", "7.0") == {"affected_from": "7.0", "fixed_below": "7.1"}
    assert cell("7.4.1 and above", None) == {"affected_from": "7.4.1"}
    assert cell("before 7.4.8", None) == {"fixed_below": "7.4.8"}
    assert cell("6.4.2", None) == {"exact": "6.4.2"}
    assert cell("Not affected", None) is None


def test_a_range_covers_only_known_versions():
    row = {"affected_from": "7.4.0", "affected_to": "7.4.7"}
    assert advisories.covers("7.4.3", row) and not advisories.covers("7.4.8", row)
    assert not advisories.covers(None, row)
    assert not advisories.covers(None, {"all_versions": True})


# --- matching, findings, relink ------------------------------------------------
def _estate(org_id, product: str) -> dict[str, uuid.UUID]:
    """os 7.4.3 (affected), os 7.4.8 (fixed), installed 7.6.2 (affected),
    hardware model only (unknown version), another product (ignored)."""
    tag = uuid.uuid4().hex[:8]
    with SessionLocal() as s:
        set_tenant(s, org_id)
        def asset(name, **kw):
            row = Asset(organization_id=org_id, name=f"{name}-{tag}", hostname=f"{name}-{tag}", **kw)
            s.add(row)
            s.flush()
            return row
        ids = {
            "os_hit": asset("mx1", operating_system=f"{product} 7.4.3,build0123").id,
            "os_fixed": asset("mx2", operating_system=product, os_version="7.4.8").id,
            "hw_only": asset("mx3", attributes={"hardware_model": f"Fortinet {product}-400F"}).id,
            "other": asset("web1", operating_system="Debian GNU/Linux", os_version="7.4.3").id,
        }
        vendor = Vendor(name=f"Probe vendor {tag}", normalized_name=f"probe_vendor_{tag}")
        s.add(vendor)
        s.flush()
        prod = Product(vendor_id=vendor.id, name=product, normalized_name=product.lower())
        s.add(prod)
        s.flush()
        inst = asset("mx4")
        s.add(AssetProduct(organization_id=org_id, asset_id=inst.id, product_id=prod.id,
                           version="7.6.2"))
        ids["installed_hit"] = inst.id
        s.commit()
    return ids


def _draft(product: str, cve: str, **extra) -> dict:
    return {"title": f"{product} heap overflow", "reference": f"FG-IR-99-{uuid.uuid4().hex[:10]}",
            "vendor": "Fortinet", "product": product, "cve_ids": [cve], "severity": "high",
            "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:X/RC:C",
            "tlp": "AMBER+STRICT",
            "affected": [
                {"product": product, "affected_from": "7.6.0", "affected_to": "7.6.5", "fixed_in": "7.6.6",
                 "solution": "Upgrade to 7.6.6 or above"},
                {"product": product, "affected_from": "7.4.0", "affected_to": "7.4.7", "fixed_in": "7.4.8",
                 "solution": "Upgrade to 7.4.8 or above"},
            ], **extra}


def _advisory_findings(org_id, advisory_id) -> list[tuple[Finding, Vulnerability]]:
    with SessionLocal() as s:
        set_tenant(s, org_id)
        rows = s.execute(select(Finding, Vulnerability)
                         .join(Vulnerability, Vulnerability.id == Finding.vulnerability_id)
                         .where(Finding.organization_id == org_id,
                                Finding.evidence["advisory_id"].astext == advisory_id)).all()
        s.expunge_all()
        return rows


def test_preview_sorts_the_estate_and_writes_nothing(client, admin_a, org_a):
    product = f"ProbeMail{uuid.uuid4().hex[:6]}"
    ids = _estate(org_a[0], product)
    r = client.post(f"{API}/advisories/preview", headers=admin_a, json=_draft(product, _cve()))
    assert r.status_code == 200, r.text
    body = r.json()
    states = {a["asset_id"]: a["state"] for a in body["assets"]}
    assert states == {str(ids["os_hit"]): "affected", str(ids["installed_hit"]): "affected",
                      str(ids["os_fixed"]): "not_affected", str(ids["hw_only"]): "unknown_version"}
    assert body["counts"] == {"affected": 2, "unknown_version": 1, "not_affected": 1}
    assert body["cvss"]["base_score"] == 8.1
    hit = next(a for a in body["assets"] if a["asset_id"] == str(ids["os_hit"]))
    assert hit["installed_version"] == "7.4.3" and hit["fixed_in"] == "7.4.8"


def test_create_registers_the_cve_and_tickets_each_finding_once(client, admin_a, org_a):
    # 0.88.0: the CVE is registered up front and every finding gets its ticket,
    # so NVD publishing the CVE later adopts them instead of raising a second pair.
    org_id = org_a[0]
    product = f"ProbeMail{uuid.uuid4().hex[:6]}"
    ids = _estate(org_id, product)
    cve = _cve()
    with SessionLocal() as s:  # the tickets must not depend on the auto-ticket policy
        set_tenant(s, org_id)
        autoticket.set_policy(s, org_id, {"enabled": False})
        s.commit()
    r = client.post(f"{API}/advisories", headers=admin_a,
                    json={**_draft(product, cve), "source_text": "pasted text"})
    assert r.status_code == 201, r.text
    created = r.json()
    assert created["findings"] == {"created": 2, "updated": 0, "closed": 0}
    assert created["tickets"] == 2 and created["ticket_error"] is None
    rows = _advisory_findings(org_id, created["id"])
    assert {f.asset_id for f, _ in rows} == {ids["os_hit"], ids["installed_hit"]}
    finding, vuln = rows[0]
    assert vuln.cve_id == cve and vuln.cvss_score == 8.1 and vuln.severity == "high"
    assert finding.evidence["tlp"] == "AMBER+STRICT" and finding.scanner == advisories.SCANNER
    # TLP:AMBER+STRICT keeps the finding away from external AI providers.
    assert capabilities._classification(finding, "confidential") == "restricted"
    with SessionLocal() as s:
        stub = s.get(Cve, cve)
        # identifier only: the shared catalogue never carries TLP text
        assert (stub.source, stub.state, stub.description) == (advisories.CVE_SOURCE, "RESERVED", None)

    detail = client.get(f"{API}/advisories/{created['id']}", headers=admin_a).json()
    assert detail["findings"] == {"open": 2, "total": 2} and detail["source_text"] == "pasted text"
    assert detail["vulnerabilities"][0]["pending_cve"] is True
    listed = client.get(f"{API}/advisories", headers=admin_a, params={"q": cve}).json()
    assert [a["id"] for a in listed["items"]] == [created["id"]]

    # NVD publishes the CVE: the same row is filled in, and correlation's own
    # pass over the asset lands on the advisory's finding, not a new one.
    with SessionLocal() as s:
        _, new_row = intelligence.upsert_cve(s, {"id": cve, "source": "nvd", "state": "Analyzed",
                                                 "description": "d", "cvss3_base_score": 9.8,
                                                 "cvss3_severity": "CRITICAL"})
        s.commit()
    assert new_row is False
    with SessionLocal() as s:
        set_tenant(s, org_id)
        keeper = correlation.ensure_vulnerability(s, org_id, s.get(Cve, cve))
        adopted, made = correlation.ensure_finding(
            s, organization_id=org_id, vulnerability=keeper,
            asset=s.get(Asset, ids["os_hit"]), scanner="veyrs-correlation")
        s.commit()
        assert made is False and adopted.cvss_score == 9.8
    assert len(_advisory_findings(org_id, created["id"])) == 2
    with SessionLocal() as s:
        set_tenant(s, org_id)
        assert s.execute(select(func.count()).select_from(Finding).where(
            Finding.organization_id == org_id, Finding.vulnerability_id == keeper.id)).scalar_one() == 2
        assert s.execute(select(func.count()).select_from(Ticket).where(
            Ticket.finding_id.in_([f.id for f, _ in rows]))).scalar_one() == 2
    assert client.get(f"{API}/advisories/{created['id']}", headers=admin_a
                      ).json()["vulnerabilities"][0]["pending_cve"] is False
    # ... and a recheck reuses the same findings and tickets.
    again = client.post(f"{API}/advisories/{created['id']}/recheck", headers=admin_a)
    assert again.status_code == 200, again.text
    assert again.json()["findings"] == {"created": 0, "updated": 2, "closed": 0}
    assert again.json()["tickets"] == 2
    with SessionLocal() as s:
        set_tenant(s, org_id)
        assert s.execute(select(func.count()).select_from(Ticket).where(
            Ticket.finding_id.in_([f.id for f, _ in rows]))).scalar_one() == 2


def test_an_upgraded_asset_is_closed_on_recheck(client, admin_a, org_a):
    org_id = org_a[0]
    product = f"ProbeMail{uuid.uuid4().hex[:6]}"
    ids = _estate(org_id, product)
    created = client.post(f"{API}/advisories", headers=admin_a, json=_draft(product, _cve())).json()
    with SessionLocal() as s:
        set_tenant(s, org_id)
        s.get(Asset, ids["os_hit"]).operating_system = f"{product} 7.4.8"
        s.commit()
    r = client.post(f"{API}/advisories/{created['id']}/recheck", headers=admin_a).json()
    assert r["findings"]["closed"] == 1
    states = {f.asset_id: f.state for f, _ in _advisory_findings(org_id, created["id"])}
    assert states[ids["os_hit"]] == "remediated" and states[ids["installed_hit"]] != "remediated"


def test_a_draft_that_cannot_match_is_refused(client, admin_a):
    base = _draft("ProbeMailX", _cve())
    no_range = {**base, "affected": [{"product": "ProbeMailX", "fixed_in": "1.2"}]}
    assert client.post(f"{API}/advisories/preview", headers=admin_a, json=no_range).status_code == 422
    bad_cve = {**base, "cve_ids": ["CVE-12"]}
    assert client.post(f"{API}/advisories", headers=admin_a, json=bad_cve).status_code == 422
    bad_vector = {**base, "cvss_vector": "AV:Q/AC:Z"}
    assert client.post(f"{API}/advisories/preview", headers=admin_a, json=bad_vector).status_code == 422


def test_an_advisory_without_a_cve_is_tracked_under_its_reference(client, admin_a, org_a):
    product = f"ProbeMail{uuid.uuid4().hex[:6]}"
    _estate(org_a[0], product)
    draft = {**_draft(product, _cve()), "cve_ids": [], "tlp": None}
    created = client.post(f"{API}/advisories", headers=admin_a, json=draft).json()
    rows = _advisory_findings(org_a[0], created["id"])
    assert len(rows) == 2 and all(v.internal_ref == f"advisory:{draft['reference']}" for _, v in rows)
    assert all(ingest_admin.PENDING_NOTE not in (v.triage_notes or "") for _, v in rows)
    assert capabilities._classification(rows[0][0], "confidential") == "confidential"

def test_a_bare_major_in_the_os_version_field_is_a_version(client, admin_a, org_a):
    # 0.63.1: Debian keeps os_version = 12; it was read as unknown.
    org_id, tag = org_a[0], uuid.uuid4().hex[:6]
    product = f"ProbeOS{tag}"
    with SessionLocal() as s:
        set_tenant(s, org_id)
        s.add(Asset(organization_id=org_id, name=f"deb-{tag}", operating_system=product, os_version="12"))
        s.commit()
    draft = {"title": "t", "product": product,
             "affected": [{"product": product, "affected_from": "12", "affected_to": "12"}]}
    body = client.post(f"{API}/advisories/preview", headers=admin_a, json=draft).json()
    assert body["counts"] == {"affected": 1, "unknown_version": 0, "not_affected": 0}


# --- 0.120.0: recorded first, integrated on request, nothing twice ----------------
def _count(org_id, model, *where) -> int:
    with SessionLocal() as s:
        set_tenant(s, org_id)
        return s.execute(select(func.count()).select_from(model).where(
            model.organization_id == org_id, *where)).scalar_one()


def test_a_recorded_advisory_shows_its_assets_and_raises_nothing_until_integrated(client, admin_a, org_a):
    product, cve = f"ProbeMail{uuid.uuid4().hex[:6]}", _cve()
    ids = _estate(org_a[0], product)
    before = _count(org_a[0], Finding), _count(org_a[0], Ticket)
    r = client.post(f"{API}/advisories", headers=admin_a, json={**_draft(product, cve), "integrate": False})
    assert r.status_code == 201, r.text
    assert r.json()["counts"]["affected"] == 2 and r.json()["tickets"] == 0
    url = f"{API}/advisories/{r.json()['id']}"
    assert (_count(org_a[0], Finding), _count(org_a[0], Ticket)) == before
    assert _count(org_a[0], Vulnerability, Vulnerability.cve_id == cve) == 0
    detail = client.get(url, headers=admin_a).json()
    assert detail["integrated"] is False and detail["last_check"]["affected"] == 2
    seen = client.get(f"{url}/impact", headers=admin_a).json()
    assert {a["asset_id"] for a in seen["assets"] if a["state"] == "affected"} == {
        str(ids["os_hit"]), str(ids["installed_hit"])}
    assert seen["cves"] == [{"cve_id": cve, "vulnerability_id": None, "open_findings": 0}]

    done = client.post(f"{url}/recheck", headers=admin_a).json()
    assert done["findings"]["created"] == 2 and done["tickets"] == 2 and done["linked"] == 0
    assert client.get(url, headers=admin_a).json()["integrated"] is True
    seen = client.get(f"{url}/impact", headers=admin_a).json()
    assert seen["cves"][0]["open_findings"] == 2
    assert all(a["finding_id"] for a in seen["assets"] if a["state"] == "affected")


def test_a_cve_that_exists_is_not_raised_twice_and_gets_the_link(client, admin_a, org_a):
    """A scanner reported the CVE on one of the two assets, on a port: its
    dedupe key is not the advisory's, and that used to open a second finding."""
    org_id = org_a[0]
    product, cve = f"ProbeMail{uuid.uuid4().hex[:6]}", _cve()
    ids = _estate(org_id, product)
    with SessionLocal() as s:
        intelligence.upsert_cve(s, {"id": cve, "source": "nvd", "state": "Analyzed", "description": "d",
                                    "cvss3_base_score": 9.8, "cvss3_severity": "CRITICAL"})
        s.commit()
    with SessionLocal() as s:
        set_tenant(s, org_id)
        vuln = correlation.ensure_vulnerability(s, org_id, s.get(Cve, cve))
        held, _ = correlation.ensure_finding(s, organization_id=org_id, vulnerability=vuln,
                                             asset=s.get(Asset, ids["os_hit"]), port=443, protocol="tcp",
                                             scanner="nessus", detail="from the scanner")
        s.commit()
        vuln_id, held_id = vuln.id, held.id
    created = client.post(f"{API}/advisories", headers=admin_a,
                          json={**_draft(product, cve), "integrate": False}).json()
    url = f"{API}/advisories/{created['id']}"
    for _ in range(2):                                          # and a second time changes nothing
        done = client.post(f"{url}/recheck", headers=admin_a).json()
        assert done["linked"] == 1 and done["tickets"] == 2
        assert _count(org_id, Vulnerability, Vulnerability.cve_id == cve) == 1
        assert _count(org_id, Finding, Finding.vulnerability_id == vuln_id) == 2
    with SessionLocal() as s:
        set_tenant(s, org_id)
        held = s.get(Finding, held_id)
        assert (held.scanner, held.port, held.detail) == ("nessus", 443, "from the scanner")
        assert "tlp" not in (held.evidence or {})
        assert s.get(Vulnerability, vuln_id).cvss_score == 9.8   # NVD's word stays
        assert s.execute(select(func.count()).select_from(Ticket).where(
            Ticket.finding_id == held_id)).scalar_one() == 1
    page = client.get(f"{API}/vulnerabilities/{vuln_id}", headers=admin_a).json()
    assert [a["id"] for a in page["advisories"]] == [created["id"]]
    assert [a["id"] for a in client.get(f"{API}/intel/cve/{cve}/exposure", headers=admin_a).json()["advisories"]] \
        == [created["id"]]


def test_the_same_reference_is_updated_and_not_recorded_twice(client, admin_a, org_a):
    product = f"ProbeMail{uuid.uuid4().hex[:6]}"
    draft = {**_draft(product, _cve()), "integrate": False}
    first = client.post(f"{API}/advisories", headers=admin_a, json=draft).json()
    again = {**draft, "title": "Revision 2", "reference": draft["reference"].lower()}
    assert client.post(f"{API}/advisories", headers=admin_a, json=again).status_code == 409
    r = client.post(f"{API}/advisories", headers=admin_a, json={**again, "replace": True})
    assert r.status_code == 201 and r.json()["id"] == first["id"]
    listed = client.get(f"{API}/advisories", headers=admin_a, params={"q": draft["reference"]}).json()["items"]
    assert [a["title"] for a in listed] == ["Revision 2"]


def test_the_advisories_of_another_organization_are_not_on_the_cve(client, admin_a, admin_b, org_a):
    product, cve = f"ProbeMail{uuid.uuid4().hex[:6]}", _cve()
    _estate(org_a[0], product)
    created = client.post(f"{API}/advisories", headers=admin_a, json=_draft(product, cve)).json()
    assert client.get(f"{API}/advisories/{created['id']}/impact", headers=admin_b).status_code == 404
    assert client.get(f"{API}/intel/cve/{cve}/exposure", headers=admin_b).json()["advisories"] == []
