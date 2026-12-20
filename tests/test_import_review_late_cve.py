"""0.53.0: a CVE that arrives after its import, title folding, import review.

Each late-CVE case imports a record whose CVE is not in the database, adds the
CVE (as an NVD sync would), and imports the same bytes again: one finding, on
the CVE. The review cases drive the API the console uses.
"""
from __future__ import annotations

import io
import json
import uuid

from sqlalchemy import select

from veyrs.db import SessionLocal, set_tenant
from veyrs.models import Cve, Finding, FindingEvent, Vulnerability
from veyrs.models.engagement import TestFinding
from veyrs.services import importers, ingest_admin
from veyrs.services.importers import ImportOptions

API = "/api/v1"


def _cve() -> str:
    return f"CVE-2097-{uuid.uuid4().int % 90000 + 10000}"


def _learn(cve_id: str, kev: bool = True) -> None:
    with SessionLocal() as s:
        s.add(Cve(id=cve_id, title="t", description="t", cvss3_base_score=9.8, kev=kev))
        s.commit()


def _import(org_id, payload: bytes, source: str, **options) -> None:
    with SessionLocal() as s:
        set_tenant(s, org_id)
        run = importers.run_import(s, org_id, payload, source=source,
                                   options=ImportOptions(create_assets=True, **options))
        s.commit()
        assert run.status == "complete", run.error


def _findings(org_id, scanner: str) -> list[tuple[Finding, Vulnerability]]:
    with SessionLocal() as s:
        set_tenant(s, org_id)
        rows = s.execute(
            select(Finding, Vulnerability)
            .join(Vulnerability, Vulnerability.id == Finding.vulnerability_id)
            .where(Finding.organization_id == org_id, Finding.scanner == scanner)
        ).all()
        s.expunge_all()
        return rows


def _nessus(ip: str, plugin: str, cve: str) -> bytes:
    return (f'<?xml version="1.0" ?><NessusClientData_v2><Report name="s">'
            f'<ReportHost name="{ip}"><HostProperties><tag name="host-ip">{ip}</tag>'
            f'</HostProperties><ReportItem port="443" protocol="tcp" severity="3" '
            f'pluginID="{plugin}" pluginName="Check {plugin}"><description>d</description>'
            f'<cve>{cve}</cve></ReportItem></ReportHost></Report></NessusClientData_v2>').encode()


def _trivy(artifact: str, vid: str, refs: list[str]) -> bytes:
    return json.dumps({"ArtifactName": artifact, "Results": [{
        "Target": artifact, "Class": "os-pkgs", "Type": "debian",
        "Vulnerabilities": [{"VulnerabilityID": vid, "PkgName": "openssl",
                             "InstalledVersion": "3.0.1", "Severity": "HIGH",
                             "Title": "t", "References": refs}]}]}).encode()


def _csv(rows: list[tuple]) -> bytes:
    lines = ["Host,Name,Plugin ID,CVE,Port,Risk"]
    lines += [",".join("" if v is None else str(v) for v in row) for row in rows]
    return ("\n".join(lines) + "\n").encode()


def _assert_one_on_the_cve(org_id, scanner: str, cve: str) -> Finding:
    rows = [(f, v) for f, v in _findings(org_id, scanner) if v.cve_id == cve or
            (v.cve_id is None)]
    assert len(rows) == 1, [(v.cve_id, v.internal_ref) for _, v in rows]
    finding, vulnerability = rows[0]
    assert vulnerability.cve_id == cve
    assert finding.kev is True
    return finding


# --- a CVE that arrives later ----------------------------------------------
def test_nessus_plugin_and_cve_does_not_fork_when_the_cve_arrives(org_a):
    org_id, cve = org_a[0], _cve()
    payload = _nessus("192.0.2.70", "990001", cve)
    _import(org_id, payload, "nessus")
    _learn(cve)
    _import(org_id, payload, "nessus")
    finding = _assert_one_on_the_cve(org_id, "nessus", cve)
    with SessionLocal() as s:
        set_tenant(s, org_id)
        events = s.execute(select(FindingEvent.event).where(
            FindingEvent.finding_id == finding.id)).scalars().all()
    assert "relinked" in events


def test_sca_advisory_id_with_the_cve_in_its_references(org_a):
    org_id, cve = org_a[0], _cve()
    payload = _trivy("registry.example.com/late:1", f"GHSA-late-{uuid.uuid4().hex[:4]}",
                     [f"https://nvd.nist.gov/vuln/detail/{cve}"])
    _import(org_id, payload, "trivy")
    _learn(cve)
    _import(org_id, payload, "trivy")
    _assert_one_on_the_cve(org_id, "trivy", cve)


def test_csv_with_a_cve_and_no_plugin(org_a):
    org_id, cve = org_a[0], _cve()
    payload = _csv([("192.0.2.71", "Late thing", None, cve, 22, "High")])
    _import(org_id, payload, "csv")
    _learn(cve)
    _import(org_id, payload, "csv")
    _assert_one_on_the_cve(org_id, "csv", cve)


def test_the_maintenance_relink_moves_findings_without_a_reimport(org_a):
    org_id = org_a[0]
    legacy_cve, sca_cve = _cve(), _cve()
    nessus = _nessus("192.0.2.72", "990002", legacy_cve)
    trivy = _trivy("registry.example.com/relink:1", f"GHSA-rl-{uuid.uuid4().hex[:4]}",
                   [f"https://nvd.nist.gov/vuln/detail/{sca_cve}"])
    _import(org_id, nessus, "nessus")
    _import(org_id, trivy, "trivy")
    _learn(legacy_cve)
    _learn(sca_cve)
    with SessionLocal() as s:
        set_tenant(s, org_id)
        dry = ingest_admin.relink_pending_cves(s, org_id, apply=False)
        s.rollback()
        set_tenant(s, org_id)
        report = ingest_admin.relink_pending_cves(s, org_id, apply=True)
        s.commit()
        set_tenant(s, org_id)
        again = ingest_admin.relink_pending_cves(s, org_id, apply=True)
        s.commit()
    assert dry["findings_moved"] == 2 and report["findings_moved"] == 2
    assert again["findings_moved"] == 0          # idempotent
    _assert_one_on_the_cve(org_id, "nessus", legacy_cve)
    _assert_one_on_the_cve(org_id, "trivy", sca_cve)
    # ...and the next import of the same files still finds them.
    _import(org_id, nessus, "nessus")
    _import(org_id, trivy, "trivy")
    _assert_one_on_the_cve(org_id, "nessus", legacy_cve)
    _assert_one_on_the_cve(org_id, "trivy", sca_cve)


def test_a_title_differing_in_case_and_spacing_is_the_same_finding(org_a):
    org_id = org_a[0]
    _import(org_id, _csv([("192.0.2.73", "Weak SSH Ciphers", None, None, 22, "Medium")]), "csv")
    _import(org_id, _csv([("192.0.2.73", "weak ssh  ciphers", None, None, 22, "Medium")]), "csv")
    assert len(_findings(org_id, "csv")) == 1


# --- review ------------------------------------------------------------------
def _post(client, headers, payload: bytes, **data):
    form = {"create_assets": "true", "source": "csv", **data}
    return client.post(f"{API}/integrations/imports", headers=headers,
                       files={"file": ("scan.csv", io.BytesIO(payload), "text/csv")}, data=form)


def test_the_review_lists_new_rows_flags_duplicates_and_writes_nothing(client, admin_a, org_a):
    org_id = org_a[0]
    _import(org_id, _csv([("192.0.2.74", "Old name", "880001", None, 443, "High")]), "csv")
    second = _csv([
        ("192.0.2.74", "Old name", "880001", None, 443, "High"),     # 0: same finding
        ("192.0.2.74", "New wording", "880001", None, None, "High"),  # 1: plugin, no port
        ("192.0.2.74", "Only a title", None, None, 80, "Low"),        # 2: title only
        ("192.0.2.74", "Other port", "880001", None, 8443, "High"),   # 3: legit, other port
    ])
    r = _post(client, admin_a, second, dry_run="true")
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["status"] == "preview" and body["content_hash"]
    by_row = {x["row"]: x for x in body["review"]}
    assert set(by_row) == {1, 2, 3}
    assert by_row[1]["duplicate_of"]["reason"] == "plugin"
    assert by_row[2]["title_only"] is True and by_row[2]["duplicate_of"] is None
    assert by_row[3]["duplicate_of"] is None
    assert len(_findings(org_id, "csv")) == 1        # a preview writes nothing


def test_unticked_rows_are_skipped_and_their_original_stays_seen(client, admin_a, org_a):
    org_id = org_a[0]
    _import(org_id, _csv([("192.0.2.75", "Old name", "880002", None, 443, "High")]), "csv")
    original = _findings(org_id, "csv")[0][0]
    second = _csv([("192.0.2.75", "New wording", "880002", None, None, "High"),
                   ("192.0.2.75", "Something new", "880003", None, 22, "High")])
    preview = _post(client, admin_a, second, dry_run="true").json()
    assert {x["row"] for x in preview["review"]} == {0, 1}

    r = _post(client, admin_a, second, dry_run="false", skip_records="0",
              review_hash=preview["content_hash"])
    assert r.status_code == 201, r.text
    assert r.json()["reject_reasons"] == {"skipped at review": 1}
    titles = sorted(f.title for f, _ in _findings(org_id, "csv"))
    assert titles == ["Old name", "Something new"]
    with SessionLocal() as s:
        set_tenant(s, org_id)
        seen = s.execute(select(TestFinding).where(
            TestFinding.finding_id == original.id)).scalars().all()
    assert seen and all(t.consecutive_absences == 0 for t in seen)


def test_row_numbers_only_apply_to_the_reviewed_file(client, admin_a):
    payload = _csv([("192.0.2.76", "A", "880004", None, 22, "High")])
    r = _post(client, admin_a, payload, dry_run="false", skip_records="0",
              review_hash="0" * 64)
    assert r.status_code == 409
    r = _post(client, admin_a, payload, dry_run="false", skip_records="x")
    assert r.status_code == 422
