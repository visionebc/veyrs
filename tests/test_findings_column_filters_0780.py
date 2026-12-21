"""0.78.0 (SI-0043) - a filter on every Findings column, numbers by comparison.

`risk_score`, `cvss_score`, `epss_score` (typed as the percent shown) and
`age_days` take one short expression (services/num_filter.py): `9.8`, `>=7`,
`<5`, `7-9`. Both `GET /findings` and `GET /findings/groups` read them through
the one shared WHERE clause, so a group never promises rows its list lacks.
"""
from __future__ import annotations

import datetime as dt
import re
import uuid
from pathlib import Path

import pytest

from veyrs.db import SessionLocal, set_tenant
from veyrs.models import Asset, Cve, Finding, Vulnerability

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture()
def estate(org_a):
    org_id, _, _ = org_a
    tag = f"si43-{uuid.uuid4().hex[:8]}"
    now = dt.datetime.now(dt.timezone.utc)
    with SessionLocal() as session:
        set_tenant(session, org_id)
        asset = Asset(organization_id=org_id, name=f"{tag}-host")
        cve_id = f"CVE-2026-{uuid.uuid4().int % 90000 + 9000}"
        session.merge(Cve(id=cve_id, source="test", title=tag))
        vuln = Vulnerability(organization_id=org_id, cve_id=cve_id, title=tag)
        session.add_all([asset, vuln])
        session.flush()
        for n, (risk, cvss, epss, age) in enumerate((
            (95, 9.8, 0.50, 40),
            (70, 7.0, 0.05, 2),
            (20, 5.0, 0.001, 0),
            (10, None, None, 0),
        )):
            session.add(Finding(
                organization_id=org_id, asset_id=asset.id, vulnerability_id=vuln.id, state="new",
                dedupe_key=uuid.uuid4().hex, title=f"{tag} finding {n}", severity="high",
                risk_score=risk, risk_level="high", cvss_score=cvss, epss_score=epss,
                detected_at=now - dt.timedelta(days=age)))
        session.commit()
    return tag


def _count(client, headers, tag, **params):
    r = client.get("/api/v1/findings", params={"q": tag, **params}, headers=headers)
    assert r.status_code == 200, r.text
    return r.json()["total"]


@pytest.mark.parametrize("param,expr,expected", [
    ("cvss_score", ">=7", 2),
    ("cvss_score", "9.8", 1),
    ("cvss_score", "=7", 1),
    ("cvss_score", "<7", 1),          # NULL CVSS is not "below 7"
    ("cvss_score", "5-7", 2),
    ("cvss_score", "7,0", 1),         # comma as decimal mark
    ("epss_score", ">=5", 2),         # percent, as the column shows it
    ("epss_score", "≤ 5%", 2),
    ("risk_score", "60-80", 1),
    ("age_days", ">30", 1),
    ("age_days", "<=2", 3),
])
def test_each_numeric_column_filters_by_expression(client, admin_a, estate, param, expr, expected):
    assert _count(client, admin_a, estate, **{param: expr}) == expected


def test_a_malformed_expression_is_refused_with_the_syntax(client, admin_a, estate):
    r = client.get("/api/v1/findings", params={"cvss_score": "high"}, headers=admin_a)
    assert r.status_code == 422 and ">=7" in r.text


def test_the_grouped_queue_reads_the_same_expressions(client, admin_a, estate):
    r = client.get("/api/v1/findings/groups", params={"q": estate, "cvss_score": ">=7"}, headers=admin_a)
    assert r.status_code == 200, r.text
    assert r.json()["findings"] == 2


def test_saved_views_may_carry_the_new_filters():
    from veyrs.services.views import ALLOWED_FILTERS
    assert {"risk_score", "cvss_score", "epss_score", "age_days"} <= ALLOWED_FILTERS["findings"]


def test_every_findings_column_has_its_filter_and_the_menus_are_not_stacked_under_cards():
    src = (ROOT / "frontend/console/app.js").read_text()
    block = src[src.index("route('findings', listView({"):]
    block = block[block.index("  cols: ["):block.index("  bulk:")]
    labels = re.findall(r"\{ label: '([^']+)'", block)
    unfiltered = re.findall(r"\{ label: '([^']+)', (?!filter:)", block)
    assert len(labels) == 10 and not unfiltered, unfiltered
    # (0.81.0) the grouped header holds them too: test_findings_grouped_filters_0810
    assert "new Set(layout === 'list' ? colFilters : Object.values(fgHead))" in src
    # a filter change keeps the layout it was made in (0.78.1)
    assert "['layout', 'by'].forEach(n => { if (params.get(n)) o[n] = params.get(n); });" in src
    css = (ROOT / "frontend/console/console.css").read_text()
    # `both` leaves an identity transform -> stacking contexts -> a later card
    # painted over the page head's More menu (SI-0043 item 4).
    assert not re.search(r"animation:\s*(rise|fg-rise)[^;]*\bboth\b", css)
