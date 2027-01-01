"""0.92: places where the console read a field, a tab or a number the code does not have.

Each test reads both sides: the shape the API (or the repository) really has,
and the console code that consumes it.
"""
from __future__ import annotations

import re
import uuid
from pathlib import Path

import pytest

from veyrs.db import SessionLocal, set_tenant
from veyrs.models import Asset, Finding, Vulnerability

ROOT = Path(__file__).resolve().parents[1]
APP_JS = ROOT / "frontend" / "console" / "app.js"


@pytest.fixture(scope="module")
def js() -> str:
    return APP_JS.read_text(encoding="utf-8")


def _finding(org_id) -> str:
    with SessionLocal() as session:
        set_tenant(session, org_id)
        asset = Asset(organization_id=org_id, name=f"host-{uuid.uuid4().hex[:8]}")
        vuln = Vulnerability(organization_id=org_id, title="fixture vulnerability",
                             internal_ref=f"fixture-{uuid.uuid4().hex[:12]}")
        session.add_all([asset, vuln])
        session.flush()
        finding = Finding(organization_id=org_id, asset_id=asset.id, vulnerability_id=vuln.id,
                          state="new", dedupe_key=uuid.uuid4().hex, title="fixture finding")
        session.add(finding)
        session.commit()
        return str(finding.id)


# --- P2-10: the finding History card ---------------------------------------
def test_history_card_reads_the_event_fields_the_api_sends(client, admin_a, org_a, js):
    finding_id = _finding(org_a[0])
    r = client.post(f"/api/v1/findings/{finding_id}/transition", headers=admin_a,
                    json={"state": "triaged", "note": "looked at it"})
    assert r.status_code == 200, r.text
    events = client.get(f"/api/v1/findings/{finding_id}", headers=admin_a).json()["events"]
    moved = next(e for e in events if e["event"] == "state_changed")
    assert set(moved) == {"at", "event", "actor", "details"}
    assert moved["at"] and moved["actor"] and moved["details"]["note"] == "looked at it"

    card = js[js.index("<h2>History</h2>"):]
    card = card[:card.index("f.events)")]
    for read in ("r.at", "r.actor ", "r.details"):
        assert read in card, f"the History card no longer reads {read.strip()}"
    for stale in ("created_at", "occurred_at", "actor_label", "r.note", "r.message"):
        assert stale not in card, f"the History card reads {stale}, which the API does not send"


def test_sla_event_log_reads_the_fields_the_api_sends(js):
    from veyrs.api.v1 import policies
    import inspect

    src = inspect.getsource(policies.events)
    assert '"at": r.created_at' in src and '"details": r.details' in src
    tab = js[js.index("get('/policies/sla/events' + qs(P.api))"):]
    tab = tab[:tab.index("emptyTitle: 'No SLA events recorded'")]
    assert "fmtDate(r.at)" in tab and "r.details" in tab
    assert "created_at" not in tab and "r.message" not in tab


# --- Data sources tab links ---------------------------------------------------
def test_every_integrations_link_names_a_real_tab(js):
    """`#/integrations?tab=itsm` fell through to the last branch with no tab marked."""
    m = re.search(r"\[\['import', 'Scanner import'\].*?\]\]", js)
    assert m, "the Data sources tab list moved; update this guard"
    tabs = set(re.findall(r"\['([a-z_]+)', '", m.group(0)))
    assert "connectors" in tabs
    links = set(re.findall(r"#/integrations\?tab=([a-z_]+)", js))
    assert links and links <= tabs, f"links to unknown Data sources tabs: {sorted(links - tabs)}"


# --- Risk register: overdue review date ----------------------------------------
def test_overdue_review_date_uses_a_styled_token_class(js):
    css = (ROOT / "frontend" / "console" / "console.css").read_text(encoding="utf-8")
    line = next(l for l in js.splitlines() if "r.review_overdue ?" in l and "review_due_at" in l)
    cls = re.search(r"r\.review_overdue \? '([\w-]+)'", line).group(1)
    rule = re.search(r"(?m)^\." + re.escape(cls) + r" \{([^}]*)\}", css)
    assert rule, f"class {cls!r} on the overdue review date has no rule in console.css"
    assert "var(--" in rule.group(1), f".{cls} must colour the date from a token"


# --- CVSS help text --------------------------------------------------------------
def test_cvss_vector_count_in_the_console_matches_the_corpus(js):
    """The help text said 4,382 official vectors; the corpus files hold 4,379."""
    corpus = sum(
        sum(1 for line in (ROOT / "tests" / "fixtures" / f"cvss_official_v{v}.txt")
            .read_text().splitlines() if line.strip())
        for v in (2, 3, 4))
    claims = {int(n.replace(",", "")) for n in
              re.findall(r"(\d,\d{3}) (?:official FIRST reference vectors|of them)", js)}
    assert claims, "the CVSS help text moved; update this guard"
    assert claims == {corpus}, f"app.js claims {sorted(claims)} vectors, the corpus holds {corpus}"
