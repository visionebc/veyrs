"""0.77.0: open findings follow their asset's team when the asset's team changes
(owner request). Before, a finding took the asset's team only when it was
imported, so SLA escalation, workflows and ITSM tickets never saw a team given
to the asset afterwards. Rules, playbooks and people's assignments are kept.
"""
from __future__ import annotations

import uuid

from sqlalchemy import update

from veyrs.cli import reassign_findings
from veyrs.db import SessionLocal, set_tenant
from veyrs.models import Asset, Finding, Team, Vulnerability


def _session(org_id):
    session = SessionLocal()
    set_tenant(session, org_id)
    return session


def _estate(org_id):
    """One asset with no team; an unassigned, a hand-assigned and a closed finding."""
    tag = uuid.uuid4().hex[:6]
    with _session(org_id) as s:
        teams = [Team(organization_id=org_id, slug=f"{n}-{tag}", name=f"{n} {tag}",
                      escalation_chain={}) for n in ("ops", "dev", "hand")]
        asset = Asset(organization_id=org_id, name=f"web-{tag}", hostname=f"web-{tag}")
        vuln = Vulnerability(organization_id=org_id, title=f"vuln {tag}")
        s.add_all([*teams, asset, vuln])
        s.flush()
        def finding(key, **kw):
            return Finding(organization_id=org_id, vulnerability_id=vuln.id, asset_id=asset.id,
                           dedupe_key=key, title=f"{key} {tag}", **kw)
        rows = [finding("open"),
                finding("hand", assigned_team_id=teams[2].id, state="assigned",
                        assignment_reason="manual assignment by someone"),
                finding("closed", state="closed")]
        s.add_all(rows)
        s.commit()
        return asset.id, [t.id for t in teams], [f.id for f in rows]


def _team_and_reason(org_id, finding_id):
    with _session(org_id) as s:
        f = s.get(Finding, finding_id)
        return f.assigned_team_id, f.assignment_reason, f.state


def test_a_team_given_to_the_asset_reaches_its_open_findings(client, admin_a, org_a):
    org_id = org_a[0]
    asset_id, (ops, dev, hand), (open_f, hand_f, closed_f) = _estate(org_id)

    r = client.patch(f"/api/v1/assets/{asset_id}", headers=admin_a, json={"team_id": str(ops)})
    assert r.status_code == 200, r.text
    assert _team_and_reason(org_id, open_f) == (ops, "asset owner", "assigned")
    assert _team_and_reason(org_id, hand_f)[0] == hand        # a person's choice is kept
    assert _team_and_reason(org_id, closed_f)[0] is None      # closed work is history

    # any write path, not only the API: the finding moves with the asset again
    with _session(org_id) as s:
        s.get(Asset, asset_id).team_id = dev
        s.commit()
    assert _team_and_reason(org_id, open_f)[0] == dev
    assert _team_and_reason(org_id, hand_f)[0] == hand


def test_a_rolled_back_change_moves_nothing(org_a):
    org_id = org_a[0]
    asset_id, (ops, _, _), (open_f, _, _) = _estate(org_id)
    with _session(org_id) as s:
        s.get(Asset, asset_id).team_id = ops
        s.flush()
        s.rollback()
        s.commit()
    assert _team_and_reason(org_id, open_f)[0] is None


def test_reassign_findings_catches_up_what_was_left_behind(org_a):
    org_id, slug, _ = org_a
    asset_id, (ops, _, hand), (open_f, hand_f, _) = _estate(org_id)
    with _session(org_id) as s:      # a Core UPDATE skips the ORM hook: the pre-0.76 state
        s.execute(update(Asset).where(Asset.id == asset_id).values(team_id=ops))
        s.commit()
    assert _team_and_reason(org_id, open_f)[0] is None

    assert reassign_findings(org_slug=slug, apply=False) == 0
    assert _team_and_reason(org_id, open_f)[0] is None        # dry run writes nothing
    assert reassign_findings(org_slug=slug, apply=True) == 0
    assert _team_and_reason(org_id, open_f)[:2] == (ops, "asset owner")
    assert _team_and_reason(org_id, hand_f)[0] == hand
