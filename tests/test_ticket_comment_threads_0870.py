"""0.87.0 - ticket comments as conversations: replies in threads, @mentions.

* A reply joins the thread of the comment it answers (one level: a reply to a
  reply lands under the same top comment).
* `@[Name](user:<uuid>)` in a body notifies that person once; a mention of
  someone outside the organization is refused, not silently dropped.
* `GET /tickets/mentionable` lists the organization's active users to whoever
  may comment (ticket:write), without needing user:read.
"""
from __future__ import annotations

import uuid

from veyrs.db import SessionLocal, set_tenant
from veyrs.models import Notification, TicketComment, User
from veyrs.services import ticketing


def _user(org_id, name):
    with SessionLocal() as session:
        set_tenant(session, org_id)
        u = User(organization_id=org_id, email=f"{uuid.uuid4().hex[:8]}@example.test", full_name=name)
        session.add(u)
        session.commit()
        return u.id


def test_replies_thread_and_mentions_notify_once(client, org_a, org_b, admin_a):
    org_id, _, _ = org_a
    tag = uuid.uuid4().hex[:6]
    carol = _user(org_id, f"Carol {tag}")
    stranger = _user(org_b[0], f"Stranger {tag}")
    with SessionLocal() as session:
        set_tenant(session, org_id)
        ticket = ticketing.create_ticket(session, org_id, ticket_type="incident", title="t")
        elsewhere = ticketing.create_ticket(session, org_id, ticket_type="incident", title="u")
        foreign = ticketing.add_comment(session, elsewhere, "on another ticket")
        session.commit()
        tid, foreign_id = ticket.id, foreign.id
    url = f"/api/v1/tickets/{tid}/comments"
    body = f"**Look** at this @[Carol {tag}](user:{carol})"

    root = client.post(url, json={"body": body}, headers=admin_a)
    assert root.status_code == 201, root.text
    root = root.json()["id"]
    reply = client.post(url, json={"body": "on it", "parent_id": root}, headers=admin_a).json()["id"]
    nested = client.post(url, json={"body": "done", "parent_id": reply}, headers=admin_a).json()["id"]

    assert client.post(url, json={"body": f"@[X](user:{stranger})"}, headers=admin_a).status_code == 422
    assert client.post(url, json={"body": "x", "parent_id": str(foreign_id)}, headers=admin_a).status_code == 422
    # Editing keeps Carol's mention: she is not told twice.
    assert client.patch(f"{url}/{root}", json={"body": body + " please"}, headers=admin_a).status_code == 200

    detail = client.get(f"/api/v1/tickets/{tid}", headers=admin_a).json()
    by_id = {c["id"]: c for c in detail["comments"]}
    assert len(by_id) == 3                      # the refused ones left nothing behind
    assert by_id[root]["parent_id"] is None
    assert by_id[reply]["parent_id"] == by_id[nested]["parent_id"] == root
    assert [e for e in detail["events"] if e["event"] == "mentioned"][0]["details"]["users"] == [f"Carol {tag}"]
    with SessionLocal() as session:
        set_tenant(session, org_id)
        sent = session.query(Notification).filter_by(recipient_user_id=carol, event="ticket.mentioned",
                                                     channel="in_app").all()
        assert len(sent) == 1 and f"@Carol {tag}" in sent[0].body and "user:" not in sent[0].body
        assert session.query(TicketComment).filter_by(ticket_id=tid).count() == 3

    people = client.get(f"/api/v1/tickets/mentionable?q={tag}", headers=admin_a).json()
    assert [p["id"] for p in people] == [str(carol)]   # never the other tenant's user


def test_mention_parsing():
    a, b = uuid.uuid4(), uuid.uuid4()
    body = f"@[Ann](user:{a}) and @[Bob](user:{b}) and again @[Ann](user:{a}), not @plain"
    assert ticketing.mentioned_ids(body) == [a, b]
    assert ticketing.plain_text(body) == "@Ann and @Bob and again @Ann, not @plain"
