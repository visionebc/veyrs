"""One person in several organizations (0.101.0).

A `users` row belongs to one organization and everything hangs from it: roles,
teams, tickets, the audit trail. That stays. A person who works in several has
one row in each, and the extra rows are LINKED (`users.primary_user_id`) to the
primary one, which is the only one that holds a credential:

  * the password, the second factor, LDAP / RADIUS / SSO: the primary's;
  * roles, teams, team scope, notifications: each organization's own.

The primary account must live in the HOME organization (`security.platform`),
the one VEYRS was installed for. Whoever administers the organization of the
primary controls how that person signs in (they can set the password or point
the directory at a server of theirs), so a primary inside a customer's tenant
would let that customer into every other organization the person belongs to.

A linked row never signs in by itself: `/auth/login` with its organization
authenticates the primary and enters the linked one, and `/auth/switch` moves a
session between them.
"""
from __future__ import annotations

import datetime as dt
import uuid
from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session

from ..db import current_tenant, set_tenant
from ..models.tenancy import Organization, RefreshToken, User


class LinkError(ValueError):
    """The accounts cannot be linked as asked."""


@contextmanager
def bound(session: Session, org_id: uuid.UUID | None) -> Iterator[Session]:
    """Run a block under another tenant, then return to the caller's.

    `None` = unbound: only the credential tables (`cli.RLS_TABLES_PREAUTH`)
    answer, which is what following a person across organizations needs.
    Pending changes are flushed on both sides, under the tenant they belong to.
    """
    before = current_tenant(session)
    session.flush()
    set_tenant(session, org_id)
    try:
        yield session
        session.flush()
    finally:
        # After a database error the transaction is dead and cannot take the
        # SET; the caller rolls back, and the next transaction re-binds this.
        if session.is_active:
            set_tenant(session, before)
        else:
            session.info["veyrs_tenant"] = before or ""


def primary_of(session: Session, user: User) -> User | None:
    """The account that holds this person's credential (the row itself if not linked)."""
    if user.primary_user_id is None:
        return user
    with bound(session, None):
        return session.get(User, user.primary_user_id)


def usable(primary: User | None) -> bool:
    return bool(primary and primary.is_active and not primary.is_deleted and not primary.is_locked)


def accounts(session: Session, user: User) -> list[tuple[User, Organization]]:
    """Every organization this person can enter now, the primary's first."""
    root = user.primary_user_id or user.id
    with bound(session, None):
        rows = session.execute(
            select(User, Organization).join(Organization, Organization.id == User.organization_id)
            .where(or_(User.id == root, User.primary_user_id == root),
                   User.deleted_at.is_(None), User.is_active.is_(True),
                   Organization.is_active.is_(True), Organization.deleted_at.is_(None))
        ).all()
    return sorted(((u, o) for u, o in rows), key=lambda r: (r[0].id != root, r[1].name.lower()))


def linked(session: Session, primary_id: uuid.UUID) -> list[User]:
    """The person's rows in other organizations, inactive ones included."""
    with bound(session, None):
        return list(session.execute(select(User).where(
            User.primary_user_id == primary_id, User.deleted_at.is_(None))).scalars())


def end_linked_sessions(session: Session, primary_id: uuid.UUID) -> None:
    """The other half of `security.auth.end_sessions` for a primary account."""
    with bound(session, None):
        ids = list(session.execute(select(User.id).where(User.primary_user_id == primary_id)).scalars())
        if not ids:
            return
        session.execute(update(User).where(User.id.in_(ids))
                        .values(token_version=User.token_version + 1)
                        .execution_options(synchronize_session="fetch"))
        session.execute(update(RefreshToken).where(
            RefreshToken.user_id.in_(ids), RefreshToken.revoked_at.is_(None))
            .values(revoked_at=dt.datetime.now(dt.timezone.utc))
            .execution_options(synchronize_session=False))


def follow_primary(session: Session, primary: User, actor: dict) -> None:
    """Carry a primary's name, address and deactivation to its linked rows.

    Deactivating or deleting the primary closes every organization; turning it
    back on does not reopen them, each organization decides. An address another
    account of that organization already uses is left as it was there.
    Every change is audited in the organization it happened in.
    """
    from . import audit

    for row in linked(session, primary.id):
        with bound(session, row.organization_id):
            changes: dict = {}
            if row.full_name != primary.full_name:
                changes["full_name"] = {"from": row.full_name, "to": primary.full_name}
                row.full_name = primary.full_name
            if row.email != primary.email and session.execute(select(User.id).where(
                    User.organization_id == row.organization_id, User.email == primary.email,
                    User.id != row.id)).first() is None:
                changes["email"] = {"from": row.email, "to": primary.email}
                row.email = primary.email
            if row.is_active and (not primary.is_active or primary.is_deleted):
                changes["is_active"] = {"from": True, "to": False}
                row.is_active = False
            if changes:
                audit.record(session, action="user.update", object_type="user", object_id=row.id,
                             object_label=row.email, changes=changes,
                             **{**actor, "organization_id": row.organization_id})
