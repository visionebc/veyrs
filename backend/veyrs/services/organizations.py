"""Creating, suspending and populating organizations (0.101.0).

Until now a second organization could only be created on the host (`veyrs
bootstrap`). `create` is the one code path both use. What a platform
administrator does here never reads the data of another organization: it writes
the organization row, its built-in policies and the accounts it is asked to
link. To see an organization's findings or assets a person needs an account in
it (services/identity.py).

Every action leaves two audit rows: one in the home organization, whose
administrator did it, and one in the organization it was done to.
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from sqlalchemy import func, or_, select, update
from sqlalchemy.orm import Session

from ..models.tenancy import Organization, RefreshToken, Role, User, UserRole
from ..security import platform
from ..security.auth import end_sessions
from . import audit, identity, org_slug, shared_settings, tenant_defaults


class OrganizationError(ValueError):
    """Refused; the text is for the administrator."""

    def __init__(self, message: str, code: str = "invalid") -> None:
        super().__init__(message)
        self.code = code


def create(session: Session, *, name: str, slug: str, locale: str = "en",
           invoicing_code: str | None = None) -> Organization:
    """A new organization with the built-in SLA policies and risk profiles."""
    value = org_slug.normalise(slug)
    if not org_slug.SLUG_RE.match(value):
        raise OrganizationError("a slug is 2-80 characters: lower-case letters, digits and "
                                "hyphens, starting with a letter or digit")
    if org_slug.find(session, value) is not None:
        raise OrganizationError("another organization already uses that slug", "taken")
    org = Organization(name=name.strip(), slug=value, default_locale=locale,
                       invoicing_code=invoicing_code, settings={})
    session.add(org)
    session.flush()
    with identity.bound(session, org.id):
        tenant_defaults.seed(session, org.id)
    return org


def record_both(session: Session, actor: dict[str, Any], org: Organization, *, home: str,
                target: str, changes: dict[str, Any] | None = None, object_type: str = "organization",
                object_id: Any = None, object_label: str | None = None) -> None:
    """One audit row where the administrator works and one where it happened."""
    audit.record(session, action=home, object_type="organization", object_id=org.id,
                 object_label=org.slug,
                 changes={**(changes or {}), **({"object": {"to": object_label}} if object_label else {})},
                 **actor)
    if str(org.id) == str(actor["organization_id"]):
        return
    with identity.bound(session, org.id):
        audit.record(session, action=target, object_type=object_type, object_id=object_id or org.id,
                     object_label=object_label or org.slug, changes=changes,
                     **{**actor, "organization_id": org.id})


def set_active(session: Session, org: Organization, active: bool) -> bool:
    """Suspend or reactivate. False when it already was so.

    Suspending closes every way in at once (sign-in, sessions, API keys,
    agents, inbound feeds) and stops its scheduled work; nothing is deleted.
    Sessions are ended for good: reactivating must not revive them.
    """
    if org.is_active == active:
        return False
    if not active and org.id == platform.home_organization_id():
        raise OrganizationError("this is the organization VEYRS was installed for: it cannot be "
                                "suspended", "home")
    org.is_active = active
    if not active:
        with identity.bound(session, None):      # credential tables, across tenants
            session.execute(update(User).where(User.organization_id == org.id)
                            .values(token_version=User.token_version + 1)
                            .execution_options(synchronize_session=False))
            session.execute(update(RefreshToken).where(
                RefreshToken.user_id.in_(select(User.id).where(User.organization_id == org.id)),
                RefreshToken.revoked_at.is_(None))
                .values(revoked_at=dt.datetime.now(dt.timezone.utc))
                .execution_options(synchronize_session=False))
    session.flush()
    platform.reset_cache()
    return True


def roles_for(session: Session, org_id: uuid.UUID) -> list[Role]:
    """Built-in roles and that organization's own (`roles` has no RLS)."""
    return list(session.execute(select(Role).where(
        or_(Role.organization_id == org_id, Role.organization_id.is_(None)))
        .order_by(Role.is_builtin.desc(), Role.name)).scalars())


def _set_roles(session: Session, row: User, roles: list[Role]) -> None:
    session.query(UserRole).filter(UserRole.user_id == row.id).delete(synchronize_session=False)
    for role in roles:
        session.add(UserRole(organization_id=row.organization_id, user_id=row.id, role_id=role.id))


def link(session: Session, org: Organization, primary: User, roles: list[Role], *,
         convert: bool = False) -> User:
    """Give a person of the home organization an account in `org`.

    An account of that organization with the same address is somebody's own
    sign-in: it is only turned into a linked one when asked (`convert`), and
    then loses its password and second factor. It keeps its history.
    """
    if org.id == primary.organization_id:
        raise OrganizationError("that is the person's own organization")
    if primary.organization_id != platform.home_organization_id() or primary.primary_user_id:
        raise OrganizationError("only accounts of the organization VEYRS was installed for can be "
                                "added to others")
    if primary.is_deleted or not primary.is_active:
        raise OrganizationError("that account is not active")
    with identity.bound(session, org.id):
        row = session.execute(select(User).where(
            User.organization_id == org.id,
            or_(User.primary_user_id == primary.id, User.email == primary.email))
            .order_by(User.primary_user_id.is_(None))).scalars().first()
        if row is not None and not row.is_deleted:
            if row.primary_user_id == primary.id:
                raise OrganizationError("that person already belongs to this organization", "exists")
            if row.primary_user_id is not None:
                raise OrganizationError("another person's account already uses that address there",
                                        "taken")
            if not convert:
                raise OrganizationError(
                    "this organization already has its own account with that address. Converting it "
                    "keeps its history and roles you choose here, and removes its password: the "
                    "person signs in with their main account", "convert")
        if row is None:
            row = User(organization_id=org.id, email=primary.email, full_name=primary.full_name,
                       locale=primary.locale)
            session.add(row)
        # Nothing here may be a second way in, whatever the row was before.
        row.primary_user_id = primary.id
        row.email, row.full_name = primary.email, primary.full_name
        row.username = row.password_hash = row.ldap_dn = row.oidc_subject = None
        row.password_must_change = row.is_superuser = False
        row.mfa_enabled, row.mfa_method, row.mfa_secret = False, None, None
        row.mfa_recovery_codes = row.mfa_telegram_chat_id = row.mfa_last_step = None
        row.is_active, row.deleted_at = True, None
        session.flush()
        end_sessions(session, row)
        _set_roles(session, row, roles)
        session.flush()
    return row


def members(session: Session, org_id: uuid.UUID) -> list[dict[str, Any]]:
    """The linked people of an organization. Its own accounts are its own business."""
    with identity.bound(session, org_id):
        rows = session.execute(select(User).where(
            User.organization_id == org_id, User.primary_user_id.is_not(None),
            User.deleted_at.is_(None)).order_by(User.full_name)).scalars().all()
        granted: dict[uuid.UUID, list[str]] = {}
        for user_id, slug in session.execute(
                select(UserRole.user_id, Role.slug).join(Role, Role.id == UserRole.role_id)
                .where(UserRole.user_id.in_([r.id for r in rows]))).all():
            granted.setdefault(user_id, []).append(slug)
    return [{"id": str(r.id), "primary_user_id": str(r.primary_user_id), "email": r.email,
             "full_name": r.full_name, "is_active": r.is_active,
             "roles": sorted(set(granted.get(r.id, []))), "last_login_at": r.last_login_at}
            for r in rows]


def member(session: Session, org_id: uuid.UUID, member_id: uuid.UUID) -> User | None:
    with identity.bound(session, org_id):
        row = session.get(User, member_id)
    if (row is None or row.organization_id != org_id or row.primary_user_id is None or row.is_deleted):
        return None
    return row


def update_member(session: Session, row: User, *, roles: list[Role] | None = None,
                  active: bool | None = None, remove: bool = False) -> None:
    with identity.bound(session, row.organization_id):
        if roles is not None:
            _set_roles(session, row, roles)
        if active is not None:
            row.is_active = active
        if remove:
            row.is_active, row.deleted_at = False, dt.datetime.now(dt.timezone.utc)
        if active is False or remove:
            end_sessions(session, row)
        session.flush()


def overview(session: Session) -> list[dict[str, Any]]:
    """Every organization with head counts, the home one first. No tenant data."""
    home = platform.home_organization_id()
    with identity.bound(session, None):
        counts = {org_id: (own, linked) for org_id, own, linked in session.execute(
            select(User.organization_id, func.count().filter(User.primary_user_id.is_(None)),
                   func.count().filter(User.primary_user_id.is_not(None)))
            .where(User.deleted_at.is_(None)).group_by(User.organization_id)).all()}
    orgs = session.execute(select(Organization).where(Organization.deleted_at.is_(None))
                           .order_by(Organization.name)).scalars().all()
    return sorted(({"id": str(o.id), "name": o.name, "slug": o.slug, "is_active": o.is_active,
                    "is_home": o.id == home, "shared": shared_settings.shared_sections(o), "default_locale": o.default_locale,
                    "created_at": o.created_at, "users": counts.get(o.id, (0, 0))[0],
                    "linked_users": counts.get(o.id, (0, 0))[1]} for o in orgs),
                  key=lambda o: not o["is_home"])
