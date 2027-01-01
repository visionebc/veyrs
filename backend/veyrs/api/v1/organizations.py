"""Settings › Organizations: the organizations of this installation (0.101.0).

Platform administrators only. The one router whose organization comes from the
path: every handler names the target explicitly and `services/organizations.py`
binds it for exactly the rows it writes. Nothing here returns findings, assets
or any other record of an organization the caller has no account in.
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, EmailStr, Field, model_validator
from sqlalchemy.orm import Session

from ...models.tenancy import Organization, Role, User
from ...security import platform, role_guide
from ...security.auth import hash_password
from ...security.deps import Principal, TenantSession, audit_actor
from ...services import audit, identity, intake, organizations, password_policy, shared_settings
from .admin import _within_ceiling
from .schemas import LOCALE_PATTERN
from .updates import platform_admin

router = APIRouter(prefix="/admin/organizations", tags=["administration"])
Admin = Annotated[Principal, Depends(platform_admin)]


class FirstAdministrator(BaseModel):
    """Either somebody of the home organization, or a new account of its own."""
    model_config = ConfigDict(extra="forbid")
    user_id: uuid.UUID | None = None
    email: EmailStr | None = None
    full_name: str | None = Field(default=None, min_length=2, max_length=200)
    password: str | None = Field(default=None, max_length=512)

    @model_validator(mode="after")
    def _one_kind(self) -> "FirstAdministrator":
        if self.user_id is None and not (self.email and self.full_name and self.password):
            raise ValueError("choose an existing person, or give an e-mail address, a name and a password")
        if self.user_id is not None and (self.email or self.full_name or self.password):
            raise ValueError("an existing person keeps their own name, address and password")
        return self


class OrganizationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=2, max_length=200)
    slug: str = Field(min_length=2, max_length=80)
    default_locale: str = Field(default="en", pattern=LOCALE_PATTERN)
    administrator: FirstAdministrator
    shared: list[str] = Field(default_factory=list, max_length=40)


class MemberAdd(BaseModel):
    model_config = ConfigDict(extra="forbid")
    user_id: uuid.UUID
    role_slugs: list[str] = Field(min_length=1, max_length=12)
    convert: bool = False


class IntakeAssign(BaseModel):
    model_config = ConfigDict(extra="forbid")
    #: The organization that receives it.
    organization_id: uuid.UUID


class SharedSections(BaseModel):
    """The sections this organization takes from the main one. Empty = all its own."""
    model_config = ConfigDict(extra="forbid")
    sections: list[str] = Field(max_length=40)


class MemberUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role_slugs: list[str] | None = Field(default=None, min_length=1, max_length=12)
    is_active: bool | None = None


def _refused(exc: organizations.OrganizationError) -> HTTPException:
    return HTTPException(status_code=422 if exc.code == "invalid" else 409,
                         detail={"error": exc.code, "message": str(exc)})


def _org(session: Session, org_id: uuid.UUID) -> Organization:
    org = session.get(Organization, org_id)
    if org is None or org.is_deleted:
        raise HTTPException(status_code=404, detail="organization not found")
    return org


def _roles(session: Session, org_id: uuid.UUID, slugs: list[str], principal: Principal) -> list[Role]:
    known = {r.slug: r for r in organizations.roles_for(session, org_id)}
    missing = sorted(set(slugs) - set(known))
    if missing:
        raise HTTPException(status_code=422, detail=f"unknown roles: {', '.join(missing)}")
    for slug in set(slugs):
        _within_ceiling(principal, known[slug].permissions or [], f"cannot grant role {slug!r}")
    return [known[s] for s in sorted(set(slugs))]


def _person(session: Session, user_id: uuid.UUID, principal: Principal) -> User:
    user = session.get(User, user_id)
    if user is None or user.organization_id != principal.organization_id or user.is_deleted:
        raise HTTPException(status_code=404, detail="user not found")
    return user


def _detail(session: Session, org: Organization) -> dict[str, Any]:
    row = next(o for o in organizations.overview(session) if o["id"] == str(org.id))
    row["members"] = organizations.members(session, org.id)
    row["intake"] = intake.listing(session, org)
    row["sections"] = list(shared_settings.SECTIONS)
    row["roles"] = [{"slug": r.slug, "name": r.name, "description": r.description,
                     "guide": role_guide.explain(r.permissions or [])}
                    for r in organizations.roles_for(session, org.id)]
    return row


@router.get("", summary="Organizations of this installation")
def list_organizations(_: Admin, session: TenantSession) -> dict:
    return {"items": organizations.overview(session)}


@router.get("/{org_id}", summary="One organization: people linked to it and the roles they can hold")
def get_organization_detail(org_id: uuid.UUID, _: Admin, session: TenantSession) -> dict:
    return _detail(session, _org(session, org_id))


@router.post("", status_code=201, summary="Create an organization with its first administrator")
def create_organization(payload: OrganizationCreate, principal: Admin, session: TenantSession,
                        request: Request) -> dict:
    actor = audit_actor(request, principal)
    who = payload.administrator
    person = _person(session, who.user_id, principal) if who.user_id else None
    try:
        org = organizations.create(session, name=payload.name, slug=payload.slug,
                                   locale=payload.default_locale)
        roles = _roles(session, org.id, ["org-admin"], principal)
        organizations.record_both(session, actor, org, home="platform.organization.created",
                                  target="organization.created", changes={"name": {"to": org.name}})
        if person is not None:
            admin = organizations.link(session, org, person, roles)
        else:
            admin = _own_admin(session, org, who, roles)
        if payload.shared:
            _share(session, org, payload.shared, actor)
    except organizations.OrganizationError as exc:
        session.rollback()
        raise _refused(exc) from None
    organizations.record_both(
        session, actor, org, home="platform.organization.member_added",
        target="user.linked" if person else "user.create", object_type="user", object_id=admin.id,
        object_label=admin.email, changes={"roles": {"to": ["org-admin"]}})
    session.commit()
    platform.reset_cache()
    return _detail(session, org)


def _share(session: Session, org: Organization, sections: list[str], actor: dict[str, Any]) -> bool:
    try:
        changes = shared_settings.set_sections(session, org, set(sections))
    except shared_settings.SharedSettingsError as exc:
        raise organizations.OrganizationError(str(exc)) from None
    if changes:
        organizations.record_both(session, actor, org, home="platform.organization.settings_shared",
                                  target="organization.settings_shared", changes=changes)
    return bool(changes)


def _own_admin(session: Session, org: Organization, who: FirstAdministrator, roles: list[Role]) -> User:
    """A first administrator with a sign-in of their own, changed at first use."""
    email = str(who.email).lower()
    with identity.bound(session, org.id):
        try:
            password_policy.check(password_policy.for_org(session, org.id), who.password,
                                  personal=(email, who.full_name))
        except password_policy.PolicyViolation as exc:
            raise organizations.OrganizationError(
                "the password does not meet the policy: " + "; ".join(exc.problems)) from None
        user = User(organization_id=org.id, email=email, full_name=who.full_name,
                    password_hash=hash_password(who.password), password_must_change=True,
                    password_changed_at=dt.datetime.now(dt.timezone.utc), locale=org.default_locale)
        session.add(user)
        session.flush()
        organizations._set_roles(session, user, roles)
    return user


def _set_active(org_id: uuid.UUID, active: bool, principal: Principal, session: Session,
                request: Request) -> dict:
    org = _org(session, org_id)
    word = "reactivated" if active else "suspended"
    try:
        changed = organizations.set_active(session, org, active)
    except organizations.OrganizationError as exc:
        raise _refused(exc) from None
    if changed:
        organizations.record_both(session, audit_actor(request, principal), org,
                                  home=f"platform.organization.{word}", target=f"organization.{word}",
                                  changes={"is_active": {"from": not active, "to": active}})
        session.commit()
        platform.reset_cache()
    return _detail(session, org)


@router.post("/{org_id}/suspend", summary="Close an organization without deleting anything")
def suspend_organization(org_id: uuid.UUID, principal: Admin, session: TenantSession,
                         request: Request) -> dict:
    return _set_active(org_id, False, principal, session, request)


@router.post("/{org_id}/reactivate", summary="Open a suspended organization again")
def reactivate_organization(org_id: uuid.UUID, principal: Admin, session: TenantSession,
                            request: Request) -> dict:
    return _set_active(org_id, True, principal, session, request)


@router.put("/{org_id}/shared", summary="Choose which settings this organization takes from the main one")
def share_settings(org_id: uuid.UUID, payload: SharedSections, principal: Admin, session: TenantSession,
                   request: Request) -> dict:
    """Turning a section on sets the organization's own values aside and gives it a
    read-only copy that follows the original; turning it off deletes the copy and
    puts them back. Deadlines and risk scores of its open findings are recomputed.
    """
    org = _org(session, org_id)
    try:
        changed = _share(session, org, payload.sections, audit_actor(request, principal))
    except organizations.OrganizationError as exc:
        session.rollback()
        raise _refused(exc) from None
    if changed:
        session.commit()
    return _detail(session, org)


@router.post("/{org_id}/intake/{kind}/{item_id}/assign",
             summary="Assign one of this organization's data sources to another organization")
def assign_intake(org_id: uuid.UUID, kind: str, item_id: uuid.UUID, payload: IntakeAssign,
                  principal: Admin, session: TenantSession, request: Request) -> dict:
    """It is created there with its configuration and credential and starts from zero;
    what it already brought in stays here. The original is turned off without its
    credential, or removed if it was never used."""
    source, target = _org(session, org_id), _org(session, payload.organization_id)
    try:
        done = intake.assign(session, kind, item_id, source, target)
    except LookupError:
        raise HTTPException(status_code=404, detail="not found") from None
    except intake.IntakeError as exc:
        session.rollback()
        raise HTTPException(status_code=409, detail={"error": "refused", "message": str(exc)}) from None
    actor = audit_actor(request, principal)
    # Three rows at most: home, who had it, who has it now. Neither tenant is told the other's name.
    audit.record(session, action="intake.assigned", object_type=kind, object_id=done["id"],
                 object_label=done["name"], changes={"organization": {"from": source.slug, "to": target.slug},
                                                     "original": {"to": done["original"]}}, **actor)
    for org, action in ((source, "intake.given_away"), (target, "intake.received")):
        if org.id != principal.organization_id:
            with identity.bound(session, org.id):
                audit.record(session, action=action, object_type=kind,
                             object_id=done["id"] if org is target else item_id, object_label=done["name"],
                             **{**actor, "organization_id": org.id})
    session.commit()
    return _detail(session, source)


@router.post("/{org_id}/members", status_code=201,
             summary="Give somebody of the home organization access to this one")
def add_organization_member(org_id: uuid.UUID, payload: MemberAdd, principal: Admin,
                            session: TenantSession, request: Request) -> dict:
    org = _org(session, org_id)
    person = _person(session, payload.user_id, principal)
    roles = _roles(session, org.id, payload.role_slugs, principal)
    try:
        row = organizations.link(session, org, person, roles, convert=payload.convert)
    except organizations.OrganizationError as exc:
        session.rollback()
        raise _refused(exc) from None
    organizations.record_both(
        session, audit_actor(request, principal), org, home="platform.organization.member_added",
        target="user.linked", object_type="user", object_id=row.id, object_label=row.email,
        changes={"roles": {"to": [r.slug for r in roles]}, "converted": {"to": payload.convert}})
    session.commit()
    return _detail(session, org)


def _member(session: Session, org_id: uuid.UUID, member_id: uuid.UUID) -> User:
    row = organizations.member(session, org_id, member_id)
    if row is None:
        raise HTTPException(status_code=404, detail="user not found")
    return row


@router.patch("/{org_id}/members/{member_id}", summary="Change a linked person's roles or access here")
def update_organization_member(org_id: uuid.UUID, member_id: uuid.UUID, payload: MemberUpdate,
                               principal: Admin, session: TenantSession, request: Request) -> dict:
    org = _org(session, org_id)
    row = _member(session, org.id, member_id)
    roles = _roles(session, org.id, payload.role_slugs, principal) if payload.role_slugs else None
    if payload.is_active and not row.is_active:
        primary = identity.primary_of(session, row)
        if primary is None or primary.is_deleted or not primary.is_active:
            raise HTTPException(status_code=422, detail="the person's main account is not active")
    changes: dict[str, Any] = {}
    if roles is not None:
        changes["roles"] = {"to": [r.slug for r in roles]}
    if payload.is_active is not None and payload.is_active != row.is_active:
        changes["is_active"] = {"from": row.is_active, "to": payload.is_active}
    if changes:
        organizations.update_member(session, row, roles=roles, active=payload.is_active)
        organizations.record_both(
            session, audit_actor(request, principal), org,
            home="platform.organization.member_updated", target="user.update", object_type="user",
            object_id=row.id, object_label=row.email, changes=changes)
        session.commit()
    return _detail(session, org)


@router.delete("/{org_id}/members/{member_id}", status_code=204, response_model=None,
               response_class=Response, summary="Take away a linked person's access to this organization")
def remove_organization_member(org_id: uuid.UUID, member_id: uuid.UUID, principal: Admin,
                               session: TenantSession, request: Request) -> None:
    org = _org(session, org_id)
    row = _member(session, org.id, member_id)
    organizations.update_member(session, row, remove=True)
    organizations.record_both(
        session, audit_actor(request, principal), org, home="platform.organization.member_removed",
        target="user.unlinked", object_type="user", object_id=row.id, object_label=row.email)
    session.commit()
