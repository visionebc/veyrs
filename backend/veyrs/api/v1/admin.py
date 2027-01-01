"""Tenant administration: organizations, users, teams, departments, roles,
API keys and the audit trail.

Tenancy rule enforced in every handler: the organization is taken from the
authenticated principal, NEVER from the request body or path. A caller cannot
address another tenant's object even by guessing its UUID, because every query
is filtered on `principal.organization_id` (and RLS backs that up).
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Annotated

from fastapi import Response, APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ...models.audit import AuditLog, AuthEvent
from ...models.tenancy import (
    ApiKey, Department, Organization, RefreshToken, Role, Team, TeamMember, User, UserRole,
)
from ...security import permissions as perms
from ...security.auth import end_sessions, hash_password, new_api_key
from ...security.deps import (
    CurrentPrincipal, Principal, TenantSession, audit_actor as _actor, effective_permissions, require,
)
from ...security import platform
from ...security import scope as team_scope
from ...services import audit, identity, ldap_auth, mfa_policy, oidc_auth, password_policy, radius_auth, risk_register_mode, scanning, ticketing_mode
from ...services import org_slug
from .schemas import (
    MfaPolicyUpdate,
    PasswordPolicyUpdate,
    OidcSettingsUpdate,
    RadiusSettingsUpdate,
    RadiusTestRequest,
    ApiKeyCreate, ApiKeyCreated, ApiKeyOut, ApiKeyPolicyUpdate, AuditOut, DepartmentCreate, DepartmentOut,
    OrganizationOut, OrganizationSlugUpdate, OrganizationUpdate, Page, RoleCreate, RoleOut, RoleUpdate,
    LdapSettingsUpdate, LdapTestRequest, RiskRegisterUpdate, ScanningUpdate,
    TicketingUpdate,
    TeamCreate, TeamMemberOut, TeamMemberUpdate, TeamOut, TeamUpdate, UserCreate, UserOut, UserScopeUpdate, UserSetPassword,
    UserUpdate,
)

router = APIRouter(tags=["administration"])


def _roles_of(session: Session, user_ids: list[uuid.UUID]) -> dict[uuid.UUID, list[str]]:
    if not user_ids:
        return {}
    rows = session.execute(
        select(UserRole.user_id, Role.slug)
        .join(Role, Role.id == UserRole.role_id)
        .where(UserRole.user_id.in_(user_ids))
    ).all()
    out: dict[uuid.UUID, list[str]] = {}
    for user_id, slug in rows:
        out.setdefault(user_id, []).append(slug)
    return out


# --- organization ---------------------------------------------------------


@router.get("/organization", response_model=OrganizationOut, summary="Own organization")
def get_organization(principal: Annotated[Principal, Depends(require("organization:read"))],
                     session: TenantSession) -> OrganizationOut:
    org = session.get(Organization, principal.organization_id)
    if org is None:
        raise HTTPException(status_code=404, detail="organization not found")
    return _org_out(org)


def _org_out(org: Organization) -> OrganizationOut:
    out = OrganizationOut.model_validate(org)
    out.previous_slugs = org_slug.previous(org)
    return out


@router.patch("/organization", response_model=OrganizationOut, summary="Update own organization")
def update_organization(
    payload: OrganizationUpdate,
    principal: Annotated[Principal, Depends(require("organization:write"))],
    session: TenantSession,
    request: Request,
) -> OrganizationOut:
    org = session.get(Organization, principal.organization_id)
    if org is None:
        raise HTTPException(status_code=404, detail="organization not found")
    before = org.as_dict()
    for field, value in payload.model_dump(exclude_unset=True).items():
        setattr(org, field, value)
    audit.record(session, action="organization.update", object_type="organization",
                 object_id=org.id, object_label=org.slug,
                 changes=audit.diff(before, org.as_dict()), **_actor(request, principal))
    session.commit()
    return _org_out(org)


@router.put("/organization/slug", response_model=OrganizationOut,
            summary="Change the organization slug (the sign-in identifier)")
def change_organization_slug(
    payload: OrganizationSlugUpdate,
    principal: Annotated[Principal, Depends(require("settings:admin"))],
    session: TenantSession,
    request: Request,
) -> OrganizationOut:
    """0.52.0. The old slug is kept as an alias (services/org_slug.py): people
    who type it at sign-in still get in, and the Sentinel feed, SOAR inbound
    webhook and SSO start URLs that carry it keep working. New links use the
    new one. `settings:admin` and estate-wide: it changes what everybody types.
    """
    team_scope.refuse_if_restricted(
        principal.scope,
        "the organization slug is what every account signs in with and "
        "requires an estate-wide role grant",
    )
    try:
        result = org_slug.change(session, principal.organization_id, payload.slug)
    except org_slug.SlugError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    org = session.get(Organization, principal.organization_id)
    if result["changed"]:
        audit.record(session, action="organization.slug_changed", object_type="organization",
                     object_id=org.id, object_label=org.slug,
                     changes={"slug": {"from": result["from"], "to": result["to"]},
                              "previous_slugs": {"to": result["previous_slugs"]}},
                     **_actor(request, principal))
    try:
        session.commit()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status_code=422,
                            detail="another organization already uses that slug") from None
    return _org_out(org)


# --- users ----------------------------------------------------------------


@router.get("/scanning", summary="Is VEYRS allowed to run scans itself?")
def get_scanning(
    principal: Annotated[Principal, Depends(require("settings:read"))],
    session: TenantSession,
) -> dict:
    """Read-open on purpose.

    An operator looking at an empty scan queue has to be able to tell "nothing
    is scheduled" from "this platform does not scan"; making that answer an
    admin secret is how the first one gets debugged for an afternoon.
    """
    state = scanning.state(session, principal.organization_id)
    state["queued_jobs"] = scanning.queued_job_count(session, principal.organization_id)
    return state


@router.put("/scanning", summary="Turn active scanning on or off")
def set_scanning(
    payload: ScanningUpdate,
    request: Request,
    principal: Annotated[Principal, Depends(require("settings:admin"))],
    session: TenantSession,
) -> dict:
    """`settings:admin`, and never a team-scoped grant.

    The switch governs the whole estate: a team that could turn scanning off
    would silently stop the sweeps every other team's findings depend on. The
    refusal is the same one policy writes take in `policies` (phase 28).
    """
    team_scope.refuse_if_restricted(
        principal.scope,
        "the scanning mode governs the whole estate and cannot be changed by a "
        "team-scoped identity; it requires an estate-wide role grant",
    )
    before = scanning.state(session, principal.organization_id)
    state = scanning.set_enabled(
        session,
        principal.organization_id,
        payload.active_scanning_enabled,
        actor_id=principal.user_id,
        reason=payload.reason,
        cancel_queued_jobs=payload.cancel_queued_jobs,
    )
    audit.record(
        session,
        action="organization.scanning_mode_changed",
        object_type="organization",
        object_id=principal.organization_id,
        object_label="active scanning",
        changes={
            "active_scanning_enabled": [
                before["active_scanning_enabled"], state["active_scanning_enabled"]
            ],
            "reason": payload.reason,
            "jobs_cancelled": state.get("jobs_cancelled", 0),
        },
        **_actor(request, principal),
    )
    session.commit()
    return state


# --- two-factor policy (services/mfa_policy.py) ---------------------------


@router.get("/mfa-policy", summary="Does this organization require a second factor?")
def get_mfa_policy(
    principal: Annotated[Principal, Depends(require("settings:read"))],
    session: TenantSession,
) -> dict:
    return mfa_policy.state(session, principal.organization_id)


@router.put("/mfa-policy", summary="Require a second factor for everyone, and choose the methods")
def set_mfa_policy(
    payload: MfaPolicyUpdate,
    request: Request,
    principal: Annotated[Principal, Depends(require("settings:admin"))],
    session: TenantSession,
) -> dict:
    """Accounts without a factor are sent to enrolment at their next sign-in.

    Never a lock-out: the password still opens the enrolment screen. Applies
    to platform administrators of this organization too.
    """
    team_scope.refuse_if_restricted(
        principal.scope,
        "the two-factor policy governs every account of the organization and "
        "requires an estate-wide role grant",
    )
    if payload.require_mfa is None and payload.methods is None:
        raise HTTPException(status_code=422, detail="nothing to change: send require_mfa and/or methods")
    before = mfa_policy.state(session, principal.organization_id)
    try:
        state = mfa_policy.update(session, principal.organization_id,
                                  require_mfa=payload.require_mfa, methods=payload.methods,
                                  actor_id=principal.user_id)
    except mfa_policy.PolicyError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    changes = {}
    if state["require_mfa"] != before["require_mfa"]:
        changes["require_mfa"] = {"from": before["require_mfa"], "to": state["require_mfa"]}
    if state["methods"] != before["methods"]:
        changes["methods"] = {"from": before["methods"], "to": state["methods"]}
    audit.record(session, action="organization.mfa_policy_changed", object_type="organization",
                 object_id=principal.organization_id,
                 object_label="methods" if payload.methods is not None else "require_mfa",
                 changes=changes, **_actor(request, principal))
    session.commit()
    return state


# --- password policy (services/password_policy.py, 0.44.0) ----------------


@router.get("/password-policy", summary="The password rules of this organization")
def get_password_policy(
    principal: Annotated[Principal, Depends(require("settings:read"))],
    session: TenantSession,
) -> dict:
    policy = password_policy.for_org(session, principal.organization_id)
    return {"policy": policy, "rules": password_policy.describe(policy),
            "floor": password_policy.floor(),
            "accounts": password_policy.summary(session, principal.organization_id, policy)}


@router.put("/password-policy", summary="Change the password rules of this organization")
def set_password_policy(
    payload: PasswordPolicyUpdate,
    request: Request,
    principal: Annotated[Principal, Depends(require("settings:admin"))],
    session: TenantSession,
) -> dict:
    team_scope.refuse_if_restricted(
        principal.scope,
        "the password policy governs every account of the organization and "
        "requires an estate-wide role grant",
    )
    before = password_policy.for_org(session, principal.organization_id)
    try:
        after = password_policy.update(session, principal.organization_id,
                                       payload.model_dump(exclude_none=True))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    audit.record(session, action="organization.password_policy_changed", object_type="organization",
                 object_id=principal.organization_id, object_label="password_policy",
                 changes={k: {"from": before[k], "to": after[k]} for k in after if before.get(k) != after[k]},
                 **_actor(request, principal))
    session.commit()
    return {"policy": after, "rules": password_policy.describe(after), "floor": password_policy.floor(),
            "accounts": password_policy.summary(session, principal.organization_id, after)}


def _teams_of(session: Session, user_ids: list[uuid.UUID]) -> dict[uuid.UUID, list[dict]]:
    out: dict[uuid.UUID, list[dict]] = {}
    for member, team in session.execute(
        select(TeamMember, Team).join(Team, Team.id == TeamMember.team_id)
        .where(TeamMember.user_id.in_(user_ids or [uuid.uuid4()])).order_by(Team.name)
    ).all():
        out.setdefault(member.user_id, []).append({
            "team_id": str(team.id), "name": team.name,
            "role_in_team": member.role_in_team, "emails": list(member.emails or [])})
    return out


def _user_out(user: User, roles: list[str], policy: dict) -> UserOut:
    """UserOut plus where this account's password stands (0.45.0)."""
    out = UserOut.model_validate(user)
    out.roles = sorted(roles)
    out.linked = user.primary_user_id is not None
    st = password_policy.state(user, policy)
    out.password_expires_at = st["expires_at"]
    if not st["local"]:
        out.password_state = "not_local"
    elif st["change_required"] == "administrator":
        out.password_state = "change_required"
    elif st["change_required"] == "expired":
        out.password_state = "expired"
    else:
        out.password_state = "expiring" if st["warn"] else "ok"
    return out


# --- ticketing mode (internal queue vs external ITSM) ---------------------


@router.get("/ticketing", summary="Which system owns remediation work")
def get_ticketing(
    principal: Annotated[Principal, Depends(require("settings:read"))],
    session: TenantSession,
) -> dict:
    """Read-open, like `/scanning` and unlike `/ldap`.

    The console needs this on EVERY page load to decide whether the Tickets
    section exists at all, so gating it on `settings:admin` would hide the menu
    from every non-admin -- which looks exactly like the bug this mode is
    supposed to fix. It is also safe to read: unlike the directory payload, it
    names no host, no service account and no secret. The connector's own
    credentials stay behind `ticket:admin` in `/integrations/connectors`.
    """
    return ticketing_mode.state(session, principal.organization_id)


@router.put("/ticketing", summary="Choose the internal queue or an external ITSM")
def set_ticketing(
    payload: TicketingUpdate,
    request: Request,
    principal: Annotated[Principal, Depends(require("settings:admin"))],
    session: TenantSession,
) -> dict:
    """Same refusal as the scanning switch, for the same reason.

    Nothing is migrated or closed. Internal tickets that already exist stay
    open and stay transitionable -- see the table in `services/ticketing_mode`.
    A switch that tidied the menu by closing 40 tickets in flight would be
    destroying the record of work somebody is doing.
    """
    team_scope.refuse_if_restricted(
        principal.scope,
        "the ticketing mode governs the whole estate and cannot be changed by a "
        "team-scoped identity; it requires an estate-wide role grant",
    )
    before = ticketing_mode.state(session, principal.organization_id)
    try:
        state = ticketing_mode.set_mode(
            session, principal.organization_id,
            payload.model_dump(exclude={"reason"}, exclude_unset=True),
            actor_id=principal.user_id, reason=payload.reason,
        )
    except ticketing_mode.TicketingModeInvalid as exc:
        # 422 rather than 400: every complaint `validate` makes is about the
        # content of a field the caller sent.
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    audit.record(
        session,
        action="organization.ticketing_mode_changed",
        object_type="organization",
        object_id=principal.organization_id,
        object_label="ticketing mode",
        changes={
            "mode": [before["mode"], state["mode"]],
            "connector_id": [before["connector_id"], state["connector_id"]],
            "reason": payload.reason,
            # Recorded at the moment of the flip: "there were 37 open internal
            # tickets when we moved to Jira" is the number the next reader
            # needs, and it is unrecoverable afterwards.
            "open_internal_tickets": before["open_internal_tickets"],
        },
        **_actor(request, principal),
    )
    session.commit()
    return state


# --- risk register (on or off for this tenant) ----------------------------


@router.get("/risk-register", summary="Does this organization keep a risk register?")
def get_risk_register(
    principal: Annotated[Principal, Depends(require("settings:read"))],
    session: TenantSession,
) -> dict:
    """Read-open, like `/scanning` and `/ticketing`.

    The console needs this on every page load to decide whether the Risk
    Register section exists at all, so gating it on `settings:admin` would hide
    the menu from every non-admin -- which looks exactly like the bug the switch
    is supposed to make visible. It names no host, no account and no secret.
    """
    return risk_register_mode.state(session, principal.organization_id)


@router.put("/risk-register", summary="Turn the risk register on or off")
def set_risk_register(
    payload: RiskRegisterUpdate,
    request: Request,
    principal: Annotated[Principal, Depends(require("settings:admin"))],
    session: TenantSession,
) -> dict:
    """Same refusal as the scanning and ticketing switches, for the same reason.

    Nothing is deleted. Entries written before the flip stay readable and stay
    exportable -- a switch that tidied a menu by dropping the record of an
    accepted risk would be destroying the only evidence that it was ever
    accepted.
    """
    team_scope.refuse_if_restricted(
        principal.scope,
        "the risk register governs the whole organization and cannot be turned "
        "on or off by a team-scoped identity; it requires an estate-wide role grant",
    )
    before = risk_register_mode.state(session, principal.organization_id)
    state = risk_register_mode.set_enabled(
        session,
        principal.organization_id,
        payload.risk_register_enabled,
        actor_id=principal.user_id,
        reason=payload.reason,
    )
    audit.record(
        session,
        action="organization.risk_register_changed",
        object_type="organization",
        object_id=principal.organization_id,
        object_label="risk register",
        changes={
            "risk_register_enabled": [before["enabled"], state["enabled"]],
            "reason": payload.reason,
            # Recorded at the moment of the flip: "there were 23 entries, 9 of
            # them open, when we turned the register off" is the number the next
            # reader needs and cannot reconstruct afterwards.
            "entries": before["entries"],
            "open_entries": before["open_entries"],
        },
        **_actor(request, principal),
    )
    session.commit()
    return state


# --- directory (LDAP / Active Directory) ----------------------------------


@router.get("/ldap", summary="Directory authentication settings")
def get_ldap(
    principal: Annotated[Principal, Depends(require("settings:admin"))],
    session: TenantSession,
) -> dict:
    """`settings:admin`, and NOT read-open like `/scanning`.

    The scanning switch is read-open because an operator staring at an empty
    queue has to be able to tell "nothing scheduled" from "this deployment does
    not scan". Nothing here is that: this payload names the directory host, the
    service-account DN, the search base and the exact group-to-role mapping --
    a map of how to become an administrator, drawn for whoever asks. The
    password never leaves the process at all (`ldap_auth.state`).
    """
    team_scope.refuse_if_restricted(
        principal.scope,
        "directory settings govern authentication for the whole estate and are "
        "not readable by a team-scoped identity",
    )
    return ldap_auth.state(session, principal.organization_id)


@router.put("/ldap", summary="Configure directory authentication")
def set_ldap(
    payload: LdapSettingsUpdate,
    request: Request,
    principal: Annotated[Principal, Depends(require("settings:admin"))],
    session: TenantSession,
) -> dict:
    """Same refusal as the scanning switch, for the same reason.

    A team-scoped identity that could point this at a directory it controls
    would own every account in the tenant on the next login. This is the single
    most privileged write in the API and it takes an estate-wide grant.
    """
    team_scope.refuse_if_restricted(
        principal.scope,
        "directory settings govern authentication for the whole estate and "
        "cannot be changed by a team-scoped identity; they require an "
        "estate-wide role grant",
    )
    before = ldap_auth.state(session, principal.organization_id)
    # `exclude_unset`: an absent key means "not mentioned", never "set to null".
    fields = payload.model_dump(exclude_unset=True)
    bind_password = fields.pop("bind_password", None)
    clear_password = bool(fields.pop("clear_bind_password", False))
    try:
        state = ldap_auth.set_config(
            session,
            principal.organization_id,
            fields,
            bind_password=bind_password,
            clear_bind_password=clear_password,
            actor_id=principal.user_id,
        )
    except ValueError as exc:
        # 422 rather than 400: every one of `ldap_auth.validate`'s complaints is
        # about the content of this body, and all of them are returned at once
        # so the form can be fixed in one pass instead of four round trips.
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    _cap_role_mapping(session, principal, "group_role_map", before, state)
    audit.record(
        session,
        action="organization.directory_configured",
        object_type="organization",
        object_id=principal.organization_id,
        object_label="directory authentication",
        # The password is never in `state()`, so it can never reach the audit
        # log through this diff. That is the point of diffing the redacted
        # views rather than the raw settings block.
        changes=audit.diff(before, state),
        **_actor(request, principal),
    )
    session.commit()
    return state


@router.post("/ldap/test", summary="Test the directory connection")
def test_ldap(
    payload: LdapTestRequest,
    principal: Annotated[Principal, Depends(require("settings:admin"))],
    session: TenantSession,
) -> dict:
    """Diagnose the CURRENTLY SAVED configuration, step by step.

    It tests what is stored, not what is on screen, and that is deliberate: the
    thing an operator needs to know is whether the configuration the login path
    will actually use works. A test that ran against unsaved form values could
    pass and leave sign-in broken.

    Never 500s on a bad directory. Unreachable, wrong service account, wrong
    base DN and wrong filter are four different fixes, so they are four
    different steps with their own outcome rather than one boolean.
    """
    team_scope.refuse_if_restricted(
        principal.scope,
        "directory settings are not readable by a team-scoped identity",
    )
    return ldap_auth.test_connection(
        session, principal.organization_id,
        sample_identifier=(payload.sample_identifier or "").strip() or None,
    )


# --- single sign-on (OpenID Connect) -------------------------------------


@router.get("/oidc", summary="Single sign-on (OIDC) settings")
def get_oidc(
    principal: Annotated[Principal, Depends(require("settings:admin"))],
    session: TenantSession,
) -> dict:
    team_scope.refuse_if_restricted(
        principal.scope, "single sign-on settings govern authentication for the whole estate")
    return oidc_auth.state(session, principal.organization_id)


@router.put("/oidc", summary="Configure single sign-on (OIDC)")
def set_oidc(
    payload: OidcSettingsUpdate,
    request: Request,
    principal: Annotated[Principal, Depends(require("settings:admin"))],
    session: TenantSession,
) -> dict:
    team_scope.refuse_if_restricted(
        principal.scope, "single sign-on settings govern authentication for the whole estate and "
        "cannot be changed by a team-scoped identity")
    before = oidc_auth.state(session, principal.organization_id)
    fields = payload.model_dump(exclude_unset=True)
    client_secret = fields.pop("client_secret", None)
    try:
        state = oidc_auth.set_config(session, principal.organization_id, fields,
                                     client_secret=client_secret, actor_id=principal.user_id)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    _cap_role_mapping(session, principal, "group_role_map", before, state)
    changes = audit.diff(before, state)
    if client_secret:
        changes = dict(changes or {}, client_secret="replaced")
    audit.record(session, action="organization.oidc_configured", object_type="organization",
                 object_id=principal.organization_id, object_label="single sign-on (OIDC)",
                 changes=changes, **_actor(request, principal))
    session.commit()
    return state


@router.post("/oidc/test", summary="Check the saved identity provider (discovery, keys, PKCE)")
def test_oidc(
    principal: Annotated[Principal, Depends(require("settings:admin"))],
    session: TenantSession,
) -> dict:
    team_scope.refuse_if_restricted(
        principal.scope, "single sign-on settings are not readable by a team-scoped identity")
    return oidc_auth.test_discovery(session, principal.organization_id)


# --- RADIUS (AAA, with the server's own second factor) -------------------


@router.get("/radius", summary="RADIUS authentication settings")
def get_radius(
    principal: Annotated[Principal, Depends(require("settings:admin"))],
    session: TenantSession,
) -> dict:
    """Same rules as the directory: it decides who gets in, so it is not read-open."""
    team_scope.refuse_if_restricted(
        principal.scope, "RADIUS settings govern authentication for the whole estate")
    return radius_auth.state(session, principal.organization_id)


@router.put("/radius", summary="Configure RADIUS authentication")
def set_radius(
    payload: RadiusSettingsUpdate,
    request: Request,
    principal: Annotated[Principal, Depends(require("settings:admin"))],
    session: TenantSession,
) -> dict:
    team_scope.refuse_if_restricted(
        principal.scope, "RADIUS settings govern authentication for the whole estate and "
        "cannot be changed by a team-scoped identity")
    before = radius_auth.state(session, principal.organization_id)
    fields = payload.model_dump(exclude_unset=True)
    secret = fields.pop("secret", None)
    try:
        state = radius_auth.set_config(session, principal.organization_id, fields,
                                       secret=secret, actor_id=principal.user_id)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    _cap_role_mapping(session, principal, "value_role_map", before, state)
    changes = audit.diff(before, state)
    if secret:
        changes = dict(changes or {}, secret="replaced")   # never the value
    audit.record(session, action="organization.radius_configured", object_type="organization",
                 object_id=principal.organization_id, object_label="RADIUS authentication",
                 changes=changes, **_actor(request, principal))
    session.commit()
    return state


@router.post("/radius/test", summary="Test RADIUS with a test account (real exchange)")
def test_radius(
    payload: RadiusTestRequest,
    request: Request,
    principal: Annotated[Principal, Depends(require("settings:admin"))],
    session: TenantSession,
) -> dict:
    """Runs against the SAVED configuration. The password is used once, never stored or logged."""
    team_scope.refuse_if_restricted(
        principal.scope, "RADIUS settings are not readable by a team-scoped identity")
    result = radius_auth.test_connection(session, principal.organization_id, payload.user_name,
                                         payload.password, payload.code)
    audit.record(session, action="organization.radius_tested", object_type="organization",
                 object_id=principal.organization_id, object_label="RADIUS test",
                 changes={"user_name": payload.user_name, "ok": result.get("ok")},
                 **_actor(request, principal))
    session.commit()
    return result


# --- secret storage (read-only; migration is a CLI operation) -------------


@router.get("/secret-storage", summary="Where stored credentials live (read-only)")
def get_secret_storage(
    principal: Annotated[Principal, Depends(require("settings:admin"))],
    session: TenantSession,
) -> dict:
    """Mode, vault health and this organization's credential counts.

    `settings:admin` and estate-wide, like `/ldap`: the answer names the vault
    address and says how many credentials sit on the host. It never names the
    token, the secret-id or a value. There is deliberately no PUT: moving every
    tenant's credentials is `veyrs secrets migrate` on the host, by whoever
    holds the host and the vault policy -- not a button in one tenant's console.
    """
    from ...services import secret_storage

    team_scope.refuse_if_restricted(
        principal.scope,
        "secret storage is a platform setting and is not readable by a "
        "team-scoped identity",
    )
    return secret_storage.status(session, principal.organization_id)


@router.get("/users", response_model=Page[UserOut], summary="List users")
def list_users(
    principal: Annotated[Principal, Depends(require("user:read"))],
    session: TenantSession,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    q: str | None = Query(None, max_length=120),
    active: bool | None = None,
) -> Page[UserOut]:
    where = [User.organization_id == principal.organization_id, User.deleted_at.is_(None)]
    if q:
        pattern = f"%{q.lower()}%"
        where.append(func.lower(User.email).like(pattern) | func.lower(User.full_name).like(pattern))
    if active is not None:
        where.append(User.is_active.is_(active))
    total = session.execute(select(func.count()).select_from(User).where(*where)).scalar_one()
    rows = session.execute(
        select(User).where(*where).order_by(User.created_at.desc()).limit(limit).offset(offset)
    ).scalars().all()
    role_map = _roles_of(session, [u.id for u in rows])
    policy = password_policy.for_org(session, principal.organization_id)
    team_map = _teams_of(session, [u.id for u in rows])
    items = [_user_out(user, role_map.get(user.id, []), policy) for user in rows]
    for item in items:
        item.teams = team_map.get(item.id, [])
    return Page[UserOut](items=items, total=total, limit=limit, offset=offset)


@router.post("/users", response_model=UserOut, status_code=201, summary="Create a user")
def create_user(
    payload: UserCreate,
    principal: Annotated[Principal, Depends(require("user:write"))],
    session: TenantSession,
    request: Request,
) -> UserOut:
    team_scope.refuse_if_restricted(
        principal.scope, "creating users takes an estate-wide role grant: a new account "
        "can be given the whole estate")
    if payload.password:
        # The organization's password policy applies to an initial password too.
        try:
            password_policy.check(password_policy.for_org(session, principal.organization_id),
                                  payload.password,
                                  personal=(payload.email, payload.username or "", payload.full_name))
        except password_policy.PolicyViolation as exc:
            raise HTTPException(status_code=422, detail={
                "error": "password_policy", "problems": exc.problems,
                "message": "The password does not meet this organization's policy: "
                           + "; ".join(exc.problems) + "."}) from None
    user = User(
        organization_id=principal.organization_id,
        email=payload.email.lower(),
        username=payload.username,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password) if payload.password else None,
        password_changed_at=dt.datetime.now(dt.timezone.utc) if payload.password else None,
        # A password somebody else chose is only a way in (0.45.0).
        password_must_change=bool(payload.password and payload.require_password_change),
        mfa_required=bool(payload.require_mfa),
        job_title=payload.job_title,
        locale=payload.locale,
    )
    session.add(user)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        # Two unique constraints can land here now. Naming only the email would
        # send an administrator to check an address that is perfectly free.
        raise HTTPException(
            status_code=409,
            detail="a user with that email address or username already exists",
        )

    granted = _assign_roles(session, user, payload.role_slugs, principal,
                            payload.scope_team_ids)
    for team_id in payload.team_ids:
        team = session.get(Team, team_id)
        if team is None or team.organization_id != principal.organization_id:
            raise HTTPException(status_code=422, detail=f"unknown team {team_id}")
        session.add(TeamMember(organization_id=principal.organization_id,
                               team_id=team_id, user_id=user.id))

    audit.record(session, action="user.create", object_type="user", object_id=user.id,
                 object_label=user.email,
                 changes={"email": {"from": None, "to": user.email}, "roles": granted,
                          "password_must_change": {"from": None, "to": user.password_must_change},
                          "mfa_required": {"from": None, "to": user.mfa_required}},
                 **_actor(request, principal))
    session.commit()
    return _user_out(user, granted, password_policy.for_org(session, principal.organization_id))


def _own_credential(user: User) -> None:
    """A linked account's name, address and sign-in are its main account's."""
    if user.primary_user_id is not None:
        raise HTTPException(status_code=409, detail={
            "error": "linked_account",
            "message": "This person signs in with an account of the platform's own organization: "
                       "their name, address, password and second factor are changed there. Here you "
                       "decide their roles, their teams and whether they have access."})


def _may_take_over(session: Session, principal: Principal, user: User,
                   what: str = "cannot change how this account signs in") -> None:
    """Setting somebody's password, address or username is being able to sign in
    as them; disabling them or taking their roles is locking them out.

    So it takes at least what they hold (0.101.0; until then `user:write` alone
    could reset an administrator's password), their teams included, and a
    platform administrator when the account also opens other organizations.
    """
    if user.id == principal.user_id:
        return
    if principal.scope.restricted:
        theirs = team_scope.resolve_for_user(session, user.id, principal.organization_id,
                                             is_superuser=user.is_superuser)
        if not theirs.restricted or theirs.team_ids - principal.scope.team_ids:
            raise HTTPException(status_code=403, detail=f"{what}: it sees teams you do not")
    _within_ceiling(principal, sorted(effective_permissions(session, user)), what)
    if (user.is_superuser or identity.linked(session, user.id)) and not platform.is_platform_admin(principal):
        raise HTTPException(status_code=403, detail=(
            f"{what}: it also opens other organizations, only a platform administrator can"))


def _within_ceiling(principal: Principal, permissions: list[str], what: str) -> None:
    """Nobody hands out more than they hold (SEC-06), `role:admin` included.

    `platform:admin` (also inside `*:*`) makes a platform administrator only in
    the home organization, so there it takes a platform administrator to grant it.
    """
    if principal.is_superuser:
        return
    wanted = perms.expand(permissions)
    excess = wanted - principal.permissions
    if excess:
        raise HTTPException(status_code=403, detail=(
            f"{what}: it carries permissions you do not hold ({', '.join(sorted(excess)[:5])})"))
    if (platform.PERMISSION in wanted and not platform.is_platform_admin(principal)
            and principal.organization_id == platform.home_organization_id()):
        raise HTTPException(status_code=403, detail=(
            f"{what}: only a platform administrator can grant platform:admin"))


def _cap_role_mapping(session: Session, principal: Principal, key: str, before: dict, after: dict) -> None:
    """A directory, SSO or RADIUS mapping hands out roles too, so the same ceiling
    holds for every entry this save ADDS; what was mapped before stays savable."""
    def entries(state: dict) -> set[tuple[str, str]]:
        return set((state.get(key) or {}).items()) | {
            ("", slug) for slug in state.get("default_role_slugs") or []}

    added = {slug for _group, slug in entries(after) - entries(before)}
    for role in session.execute(select(Role).where(Role.slug.in_(added), or_(
            Role.organization_id == principal.organization_id,
            Role.organization_id.is_(None)))).scalars():
        _within_ceiling(principal, role.permissions or [], f"cannot map anybody to role {role.slug!r}")


def _assign_roles(
    session: Session, user: User, slugs: list[str], principal: Principal,
    scope_team_ids: list[uuid.UUID] | None = None,
) -> list[str]:
    """Grant roles by slug, accepting both built-in and tenant-defined roles.

    Privilege-escalation guard: nobody (not even `role:admin`) grants a role
    whose permission set exceeds their own (`_within_ceiling`).
    """
    if not slugs:
        return []
    rows = session.execute(
        select(Role).where(
            Role.slug.in_(slugs),
            # NOT `.in_([org_id, None])`: SQL `IN (x, NULL)` never matches a NULL
            # row, which would make every built-in role invisible.
            or_(Role.organization_id == principal.organization_id,
                Role.organization_id.is_(None)),
        )
    ).scalars().all()
    found = {r.slug: r for r in rows}
    missing = sorted(set(slugs) - set(found))
    if missing:
        raise HTTPException(status_code=422, detail=f"unknown roles: {', '.join(missing)}")
    for role in rows:
        _within_ceiling(principal, role.permissions or [], f"cannot grant role {role.slug!r}")
    scoped_to = list(scope_team_ids or [])
    if not scoped_to:
        team_scope.refuse_if_restricted(
            principal.scope, "granting a role for the whole estate takes an estate-wide role grant")
    for team_id in scoped_to:
        team = session.get(Team, team_id)
        if team is None or team.organization_id != principal.organization_id:
            raise HTTPException(status_code=422, detail=f"unknown team {team_id}")
    for role in rows:
        # One grant per team when scoped: `UserRole.team_id` is the column
        # `security.scope` reads, and a single NULL row anywhere in the set
        # makes the whole identity estate-wide again.
        for team_id in (scoped_to or [None]):
            session.add(UserRole(organization_id=principal.organization_id,
                                 user_id=user.id, role_id=role.id, team_id=team_id))
    session.flush()
    return sorted(found)


@router.put("/users/{user_id}/scope", summary="Narrow a user's grants to teams")
def set_user_scope(user_id: uuid.UUID, payload: UserScopeUpdate,
                   principal: Annotated[Principal, Depends(require("role:admin"))],
                   session: TenantSession, request: Request) -> dict:
    """Re-point every one of the user's role grants at the given teams.

    Needs `role:admin`, not `user:write`: clearing the list restores estate-wide
    visibility, which grants privilege rather than merely editing a profile.

    A caller cannot narrow their own grants. Not paternalism -- an administrator
    who scopes themselves loses `role:admin` reach over the users outside that
    scope and cannot undo it, which turns a mistake into a support call. Nor can
    a team-scoped caller use this at all: they could lift their own restriction.
    """
    team_scope.refuse_if_restricted(
        principal.scope, "a user's team scope is set by an administrator with an "
        "estate-wide role grant")
    user = session.get(User, user_id)
    if user is None or user.organization_id != principal.organization_id or user.is_deleted:
        raise HTTPException(status_code=404, detail="user not found")
    if principal.user_id == user_id and payload.team_ids:
        raise HTTPException(status_code=422,
                            detail="refusing to narrow your own scope; ask another administrator")
    for team_id in payload.team_ids:
        team = session.get(Team, team_id)
        if team is None or team.organization_id != principal.organization_id:
            raise HTTPException(status_code=422, detail=f"unknown team {team_id}")

    grants = session.execute(
        select(UserRole).where(UserRole.user_id == user.id)
    ).scalars().all()
    if not grants:
        raise HTTPException(status_code=422, detail="user has no role grants to scope")
    role_ids = {g.role_id for g in grants}
    for grant in grants:
        session.delete(grant)
    session.flush()
    for role_id in sorted(role_ids, key=str):
        for team_id in (payload.team_ids or [None]):
            session.add(UserRole(organization_id=principal.organization_id,
                                 user_id=user.id, role_id=role_id, team_id=team_id))
    audit.record(session, action="user.scope", object_type="user", object_id=user.id,
                 object_label=user.email,
                 changes={"scope_team_ids": {"to": [str(t) for t in payload.team_ids]}},
                 **_actor(request, principal))
    session.commit()
    return {"user_id": str(user.id), "restricted": bool(payload.team_ids),
            "team_ids": [str(t) for t in payload.team_ids],
            "roles": len(role_ids)}


@router.get("/users/{user_id}", response_model=UserOut, summary="Get a user")
def get_user(user_id: uuid.UUID,
             principal: Annotated[Principal, Depends(require("user:read"))],
             session: TenantSession) -> UserOut:
    user = session.get(User, user_id)
    if user is None or user.organization_id != principal.organization_id or user.is_deleted:
        raise HTTPException(status_code=404, detail="user not found")
    out = _user_out(user, _roles_of(session, [user.id]).get(user.id, []),
                    password_policy.for_org(session, principal.organization_id))
    out.teams = _teams_of(session, [user.id]).get(user.id, [])
    return out


@router.post("/users/{user_id}/require-password-change", response_model=UserOut,
             summary="Make a local account choose a new password at its next sign-in")
def require_password_change(
    user_id: uuid.UUID,
    principal: Annotated[Principal, Depends(require("user:write"))],
    session: TenantSession,
    request: Request,
) -> UserOut:
    """For a password that may be known to somebody else (0.45.0).

    Ends the account's sessions now -- otherwise a session already open would
    carry on until it next renewed -- and the next sign-in opens only the
    change-password screen. Directory and SSO accounts are refused: their
    password lives elsewhere and VEYRS cannot make anybody change it.
    """
    user = session.get(User, user_id)
    if user is None or user.organization_id != principal.organization_id or user.is_deleted:
        raise HTTPException(status_code=404, detail="user not found")
    _own_credential(user)
    if not password_policy.local(user):
        raise HTTPException(status_code=422, detail=(
            "this account has no password kept by VEYRS: its directory or identity "
            "provider decides when it changes"))
    before = bool(user.password_must_change)
    user.password_must_change = True
    end_sessions(session, user)
    audit.record(session, action="user.password_change_required", object_type="user",
                 object_id=user.id, object_label=user.email,
                 changes={"password_must_change": {"from": before, "to": True}},
                 **_actor(request, principal))
    session.commit()
    return _user_out(user, _roles_of(session, [user.id]).get(user.id, []),
                     password_policy.for_org(session, principal.organization_id))


@router.post("/users/{user_id}/password", response_model=UserOut,
             summary="Set a local account's password (administrator)")
def set_user_password(
    user_id: uuid.UUID,
    payload: UserSetPassword,
    principal: Annotated[Principal, Depends(require("user:write"))],
    session: TenantSession,
    request: Request,
) -> UserOut:
    """For a person who forgot their password where self-service reset is off
    or no e-mail reaches them (0.51.0, SI-0018).

    The organization's policy applies, the account's sessions end, and by
    default the next sign-in asks for a password of the person's own. Directory
    and SSO accounts are refused: their password lives elsewhere, and giving
    one a VEYRS password would open a second way in. The audit row names who
    set it, never the value or its hash.
    """
    user = session.get(User, user_id)
    if user is None or user.organization_id != principal.organization_id or user.is_deleted:
        raise HTTPException(status_code=404, detail="user not found")
    _own_credential(user)
    _may_take_over(session, principal, user)
    if user.ldap_dn or user.oidc_subject:
        raise HTTPException(status_code=422, detail=(
            "this account signs in through a directory or an identity provider: "
            "its password is changed there"))
    policy = password_policy.for_org(session, principal.organization_id)
    try:
        password_policy.check(policy, payload.password, user=user)
    except password_policy.PolicyViolation as exc:
        raise HTTPException(status_code=422, detail={
            "error": "password_policy", "problems": exc.problems,
            "message": "The password does not meet this organization's policy: "
                       + "; ".join(exc.problems) + "."}) from None
    password_policy.apply(user, hash_password(payload.password), policy)
    user.password_must_change = bool(payload.require_password_change)
    end_sessions(session, user)
    audit.record(session, action="user.password_set", object_type="user",
                 object_id=user.id, object_label=user.email,
                 changes={"password_must_change": {"to": user.password_must_change}},
                 **_actor(request, principal))
    session.commit()
    return _user_out(user, _roles_of(session, [user.id]).get(user.id, []), policy)


@router.patch("/users/{user_id}", response_model=UserOut, summary="Update a user")
def update_user(
    user_id: uuid.UUID,
    payload: UserUpdate,
    principal: Annotated[Principal, Depends(require("user:write"))],
    session: TenantSession,
    request: Request,
) -> UserOut:
    user = session.get(User, user_id)
    if user is None or user.organization_id != principal.organization_id or user.is_deleted:
        raise HTTPException(status_code=404, detail="user not found")
    data = payload.model_dump(exclude_unset=True)
    # A null for a column that cannot be empty means "leave it", not a 409
    # from the NOT NULL constraint dressed up as a duplicate address.
    for field in ("email", "full_name", "is_active", "mfa_required"):
        if field in data and data[field] is None:
            del data[field]
    if "email" in data:
        data["email"] = str(data["email"]).lower()
    role_slugs = data.pop("role_slugs", None)
    if user.primary_user_id is not None and any(
            f in data and data[f] != getattr(user, f) for f in ("email", "username", "full_name")):
        _own_credential(user)
    if data.get("is_active") and not user.is_active and user.primary_user_id is not None:
        primary = identity.primary_of(session, user)
        if primary is None or primary.is_deleted or not primary.is_active:
            raise HTTPException(status_code=422, detail="the person's main account is not active")
    # RADIUS and LDAP authenticate the username, so it is a way in like the address.
    if any(f in data and data[f] != getattr(user, f) for f in ("email", "username")):
        _may_take_over(session, principal, user)
    if any(f in data and data[f] != getattr(user, f) for f in ("is_active", "mfa_required")) or (
            role_slugs is not None
            and set(role_slugs) != set(_roles_of(session, [user.id]).get(user.id, []))):
        _may_take_over(session, principal, user, "cannot disable this account or change its roles")
    if user.id == principal.user_id:
        # Same reasoning as DELETE and the scope route: an administrator who
        # deactivates or demotes themselves cannot undo it from the console.
        if data.get("is_active") is False:
            raise HTTPException(status_code=422, detail="you cannot deactivate your own account")
        if role_slugs is not None and set(role_slugs) != set(
                _roles_of(session, [user.id]).get(user.id, [])):
            raise HTTPException(status_code=422,
                                detail="refusing to change your own roles; ask another administrator")
    before = user.as_dict()
    for field, value in data.items():
        setattr(user, field, value)
    try:
        # Flushed here, not at commit: the next query (roles, audit) autoflushes,
        # and a clash raised there escaped the 409 below as a 500.
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(
            status_code=409,
            detail="a user with that email address or username already exists",
        )
    if before.get("is_active") and data.get("is_active") is False:
        # Deactivation ends every session now; reactivation must not revive them.
        end_sessions(session, user)
    if user.primary_user_id is None:
        identity.follow_primary(session, user, _actor(request, principal))
    granted = None
    if role_slugs is not None:
        # Only the MANUAL grants are replaced. A grant derived from a directory
        # group is owned by `ldap_auth`/`_sync_directory_roles` and is
        # reconciled on every login: deleting it here would either resurrect it
        # seconds later (confusing) or, because `_assign_roles` writes
        # `origin="manual"`, quietly relabel it as a human decision -- after
        # which removing somebody from the AD group would no longer remove the
        # role, forever. See `models.tenancy.UserRole.origin`.
        #
        # The team scope of those grants is kept (0.51.0). Re-granting them
        # estate-wide turned a role edit into a silent widening of what the
        # person may read; widening is `PUT /users/{id}/scope`, with role:admin.
        manual = session.execute(
            select(UserRole.team_id).where(UserRole.user_id == user.id,
                                           UserRole.origin != "directory")
        ).scalars().all()
        scope_ids = sorted({t for t in manual if t is not None}, key=str)
        keep_scope = scope_ids if manual and None not in manual else None
        session.query(UserRole).filter(
            UserRole.user_id == user.id, UserRole.origin != "directory"
        ).delete(synchronize_session=False)
        granted = _assign_roles(session, user, role_slugs, principal, keep_scope)
    changes = audit.diff(before, user.as_dict())
    if granted is not None:
        changes["roles"] = {"to": granted}
    audit.record(session, action="user.update", object_type="user", object_id=user.id,
                 object_label=user.email, changes=changes, **_actor(request, principal))
    try:
        session.commit()
    except IntegrityError:
        # `username` is unique per tenant, so a PATCH can collide exactly as a
        # POST can. Without this the collision surfaces at commit time as a 500
        # on a request whose only fault is a name somebody else already has.
        session.rollback()
        raise HTTPException(
            status_code=409,
            detail="a user with that email address or username already exists",
        )
    return _user_out(user, _roles_of(session, [user.id]).get(user.id, []),
                     password_policy.for_org(session, principal.organization_id))


@router.delete("/users/{user_id}", status_code=204, response_model=None, response_class=Response, summary="Deactivate a user (soft delete)")
def delete_user(
    user_id: uuid.UUID,
    principal: Annotated[Principal, Depends(require("user:delete"))],
    session: TenantSession,
    request: Request,
) -> None:
    user = session.get(User, user_id)
    if user is None or user.organization_id != principal.organization_id or user.is_deleted:
        raise HTTPException(status_code=404, detail="user not found")
    if user.id == principal.user_id:
        raise HTTPException(status_code=422, detail="you cannot delete your own account")
    _may_take_over(session, principal, user, "cannot delete this account")
    user.deleted_at = dt.datetime.now(dt.timezone.utc)
    user.is_active = False
    end_sessions(session, user)
    if user.primary_user_id is None:
        identity.follow_primary(session, user, _actor(request, principal))
    audit.record(session, action="user.delete", object_type="user", object_id=user.id,
                 object_label=user.email, **_actor(request, principal))
    session.commit()


# --- teams and departments ------------------------------------------------


@router.get("/teams", response_model=Page[TeamOut], summary="List teams")
def list_teams(principal: Annotated[Principal, Depends(require("team:read"))],
               session: TenantSession,
               limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)) -> Page[TeamOut]:
    where = [Team.organization_id == principal.organization_id]
    total = session.execute(select(func.count()).select_from(Team).where(*where)).scalar_one()
    rows = session.execute(
        select(Team).where(*where).order_by(Team.name).limit(limit).offset(offset)
    ).scalars().all()
    counts = dict(
        session.execute(
            select(TeamMember.team_id, func.count())
            .where(TeamMember.team_id.in_([t.id for t in rows] or [uuid.uuid4()]))
            .group_by(TeamMember.team_id)
        ).all()
    )
    leads: dict[uuid.UUID, list[str]] = {}
    for team_id, email in session.execute(
        select(TeamMember.team_id, User.email).join(User, User.id == TeamMember.user_id)
        .where(TeamMember.team_id.in_([t.id for t in rows] or [uuid.uuid4()]),
               TeamMember.role_in_team == "lead")
        .order_by(User.email)
    ).all():
        leads.setdefault(team_id, []).append(email)
    items = []
    for team in rows:
        out = TeamOut.model_validate(team)
        out.member_count = counts.get(team.id, 0)
        out.leads = leads.get(team.id, [])
        items.append(out)
    return Page[TeamOut](items=items, total=total, limit=limit, offset=offset)


@router.post("/teams", response_model=TeamOut, status_code=201, summary="Create a team")
def create_team(payload: TeamCreate,
                principal: Annotated[Principal, Depends(require("team:write"))],
                session: TenantSession, request: Request) -> TeamOut:
    data = payload.model_dump(exclude_unset=False)
    emails, email = data.pop("emails"), data.pop("email")
    team = Team(organization_id=principal.organization_id, **data)
    team.set_emails(emails if emails is not None else [email])
    session.add(team)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status_code=409, detail="a team with that slug already exists")
    audit.record(session, action="team.create", object_type="team", object_id=team.id,
                 object_label=team.slug, **_actor(request, principal))
    session.commit()
    return TeamOut.model_validate(team)


@router.patch("/teams/{team_id}", response_model=TeamOut, summary="Update a team")
def update_team(team_id: uuid.UUID, payload: TeamUpdate,
                principal: Annotated[Principal, Depends(require("team:write"))],
                session: TenantSession, request: Request) -> TeamOut:
    team = session.get(Team, team_id)
    if team is None or team.organization_id != principal.organization_id:
        raise HTTPException(status_code=404, detail="team not found")
    before = team.as_dict()
    data = payload.model_dump(exclude_unset=True)
    if "emails" in data:
        team.set_emails(data.pop("emails"))
        data.pop("email", None)
    elif "email" in data:  # a new first address; the others stay
        old = team.email
        team.set_emails([data.pop("email"), *[e for e in team.all_emails if e != old]])
    for field, value in data.items():
        setattr(team, field, value)
    audit.record(session, action="team.update", object_type="team", object_id=team.id,
                 object_label=team.slug, changes=audit.diff(before, team.as_dict()),
                 **_actor(request, principal))
    session.commit()
    return TeamOut.model_validate(team)


@router.post("/teams/{team_id}/members/{user_id}", status_code=204, response_model=None, response_class=Response, summary="Add a team member")
def add_member(team_id: uuid.UUID, user_id: uuid.UUID,
               principal: Annotated[Principal, Depends(require("team:write"))],
               session: TenantSession, request: Request) -> None:
    team, user = session.get(Team, team_id), session.get(User, user_id)
    if team is None or team.organization_id != principal.organization_id:
        raise HTTPException(status_code=404, detail="team not found")
    if user is None or user.organization_id != principal.organization_id or user.is_deleted:
        raise HTTPException(status_code=404, detail="user not found")
    exists = session.execute(
        select(TeamMember).where(TeamMember.team_id == team_id, TeamMember.user_id == user_id)
    ).scalar_one_or_none()
    if exists is None:
        session.add(TeamMember(organization_id=principal.organization_id,
                               team_id=team_id, user_id=user_id))
        audit.record(session, action="team.member.add", object_type="team", object_id=team.id,
                     object_label=team.slug, changes={"user": {"to": user.email}},
                     **_actor(request, principal))
    session.commit()


def _member_out(member: TeamMember, user: User) -> TeamMemberOut:
    return TeamMemberOut(user_id=user.id, email=user.email, full_name=user.full_name,
                         role_in_team=member.role_in_team, emails=list(member.emails or []))


@router.get("/teams/{team_id}/members", response_model=list[TeamMemberOut],
            summary="Members of a team, with their role and extra addresses")
def list_members(team_id: uuid.UUID,
                 principal: Annotated[Principal, Depends(require("team:read"))],
                 session: TenantSession) -> list[TeamMemberOut]:
    team = session.get(Team, team_id)
    if team is None or team.organization_id != principal.organization_id:
        raise HTTPException(status_code=404, detail="team not found")
    rows = session.execute(
        select(TeamMember, User).join(User, User.id == TeamMember.user_id)
        .where(TeamMember.team_id == team_id).order_by(User.email)
    ).all()
    return [_member_out(m, u) for m, u in rows]


@router.patch("/teams/{team_id}/members/{user_id}", response_model=TeamMemberOut,
              summary="Make a member a responsible (lead) or not, and set their extra addresses")
def update_member(team_id: uuid.UUID, user_id: uuid.UUID, payload: TeamMemberUpdate,
                  principal: Annotated[Principal, Depends(require("team:write"))],
                  session: TenantSession, request: Request) -> TeamMemberOut:
    team = session.get(Team, team_id)
    if team is None or team.organization_id != principal.organization_id:
        raise HTTPException(status_code=404, detail="team not found")
    row = session.execute(
        select(TeamMember, User).join(User, User.id == TeamMember.user_id)
        .where(TeamMember.team_id == team_id, TeamMember.user_id == user_id)
    ).first()
    if row is None:
        raise HTTPException(status_code=404, detail="that user is not a member of this team")
    member, user = row
    before = {"role_in_team": member.role_in_team, "emails": list(member.emails or [])}
    data = payload.model_dump(exclude_unset=True)
    if data.get("role_in_team"):
        member.role_in_team = data["role_in_team"]
    if data.get("emails") is not None:
        member.emails = list(dict.fromkeys(e.strip() for e in data["emails"] if e.strip()))
    after = {"role_in_team": member.role_in_team, "emails": list(member.emails or [])}
    audit.record(session, action="team.member.update", object_type="team", object_id=team.id,
                 object_label=team.slug,
                 changes={"user": user.email, **audit.diff(before, after)},
                 **_actor(request, principal))
    session.commit()
    return _member_out(member, user)


@router.delete("/teams/{team_id}/members/{user_id}", status_code=204, response_model=None, response_class=Response,
               summary="Remove a team member")
def remove_member(team_id: uuid.UUID, user_id: uuid.UUID,
                  principal: Annotated[Principal, Depends(require("team:write"))],
                  session: TenantSession, request: Request) -> None:
    team = session.get(Team, team_id)
    if team is None or team.organization_id != principal.organization_id:
        raise HTTPException(status_code=404, detail="team not found")
    session.query(TeamMember).filter(
        TeamMember.team_id == team_id, TeamMember.user_id == user_id
    ).delete(synchronize_session=False)
    audit.record(session, action="team.member.remove", object_type="team", object_id=team.id,
                 object_label=team.slug, **_actor(request, principal))
    session.commit()


@router.get("/departments", response_model=list[DepartmentOut], summary="List departments")
def list_departments(principal: Annotated[Principal, Depends(require("team:read"))],
                     session: TenantSession) -> list[Department]:
    return list(session.execute(
        select(Department).where(Department.organization_id == principal.organization_id)
        .order_by(Department.name)
    ).scalars().all())


@router.post("/departments", response_model=DepartmentOut, status_code=201,
             summary="Create a department")
def create_department(payload: DepartmentCreate,
                      principal: Annotated[Principal, Depends(require("team:write"))],
                      session: TenantSession, request: Request) -> Department:
    dept = Department(organization_id=principal.organization_id, **payload.model_dump())
    session.add(dept)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status_code=409, detail="a department with that name exists")
    audit.record(session, action="department.create", object_type="department",
                 object_id=dept.id, object_label=dept.name, **_actor(request, principal))
    session.commit()
    return dept


# --- roles ----------------------------------------------------------------


@router.get("/roles", response_model=list[RoleOut], summary="List roles (built-in + tenant)")
def list_roles(principal: Annotated[Principal, Depends(require("role:read"))],
               session: TenantSession) -> list[Role]:
    return list(session.execute(
        select(Role)
        .where(or_(Role.organization_id == principal.organization_id,
                   Role.organization_id.is_(None)))
        .order_by(Role.is_builtin.desc(), Role.name)
    ).scalars().all())


@router.get("/permissions", response_model=list[str], summary="Every assignable permission")
def list_permissions(_: Annotated[Principal, Depends(require("role:read"))]) -> list[str]:
    return sorted(perms.ALL_PERMISSIONS)


@router.post("/roles", response_model=RoleOut, status_code=201, summary="Create a custom role")
def create_role(payload: RoleCreate,
                principal: Annotated[Principal, Depends(require("role:admin"))],
                session: TenantSession, request: Request) -> Role:
    invalid = [p for p in payload.permissions if not perms.is_valid(p)]
    if invalid:
        raise HTTPException(status_code=422,
                            detail=f"unknown permissions: {', '.join(sorted(invalid))}")
    _within_ceiling(principal, payload.permissions, "cannot create this role")
    role = Role(organization_id=principal.organization_id, is_builtin=False,
                **payload.model_dump())
    session.add(role)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(status_code=409, detail="a role with that slug already exists")
    audit.record(session, action="role.create", object_type="role", object_id=role.id,
                 object_label=role.slug, changes={"permissions": {"to": role.permissions}},
                 **_actor(request, principal))
    session.commit()
    return role


@router.patch("/roles/{role_id}", response_model=RoleOut, summary="Update a custom role")
def update_role(role_id: uuid.UUID, payload: RoleUpdate,
                principal: Annotated[Principal, Depends(require("role:admin"))],
                session: TenantSession, request: Request) -> Role:
    role = session.get(Role, role_id)
    if role is None or role.organization_id != principal.organization_id:
        raise HTTPException(status_code=404, detail="role not found")
    if role.is_builtin:
        raise HTTPException(status_code=422, detail="built-in roles cannot be modified")
    data = payload.model_dump(exclude_unset=True)
    if "permissions" in data:
        invalid = [p for p in data["permissions"] if not perms.is_valid(p)]
        if invalid:
            raise HTTPException(status_code=422,
                                detail=f"unknown permissions: {', '.join(sorted(invalid))}")
        # Only what is ADDED is capped: removing a permission one does not hold is fine.
        added = sorted(perms.expand(data["permissions"]) - perms.expand(role.permissions or []))
        _within_ceiling(principal, added, f"cannot change role {role.slug!r}")
    before = role.as_dict()
    for field, value in data.items():
        setattr(role, field, value)
    audit.record(session, action="role.update", object_type="role", object_id=role.id,
                 object_label=role.slug, changes=audit.diff(before, role.as_dict()),
                 **_actor(request, principal))
    session.commit()
    return role


# --- api keys -------------------------------------------------------------

#: `organizations.settings["api_key_policy"]` (SEC-03). Without
#: `allow_no_expiry`, a key lives at most API_KEY_MAX_DAYS; keys issued without
#: an expiry before the policy existed keep working (listed with no expiry).
API_KEY_POLICY = "api_key_policy"
API_KEY_MAX_DAYS = 365


def _no_expiry_allowed(session: Session, organization_id: uuid.UUID) -> bool:
    org = session.get(Organization, organization_id)
    return bool(((org.settings or {}).get(API_KEY_POLICY) or {}).get("allow_no_expiry")) if org else False


@router.get("/api-key-policy", summary="May API keys of this organization live without expiry?")
def get_api_key_policy(principal: Annotated[Principal, Depends(require("settings:read"))],
                       session: TenantSession) -> dict:
    return {"allow_no_expiry": _no_expiry_allowed(session, principal.organization_id),
            "max_days": API_KEY_MAX_DAYS}


@router.put("/api-key-policy", summary="Allow or forbid API keys without expiry")
def set_api_key_policy(payload: ApiKeyPolicyUpdate, request: Request,
                       principal: Annotated[Principal, Depends(require("settings:admin"))],
                       session: TenantSession) -> dict:
    team_scope.refuse_if_restricted(
        principal.scope, "the API key policy governs the whole organization and "
                         "requires an estate-wide role grant")
    before = _no_expiry_allowed(session, principal.organization_id)
    org = session.get(Organization, principal.organization_id)
    stored = dict(org.settings or {})
    stored[API_KEY_POLICY] = {**(stored.get(API_KEY_POLICY) or {}),
                              "allow_no_expiry": payload.allow_no_expiry}
    org.settings = stored
    audit.record(session, action="organization.api_key_policy_changed", object_type="organization",
                 object_id=principal.organization_id, object_label="api_key_policy",
                 changes={"allow_no_expiry": {"from": before, "to": payload.allow_no_expiry}},
                 **_actor(request, principal))
    session.commit()
    return {"allow_no_expiry": payload.allow_no_expiry, "max_days": API_KEY_MAX_DAYS}


@router.get("/api-keys", response_model=list[ApiKeyOut], summary="List API keys")
def list_api_keys(principal: Annotated[Principal, Depends(require("apikey:read"))],
                  session: TenantSession) -> list[ApiKey]:
    return list(session.execute(
        select(ApiKey).where(ApiKey.organization_id == principal.organization_id)
        .order_by(ApiKey.created_at.desc())
    ).scalars().all())


@router.post("/api-keys", response_model=ApiKeyCreated, status_code=201,
             summary="Issue an API key (secret shown once)")
def create_api_key(payload: ApiKeyCreate,
                   principal: Annotated[Principal, Depends(require("apikey:write"))],
                   session: TenantSession, request: Request) -> ApiKeyCreated:
    team_scope.refuse_if_restricted(
        principal.scope, "an API key always covers the whole estate, so issuing one takes "
        "an estate-wide role grant")
    invalid = [p for p in payload.scopes if not perms.is_valid(p)]
    if invalid:
        raise HTTPException(status_code=422,
                            detail=f"unknown scopes: {', '.join(sorted(invalid))}")
    # A key can never be more powerful than the identity that minted it.
    excess = perms.expand(payload.scopes) - principal.permissions
    if excess and not principal.is_superuser:
        raise HTTPException(
            status_code=403,
            detail=f"scopes exceed your own permissions: {', '.join(sorted(excess)[:5])}",
        )
    days = payload.expires_in_days
    if not _no_expiry_allowed(session, principal.organization_id):
        if days is None:
            days = API_KEY_MAX_DAYS     # "no expiry" asked, not allowed here: the longest allowed
        elif days > API_KEY_MAX_DAYS:
            raise HTTPException(
                status_code=422,
                detail=f"an API key lives at most {API_KEY_MAX_DAYS} days unless the organization's "
                       "API key policy allows keys without expiry")
    clear, prefix, key_hash = new_api_key()
    record = ApiKey(
        organization_id=principal.organization_id,
        name=payload.name, prefix=prefix, key_hash=key_hash,
        created_by_id=principal.user_id, scopes=payload.scopes,
        expires_at=(
            dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days)
            if days else None
        ),
    )
    session.add(record)
    session.flush()
    audit.record(session, action="apikey.create", object_type="apikey", object_id=record.id,
                 object_label=record.name, changes={"scopes": {"to": payload.scopes}},
                 **_actor(request, principal))
    session.commit()
    # `api_key` has no counterpart on the ORM row (by design - only the hash is
    # stored), so build the response from the validated base plus the clear key.
    return ApiKeyCreated(**ApiKeyOut.model_validate(record).model_dump(), api_key=clear)


@router.delete("/api-keys/{key_id}", status_code=204, response_model=None, response_class=Response, summary="Revoke an API key")
def revoke_api_key(key_id: uuid.UUID,
                   principal: Annotated[Principal, Depends(require("apikey:delete"))],
                   session: TenantSession, request: Request) -> None:
    record = session.get(ApiKey, key_id)
    if record is None or record.organization_id != principal.organization_id:
        raise HTTPException(status_code=404, detail="api key not found")
    record.revoked_at = dt.datetime.now(dt.timezone.utc)
    audit.record(session, action="apikey.revoke", object_type="apikey", object_id=record.id,
                 object_label=record.name, **_actor(request, principal))
    session.commit()


# --- audit trail ----------------------------------------------------------


@router.get("/audit", response_model=Page[AuditOut], summary="Query the audit trail")
def list_audit(
    principal: Annotated[Principal, Depends(require("audit:read"))],
    session: TenantSession,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    action: str | None = Query(None, max_length=80),
    object_type: str | None = Query(None, max_length=80),
    object_id: str | None = Query(None, max_length=80),
    since: dt.datetime | None = None,
    order: str = Query("newest", pattern="^(newest|oldest|actor|action|object)$",
                       description="0.50.5: the console's sortable columns. Default newest first."),
) -> Page[AuditOut]:
    where = [AuditLog.organization_id == principal.organization_id]
    if action:
        where.append(AuditLog.action == action)
    if object_type:
        where.append(AuditLog.object_type == object_type)
    if object_id:
        where.append(AuditLog.object_id == object_id)
    if since:
        where.append(AuditLog.created_at >= since)
    total = session.execute(select(func.count()).select_from(AuditLog).where(*where)).scalar_one()
    rows = session.execute(
        select(AuditLog).where(*where)
        .order_by(*{
            "newest": (AuditLog.created_at.desc(),),
            "oldest": (AuditLog.created_at.asc(),),
            "actor": (AuditLog.actor_label.asc(), AuditLog.created_at.desc()),
            "action": (AuditLog.action.asc(), AuditLog.created_at.desc()),
            "object": (AuditLog.object_type.asc(), AuditLog.created_at.desc()),
        }[order], AuditLog.id).limit(limit).offset(offset)
    ).scalars().all()
    return Page[AuditOut](
        items=[AuditOut.model_validate(r) for r in rows], total=total, limit=limit, offset=offset
    )


@router.get("/auth-events", summary="Sign-in and session events (the SOC log)")
def list_auth_events(
    principal: Annotated[Principal, Depends(require("audit:read"))],
    session: TenantSession,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    event: str | None = Query(None, max_length=60),
    success: bool | None = None,
    user_id: uuid.UUID | None = None,
    email: str | None = Query(None, max_length=255),
    ip: str | None = Query(None, max_length=64),
    reason: str | None = Query(None, max_length=160),
    since: dt.datetime | None = None,
    until: dt.datetime | None = None,
    unattributed: bool = Query(False, description="Platform administrators only: the "
                               "attempts that named no known account (no organization)."),
) -> dict:
    """`auth_events`, newest first, for the caller's organization.

    Row level security does the tenant filtering too (`schema_steps/step_auth`).
    Attempts that named nobody this installation knows belong to no tenant;
    only a platform administrator can list them, with `unattributed=true`.
    """
    if unattributed:
        from ...security.platform import is_platform_admin

        if not is_platform_admin(principal):
            raise HTTPException(status_code=403,
                                detail="unattributed events are for platform administrators")
        from sqlalchemy import text as _text

        session.execute(_text(
            "SELECT set_config('veyrs.auth_events_unattributed', 'on', true)"))
        where = [AuthEvent.organization_id.is_(None)]
    else:
        where = [AuthEvent.organization_id == principal.organization_id]
    if event:
        where.append(AuthEvent.event == event)
    if success is not None:
        where.append(AuthEvent.success.is_(success))
    if user_id:
        where.append(AuthEvent.user_id == user_id)
    if email:
        where.append(AuthEvent.email_attempted == email.strip().lower())
    if ip:
        where.append(AuthEvent.ip_address == ip.strip())
    if reason:
        where.append(AuthEvent.reason == reason)
    if since:
        where.append(AuthEvent.created_at >= since)
    if until:
        where.append(AuthEvent.created_at < until)
    total = session.execute(select(func.count()).select_from(AuthEvent).where(*where)).scalar_one()
    rows = session.execute(
        select(AuthEvent).where(*where)
        .order_by(AuthEvent.created_at.desc(), AuthEvent.id).limit(limit).offset(offset)
    ).scalars().all()
    items = [{
        "id": str(r.id), "created_at": r.created_at.isoformat(), "event": r.event,
        "success": r.success, "reason": r.reason, "user_id": str(r.user_id) if r.user_id else None,
        "email_attempted": r.email_attempted, "ip_address": r.ip_address,
        "user_agent": r.user_agent, "correlation_id": r.correlation_id,
    } for r in rows]
    return {"items": items, "total": total, "limit": limit, "offset": offset}
