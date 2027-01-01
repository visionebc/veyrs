"""Authentication endpoints: login, refresh, logout, me, password change.

Hardening decisions worth reading before changing anything here:
  * A wrong password, an unknown email, a disabled user and a disabled
    organization all produce the SAME 401 body. Account enumeration through this
    endpoint is not possible.
  * Failed credentials are charged by `security/lockout.py`: a per-source
    back-off (one address guessing at one account slows itself down) and an
    account-wide lock that only failures from several addresses can trigger.
    The password checks of `/auth/password` and the MFA disable/recovery routes
    charge the same budget.
  * Refresh tokens rotate on every use. Each sign-in starts its own family;
    presenting an already-rotated token revokes that family -- the standard
    stolen-token signal -- and leaves the person's other devices alone.
  * Logout and password change end every session of the account at once,
    access tokens included (`security.auth.end_sessions`).
  * An organization may require a second factor (`services/mfa_policy.py`):
    an account without one gets an enrolment-only token from the password.
"""
from __future__ import annotations

import datetime as dt
import logging
import uuid

import secrets as _rand

from fastapi import BackgroundTasks, Response, APIRouter, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ...config import settings
from ...db import SessionLocal, get_session, set_tenant
from ...models.tenancy import Organization, RefreshToken, Role, Team, TeamMember, User, UserRole
from ...security.auth import (
    SCOPE_MFA_ENROLL,
    SCOPE_PASSWORD_CHANGE,
    create_access_token,
    end_sessions,
    hash_password,
    hash_token,
    needs_rehash,
    new_refresh_token,
    refresh_expiry,
    verify_password,
)
from ...security import account_codes, lockout, mfa, mfa_delivery, platform
from ...security.deps import CurrentPrincipal, effective_permissions
from ...services import audit, identity, ldap_auth, mfa_policy, oidc_auth, radius_auth, scanning
from ...services import org_slug as org_slug_service
from ...services import password_policy, risk_register_mode, shared_settings, ticketing_mode
from .schemas import (
    EmailChangeConfirm,
    EmailChangeStart,
    PasswordForgot,
    PasswordReset,
    LoginRequest,
    MeResponse,
    MfaActivate,
    MfaDisable,
    MfaEnrollRequest,
    OidcExchange,
    OrganizationSwitch,
    MfaEnrollResponse,
    PasswordChange,
    RefreshRequest,
    TokenPair,
    UserPreferencesPatch,
)

from fastapi import Depends
from typing import Annotated

log = logging.getLogger(__name__)
router = APIRouter(prefix="/auth", tags=["authentication"])

#: Lifetime of an enrolment-only access token (`mfa_policy`): long enough to
#: install an authenticator app, short enough not to be a session.
ENROLLMENT_TOKEN_MINUTES = 15
GENERIC_401 = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="invalid credentials",
    headers={"WWW-Authenticate": "Bearer"},
)

DbSession = Annotated[Session, Depends(get_session)]


def _client(request: Request) -> tuple[str | None, str | None, str | None]:
    ip = request.client.host if request.client else None
    return ip, request.headers.get("User-Agent"), getattr(request.state, "correlation_id", None)


def _issue(session: Session, user: User, request: Request, *,
           family_id: uuid.UUID | None = None, auth_method: str = "password") -> TokenPair:
    """A token pair. `family_id` None starts a new family (a sign-in); a refresh
    passes the family of the token it rotates, so reuse detection revokes only
    that sign-in's chain."""
    permissions = sorted(effective_permissions(session, user))
    access, expires = create_access_token(
        user_id=user.id,
        organization_id=user.organization_id,
        permissions=permissions,
        is_superuser=user.is_superuser,
        token_version=user.token_version or 0,
    )
    clear, token_hash = new_refresh_token()
    ip, user_agent, _ = _client(request)
    record = RefreshToken(
        organization_id=user.organization_id,
        user_id=user.id,
        token_hash=token_hash,
        family_id=family_id or uuid.uuid4(),
        auth_method=auth_method,
        expires_at=refresh_expiry(),
        ip_address=ip,
        user_agent=(user_agent or "")[:255] or None,
    )
    session.add(record)
    return TokenPair(
        access_token=access,
        refresh_token=clear,
        expires_at=expires,
        organization_id=user.organization_id,
        user_id=user.id,
        permissions=permissions,
    )


def _issue_password_change(user: User, reason: str = "expired") -> TokenPair:
    """An access token that can only change the password; no refresh token.

    `reason` (password_policy.change_reason) only changes what the screen
    says: "expired", or "administrator" when somebody else set it."""
    access, expires = create_access_token(
        user_id=user.id, organization_id=user.organization_id, permissions=[],
        is_superuser=False, token_version=user.token_version or 0,
        scope=SCOPE_PASSWORD_CHANGE, minutes=ENROLLMENT_TOKEN_MINUTES,
    )
    return TokenPair(access_token=access, refresh_token=None, expires_at=expires,
                     organization_id=user.organization_id, user_id=user.id,
                     permissions=[], password_change_required=True,
                     password_change_reason=reason)


def _policy_or_422(session: Session, user: User, password: str) -> dict:
    """The organization's password policy, after checking `password` against it."""
    policy = password_policy.for_org(session, user.organization_id)
    try:
        password_policy.check(policy, password, user=user)
    except password_policy.PolicyViolation as exc:
        raise HTTPException(status_code=422, detail={
            "error": "password_policy", "problems": exc.problems,
            "message": "The new password does not meet your organization's policy: "
                       + "; ".join(exc.problems) + "."}) from None
    return policy


def _local_account(user: User) -> bool:
    return bool(user.password_hash) and not user.ldap_dn


def _issue_enrollment(user: User) -> TokenPair:
    """An access token that can only enrol a second factor; no refresh token.

    For an account of an organization that requires MFA (`mfa_policy`) which
    has proved its password but has no factor yet.
    """
    access, expires = create_access_token(
        user_id=user.id, organization_id=user.organization_id, permissions=[],
        is_superuser=False, token_version=user.token_version or 0,
        scope=SCOPE_MFA_ENROLL, minutes=ENROLLMENT_TOKEN_MINUTES,
    )
    return TokenPair(access_token=access, refresh_token=None, expires_at=expires,
                     organization_id=user.organization_id, user_id=user.id,
                     permissions=[], mfa_enrollment_required=True)


def _spend_attempt(session: Session, user: User, request: Request) -> None:
    """Charge one failed credential (security/lockout.py).

    Password failures and MFA failures share this budget deliberately: two
    separate budgets would let an attacker who already knows the password
    spend an unlimited number of guesses on the six-digit second factor.
    """
    lockout.charge(session, user, _client(request)[0])


def _sync_directory_roles(session: Session, user: User, slugs: list[str]) -> None:
    """Reconcile the DIRECTORY-granted role set. Manual grants are untouchable.

    `UserRole.origin` is what makes this safe (see the model). Rows this
    function created and the directory no longer justifies are removed; rows a
    person created by hand are left exactly where they are, even when the same
    role also arrives from a group.

    Every grant written here is estate-wide (`team_id=None`). Narrowing a role
    to a team is a VEYRS-side authorization decision with no equivalent in a
    directory group, and inventing one from a group name would be guessing at
    who may read what.
    """
    from ...models.tenancy import Role, UserRole

    wanted = {s for s in slugs if s}
    existing = session.execute(
        select(UserRole).where(UserRole.user_id == user.id)
    ).scalars().all()

    manual = {ur.role_id for ur in existing if ur.origin != "directory"}
    from_dir = {ur.role_id: ur for ur in existing if ur.origin == "directory"}

    roles = session.execute(
        select(Role).where(
            Role.slug.in_(wanted) if wanted else Role.slug.is_(None),
            # NOT `.in_([org_id, None])`: SQL `IN (x, NULL)` never matches a
            # NULL row, which would make every built-in role invisible. Same
            # trap `admin._assign_roles` documents.
            or_(Role.organization_id == user.organization_id, Role.organization_id.is_(None)),
        )
    ).scalars().all() if wanted else []

    wanted_ids = {r.id for r in roles}
    for role in roles:
        if role.id in manual or role.id in from_dir:
            continue
        session.add(UserRole(organization_id=user.organization_id, user_id=user.id,
                             role_id=role.id, team_id=None, origin="directory"))
    for role_id, grant in from_dir.items():
        if role_id not in wanted_ids:
            session.delete(grant)


def _jit_target_organization(session: Session, org_slug: str | None) -> uuid.UUID | None:
    """Which tenant a just-in-time account would be created in.

    With no local row there is no tenant to read off the account, so it has to
    come from somewhere unambiguous: the slug the caller supplied, or -- if
    this is the installation's only organization -- that one. With several, the
    typed password would go to the directory server one of them configured,
    for a person who may belong to another.
    """
    if org_slug:
        org = org_slug_service.find(session, org_slug)
        return org.id if org is not None else None
    if session.execute(select(func.count()).select_from(Organization).where(
            Organization.is_active.is_(True), Organization.deleted_at.is_(None))).scalar_one() > 1:
        return None
    enabled = ldap_auth.enabled_organization_ids(session)
    return enabled[0] if len(enabled) == 1 else None


def _provision_from_directory(
    session: Session, identifier: str, password: str, org_slug: str | None
) -> User | None:
    """Create the local row for somebody who exists upstream and not here.

    Off unless `jit_provisioning` is on, and it ships off. With it on, everyone
    the directory will bind -- contractors, the service desk, the intern -- can
    sign in to the platform holding the estate's unpatched vulnerabilities. What
    they can then SEE is `default_role_slugs`, which defaults to empty: an
    account that logs in and reads nothing until somebody grants it something.
    """
    org_id = _jit_target_organization(session, org_slug)
    if org_id is None:
        return None
    cfg = ldap_auth.config(session, org_id)
    if not cfg.get("jit_provisioning") or not ldap_auth.is_enabled(session, org_id):
        return None
    try:
        identity = ldap_auth.authenticate(session, org_id, identifier, password)
    except ldap_auth.LdapError:
        return None
    if identity is None:
        return None
    if not identity.email:
        # `users.email` is NOT NULL and the address is what every notification,
        # ticket assignment and digest is delivered to. Synthesising one would
        # produce an account whose mail silently goes nowhere; refusing leaves a
        # named reason in the audit log for the operator to act on.
        audit.record_auth(session, event="login", success=False,
                          organization_id=org_id, email_attempted=identifier,
                          reason="jit_no_email")
        return None

    # Still pre-auth, so nothing has bound the tenant yet -- and what follows
    # writes to strictly isolated tables (`user_roles` for the directory's
    # grants, `audit_log`), where an unbound INSERT fails WITH CHECK. The
    # directory of exactly this organization just vouched for the account,
    # which is the same fact `get_principal` binds on the next request.
    set_tenant(session, org_id)
    user = User(
        organization_id=org_id,
        email=identity.email.lower(),
        username=(identity.username or identifier).lower(),
        full_name=identity.full_name or identity.username or identifier,
        # No local password, deliberately: this account authenticates upstream
        # and there must be nothing here to brute force or to keep working
        # after the directory revokes it.
        password_hash=None,
        ldap_dn=identity.dn,
        is_active=True,
    )
    session.add(user)
    session.flush()
    _sync_directory_roles(session, user, ldap_auth.roles_for(cfg, identity))
    audit.record(session, organization_id=org_id,
                 action="user.provisioned_from_directory", object_type="user",
                 object_id=user.id, object_label=user.email,
                 changes={"dn": {"from": None, "to": identity.dn}})
    return user


def _check_credential(session: Session, user: User, password: str,
                      ctx: dict | None = None) -> str | None:
    """How this password checked out: `"local"`, `"directory"`, or None.

    Order is local first, directory second, and it is not arbitrary. A local
    password is a fact this database already holds -- checking it costs one
    Argon2 verification and cannot be affected by a firewall. Asking the
    directory first would put a network round trip in front of every login,
    including the break-glass one an operator makes precisely because the
    network is what broke.

    A platform superuser is NEVER delegated. See the module docstring of
    `services/ldap_auth.py`: the account that can repair a bad directory
    configuration must not depend on the directory being good.
    """
    if verify_password(password, user.password_hash):   # no hash: same work, always False
        return "local"
    if user.is_superuser:
        return None
    if not ldap_auth.is_enabled(session, user.organization_id):
        return _check_radius(session, user, password, ctx)
    try:
        identity = ldap_auth.authenticate(
            session, user.organization_id, user.username or user.email, password
        )
    except ldap_auth.LdapError:
        # Unreachable, misconfigured, or the library is missing. This is NOT a
        # credential failure, and it must not be reported as one -- but there is
        # no safe way to let somebody in, so the answer is still no. The
        # distinction survives in the audit reason, which is where an operator
        # looks when "everyone's password stopped working" at 09:00.
        return "directory_unavailable"
    if identity is None:
        # Not the directory's password. An organization may run both: RADIUS
        # is asked next (directory first, because it also describes the person).
        return _check_radius(session, user, password, ctx)
    if not _identity_matches(user, identity):
        # The directory answered about somebody else. Happens when a local row
        # was hand-created with a username that belongs to a different person
        # upstream; binding successfully proves the TYPIST owns that directory
        # account, not that they own this VEYRS row.
        return None
    _apply_identity(session, user, identity)
    return "directory"


def _check_radius(session: Session, user: User, password: str, ctx: dict | None) -> str | None:
    """RADIUS (services/radius_auth.py): "radius", "radius_challenge", "radius_unavailable" or None."""
    if not radius_auth.is_enabled(session, user.organization_id):
        return None
    try:
        answer = radius_auth.authenticate(session, user.organization_id,
                                          user.username or user.email, password)
    except radius_auth.RadiusError:
        # Same shape as the directory: unreachable is not a wrong password, and
        # it is not a way in either. The audit reason keeps the difference.
        return "radius_unavailable"
    return _radius_outcome(session, user, answer, ctx)


def _radius_outcome(session: Session, user: User, answer: "radius_auth.RadiusAnswer",
                    ctx: dict | None) -> str | None:
    if answer.outcome == "accept":
        roles = radius_auth.roles_for(radius_auth.config(session, user.organization_id), answer)
        if roles is not None:
            # The server just vouched for this name; bind the tenant before
            # touching user_roles (strictly isolated), as the directory does.
            set_tenant(session, user.organization_id)
            _sync_directory_roles(session, user, roles)
        return "radius"
    if answer.outcome == "challenge":
        if ctx is None:
            return None          # a caller that cannot carry a challenge treats it as "no"
        try:
            ctx["challenge"] = radius_auth.save_challenge(user.id, answer)
        except Exception:  # noqa: BLE001 - no code store = no second round: fail closed
            return "radius_unavailable"
        ctx["message"] = answer.reply_message
        return "radius_challenge"
    return None


def _identity_matches(user: User, identity: "ldap_auth.LdapIdentity") -> bool:
    """Is this directory entry the one this local row represents?

    DN first, because that is what the directory considers stable across a
    rename. Falling back to the account name and then the address covers the
    first login of an account created by hand before the directory was wired
    up, which has no DN recorded yet.
    """
    if user.ldap_dn and identity.dn:
        return user.ldap_dn.lower() == identity.dn.lower()
    if user.username and identity.username:
        return user.username.lower() == identity.username.lower()
    if user.email and identity.email:
        return user.email.lower() == identity.email.lower()
    return False


def _apply_identity(session: Session, user: User, identity: "ldap_auth.LdapIdentity") -> None:
    """Copy what the directory is authoritative about onto the local row.

    Deliberately narrow: DN, account name, display name. NOT `is_active`, and
    NOT the email address once one is set -- an address change upstream that
    silently repoints VEYRS notifications is a surprise nobody asked for, and
    an operator who disabled somebody here must not have that undone by a sync.
    """
    if identity.dn:
        user.ldap_dn = identity.dn
    if identity.username and not user.username:
        user.username = identity.username.lower()
    if identity.full_name and not user.full_name:
        user.full_name = identity.full_name
    if identity.email and not user.email:
        user.email = identity.email.lower()

    cfg = ldap_auth.config(session, user.organization_id)
    if cfg.get("sync_roles_on_login"):
        # Pre-auth: `user_roles` is strictly isolated, so without a bound tenant
        # every grant fails WITH CHECK and the login dies with a 500. The
        # directory has just vouched that this row is this person.
        set_tenant(session, user.organization_id)
        _sync_directory_roles(session, user, ldap_auth.roles_for(cfg, identity))


def _through_primary(session: Session, candidates: list[User], org_id: uuid.UUID,
                     identifier: str) -> tuple[list[User], uuid.UUID | None]:
    """Swap a linked account for the primary that authenticates it.

    Returns the accounts to check the password against and, when the person
    enters through a link, the organization to enter. The username is matched
    on the primary: a linked row carries none.
    """
    if not candidates:
        candidates = session.execute(select(User).where(
            User.username == identifier, User.deleted_at.is_(None),
            User.id.in_(select(User.primary_user_id).where(
                User.organization_id == org_id, User.deleted_at.is_(None),
                User.primary_user_id.is_not(None))))).scalars().all()
        return list(candidates), (org_id if candidates else None)
    if len(candidates) == 1 and candidates[0].primary_user_id is not None:
        primary = session.get(User, candidates[0].primary_user_id)
        return ([primary] if primary is not None and not primary.is_deleted else []), org_id
    return list(candidates), None


def _enterable(session: Session, primary: User, org_id: uuid.UUID, has_factor: bool) -> User | None:
    """This person's account in `org_id`, if that organization lets them in now."""
    for account, organization in identity.accounts(session, primary):
        if organization.id == org_id:
            return None if mfa_policy.required_for(organization, account) and not has_factor else account
    return None


@router.post("/login", response_model=TokenPair, summary="Exchange credentials for tokens")
def login(payload: LoginRequest, request: Request, session: DbSession) -> TokenPair:
    ip, user_agent, correlation_id = _client(request)
    # A username OR an email address. `LoginRequest.login_identifier` folds the
    # legacy `email` field into the same value, so a client that predates this
    # release keeps working unchanged.
    identifier = payload.login_identifier
    query = select(User).join(Organization).where(
        or_(User.email == identifier, User.username == identifier),
        User.deleted_at.is_(None),
    )
    if payload.organization:
        # A previous slug still signs in (services/org_slug.py, 0.52.0).
        named = org_slug_service.find(session, payload.organization)
        query = query.where(Organization.id == (named.id if named else None))
    else:
        # A linked account has no credential of its own (services/identity.py):
        # without an organization the person signs in to their primary account.
        # A suspended organization signs nobody in, so it makes no address ambiguous.
        named = None
        query = query.where(User.primary_user_id.is_(None), Organization.is_active.is_(True))
    candidates = session.execute(query).scalars().all()
    enter: uuid.UUID | None = None
    if named is not None:
        candidates, enter = _through_primary(session, candidates, named.id, identifier)

    if len(candidates) > 1:
        # Same identifier in several tenants and no slug supplied. Tell the
        # caller which slugs to choose from ONLY if they already proved the
        # password -- otherwise this route enumerates tenancy for free.
        # Accounts this source is waiting on are not even tried, and a miss is
        # charged to every account tried: this path must not be a way around
        # the lockout budget.
        # Across organizations only the local hashes are compared: a directory or
        # RADIUS server belongs to one tenant, which must not receive the
        # password somebody typed for another. Naming the organization asks it.
        across = len({u.organization_id for u in candidates}) > 1
        eligible = [u for u in candidates if not lockout.retry_after(u, ip)]
        verified = [u for u in eligible if (
            verify_password(payload.password, u.password_hash) if across
            else _check_credential(session, u, payload.password) in {"local", "directory"})]
        if not verified:
            if not eligible:
                verify_password(payload.password, None)   # as slow as an unknown account
            for candidate in eligible:
                lockout.charge(session, candidate, ip)
            audit.record_auth(session, event="login", success=False,
                              email_attempted=identifier, reason="bad_password",
                              ip_address=ip, user_agent=user_agent,
                              correlation_id=correlation_id)
            session.commit()
            raise GENERIC_401
        if len(verified) > 1:
            slugs = sorted(session.get(Organization, u.organization_id).slug for u in verified)
            session.commit()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={"error": "organization_required", "organizations": slugs},
            )
        candidates = verified

    user = candidates[0] if candidates else None
    if user is None and enter is None:
        # Nobody local. If a tenant runs a directory with just-in-time
        # provisioning on, this is the first login of somebody who exists
        # upstream and has never been here.
        user = _provision_from_directory(
            session, identifier, payload.password, payload.organization
        )
    if user is None:
        # Burn comparable time so a missing account is not measurably faster.
        verify_password(payload.password, None)
        audit.record_auth(session, event="login", success=False,
                          email_attempted=identifier, reason="unknown_user",
                          ip_address=ip, user_agent=user_agent, correlation_id=correlation_id)
        session.commit()
        raise GENERIC_401

    if lockout.retry_after(user, ip):
        # Locked account, or this source is waiting out its back-off. Nothing
        # is checked, so the answer reveals nothing about the password, and
        # nothing is charged, so waiting is not extended by trying. The hash is
        # burned so that a known account is not faster than an unknown one.
        verify_password(payload.password, None)
        audit.record_auth(session, event="login", success=False, user_id=user.id,
                          organization_id=user.organization_id, email_attempted=identifier,
                          reason=lockout.why_refused(user, ip), ip_address=ip,
                          user_agent=user_agent, correlation_id=correlation_id)
        session.commit()
        raise GENERIC_401

    radius_ctx: dict = {}
    radius_second_factor = False
    if payload.radius_challenge:
        # The answer to a RADIUS Access-Challenge. The first round proved the
        # password to the RADIUS server; the challenge id (random, two minutes,
        # single use, bound to THIS account) is what carries that proof here.
        pending = radius_auth.take_challenge(payload.radius_challenge, user.id)
        if pending is None:
            method = None
        else:
            try:
                answer = radius_auth.answer_challenge(
                    session, user.organization_id, user.username or user.email,
                    pending, payload.mfa_code or "")
                method = _radius_outcome(session, user, answer, radius_ctx)
                radius_second_factor = method == "radius"
            except radius_auth.RadiusError:
                method = "radius_unavailable"
    else:
        method = _check_credential(session, user, payload.password, radius_ctx)
    if method == "radius_challenge":
        # A challenge, not a failure: the password was right, the server wants
        # its second factor. Nothing is spent from the lockout budget.
        session.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail={
            "error": "mfa_required", "method": "radius",
            "message": radius_ctx.get("message") or "Enter the code your authentication server asks for",
            "radius_challenge": radius_ctx["challenge"]})
    if method not in {"local", "directory", "radius"}:
        _spend_attempt(session, user, request)
        audit.record_auth(session, event="login", success=False, user_id=user.id,
                          organization_id=user.organization_id, email_attempted=identifier,
                          reason=(method if method in ("directory_unavailable", "radius_unavailable")
                                  else "bad_radius_code" if payload.radius_challenge
                                  else "bad_password"),
                          ip_address=ip, user_agent=user_agent,
                          correlation_id=correlation_id)
        session.commit()
        raise GENERIC_401

    organization = session.get(Organization, user.organization_id)
    if not user.is_active or organization is None or not organization.is_active:
        audit.record_auth(session, event="login", success=False, user_id=user.id,
                          organization_id=user.organization_id, email_attempted=identifier,
                          reason="inactive", ip_address=ip, user_agent=user_agent,
                          correlation_id=correlation_id)
        session.commit()
        raise GENERIC_401

    # When the RADIUS server ran its own second factor (Access-Challenge
    # answered), VEYRS does not ask for a second one of its own.
    credential = method
    if (not user.mfa_enabled and not radius_second_factor
            and mfa_policy.required_for(organization, user)):
        # The organization requires a second factor and this account has none:
        # the password opens enrolment and nothing else (services/mfa_policy.py).
        if credential == "local" and needs_rehash(user.password_hash or ""):
            user.password_hash = hash_password(payload.password)
        lockout.succeeded(user, ip)
        user.last_login_at = dt.datetime.now(dt.timezone.utc)
        audit.record_auth(session, event="login", success=True, user_id=user.id,
                          organization_id=user.organization_id, email_attempted=identifier,
                          reason=f"auth:{credential}+mfa_enrollment", ip_address=ip,
                          user_agent=user_agent, correlation_id=correlation_id)
        session.commit()
        return _issue_enrollment(user)
    if user.mfa_enabled and not radius_second_factor:
        method = user.mfa_method or "totp"
        if not payload.mfa_code:
            # A challenge, not a failure: the client is expected to come back
            # with a code, so this must not spend the lockout budget. For a
            # delivered method the code is sent NOW -- after the password was
            # proved, never before, so nobody can make VEYRS message a person
            # by typing their address.
            challenge = {"error": "mfa_required", "method": method}
            if method in mfa_delivery.DELIVERED:
                try:
                    challenge.update(_send_or_explain(user, method, "login"))
                except HTTPException as exc:
                    audit.record_auth(session, event="login", success=False, user_id=user.id,
                                      organization_id=user.organization_id,
                                      email_attempted=identifier, reason="mfa_delivery_failed",
                                      ip_address=ip, user_agent=user_agent,
                                      correlation_id=correlation_id)
                    session.commit()
                    raise exc
                challenge["error"] = "mfa_required"
            session.commit()
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=challenge)
        if method == "totp" and not mfa_delivery.looks_like_recovery(payload.mfa_code):
            try:
                mfa.unseal(user.mfa_secret)
            except mfa.MfaError:
                # Enabled but unusable (key rotated, row corrupt). Fail CLOSED:
                # falling through to password-only would silently downgrade the
                # one account that explicitly asked for a second factor. A
                # recovery code still works -- that is what it is for.
                _spend_attempt(session, user, request)
                audit.record_auth(session, event="login", success=False, user_id=user.id,
                                  organization_id=user.organization_id,
                                  email_attempted=identifier, reason="mfa_unusable",
                                  ip_address=ip, user_agent=user_agent,
                                  correlation_id=correlation_id)
                session.commit()
                raise GENERIC_401
        how = _second_factor_ok(user, payload.mfa_code)
        if how is None:
            # Wrong, malformed, expired or replayed. Shares the password budget
            # on purpose: six digits are guessable if attempts are not capped.
            _spend_attempt(session, user, request)
            audit.record_auth(session, event="login", success=False, user_id=user.id,
                              organization_id=user.organization_id,
                              email_attempted=identifier, reason="bad_mfa",
                              ip_address=ip, user_agent=user_agent,
                              correlation_id=correlation_id)
            session.commit()
            raise GENERIC_401
        if how == "recovery":
            audit.record(session, action="mfa.recovery_code.used", object_type="user",
                         object_id=user.id, object_label=user.email,
                         organization_id=user.organization_id, actor_id=user.id,
                         actor_label=user.email, correlation_id=correlation_id,
                         ip_address=ip, user_agent=user_agent,
                         changes={"left": len(user.mfa_recovery_codes or [])})

    # `method == "local"` is load-bearing, not a tidy-up. `needs_rehash("")` is
    # True, so without this guard a directory login would fall in here and write
    # `hash_password(payload.password)` onto a row whose whole point is that it
    # has NO local password. The estate would silently acquire a local copy of
    # every domain password typed into it, each one frozen at the moment it was
    # typed -- so a password changed or revoked upstream would keep working here
    # forever, which is the exact failure delegating authentication is meant to
    # remove.
    if credential == "local" and needs_rehash(user.password_hash or ""):
        user.password_hash = hash_password(payload.password)

    lockout.succeeded(user, ip)
    user.last_login_at = dt.datetime.now(dt.timezone.utc)
    second_factor = radius_second_factor or bool(user.mfa_enabled)
    if credential == "local":
        # Password age (organization policy max_age_days, 0.44.0). An account
        # that predates the column starts its clock now, never at the epoch.
        policy = password_policy.for_org(session, user.organization_id)
        if policy["max_age_days"] and user.password_changed_at is None:
            user.password_changed_at = dt.datetime.now(dt.timezone.utc)
        # 0.45.0: also when an administrator set the password or asked for a
        # new one (users.password_must_change).
        reason = password_policy.change_reason(user, policy)
        if reason:
            audit.record_auth(session, event="login", success=True, user_id=user.id,
                              organization_id=user.organization_id, email_attempted=identifier,
                              reason=f"auth:{credential}+password_"
                                     + ("expired" if reason == "expired" else "change_required"),
                              ip_address=ip, user_agent=user_agent, correlation_id=correlation_id)
            session.commit()
            return _issue_password_change(user, reason)
    auth_method = "mfa" if second_factor else "password"
    # The typed organization is one this person belongs to with a linked
    # account: enter it. When it cannot be entered (suspended, access removed,
    # or it asks for a second factor this account has not set up) the sign-in
    # still succeeds, in the person's own organization.
    target = _enterable(session, user, enter, second_factor) if enter else None
    session.flush()          # `user` belongs to its own tenant; _issue binds the target's
    if target is not None:
        tokens = _issue(session, target, request, auth_method=auth_method)
        target.last_login_at = user.last_login_at
        audit.record_auth(session, event="login", success=True, user_id=target.id,
                          organization_id=target.organization_id, email_attempted=identifier,
                          reason=f"auth:{credential}+linked", ip_address=ip,
                          user_agent=user_agent, correlation_id=correlation_id)
    else:
        tokens = _issue(session, user, request, auth_method=auth_method)
    audit.record_auth(session, event="login", success=True, user_id=user.id,
                      organization_id=user.organization_id, email_attempted=identifier,
                      reason=f"auth:{credential}" + ("+challenge" if radius_second_factor else ""),
                      ip_address=ip, user_agent=user_agent, correlation_id=correlation_id)
    session.commit()
    return tokens


@router.post("/refresh", response_model=TokenPair, summary="Rotate a refresh token")
def refresh(payload: RefreshRequest, request: Request, session: DbSession) -> TokenPair:
    ip, user_agent, correlation_id = _client(request)
    token_hash = hash_token(payload.refresh_token)
    record = session.execute(
        # Locked: of two simultaneous uses the second waits, then reads it as spent.
        select(RefreshToken).where(RefreshToken.token_hash == token_hash).with_for_update()
    ).scalar_one_or_none()
    now = dt.datetime.now(dt.timezone.utc)

    if record is None:
        audit.record_auth(session, event="refresh", success=False, reason="unknown_token",
                          ip_address=ip, user_agent=user_agent, correlation_id=correlation_id)
        session.commit()
        raise GENERIC_401

    if record.revoked_at is not None:
        # Replay of a rotated token: assume theft, kill the family -- this one
        # sign-in's chain, not every device the person uses.
        session.query(RefreshToken).filter(
            RefreshToken.family_id == record.family_id,
            RefreshToken.revoked_at.is_(None),
        ).update({RefreshToken.revoked_at: now}, synchronize_session=False)
        audit.record_auth(session, event="refresh", success=False, user_id=record.user_id,
                          organization_id=record.organization_id, reason="reuse_detected",
                          ip_address=ip, user_agent=user_agent, correlation_id=correlation_id)
        session.commit()
        raise GENERIC_401

    if record.expires_at <= now:
        record.revoked_at = now
        audit.record_auth(session, event="refresh", success=False, user_id=record.user_id,
                          organization_id=record.organization_id, reason="expired",
                          ip_address=ip, user_agent=user_agent, correlation_id=correlation_id)
        session.commit()
        raise GENERIC_401

    user = session.get(User, record.user_id)
    organization = session.get(Organization, record.organization_id)
    refusal = None
    # The account that holds the credential: itself, or the primary of a linked
    # account (services/identity.py). Nothing is bound yet, so it is readable.
    holder = (user if user is None or user.primary_user_id is None
              else session.get(User, user.primary_user_id))
    if (user is None or not user.is_active or user.is_deleted
            or holder is None or not holder.is_active or holder.is_deleted):
        refusal = "inactive"
    elif organization is None or not organization.is_active or organization.is_deleted:
        refusal = "organization_inactive"
    elif (mfa_policy.required_for(organization, user) and not holder.mfa_enabled
          and record.auth_method not in ("mfa", "sso_mfa")):
        # A password-only (or SSO without a reported second factor, SEC-04)
        # session from before the organization required a second factor: end
        # it, so the next sign-in goes through enrolment.
        refusal = "mfa_required"
    elif password_policy.local(holder) and record.auth_method not in ("sso", "sso_mfa"):
        # Password rotation (0.45.0). Every refresh grants a fresh refresh
        # lifetime, so without this a console left open never met the sign-in
        # check and an expired password never had to change. Ending the
        # session sends the person to sign in, which opens the change screen.
        policy = password_policy.for_org(session, holder.organization_id)
        if policy["max_age_days"] and holder.password_changed_at is None:
            holder.password_changed_at = now
        reason = password_policy.change_reason(holder, policy, now=now)
        if reason:
            refusal = "password_expired" if reason == "expired" else "password_change_required"
    if refusal:
        record.revoked_at = now
        audit.record_auth(session, event="refresh", success=False, user_id=record.user_id,
                          organization_id=record.organization_id, reason=refusal,
                          ip_address=ip, user_agent=user_agent, correlation_id=correlation_id)
        session.commit()
        raise GENERIC_401

    record.revoked_at = now
    session.flush()          # `holder` may belong to another tenant than the one _issue binds
    # Same family: replaying the token just rotated out revokes this chain.
    tokens = _issue(session, user, request, family_id=record.family_id,
                    auth_method=record.auth_method or "password")
    audit.record_auth(session, event="refresh", success=True, user_id=user.id,
                      organization_id=user.organization_id, ip_address=ip,
                      user_agent=user_agent, correlation_id=correlation_id)
    session.commit()
    return tokens


@router.post("/switch", response_model=TokenPair,
             summary="Move this session to another organization I belong to")
def switch_organization(payload: OrganizationSwitch, principal: CurrentPrincipal,
                        session: DbSession, request: Request) -> TokenPair:
    """0.101.0, services/identity.py. The refresh token is required: it carries how
    this session was proved, and it is rotated, so one browser holds one session.

    An organization that requires a second factor gets one: a session that
    already proved it passes; otherwise the person's own factor is asked for.
    """
    me = session.get(User, principal.user_id) if principal.kind == "user" else None
    record = session.execute(select(RefreshToken).where(
        RefreshToken.token_hash == hash_token(payload.refresh_token)).with_for_update()
    ).scalar_one_or_none()
    now = dt.datetime.now(dt.timezone.utc)
    if (me is None or record is None or record.user_id != me.id
            or record.revoked_at is not None or record.expires_at <= now):
        raise GENERIC_401
    ip, user_agent, correlation_id = _client(request)
    home = me.organization_id
    primary = identity.primary_of(session, me)
    found = next(((u, o) for u, o in identity.accounts(session, me)
                  if o.id == payload.organization_id), None)
    if found is None or primary is None:
        # Unknown, suspended and "not yours" answer alike.
        raise HTTPException(status_code=404, detail="you have no access to that organization")
    target, organization = found
    if target.id == me.id:
        raise HTTPException(status_code=422, detail="you are already in that organization")

    auth_method = record.auth_method or "password"
    if mfa_policy.required_for(organization, target) and auth_method not in ("mfa", "sso_mfa"):
        if not primary.mfa_enabled:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail={
                "error": "mfa_enrollment_required",
                "message": f"{organization.name} requires two-factor sign-in. Set it up in "
                           "My account of your main organization, then switch again."})
        method = primary.mfa_method or "totp"
        with identity.bound(session, None):      # the factor is the primary's, in its own tenant
            if not payload.mfa_code:
                challenge = {"error": "mfa_required", "method": method}
                if method in mfa_delivery.DELIVERED:
                    challenge.update(_send_or_explain(primary, method, "login"))
                    challenge["error"] = "mfa_required"
                # 409, not 401: the session is good, and a 401 makes clients refresh and retry.
                raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=challenge)
            _refuse_if_waiting(session, primary, request, "switch")
            if _second_factor_ok(primary, payload.mfa_code) is None:
                _charge(session, primary, request, "switch", "bad_mfa")
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail={
                    "error": "bad_code", "message": "The code is wrong or has expired."})
        auth_method = "sso_mfa" if auth_method.startswith("sso") else "mfa"

    record.revoked_at = now
    session.flush()          # under the tenant being left; _issue binds the other
    tokens = _issue(session, target, request, family_id=record.family_id, auth_method=auth_method)
    target.last_login_at = now
    # One row in each organization, about itself: neither trail names the other.
    for org_id, user_id, reason in ((home, me.id, "switched_out"),
                                    (target.organization_id, target.id, "switched_in")):
        audit.record_auth(session, event="switch", success=True, user_id=user_id,
                          organization_id=org_id, reason=reason, ip_address=ip,
                          user_agent=user_agent, correlation_id=correlation_id)
    session.commit()
    return tokens


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT, response_model=None, response_class=Response, summary="Sign out everywhere: end every session of this account")
def logout(principal: CurrentPrincipal, session: DbSession, request: Request) -> None:
    """Every refresh token revoked and every access token voided, on every device.

    The access side is the token-version bump (`security.auth.end_sessions`):
    without it a copied access token kept working for its whole lifetime
    after the owner signed out.
    """
    user = session.get(User, principal.user_id) if principal.kind == "user" else None
    if user is not None:
        # Everywhere means every organization too: ending the primary's
        # sessions ends those of its linked accounts.
        primary = identity.primary_of(session, user)
        with identity.bound(session, None):
            end_sessions(session, primary or user)
    ip, user_agent, correlation_id = _client(request)
    audit.record_auth(session, event="logout", success=True, user_id=principal.user_id,
                      organization_id=principal.organization_id, ip_address=ip,
                      user_agent=user_agent, correlation_id=correlation_id)
    session.commit()


@router.get("/me", response_model=MeResponse, summary="The authenticated identity")
def me(principal: CurrentPrincipal, session: DbSession) -> MeResponse:
    user = session.get(User, principal.user_id) if principal.user_id else None
    if user is None:
        raise GENERIC_401
    roles = session.execute(
        select(Role.slug).join(UserRole, UserRole.role_id == Role.id)
        .where(UserRole.user_id == user.id)
    ).scalars().all()
    teams = session.execute(
        select(Team.slug).join(TeamMember, TeamMember.team_id == Team.id)
        .where(TeamMember.user_id == user.id)
    ).scalars().all()
    out = MeResponse.model_validate(user)
    out.permissions = sorted(principal.permissions)
    out.roles = sorted(roles)
    out.teams = sorted(teams)
    out.scope = principal.scope.as_dict()
    # `DbSession` is bound: `CurrentPrincipal` resolved first and FastAPI caches
    # `get_session` per request, so `veyrs.current_org` is already set on this
    # very session -- the same reason the preference routes below can use it.
    out.active_scanning = scanning.is_enabled(session, principal.organization_id)
    # Shipped here rather than left to `GET /ticketing` for the reason
    # `active_scanning` is: the console paints its nav once, at boot, and a
    # tenant whose remediation lives in Jira must not be shown a Tickets
    # section that disappears a moment later.
    _ticketing = ticketing_mode.state(session, principal.organization_id)
    out.ticketing_mode = _ticketing["mode"]
    out.ticketing_usable = _ticketing["usable"]
    # Shipped here for the reason `active_scanning` and `ticketing_mode` are:
    # the nav is painted once at boot, and a section that appears and then
    # vanishes a moment later reads as the console losing pages by itself.
    out.risk_register_enabled = risk_register_mode.is_enabled(
        session, principal.organization_id
    )
    out.password_change_required = principal.restriction == SCOPE_PASSWORD_CHANGE
    out.local_account = _local_account(user)
    out.linked = user.primary_user_id is not None
    out.organizations = [
        {"id": str(o.id), "name": o.name, "slug": o.slug, "current": o.id == user.organization_id,
         "primary": u.primary_user_id is None}
        for u, o in identity.accounts(session, user)]
    out.shared_settings = shared_settings.shared_sections(
        session.get(Organization, principal.organization_id))
    if principal.organization_id == platform.home_organization_id():
        out.shared_with = shared_settings.followers(session)
    if out.linked:
        primary = identity.primary_of(session, user)
        out.mfa_enabled = bool(primary and primary.mfa_enabled)
        out.mfa_method = primary.mfa_method if primary else None
    # Password age (0.45.0): what My account shows and the console warns about.
    pw = password_policy.state(user, password_policy.for_org(session, principal.organization_id))
    out.password_change_reason = pw["change_required"]
    out.password_changed_at = pw["changed_at"]
    out.password_expires_at = pw["expires_at"]
    out.password_days_left = pw["days_left"]
    out.password_warn = pw["warn"]
    return out


# ---------------------------------------------------------------------------
# Console preferences
#
# Not audited, and that is a decision rather than an omission. The dashboard
# scope picker writes here on every change; an audit trail that fills with
# "looked at one team instead of the estate" buries the entries somebody will
# one day need to find. Nothing written here grants or removes anything --
# `?team_id=` is a view filter that can only ever intersect the caller's own
# scope, resolved from scratch on every read (`security.scope.resolve_view`).
#
# `DbSession` is not a hole here: `CurrentPrincipal` runs first and FastAPI
# caches `get_session` per request, so `get_principal` has already bound
# `veyrs.current_org` on this very session. Without that, `teams` -- which is
# RLS-FORCED with no unbound escape, unlike `users` -- would return zero rows
# and every valid team id would be refused as "not found".
# ---------------------------------------------------------------------------
# `ui_style` and `ui_appearance` (0.48.0) are how the console looks for this
# person: stored on the account so the choice follows them to another browser.
# Their values are closed lists (schemas.UserPreferencesPatch), so nothing
# free-form is ever written.
PREFERENCE_KEYS = ("dashboard_team_id", "ui_style", "ui_appearance", "list_defaults")


def _preferences(user: User) -> dict:
    """Every known key, always present; nothing else ever leaves.

    Reading through the whitelist rather than returning the raw column means a
    key retired in a later version stops being served the moment it is removed
    from `PREFERENCE_KEYS`, without a migration to clean rows that no longer
    matter.
    """
    stored = user.preferences or {}
    return {key: stored.get(key) for key in PREFERENCE_KEYS}


def _own_credential(user: User) -> User:
    """409 when this account's password, address and second factor live elsewhere."""
    if user.primary_user_id is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail={
            "error": "linked_account",
            "message": "You sign in to this organization with your main account. Switch to your "
                       "main organization to change your password, e-mail address or two-factor "
                       "sign-in."})
    return user


def _me(principal, session: Session) -> User:
    # A person: an API key carries its creator's user_id and must not act as them.
    user = session.get(User, principal.user_id) if principal.kind == "user" else None
    if user is None:
        raise GENERIC_401
    return user


@router.get("/me/preferences", summary="My console preferences")
def my_console_preferences(principal: CurrentPrincipal, session: DbSession) -> dict:
    return _preferences(_me(principal, session))


@router.patch("/me/preferences", summary="Remember a console preference")
def patch_console_preferences(
    payload: UserPreferencesPatch, principal: CurrentPrincipal, session: DbSession
) -> dict:
    user = _me(principal, session)
    sent = payload.model_dump(exclude_unset=True)
    team_id = sent.get("dashboard_team_id")
    if team_id is not None:
        # Validated on write so a dangling id is never stored. 404, the same
        # answer `resolve_view` gives, because 403 would confirm that a team
        # exists in a tenant the caller cannot read.
        #
        # A team-restricted principal may still save a team outside their
        # scope: it is a view filter, and the read it feeds intersects their
        # authorization anyway. Refusing here would mean this route quietly
        # became a second, weaker copy of the scope check.
        team = session.get(Team, team_id)
        if team is None or team.organization_id != user.organization_id:
            raise HTTPException(status_code=404, detail="team not found")
    merged = dict(user.preferences or {})
    if "list_defaults" in sent:
        # (0.83.0) Merged per list, so saving the Findings default never wipes
        # the Assets one; "" (or null) removes a list's default.
        lists = dict(merged.get("list_defaults") or {})
        for route, query in (sent.pop("list_defaults") or {}).items():
            if query:
                lists[route] = query
            else:
                lists.pop(route, None)
        if len(lists) > 100:
            raise HTTPException(status_code=422, detail="at most 100 list defaults")
        merged["list_defaults"] = lists
    for key, value in sent.items():
        # Stringified: JSONB has no UUID type, and a value that comes back as
        # a string on read but goes out as a UUID on write is how a comparison
        # against the team list silently fails.
        merged[key] = str(value) if value is not None else None
    # Reassigned, not mutated in place: SQLAlchemy does not track a JSONB dict
    # that is edited under it, and the commit would be a no-op that reports
    # success.
    user.preferences = merged
    session.commit()
    return _preferences(user)


class UiLocaleChange(BaseModel):
    """`PUT /auth/me/locale`. The same column notifications are written in."""
    model_config = ConfigDict(extra="forbid")
    locale: str = Field(min_length=2, max_length=5)


@router.put("/me/locale", summary="My language: the console and the notifications I receive")
def put_my_locale(payload: UiLocaleChange, principal: CurrentPrincipal, session: DbSession,
                  request: Request) -> dict:
    """One language per person, for the console AND for e-mail notifications.

    Not audited, like the console preferences above: nothing is granted or
    removed. 422 for a language the installation does not offer.
    """
    from ... import i18n

    code = i18n.normalize(payload.locale)
    if code is None:
        raise HTTPException(status_code=422, detail=i18n.gettext(
            "Unsupported language {locale}. Choose one of: {codes}.",
            i18n.request_locale(request), locale=payload.locale, codes=", ".join(i18n.CODES)))
    user = _me(principal, session)
    user.locale = code
    session.commit()
    return {"locale": code}


@router.get("/me/scope", summary="What this identity may see, and what nobody can")
def my_scope(principal: CurrentPrincipal, session: DbSession) -> dict:
    """The scope plus the estate's unowned residue.

    The second half is the point. Deny-by-default on unowned rows means work
    with no team is invisible to every scoped user at once -- a blind spot that
    grows quietly as new assets arrive without an owner. Counting it here turns
    "my queue is empty" into a question with an answer.
    """
    from ...security import scope as team_scope

    coverage = team_scope.coverage(session, principal.organization_id)
    return {
        "scope": principal.scope.as_dict(),
        "unowned": coverage,
        "warning": (
            "assets and findings with no owning team are invisible to every "
            "team-scoped identity"
            if (coverage["assets"]["unowned"] or coverage["findings"]["unowned"])
            else None
        ),
    }


@router.post("/password", status_code=status.HTTP_204_NO_CONTENT, response_model=None, response_class=Response, summary="Change own password")
def change_password(
    payload: PasswordChange, principal: CurrentPrincipal, session: DbSession, request: Request
) -> None:
    user = session.get(User, principal.user_id) if principal.kind == "user" else None
    if user is None:
        raise GENERIC_401
    _own_credential(user)
    _verify_password_or_charge(session, user, request, payload.current_password, "password.change")
    if payload.new_password == payload.current_password:
        raise HTTPException(status_code=422, detail="new password must differ")
    policy = _policy_or_422(session, user, payload.new_password)
    password_policy.apply(user, hash_password(payload.new_password), policy)
    # A password change ends every session, access tokens included.
    end_sessions(session, user)
    ip, user_agent, correlation_id = _client(request)
    audit.record(session, action="password.change", object_type="user", object_id=user.id,
                 object_label=user.email, organization_id=user.organization_id,
                 actor_id=user.id, actor_label=user.email, correlation_id=correlation_id,
                 ip_address=ip, user_agent=user_agent)
    session.commit()


@router.get("/password/policy", summary="The password rules of my organization")
def my_password_policy(principal: CurrentPrincipal, session: DbSession) -> dict:
    policy = password_policy.for_org(session, principal.organization_id)
    return {"policy": policy, "rules": password_policy.describe(policy)}


# ---------------------------------------------------------------------------
# Forgotten password (0.44.0): a single-use code by e-mail.
#
# Both routes answer WITHOUT saying whether the account exists: the request
# always gets the same 202, and a wrong code, an unknown account and a
# non-local account all get the same 400. Only a local account (a password kept
# by VEYRS) of an active organization whose policy allows self-service reset
# ever receives a code; a directory or SSO user resets in their own system.
# ---------------------------------------------------------------------------
_RESET_REFUSED = HTTPException(status_code=400, detail={
    "error": "reset_refused",
    "message": "The code is wrong or has expired. Ask for a new one."})


def _reset_candidate(session: Session, organization: str | None, identifier: str) -> User | None:
    query = select(User).join(Organization).where(
        or_(User.email == identifier, User.username == identifier),
        User.deleted_at.is_(None), User.is_active.is_(True), Organization.is_active.is_(True))
    if organization:
        named = org_slug_service.find(session, organization)
        query = query.where(Organization.id == (named.id if named else None))
    users = session.execute(query).scalars().all()
    if len(users) != 1:
        return None
    user = users[0]
    if not _local_account(user) or not user.email:
        return None
    if not password_policy.for_org(session, user.organization_id)["self_service_reset"]:
        return None
    return user


def _send_reset_code(organization: str | None, identifier: str,
                     client: tuple[str | None, str | None, str | None]) -> None:
    ip, user_agent, correlation_id = client
    with SessionLocal() as session:
        user = _reset_candidate(session, organization, identifier)
        outcome = "not_eligible"
        if user is not None:
            try:
                account_codes.issue(user, "reset", user.email)
                outcome = "sent"
            except mfa_delivery.Throttled:
                outcome = "throttled"
            except Exception as exc:  # noqa: BLE001 - delivery or Redis: reported, not revealed
                outcome = f"delivery_failed:{type(exc).__name__}"
        audit.record_auth(session, event="password.reset_requested", success=outcome == "sent",
                          user_id=user.id if user else None,
                          organization_id=user.organization_id if user else None,
                          email_attempted=identifier, reason=outcome, ip_address=ip,
                          user_agent=user_agent, correlation_id=correlation_id)
        session.commit()


@router.post("/password/forgot", status_code=status.HTTP_202_ACCEPTED,
             summary="Send a password reset code to the account's e-mail address")
def password_forgot(payload: PasswordForgot, request: Request, background: BackgroundTasks) -> dict:
    # Everything runs after the answer, so its timing says nothing either.
    background.add_task(_send_reset_code, (payload.organization or "").strip() or None,
                        payload.identifier.strip(), _client(request))
    return {"detail": "If an account with a password kept by VEYRS matches, a code is on its way "
                      "to its e-mail address. It is valid for 15 minutes and works once."}


@router.post("/password/reset", status_code=status.HTTP_204_NO_CONTENT, response_model=None,
             response_class=Response, summary="Set a new password with the code sent by e-mail")
def password_reset(payload: PasswordReset, request: Request, session: DbSession) -> None:
    ip, user_agent, correlation_id = _client(request)
    identifier = payload.identifier.strip()
    user = _reset_candidate(session, (payload.organization or "").strip() or None, identifier)
    if user is None or account_codes.check(user, "reset", payload.code) is None:
        audit.record_auth(session, event="password.reset", success=False,
                          user_id=user.id if user else None,
                          organization_id=user.organization_id if user else None,
                          email_attempted=identifier, reason="bad_code", ip_address=ip,
                          user_agent=user_agent, correlation_id=correlation_id)
        session.commit()
        raise _RESET_REFUSED
    set_tenant(session, user.organization_id)   # the audit trail is tenant-scoped (RLS)
    # The code is spent. A password the policy refuses needs a new code: the
    # message says exactly why, so the second try is the right one.
    policy = _policy_or_422(session, user, payload.new_password)
    password_policy.apply(user, hash_password(payload.new_password), policy)
    end_sessions(session, user)
    lockout.succeeded(user, ip)
    audit.record(session, action="password.reset", object_type="user", object_id=user.id,
                 object_label=user.email, organization_id=user.organization_id,
                 actor_id=user.id, actor_label=user.email, correlation_id=correlation_id,
                 ip_address=ip, user_agent=user_agent, changes={"via": "email_code"})
    session.commit()


# ---------------------------------------------------------------------------
# Change my e-mail address (0.44.0): the current password, then a code sent to
# the NEW address proves the person reads it. The old address is told.
# ---------------------------------------------------------------------------
@router.post("/me/email", summary="Start changing my e-mail address (a code goes to the new one)")
def email_change_start(payload: EmailChangeStart, principal: CurrentPrincipal,
                       session: DbSession, request: Request) -> dict:
    user = session.get(User, principal.user_id) if principal.kind == "user" else None
    if user is None:
        raise GENERIC_401
    _own_credential(user)
    if not _local_account(user):
        raise HTTPException(status_code=409, detail=(
            "this account signs in through a directory or single sign-on: its e-mail address "
            "comes from there"))
    _verify_password_or_charge(session, user, request, payload.current_password, "email.change")
    new = payload.new_email.strip()
    if new.lower() == (user.email or "").lower():
        raise HTTPException(status_code=422, detail="that is already your e-mail address")
    taken = session.execute(select(User.id).where(
        User.organization_id == user.organization_id, User.email == new, User.id != user.id)
    ).first()
    if taken:
        raise HTTPException(status_code=409, detail="another account of this organization uses that address")
    try:
        sent_to = account_codes.issue(user, "email", new, payload={"email": new})
    except mfa_delivery.Throttled as exc:
        raise HTTPException(status_code=429, detail=str(exc),
                            headers={"Retry-After": str(exc.retry_after)}) from None
    except mfa_delivery.DeliveryError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from None
    session.commit()
    return {"sent_to": sent_to, "expires_in": account_codes.TTL_SECONDS}


@router.post("/me/email/confirm", summary="Confirm my new e-mail address with the code")
def email_change_confirm(payload: EmailChangeConfirm, principal: CurrentPrincipal,
                         session: DbSession, request: Request) -> dict:
    user = session.get(User, principal.user_id) if principal.kind == "user" else None
    if user is None:
        raise GENERIC_401
    _own_credential(user)
    data = account_codes.check(user, "email", payload.code)
    if not data or not data.get("email"):
        _charge(session, user, request, "email.change", "bad_code")
        raise HTTPException(status_code=400, detail="The code is wrong or has expired. Ask for a new one.")
    old, new = user.email, data["email"]
    taken = session.execute(select(User.id).where(
        User.organization_id == user.organization_id, User.email == new, User.id != user.id)
    ).first()
    if taken:
        raise HTTPException(status_code=409, detail="another account of this organization uses that address")
    user.email = new
    ip, user_agent, correlation_id = _client(request)
    identity.follow_primary(session, user, {
        "actor_id": None, "actor_label": old, "correlation_id": correlation_id,
        "ip_address": ip, "user_agent": user_agent})
    audit.record(session, action="user.email_changed", object_type="user", object_id=user.id,
                 object_label=new, organization_id=user.organization_id, actor_id=user.id,
                 actor_label=old, correlation_id=correlation_id, ip_address=ip,
                 user_agent=user_agent, changes={"email": {"from": old, "to": new}})
    session.commit()
    try:  # the old mailbox is told, so a hijacked session cannot move the account quietly
        mfa_delivery.send_email(old, "VEYRS: your sign-in e-mail address was changed",
                                f"The e-mail address of your VEYRS account was changed to {mfa_delivery.mask_email(new)}.\n"
                                "If you did not do this, contact your VEYRS administrator now.\n")
    except Exception:  # noqa: BLE001 - the change is done; a notice that cannot go is not fatal
        log.warning("e-mail change notice to the old address failed (user %s)", user.id, exc_info=True)
    return {"email": new}


# ---------------------------------------------------------------------------
# MFA enrolment lifecycle.
#
# Three steps on purpose. `enroll` picks a method and proves nothing yet: the
# account stays on password-only. `activate` is the proof that the second
# factor actually reaches the person -- the authenticator app produces a code,
# or the e-mail / Telegram message arrived. Enabling in one step is how
# administrators lock themselves out of the console they administer.
#
# Methods: `totp` (authenticator app, security/mfa.py), `email` and `telegram`
# (a code sent to the person, security/mfa_delivery.py). Activation hands out
# ten single-use recovery codes, once.
# ---------------------------------------------------------------------------
def _audit_mfa(session: Session, request: Request, user: User, action: str,
               changes: dict | None = None) -> None:
    ip, user_agent, correlation_id = _client(request)
    audit.record(session, action=action, object_type="user", object_id=user.id,
                 object_label=user.email, organization_id=user.organization_id,
                 actor_id=user.id, actor_label=user.email, correlation_id=correlation_id,
                 ip_address=ip, user_agent=user_agent, changes=changes)


def _refuse_if_waiting(session: Session, user: User, request: Request, purpose: str) -> None:
    ip, user_agent, correlation_id = _client(request)
    wait = lockout.retry_after(user, ip)
    if wait:
        audit.record_auth(session, event=purpose, success=False, user_id=user.id,
                          organization_id=user.organization_id, email_attempted=user.email,
                          reason=lockout.why_refused(user, ip), ip_address=ip,
                          user_agent=user_agent, correlation_id=correlation_id)
        session.commit()
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            detail={"error": "too_many_attempts", "retry_after": wait},
                            headers={"Retry-After": str(wait)})


def _charge(session: Session, user: User, request: Request, purpose: str, reason: str) -> None:
    """A wrong password or code on an authenticated route: same budget as sign-in."""
    ip, user_agent, correlation_id = _client(request)
    lockout.charge(session, user, ip)
    audit.record_auth(session, event=purpose, success=False, user_id=user.id,
                      organization_id=user.organization_id, email_attempted=user.email,
                      reason=reason, ip_address=ip, user_agent=user_agent,
                      correlation_id=correlation_id)
    session.commit()


def _verify_password_or_charge(session: Session, user: User, request: Request,
                               password: str, purpose: str) -> None:
    """The current password, checked under the sign-in lockout budget (R-24).

    A stolen access token must not become an unthrottled password oracle: a
    wrong answer here costs the same as a wrong answer at the login form, and
    leaves the same `auth_events` row.
    """
    _refuse_if_waiting(session, user, request, purpose)
    if not verify_password(password, user.password_hash):
        _charge(session, user, request, purpose, "bad_password")
        raise GENERIC_401


def _second_factor_ok(user: User, code: str | None, *, method: str | None = None) -> str | None:
    """How the code proved the second factor ("totp"/"email"/"telegram"/"recovery"), or None.

    `method` defaults to the account's active method. A recovery code is
    accepted for any method once MFA is enabled; it is consumed here, so the
    caller must commit.
    """
    method = method or user.mfa_method or "totp"
    if user.mfa_enabled and mfa_delivery.looks_like_recovery(code):
        return "recovery" if mfa_delivery.use_recovery_code(user, code) else None
    if method == "totp":
        try:
            secret = mfa.unseal(user.mfa_secret)
        except mfa.MfaError:
            return None
        step = mfa.verify(secret, code, last_step=user.mfa_last_step)
        if step is None:
            return None
        user.mfa_last_step = step
        return "totp"
    try:
        return method if mfa_delivery.check(user, code, method) else None
    except Exception:  # noqa: BLE001 - Redis down: fail CLOSED, never password-only
        return None


def _send_or_explain(user: User, method: str, purpose: str) -> dict:
    """Send a code; turn throttling and transport errors into one HTTP answer."""
    try:
        sent_to = mfa_delivery.issue(user, method, purpose=purpose)
        return {"method": method, "sent_to": sent_to, "expires_in": settings.mfa_code_ttl}
    except mfa_delivery.Throttled as exc:
        # The previous code is still valid: say so rather than failing.
        return {"method": method, "sent_to": mfa_delivery.masked(user, method),
                "throttled": True, "retry_after": exc.retry_after, "detail": str(exc)}
    except mfa_delivery.DeliveryError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                            detail={"error": "mfa_delivery_failed", "method": method,
                                    "message": str(exc)}) from None
    except Exception as exc:  # noqa: BLE001 - Redis or similar: nothing was stored
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                            detail={"error": "mfa_delivery_failed", "method": method,
                                    "message": f"the code store is unavailable ({type(exc).__name__})"}) from None


def _enroll_needs_password(principal, user: User) -> bool:
    """A local account proves its password again to set a factor up: a stolen
    access token must not lock its owner out. Forced enrolment proved it a
    moment ago; a directory or SSO account has none kept here."""
    return principal.restriction != SCOPE_MFA_ENROLL and _local_account(user) and not user.mfa_enabled


@router.get("/mfa", summary="My two-factor status and the methods this installation offers")
def mfa_status(principal: CurrentPrincipal, session: DbSession) -> dict:
    user = _me(principal, session)
    linked = user.primary_user_id is not None
    if linked:
        user = identity.primary_of(session, user) or user
    method = user.mfa_method or ("totp" if user.mfa_enabled or user.mfa_secret else None)
    return {
        "enabled": bool(user.mfa_enabled),
        "method": method if user.mfa_enabled else None,
        "pending_method": None if user.mfa_enabled else method,
        "destination": mfa_delivery.masked(user, method) if method in mfa_delivery.DELIVERED else None,
        "recovery_codes_left": len(user.mfa_recovery_codes or []) if user.mfa_enabled else 0,
        # What THIS person may set up: the installation can deliver it and the
        # organization allows it (0.52.0, mfa_policy.offered).
        "available": mfa_policy.offered(session.get(Organization, user.organization_id)),
        "installed": mfa_delivery.available(),
        "telegram_bot": settings.telegram_bot_username or None,
        "local_password": bool(user.password_hash),
        # Setting a factor up asks for the current password (`current_password`).
        "password_required": not linked and _enroll_needs_password(principal, user),
        # True: this is the person's main account's factor, managed there.
        "linked": linked,
    }


@router.post("/mfa/enroll", summary="Begin MFA enrolment with a method (totp, email or telegram)")
def mfa_enroll(principal: CurrentPrincipal, session: DbSession, request: Request,
               payload: MfaEnrollRequest | None = None) -> dict:
    user = _own_credential(_me(principal, session))
    if user.mfa_enabled:
        # Re-enrolling would silently invalidate the working second factor.
        raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                            detail={"error": "mfa_already_enabled"})
    method = (payload.method if payload else None) or "totp"
    if not mfa_delivery.available().get(method):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                            detail={"error": "mfa_method_unavailable", "method": method,
                                    "message": f"this installation has no {method} delivery configured"})
    if method not in mfa_policy.allowed_methods(session.get(Organization, user.organization_id)):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                            detail={"error": "mfa_method_disabled", "method": method,
                                    "message": f"your organization does not allow {method} as a second factor"})
    if _enroll_needs_password(principal, user):
        if not (payload and payload.current_password):
            raise HTTPException(status_code=422, detail={
                "error": "password_required",
                "message": "give your current password to set up two-factor sign-in"})
        _verify_password_or_charge(session, user, request, payload.current_password, "mfa.enroll")
    if method == "totp":
        secret = mfa.generate_secret()
        user.mfa_secret = mfa.seal(secret)
        user.mfa_last_step = None
        user.mfa_method = "totp"
        _audit_mfa(session, request, user, "mfa.enroll", {"method": "totp"})
        session.commit()
        uri = mfa.provisioning_uri(secret, account=user.email, issuer=settings.app_name)
        return {
            "method": "totp",
            **MfaEnrollResponse(secret=secret, provisioning_uri=uri,
                                digits=mfa.DIGITS, period=mfa.PERIOD).model_dump(),
            "qr_svg": mfa.qr_svg(uri),
        }
    if method == "telegram":
        chat_id = (payload.telegram_chat_id or "").strip() if payload else ""
        if not mfa_delivery.valid_chat_id(chat_id):
            raise HTTPException(status_code=422, detail={"error": "invalid_chat_id",
                                "message": "a Telegram chat id is a number, e.g. 123456789"})
        user.mfa_telegram_chat_id = chat_id
    user.mfa_method = method
    user.mfa_secret = None
    user.mfa_last_step = None
    _audit_mfa(session, request, user, "mfa.enroll", {"method": method})
    session.commit()
    # Proof of delivery is the point of the next step: send the first code now.
    return _send_or_explain(user, method, "enroll")


@router.post("/mfa/send-code", summary="Send a code by my e-mail / Telegram method")
def mfa_send_code(principal: CurrentPrincipal, session: DbSession) -> dict:
    user = _own_credential(_me(principal, session))
    method = user.mfa_method or "totp"
    if method not in mfa_delivery.DELIVERED:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                            detail={"error": "mfa_method_not_delivered",
                                    "message": "an authenticator app makes its own codes"})
    return _send_or_explain(user, method, "verify" if user.mfa_enabled else "enroll")


@router.post("/mfa/activate", summary="Confirm enrolment, require MFA at login, get recovery codes")
def mfa_activate(payload: MfaActivate, principal: CurrentPrincipal, session: DbSession,
                 request: Request) -> dict:
    user = _own_credential(_me(principal, session))
    if user.mfa_enabled:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                            detail={"error": "mfa_already_enabled"})
    method = user.mfa_method or ("totp" if user.mfa_secret else None)
    if method is None or (method == "totp" and not user.mfa_secret):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                            detail={"error": "mfa_not_enrolled"})
    if method == "totp":
        try:
            mfa.unseal(user.mfa_secret)
        except mfa.MfaError:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                                detail={"error": "mfa_not_enrolled"})
    if _second_factor_ok(user, payload.code, method=method) is None:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                            detail={"error": "invalid_code"})
    shown, stored = mfa_delivery.new_recovery_codes()
    user.mfa_enabled = True
    user.mfa_method = method
    user.mfa_recovery_codes = stored
    _audit_mfa(session, request, user, "mfa.activate", {"method": method})
    out = {"enabled": True, "method": method, "recovery_codes": shown,
           "detail": "Store the recovery codes now: they are shown once and each works once."}
    if principal.restriction == SCOPE_MFA_ENROLL:
        # Enrolment forced by the organization's policy: the factor was just
        # proved, so this is now a full sign-in -- no second password prompt.
        out["tokens"] = _issue(session, user, request, auth_method="mfa").model_dump(mode="json")
    session.commit()
    return out


@router.post("/mfa/recovery-codes", summary="Replace my recovery codes (password AND a valid code)")
def mfa_recovery_codes(payload: MfaDisable, principal: CurrentPrincipal, session: DbSession,
                       request: Request) -> dict:
    user = _own_credential(_me(principal, session))
    if not user.mfa_enabled:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                            detail={"error": "mfa_not_enabled"})
    _verify_password_or_charge(session, user, request, payload.password, "mfa.recovery_codes")
    if _second_factor_ok(user, payload.code) is None:
        _charge(session, user, request, "mfa.recovery_codes", "bad_mfa")
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                            detail={"error": "invalid_code"})
    shown, stored = mfa_delivery.new_recovery_codes()
    user.mfa_recovery_codes = stored
    _audit_mfa(session, request, user, "mfa.recovery_codes.replace")
    session.commit()
    return {"recovery_codes": shown}


@router.post("/mfa/disable", status_code=status.HTTP_204_NO_CONTENT, response_model=None,
             response_class=Response, summary="Turn MFA off (password AND a valid code)")
def mfa_disable(payload: MfaDisable, principal: CurrentPrincipal, session: DbSession,
                request: Request) -> None:
    user = _own_credential(_me(principal, session))
    if not user.mfa_enabled:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                            detail={"error": "mfa_not_enabled"})
    # Both factors. A stolen access token alone must not be able to strip the
    # second factor off the account it was stolen from.
    _verify_password_or_charge(session, user, request, payload.password, "mfa.disable")
    method = user.mfa_method or "totp"
    unusable = False
    if method == "totp":
        try:
            mfa.unseal(user.mfa_secret)
        except mfa.MfaError:
            # Unusable secret: the password alone is enough to clear the dead
            # state, otherwise a key rotation would brick the account for good.
            unusable = True
    if not unusable and _second_factor_ok(user, payload.code) is None:
        _charge(session, user, request, "mfa.disable", "bad_mfa")
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                            detail={"error": "invalid_code"})

    previous = method
    user.mfa_enabled = False
    user.mfa_secret = None
    user.mfa_last_step = None
    user.mfa_method = None
    user.mfa_telegram_chat_id = None
    user.mfa_recovery_codes = None
    _audit_mfa(session, request, user, "mfa.disable", {"method": previous})
    session.commit()


# ---------------------------------------------------------------------------
# Single sign-on (OpenID Connect) -- services/oidc_auth.py. Off until an
# administrator configures it under Administration -> Single sign-on.
# ---------------------------------------------------------------------------
@router.get("/sso", summary="Is single sign-on offered on this installation?")
def sso_available(session: DbSession) -> dict:
    """A boolean only: listing WHICH organizations use SSO would enumerate tenants."""
    for org in session.execute(select(Organization).where(Organization.is_active.is_(True))).scalars():
        if oidc_auth.is_enabled_cfg(oidc_auth.config(session, org.id)):
            return {"available": True}
    return {"available": False}


def _bind_cookie_secure(request: Request) -> bool:
    # Behind the TLS-terminating proxy the API sees plain http; production is
    # https by rule (`assert_production_safe`), so it is always Secure there.
    return settings.is_production or request.url.scheme == "https"


def _set_bind_cookie(response: Response, request: Request, value: str) -> None:
    response.set_cookie(oidc_auth.BIND_COOKIE, value, max_age=oidc_auth.FLOW_TTL,
                        path=settings.api_prefix + "/auth/oidc", httponly=True,
                        secure=_bind_cookie_secure(request), samesite="lax")


@router.get("/oidc/{org_slug}/start", summary="Where to send the browser to sign in with SSO")
def oidc_start(org_slug: str, session: DbSession, request: Request, response: Response) -> dict:
    """The authorization URL, plus a cookie that ties the flow to THIS browser.

    The cookie (HttpOnly, SameSite=Lax, scoped to `/auth/oidc`) carries a
    random binder whose hash is stored with the flow; the callback and the
    hand-off exchange accept the flow only from the browser that holds it.
    Without it, an attacker could start a flow, sign in at the provider as
    themselves, and get a victim's browser to complete it (login CSRF).
    """
    org = org_slug_service.find(session, org_slug)
    if org is not None and not org.is_active:
        org = None
    try:
        if org is None:
            raise oidc_auth.OidcError("single sign-on is not configured for this organization")
        binder = _rand.token_urlsafe(32)
        url = oidc_auth.start(session, org, binding=oidc_auth.binding_digest(binder))
    except oidc_auth.OidcError as exc:
        # Same answer for "no such organization" and "not configured": no enumeration.
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from None
    _set_bind_cookie(response, request, binder)
    return {"authorization_url": url}


def _sso_back(origin: str, **params: str):
    from urllib.parse import urlencode

    if not origin:
        return HTMLResponse("<p>Single sign-on failed: " + (params.get("error") or "unknown").replace("<", "&lt;")
                            + "</p>", status_code=400)
    return RedirectResponse(origin + "/#/sso?" + urlencode(params), status_code=status.HTTP_303_SEE_OTHER)


@router.get("/oidc/callback", summary="The identity provider sends the browser back here",
            include_in_schema=False)
def oidc_callback(request: Request, session: DbSession, code: str = "", state: str = "",
                  error: str = "") -> Response:
    ip, user_agent, correlation_id = _client(request)
    flow = oidc_auth.take_flow(state)
    if flow is None:
        return _sso_back("", error="this sign-in link expired or was already used; start again")
    org_id = uuid.UUID(flow["org"])
    cfg = oidc_auth.config(session, org_id)
    origin = oidc_auth.console_origin(cfg)
    binder = request.cookies.get(oidc_auth.BIND_COOKIE)

    def refuse(reason: str, message: str, user: User | None = None):
        audit.record_auth(session, event="login", success=False, user_id=user.id if user else None,
                          organization_id=org_id, email_attempted=None, reason=f"sso:{reason}",
                          ip_address=ip, user_agent=user_agent, correlation_id=correlation_id)
        session.commit()
        return _sso_back(origin, error=message)

    if not oidc_auth.binding_ok(flow, binder):
        # Not the browser that started this sign-in (or a flow from before
        # 0.41.0, which carries no binding): refuse before touching the code.
        return refuse("unbound_state", "this sign-in was started in another browser; start again")
    if error or not code:
        return refuse("provider_error", f"the identity provider answered: {error[:80] or 'no code'}")
    try:
        claims = oidc_auth.finish(session, flow, code)
    except oidc_auth.OidcError as exc:
        return refuse("bad_token", str(exc))
    email = str(claims.get(cfg.get("email_claim") or "email") or "").strip().lower()
    if not email:
        return refuse("no_email", "the identity provider sent no e-mail address")
    if not oidc_auth.email_verified(claims):
        # Present AND true. A provider that omits the claim has not said the
        # address is the person's, and the account is matched by address.
        return refuse("unverified_email",
                      "the identity provider did not confirm the e-mail address (email_verified)")
    organization = session.get(Organization, org_id)
    if organization is None or not organization.is_active or organization.is_deleted:
        return refuse("organization_inactive", "this organization is disabled")
    set_tenant(session, org_id)
    user = session.execute(select(User).where(User.organization_id == org_id, User.email == email,
                                              User.deleted_at.is_(None))).scalar_one_or_none()
    if user is None and cfg.get("jit_provisioning"):
        user = User(organization_id=org_id, email=email, password_hash=None,
                    full_name=str(claims.get("name") or email.split("@")[0])[:200])
        session.add(user)
        session.flush()
        audit.record(session, action="user.sso_provisioned", object_type="user",
                     object_id=user.id, object_label=user.email, organization_id=org_id,
                     actor_id=None, actor_label=f"sso:{email}", correlation_id=correlation_id,
                     ip_address=ip, user_agent=user_agent)
    if user is None:
        return refuse("unknown_user", f"{email} has no VEYRS account in this organization")
    if user.primary_user_id is not None:
        # The provider of ONE organization must not open the person's others.
        return refuse("linked", "this account signs in through its main organization", user)
    if user.is_superuser:
        return refuse("superuser", "platform administrators sign in with their local password, never SSO", user)
    if not user.is_active:
        return refuse("inactive", "this account is disabled", user)
    if user.is_locked:
        # An administrator's or the lockout's decision; SSO does not override
        # it, and does not clear it either.
        return refuse("locked", "this account is locked", user)
    roles = oidc_auth.roles_for(cfg, claims)
    if roles is not None:
        _sync_directory_roles(session, user, roles)
    handoff = oidc_auth.save_handoff(user.id, binding=flow.get("bind"),
                                     mfa=oidc_auth.mfa_asserted(claims))
    session.commit()
    return _sso_back(origin, h=handoff)


@router.post("/oidc/exchange", response_model=TokenPair, summary="Swap the one-time SSO handoff for tokens")
def oidc_exchange(payload: OidcExchange, request: Request, response: Response,
                  session: DbSession) -> TokenPair:
    ip, user_agent, correlation_id = _client(request)
    handoff = oidc_auth.take_handoff(payload.handoff)
    # The hand-off is bound to the browser that started the flow, like the
    # callback: a hand-off code read off somebody else's screen is useless.
    if handoff is None or not oidc_auth.binding_ok(handoff, request.cookies.get(oidc_auth.BIND_COOKIE)):
        raise GENERIC_401
    user = session.get(User, uuid.UUID(handoff["user"]))
    if user is None or not user.is_active or user.is_deleted or user.is_superuser \
            or user.primary_user_id is not None:
        raise GENERIC_401
    set_tenant(session, user.organization_id)
    user = session.get(User, user.id)
    organization = session.get(Organization, user.organization_id)
    if (user.is_locked or organization is None or not organization.is_active
            or organization.is_deleted):
        audit.record_auth(session, event="login", success=False, user_id=user.id,
                          organization_id=user.organization_id, email_attempted=user.email,
                          reason="sso:locked" if user.is_locked else "sso:organization_inactive",
                          ip_address=ip, user_agent=user_agent, correlation_id=correlation_id)
        session.commit()
        raise GENERIC_401
    local_factor = False
    if not handoff.get("mfa") and mfa_policy.required_for(organization, user):
        # SEC-04: the organization requires a second factor and the provider
        # reported none (`amr`). Same rule as a password sign-in: no factor yet
        # opens enrolment only; an enrolled factor must be presented.
        def _event(success: bool, reason: str) -> None:
            audit.record_auth(session, event="login", success=success, user_id=user.id,
                              organization_id=user.organization_id, email_attempted=user.email,
                              reason=reason, ip_address=ip, user_agent=user_agent,
                              correlation_id=correlation_id)
        if not user.mfa_enabled:
            user.last_login_at = dt.datetime.now(dt.timezone.utc)
            _event(True, "auth:sso+mfa_enrollment")
            session.commit()
            return _issue_enrollment(user)
        method = user.mfa_method or "totp"
        if not payload.mfa_code:
            oidc_auth.restore_handoff(payload.handoff, handoff)
            challenge = {"error": "mfa_required", "method": method}
            if method in mfa_delivery.DELIVERED:
                challenge.update(_send_or_explain(user, method, "login"))
                challenge["error"] = "mfa_required"
            session.commit()
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=challenge)
        if _second_factor_ok(user, payload.mfa_code) is None:
            _spend_attempt(session, user, request)     # the hand-off is spent too: start again
            _event(False, "sso:bad_mfa")
            session.commit()
            raise GENERIC_401
        local_factor = True
    # The lock counters are NOT reset here: a lock is not lifted by signing in
    # another way, and the failures that led toward it still count.
    user.last_login_at = dt.datetime.now(dt.timezone.utc)
    response.delete_cookie(oidc_auth.BIND_COOKIE, path=settings.api_prefix + "/auth/oidc",
                           httponly=True, secure=_bind_cookie_secure(request), samesite="lax")
    # "sso_mfa": the provider reported a second factor or the local one was given.
    tokens = _issue(session, user, request,
                    auth_method="sso_mfa" if handoff.get("mfa") or local_factor else "sso")
    audit.record_auth(session, event="login", success=True, user_id=user.id,
                      organization_id=user.organization_id, email_attempted=user.email,
                      reason="auth:sso", ip_address=ip, user_agent=user_agent,
                      correlation_id=correlation_id)
    session.commit()
    return tokens
