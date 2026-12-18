"""Organization policy: a second factor is required to use VEYRS (R-07).

Off by default. When an administrator turns it on (`PUT /api/v1/mfa-policy`,
`settings:admin`), it applies to every account of the organization signing in
with a password -- local, directory or RADIUS -- platform administrators
included:

* An account WITH a second factor signs in exactly as before.
* An account WITHOUT one still gets in with its password, but only into
  enrolment: the login answers with an access token whose scope is
  `mfa_enroll` (`security.auth.SCOPE_MFA_ENROLL`), no refresh token and no
  permission. That token reaches only the MFA set-up routes, `/auth/me` and
  logout (`security.deps.ENROLLMENT_ROUTES`). Activating a factor returns a
  normal token pair. Nobody is ever locked out of enrolling, because the
  password alone is enough to reach the enrolment screen.
* Sessions that predate the switch stop at their next refresh: a refresh for an
  account without a factor whose session was proved by password alone is
  refused, so the person signs in again and lands in enrolment. Access tokens
  already issued live out their (short) lifetime.
* A RADIUS server that ran its own challenge counts as the second factor, as it
  does for an account that has one.
* Single sign-on is unaffected: the identity provider owns the second factor
  there (`oidc.require_mfa_amr` refuses a provider that does not report one).

Stored as `organizations.settings["mfa_policy"]`.
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models.tenancy import Organization, User, settings_block

SETTINGS_KEY = "mfa_policy"
DEFAULTS: dict[str, Any] = {"require_mfa": False}


def required(organization: Organization | None) -> bool:
    return bool(settings_block(organization, SETTINGS_KEY).get("require_mfa"))


def required_for(organization: Organization | None, user: User) -> bool:
    """Whether this account must have a second factor to use VEYRS.

    The organization policy, or an administrator's requirement on the one
    account (`users.mfa_required`, 0.51.0). Both are enforced the same way:
    no factor yet means the password opens enrolment only.
    """
    return required(organization) or bool(getattr(user, "mfa_required", False))


#: Every second-factor method VEYRS has (security/mfa_delivery.METHODS).
ALL_METHODS = ("totp", "email", "telegram")


class PolicyError(ValueError):
    """The requested methods would leave nobody able to set up a factor."""


def allowed_methods(organization: Organization | None) -> list[str]:
    """The methods this organization lets people SET UP (0.52.0).

    Default: all of them. An account already using a method that is switched
    off keeps signing in with it -- turning a method off must never lock out
    somebody who has it on their phone -- but nobody can choose it anew.
    """
    chosen = settings_block(organization, SETTINGS_KEY).get("methods")
    if not chosen:
        return list(ALL_METHODS)
    return [m for m in ALL_METHODS if m in chosen]


def offered(organization: Organization | None) -> dict[str, bool]:
    """Per method: may be set up here now (installation can deliver it AND
    the organization allows it)."""
    from ..security import mfa_delivery

    installed = mfa_delivery.available()
    allowed = set(allowed_methods(organization))
    return {m: bool(installed.get(m)) and m in allowed for m in ALL_METHODS}


def state(session: Session, organization_id: uuid.UUID) -> dict[str, Any]:
    """The policy plus how many active accounts would be sent to enrolment."""
    from ..security import mfa_delivery

    organization = session.get(Organization, organization_id)
    out = dict(DEFAULTS)
    out.update(settings_block(organization, SETTINGS_KEY))
    out["require_mfa"] = bool(out.get("require_mfa"))
    active = (User.organization_id == organization_id, User.deleted_at.is_(None),
              User.is_active.is_(True))
    out["users_without_mfa"] = session.execute(
        select(func.count()).select_from(User).where(*active, User.mfa_enabled.is_(False))
    ).scalar_one()
    out["methods"] = allowed_methods(organization)
    out["installed"] = mfa_delivery.available()
    out["offered"] = offered(organization)
    # Who uses what: a NULL method with MFA on is an app (every account enabled
    # before 0.34.0 used one).
    method = func.coalesce(User.mfa_method, "totp").label("method")
    rows = session.execute(
        # Grouped by the SAME expression object: two coalesce() calls bind two
        # parameters, and Postgres then refuses the GROUP BY.
        select(method, func.count()).where(*active, User.mfa_enabled.is_(True)).group_by(method)
    ).all()
    counts = {m: 0 for m in ALL_METHODS}
    counts.update({str(m): int(n) for m, n in rows if m in counts})
    out["users_by_method"] = counts
    return out


def update(session: Session, organization_id: uuid.UUID, *, require_mfa: bool | None = None,
           methods: list[str] | None = None,
           actor_id: uuid.UUID | None = None) -> dict[str, Any]:
    """Change the requirement and/or the allowed methods (0.52.0).

    At least one allowed method must be one this installation can deliver
    now: otherwise nobody could finish enrolment, and under `require_mfa`
    the password would open a set-up screen with nothing to set up.
    """
    from ..security import mfa_delivery

    organization = session.get(Organization, organization_id)
    if organization is None:
        raise ValueError("organization not found")
    block = settings_block(organization, SETTINGS_KEY)
    if methods is not None:
        chosen = [m for m in ALL_METHODS if m in set(methods)]
        installed = mfa_delivery.available()
        if not any(installed.get(m) for m in chosen):
            raise PolicyError(
                "keep at least one method this installation can deliver "
                "(the authenticator app always works)")
        block["methods"] = chosen
    if require_mfa is not None:
        block["require_mfa"] = bool(require_mfa)
    block.update(changed_at=dt.datetime.now(dt.timezone.utc).isoformat(),
                 changed_by_id=str(actor_id) if actor_id else None)
    stored = dict(organization.settings or {})
    stored[SETTINGS_KEY] = block
    organization.settings = stored          # reassigned: JSONB edits in place are not tracked
    session.flush()
    return state(session, organization_id)


def set_required(session: Session, organization_id: uuid.UUID, value: bool, *,
                 actor_id: uuid.UUID | None = None) -> dict[str, Any]:
    return update(session, organization_id, require_mfa=value, actor_id=actor_id)
