"""Organization password policy (0.44.0, owner request).

What a LOCAL password of this organization must look like, how often it must
change, whether an old one may come back, and whether people may reset a
forgotten one themselves with a code sent to their e-mail address. Directory,
RADIUS and single-sign-on accounts have no local password: their own system
owns these rules.

Stored as `organizations.settings["password_policy"]`; unset keys take
DEFAULTS. The installation floor `VEYRS_PASSWORD_MIN_LENGTH` (default 12)
always wins: an organization can ask for MORE, never for less.

Enforced where a password is SET -- own change, reset by code, an
administrator creating an account -- and, for `max_age_days`, at sign-in: an
expired password opens only the change-password screen (an access token with
scope `password_change`, `security.deps.PASSWORD_CHANGE_ROUTES`).

Rotation (0.45.0, owner request: local accounts must change their password
every so often). Three things the 0.44.0 expiry lacked, without which a
maximum age is only a number on a page:

* A session does not outlive the password. `/auth/refresh` refuses to renew
  the session of an account that must change its password: every refresh used
  to grant 14 more days, so a console left open never met the sign-in check.
* Every clock starts when the age is switched on. Accounts that predate the
  column had no `password_changed_at`, and their clock waited for a sign-in a
  long-lived session never makes. `update()` stamps them (`start_clocks`), so
  the first expiry lands `max_age_days` after the policy is saved, not before.
* People are told before the deadline (`warn_days`: console notice, My
  account), and an administrator can require a change at the next sign-in
  (`users.password_must_change`) -- which a password somebody else chose
  should be.

Two deliberate defaults, following NIST SP 800-63B: no periodic expiry
(`max_age_days` 0) and no composition rules beyond length. Both are offered
because auditors ask for them, not because they make passwords stronger.
"""
from __future__ import annotations

import datetime as dt
import re
import uuid
from typing import Any

from sqlalchemy.orm import Session

from ..config import settings
from ..models.tenancy import Organization, User, settings_block

SETTINGS_KEY = "password_policy"
MAX_LENGTH = 128
HISTORY_MAX = 24
DEFAULTS: dict[str, Any] = {
    "min_length": 12,
    "require_uppercase": False,
    "require_lowercase": False,
    "require_digit": False,
    "require_symbol": False,
    "forbid_personal": True,
    "history": 0,
    "max_age_days": 0,
    "warn_days": 14,
    "self_service_reset": True,
}
WARN_MAX = 90
BOOLS = ("require_uppercase", "require_lowercase", "require_digit", "require_symbol",
         "forbid_personal", "self_service_reset")


class PolicyViolation(ValueError):
    """The password breaks the policy; `problems` lists every rule it breaks."""

    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = problems


def floor() -> int:
    return max(8, int(settings.password_min_length or 12))


def get(organization: Organization | None) -> dict[str, Any]:
    out = dict(DEFAULTS)
    out.update({k: v for k, v in settings_block(organization, SETTINGS_KEY).items() if k in DEFAULTS})
    out["min_length"] = max(floor(), min(MAX_LENGTH, int(out.get("min_length") or 0)))
    for k in BOOLS:
        out[k] = bool(out.get(k))
    out["history"] = max(0, min(HISTORY_MAX, int(out.get("history") or 0)))
    out["max_age_days"] = max(0, min(3650, int(out.get("max_age_days") or 0)))
    warn = out.get("warn_days")
    out["warn_days"] = max(0, min(WARN_MAX, int(DEFAULTS["warn_days"] if warn is None else warn)))
    return out


def for_org(session: Session, organization_id: uuid.UUID) -> dict[str, Any]:
    return get(session.get(Organization, organization_id))


def describe(policy: dict[str, Any]) -> list[str]:
    """The rules in words, for the people who must follow them."""
    rules = [f"at least {policy['min_length']} characters"]
    kinds = [w for k, w in (("require_uppercase", "an upper-case letter"),
                            ("require_lowercase", "a lower-case letter"),
                            ("require_digit", "a digit"), ("require_symbol", "a symbol"))
             if policy.get(k)]
    if kinds:
        rules.append("at least " + ", ".join(kinds))
    if policy.get("forbid_personal"):
        rules.append("not your name, user name or e-mail address")
    if policy.get("history"):
        rules.append(f"not one of your last {policy['history']} passwords")
    if policy.get("max_age_days"):
        rules.append(f"changed every {policy['max_age_days']} days")
    return rules


def update(session: Session, organization_id: uuid.UUID, values: dict[str, Any]) -> dict[str, Any]:
    organization = session.get(Organization, organization_id)
    current = get(organization)
    for key, value in values.items():
        if key not in DEFAULTS or value is None:
            continue
        current[key] = value
    if int(current["min_length"]) < floor():
        raise ValueError(f"the minimum length cannot be below this installation's floor of {floor()} "
                         "(VEYRS_PASSWORD_MIN_LENGTH)")
    if int(current["min_length"]) > MAX_LENGTH:
        raise ValueError(f"the minimum length cannot exceed {MAX_LENGTH}")
    if int(current.get("max_age_days") or 0) and \
            int(current.get("warn_days") or 0) >= int(current["max_age_days"]):
        raise ValueError("the warning must start fewer days ahead than the maximum age, "
                         "or people are warned for the whole life of a password")
    stored = dict(organization.settings or {})
    stored[SETTINGS_KEY] = {k: current[k] for k in DEFAULTS}
    organization.settings = stored
    session.flush()
    after = get(organization)
    if after["max_age_days"]:
        start_clocks(session, organization_id)
    return after


def start_clocks(session: Session, organization_id: uuid.UUID,
                 *, now: dt.datetime | None = None) -> int:
    """Stamp `password_changed_at` on the local accounts that have none yet.

    Returns how many were stamped. Their age starts now: switching expiry on
    never expires anybody on the spot.
    """
    now = now or dt.datetime.now(dt.timezone.utc)
    users = session.query(User).filter(
        User.organization_id == organization_id, User.password_hash.isnot(None),
        User.ldap_dn.is_(None), User.password_changed_at.is_(None)).all()
    for user in users:
        user.password_changed_at = now
    session.flush()
    return len(users)


def _personal_tokens(user: User | None, extra: tuple[str, ...] = ()) -> set[str]:
    words: set[str] = set()
    sources = list(extra)
    if user is not None:
        sources += [user.email or "", user.username or "", user.full_name or ""]
    for text in sources:
        local = text.split("@", 1)[0]
        for part in re.split(r"[\s._+\-@]+", local.lower()):
            if len(part) >= 4:
                words.add(part)
    return words


def check(policy: dict[str, Any], password: str, *, user: User | None = None,
          personal: tuple[str, ...] = ()) -> None:
    """Raise PolicyViolation listing every broken rule (not only the first)."""
    from ..security.auth import verify_password

    problems: list[str] = []
    if len(password) < policy["min_length"]:
        problems.append(f"it must be at least {policy['min_length']} characters long")
    if len(password) > MAX_LENGTH:
        problems.append(f"it must be at most {MAX_LENGTH} characters long")
    if policy.get("require_uppercase") and not re.search(r"[A-Z]", password):
        problems.append("it must contain an upper-case letter")
    if policy.get("require_lowercase") and not re.search(r"[a-z]", password):
        problems.append("it must contain a lower-case letter")
    if policy.get("require_digit") and not re.search(r"\d", password):
        problems.append("it must contain a digit")
    if policy.get("require_symbol") and not re.search(r"[^A-Za-z0-9]", password):
        problems.append("it must contain a symbol")
    if policy.get("forbid_personal"):
        low = password.lower()
        if any(tok in low for tok in _personal_tokens(user, personal)):
            problems.append("it must not contain your name, user name or e-mail address")
    if user is not None and policy.get("history"):
        previous = [user.password_hash] if user.password_hash else []
        previous += list(user.password_history or [])
        if any(verify_password(password, h) for h in previous[: policy["history"]]):
            problems.append(f"it must not be one of your last {policy['history']} passwords")
    if problems:
        raise PolicyViolation(problems)


def apply(user: User, new_hash: str, policy: dict[str, Any]) -> None:
    """Set a new hash; keep the old one in the history the policy asks for."""
    keep = int(policy.get("history") or 0)
    history = list(user.password_history or [])
    if keep and user.password_hash:
        history = [user.password_hash] + history
    user.password_history = history[:keep] if keep else None
    user.password_hash = new_hash
    user.password_changed_at = dt.datetime.now(dt.timezone.utc)
    user.password_must_change = False


def local(user: User) -> bool:
    """A password VEYRS keeps: not a directory, RADIUS-only or SSO account."""
    return bool(user.password_hash) and not user.ldap_dn


def expires_at(user: User, policy: dict[str, Any]) -> dt.datetime | None:
    days = int(policy.get("max_age_days") or 0)
    if not days or not local(user) or user.password_changed_at is None:
        return None
    return user.password_changed_at + dt.timedelta(days=days)


def change_reason(user: User, policy: dict[str, Any], *,
                  now: dt.datetime | None = None) -> str | None:
    """Why this account must choose a new password before anything else.

    "administrator" (an administrator set it or asked for a new one) or
    "expired" (older than `max_age_days`); None when it may carry on.
    """
    if not local(user):
        return None
    if user.password_must_change:
        return "administrator"
    return "expired" if expired(user, policy, now=now) else None


def state(user: User, policy: dict[str, Any], *, now: dt.datetime | None = None) -> dict[str, Any]:
    """What My account, the Users list and the console notice show."""
    now = now or dt.datetime.now(dt.timezone.utc)
    when = expires_at(user, policy)
    days_left = None if when is None else max(0, (when - now).days)
    reason = change_reason(user, policy, now=now)
    return {
        "local": local(user),
        "changed_at": user.password_changed_at,
        "expires_at": when,
        "days_left": days_left,
        "must_change": bool(user.password_must_change),
        "change_required": reason,
        "warn": bool(when is not None and reason is None
                     and days_left is not None and days_left < int(policy.get("warn_days") or 0)),
    }


def summary(session: Session, organization_id: uuid.UUID, policy: dict[str, Any]) -> dict[str, int]:
    """Counts for the policy page: who the rules reach, who is about to be asked."""
    now = dt.datetime.now(dt.timezone.utc)
    users = session.query(User).filter(
        User.organization_id == organization_id, User.deleted_at.is_(None),
        User.is_active.is_(True)).all()
    out = {"local": 0, "other": 0, "expiring": 0, "expired": 0, "must_change": 0}
    for user in users:
        if not local(user):
            out["other"] += 1
            continue
        out["local"] += 1
        st = state(user, policy, now=now)
        if st["change_required"] == "administrator":
            out["must_change"] += 1
        elif st["change_required"] == "expired":
            out["expired"] += 1
        elif st["warn"]:
            out["expiring"] += 1
    return out


def expired(user: User, policy: dict[str, Any], *, now: dt.datetime | None = None) -> bool:
    """True when a local password is older than `max_age_days`.

    An account that predates the column has no `password_changed_at`: its
    clock starts at the first sign-in under the policy (the caller stamps it),
    never at the epoch -- that would expire every existing password at once.
    """
    days = int(policy.get("max_age_days") or 0)
    if not days or not user.password_hash or user.password_changed_at is None:
        return False
    now = now or dt.datetime.now(dt.timezone.utc)
    return now - user.password_changed_at > dt.timedelta(days=days)
