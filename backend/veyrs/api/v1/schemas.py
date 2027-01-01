"""Request/response models for the v1 API.

Rules applied throughout:
  * Response models never expose password hashes, key hashes or MFA secrets.
  * Every list endpoint returns the same `Page` envelope so the UI has one
    pagination implementation.
  * IDs are UUIDs as strings; the client never needs to know the DB dialect.
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Annotated, Any, Generic, Literal, TypeVar

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, computed_field, field_validator, model_validator
from pydantic.functional_validators import AfterValidator

from ...config import settings as _app_settings
from ...security import role_guide

T = TypeVar("T")


def _validate_new_password(value: str | None) -> str | None:
    """Enforce VEYRS_PASSWORD_MIN_LENGTH (not a number frozen into the schema)."""
    if value is not None and len(value) < _app_settings.password_min_length:
        raise ValueError(
            f"password must be at least {_app_settings.password_min_length} characters")
    return value


def _validate_email(value: str) -> str:
    """Syntax-validate an address WITHOUT rejecting internal TLDs.

    pydantic's stock `EmailStr` refuses special-use names (`.test`, `.local`,
    `.internal`, `.corp`). VEYRS is deployed on-premise inside corporate
    networks where `soc@acme.corp` is a perfectly real mailbox, so blocking it
    would be a defect, not a hardening measure. Deliverability is never checked
    (that would mean a DNS lookup on a user-supplied string - an SSRF-adjacent
    primitive we refuse to build).
    """
    from email_validator import EmailNotValidError, validate_email

    try:
        info = validate_email(value, check_deliverability=False, test_environment=True)
    except EmailNotValidError as exc:
        raise ValueError(str(exc)) from exc
    return info.normalized.lower()


EmailStr = Annotated[str, AfterValidator(_validate_email)]


#: What a username may contain. Letters, digits, and the four separators every
#: directory in practice allows in `sAMAccountName` / `uid`.
#:
#: `@` is deliberately absent. The login lookup is `email == x OR username == x`
#: over one tenant, so a username shaped like an address would let its owner sit
#: in front of somebody else's account -- and the collision is unresolvable once
#: both rows exist. Refusing the character is the only place that stays cheap.
#:
#: A bare `.` or `-` is refused as the first character so a username cannot be
#: mistaken for a flag or a relative path when it reaches a shell or an LDAP
#: filter.
USERNAME_RE = r"^[a-zA-Z0-9][a-zA-Z0-9._-]{1,149}$"


def _validate_username(value: str) -> str:
    """Normalise to lowercase and refuse anything the regex does not allow.

    Lowercase because directories are case-insensitive about account names and
    VEYRS is not: without folding, `JSmith` and `jsmith` are two rows that the
    unique constraint is perfectly happy to hold at once, and which of them a
    login lands on is a coin flip.
    """
    import re

    candidate = (value or "").strip().lower()
    if not re.match(USERNAME_RE, candidate):
        raise ValueError(
            "a username must be 2-150 characters, start with a letter or digit, "
            "and contain only letters, digits, dot, underscore or hyphen; '@' is "
            "not allowed because it would be ambiguous with an email address"
        )
    return candidate


Username = Annotated[str, AfterValidator(_validate_username)]


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Page(BaseModel, Generic[T]):
    """One page of results.

    `limit`/`offset` are the canonical wire fields; `page`/`size` are derived and
    returned as well, because half the API is paginated with `?page=&size=` and a
    client should not have to convert between the two representations.

    Use `Page.of(...)` rather than the constructor when the route takes
    page/size. Ten list endpoints were building `Page(page=..., size=...)` --
    fields the model does not declare -- so the extras were dropped, `limit` and
    `offset` came out missing, and every one of those endpoints raised a
    ValidationError at response time. `of()` exists so the conversion is written
    once instead of at each call site.
    """

    items: list[T]
    total: int
    limit: int
    offset: int
    page: int = 1
    size: int = 50

    @model_validator(mode="before")
    @classmethod
    def _derive_page_size(cls, data: Any) -> Any:
        # Routes that build Page(limit=, offset=) directly used to report
        # page=1,size=50 whatever the request said. Derive both from the
        # canonical fields unless the caller supplied them (Page.of does).
        if isinstance(data, dict) and "page" not in data and "size" not in data:
            limit = data.get("limit")
            offset = data.get("offset") or 0
            if isinstance(limit, int) and limit > 0 and isinstance(offset, int):
                data = {**data, "size": limit, "page": offset // limit + 1}
        return data

    @property
    def has_more(self) -> bool:
        return self.offset + len(self.items) < self.total

    @classmethod
    def of(cls, items: list[T], total: int, page: int, size: int) -> "Page[T]":
        return cls(items=items, total=total, limit=size, offset=(page - 1) * size,
                   page=page, size=size)


# --- auth -----------------------------------------------------------------


class LoginRequest(BaseModel):
    """Credentials. The identifier may be a username OR an email address.

    `email` is kept, and kept working, because it is the field every existing
    client sends -- the console before this release, the CLI, the agent
    enrolment helper and roughly a hundred tests. Replacing it outright would
    have been a silent breaking change on the one endpoint whose failure mode
    is "nobody can sign in".
    """

    identifier: str | None = Field(
        default=None,
        min_length=1,
        max_length=320,
        description="Username or email address.",
    )
    # Deliberately NOT `EmailStr` any more. It is now one of two ways to name an
    # account, and an old client that posts `email: "jsmith"` should get the
    # same answer as a new one that posts `identifier: "jsmith"` rather than a
    # 422 about address syntax.
    email: str | None = Field(default=None, max_length=320)
    password: str = Field(min_length=1, max_length=512)
    organization: str | None = Field(
        default=None,
        # The console has always sent `organization_slug` while this field was
        # declared `organization`, so pydantic dropped it and the Organization
        # box on the sign-in page has never done anything. Latent with one
        # tenant; the moment an address exists in two, the backend answers
        # `409 organization_required` and the console cannot satisfy it, ever.
        # Both spellings are accepted rather than picking a winner and breaking
        # whichever clients use the other.
        validation_alias=AliasChoices("organization", "organization_slug"),
        description="Organization slug. Required when the identifier exists in several tenants.",
    )
    # 6 digits, or a recovery code (xxxx-xxxx-xxxx).
    mfa_code: str | None = Field(default=None, max_length=20)
    # The id VEYRS handed out with a RADIUS Access-Challenge (method "radius").
    radius_challenge: str | None = Field(default=None, max_length=64)

    @model_validator(mode="after")
    def _require_an_identifier(self) -> "LoginRequest":
        if not (self.identifier or "").strip() and not (self.email or "").strip():
            raise ValueError("provide `identifier` (a username or an email address)")
        return self

    @property
    def login_identifier(self) -> str:
        """What was typed, folded to lowercase. `identifier` wins over `email`.

        A client that sends both is a client mid-migration; taking the new field
        means the migration finishes the moment it is deployed rather than when
        the old one is finally deleted.
        """
        raw = (self.identifier or "").strip() or (self.email or "").strip()
        return raw.lower()


class TokenPair(BaseModel):
    access_token: str
    # None only together with `mfa_enrollment_required`: an enrolment-only
    # sign-in (services/mfa_policy.py) gets no session to refresh.
    refresh_token: str | None
    token_type: str = "bearer"
    expires_at: dt.datetime
    organization_id: uuid.UUID
    user_id: uuid.UUID
    permissions: list[str]
    # True: the access token can only set up a second factor (/auth/mfa/*),
    # because the organization requires one and this account has none yet.
    mfa_enrollment_required: bool = False
    # True: the access token can only change the password (0.44.0), because
    # the organization's password policy says it is older than max_age_days.
    password_change_required: bool = False
    # Why (0.45.0): "expired", or "administrator" when somebody else set the
    # password or asked for a new one. None outside a change-only token.
    password_change_reason: str | None = None


class MfaPolicyUpdate(BaseModel):
    # Both optional (0.52.0): the console changes one thing at a time.
    require_mfa: bool | None = None
    # Which second-factor methods people of this organization may set up.
    methods: list[Literal["totp", "email", "telegram"]] | None = None


class OrganizationSlugUpdate(BaseModel):
    """The sign-in organization identifier (0.52.0, services/org_slug.py)."""
    slug: str = Field(min_length=2, max_length=80)


class RefreshRequest(BaseModel):
    refresh_token: str = Field(min_length=10, max_length=512)


class PasswordChange(BaseModel):
    current_password: str = Field(min_length=1, max_length=512)
    # Checked against the organization's password policy in the route (which
    # never goes below VEYRS_PASSWORD_MIN_LENGTH), so the answer lists every rule.
    new_password: str = Field(min_length=1, max_length=512)


class MfaEnrollResponse(BaseModel):
    """Returned ONCE, at enrolment. Carries the shared secret in clear.

    `mfa_enabled` stays False until /auth/mfa/activate proves the operator can
    actually generate codes -- enrolling without that proof is how people lock
    themselves out of their own account.
    """
    secret: str
    provisioning_uri: str
    digits: int
    period: int


class MfaEnrollRequest(BaseModel):
    method: Literal["totp", "email", "telegram"] = "totp"
    telegram_chat_id: str | None = Field(default=None, max_length=32)
    #: Required from a local account (`GET /auth/mfa` says so: `password_required`).
    current_password: str | None = Field(default=None, max_length=512)


class MfaActivate(BaseModel):
    code: str = Field(min_length=6, max_length=20)


class MfaDisable(BaseModel):
    password: str = Field(min_length=1, max_length=512)
    # 6 digits, or one recovery code.
    code: str = Field(min_length=6, max_length=20)


class UserScopeUpdate(BaseModel):
    """Rewrite which teams a user's role grants are narrowed to.

    `team_ids: []` restores estate-wide visibility, and that is a privilege
    *grant*, not a relaxation of a setting -- which is why the route needs
    `role:admin` rather than `user:write`.
    """

    team_ids: list[uuid.UUID] = []


class ScanningUpdate(BaseModel):
    """Turn this tenant's active scanning on or off.

    `reason` is not decoration: "who stopped scanning production, and why" is
    the question this switch will be asked six months from now, and the audit
    entry is only as useful as the sentence stored with it.
    """

    active_scanning_enabled: bool
    reason: str | None = None
    #: Cancel jobs already queued. A job that can never be claimed is not
    #: queued, it is stuck -- and a queue depth counting work nobody will run
    #: is a number the dashboard reports wrongly. Ignored when enabling.
    cancel_queued_jobs: bool = True


class RiskRegisterUpdate(BaseModel):
    """Turn this tenant's risk register on or off.

    Nothing is deleted either way. `reason` is not decoration: "who turned
    off the risk register, and why" is a question an auditor asks in exactly
    those words, and the audit entry is only as useful as the sentence
    stored with it.
    """

    risk_register_enabled: bool
    reason: str | None = None


class TicketingUpdate(BaseModel):
    """Choose which system owns remediation work for this tenant.

    `connector_id` is required for `external` and refused for `internal`, and
    the service validates it rather than the schema: "external with no
    connector" is a state in which every creation path refuses, so it has to
    fail with a sentence naming the fix, not with a pydantic field error.

    `reason` is not decoration, for the same reason it is not on the scanning
    switch: "who moved our ticketing into Jira, and why" is the question this
    setting will be asked in the next audit.
    """

    mode: str
    connector_id: uuid.UUID | None = None
    reason: str | None = None


class LdapSettingsUpdate(BaseModel):
    """Directory (LDAP / Active Directory) configuration for this tenant.

    Every field is optional and `exclude_unset` is what the route acts on, so a
    console that predates a field cannot blank it by omission -- the lesson the
    preferences PATCH recorded in v0.24.0, applied to a form with eighteen
    boxes where the same mistake would be far harder to notice.
    """

    enabled: bool | None = None
    host: str | None = Field(default=None, max_length=255)
    port: int | None = Field(default=None, ge=1, le=65535)
    use_ssl: bool | None = None
    start_tls: bool | None = None
    verify_certificate: bool | None = None
    timeout_seconds: int | None = Field(default=None, ge=1, le=60)
    bind_dn: str | None = Field(default=None, max_length=512)
    #: Write-only. Absent leaves the stored one alone; a form that had to
    #: re-send it every time would eventually save the masked placeholder, and
    #: nobody would find out until the next person tried to sign in.
    bind_password: str | None = Field(default=None, max_length=512)
    #: Explicit erase, because `bind_password: null` has to keep meaning
    #: "not mentioned" for the rule above to hold.
    clear_bind_password: bool = False
    base_dn: str | None = Field(default=None, max_length=512)
    user_filter: str | None = Field(default=None, max_length=1024)
    attr_username: str | None = Field(default=None, max_length=64)
    attr_email: str | None = Field(default=None, max_length=64)
    attr_full_name: str | None = Field(default=None, max_length=64)
    attr_member_of: str | None = Field(default=None, max_length=64)
    #: `{directory group: VEYRS role slug}`. The group may be written as a full
    #: DN or as the bare CN -- `ldap_auth._group_keys` accepts both, because an
    #: operator reads the CN off a screen and a mapping that silently matches
    #: nothing presents as "this person logged in with no roles".
    group_role_map: dict[str, str] | None = None
    jit_provisioning: bool | None = None
    default_role_slugs: list[str] | None = None
    sync_roles_on_login: bool | None = None

    @field_validator("group_role_map")
    @classmethod
    def _limit_mapping(cls, value: dict[str, str] | None) -> dict[str, str] | None:
        if value is not None and len(value) > 100:
            raise ValueError("at most 100 group mappings")
        return value


class OidcExchange(BaseModel):
    handoff: str = Field(min_length=20, max_length=100)
    #: The local second factor, when the organization requires MFA and the
    #: provider reported none (SEC-04); asked for with 401 `mfa_required`.
    mfa_code: str | None = Field(default=None, max_length=64)


class OidcSettingsUpdate(BaseModel):
    """Single sign-on for this tenant. Absent keys are left alone."""
    enabled: bool | None = None
    issuer: str | None = Field(default=None, max_length=500)
    client_id: str | None = Field(default=None, max_length=255)
    redirect_uri: str | None = Field(default=None, max_length=500)
    scopes: str | None = Field(default=None, max_length=300)
    email_claim: str | None = Field(default=None, max_length=100)
    groups_claim: str | None = Field(default=None, max_length=100)
    group_role_map: dict[str, str] | None = None
    jit_provisioning: bool | None = None
    require_mfa_amr: bool | None = None
    button_label: str | None = Field(default=None, max_length=60)
    #: Write-only. Absent = keep the stored one.
    client_secret: str | None = Field(default=None, min_length=8, max_length=500)


class RadiusSettingsUpdate(BaseModel):
    """RADIUS for this tenant. Absent keys are left alone (`exclude_unset`)."""
    enabled: bool | None = None
    servers: list[str] | None = Field(default=None, max_length=4)
    timeout_seconds: int | None = Field(default=None, ge=1, le=120)
    retries: int | None = Field(default=None, ge=0, le=3)
    nas_identifier: str | None = Field(default=None, max_length=64)
    role_attribute: str | None = Field(default=None, max_length=20)
    value_role_map: dict[str, str] | None = None
    #: Write-only. Absent = keep the stored one.
    secret: str | None = Field(default=None, min_length=16, max_length=128)


class RadiusTestRequest(BaseModel):
    """A real exchange needs a real account: use a dedicated test account.

    Unlike the directory test there is no way to ask a RADIUS server "would
    this account work?" without its password -- the protocol has no lookup.
    """
    user_name: str = Field(min_length=1, max_length=253)
    password: str = Field(min_length=1, max_length=128)
    code: str | None = Field(default=None, max_length=64)


class LdapTestRequest(BaseModel):
    """Optionally name somebody to look up, to prove the filter finds them.

    No password: the useful check while configuring a directory is "does my
    filter return the right entry", and asking an administrator to type a
    colleague's password to find that out is not a check anybody should build.
    """

    sample_identifier: str | None = Field(default=None, max_length=320)


class OrganizationSwitch(BaseModel):
    """`POST /auth/switch` (0.101.0)."""
    model_config = ConfigDict(extra="forbid")
    organization_id: uuid.UUID
    refresh_token: str = Field(min_length=1, max_length=512)
    # Only when the organization requires a second factor this session did not prove.
    mfa_code: str | None = Field(default=None, max_length=20)


class MeResponse(ORMModel):
    id: uuid.UUID
    email: str
    username: str | None = None
    full_name: str
    locale: str
    job_title: str | None
    organization_id: uuid.UUID
    is_superuser: bool
    mfa_enabled: bool
    mfa_method: str | None = None
    last_login_at: dt.datetime | None
    permissions: list[str] = []
    roles: list[str] = []
    teams: list[str] = []
    # What this identity may see. `teams` above is membership ("whose queue"),
    # `scope` is authorization ("what you may read") -- they are different
    # things and showing only the first is how a segregated user believes an
    # empty dashboard. See `security.scope`.
    scope: dict[str, Any] = {}
    # Console preferences, shipped on the identity itself rather than behind a
    # second call. The console reads `/auth/me` once at boot; a separate
    # request would let the first dashboard render under the estate scope and
    # then jump to the remembered one, which reads as a glitch and, for the
    # half second it lasts, shows figures the operator did not ask for.
    preferences: dict[str, Any] = {}
    # Whether this tenant lets VEYRS probe anything (`services.scanning`).
    # Here rather than behind `GET /scanning` because that route needs
    # `settings:read`, which only the wildcard `org-admin` carries: a console
    # that drove its menu from it would work for the one persona that did not
    # need it and 403 for the other nine. It is tenant state, not a permission,
    # and it is already read-open by design.
    active_scanning: bool = True
    #: 'internal' (the VEYRS queue) or 'external' (Jira / ServiceNow). Defaults
    #: to internal so an older client, or a failure to read it, shows the queue
    #: VEYRS itself owns rather than no remediation surface at all.
    ticketing_mode: str = "internal"
    #: False means external mode is selected but its connector is missing or
    #: disabled: every creation path refuses. The console says so instead of
    #: drawing an empty screen.
    ticketing_usable: bool = True
    #: Whether this tenant keeps a risk register (`services.risk_register_mode`).
    #: Defaults to True for the same reason the service does: the module is
    #: new, there is no previous behaviour to preserve, and a client too old
    #: to know the field simply does not draw the section.
    risk_register_enabled: bool = True
    #: The session may only change its password (expired by policy, 0.44.0).
    password_change_required: bool = False
    #: The account signs in with a password kept by VEYRS (not a directory,
    #: RADIUS or single sign-on): only those can change e-mail and password here.
    local_account: bool = True
    #: (0.101.0) Every organization this person can switch to, this one
    #: included: {id, name, slug, current, primary}. One entry = no switcher.
    organizations: list[dict[str, Any]] = []
    #: This is an account linked to a main one in another organization: the
    #: password, e-mail address and second factor are changed there.
    linked: bool = False
    #: (0.101.0) Sections this organization takes from the main one: read-only here.
    shared_settings: list[str] = []
    #: In the main organization: section -> how many others follow it.
    shared_with: dict[str, int] = {}
    #: Password age under the organization's policy (0.45.0). `expires_at` and
    #: `days_left` are None when the policy sets no maximum age or the account
    #: is not local; `warn` is True inside the policy's `warn_days`.
    password_change_reason: str | None = None
    password_changed_at: dt.datetime | None = None
    password_expires_at: dt.datetime | None = None
    password_days_left: int | None = None
    password_warn: bool = False


class PasswordForgot(BaseModel):
    organization: str | None = Field(default=None, max_length=120)
    identifier: str = Field(min_length=1, max_length=255)


class PasswordReset(BaseModel):
    organization: str | None = Field(default=None, max_length=120)
    identifier: str = Field(min_length=1, max_length=255)
    code: str = Field(min_length=6, max_length=20)
    new_password: str = Field(min_length=1, max_length=512)


class EmailChangeStart(BaseModel):
    new_email: EmailStr = Field(max_length=255)
    current_password: str = Field(min_length=1, max_length=512)


class EmailChangeConfirm(BaseModel):
    code: str = Field(min_length=6, max_length=20)


class PasswordPolicyUpdate(BaseModel):
    min_length: int | None = Field(default=None, ge=8, le=128)
    require_uppercase: bool | None = None
    require_lowercase: bool | None = None
    require_digit: bool | None = None
    require_symbol: bool | None = None
    forbid_personal: bool | None = None
    history: int | None = Field(default=None, ge=0, le=24)
    max_age_days: int | None = Field(default=None, ge=0, le=3650)
    warn_days: int | None = Field(default=None, ge=0, le=90)
    self_service_reset: bool | None = None


class UserPreferencesPatch(BaseModel):
    """Merge by field: only what is sent is changed.

    Three deliberate choices:

    * **PATCH, not PUT.** A console that predates a preference key would wipe
      it on every save under replace semantics, and the person losing the
      setting would have no way to connect the two events.
    * **`extra="forbid"`.** The alternative -- an open JSONB the client fills
      -- makes a user row an unbounded store that anyone holding a session may
      write to. Unknown keys are a 422, which is also how a typo surfaces
      instead of being silently persisted and never read again.
    * **`None` is a value, not an absence.** It is how the operator says
      "whole estate"; `exclude_unset` keeps that apart from "did not mention
      this key", which must leave the stored value alone.
    """

    model_config = ConfigDict(extra="forbid")

    dashboard_team_id: uuid.UUID | None = None
    #: The console's visual style (0.48.0). `None` = the default ("current").
    ui_style: Literal["current", "atlas", "mono", "sentinel"] | None = None
    #: (0.83.0) Each list's default, per person: list route -> the query string
    #: it opens with (filters, layout, group by, order). Merged per route; ""
    #: removes that route's default. Bounded: 100 routes, 2000 chars each.
    list_defaults: Annotated[
        dict[Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]{0,39}$")], Annotated[str, Field(max_length=2000)]],
        Field(max_length=100),
    ] | None = None
    #: Light, dark, or follow the operating system (0.48.0). `None` = system.
    ui_appearance: Literal["light", "dark", "system"] | None = None


# --- organizations --------------------------------------------------------


#: The console and e-mail languages. Romansh (`rm`) was withdrawn in 0.48.0
#: (notifications.SUPPORTED_LOCALES, i18n.normalize); these schemas kept
#: accepting it until 0.93.0.
LOCALE_PATTERN = "^(en|es|de|fr|it)$"


class OrganizationUpdate(BaseModel):
    """Profile fields only.

    `settings` (LDAP, OIDC, RADIUS, scanning, ticketing, team scope...) have
    their own guarded routes under `settings:admin`, and `is_active` is not a
    tenant decision; sending either is a 422, not a silent ignore.
    """

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=2, max_length=200)
    invoicing_code: str | None = Field(default=None, max_length=40)
    default_locale: str | None = Field(default=None, pattern=LOCALE_PATTERN)
    timezone: str | None = None


class OrganizationOut(ORMModel):
    id: uuid.UUID
    name: str
    slug: str
    invoicing_code: str | None
    default_locale: str
    timezone: str
    is_active: bool
    created_at: dt.datetime
    # Old slugs that still sign in and still serve feeds/webhooks (0.52.0).
    previous_slugs: list[str] = []


# --- users ----------------------------------------------------------------


class UserCreate(BaseModel):
    email: EmailStr
    # Optional, and staying optional: an operator who never wanted usernames
    # must not be forced to invent one for every account.
    username: Username | None = None
    full_name: str = Field(min_length=2, max_length=200)
    password: Annotated[str | None, AfterValidator(_validate_new_password)] = Field(
        default=None, max_length=512)
    job_title: str | None = Field(default=None, max_length=160)
    locale: str = Field(default="en", pattern=LOCALE_PATTERN)
    role_slugs: list[str] = []
    team_ids: list[uuid.UUID] = []
    # Narrow every granted role to these teams. Empty = estate-wide, which is
    # what every existing grant is. Membership (`team_ids`) and authorization
    # (`scope_team_ids`) are set separately on purpose: joining a team must not
    # be able to widen what you may read. See `security.scope`.
    scope_team_ids: list[uuid.UUID] = []
    # The person must choose their own password at the first sign-in (0.45.0).
    # False by default so API clients keep their behaviour; the console asks.
    require_password_change: bool = False
    # A second factor for this account (0.51.0): with none set up yet, the
    # first sign-in opens only enrolment. False by default, like the above.
    require_mfa: bool = False

    @field_validator("role_slugs")
    @classmethod
    def _limit_roles(cls, value: list[str]) -> list[str]:
        if len(value) > 12:
            raise ValueError("a user cannot hold more than 12 roles")
        return value


class UserUpdate(BaseModel):
    # 0.51.0: an administrator can correct the address (SI-0018). Lower-cased
    # by the route; the unique constraint answers 409 on a clash.
    email: EmailStr | None = None
    full_name: str | None = Field(default=None, min_length=2, max_length=200)
    # `None` clears the username, `""` is refused by the validator, and an
    # absent key leaves it alone -- the three states have to stay distinct or
    # every unrelated PATCH from a console that predates this field would wipe
    # the one thing somebody uses to sign in. Same reasoning as the preferences
    # PATCH in v0.24.0.
    username: Username | None = None
    job_title: str | None = Field(default=None, max_length=160)
    locale: str | None = Field(default=None, pattern=LOCALE_PATTERN)
    is_active: bool | None = None
    role_slugs: list[str] | None = None
    # Require a second factor for this account (services/mfa_policy.required_for).
    mfa_required: bool | None = None


class UserSetPassword(BaseModel):
    """An administrator sets a local account's password (0.51.0, SI-0018).

    The organization's password policy applies. `require_password_change`
    defaults to True: a password somebody else chose is only a way in.
    """
    password: Annotated[str, AfterValidator(_validate_new_password)] = Field(max_length=512)
    require_password_change: bool = True


class UserOut(ORMModel):
    id: uuid.UUID
    email: str
    username: str | None = None
    # Present so an administrator can tell a directory account from a local one
    # without opening the database -- which is the first question asked when
    # somebody reports "my password stopped working".
    ldap_dn: str | None = None
    full_name: str
    job_title: str | None
    locale: str
    is_active: bool
    is_superuser: bool
    mfa_enabled: bool
    mfa_required: bool = False
    last_login_at: dt.datetime | None
    created_at: dt.datetime
    roles: list[str] = []
    # Password age (0.45.0, services/password_policy.state). `password_state`:
    # "not_local" (directory/SSO: its own system rotates it), "change_required"
    # (an administrator asked), "expired", "expiring" (inside warn_days), "ok".
    password_changed_at: dt.datetime | None = None
    password_must_change: bool = False
    password_expires_at: dt.datetime | None = None
    password_state: str | None = None
    #: 0.72.0: the teams this account is a member of
    #: [{team_id, name, role_in_team, emails}]
    teams: list[dict[str, Any]] = []
    #: (0.101.0) Signs in with an account of the platform's own organization;
    #: name, address, password and second factor are managed there.
    linked: bool = False


# --- teams / departments --------------------------------------------------


class TeamCreate(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    slug: str = Field(min_length=2, max_length=80, pattern="^[a-z0-9][a-z0-9-]*$")
    description: str | None = None
    email: EmailStr | None = None
    #: 0.71.0: every mailbox of the team (the first one is also `email`)
    emails: list[EmailStr] | None = Field(default=None, max_length=20)
    department_id: uuid.UUID | None = None
    manager_id: uuid.UUID | None = None
    escalation_chain: dict[str, Any] = {}


class TeamUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=160)
    description: str | None = None
    email: EmailStr | None = None
    emails: list[EmailStr] | None = Field(default=None, max_length=20)
    department_id: uuid.UUID | None = None
    manager_id: uuid.UUID | None = None
    escalation_chain: dict[str, Any] | None = None


class TeamOut(ORMModel):
    id: uuid.UUID
    name: str
    slug: str
    description: str | None
    email: str | None
    department_id: uuid.UUID | None
    manager_id: uuid.UUID | None
    escalation_chain: dict[str, Any]
    created_at: dt.datetime
    member_count: int = 0
    emails: list[str] = Field(default=[], validation_alias=AliasChoices("all_emails", "emails"))
    #: addresses of the members whose role_in_team is "lead" (the responsibles)
    leads: list[str] = []


class TeamMemberOut(BaseModel):
    user_id: uuid.UUID
    email: str
    full_name: str | None = None
    role_in_team: str
    emails: list[str] = []


class TeamMemberUpdate(BaseModel):
    role_in_team: Literal["member", "lead"] | None = None
    emails: list[EmailStr] | None = Field(default=None, max_length=20)


class DepartmentCreate(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    description: str | None = None
    manager_id: uuid.UUID | None = None


class DepartmentOut(ORMModel):
    id: uuid.UUID
    name: str
    description: str | None
    manager_id: uuid.UUID | None
    created_at: dt.datetime


# --- roles / api keys -----------------------------------------------------


class RoleCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    slug: str = Field(min_length=2, max_length=80, pattern="^[a-z0-9][a-z0-9-]*$")
    description: str | None = None
    permissions: list[str] = []


class RoleUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    description: str | None = None
    permissions: list[str] | None = None


class RoleOut(ORMModel):
    id: uuid.UUID
    name: str
    slug: str
    description: str | None
    is_builtin: bool
    permissions: list[str]
    organization_id: uuid.UUID | None

    #: (0.101.2) What the role can do, for the (i) beside it.
    @computed_field
    @property
    def guide(self) -> dict[str, list[str]]:
        return role_guide.explain(self.permissions)


class ApiKeyCreate(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    scopes: list[str] = []
    expires_in_days: int | None = Field(default=365, ge=1, le=3650)


class ApiKeyPolicyUpdate(BaseModel):
    #: True = a key may be issued with `expires_in_days: null` (no expiry) or
    #: up to 3650 days; False (default) = at most 365 days.
    allow_no_expiry: bool


class ApiKeyOut(ORMModel):
    id: uuid.UUID
    name: str
    prefix: str
    scopes: list[str]
    expires_at: dt.datetime | None
    last_used_at: dt.datetime | None
    revoked_at: dt.datetime | None
    created_at: dt.datetime


class ApiKeyCreated(ApiKeyOut):
    api_key: str = Field(description="Shown exactly once. VEYRS stores only its hash.")


# --- audit ----------------------------------------------------------------


class AuditOut(ORMModel):
    id: uuid.UUID
    created_at: dt.datetime
    actor_label: str
    action: str
    object_type: str
    object_id: str | None
    object_label: str | None
    changes: dict[str, Any]
    correlation_id: str | None
    ip_address: str | None


# --- CVSS calculator ------------------------------------------------------


class CvssScoreRequest(BaseModel):
    vector: str = Field(min_length=3, max_length=400)
    version: str | None = Field(default=None, pattern="^(2\\.0|3\\.0|3\\.1|4\\.0)$")


class CvssGenerateRequest(BaseModel):
    version: str = Field(pattern="^(2\\.0|3\\.0|3\\.1|4\\.0)$")
    metrics: dict[str, str]


class CvssCompareRequest(BaseModel):
    vectors: list[str] = Field(min_length=1, max_length=12)
