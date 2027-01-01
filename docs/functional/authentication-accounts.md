---
title: Authentication and accounts
purpose: Explain how people and machines sign in to VEYRS and how users, teams, roles, API keys and the audit trail are managed, feature by feature.
scope: Login, token refresh, MFA, SSO (OIDC), LDAP, RADIUS, console preferences, users, teams, departments, roles, API keys, audit query and team import. Agent credentials are in agents.md; organization-wide settings are in administration-platform.md.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/api/v1/auth.py, backend/veyrs/services/identity.py, backend/veyrs/security/lockout.py, backend/veyrs/services/mfa_admin.py, backend/veyrs/security/permissions.py, frontend/console/app.js, backend/veyrs/api/v1/admin.py, backend/veyrs/api/v1/team_import.py, backend/veyrs/security/auth.py, backend/veyrs/security/deps.py, backend/veyrs/security/mfa.py, backend/veyrs/security/mfa_delivery.py, backend/veyrs/security/scope.py, backend/veyrs/services/ldap_auth.py, backend/veyrs/services/oidc_auth.py, backend/veyrs/services/radius_auth.py, backend/veyrs/services/team_import.py, backend/veyrs/services/audit.py]
related: [api/guide.md, reference/permissions.md, api/reference/authentication.md, api/reference/administration.md, security/security-architecture.md, functional/administration-platform.md, functional/agents.md]
---

# Authentication and accounts

Every request is authorised on the server. A caller is resolved into a `Principal` (user id, organization id, permission set, team scope) by `get_principal` (`backend/veyrs/security/deps.py:237`), which accepts either `X-API-Key` or `Authorization: Bearer <JWT>` (the API key wins when both are sent). Security internals (hashing, encryption, RLS) are owned by [security-architecture](../security/security-architecture.md); this document describes the behaviour of the features.

Every feature below was read in code at 0.91.0 and re-read at 0.93.0 (`Verified`). The console pages are *Settings → Access* (Users, Teams, Roles, Departments, API keys, Password policy, Directory, RADIUS, Single sign-on), *Settings → Data intake → Import teams*, *Reporting → Audit Log* and *My account*; since 0.91.0 each of these pages has an ⓘ *About this section* button beside its title (`PAGE_HELP`, keys such as `admin:users` and `audit`, `frontend/console/app.js:996`).

```mermaid
flowchart LR
  C["Client"] -->|"POST /auth/login"| L["auth.login"]
  L --> P{"local password?"}
  P -->|yes| M{"MFA enabled?"}
  P -->|no| D["LDAP then RADIUS"]
  D --> M
  M -->|"code ok"| T["access JWT + refresh token"]
  O["OIDC callback"] -->|"handoff code"| X["POST /auth/oidc/exchange"]
  X --> T
  T -->|"Bearer"| G["get_principal"]
  K["X-API-Key"] --> G
  G --> R["require permission + team scope"]
```

**Legend**: rectangles are code paths, diamonds are decisions, arrows are the request flow. Source: `api/v1/auth.py:438-737`, `security/deps.py:223-249`.

## Token model

| Item | Behaviour | Source |
|---|---|---|
| Access token | JWT signed with `settings.secret_key` and `settings.jwt_algorithm`, audience `veyrs:access`, lifetime `access_token_minutes` (default 30; a native install writes `VEYRS_ACCESS_TOKEN_MINUTES` = 60 into `.env`, `install.sh:1116`). Carries `sub`, `org`, `jti` and `tv` (the account's `token_version`; a mismatch is refused, which is how logout and password changes void issued access tokens), plus `perms` (the permission list at issue time) and `su` (superuser flag). `perms` and `su` are informational: `_principal_from_jwt` reads only `sub`, `org`, `tv` and `scp` and re-reads permissions and the superuser flag from the database on every request, so a revoked role applies immediately. A token whose `org` is not the account's organization is refused as a forgery, for a superuser too (0.93.0, SEC-17: the superuser exception is gone). | `security/auth.py:82-111`, `config.py:64`, `security/deps.py:130-186` |
| Refresh token | Opaque random token, stored as a hash in `refresh_tokens`, lifetime `refresh_token_days` (default 14), rotated on every use. | `security/auth.py:131-143` (`refresh_expiry`); `api/v1/auth.py:738-821` (`refresh`) |
| API key | `veyrs_<8 hex>_<secret>`; the prefix is stored in clear, the secret as an Argon2 hash. | `security/auth.py:171-190` |
| Agent token | `veyrsagent_<10 hex>_<secret>`; a different scheme word so it is refused wherever a user key is expected. | `security/auth.py:192-212` |
| Password hashing | Argon2 (`argon2-cffi` `PasswordHasher`), rehash on login when parameters changed. Minimum length `password_min_length` (12). | `security/auth.py:28-80`, `config.py:67` |

## Feature: password login

- **What**: `POST /auth/login` exchanges `identifier` (username or e-mail; legacy field `email` still accepted) plus `password` for a token pair. Optional `organization` (tenant slug), `mfa_code`, `radius_challenge`.
- **Why**: the single entry point for people; the same 401 body is returned for unknown user, wrong password, locked and disabled accounts and disabled organizations so the route cannot enumerate accounts (module docstring and `GENERIC_401`, `api/v1/auth.py:82`).
- **How it works**:
  1. Candidate users are selected by e-mail or username; an `organization` slug may be a previous slug of the tenant (`api/v1/auth.py:470-478`). If the identifier exists in several tenants and no slug is sent, the local passwords are checked first (no directory or RADIUS server is asked: it belongs to one tenant); only when exactly one tenant verifies does it proceed, and if several verify the answer is `409 {"error":"organization_required","organizations":[...]}` (`api/v1/auth.py:485-514`).
  2. No local user: `_provision_from_directory` may create one just in time (see LDAP), in the named organization or, without a slug, in the installation's only active one (`api/v1/auth.py:248-308`).
  3. `_check_credential` (`api/v1/auth.py:313-358`): local Argon2 first; platform superusers are never delegated; then LDAP, then RADIUS.
  4. A wrong credential is charged to the lockout budget (`_spend_attempt`, `security/lockout.py`): after 5 failures from one address, that address backs off (30 s doubling to 15 min); only failures spread over several addresses (20 counted) lock the account, 1 min doubling to 1 h. A source that is waiting, or a locked account, is refused before the password is checked; open sessions go on. An IPv6 address counts as its /64 network. MFA failures share the same budget (constants `SOURCE_FREE` to `ACCOUNT_CAP_SECONDS`, `security/lockout.py:51-57`). A lock is lifted by a successful sign-in, by a password reset, or on the host by `veyrs unlock --email USER [--org SLUG] --reason TEXT` (`unlock`, `services/mfa_admin.py:165-183`, audited `user.unlock_by_operator`); there is no API route or console action that unlocks an account.
  5. If MFA is on and no `mfa_code` was sent the answer is `401` with `detail={"error":"mfa_required","method":...}` (not charged to the lockout budget). For `email`/`telegram` the code is sent at that moment.
  6. On success the lockout state is cleared, `last_login_at` updated, tokens issued by `_issue` (a new refresh-token family per sign-in), an `auth_events` row is written. If the organization requires MFA (`mfa_policy`) and the account has no factor, the answer is an enrolment-only token instead (`mfa_enrollment_required: true`, no refresh token).
- **How to use**: console sign-in page; `POST /api/v1/auth/login` (see [guide](../api/guide.md#authentication) for a request example). Reference: [authentication](../api/reference/authentication.md).
- **Permissions**: none (pre-authentication). Rate limit: strict per-IP auth budget (`auth_rate_limit_per_minute`, default 10 per 60 s) from `security/ratelimit.py`.
- **Data**: `users`, `organizations`, `refresh_tokens`, `auth_events`, `user_roles`, `roles`. Models: `models/tenancy.py`, `models/audit.py`.
- **Components**: `security/auth.py`, `security/mfa*.py`, `services/ldap_auth.py`, `services/radius_auth.py`, Redis (RADIUS challenges, MFA codes).
- **Errors**:

| HTTP | Condition |
|---|---|
| 401 `{"detail":"invalid credentials"}` | unknown user, bad password, locked, inactive, bad MFA code, directory/RADIUS unreachable (the reason is only in `auth_events.reason`) |
| 401 `{"detail":{"error":"mfa_required",...}}` | a second factor is required (not a failure) |
| 409 `organization_required` | same identifier verified in several tenants |
| 503 `mfa_delivery_failed` | e-mail/Telegram code could not be sent or the code store is down |
| 422 | body validation (`LoginRequest`, `api/v1/schemas.py:143`) |
| 429 | rate limit |

- **Exceptional conditions**: unusable stored TOTP secret (key rotated) fails closed (counts as a failure) unless a recovery code is used (`api/v1/auth.py:647-662`); a directory outage returns the generic 401, never admits; `verify_password(…, None)` burns time for unknown users (`api/v1/auth.py:538`).
- **Status**: Verified. Covered by `tests/test_phase24_mfa.py`, `tests/test_phase41_directory_auth.py`, `tests/test_phase57_radius.py`.

## Feature: refresh and logout

- **What**: `POST /auth/refresh` swaps a refresh token for a new pair; `POST /auth/logout` ends every session of the account: all refresh tokens and all access tokens, on every device.
- **Why**: short access tokens with revocable sessions.
- **How it works**: refresh looks up the hash (`api/v1/auth.py:743`). A token already revoked means replay: that sign-in's family (`family_id`) is revoked and `reuse_detected` is audited (`api/v1/auth.py:754-767`). Expired or deactivated user: token revoked and 401. On success the old token is revoked and the new one keeps the family id. Refresh also refuses a local account whose password must change (see Rotation below). Logout calls `end_sessions` (`security/auth.py:145-168`): every non-revoked refresh token is revoked and `users.token_version` is bumped, so access JWTs issued before are refused at the next request (`api/v1/auth.py:823-910`); it returns 204. Changing the own password does the same.
- **Permissions**: refresh none; logout any authenticated principal.
- **Data**: `refresh_tokens`, `auth_events`.
  Two simultaneous refreshes with one token: the first wins, the second counts as reuse. A sign-in lock does not stop a refresh.
- **Errors**: 401 generic for unknown, replayed, expired or orphaned token.
- **Status**: Verified.

## Feature: current identity (`/auth/me`)

- **What**: `GET /auth/me` returns the profile, the effective permission list, role slugs, team slugs, the team scope, preferences and three tenant mode flags (`active_scanning`, `ticketing_mode`/`ticketing_usable`, `risk_register_enabled`), plus the password state (`password_change_required`, `local_account`, `password_change_reason`, `password_changed_at`, `password_expires_at`, `password_days_left`, `password_warn`) (`me`, `api/v1/auth.py:912-989`).
- **Why**: the console paints its navigation once at boot from this response; the flags are shipped here so a section does not appear and then vanish.
- **Permissions**: any authenticated principal. API keys have no user row for some keys; the handler answers 401 when `principal.user_id` is null (`api/v1/auth.py:914-916`).
- **Data**: `users`, `user_roles`, `roles`, `team_members`, `teams`, `organizations.settings`.
- **Errors**: 401.
- **Status**: Verified (fields in `MeResponse`, `api/v1/schemas.py:435-492`).

## Feature: one person in several organizations (0.101.0)

- **What**: `POST /auth/switch {organization_id, refresh_token, mfa_code?}`; the console shows a select in the top bar to anybody with more than one organization. `GET /auth/me` returns `organizations`, `linked`, `shared_settings` and, in the main organization, `shared_with`.
- **How it works**: a linked account is a row of `users` in the other organization with `primary_user_id` pointing at the person's account in the main one (`services/identity.py`). It has its own roles, teams and scope and **no credential**: password, second factor, lockout and sign-in always belong to the main account. Signing in with the other organization's slug works with the same password.
- **Only a platform administrator links** (*Organizations → Give access*). The same e-mail address in two organizations is never enough: that would let the administrator of one of them take over the other account.
- **Switching** checks the refresh token, the state of both accounts and of the organization, and asks for a second factor when the target requires one and the session was opened without it. The tokens are replaced; other tabs of the browser reload.
- **Sign-out** ends the sessions in every organization. Deactivating or deleting the main account closes the linked ones.
- **Changed from the linked side**: password, second factor, e-mail and name answer 409 `linked_account`.
- **API keys** belong to one organization and are not carried over.
- **Status**: Verified. Test: `tests/test_organizations_01010.py`.

## Feature: console preferences and scope view

- **What**: `GET/PATCH /auth/me/preferences` stores console preferences on the account (whitelist `PREFERENCE_KEYS`, `api/v1/auth.py:992`): `dashboard_team_id`, `ui_style` and `ui_appearance` (0.48.0, closed value lists in `UserPreferencesPatch`), and `list_defaults` (0.83.0: the saved default query per console list, merged per list, an empty value removes one, at most 100). `PUT /auth/me/locale` (`put_my_locale`, `api/v1/auth.py:1083`) sets the person's language for the console and for e-mail notifications (422 for a language the installation does not offer; not audited). `GET /auth/me/scope` returns the principal's team scope and the number of unowned assets/findings (invisible to team-scoped users) with a warning when non-zero (`my_scope`, `api/v1/auth.py:1104-1124`).
- **Why**: the dashboard team picker needs persistence; the unowned count turns "my queue is empty" into a measurable blind spot.
- **How it works**: PATCH validates the team belongs to the tenant and answers 404 otherwise (not 403, to avoid confirming existence) and stores the id as a string; the whole JSONB is reassigned so SQLAlchemy tracks the change (`api/v1/auth.py:1032-1073`). Not audited by design (comment `api/v1/auth.py:971-991`).
- **Permissions**: any authenticated principal.
- **Data**: `users.preferences`, `users.locale`, `assets`, `findings` (`coverage`, `security/scope.py:386`).
- **Errors**: 404 `team not found`; 401.
- **Status**: Verified.

## Feature: change own password

- **What**: `POST /auth/password` (`current_password`, `new_password`) returns 204 (`change_password`, `api/v1/auth.py:1128-1148`).
- **How it works**: verifies the current password against the local hash (a wrong one is charged to the lockout budget); rejects equal passwords with 422; checks the organization's password policy (`_policy_or_422`, 422 `password_policy` with every problem listed); stores the new hash; ends every session (refresh and access tokens, `end_sessions`); audits `password.change`.
- **Errors**: 401 if the current password is wrong or the account has no local password (federated accounts); 422 `new password must differ`; 422 `password_policy`.
- **Permissions**: any authenticated user. **Data**: `users`, `refresh_tokens`, `audit_log`.
- **Status**: Verified. The 0.39.1 note (minimum 12 hard-coded in the schema, a higher `password_min_length` surfacing as a 500) no longer applies: `PasswordChange.new_password` has `min_length=1` and the length rule is checked by the policy, which never goes below `VEYRS_PASSWORD_MIN_LENGTH` (`new_password`, `api/v1/schemas.py:241`).

## Feature: password policy, forgotten password and e-mail change (0.44.0)

- **Status:** Verified
- **Policy** (`services/password_policy.py`, `organizations.settings["password_policy"]`):
  minimum length (never below `VEYRS_PASSWORD_MIN_LENGTH`), optional upper/lower/digit/symbol,
  refuse the person's name, user name or e-mail address (on by default), reuse history (0-24,
  `users.password_history`), maximum age in days (0 = never, `users.password_changed_at`), and
  whether self-service reset is allowed. `GET`/`PUT /api/v1/password-policy` (`settings:read` /
  `settings:admin`, audited `organization.password_policy_changed`); console *Settings → Access →
  Password policy*. Checked when a password is set: own change, reset, an administrator creating an
  account. Applies only to passwords VEYRS keeps (not directory, RADIUS or SSO accounts).
- **Expiry:** a local sign-in whose password is older than `max_age_days` gets an access token with
  scope `password_change` (no refresh token), which reaches only `/auth/me`, `/auth/password`,
  `/auth/password/policy` and `/auth/logout` (`security.deps.PASSWORD_CHANGE_ROUTES`). An account
  that predates the column starts its clock at its first sign-in under the policy.
- **Rotation (0.45.0):** `POST /auth/refresh` also refuses a local account whose password must
  change (expired, or `users.password_must_change`), auditing `password_expired` /
  `password_change_required`: a session cannot outlive the password. Saving a policy with
  `max_age_days` stamps `password_changed_at` on every local account that has none
  (`password_policy.start_clocks`). `warn_days` (default 14, below `max_age_days`) sets when
  `/auth/me` returns `password_warn` (console topbar notice, My account date). An administrator
  can require a change at the next sign-in (`POST /users/{id}/require-password-change`,
  `user:write`, local accounts only, ends sessions, audited `user.password_change_required`; or
  `require_password_change` when creating an account); the change-only token then carries
  `password_change_reason: "administrator"`. `GET /password-policy` adds `accounts` (local,
  other, expiring, expired, must_change); `UserOut.password_state` is `not_local`,
  `change_required`, `expired`, `expiring` or `ok`.
- **Forgotten password:** `POST /auth/password/forgot {organization, identifier}` always answers 202
  with the same text, before the account is looked up (the code is sent in the background); only an active local account of an organization that allows self-service reset
  gets a code. `POST /auth/password/reset {organization, identifier, code, new_password}` sets it
  (policy-checked), ends every session and clears the lockout; any failure is the same 400. Codes
  (`security/account_codes.py`): 8 digits, 15 minutes, single use, five wrong tries burn them,
  throttled like MFA codes, kept hashed in Redis. Audited `password.reset`; requests in `auth_events`
  as `password.reset_requested`.
- **E-mail change:** `POST /auth/me/email {new_email, current_password}` sends a code to the NEW
  address; `POST /auth/me/email/confirm {code}` applies it, audits `user.email_changed` and tells the
  old address. Local accounts only. If that notice cannot be sent the change stands and the API logs
  a WARNING ("e-mail change notice to the old address failed", with the user id and the traceback).

## Feature: multi-factor authentication (TOTP, e-mail, Telegram)

- **What**: per-user second factor with three methods and ten single-use recovery codes. Routes: `GET /auth/mfa`, `POST /auth/mfa/enroll`, `POST /auth/mfa/send-code`, `POST /auth/mfa/activate`, `POST /auth/mfa/recovery-codes`, `POST /auth/mfa/disable` (`api/v1/auth.py:1425-1614`).
- **Why**: a three-step lifecycle (enroll, activate with a proof code, then enforced) so an administrator cannot lock themselves out by enabling a factor that never arrives (comment `api/v1/auth.py:1319-1330`).
- **How it works**:
  - `enroll` refuses when MFA is already enabled (409 `mfa_already_enabled`) or the method is not configured on the installation (409 `mfa_method_unavailable`; availability from `mfa_delivery.available()`, `security/mfa_delivery.py:161`). TOTP: generates a 160-bit secret, stores it sealed (`mfa.seal`), returns secret, `otpauth://` URI and an SVG QR (`generate_secret` to `qr_svg`, `security/mfa.py:52-155`). Telegram: validates the numeric chat id (`valid_chat_id`, `security/mfa_delivery.py:179`) then sends a first code.
  - `activate` verifies a code (422 `invalid_code`), then returns the ten recovery codes **once**.
  - TOTP verification: 6 digits, 30 s step, window of one step, replay protection through `mfa_last_step` (docstring `security/mfa.py:18`; `verify`, `security/mfa.py:74-100`).
  - Delivered codes: stored in Redis (memory fallback), max 5 tries, 30 s resend gap, at most 6 sends per 15 min, TTL `mfa_code_ttl` (default 300 s, `config.py:199`) (constants `MAX_TRIES` and siblings, `security/mfa_delivery.py:49-59`; `issue`/`check`, `security/mfa_delivery.py:278-341`). A Redis outage fails closed.
  - Recovery codes: 12 characters, any method accepts them once MFA is enabled (`security/mfa_delivery.py:343-375`).
  - `recovery-codes` and `disable` need the password **and** a valid code; a corrupted TOTP secret may be cleared with the password alone (`api/v1/auth.py:1556-1614`).
- **Required second factor**: for the whole organization (`PUT /mfa-policy`, Settings → Access → Password policy) or for one account (`users.mfa_required`, 0.51.0: `require_mfa` on `POST /users`, `mfa_required` on `PATCH /users/{id}`). `services/mfa_policy.required_for` decides; an account without a factor gets an enrolment-only token from its password, and a session without a second factor (password-only, or since 0.93.0 SSO without one, `auth_method` other than `mfa` / `sso_mfa`) stops at its next refresh (`refresh`, `api/v1/auth.py:789-794`).
- **Allowed methods (0.52.0)**: `PUT /mfa-policy {"methods": [...]}` (`settings:admin`) chooses which of `totp`, `email`, `telegram` people may set up; default all. `mfa_policy.offered` = the installation can deliver it AND the organization allows it; `GET /auth/mfa` returns it as `available` (plus `installed`). Enrolling a method that is off answers 409 `mfa_method_disabled`. Accounts already using it keep signing in with it (no lock-out). At least one deliverable method must stay on (422). `GET /mfa-policy` adds `methods`, `installed`, `offered`, `users_by_method`.
- **Permissions**: any authenticated user. An SSO sign-in is asked for the VEYRS second factor only when the organization requires one and the provider reported none (0.93.0, see SSO).
- **Data**: `users.mfa_enabled`, `mfa_required`, `mfa_method`, `mfa_secret`, `mfa_last_step`, `mfa_telegram_chat_id`, `mfa_recovery_codes`; Redis keys `veyrs:mfa:*`.
- **Dependencies**: SMTP settings for e-mail, `telegram_bot_token` for Telegram (`backend/veyrs/config.py:200`).
- **Errors**: 409 (`mfa_already_enabled`, `mfa_not_enrolled`, `mfa_not_enabled`, `mfa_method_not_delivered`), 422 (`invalid_code`, `invalid_chat_id`), 503 `mfa_delivery_failed`, 401 wrong password.
- **Status**: Verified (`tests/test_phase24_mfa.py`, `tests/test_phase54_mfa_methods.py`).

## Feature: single sign-on (OIDC)

- **What**: OpenID Connect authorization-code flow with PKCE S256, `state` and `nonce`, per organization. Routes: `GET /auth/sso` (boolean availability), `GET /auth/oidc/{org_slug}/start`, `GET /auth/oidc/callback` (hidden from the schema, `include_in_schema=False`), `POST /auth/oidc/exchange`.
- **Why**: delegate authentication to an identity provider; tokens never travel in a URL.
- **How it works** (`services/oidc_auth.py`):
  1. `start` creates `state`, `nonce` and a PKCE verifier, stores them in Redis for 600 s (`FLOW_TTL`) and returns the provider's `authorization_url`. Unknown organization and "not configured" give the same 404.
  2. The provider returns the browser to `/auth/oidc/callback`. The flow is consumed once (`take_flow`). `finish` exchanges the code, verifies the ID token signature against the provider's JWKS (one forced key refresh), issuer, audience, expiry, `at_hash` and nonce, and optionally requires an `amr` second-factor claim (`require_mfa_amr`).
  3. The account is matched by verified e-mail inside the organization; no e-mail is refused `no_email`, an unverified one `unverified_email` (`oidc_callback`, `api/v1/auth.py:1675-1747`). JIT creation only if `jit_provisioning`. Platform superusers are refused (`superuser`). Inactive accounts refused. Group claim to role mapping via `group_role_map` reconciles directory-origin grants.
  4. The browser is redirected with a one-time `h` handoff (TTL 60 s, `HANDOFF_TTL`) to `<console origin>/#/sso`; the console swaps it with `POST /auth/oidc/exchange` for a token pair (`oidc_exchange`, `api/v1/auth.py:1749-1815`); the handoff is also bound to a browser cookie set at `start` (`_set_bind_cookie`, `api/v1/auth.py:1633`), and a handoff presented without the matching cookie is refused.
  5. **Second factor (0.93.0, SEC-04)**: the handoff records whether the provider reported a second factor in `amr` (`mfa_asserted`, `services/oidc_auth.py:396`). If it did not and the organization requires MFA (`mfa_policy.required_for`), the exchange applies the password-login rule: an account with no factor gets the enrolment-only token; an enrolled one gets 401 `mfa_required` (the handoff is put back once) and must repeat the exchange with `mfa_code`; a wrong code is charged to the lockout budget and spends the handoff. The session is recorded as `sso_mfa` when a factor was reported or given, else `sso`.
  6. Discovery, JWKS and the token endpoint pass the outbound guard (`_guard`, `services/oidc_auth.py:188`, SEC-16), and since 0.93.0 the unauthenticated `/auth/oidc/*` and `/auth/sso` routes count against the strict auth rate budget (`AUTH_PATH_MARKERS`, `security/ratelimit.py:49-50`, SEC-18).
- **Permissions**: none (pre-auth). Configured by `settings:admin` ([administration-platform](administration-platform.md#feature-oidc-ldap-radius-configuration)).
- **Data**: `organizations.settings["oidc"]` (client secret encrypted as `client_secret_enc`), `users`, `user_roles` (`origin='directory'`), `auth_events`; Redis `veyrs:oidc:*`.
- **Errors**: callback failures are not JSON: a 303 redirect to the console with `error=<message>` (or an HTML 400 page if the origin is unknown) (`_sso_back`, `api/v1/auth.py:1664`). `exchange`: 401 for invalid/expired/used handoff, a superuser or a wrong `mfa_code`; 401 `mfa_required` when the local second factor is due. `start`: 404.
- **Exceptional**: the provider is the authority for the second factor when it reports one in `amr`; otherwise see step 5. If the provider omits a verified e-mail the login is refused (`no_email`).
- **Status**: Verified (`tests/test_phase58_oidc.py`).

## Feature: directory authentication (LDAP / Active Directory)

- **What**: delegate the password check to LDAP/AD while VEYRS keeps roles, scope and audit. Bind mode is service account + search, then re-bind as the found DN (`services/ldap_auth.py:1-77`). No dedicated login route: it is a branch of `POST /auth/login`.
- **How it works**: `_check_credential` runs it after the local check; `authenticate` (`:667`), `find` (`:495`), `groups` (`:567`) and `roles_for` (`:802`) map group names (full DN or CN) to role slugs from `group_role_map`. `sync_roles_on_login` (default true) reconciles only roles with `origin='directory'`; manual grants are untouchable (`_sync_directory_roles`, `api/v1/auth.py:189-232`). `_apply_identity` (`api/v1/auth.py:412`) copies DN, username, name, and e-mail only when empty. `jit_provisioning` (default off) creates accounts with no local password, roles from `default_role_slugs` (default none) and refuses identities without e-mail (`jit_no_email`).
- **Dependencies**: `ldap3` imported lazily; without it logins fall back to local only and the Directory page reports the missing library.
- **Errors**: LDAP failure surfaces as the generic 401 with audit reason `directory_unavailable`.
- **Status**: Verified (`tests/test_phase41_directory_auth.py`).

## Feature: RADIUS authentication

- **What**: PAP Access-Request with the server's own Access-Challenge second factor (`services/radius_auth.py`). Branch of `POST /auth/login`.
- **How it works**: after local and directory checks, `_check_radius` asks up to four servers (next only on timeout). Message-Authenticator and Response Authenticator are mandatory (Blast-RADIUS mitigation). A challenge returns 401 `mfa_required` with `method:"radius"` and a `radius_challenge` id (Redis, 180 s, bound to the user); the client re-posts `radius_challenge` and the code in `mfa_code`. When RADIUS did its own second factor VEYRS MFA is skipped. Roles may be mapped from the `Class` or `Filter-Id` reply attribute. No JIT accounts. RadSec is not implemented.
- **Errors**: generic 401; audit reasons `radius_unavailable`, `bad_radius_code`.
- **Status**: Verified (`tests/test_phase57_radius.py`).

## Feature: users

- **What**: `GET /users` (filters `q`, `active`, `limit` 1-500, `offset`), `POST /users`, `GET /users/{user_id}`, `PATCH /users/{user_id}`, `DELETE /users/{user_id}` (soft delete), `PUT /users/{user_id}/scope`, `POST /users/{user_id}/password`, `POST /users/{user_id}/require-password-change` (`api/v1/admin.py:712-1185`). `GET /users` and `GET /users/{id}` return each person's `teams: [{team_id, name, role_in_team, emails}]` (0.72.0, `_teams_of`, `api/v1/admin.py:296`).
- **How it works**:
  - Create: lower-cases e-mail, hashes the optional password (a user without password can only sign in through LDAP/RADIUS/SSO), assigns roles by slug via `_assign_roles` (`api/v1/admin.py:870`) and team memberships. Duplicate e-mail/username returns 409.
  - Privilege-escalation guard (0.93.0, SEC-06): nobody grants a role whose permissions exceed their own, `role:admin` holders included (403 `cannot grant role ...: it carries permissions you do not hold`); in the home organization only a platform administrator can grant `platform:admin` (`_within_ceiling`, `api/v1/admin.py:837-853`). Before 0.93.0 a `role:admin` holder had no ceiling.
  - Update (console: Users → Edit, 0.51.0): e-mail (lower-cased), username, full name, job title, active, `mfa_required`, roles. Replaces only manual role grants, never `origin='directory'` ones, and keeps their team scope (before 0.51.0 a role edit re-granted them estate-wide). A null for e-mail, full name, active or `mfa_required` leaves the field alone. Refuses deactivating yourself or changing your own roles (422).
  - Acting on a stronger account (0.101.0, extended in 0.122.0): setting the password, changing the e-mail, username, roles, `is_active` or `mfa_required`, and deleting somebody who holds a permission the caller does not, or who sees teams the caller does not, are refused with 403 (`_may_take_over`).
  - Set password: `POST /users/{user_id}/password` (`user:write`, 0.51.0) for a local account. The password policy (history included) applies, sessions end, `require_password_change` (default true) makes the next sign-in ask for a new one. Directory and SSO accounts get 422. Audited `user.password_set`, never the value.
  - Delete: sets `deleted_at` and `is_active=false` and ends every session of the account (`end_sessions`, `api/v1/admin.py:1179`); refuses self-delete (422). Since 0.93.0 the API keys the account created stop authenticating with it (see API keys). The console never calls `DELETE /users/{user_id}`: *Users → Edit* deactivates through `PATCH` with `is_active` (`frontend/console/app.js:10222-10233`), so soft delete is API only.
  - Teams (0.72.0, console *Add user* / *Edit user*, needs `team:write`): every team is listed with *Member*, *Responsible* and the person's extra addresses; Save goes through the team member routes below. Membership decides who owns a team's work and gets its notifications; *Scope…* limits what the person can see.
  - Scope: rewrites every role grant to the given teams (empty list = estate-wide, which is why it needs `role:admin`); refuses narrowing yourself (422) or a user without grants (422).
  - A caller whose own grants are limited to some teams cannot create users, change a scope or grant an estate-wide role (403): each would lift their own limit.
- **Permissions**: `user:read`, `user:write`, `user:delete`; scope needs `role:admin`.
- **Data**: `users`, `user_roles`, `team_members`, `audit_log` (`user.create|update|delete|scope|password_set|password_change_required`).
- **Errors**: 404 `user not found` (also for other tenants), 409 duplicate, 422 (`unknown roles`, `unknown team`, own scope/delete), 403 escalation.
- **Status**: Verified.

## Feature: teams, departments and team scope

- **What**: `GET/POST /teams`, `PATCH /teams/{team_id}`, `GET /teams/{team_id}/members`, `POST/PATCH/DELETE /teams/{team_id}/members/{user_id}`, `GET/POST /departments` (`api/v1/admin.py:1190-1381`).
- **Emails and responsibles (0.71.0)**: a team has `emails` (JSONB; `email` stays the first address); a member has `role_in_team` (`lead` = responsible) and extra `emails`, set with `PATCH /teams/{team_id}/members/{user_id}` (audited `team.member.update`, `update_member`, `api/v1/admin.py:1310-1337`). The team list returns `leads`. A team notification on the e-mail channel also goes to the team's emails and the members' extra addresses.
- **Why**: teams own assets and findings and carry escalation chains; **membership does not grant visibility**. Visibility comes from role grants with a `team_id` (`security/scope.py:1-50`). A principal is restricted only if every grant names a team.
- **How scope is enforced**: `get_principal` calls `enforce_route_policy` (`security/scope.py:265`): routes whose tag is in `REFUSED_TAGS` (`security/scope.py:104-136`: `agents`, `ai`, `compliance`, `engagements`, `integrations`, `asset sources`, and the estate-wide module tags such as SBOM, detection, cases, EASM, GRC, XDR, SOAR) return 403 to restricted principals; routes whose tags are neither scoped nor exempt also 403. `refuse_if_restricted` (`security/scope.py:284`) blocks estate-wide writes. API keys are never narrowed (`security/deps.py:57-61`).
- **Permissions**: `team:read` (list), `team:write` (create, update, members, departments).
- **Errors**: 409 duplicate slug/department name; 404 team/user not found. Adding a member twice is a silent no-op.
- **Data**: `teams`, `team_members`, `departments`, `user_roles.team_id`.
- **Status**: Verified (`tests/test_phase26_scope.py`, `tests/test_phase26_team_ownership.py`).

## Feature: roles and permissions

- **What**: `GET /roles` (built-in plus tenant), `GET /permissions` (sorted catalogue), `POST /roles`, `PATCH /roles/{role_id}` (`api/v1/admin.py:1384-1449`).
- **How it works**: permissions are `resource:action` strings validated against `security/permissions.py` (unknown strings 422 `unknown permissions`); `*:*` wildcard exists. Built-in roles (`BUILTIN_ROLES`, `backend/veyrs/security/permissions.py:67`): org-admin, platform-admin (0.42.2: only `platform:admin`, which opens the installation-wide pages when held in the home organization, see [administration-platform](administration-platform.md)), security-manager, security-engineer, soc-analyst, detection-engineer, sentinel-approver, team-lead, asset-owner, compliance-officer, executive, auditor, service-account, read-only. Built-in roles cannot be modified (422). Since 0.93.0 (SEC-06) a custom role cannot be created with, or extended by, a permission the caller does not hold (403; on update only the added permissions are checked, so removing one you lack is fine), `role:admin` included (`_within_ceiling`, `api/v1/admin.py:1408,1439-1441`). The full matrix is in [permissions reference](../reference/permissions.md).
- **Console**: *Settings → Access → Roles* is read-only: the role list (name, slug, built-in, permission count) and the permission catalogue (`frontend/console/app.js:13794-13804`). Creating and editing a custom role (`POST /roles`, `PATCH /roles/{role_id}`) is API only.
- **Permissions**: `role:read`; `role:admin` to create/update.
- **Errors**: 409 slug exists, 404 role not found (also for built-ins by id in another tenant), 422.
- **Status**: Verified.

## Feature: API keys

- **What**: `GET /api-keys`, `POST /api-keys`, `DELETE /api-keys/{key_id}` (revoke); since 0.93.0 `GET`/`PUT /api-key-policy` (`api/v1/admin.py:1466-1563`).
- **How it works**: create returns the clear key **once** (`api_key`); only the Argon2 hash is stored. Scopes are permission strings, validated, and **cannot exceed the creator's permissions** (403) unless the creator is superuser. A creator limited to some teams is refused (403), because a key covers the whole estate. Default expiry 365 days (`expires_in_days` 1-3650). **Expiry policy (0.93.0, SEC-03)**: unless the organization's `api_key_policy` allows keys without expiry (`PUT /api-key-policy {"allow_no_expiry": true}`, `settings:admin`, estate-wide grant, audited `organization.api_key_policy_changed`; `GET` with `settings:read` returns `allow_no_expiry` and `max_days`), a key lives at most 365 days: `expires_in_days: null` is issued with 365 days and a longer value is refused 422 (`API_KEY_MAX_DAYS`, `create_api_key`, `api/v1/admin.py:1418-1419,1480-1488`). Keys issued without expiry before the policy existed keep working. A key authenticates as `apikey:<name>` while not revoked or expired (`ApiKey.is_usable`); since 0.93.0 it also **acts for its creator**: it is refused once the creating account is deactivated, deleted or moved, or the organization is inactive, and its permissions are its scopes intersected with what the creator holds at that moment, so removing a role from the creator narrows the key at once (`_principal_from_api_key`, `security/deps.py:187-222`). `last_used_at` is updated on use.
- **Console**: *Settings → Access → API keys* lists, issues (name only, so the default expiry applies) and revokes keys (`frontend/console/app.js:13903-13921`); the expiry policy is API only.
- **Permissions**: `apikey:read|write|delete`; the policy `settings:read` / `settings:admin`.
- **Errors**: 422 unknown scopes or expiry over the policy, 403 scopes exceed own permissions, 404.
- **Data**: `api_keys`, `organizations.settings["api_key_policy"]`, `audit_log` (`apikey.create|revoke`).
- **Status**: Verified.

## Feature: audit trail query

- **What**: `GET /audit` (filters `action`, `object_type`, `object_id`, `since`; `order` newest/oldest/actor/action/object since 0.50.5; `limit` 1-500, `offset`; a page `{items, total, limit, offset}`) (`list_audit`, `api/v1/admin.py:1568-1603`). `GET /auth-events` (`list_auth_events`, `api/v1/admin.py:1606-1607`, `audit:read`, `limit` 1-500 and `offset`) lists `auth_events` newest first with filters `event`, `success`, `user_id`, `email`, `ip`, `reason`, `since`, `until`; `unattributed=true` (platform administrators only, else 403) lists attempts that named no known account.
- **How it works**: every mutating service calls `audit.record` (`services/audit.py:83`), which writes inside a savepoint and does not raise into the caller, except for security-relevant actions, which fail closed (SEC-15, `audit.fail_closed`: the request fails and its change is rolled back); secrets are scrubbed by key name (`REDACT_KEYS`, `:21`). Authentication outcomes go to a separate table (`auth_events`, `record_auth`, `:122`), served by `GET /auth-events` (the 0.39.1 finding that no route exposed it is obsolete). AI calls are in `ai_audit_log`, served by `/ai/audit`.
- **Append-only**: there is no update or delete path in the application for any of the three logs except retention: a database trigger refuses every DELETE unless the transaction sets `veyrs.audit_prune`, which only `veyrs prune` does, removing rows older than `retention_audit_days` (default 400; 0 keeps them for ever) (`AUDIT_TABLES`, `services/retention.py:112-125`).
- **Not audited**: creating a risk profile and re-scoring findings (a re-score leaves its trace in each finding's risk history), creating an escalation policy or an assignment rule, and deleting an SLA policy write no audit row (`api/v1/findings.py:828,862,939`, `api/v1/policies.py:150,189,240`). Rejecting a risk acceptance is audited since 0.93.0 (`risk_acceptance.reject`, `api/v1/engagements.py:650`).
- **Finding history**: a finding's own lifecycle history (`finding_events`) records changes the audit log does not, such as closure by re-import.
- **Permissions**: `audit:read`. **Data**: `audit_log`. **Errors**: 422 invalid filter values.
- **Console**: *Reporting → Audit Log* (`#/audit`, list endpoint `/audit`, `frontend/console/app.js:10272`). The console never calls `GET /auth-events`; sign-in events are read through the API only.
- **Status**: Verified.

## Feature: team import (NetBox teams list, LDAP groups)

- **What**: `GET /teams/import/providers`, `POST /teams/import/preview`, `POST /teams/import`, `POST /teams/import/assign-assets`, `POST /teams/import/match-assets` (`api/v1/team_import.py:93-175`, service `services/team_import.py`). Console: *Settings → Data intake → Import teams*; *Assets → Match to teams*.
- **Why**: turn a team list in NetBox, a directory group or a synced field into a real team that findings, SLA and escalation hang off.
- **How it works**: since 0.67.0 NetBox teams come only from the `teams` list of the source's NetBox template (collection, filter and field paths); a source without one is 422 with instructions (`_netbox_spec`, `services/team_import.py:93-104`). `from_netbox` (`:107`) reads every row of that list page by page (no cap); a row without `name` or slug is skipped, `email` is kept when it contains `@`, `external_ref` is `netbox:<collection>:<id>`. In the console (0.70.0-0.71.0) the NetBox card has the same explorer as the source form (needs `importer:admin`; read-only otherwise): records can be ticked, and the ticked ones are stored as `id=` terms of the teams list's filter so *Preview* and *Import* read exactly those. `from_ldap` (`:156`) reads directory groups. `plan` (`:194`) previews creates/updates/orphans and writes nothing; `apply` (`:248`) creates teams, updates only with `update_existing`, optionally syncs members (LDAP only, existing users only, `_sync_members` `:307`); `assign_from_records` (`:361`) points staged assets at the imported team, never overwriting a manual assignment unless `overwrite`. Both write routes commit (0.73.1; before, the import reported its result and rolled back).
- **Match assets to teams (0.75.0)**: `match-assets` pairs assets of one source with teams by one synced field (`extra.<name>` or a record column such as `team_label`); each distinct value pairs with the team chosen in `value_map`, else the team whose name or slug equals it, or is left alone (`""`). Dry run by default; `overwrite` replaces a team set by hand; `keep` true/false (not in a dry run) saves/removes the rule on the source (`asset_sources.team_match`, audited `cmdb.source.team_match_saved` / `_removed`), and every completed sync re-applies it (`match_teams`, `services/synced_fields.py:139`; `reapply`, `:226`).
- **Guarantees**: it never deletes a team (absent ones are reported as `orphan`) and never creates a user.
- **Permissions**: `team:write`. The router carries the tag `asset sources`, so team-scoped principals get 403 (`REFUSED_TAGS`, `security/scope.py:104-105`).
- **Errors**: 404 `asset source not found`; 422 unknown provider, a source without a teams list, a list this NetBox does not have (`TeamImportInvalid`, never reported as an outage), or an unknown synced field; 502 when NetBox or the directory fails (`TeamImportError`).
- **Data**: `teams`, `team_members`, `asset_sources` (`netbox_template`, `team_match`), `asset_source_records`, `assets`.
- **Status**: Verified (`tests/test_phase42_netbox_and_team_import.py`, `tests/test_netbox_template_0660.py`, `tests/test_synced_columns_0750.py`).

## Route checklist for this document

All 25 `authentication` routes (count from `site/devref/data/routes.json`), the 26 admin routes for users/teams/departments/roles/api-keys/audit/auth-events and the 5 team-import routes are described above.
