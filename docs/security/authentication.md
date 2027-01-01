---
title: Authentication
purpose: Document every way a person, API client or execution agent proves identity to VEYRS, the order in which sign-in methods are tried, and how MFA, lockout and tokens behave.
scope: Local, LDAP/AD, RADIUS and OIDC sign-in, MFA methods and recovery, lockout, password policy, JWT and refresh tokens, API keys and agent tokens; authorization after sign-in is in authorization.md.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/api/v1/auth.py, backend/veyrs/api/v1/admin.py, backend/veyrs/security/auth.py, backend/veyrs/security/deps.py, backend/veyrs/security/agent_auth.py, backend/veyrs/security/lockout.py, backend/veyrs/security/account_codes.py, backend/veyrs/security/ratelimit.py, backend/veyrs/security/mfa.py, backend/veyrs/security/mfa_delivery.py, backend/veyrs/services/mfa_policy.py, backend/veyrs/services/mfa_admin.py, backend/veyrs/services/password_policy.py, backend/veyrs/services/ldap_auth.py, backend/veyrs/services/radius_auth.py, backend/veyrs/services/oidc_auth.py, backend/veyrs/config.py]
related: [security/security-architecture.md, security/authorization.md, security/risk-register.md, SECURITY.md]
---

# Authentication

VEYRS has four credential types, each with its own entry point and dependency:

| Credential | Presented as | Resolved by | Principal kind |
|---|---|---|---|
| User JWT access token | `Authorization: Bearer <jwt>` | `_principal_from_jwt` (`backend/veyrs/security/deps.py:130`) | `user` |
| API key | `X-API-Key: veyrs_<prefix>_<secret>` | `_principal_from_api_key` (`backend/veyrs/security/deps.py:199`) | `apikey` |
| Agent token | `X-Agent-Token: veyrsagent_<prefix>_<secret>` | `get_agent` (`backend/veyrs/security/agent_auth.py:37`) | not a principal |
| Signed webhook | `X-VEYRS-Signature` + `X-VEYRS-Timestamp` | `verify_signature` (`backend/veyrs/services/itsm_inbound.py:102`) | none |

If both `X-API-Key` and `Authorization` are sent, the API key wins (`get_principal`, `backend/veyrs/security/deps.py:243-248`). Every failure is the same `401 not authenticated` with `WWW-Authenticate: Bearer`.

## Sign-in paths in order

`POST /api/v1/auth/login` is the only password endpoint. It accepts a username **or** e-mail address (`identifier`, or the legacy `email` field), the password, an optional organization slug, an optional `mfa_code` and an optional `radius_challenge` (`LoginRequest`, `backend/veyrs/api/v1/schemas.py:143-181`; `login`, `backend/veyrs/api/v1/auth.py:470`).

```mermaid
flowchart TD
  S["POST auth login"] --> RL{"Per-IP budget left? 10 per minute"}
  RL -->|"no"| E429["429 rate_limited"]
  RL -->|"yes"| L["Look up user by email or username"]
  L --> M{"Several tenants match?"}
  M -->|"yes: no slug"| MV["Verify password for each match"]
  MV -->|"none verified"| E401["401 invalid credentials"]
  MV -->|"more than one verified"| E409["409 organization_required with slugs"]
  MV -->|"one verified"| U
  M -->|"no"| U{"User found?"}
  U -->|"no"| JIT{"LDAP JIT provisioning on for the tenant?"}
  JIT -->|"no"| E401
  JIT -->|"yes: directory bind ok"| NEW["Create local account with no password"]
  U -->|"yes"| LK{"Locked?"}
  NEW --> LK
  LK -->|"yes"| E401
  LK -->|"no"| P1{"Local Argon2 hash verifies?"}
  P1 -->|"yes"| OK["credential = local"]
  P1 -->|"no"| SU{"Platform superuser?"}
  SU -->|"yes: never delegated"| FAIL["spend attempt, 401"]
  SU -->|"no"| LD{"LDAP enabled?"}
  LD -->|"yes"| LB{"Directory bind ok and same person?"}
  LB -->|"yes"| OK2["credential = directory"]
  LB -->|"unavailable"| FAIL
  LB -->|"bind ok, another person"| FAIL
  LB -->|"wrong directory password"| RD
  LD -->|"no"| RD{"RADIUS enabled?"}
  RD -->|"accept"| OK3["credential = radius"]
  RD -->|"challenge"| CH["401 mfa_required method radius, challenge id"]
  RD -->|"reject or unavailable"| FAIL
  OK --> ACT
  OK2 --> ACT
  OK3 --> ACT{"User and org active?"}
  ACT -->|"no"| E401
  ACT -->|"yes"| MF{"MFA enabled and not already done by RADIUS?"}
  MF -->|"no"| TOK["Issue access and refresh tokens"]
  MF -->|"yes, no code"| MC["401 mfa_required, send code if email or telegram"]
  MF -->|"yes, code"| MV2{"Code valid?"}
  MV2 -->|"no"| FAIL
  MV2 -->|"yes"| TOK
```

**Legend.** Rectangles are steps, diamonds are decisions. `FAIL` always charges the lockout budget (per source and, for a source's first five failures, per account; see Lockout) and writes an `auth_events` row; `401 mfa_required` and the RADIUS challenge do **not** spend the budget. "Locked?" also means "is this source waiting out its back-off". Since 0.41.0, when the organization requires MFA and the account has no factor, "Issue tokens" issues an enrolment-only token instead (see MFA). Sources: `backend/veyrs/api/v1/auth.py` (`_check_credential`, `login`), `backend/veyrs/security/lockout.py`.

### Why this order

- **Local first.** A stored hash needs one Argon2 verification and works when the network is broken, which is exactly when an operator needs the break-glass login (`_check_credential`, `backend/veyrs/api/v1/auth.py:315-330`).
- **Platform superusers are never delegated.** The account that repairs a broken directory or SSO configuration must not depend on it (`backend/veyrs/api/v1/auth.py:331-332`, `backend/veyrs/services/ldap_auth.py` module docstring). SSO refuses them as well (`backend/veyrs/api/v1/auth.py:1731,1758`).
- **LDAP before RADIUS.** When an organization runs both, the directory is asked first because it also describes the person (`backend/veyrs/api/v1/auth.py:333-350`).
- **Unavailable is not wrong, and is not a way in.** A directory or RADIUS outage returns `directory_unavailable` / `radius_unavailable` internally (distinct audit reason, same `401` to the client).

### Local password

| Property | Value | Source |
|---|---|---|
| Algorithm | Argon2id, `argon2-cffi` default parameters, per-password salt | `backend/veyrs/security/auth.py:34` |
| Minimum length | `VEYRS_PASSWORD_MIN_LENGTH` (default 12) is the installation floor, checked by `_validate_new_password` in the request schemas; an organization's password policy may ask for more, never less | `backend/veyrs/config.py:73`, `backend/veyrs/api/v1/schemas.py:24-29`, `backend/veyrs/services/password_policy.py` |
| Maximum length | 512 accepted at sign-in; a new password is refused above 128 | `LoginRequest`, `backend/veyrs/api/v1/schemas.py:143,164`; `MAX_LENGTH`, `backend/veyrs/services/password_policy.py:51` |
| Organization policy (since 0.44.0) | `GET`/`PUT /password-policy`, stored in `organizations.settings.password_policy`: minimum length, optional upper/lower/digit/symbol classes, no name / user name / e-mail (`forbid_personal`, on by default), reuse `history` (up to 24), `max_age_days` with `warn_days`, `self_service_reset`. Defaults follow NIST SP 800-63B: no expiry, no composition rules. Enforced where a password is set (own change, reset by code, administrator). No breached-password check | `backend/veyrs/services/password_policy.py:53-64,173-201` (`check`) |
| Expiry and forced change (0.44.0, 0.45.0) | An expired password, or `users.password_must_change` set by an administrator, opens only the change-password screen: an access token with scope `password_change` that reaches `PASSWORD_CHANGE_ROUTES` only. `/auth/refresh` refuses to renew such a session | `backend/veyrs/security/deps.py:276-280`, `backend/veyrs/api/v1/auth.py:132-146,795-807` |
| Forgotten password (0.44.0) | `POST /auth/password/forgot` sends an 8-digit, single-use code by e-mail (15 minutes); the answer never reveals whether the account exists, and is sent before the account is looked up, so its timing does not either; local accounts only and only when the policy allows self-service reset; `POST /auth/password/reset` applies the policy | `backend/veyrs/api/v1/auth.py:1181-1236` |
| Rehash | On successful local login when the stored parameters are outdated; never for directory logins | `backend/veyrs/api/v1/auth.py:693` |
| Change | `POST /auth/password` needs the current password (a wrong one is charged to the lockout budget), rejects reuse of the same value, and ends every session of the user, access tokens included | `backend/veyrs/api/v1/auth.py` (`change_password`) |
| Federated-only accounts | `password_hash` is `NULL`; a dummy hash is computed so timing does not reveal it | `backend/veyrs/security/auth.py:60-65` |

### Lockout

Since 0.41.0 (`backend/veyrs/security/lockout.py`; R-13 and R-24 in the [risk register](risk-register.md)) there are two layers:

- **Per source** (one account, one client address; for IPv6 one /64 network, because one client owns all of it): the first 5 failures are free; each further failure makes that address wait 30 s, 60 s, 2 min ... doubling to 15 min before its next attempt is evaluated. Counters live in Redis for a day. A guesser at one address slows only itself down.
- **Per account**: only a source's free failures count toward `users.failed_logins`, so one address can never lock the account. At 20 counted failures (at least four addresses) `users.locked_until` is set for 1 min, doubling per further counted failure up to 1 h. Sources inside `VEYRS_LOCKOUT_EXEMPT_NETWORKS` are not refused by this layer. Platform administrators get the same policy.
- A refused attempt (source waiting or account locked) is answered with the generic `401` without checking the password and without being counted; a hash is computed all the same, so a known account does not answer faster than an unknown one. A success clears both layers. `veyrs unlock --email <address> --reason "<text>"` clears both for one account (audited as `user.unlock_by_operator`, `backend/veyrs/services/mfa_admin.py:165-185`). There is no API route or console action that unlocks an account: apart from a successful sign-in and the lock running out, the host command is the only way.
- The same budget is charged by the password and code checks of `/auth/password`, `/auth/mfa/disable` and `/auth/mfa/recovery-codes`, each with an `auth_events` row; a waiting source gets `429` with `Retry-After` there.
- A lock refuses sign-ins only. Sessions that are already open keep working and keep refreshing: otherwise anyone who can fail a login could sign the real person out. To end sessions, deactivate the account, set its password or delete it.
- Without Redis the per-source layer is skipped and every failure counts toward the account layer.
- The per-IP request limit (`VEYRS_AUTH_RATE_LIMIT_PER_MINUTE`, default 10) is separate and applies to every path containing `/auth/login`, `/auth/refresh`, `/auth/mfa`, `/auth/password`, `/auth/me/email`, `/auth/oidc/` (single sign-on start, callback, exchange) or `/auth/sso` (`AUTH_PATH_MARKERS`, `backend/veyrs/security/ratelimit.py`).

## LDAP and Active Directory

Implemented in `backend/veyrs/services/ldap_auth.py`; configured per organization under Administration.

- **Bind mode.** Service account plus search: bind as the read-only service account, find the person by account name, then re-bind as the found DN with the typed password (`ldap_auth.py` module docstring). Direct bind is deliberately not supported.
- **Transport.** `use_ssl` defaults to true, `start_tls` false, `verify_certificate` true (`ldap_auth.py:100-102`); enabling the integration without either TLS mode is refused (`:270`); certificate checking cannot be turned off in production (SEC-16, `validate`, `:279-285`): add the directory's CA to the trust store instead. A configuration saved with it off before 0.93.0 keeps working and logs a warning at every bind (`_connect`, `:428-440`).
- **Injection and anonymous bind.** Filter values are escaped with `ldap3.utils.conv.escape_filter_chars` (`:396-398`); an empty password is refused before it reaches the wire because RFC 4513 treats it as an unauthenticated bind (`:686-692`).
- **Identity match.** The directory entry must match the local row by DN, then username, then e-mail; otherwise the login fails (`_identity_matches`, `backend/veyrs/api/v1/auth.py:397-412`).
- **Roles.** `group_role_map` translates directory groups to VEYRS roles. Directory-derived grants carry `origin="directory"`, are estate-wide, and are reconciled at login when `sync_roles_on_login` is on; manual grants are never touched (`_sync_directory_roles`, `backend/veyrs/api/v1/auth.py:191-234`).
- **Without an organization** in the request, a typed password reaches a directory or RADIUS server only when it can belong to one organization: every matching account is in the same one, or (for just-in-time provisioning) the installation has a single active organization. An identifier that exists in several organizations is compared with the local passwords only; people who sign in through a directory name their organization.
- **Who may map roles.** Saving a new `group_role_map` entry or a new `default_role_slugs` role that carries permissions the caller does not hold is refused with 403 (`_cap_role_mapping`, `backend/veyrs/api/v1/admin.py`); entries already saved do not block saving other settings. The same holds for OIDC and for the RADIUS `value_role_map`.
- **Just-in-time provisioning** is off by default. When on, the first successful bind creates an account with no password and with `default_role_slugs` (default empty), so the person can sign in and read nothing until granted (`_provision_from_directory`, `backend/veyrs/api/v1/auth.py:254-314`).
- **Bind password storage.** The service account password is stored encrypted (`organizations.settings.ldap.bind_password_enc`); if it cannot be decrypted the bind is refused instead of falling back to anonymous (`ldap_auth.py:152-163`).

## RADIUS

Implemented in `backend/veyrs/services/radius_auth.py`.

- **Message-Authenticator is mandatory.** It is sent first in every Access-Request and **required on every answer**; an answer without it, or with a wrong one, is refused (Blast-RADIUS mitigation, `radius_auth.py:27,133,159-184`). The setting is reported as "required (not configurable)" (`:286`).
- **Shared secret.** Stored encrypted; the response authenticator and the Message-Authenticator are compared in constant time (`:173-184`). RADIUS itself uses MD5 and UDP; protect the path between VEYRS and the server on the network.
- **Access-Challenge.** A challenge is stored in Redis with a random id, short TTL, single use, bound to the user id (`save_challenge`, `radius_auth.py:377-397`). The client repeats `POST /auth/login` with `radius_challenge` and the response code in `mfa_code`. When RADIUS answers the challenge, VEYRS does not ask for its own second factor (`radius_second_factor`, `backend/veyrs/api/v1/auth.py:561-575`). With no Redis, the challenge fails closed (`_radius_outcome`, `:378-386`).
- **Roles** can be mapped from reply attributes (`radius_auth.py:362`), reconciled like directory roles.

## OIDC single sign-on

Implemented in `backend/veyrs/services/oidc_auth.py` and `backend/veyrs/api/v1/auth.py:1618-1815`. Authorization-code flow only.

| Step | Endpoint | What happens |
|---|---|---|
| 0 | `GET /auth/sso` | Returns `{"available": true/false}` only, so tenants cannot be enumerated (`auth.py:1586-1593`) |
| 1 | `GET /auth/oidc/{org_slug}/start` | Discovery, then a redirect URL with random `state`, `nonce`, PKCE `code_challenge` (S256). Flow data goes to Redis for 600 s. The response also sets the cookie `veyrs_oidc_bind` (random binder, `HttpOnly`, `SameSite=Lax`, `Secure` in production, path `/api/v1/auth/oidc`, 600 s); the flow stores its SHA-256. Unknown and unconfigured organizations answer the same 404. |
| 2 | `GET /auth/oidc/callback` | `state` is single-use (deleted on read). The flow is refused unless the browser presents the matching binder cookie (login CSRF, R-11). The code is exchanged with the client secret and `code_verifier`; the ID token is verified for signature (RS/PS/ES families only), issuer, audience, `at_hash` and `nonce`; optionally the `amr` claim must show a second factor (`require_mfa_amr`) |
| 3 | callback continues | The e-mail claim must be present and `email_verified` must be present **and true** (R-10); the organization must be active; superusers, inactive users and **locked** users are refused (R-12); roles are mapped from `groups_claim` through `group_role_map` |
| 4 | `POST /auth/oidc/exchange` | The browser returns with a one-time handoff (60 s, single use, bound to the same binder cookie) and receives the normal token pair; a user locked or an organization disabled in the meantime is refused; the lock counters are not reset; audit reason `auth:sso` |

Configuration constraints: issuer and endpoints must be `https`; the redirect URI must be `https://<host>/api/v1/auth/oidc/callback` (`oidc_auth.py` `validate`). The identity provider must send `email_verified: true` (Microsoft Entra ID does not by default: add the optional claim or the flow is refused). JIT provisioning (`jit_provisioning`) creates a password-less account on first sign-in. Organization MFA policy and SSO (SEC-04): when the organization (or the account) requires a second factor, an SSO sign-in whose ID token reports none in `amr` is treated like a password sign-in: an account without a VEYRS factor gets the enrolment-only token and must enroll (it is not locked out), an enrolled account must also give its VEYRS code (`POST /auth/oidc/exchange` answers 401 `mfa_required`, then accepts the same hand-off once more with `mfa_code`; a wrong code spends it). An `amr` second factor is accepted as is. Such sessions are recorded as `sso_mfa`; an `sso` session without one ends at its next refresh once the organization requires MFA and the account has no factor (`oidc_exchange`, `backend/veyrs/api/v1/auth.py`). `require_mfa_amr` goes further and refuses an ID token without an `amr` second factor at the callback.

## MFA

MFA is opt-in per user unless the organization requires it (since 0.41.0, R-07): `PUT /api/v1/mfa-policy {"require_mfa": true}` (`settings:admin`, `backend/veyrs/services/mfa_policy.py`), or an administrator requires it for one account (`users.mfa_required`, since 0.51.0; `required_for`, `mfa_policy.py:46-53`). Since 0.52.0 the same call takes `methods`: the organization chooses which of authenticator app, e-mail code and Telegram code people may set up (a disabled method answers 409 `mfa_method_disabled` at enrolment; accounts already using it keep signing in with it; at least one deliverable method must stay on; `allowed_methods`, `mfa_policy.py:64-76`). The requirement applies to local, directory and RADIUS password logins that were not already second-factored by RADIUS, platform administrators included, and since 0.93.0 to SSO sign-ins whose ID token reports no second factor (see OIDC single sign-on).

With the policy on, an account without a factor still signs in with its password, but receives an **enrolment-only** access token (`scp: mfa_enroll`, 15 minutes, `mfa_enrollment_required: true`, no refresh token, no permission). It reaches only `/auth/me`, `/auth/mfa`, `/auth/mfa/enroll`, `/auth/mfa/send-code`, `/auth/mfa/activate` and `/auth/logout`; anything else answers `403 {"error": "mfa_enrollment_required"}`. `POST /auth/mfa/activate` then also returns a normal token pair in `tokens`. Nobody is locked out of enrolling. Password-only sessions that predate the policy are refused at their next refresh, so they pass through enrolment too.

| Method | How the code is produced | Storage | Source |
|---|---|---|---|
| `totp` | Authenticator app, RFC 6238, SHA-1, 6 digits, 30 s, window +/- 1 step, secret 160 bits; each accepted step is stored in `mfa_last_step` so a code cannot be replayed | Secret encrypted with the Fernet envelope (`security/secrets.py`) | `backend/veyrs/security/mfa.py` |
| `email` | 6-digit code mailed to the account address through `VEYRS_SMTP_*`; offered only if SMTP is configured | SHA-256 of `user_id:code` in Redis, TTL `VEYRS_MFA_CODE_TTL` (default 300 s, 60-900, `config.py:199`) | `issue`, `check`: `backend/veyrs/security/mfa_delivery.py:278-342` |
| `telegram` | Same code through a bot; chat id registered at enrolment; offered only if `VEYRS_TELEGRAM_BOT_TOKEN` is set | as above | same |
| recovery codes | 10 single-use codes `xxxx-xxxx-xxxx` shown once at activation | SHA-256 of the normalised code in `users.mfa_recovery_codes`; accepted in place of any method | `mfa_delivery.py:343-375` |

Behaviour that matters:

- **Code is sent only after the password verified**, so nobody can make VEYRS message a person by typing their address (`auth.py:612-633`). Sending is throttled to one per 30 s and six per 15 minutes per account (`mfa_delivery.py:53-55`).
- **Five wrong guesses burn a delivered code** and every wrong code also spends the shared lockout budget. The guesses are counted with an atomic Redis `INCR` before the comparison, so parallel guesses cannot exceed five (R-26, `mfa_delivery.check`).
- **Fail closed.** A user with MFA enabled whose TOTP secret cannot be decrypted (key rotated) cannot sign in by TOTP; only a recovery code works. With no Redis, delivered codes cannot be issued or checked and the login fails (`auth.py:635-649`, `_send_or_explain` `:1230-1247`).
- **Enrolment is three steps** so nobody locks themselves out: `POST /auth/mfa/enroll` (picks a method; an account with a local password gives `current_password`, a wrong one is charged to the lockout budget, except during forced enrolment, which follows the password sign-in directly; `GET /auth/mfa` says so in `password_required`), `POST /auth/mfa/activate` (proves the factor works and returns the recovery codes), then it is enforced at login. Disabling (`POST /auth/mfa/disable`) and replacing recovery codes (`POST /auth/mfa/recovery-codes`) need the password **and** a valid code (`auth.py:1411-1585`). A federated user without a local password therefore cannot disable MFA through the API, but enrolls without a password. None of the `/auth/mfa*` routes accepts an API key.
- **Operator recovery** when every factor is lost: `veyrs mfa-reset --email <address> --reason "<text>"` turns MFA off, ends every session of the account and records the reason in the audit trail; `veyrs mfa-setup`, `veyrs mfa-test` and `veyrs unlock` are the other operator commands (`backend/veyrs/services/mfa_admin.py`). Run them on the host as the application user, in `/opt/veyrs`, with the environment from `.env`.

## Tokens and sessions

| Item | Behaviour | Source |
|---|---|---|
| Access JWT | Claims `sub`, `org`, `perms`, `su`, `aud=veyrs:access`, `iss=<app name>`, `iat`, `exp`, `jti`, `tv` (token version) and, for an enrolment-only token, `scp=mfa_enroll`; signed HS256 (or HS384/HS512) with `VEYRS_SECRET_KEY`; lifetime `VEYRS_ACCESS_TOKEN_MINUTES` (code default 30; the `.env` written by `install.sh` sets 60) | `backend/veyrs/security/auth.py` (`create_access_token`) |
| What a request trusts from the JWT | `sub`, `org`, `tv` and `scp` only; user state and permissions are re-read from the database. `perms` and `su` are written into every token but no server code reads them for a decision: they are informational for clients. `tv` must equal `users.token_version` (a token without `tv`, issued before 0.41.0, reads as 0); an unknown `scp` is refused | `backend/veyrs/security/deps.py` (`_principal_from_jwt`) |
| Ending sessions | `security.auth.end_sessions` bumps `users.token_version` (every older access token is refused from the next request; the user row is read anyway, so no extra query) and revokes every refresh token. Called by logout, own password change, password reset by code, `veyrs mfa-reset`, and by the administrator actions set password, require password change, deactivate (`update_user`) and delete user (`backend/veyrs/api/v1/admin.py`). Not by an automatic lockout | `backend/veyrs/security/auth.py` |
| Refresh token | `VEYRS_REFRESH_TOKEN_DAYS` (default 14); one-time use; the old row is revoked and a new one issued. The row is locked while it is used, so of two simultaneous refreshes with one token the second counts as reuse. Refused for a deleted or inactive user, a disabled organization, and a password-only session of an account that its organization now requires to have MFA | `backend/veyrs/api/v1/auth.py` (`refresh`) |
| Reuse detection | Each sign-in starts its own family (random `family_id`); rotation keeps it. Presenting an already-revoked refresh token revokes that family only, so the person's other devices stay signed in. Tokens from before 0.41.0 carry `family_id = user.id` and age out | `backend/veyrs/api/v1/auth.py` (`_issue`, `refresh`) |
| Logout | Signs out everywhere: every refresh token revoked and every access token voided | `backend/veyrs/api/v1/auth.py` (`logout`) |
| Password change | Same as logout | `backend/veyrs/api/v1/auth.py` (`change_password`) |
| Disabled user or organization | Takes effect on the next request, because state is re-read on every call; deactivation also ends sessions, so reactivating the account does not revive them | `backend/veyrs/security/deps.py`, `backend/veyrs/api/v1/admin.py` |
| Client storage | The console keeps both tokens in browser `localStorage` | `frontend/console/app.js:16-26` |

## API keys

- Created by a principal holding `apikey:write` through `POST /api/v1/api-keys`; the clear key is returned **once**. A key covers the whole estate, so a creator limited to some teams is refused (403). A key can never carry scopes beyond the creator's own permissions unless the creator is a superuser (`create_api_key`, `backend/veyrs/api/v1/admin.py:1464-1508`).
- Only the Argon2id hash of the secret and the 8-hex-character prefix are stored; verification is a prefix lookup followed by one hash check (`backend/veyrs/security/auth.py:171-199`).
- Expiry (SEC-03): a key lives at most 365 days (`API_KEY_MAX_DAYS`); `expires_in_days: null` gets the 365-day maximum and a longer value answers 422, unless the organization's API key policy allows keys without expiry (`GET`/`PUT /api/v1/api-key-policy`, `settings:admin`, audited; `admin.py:1455-1491,1522-1530`). Keys issued without expiry before this rule keep working and show no expiry in the key list: review and revoke them there.
- Revocation (`DELETE /api/v1/api-keys/{key_id}`, `apikey:delete`) sets `revoked_at` (`revoke_api_key`, `admin.py:1552-1562`); `last_used_at` is written on use (`_principal_from_api_key`, `deps.py:199-224`).
- A key acts for its creator (SEC-03): on every request it is refused when the creator is deactivated, deleted or moved to another organization, or the organization is inactive, and its permissions are its expanded scopes intersected with the creator's current permissions (no intersection for a superuser creator). An API key principal is never superuser and is never narrowed by team scope (`_principal_from_api_key`, `deps.py:199-234`).
- API key requests are rate-limited per key once the key has verified in that worker process; until then, and for keys that never verify, per client address (`ratelimit.py` `_identity`, R-14).

## Execution agents

- Token `veyrsagent_<prefix>_<secret>` (prefix 10 hex characters), Argon2id-hashed secret, in the `X-Agent-Token` header rather than `Authorization` so proxy and log scrubbers can treat the two differently (`security/auth.py:201-212`, `security/agent_auth.py:1-22`).
- An agent has no permission set and can reach only `/api/v1/agents/self/*`: heartbeat, claim work, stream events, extend a lease, submit a result, report failure, post inventory, and the SATOM link's nuclei consent report (`/self/satom`, 0.92.0) (`backend/veyrs/api/v1/agents.py:247-483`).
- A disabled agent gets `403` (valid credential, switched off) rather than `401` so it can tell "rotate" from "stopped" (`agent_auth.py:51-60`).
- The tenant is bound immediately after authentication (`agent_auth.py:49`).
- The job lease token travels in the `X-Agent-Lease` header only (`security/agent_auth.py` `lease_token`); the old `?lease_token=` query parameter, which put the token in proxy access logs, is no longer read (SEC-10).

## Operator commands that touch authentication

| Task | Command (host, in `/opt/veyrs`, application user, environment loaded) |
|---|---|
| Create the first organization and administrator | `python -m veyrs bootstrap --org <slug> --email <address> --superuser` (omit the password to be prompted; avoid `--password`, which is visible in `ps`) |
| Grant or revoke platform administration | `python -m veyrs platform-admin --email <address> [--revoke]` (refuses to revoke the last one; audited) |
| Reset MFA for a locked-out user | `python -m veyrs mfa-reset --email <address> --reason "<text>"` |
| Lift a sign-in lockout | `python -m veyrs unlock --email <address> --reason "<text>"` |
| Generate an encryption key | `python -m veyrs keygen` |

Sources: `backend/veyrs/cli.py:440-524,788-835`, `backend/veyrs/services/mfa_admin.py`. See [hardening.md](hardening.md) for how to verify the settings that govern authentication.
