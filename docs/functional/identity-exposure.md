---
title: Identity exposure
purpose: Describe the identity-exposure module - read-only collection from Active Directory, generic LDAP and Entra ID, privilege resolution through nested groups and roles, the detections, the explainable exposure score and the public privileged_principals contract.
scope: The optional module `identity` (feature package backend/veyrs/features/identity, API tag "identity exposure" under /identity, the job identity.collect, console module identity.js). Attack-path analysis consumes its privileged_principals function but is a separate module.
version: 0.91.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/features/identity/__init__.py, backend/veyrs/features/identity/models.py, backend/veyrs/features/identity/attributes.py, backend/veyrs/features/identity/ldap_collector.py, backend/veyrs/features/identity/graph_collector.py, backend/veyrs/features/identity/analysis.py, backend/veyrs/features/identity/service.py, backend/veyrs/features/identity/api.py, backend/veyrs/features/identity/jobs.py, frontend/console/modules/identity.js, tests/test_mod_identity_collect.py, tests/test_mod_identity_api.py]
related: [functional/README.md, functional/modules.md, functional/attack-paths.md]
---

# Identity exposure

The `identity` module (name "Identity exposure", domain "Exposure Management",
**off by default**, `features/identity/__init__.py:15-34`) reads directories with a **read-only** account, works out
who is privileged and why, raises detections for the classic identity
weaknesses and scores every principal. It never writes to a directory and it
never requests or stores a password, a hash or any other secret of a principal.

## Directories

A directory (`identity_directories`) is one of:

| Kind | Source | Credential (write-only, sealed by `security.secrets`) |
|---|---|---|
| `ad` | Active Directory over LDAP/LDAPS/StartTLS (ldap3) | bind password of a read-only account |
| `ldap` | generic LDAP (OpenLDAP, 389-ds; inetOrgPerson / groupOfNames / posixGroup) | bind password |
| `entra` | Entra ID through Microsoft Graph v1.0, client credentials | client secret of an app registration |

Configuration (`config`, validated; unknown keys refused): `host`, `port`,
`use_ssl` or `start_tls`, `verify_certificate`, `base_dn`, `bind_dn`,
`timeout_seconds`, `page_size`, `max_objects` (AD/LDAP); `tenant_id`,
`client_id`, `cloud` (`global`, `usgov`, `china`), `max_pages`, `max_objects`
(Entra). Analysis settings for every kind: `inactive_days` (90),
`min_password_length` (12), `max_trusts` (3), `global_admin_limit` (5),
`credential_warning_days` (30), `credential_max_lifetime_days` (730),
`deep_nesting_depth` (3), `stale_password_days` (365) (defaults at
`features/identity/analysis.py:26-33`), `privileged_groups`
(extra group names that count as privileged), `admin_group_pattern` (a regular
expression with a `(?P<host>...)` group, e.g. `^adm-(?P<host>.+)$`).
`collect_interval_hours` (24, 0-720; 0 = manual) drives the `identity.collect` job.

The credential is accepted on create/update and never returned: responses carry
`secret_set` only. A collection error is stored with the credential replaced by
`[redacted]`.

### Required permissions in the directory

* **AD / LDAP:** a normal domain user is enough (read access to users, groups,
  computers, the domain object, `CN=Password Settings Container,CN=System` for
  PSOs and `CN=System` for trusts). The connection is opened `read_only=True`.
  TLS verifies against the public roots plus the installation's private CAs
  (`trust_store.ca_data()` passed as `ca_certs_data`).
* **Entra ID:** an app registration with the READ application permissions
  User.Read.All, Group.Read.All, Directory.Read.All, RoleManagement.Read.Directory,
  Policy.Read.All, Application.Read.All and (for sign-in activity, needs P1)
  AuditLog.Read.All. Only GET requests are sent; `@odata.nextLink` is followed
  only on the Graph origin; every base URL passes `net_guard.check_url`.

## What is collected

**AD:** users, computers and groups (`member` and `memberOf`, nested
membership resolved in Python, cycle-safe), foreign security principals that
appear as members, `userAccountControl` decoded, `lastLogonTimestamp`,
`pwdLastSet`, `whenCreated` (FILETIME, generalized time or the ldap3-formatted
datetime), `adminCount`, `servicePrincipalName`, `msDS-AllowedToDelegateTo`,
presence of `msDS-AllowedToActOnBehalfOfOtherIdentity` (RBCD), `dNSHostName`,
`managedBy`; the domain password policy (`minPwdLength`, `pwdProperties`
complexity and reversible-encryption bits, `lockoutThreshold`, ages, history);
fine-grained password policies (`msDS-PasswordSettings`); trusts
(`trustedDomain`: partner, direction, type, attribute bits, transitivity,
SID filtering).

**LDAP:** users and groups (`member`, `uniqueMember`, `memberUid`), lock state
(`nsAccountLock`, `pwdAccountLockedTime`), `pwdChangedTime`. LDAP has no
sign-in time, so inactivity is never claimed for it.

**Entra ID:** users (with `signInActivity` when readable, otherwise without it),
groups, members of role-assignable groups and of groups that hold a role,
service principals, app registrations (credential metadata only), active
directory-role members, PIM-eligible role assignments
(`roleEligibilityScheduleInstances`), conditional-access policies.

An optional surface that answers 400/401/403/404 is recorded in
`availability` (`signInActivity`, `applications`, `pim`, `conditionalAccess`)
as not available; the collection still succeeds. A search that hits
`max_objects` makes the collection `partial` with a warning.

### Never stored

The collectors request an explicit attribute allowlist (never `*`) and drop the
denylist again on whatever the server returns: `unicodePwd`, `userPassword`,
`ntPwdHistory`, `lmPwdHistory`, `dBCSPwd`, `supplementalCredentials`, the
`msDS-ManagedPassword*` (gMSA) attributes, `ms-Mcs-AdmPwd` and every
`msLAPS-*Password*` attribute, `msDS-KeyCredentialLink`, trust secrets
(`trustAuthIncoming/Outgoing`) and, from Graph, `secretText`, `hint`, `key`.
Only a small display allowlist (`mail`, `title`, `department`, `dNSHostName`,
`managedBy`, `operatingSystem`, ...) is kept on a principal; `description` is
deliberately not kept (it is where administrators leave passwords). Application
credentials are kept as key id, display name, type, start and end.

## Privilege

A principal is privileged because it is, directly, through nested groups or as
PIM-eligible, a member of a privileged group or role. The reason names the
group and the path (`member of Domain Admins (via Nested L2 > Tier0 Ops)`).

* **Tier 0:** Domain Admins (RID 512), Enterprise Admins (519), Schema Admins
  (518), Administrators (544), Key Admins (526), Enterprise Key Admins (527),
  the domain-controller groups (members are reported as "domain controller");
  Entra Global Administrator, Privileged Role Administrator, Privileged
  Authentication Administrator, Hybrid Identity Administrator.
* **Privileged:** Account/Server/Print/Backup Operators, Group Policy Creator
  Owners, DnsAdmins and similar; every other Entra "...Administrator" role;
  the configured `privileged_groups`.

`adminCount=1` alone is **not** privilege (AdminSDHolder never clears it): it is
reported as `stale_admin_count`. An app registration inherits the privilege of
its service principal. A principal is a **service account** when it is a
service principal or application, a user with an SPN (krbtgt excluded) or a
user named like one (`svc_`, `srv-`, `sa.`, `...-svc`).

## Detections

Stored in `identity_detections`, one per directory and `dedupe_key`
(`<kind>:<subject>`). A later collection updates them; one no longer seen
becomes `auto_resolved`; a resolved one seen again is reopened (with a note);
`accepted` (needs a reason) stays accepted.

| Kind | Severity |
|---|---|
| `kerberoastable` (enabled user with SPN) | high, critical when privileged |
| `asrep_roastable` (DONT_REQ_PREAUTH) | high, critical when privileged |
| `password_never_expires` | medium, high when privileged |
| `password_not_required`, `reversible_encryption` | high |
| `des_only` | medium |
| `unconstrained_delegation` (not on domain controllers) | critical |
| `protocol_transition_delegation` | high |
| `rbcd_configured` | medium |
| `stale_admin_count` | low |
| `inactive_account` (no sign-in for `inactive_days`; never signed in counts from creation) | low, high when privileged |
| `excessive_privileges` (two or more independent tier-0 memberships; more than `global_admin_limit` standing Global Administrators) | high / medium |
| `deep_nesting` (tier-0 only through `deep_nesting_depth`+ levels) | medium |
| `privileged_service_account` | high |
| `nested_privileged_group` (non-built-in group nested in a tier-0 group) | medium |
| `computer_in_privileged_group`, `foreign_principal_in_privileged_group`, `guest_privileged` | high |
| `disabled_in_privileged_group` | medium |
| `weak_password_policy` (domain or PSO: length below `min_password_length`, no complexity, no lockout, reversible encryption) | high / medium |
| `excessive_trust` (bidirectional transitive outside the forest; SID filtering off on an inbound trust; more than `max_trusts`) | medium / high / low |
| `no_mfa_policy` (no enabled CA policy requiring MFA or an authentication strength for all users and apps) | high |
| `legacy_auth_allowed` (no enabled CA policy blocking `exchangeActiveSync` and `other`) | high |
| `ca_report_only` (policies exist, none enforced, some in report-only) | medium |
| `permanent_tier0_assignment` (PIM in use, standing Global Administrator) | medium |
| `privileged_app_secret` (privileged service principal or app with a client secret) | high |
| `credential_expired` / `credential_expiring` / `credential_long_lived` | low / medium / medium |

Conditional-access checks run only when the policies were readable; nothing is
claimed about a surface the account could not see.

## Exposure score

0-100 per principal, stored with its explanation (`[{points, reason}]`):
tier-0 +40 or privileged +25, then per detection kind (kerberoastable +15,
AS-REP +15, unconstrained delegation +20, protocol transition +10, resource-based
delegation +5, password not required +15, never expires +10, reversible +10, DES +5, inactive +10, guest
with privilege +15, privileged app with secret +10, deep nesting +5, computer
or foreign principal in a privileged group +10, privileged service account +10,
standing tier-0 +5, several tier-0 memberships +10), password unchanged for
`stale_password_days` +5; capped at 100. A disabled account keeps 30 % (the
reduction is an explanation line of its own; `_POINTS` and `_score`,
`features/identity/analysis.py:440-482`).

## Assets administered

Only from directory data: a computer object is linked to the asset whose FQDN
(or host name) is its `dNSHostName`; the principal in that computer's
`managedBy` administers the asset; members (transitively) of a group matching
`admin_group_pattern` administer the asset named by its `host` group. Nothing
else is inferred.

## API (prefix /identity, tag "identity exposure")

| Method and path | Permission |
|---|---|
| `GET /summary` | identity:read |
| `GET /directories` | identity:read |
| `POST /directories`, `PATCH /directories/{id}`, `DELETE /directories/{id}` | identity:admin (audited `identity.directory.create/update/delete`) |
| `POST /directories/{id}/test` | identity:admin (audited `identity.directory.test`) |
| `POST /directories/{id}/collect` | identity:write (audited `identity.directory.collect`) |
| `GET /principals` (`directory_id`, `kind`, `privileged`, `service_account`, `enabled`, `q`, `min_score`, `sort`, `limit`, `offset`) | identity:read |
| `GET /principals/{id}` (groups, all-level groups with depth and path, members, detections, explanation) | identity:read |
| `GET /privileged` | identity:read |
| `GET /detections` (`status`, `severity`, `kind`, `directory_id`) | identity:read |
| `PATCH /detections/{id}` {status open/resolved/accepted, note} | identity:write (audited `identity.detection.<status>`) |
| `GET /policies` (`directory_id`, `kind`: domain_password, fine_grained_password, conditional_access, trust) | identity:read |

The tag is in `security.scope.REFUSED_TAGS`: a team-restricted identity is
refused, because the directory is an estate-wide inventory with no team owner.

## Job

`identity.collect` (every 900 s): for every active tenant, collects each enabled
directory whose `collect_interval_hours` has elapsed since its last attempt.
One failing directory does not stop the others.

## Tables

All tenant tables (RLS): `identity_directories`, `identity_principals`,
`identity_memberships` (direct edges; `kind` member or eligible),
`identity_policies`, `identity_detections`. A collection is authoritative for
its directory: principals, edges and policies not seen again are removed;
detections keep their history.

## Contract for other modules

```python
from veyrs.features.identity.service import privileged_principals
privileged_principals(session, org_id) -> list[{"id", "directory_id", "kind", "name", "upn",
    "privileged_reasons", "tier0", "exposure_score", "asset_ids", "enabled"}]
```

Users, computers, service principals and applications only (no groups or
roles), highest exposure first. Returns `[]` while the module is off.

## Console

`identity.js` adds "Identity exposure" (overview, principals with detail,
privileged accounts, detections) to the Exposure management group and
"Identity directories" under Settings → Data intake (`registerModule`,
`frontend/console/modules/identity.js:429-443`). The credential field is
write-only. Every page carries the 0.91.0 ⓘ *About this section* help
(`PAGE_HELP` keys `identity`, `identity-principals`, `identity-privileged`,
`identity-detections`, `identity-config`). The console never calls
`GET /identity/policies`: the collected password, trust and conditional-access
policies are API only.
