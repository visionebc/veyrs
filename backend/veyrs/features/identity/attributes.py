"""Directory vocabulary: attribute allow/deny lists, userAccountControl bits, time formats.

Every value here comes from the published Active Directory schema and the
Microsoft Graph v1.0 resource documentation (userAccountControl flags,
trustDirection/trustAttributes bits, well-known RIDs, built-in role template
ids). Written from those documents, not from any other tool.
"""
from __future__ import annotations

import datetime as dt
import re
from typing import Any

UTC = dt.timezone.utc

#: Attributes that hold a credential, a hash or a recoverable secret. They are
#: never requested; if a server returns one anyway it is dropped here.
SECRET_ATTRIBUTES = frozenset(a.lower() for a in (
    "unicodePwd", "userPassword", "ntPwdHistory", "lmPwdHistory", "dBCSPwd",
    "supplementalCredentials", "msDS-ManagedPassword", "msDS-ManagedPasswordId",
    "msDS-ManagedPasswordPreviousId", "ms-Mcs-AdmPwd", "ms-Mcs-AdmPwdExpirationTime",
    "msLAPS-Password", "msLAPS-EncryptedPassword", "msLAPS-EncryptedPasswordHistory",
    "msLAPS-EncryptedDSRMPassword", "msLAPS-EncryptedDSRMPasswordHistory",
    "msDS-KeyCredentialLink", "unixUserPassword", "sambaNTPassword", "sambaLMPassword",
    "msFVE-RecoveryPassword", "msTPM-OwnerInformation", "trustAuthIncoming",
    "trustAuthOutgoing", "currentValue", "priorValue", "initialAuthIncoming",
    "initialAuthOutgoing", "pwdHistory", "authPassword",
    # Graph credential payloads
    "secretText", "hint", "key", "customKeyIdentifier", "passwordProfile",
))

AD_USER_ATTRIBUTES = (
    "distinguishedName", "objectClass", "sAMAccountName", "userPrincipalName", "displayName",
    "cn", "name", "objectSid", "userAccountControl", "lastLogonTimestamp", "pwdLastSet",
    "whenCreated", "adminCount", "memberOf", "servicePrincipalName", "msDS-AllowedToDelegateTo",
    "msDS-AllowedToActOnBehalfOfOtherIdentity", "mail", "title", "department",
    "primaryGroupID", "accountExpires", "dNSHostName", "managedBy", "operatingSystem",
    "msDS-SupportedEncryptionTypes",
)
AD_GROUP_ATTRIBUTES = (
    "distinguishedName", "objectClass", "sAMAccountName", "cn", "name", "objectSid", "member",
    "memberOf", "adminCount", "groupType", "managedBy", "whenCreated",
)
AD_DOMAIN_ATTRIBUTES = (
    "distinguishedName", "name", "minPwdLength", "pwdProperties", "lockoutThreshold",
    "maxPwdAge", "minPwdAge", "pwdHistoryLength", "lockoutDuration",
)
AD_PSO_ATTRIBUTES = (
    "distinguishedName", "cn", "name", "msDS-MinimumPasswordLength",
    "msDS-PasswordComplexityEnabled", "msDS-LockoutThreshold", "msDS-PasswordSettingsPrecedence",
    "msDS-MaximumPasswordAge", "msDS-PasswordHistoryLength", "msDS-PSOAppliesTo",
    "msDS-PasswordReversibleEncryptionEnabled",
)
AD_TRUST_ATTRIBUTES = (
    "distinguishedName", "cn", "name", "trustPartner", "trustDirection", "trustType",
    "trustAttributes", "flatName", "whenCreated",
)
LDAP_USER_ATTRIBUTES = (
    "distinguishedName", "objectClass", "uid", "cn", "displayName", "mail", "memberOf",
    "createTimestamp", "pwdChangedTime", "shadowExpire", "loginShell", "nsAccountLock",
    "pwdAccountLockedTime", "title", "uidNumber",
)
LDAP_GROUP_ATTRIBUTES = (
    "distinguishedName", "objectClass", "cn", "member", "uniqueMember", "memberUid",
    "memberOf", "gidNumber",
)
#: Copied into `IdentityPrincipal.attributes` (nothing else is).
KEPT_ATTRIBUTES = ("mail", "title", "department", "dNSHostName", "managedBy",
                   "operatingSystem", "primaryGroupID", "groupType", "loginShell",
                   "msDS-SupportedEncryptionTypes")

# --- userAccountControl ([MS-ADTS] 2.2.16) --------------------------------
UAC_FLAGS = {
    0x0001: "SCRIPT", 0x0002: "ACCOUNTDISABLE", 0x0008: "HOMEDIR_REQUIRED",
    0x0010: "LOCKOUT", 0x0020: "PASSWD_NOTREQD", 0x0040: "PASSWD_CANT_CHANGE",
    0x0080: "ENCRYPTED_TEXT_PWD_ALLOWED", 0x0100: "TEMP_DUPLICATE_ACCOUNT",
    0x0200: "NORMAL_ACCOUNT", 0x0800: "INTERDOMAIN_TRUST_ACCOUNT",
    0x1000: "WORKSTATION_TRUST_ACCOUNT", 0x2000: "SERVER_TRUST_ACCOUNT",
    0x10000: "DONT_EXPIRE_PASSWORD", 0x20000: "MNS_LOGON_ACCOUNT",
    0x40000: "SMARTCARD_REQUIRED", 0x80000: "TRUSTED_FOR_DELEGATION",
    0x100000: "NOT_DELEGATED", 0x200000: "USE_DES_KEY_ONLY", 0x400000: "DONT_REQ_PREAUTH",
    0x800000: "PASSWORD_EXPIRED", 0x1000000: "TRUSTED_TO_AUTH_FOR_DELEGATION",
    0x4000000: "PARTIAL_SECRETS_ACCOUNT",
}


def decode_uac(value: Any) -> list[str]:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return []
    return [name for bit, name in sorted(UAC_FLAGS.items()) if number & bit]


# --- trusts ([MS-ADTS] 6.1.6.7.9 / .12) ------------------------------------
TRUST_DIRECTION = {0: "disabled", 1: "inbound", 2: "outbound", 3: "bidirectional"}
TRUST_TYPE = {1: "downlevel", 2: "uplevel", 3: "mit", 4: "dce", 5: "aad"}
TRUST_ATTRIBUTE_FLAGS = {
    0x1: "NON_TRANSITIVE", 0x2: "UPLEVEL_ONLY", 0x4: "QUARANTINED_DOMAIN",
    0x8: "FOREST_TRANSITIVE", 0x10: "CROSS_ORGANIZATION", 0x20: "WITHIN_FOREST",
    0x40: "TREAT_AS_EXTERNAL", 0x80: "USES_RC4_ENCRYPTION", 0x200: "CROSS_ORGANIZATION_NO_TGT_DELEGATION",
    0x800: "CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION", 0x400: "PIM_TRUST",
}


def decode_bits(value: Any, table: dict[int, str]) -> list[str]:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return []
    return [name for bit, name in sorted(table.items()) if number & bit]


# --- privileged groups and roles ------------------------------------------
#: Well-known RIDs of tier-0 / highly privileged built-in groups.
TIER0_RIDS = {512: "Domain Admins", 516: "Domain Controllers", 518: "Schema Admins",
              519: "Enterprise Admins", 526: "Key Admins", 527: "Enterprise Key Admins",
              544: "Administrators"}
PRIVILEGED_RIDS = {548: "Account Operators", 549: "Server Operators", 550: "Print Operators",
                   551: "Backup Operators", 520: "Group Policy Creator Owners"}
TIER0_GROUP_NAMES = frozenset(n.lower() for n in (
    "Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators", "Key Admins",
    "Enterprise Key Admins"))
PRIVILEGED_GROUP_NAMES = frozenset(n.lower() for n in (
    "Account Operators", "Server Operators", "Print Operators", "Backup Operators",
    "Group Policy Creator Owners", "DnsAdmins", "Remote Desktop Users", "Hyper-V Administrators",
    "Cert Publishers"))
#: Membership of this group is expected for domain controllers (computers).
DC_GROUP_NAMES = frozenset({"domain controllers", "enterprise domain controllers",
                            "read-only domain controllers"})

#: Entra built-in roles (displayName, from the Graph role documentation).
ENTRA_TIER0_ROLES = frozenset(n.lower() for n in (
    "Global Administrator", "Privileged Role Administrator",
    "Privileged Authentication Administrator", "Hybrid Identity Administrator",
    "Partner Tier2 Support"))
ENTRA_PRIVILEGED_ROLES = frozenset(n.lower() for n in (
    "Security Administrator", "Exchange Administrator", "SharePoint Administrator",
    "User Administrator", "Application Administrator", "Cloud Application Administrator",
    "Conditional Access Administrator", "Authentication Administrator", "Intune Administrator",
    "Helpdesk Administrator", "Password Administrator", "Groups Administrator",
    "Authentication Policy Administrator", "Cloud Device Administrator",
    "Directory Writers", "Domain Name Administrator", "External Identity Provider Administrator",
    "Teams Administrator", "Windows 365 Administrator", "Azure DevOps Administrator"))
#: Template ids of the two roles whose display name may be localized away.
GLOBAL_ADMIN_TEMPLATE = "62e90394-69f5-4237-9190-012177145e10"
PRIVILEGED_ROLE_ADMIN_TEMPLATE = "e8611ab8-c189-46e8-94e1-60213ab1f814"

SERVICE_ACCOUNT_NAME = re.compile(r"^(svc|srv|sa|service|app|sql|task)[-_.]|[-_.](svc|service)$",
                                  re.I)


# --- times -------------------------------------------------------------------
_FILETIME_EPOCH = dt.datetime(1601, 1, 1, tzinfo=UTC)
_NEVER = 0x7FFFFFFFFFFFFFFF


def to_datetime(value: Any) -> dt.datetime | None:
    """FILETIME integer, an ldap3-formatted datetime, generalized time or ISO 8601."""
    if value is None or value == "" or value == []:
        return None
    if isinstance(value, (list, tuple)):
        return to_datetime(value[0]) if value else None
    if isinstance(value, dt.datetime):
        moment = value if value.tzinfo else value.replace(tzinfo=UTC)
        return None if moment.year <= 1601 or moment.year >= 9999 else moment.astimezone(UTC)
    if isinstance(value, int) or (isinstance(value, str) and value.strip().lstrip("-").isdigit()
                                  and len(value.strip()) > 14):
        number = int(value)
        if number <= 0 or number >= _NEVER:
            return None
        try:
            return _FILETIME_EPOCH + dt.timedelta(microseconds=number // 10)
        except OverflowError:
            return None
    text = str(value).strip()
    match = re.fullmatch(r"(\d{14})(?:\.\d+)?Z", text)
    if match:
        return dt.datetime.strptime(match.group(1), "%Y%m%d%H%M%S").replace(tzinfo=UTC)
    try:
        moment = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return to_datetime(moment)


def interval_days(value: Any) -> float | None:
    """AD stores policy ages as negative 100-ns intervals (or a timedelta via ldap3)."""
    if value is None or value == []:
        return None
    if isinstance(value, (list, tuple)):
        return interval_days(value[0]) if value else None
    if isinstance(value, dt.timedelta):
        return abs(value.total_seconds()) / 86400
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    if number in (0, -_NEVER - 1) or abs(number) >= _NEVER:
        return 0.0
    return abs(number) / 10_000_000 / 86400


def first(value: Any) -> Any:
    if isinstance(value, (list, tuple)):
        return value[0] if value else None
    return value


def as_list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [v for v in value if v not in (None, "")]
    return [value]


def as_int(value: Any, default: int | None = None) -> int | None:
    value = first(value)
    if isinstance(value, bool):
        return int(value)
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def as_bool(value: Any) -> bool | None:
    value = first(value)
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return value
    return str(value).strip().upper() in ("TRUE", "1", "YES")


def rid_of(sid: str | None) -> int | None:
    if not sid or not str(sid).startswith("S-1-"):
        return None
    try:
        return int(str(sid).rsplit("-", 1)[1])
    except (ValueError, IndexError):
        return None


def sanitize(attributes: dict[str, Any]) -> dict[str, Any]:
    """Drop every secret-bearing attribute (case-insensitive), whatever the server sent."""
    return {k: v for k, v in attributes.items() if str(k).lower() not in SECRET_ATTRIBUTES}


def kept(attributes: dict[str, Any]) -> dict[str, Any]:
    """The non-secret, display-only attributes stored on the principal."""
    lower = {str(k).lower(): v for k, v in sanitize(attributes).items()}
    out: dict[str, Any] = {}
    for name in KEPT_ATTRIBUTES:
        value = lower.get(name.lower())
        if value in (None, "", []):
            continue
        value = first(value) if not isinstance(value, str) else value
        out[name] = value if isinstance(value, (int, float, bool)) else str(value)[:400]
    return out


def cn_of(dn: str | None) -> str | None:
    if not dn:
        return None
    match = re.match(r"\s*(?:CN|OU|UID)=((?:\\.|[^,])+)", str(dn), re.I)
    return match.group(1).replace("\\", "") if match else None
