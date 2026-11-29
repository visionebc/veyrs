"""Privilege, detections and exposure scores from a Snapshot (pure, no database).

Privilege is membership, never inference: a principal is privileged because
it is -- directly or through nested groups -- a member of a tier-0 or
privileged group or directory role, and the reason names the group and the
path. ``adminCount=1`` alone is not privilege (AdminSDHolder never clears it);
it is reported as a stale marker instead.

Every detection carries a stable ``key`` (deduplication per directory), a
severity, a title, a detail and evidence. Every score is the sum of listed
contributions, so "why 72?" always has an answer.
"""
from __future__ import annotations

import collections
import dataclasses
import datetime as dt
from typing import Any

from . import attributes as A
from .snapshot import PrincipalRec, Snapshot

UTC = dt.timezone.utc

DEFAULTS = {
    "inactive_days": 90,
    "min_password_length": 12,
    "max_trusts": 3,
    "global_admin_limit": 5,
    "credential_warning_days": 30,
    "credential_max_lifetime_days": 730,
    "deep_nesting_depth": 3,
    "stale_password_days": 365,
    "privileged_groups": [],
}

SEVERITY_ORDER = ("informational", "low", "medium", "high", "critical")


@dataclasses.dataclass
class Detection:
    key: str
    kind: str
    severity: str
    title: str
    detail: str
    evidence: dict[str, Any]
    principal: str | None = None


@dataclasses.dataclass
class PrincipalResult:
    privileged: bool = False
    tier0: bool = False
    reasons: list[str] = dataclasses.field(default_factory=list)
    service_account: bool = False
    score: float = 0.0
    explanation: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    #: ancestor group external id -> (depth, path of names)
    ancestors: dict[str, tuple[int, list[str]]] = dataclasses.field(default_factory=dict)


@dataclasses.dataclass
class Analysis:
    principals: dict[str, PrincipalResult]
    detections: list[Detection]


def _seed_level(rec: PrincipalRec, extra: set[str]) -> tuple[str | None, str]:
    """('tier0' | 'privileged' | None, label) for a group or role."""
    name = (rec.sam or rec.name or "").lower()
    if rec.kind == "role":
        template = str(rec.attributes.get("role_template") or "")
        if name in A.ENTRA_TIER0_ROLES or template in (A.GLOBAL_ADMIN_TEMPLATE,
                                                      A.PRIVILEGED_ROLE_ADMIN_TEMPLATE):
            return "tier0", rec.name
        if name in A.ENTRA_PRIVILEGED_ROLES or name.endswith("administrator"):
            return "privileged", rec.name
        return None, rec.name
    if rec.kind != "group":
        return None, rec.name
    rid = A.rid_of(rec.sid)
    if rid in A.TIER0_RIDS or name in A.TIER0_GROUP_NAMES:
        return "tier0", rec.name
    if name in A.DC_GROUP_NAMES:
        return "tier0", rec.name
    if rid in A.PRIVILEGED_RIDS or name in A.PRIVILEGED_GROUP_NAMES or name in extra:
        return "privileged", rec.name
    return None, rec.name


def _is_dc_group(rec: PrincipalRec) -> bool:
    return (rec.sam or rec.name or "").lower() in A.DC_GROUP_NAMES or A.rid_of(rec.sid) == 516


def _ancestors(start: str, parents: dict[str, set[str]], snap: Snapshot,
               limit: int = 64) -> dict[str, tuple[int, list[str]]]:
    """Every group above `start` with its depth and the shortest path of names (BFS, cycle-safe)."""
    out: dict[str, tuple[int, list[str]]] = {}
    queue = collections.deque([(start, 0, [])])
    seen = {start}
    while queue:
        node, depth, path = queue.popleft()
        if depth >= limit:
            continue
        for parent in sorted(parents.get(node, ())):
            if parent in seen:
                continue
            seen.add(parent)
            rec = snap.principals.get(parent)
            label = rec.name if rec else (A.cn_of(parent) or parent)
            out[parent] = (depth + 1, path + [label])
            queue.append((parent, depth + 1, path + [label]))
    return out


def is_service_account(rec: PrincipalRec) -> bool:
    if rec.kind in ("service_principal", "application"):
        return True
    if rec.kind != "user":
        return False
    name = rec.sam or rec.name or ""
    if name.lower() == "krbtgt":
        return False
    return bool(rec.spns) or bool(A.SERVICE_ACCOUNT_NAME.search(name))


def analyze(snap: Snapshot, settings: dict[str, Any] | None = None,
            now: dt.datetime | None = None) -> Analysis:
    cfg = {**DEFAULTS, **(settings or {})}
    now = now or dt.datetime.now(UTC)
    extra = {str(g).lower() for g in cfg.get("privileged_groups") or []}

    parents: dict[str, set[str]] = collections.defaultdict(set)
    eligible: dict[str, set[str]] = collections.defaultdict(set)
    children: dict[str, set[str]] = collections.defaultdict(set)
    for group, member, kind in snap.edges:
        if kind == "eligible":
            eligible[member].add(group)
        else:
            parents[member].add(group)
            children[group].add(member)

    seeds = {ext: _seed_level(rec, extra) for ext, rec in snap.principals.items()
             if rec.kind in ("group", "role")}
    seeds = {ext: v for ext, v in seeds.items() if v[0]}

    results: dict[str, PrincipalResult] = {}
    detections: list[Detection] = []

    def det(key, kind, severity, title, detail, evidence=None, principal=None):  # noqa: ANN001,ANN202
        detections.append(Detection(f"{kind}:{key}", kind, severity, title, detail,
                                    evidence or {}, principal))

    # --- privilege -----------------------------------------------------------
    for ext, rec in snap.principals.items():
        res = results[ext] = PrincipalResult()
        res.ancestors = _ancestors(ext, parents, snap)
        tier0_hits = []
        for group, (depth, path) in res.ancestors.items():
            level = seeds.get(group, (None, ""))[0]
            if not level:
                continue
            group_rec = snap.principals.get(group)
            if rec.kind == "computer" and group_rec is not None and _is_dc_group(group_rec):
                res.reasons.append("domain controller")
                res.privileged = res.tier0 = True
                continue
            via = f" (via {' > '.join(path[:-1])})" if depth > 1 else ""
            res.reasons.append(f"member of {path[-1]}{via}")
            res.privileged = True
            if level == "tier0":
                res.tier0 = True
                tier0_hits.append((group, depth, path))
        for role in sorted(eligible.get(ext, ())):
            level = seeds.get(role, (None, ""))[0]
            if level:
                role_rec = snap.principals.get(role)
                res.reasons.append(f"eligible for {role_rec.name if role_rec else role} (PIM)")
                res.privileged = True
                res.tier0 = res.tier0 or level == "tier0"
        if ext in seeds and rec.kind in ("group", "role"):
            res.privileged = True
            res.tier0 = seeds[ext][0] == "tier0"
            res.reasons.insert(0, "privileged group" if rec.kind == "group" else "privileged role")
        res.service_account = is_service_account(rec)
        res.reasons = list(dict.fromkeys(res.reasons))
        # A tier-0 group reached THROUGH another tier-0 group (Domain Admins
        # inside Administrators) is implied by it, not a second membership.
        tier0_names = {snap.principals[g].name for g, v in seeds.items() if v[0] == "tier0"}
        rec_tier0 = [(g, d, p) for g, d, p in tier0_hits if not (set(p[:-1]) & tier0_names)]
        if len({g for g, _d, _p in rec_tier0}) >= 2 and rec.kind in ("user", "service_principal"):
            det(ext, "excessive_privileges", "high", f"{rec.name} holds several tier-0 memberships",
                "A single account is a member of more than one tier-0 group or role; one compromise "
                "grants all of them.",
                {"groups": sorted({p[-1] for _g, _d, p in rec_tier0})}, ext)
        if rec.kind == "user" and rec_tier0 and min(d for _g, d, _p in rec_tier0) >= cfg["deep_nesting_depth"]:
            best = min(rec_tier0, key=lambda t: t[1])
            det(ext, "deep_nesting", "medium", f"{rec.name} reaches tier-0 through deep nesting",
                f"Tier-0 membership arrives through {best[1]} levels of nested groups, which hides it "
                "from anyone reviewing the tier-0 group itself.", {"path": best[2]}, ext)

    # Application registrations inherit the privilege of their service principal.
    sp_by_app = {rec.attributes.get("app_id"): ext for ext, rec in snap.principals.items()
                 if rec.kind == "service_principal" and rec.attributes.get("app_id")}
    for ext, rec in snap.principals.items():
        if rec.kind == "application":
            sp = sp_by_app.get(rec.attributes.get("app_id"))
            if sp and results[sp].privileged:
                results[ext].privileged = True
                results[ext].tier0 = results[sp].tier0
                results[ext].reasons.append(f"service principal {snap.principals[sp].name} is privileged")

    # --- per-principal weaknesses ----------------------------------------
    for ext, rec in snap.principals.items():
        res = results[ext]
        flags = set(rec.flags)
        priv = res.privileged
        is_dc = "SERVER_TRUST_ACCOUNT" in flags
        if rec.kind in ("user", "computer") and rec.enabled:
            if rec.kind == "user" and rec.spns and (rec.sam or "").lower() != "krbtgt":
                det(ext, "kerberoastable", "critical" if priv else "high",
                    f"{rec.name} is kerberoastable",
                    "A user account with a service principal name: any domain user can request a "
                    "service ticket encrypted with its password and crack it offline. Use a gMSA or a "
                    "long random password.", {"spns": rec.spns[:20], "privileged": priv}, ext)
            if "DONT_REQ_PREAUTH" in flags:
                det(ext, "asrep_roastable", "critical" if priv else "high",
                    f"{rec.name} is AS-REP roastable",
                    "Kerberos pre-authentication is disabled: anyone can request an AS-REP for this "
                    "account and crack it offline.", {"privileged": priv}, ext)
            if "DONT_EXPIRE_PASSWORD" in flags and rec.kind == "user":
                det(ext, "password_never_expires", "high" if priv else "medium",
                    f"{rec.name} has a password that never expires",
                    "The password is exempt from the expiry policy; a leaked password stays valid "
                    "indefinitely.", {"privileged": priv}, ext)
            if "PASSWD_NOTREQD" in flags:
                det(ext, "password_not_required", "high",
                    f"{rec.name} may have an empty password",
                    "PASSWD_NOTREQD lets the account exist with an empty password regardless of the "
                    "domain policy.", {}, ext)
            if "ENCRYPTED_TEXT_PWD_ALLOWED" in flags:
                det(ext, "reversible_encryption", "high",
                    f"{rec.name} stores its password with reversible encryption",
                    "The domain keeps a recoverable copy of this password.", {}, ext)
            if "USE_DES_KEY_ONLY" in flags:
                det(ext, "des_only", "medium", f"{rec.name} is restricted to DES Kerberos keys",
                    "DES keys are breakable; remove USE_DES_KEY_ONLY.", {}, ext)
            if rec.delegation.get("unconstrained") and not is_dc:
                det(ext, "unconstrained_delegation", "critical",
                    f"{rec.name} is trusted for unconstrained delegation",
                    "Any account that authenticates to it leaves a forwardable ticket behind; "
                    "compromising it yields those identities, domain admins included.", {}, ext)
            if rec.delegation.get("protocol_transition"):
                det(ext, "protocol_transition_delegation", "high",
                    f"{rec.name} may delegate with protocol transition",
                    "TRUSTED_TO_AUTH_FOR_DELEGATION lets it obtain tickets for any user to the "
                    "listed services without that user authenticating.",
                    {"constrained_to": rec.delegation.get("constrained_to", [])[:20]}, ext)
            if rec.delegation.get("rbcd"):
                det(ext, "rbcd_configured", "medium",
                    f"{rec.name} has resource-based constrained delegation configured",
                    "Principals listed in msDS-AllowedToActOnBehalfOfOtherIdentity can impersonate "
                    "users to it. Review that list.", {}, ext)
        if rec.admin_count and not priv and rec.kind == "user":
            det(ext, "stale_admin_count", "low", f"{rec.name} keeps adminCount=1",
                "The account was once privileged; adminCount and the AdminSDHolder ACL stay until "
                "cleared, which blocks delegated management and hides history.", {}, ext)
        # inactivity
        # Inactivity needs sign-in data: AD always has lastLogonTimestamp, Entra
        # only with signInActivity; generic LDAP has none and is never guessed.
        has_sign_in = snap.kind == "ad" or (snap.kind == "entra" and snap.availability.get("signInActivity"))
        if rec.kind == "user" and rec.enabled and has_sign_in:
            reference = rec.last_logon_at or rec.created_at
            if reference is not None and (now - reference).days > int(cfg["inactive_days"]):
                never = rec.last_logon_at is None
                det(ext, "inactive_account", "high" if priv else "low",
                    f"{rec.name} is enabled but {'never signed in' if never else 'inactive'}",
                    f"No sign-in for more than {cfg['inactive_days']} days"
                    f"{' (never signed in)' if never else ''}; disable or remove it.",
                    {"last_logon_at": rec.last_logon_at.isoformat() if rec.last_logon_at else None,
                     "inactive_days": (now - reference).days, "privileged": priv}, ext)
        # application credentials
        if rec.kind in ("application", "service_principal"):
            for cred in rec.credentials:
                end = A.to_datetime(cred.get("end"))
                start = A.to_datetime(cred.get("start"))
                cid = f"{ext}:{cred.get('key_id')}"
                if end and end < now:
                    det(cid, "credential_expired", "low", f"{rec.name} has an expired {cred.get('type')} credential",
                        "Remove expired credentials so they cannot be confused with live ones.",
                        {"key_id": cred.get("key_id"), "end": cred.get("end")}, ext)
                elif end and (end - now).days <= int(cfg["credential_warning_days"]):
                    det(cid, "credential_expiring", "medium", f"{rec.name} has a credential expiring soon",
                        f"A {cred.get('type')} credential expires within {cfg['credential_warning_days']} days.",
                        {"key_id": cred.get("key_id"), "end": cred.get("end")}, ext)
                if start and end and (end - start).days > int(cfg["credential_max_lifetime_days"]):
                    det(cid, "credential_long_lived", "medium", f"{rec.name} has a long-lived credential",
                        f"A credential is valid for {(end - start).days} days.",
                        {"key_id": cred.get("key_id"), "start": cred.get("start"), "end": cred.get("end")}, ext)
            if res.privileged and any(c.get("type") == "password" for c in rec.credentials):
                det(ext, "privileged_app_secret", "high", f"Privileged application {rec.name} authenticates with a secret",
                    "A privileged service principal with a client secret: anyone holding the secret "
                    "holds the role. Prefer certificates or managed identities.",
                    {"reasons": res.reasons[:5]}, ext)
        if rec.user_type == "guest" and res.privileged:
            det(ext, "guest_privileged", "high", f"Guest {rec.name} holds privilege",
                "An external guest account is (directly, through a group or as PIM-eligible) a member "
                "of a privileged role or group.", {"reasons": res.reasons[:5]}, ext)
        if res.service_account and res.privileged and rec.kind == "user":
            det(ext, "privileged_service_account", "high", f"Service account {rec.name} is privileged",
                "Service accounts run unattended with stored passwords; a privileged one is a direct "
                "path to tier-0.", {"reasons": res.reasons[:5]}, ext)

    # --- risky memberships of privileged groups -------------------------------
    for group_ext, (level, label) in seeds.items():
        group_rec = snap.principals[group_ext]
        dc_group = _is_dc_group(group_rec)
        for member in sorted(children.get(group_ext, ())):
            mrec = snap.principals.get(member)
            if mrec is None:
                continue
            key = f"{group_ext}>{member}"
            if mrec.kind == "group" and level == "tier0" and not dc_group and member not in seeds:
                det(key, "nested_privileged_group", "medium", f"Group {mrec.name} is nested in {label}",
                    "Every member of the nested group is tier-0; it must be governed as such.",
                    {"group": label, "nested": mrec.name}, member)
            elif mrec.kind == "foreign":
                det(key, "foreign_principal_in_privileged_group", "high",
                    f"A principal from another domain is in {label}",
                    "A foreign security principal makes the trusted domain's administrators "
                    "administrators here.", {"group": label, "member": mrec.name}, member)
            elif mrec.kind == "computer" and not dc_group:
                det(key, "computer_in_privileged_group", "high", f"Computer {mrec.name} is in {label}",
                    "Whoever controls the machine (local administrators, its services) acts as this group.",
                    {"group": label}, member)
            elif mrec.kind == "user" and not mrec.enabled:
                det(key, "disabled_in_privileged_group", "medium", f"Disabled account {mrec.name} is still in {label}",
                    "Re-enabling it restores privilege silently; remove it from the group.",
                    {"group": label}, member)

    # --- tenant / domain configuration -----------------------------------------
    min_len = int(cfg["min_password_length"])
    for policy in snap.policies:
        data = policy.get("data") or {}
        if policy["kind"] in ("domain_password", "fine_grained_password"):
            label = "domain password policy" if policy["kind"] == "domain_password" \
                else f"password settings object {policy['name']}"
            key = f"{policy['kind']}:{policy['name']}"
            length = data.get("min_length")
            if length is not None and length < min_len:
                det(f"{key}:length", "weak_password_policy", "high" if length < 8 else "medium",
                    f"The {label} allows passwords shorter than {min_len} characters",
                    f"Minimum length is {length}.", {"policy": policy["name"], "min_length": length})
            if data.get("complexity") is False:
                det(f"{key}:complexity", "weak_password_policy", "high",
                    f"The {label} does not require complexity",
                    "Password complexity is disabled.", {"policy": policy["name"]})
            if data.get("lockout_threshold") in (0, None) and "lockout_threshold" in data:
                det(f"{key}:lockout", "weak_password_policy", "medium",
                    f"The {label} never locks accounts out",
                    "Lockout threshold 0: online password guessing is unlimited.", {"policy": policy["name"]})
            if data.get("reversible_encryption"):
                det(f"{key}:reversible", "weak_password_policy", "high",
                    f"The {label} stores passwords with reversible encryption",
                    "Recoverable copies of every affected password are kept.", {"policy": policy["name"]})

    trusts = [p for p in snap.policies if p["kind"] == "trust"]
    for trust in trusts:
        data = trust["data"]
        if data.get("direction") == "bidirectional" and data.get("transitive") and not data.get("within_forest"):
            det(f"{trust['name']}:bidirectional", "excessive_trust", "medium",
                f"Bidirectional transitive trust with {trust['name']}",
                "Authentication flows both ways and onward to the partner's own trusts.",
                {"trust": data})
        if not data.get("sid_filtering") and data.get("direction") in ("inbound", "bidirectional"):
            det(f"{trust['name']}:sid_filtering", "excessive_trust", "high",
                f"SID filtering is off for the trust with {trust['name']}",
                "Without SID filtering an administrator of the trusted domain can forge membership "
                "of groups in this one (SID history).", {"trust": data})
    if len(trusts) > int(cfg["max_trusts"]):
        det("count", "excessive_trust", "low", f"{len(trusts)} domain trusts",
            f"More than {cfg['max_trusts']} trusts widen who can authenticate here; review each.",
            {"trusts": [t["name"] for t in trusts]})

    if snap.kind == "entra":
        _entra_checks(snap, results, eligible, cfg, det)

    # --- scores ------------------------------------------------------------------
    by_principal: dict[str, list[Detection]] = collections.defaultdict(list)
    for d in detections:
        if d.principal:
            by_principal[d.principal].append(d)
    for ext, rec in snap.principals.items():
        _score(rec, results[ext], by_principal.get(ext, []), cfg, now)
    return Analysis(results, detections)


def _entra_checks(snap: Snapshot, results, eligible, cfg, det) -> None:  # noqa: ANN001
    av = snap.availability
    if av.get("conditionalAccess"):
        policies = [p["data"] for p in snap.policies if p["kind"] == "conditional_access"]
        enabled = [p for p in policies if p.get("state") == "enabled"]
        mfa_all = any("All" in (p.get("include_users") or []) and "All" in (p.get("include_applications") or [])
                      and ("mfa" in (p.get("built_in_controls") or []) or p.get("authentication_strength"))
                      for p in enabled)
        if not mfa_all:
            det("all_users", "no_mfa_policy", "high", "No enabled conditional-access policy requires MFA for all users",
                "Without one, a phished password is a working sign-in.",
                {"enabled_policies": len(enabled), "policies": len(policies)})
        legacy_blocked = any({"exchangeActiveSync", "other"} <= set(p.get("client_app_types") or [])
                             and "block" in (p.get("built_in_controls") or []) for p in enabled)
        if not legacy_blocked:
            det("legacy", "legacy_auth_allowed", "high", "Legacy authentication is not blocked",
                "Basic-auth protocols cannot do MFA; block 'exchangeActiveSync' and 'other' client apps.",
                {"enabled_policies": len(enabled)})
        if policies and not enabled and any(p.get("state") == "enabledForReportingButNotEnforced" for p in policies):
            det("report_only", "ca_report_only", "medium", "Conditional-access policies are in report-only mode",
                "No policy is enforced; report-only records what would have happened.",
                {"policies": len(policies)})
    ga = [ext for ext, rec in snap.principals.items() if rec.kind == "role"
          and (str(rec.attributes.get("role_template")) == A.GLOBAL_ADMIN_TEMPLATE
               or (rec.name or "").lower() == "global administrator")]
    if ga:
        holders = {m for (g, m, k) in snap.edges if g in ga and k == "member"}
        if len(holders) > int(cfg["global_admin_limit"]):
            det("global_admins", "excessive_privileges", "medium",
                f"{len(holders)} permanent Global Administrators",
                f"More than {cfg['global_admin_limit']} standing Global Administrators.",
                {"count": len(holders)})
        if av.get("pim") and any(k == "eligible" for (_g, _m, k) in snap.edges):
            for (g, m, k) in sorted(snap.edges):
                rec = snap.principals.get(m)
                if g in ga and k == "member" and rec is not None and rec.kind == "user":
                    det(m, "permanent_tier0_assignment", "medium",
                        f"{rec.name} is a permanent Global Administrator",
                        "PIM is in use but this assignment is standing, not eligible.", {}, m)


_POINTS = {
    "kerberoastable": (15, "kerberoastable (SPN on a user account)"),
    "asrep_roastable": (15, "AS-REP roastable (pre-authentication disabled)"),
    "unconstrained_delegation": (20, "unconstrained delegation"),
    "protocol_transition_delegation": (10, "delegation with protocol transition"),
    "rbcd_configured": (5, "resource-based delegation configured"),
    "password_not_required": (15, "password not required"),
    "password_never_expires": (10, "password never expires"),
    "reversible_encryption": (10, "reversible password encryption"),
    "des_only": (5, "DES-only Kerberos keys"),
    "inactive_account": (10, "enabled but inactive"),
    "guest_privileged": (15, "guest holding privilege"),
    "privileged_app_secret": (10, "privileged application with a client secret"),
    "deep_nesting": (5, "privilege hidden by deep nesting"),
    "computer_in_privileged_group": (10, "computer in a privileged group"),
    "foreign_principal_in_privileged_group": (10, "foreign principal in a privileged group"),
    "privileged_service_account": (10, "privileged service account"),
    "permanent_tier0_assignment": (5, "standing tier-0 assignment"),
    "excessive_privileges": (10, "several tier-0 memberships"),
}


def _score(rec: PrincipalRec, res: PrincipalResult, dets: list[Detection], cfg, now) -> None:  # noqa: ANN001
    parts: list[dict[str, Any]] = []
    if res.tier0:
        parts.append({"points": 40, "reason": "tier-0 privilege"})
    elif res.privileged:
        parts.append({"points": 25, "reason": "privileged membership"})
    seen = set()
    for d in dets:
        if d.kind in _POINTS and d.kind not in seen:
            seen.add(d.kind)
            points, reason = _POINTS[d.kind]
            parts.append({"points": points, "reason": reason})
    if rec.kind == "user" and rec.pwd_last_set_at and \
            (now - rec.pwd_last_set_at).days > int(cfg["stale_password_days"]):
        parts.append({"points": 5, "reason": f"password unchanged for {(now - rec.pwd_last_set_at).days} days"})
    total = float(min(100, sum(p["points"] for p in parts)))
    if not rec.enabled and total:
        parts.append({"points": round(-total * 0.7, 1), "reason": "account disabled (score reduced by 70%)"})
        total = round(total * 0.3, 1)
    res.score = total
    res.explanation = parts
