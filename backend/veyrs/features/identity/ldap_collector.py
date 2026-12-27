"""Active Directory / generic LDAP collector (ldap3, read-only, paged, bounded).

The bind account needs READ access only; the connection is opened with
``read_only=True`` so ldap3 itself refuses any modify operation. TLS (LDAPS or
StartTLS) verifies against the public roots plus the installation's private
CAs (``trust_store.ca_data()`` as ``ca_certs_data``).

Only the attributes listed in ``attributes`` are requested -- never ``*`` --
so a password hash, a LAPS password or a gMSA blob is never asked for; the
denylist is applied a second time to whatever comes back.

``CONNECTION_FACTORY`` is the test seam: ``callable(cfg, password) -> bound
ldap3 Connection`` (tests use ldap3's MOCK_SYNC strategy, no network).
"""
from __future__ import annotations

import logging
from typing import Any, Callable

from ...services import trust_store
from . import attributes as A
from .snapshot import IdentityCollectError, PrincipalRec, Snapshot

log = logging.getLogger("veyrs.identity.ldap")

#: Test seam, see the module docstring.
CONNECTION_FACTORY: Callable[[dict, str | None], Any] | None = None

FSP_MARKER = "cn=foreignsecurityprincipals,"


def connect(cfg: dict[str, Any], password: str | None):
    """Open, (StartTLS,) bind and return a read-only connection."""
    if CONNECTION_FACTORY is not None:
        return CONNECTION_FACTORY(cfg, password)
    try:
        import ssl

        from ldap3 import ALL, SIMPLE, Connection, Server, Tls
        from ldap3.core.exceptions import LDAPException
    except ImportError as exc:  # pragma: no cover - depends on the node
        raise IdentityCollectError("the ldap3 package is not installed on this node") from exc

    timeout = int(cfg.get("timeout_seconds") or 10)
    tls = None
    if cfg.get("use_ssl") or cfg.get("start_tls"):
        verify = bool(cfg.get("verify_certificate", True))
        tls = Tls(validate=ssl.CERT_REQUIRED if verify else ssl.CERT_NONE,
                  ca_certs_data=trust_store.ca_data() if verify else None)
    server = Server(cfg["host"], port=int(cfg.get("port") or (636 if cfg.get("use_ssl") else 389)),
                    use_ssl=bool(cfg.get("use_ssl")), get_info=ALL, connect_timeout=timeout, tls=tls)
    try:
        conn = Connection(server, user=cfg.get("bind_dn") or None, password=password or None,
                          authentication=SIMPLE if cfg.get("bind_dn") else None, auto_bind=False,
                          read_only=True, receive_timeout=timeout, raise_exceptions=False)
        if not conn.open():
            raise IdentityCollectError(f"cannot reach the directory at {cfg['host']}:{server.port}")
        if cfg.get("start_tls") and not conn.start_tls():
            raise IdentityCollectError("StartTLS was refused by the directory")
        if not conn.bind():
            description = (conn.result or {}).get("description") or "unknown"
            raise IdentityCollectError(f"bind failed: {description}")
        return conn
    except LDAPException as exc:
        raise IdentityCollectError(f"directory error: {exc.__class__.__name__}") from exc


def test_connection(cfg: dict[str, Any], password: str | None) -> dict[str, Any]:
    conn = connect(cfg, password)
    try:
        rows = _search(conn, cfg["base_dn"], "(objectClass=*)", ("distinguishedName",),
                       scope="base", limit=1, page=1)
        return {"ok": True, "base_found": bool(rows)}
    finally:
        _close(conn)


def _close(conn: Any) -> None:
    try:
        conn.unbind()
    except Exception:  # noqa: BLE001 - closing is best effort
        pass


def _known_attributes(conn: Any, wanted: tuple[str, ...]) -> list[str]:
    """Request only attributes the server's schema knows (ldap3 refuses unknown ones)."""
    schema = getattr(getattr(conn, "server", None), "schema", None)
    known = getattr(schema, "attribute_types", None) if schema is not None else None
    if not known:
        return [a for a in wanted if a.lower() not in A.SECRET_ATTRIBUTES]
    lower = {str(k).lower() for k in known.keys()}
    return [a for a in wanted if a.lower() in lower and a.lower() not in A.SECRET_ATTRIBUTES]


def _search(conn: Any, base: str, flt: str, wanted: tuple[str, ...], *, scope: str = "subtree",
            limit: int = 50000, page: int = 500, warnings: list[str] | None = None
            ) -> list[tuple[str, dict[str, Any]]]:
    from ldap3 import BASE, SUBTREE

    attrs = _known_attributes(conn, wanted)
    try:
        entries = conn.extend.standard.paged_search(
            base, flt, BASE if scope == "base" else SUBTREE, attributes=attrs,
            paged_size=max(1, min(page, 1000)), generator=True)
        out: list[tuple[str, dict[str, Any]]] = []
        for entry in entries:
            if entry.get("type") != "searchResEntry":
                continue
            if len(out) >= limit:
                # A further object exists beyond the bound: say so, do not read on.
                if warnings is not None:
                    warnings.append(f"search {flt} stopped at the limit of {limit} objects")
                break
            out.append((entry.get("dn") or "", A.sanitize(dict(entry.get("attributes") or {}))))
        return out
    except Exception as exc:  # noqa: BLE001 - an absent container is not a failed collection
        if warnings is not None:
            warnings.append(f"search {flt} under {base} failed: {exc.__class__.__name__}")
        log.info("identity ldap search %s under %s failed: %s", flt, base, exc.__class__.__name__)
        return []


def _get(attrs: dict[str, Any], name: str) -> Any:
    for key, value in attrs.items():
        if key.lower() == name.lower():
            return value
    return None


def _str(value: Any) -> str | None:
    value = A.first(value)
    if value in (None, "", b""):
        return None
    if isinstance(value, bytes):
        return None
    return str(value)


# ---------------------------------------------------------------------------
# Active Directory
# ---------------------------------------------------------------------------
def _ad_account(dn: str, attrs: dict[str, Any], kind: str) -> PrincipalRec:
    uac = A.as_int(_get(attrs, "userAccountControl"))
    flags = A.decode_uac(uac)
    sam = _str(_get(attrs, "sAMAccountName"))
    rec = PrincipalRec(
        external_id=dn.lower(), kind=kind, dn=dn,
        name=sam or _str(_get(attrs, "cn")) or A.cn_of(dn) or dn,
        sam=sam, upn=_str(_get(attrs, "userPrincipalName")),
        display_name=_str(_get(attrs, "displayName")),
        sid=_str(_get(attrs, "objectSid")),
        enabled="ACCOUNTDISABLE" not in flags,
        uac=uac, flags=flags,
        last_logon_at=A.to_datetime(_get(attrs, "lastLogonTimestamp")),
        pwd_last_set_at=A.to_datetime(_get(attrs, "pwdLastSet")),
        created_at=A.to_datetime(_get(attrs, "whenCreated")),
        admin_count=A.as_int(_get(attrs, "adminCount"), 0) == 1,
        spns=[str(s) for s in A.as_list(_get(attrs, "servicePrincipalName"))][:200],
        attributes=A.kept(attrs),
    )
    rec.delegation = {
        "unconstrained": "TRUSTED_FOR_DELEGATION" in flags,
        "protocol_transition": "TRUSTED_TO_AUTH_FOR_DELEGATION" in flags,
        "constrained_to": [str(s) for s in A.as_list(_get(attrs, "msDS-AllowedToDelegateTo"))][:200],
        "rbcd": bool(A.as_list(_get(attrs, "msDS-AllowedToActOnBehalfOfOtherIdentity"))),
    }
    return rec


def collect_ad(conn: Any, cfg: dict[str, Any]) -> Snapshot:
    base = cfg["base_dn"]
    limit = int(cfg.get("max_objects") or 50000)
    page = int(cfg.get("page_size") or 500)
    snap = Snapshot(kind="ad")
    w = snap.warnings

    for dn, attrs in _search(conn, base, "(&(objectClass=user)(!(objectClass=computer)))",
                             A.AD_USER_ATTRIBUTES, limit=limit, page=page, warnings=w):
        rec = snap.add(_ad_account(dn, attrs, "user"))
        for group_dn in A.as_list(_get(attrs, "memberOf")):
            snap.edge(str(group_dn).lower(), rec.external_id)
    for dn, attrs in _search(conn, base, "(objectClass=computer)", A.AD_USER_ATTRIBUTES,
                             limit=limit, page=page, warnings=w):
        rec = snap.add(_ad_account(dn, attrs, "computer"))
        for group_dn in A.as_list(_get(attrs, "memberOf")):
            snap.edge(str(group_dn).lower(), rec.external_id)
    for dn, attrs in _search(conn, base, "(objectClass=group)", A.AD_GROUP_ATTRIBUTES,
                             limit=limit, page=page, warnings=w):
        sam = _str(_get(attrs, "sAMAccountName"))
        rec = snap.add(PrincipalRec(
            external_id=dn.lower(), kind="group", dn=dn,
            name=sam or _str(_get(attrs, "cn")) or A.cn_of(dn) or dn, sam=sam,
            sid=_str(_get(attrs, "objectSid")),
            admin_count=A.as_int(_get(attrs, "adminCount"), 0) == 1,
            created_at=A.to_datetime(_get(attrs, "whenCreated")),
            attributes=A.kept(attrs)))
        for member_dn in A.as_list(_get(attrs, "member")):
            snap.edge(rec.external_id, str(member_dn).lower())
        for parent_dn in A.as_list(_get(attrs, "memberOf")):
            snap.edge(str(parent_dn).lower(), rec.external_id)

    # Members that are foreign security principals (a SID from a trusted domain).
    for group, member, _kind in list(snap.edges):
        if member not in snap.principals and FSP_MARKER in member:
            snap.add(PrincipalRec(external_id=member, kind="foreign", dn=member,
                                  name=(A.cn_of(member) or member).upper(),
                                  sid=(A.cn_of(member) or "").upper() or None))

    domain = _search(conn, base, "(objectClass=*)", A.AD_DOMAIN_ATTRIBUTES, scope="base",
                     limit=1, page=1, warnings=w)
    if domain:
        dn, attrs = domain[0]
        props = A.as_int(_get(attrs, "pwdProperties"), 0) or 0
        snap.policies.append({"kind": "domain_password", "name": _str(_get(attrs, "name")) or dn, "data": {
            "min_length": A.as_int(_get(attrs, "minPwdLength")),
            "complexity": bool(props & 0x1),
            "reversible_encryption": bool(props & 0x10),
            "lockout_threshold": A.as_int(_get(attrs, "lockoutThreshold")),
            "max_age_days": A.interval_days(_get(attrs, "maxPwdAge")),
            "min_age_days": A.interval_days(_get(attrs, "minPwdAge")),
            "history": A.as_int(_get(attrs, "pwdHistoryLength")),
        }})
    pso_base = f"CN=Password Settings Container,CN=System,{base}"
    for dn, attrs in _search(conn, pso_base, "(objectClass=msDS-PasswordSettings)",
                             A.AD_PSO_ATTRIBUTES, limit=1000, page=page):
        snap.policies.append({"kind": "fine_grained_password",
                              "name": _str(_get(attrs, "cn")) or A.cn_of(dn) or dn, "data": {
            "min_length": A.as_int(_get(attrs, "msDS-MinimumPasswordLength")),
            "complexity": bool(A.as_bool(_get(attrs, "msDS-PasswordComplexityEnabled"))),
            "reversible_encryption": bool(A.as_bool(_get(attrs, "msDS-PasswordReversibleEncryptionEnabled"))),
            "lockout_threshold": A.as_int(_get(attrs, "msDS-LockoutThreshold")),
            "precedence": A.as_int(_get(attrs, "msDS-PasswordSettingsPrecedence")),
            "max_age_days": A.interval_days(_get(attrs, "msDS-MaximumPasswordAge")),
            "history": A.as_int(_get(attrs, "msDS-PasswordHistoryLength")),
            "applies_to": [str(x) for x in A.as_list(_get(attrs, "msDS-PSOAppliesTo"))][:200],
        }})
    for dn, attrs in _search(conn, base, "(objectClass=trustedDomain)", A.AD_TRUST_ATTRIBUTES,
                             limit=1000, page=page, warnings=w):
        direction = A.as_int(_get(attrs, "trustDirection"), 0) or 0
        attr_bits = A.as_int(_get(attrs, "trustAttributes"), 0) or 0
        flags = A.decode_bits(attr_bits, A.TRUST_ATTRIBUTE_FLAGS)
        partner = _str(_get(attrs, "trustPartner")) or _str(_get(attrs, "cn")) or dn
        snap.policies.append({"kind": "trust", "name": partner, "data": {
            "partner": partner, "direction": A.TRUST_DIRECTION.get(direction, str(direction)),
            "type": A.TRUST_TYPE.get(A.as_int(_get(attrs, "trustType"), 0) or 0, "unknown"),
            "attributes": flags,
            "transitive": "NON_TRANSITIVE" not in flags,
            "within_forest": "WITHIN_FOREST" in flags,
            "forest_trust": "FOREST_TRANSITIVE" in flags,
            "sid_filtering": "QUARANTINED_DOMAIN" in flags or "WITHIN_FOREST" in flags
                             or ("FOREST_TRANSITIVE" in flags and "TREAT_AS_EXTERNAL" not in flags),
        }})
    return snap


# ---------------------------------------------------------------------------
# Generic LDAP (OpenLDAP, 389-ds, ...)
# ---------------------------------------------------------------------------
def collect_ldap(conn: Any, cfg: dict[str, Any]) -> Snapshot:
    base = cfg["base_dn"]
    limit = int(cfg.get("max_objects") or 50000)
    page = int(cfg.get("page_size") or 500)
    snap = Snapshot(kind="ldap")
    by_uid: dict[str, str] = {}
    for dn, attrs in _search(conn, base,
                             "(|(objectClass=inetOrgPerson)(objectClass=posixAccount)(objectClass=person))",
                             A.LDAP_USER_ATTRIBUTES, limit=limit, page=page, warnings=snap.warnings):
        uid = _str(_get(attrs, "uid"))
        locked = A.as_bool(_get(attrs, "nsAccountLock")) or bool(_get(attrs, "pwdAccountLockedTime"))
        rec = snap.add(PrincipalRec(
            external_id=dn.lower(), kind="user", dn=dn, name=uid or _str(_get(attrs, "cn")) or dn,
            sam=uid, display_name=_str(_get(attrs, "displayName")) or _str(_get(attrs, "cn")),
            upn=_str(_get(attrs, "mail")), enabled=not locked,
            flags=["LOCKED"] if locked else [],
            pwd_last_set_at=A.to_datetime(_get(attrs, "pwdChangedTime")),
            created_at=A.to_datetime(_get(attrs, "createTimestamp")),
            attributes=A.kept(attrs)))
        if uid:
            by_uid[uid.lower()] = rec.external_id
        for group_dn in A.as_list(_get(attrs, "memberOf")):
            snap.edge(str(group_dn).lower(), rec.external_id)
    for dn, attrs in _search(conn, base,
                             "(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup))",
                             A.LDAP_GROUP_ATTRIBUTES, limit=limit, page=page, warnings=snap.warnings):
        rec = snap.add(PrincipalRec(external_id=dn.lower(), kind="group", dn=dn,
                                    name=_str(_get(attrs, "cn")) or A.cn_of(dn) or dn,
                                    attributes=A.kept(attrs)))
        for member in A.as_list(_get(attrs, "member")) + A.as_list(_get(attrs, "uniqueMember")):
            snap.edge(rec.external_id, str(member).split("#")[0].lower())
        for uid in A.as_list(_get(attrs, "memberUid")):
            target = by_uid.get(str(uid).lower())
            if target:
                snap.edge(rec.external_id, target)
    return snap


def collect(cfg: dict[str, Any], password: str | None, *, kind: str) -> Snapshot:
    conn = connect(cfg, password)
    try:
        return collect_ad(conn, cfg) if kind == "ad" else collect_ldap(conn, cfg)
    finally:
        _close(conn)
