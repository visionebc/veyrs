"""Identity exposure: AD / LDAP / Entra collection, analysis, persistence, scoring (ADR 0018).

Directories are simulated: AD and LDAP with ldap3's MOCK_SYNC strategy and an
OFFLINE schema (no network), Entra with an httpx.MockTransport. Secret-shaped
values are generated at runtime and must never appear in any stored row.
"""
from __future__ import annotations

import datetime as dt
import json
import logging
import secrets as pysecrets
import uuid

import httpx
import pytest
from sqlalchemy import select, text

from extended_support import FIXTURES, enable, make_asset
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.identity import analysis, attributes as A, graph_collector, jobs, ldap_collector, service
from veyrs.features.identity.models import (
    IdentityDetection, IdentityDirectory, IdentityPolicy, IdentityPrincipal,
)
from veyrs.features.identity.snapshot import IdentityCollectError
from veyrs.security import secrets

UTC = dt.timezone.utc
AD_FIXTURE = FIXTURES / "identity" / "ad_directory.json"
TENANT = "11111111-2222-3333-4444-555555555555"
CLIENT = "66666666-7777-8888-9999-000000000000"


# ---------------------------------------------------------------------------
# helpers shared with test_mod_identity_api.py
# ---------------------------------------------------------------------------
def _filetime(days: int) -> int:
    moment = dt.datetime.now(UTC) + dt.timedelta(days=days)
    return int((moment - dt.datetime(1601, 1, 1, tzinfo=UTC)).total_seconds() * 10_000_000)


def _resolve(value, tokens):  # noqa: ANN001,ANN202
    if isinstance(value, list):
        return [_resolve(v, tokens) for v in value]
    if isinstance(value, str) and value.startswith("@ft:"):
        return _filetime(int(value[4:]))
    if isinstance(value, str) and value.startswith("@gt:"):
        moment = dt.datetime.now(UTC) + dt.timedelta(days=int(value[4:]))
        return moment.strftime("%Y%m%d%H%M%S.0Z")
    if isinstance(value, str) and value.startswith("@"):
        return tokens[value[1:]]
    return value


def ad_tokens() -> dict[str, str]:
    """Runtime secret values: the bind password and the planted secret attributes."""
    return {"bind": "Bind-" + pysecrets.token_urlsafe(18),
            **{f"secret{i}": f"Planted{i}-" + pysecrets.token_urlsafe(20) for i in range(1, 5)}}


def ad_factory(tokens: dict[str, str], mutate=None, schema: str = "ad"):  # noqa: ANN001,ANN201
    """A CONNECTION_FACTORY building a MOCK_SYNC directory from the fixture."""
    from ldap3 import MOCK_SYNC, OFFLINE_AD_2012_R2, OFFLINE_SLAPD_2_4, Connection, Server

    data = json.loads(AD_FIXTURE.read_text()) if schema == "ad" else ldap_fixture()
    entries = [(e["dn"], {k: _resolve(v, tokens) for k, v in e["attributes"].items()})
               for e in data["entries"]]
    if mutate:
        entries = mutate(entries)

    def factory(cfg, password):  # noqa: ANN001,ANN202
        server = Server("ldap.example.test",
                        get_info=OFFLINE_AD_2012_R2 if schema == "ad" else OFFLINE_SLAPD_2_4)
        conn = Connection(server, user=cfg["bind_dn"], password=password,
                          client_strategy=MOCK_SYNC, read_only=True)
        for dn, attrs in entries:
            conn.strategy.add_entry(dn, attrs)
        if not conn.bind():
            raise IdentityCollectError("bind failed: invalidCredentials")
        return conn
    return factory


def ldap_fixture() -> dict:
    return {"entries": [
        {"dn": "cn=reader,dc=example,dc=org", "attributes": {"objectClass": ["inetOrgPerson"], "cn": "reader",
                                                             "sn": "r", "uid": "reader", "userPassword": "@bind"}},
        {"dn": "uid=ann,ou=people,dc=example,dc=org", "attributes": {"objectClass": ["inetOrgPerson", "posixAccount"],
                                                                     "cn": "Ann", "sn": "A", "uid": "ann",
                                                                     "uidNumber": 1001, "gidNumber": 1001,
                                                                     "homeDirectory": "/home/ann",
                                                                     "mail": "ann@example.org",
                                                                     "userPassword": "@secret1"}},
        {"dn": "uid=ben,ou=people,dc=example,dc=org", "attributes": {"objectClass": ["inetOrgPerson"], "cn": "Ben",
                                                                     "sn": "B", "uid": "ben"}},
        {"dn": "cn=admins,ou=groups,dc=example,dc=org", "attributes": {"objectClass": ["groupOfNames"], "cn": "admins",
                                                                       "member": ["uid=ann,ou=people,dc=example,dc=org"]}},
        {"dn": "cn=wheel,ou=groups,dc=example,dc=org", "attributes": {"objectClass": ["posixGroup"], "cn": "wheel",
                                                                      "gidNumber": 10, "memberUid": ["ben"]}},
    ]}


def ad_config(**extra) -> dict:  # noqa: ANN003
    return {"host": "ldap.example.test", "port": 636, "use_ssl": True, "base_dn": "DC=example,DC=test",
            "bind_dn": "CN=reader,CN=Users,DC=example,DC=test",
            "admin_group_pattern": r"^adm-(?P<host>.+)$", **extra}


def make_directory(org_id: uuid.UUID, kind: str = "ad", secret: str | None = None,
                   config: dict | None = None, name: str | None = None) -> uuid.UUID:
    with SessionLocal() as session:
        set_tenant(session, org_id)
        row = IdentityDirectory(organization_id=org_id, name=name or f"{kind}-{uuid.uuid4().hex[:6]}",
                                kind=kind, config=config or ad_config(),
                                secret_enc=secrets.encrypt(secret) if secret else None)
        session.add(row)
        session.commit()
        return row.id


def collect(org_id: uuid.UUID, directory_id: uuid.UUID) -> dict:
    with SessionLocal() as session:
        set_tenant(session, org_id)
        row = session.get(IdentityDirectory, directory_id)
        outcome = service.collect_directory(session, org_id, row)
        session.commit()
        return outcome


def principals(org_id: uuid.UUID) -> dict[str, IdentityPrincipal]:
    with SessionLocal() as session:
        set_tenant(session, org_id)
        rows = session.execute(select(IdentityPrincipal).where(
            IdentityPrincipal.organization_id == org_id)).scalars().all()
        session.expunge_all()
        return {(r.sam or r.name).lower(): r for r in rows}


def all_principals(org_id: uuid.UUID) -> list[IdentityPrincipal]:
    with SessionLocal() as session:
        set_tenant(session, org_id)
        rows = session.execute(select(IdentityPrincipal).where(
            IdentityPrincipal.organization_id == org_id)).scalars().all()
        session.expunge_all()
        return rows


def detections(org_id: uuid.UUID) -> list[IdentityDetection]:
    with SessionLocal() as session:
        set_tenant(session, org_id)
        rows = session.execute(select(IdentityDetection).where(
            IdentityDetection.organization_id == org_id)).scalars().all()
        session.expunge_all()
        return rows


def dump_identity_tables(org_id: uuid.UUID) -> str:
    """Every identity row of the tenant (plus its audit trail) as one text blob."""
    out = []
    with SessionLocal() as session:
        set_tenant(session, org_id)
        for table in ("identity_directories", "identity_principals", "identity_memberships",
                      "identity_policies", "identity_detections", "audit_log"):
            rows = session.execute(text(f"SELECT row_to_json(t)::text FROM {table} t "
                                        "WHERE organization_id = :o"), {"o": org_id}).scalars().all()
            out.extend(rows)
    return "\n".join(out)


@pytest.fixture(autouse=True)
def _module_on():
    enable("identity", True)
    yield
    ldap_collector.CONNECTION_FACTORY = None
    graph_collector.TRANSPORT = None


# ---------------------------------------------------------------------------
# pure helpers
# ---------------------------------------------------------------------------
def test_time_and_flag_decoding():
    assert A.to_datetime(0) is None and A.to_datetime(0x7FFFFFFFFFFFFFFF) is None
    assert A.to_datetime(116444736000000000) == dt.datetime(1970, 1, 1, tzinfo=UTC)
    assert A.to_datetime("20200102030405.0Z") == dt.datetime(2020, 1, 2, 3, 4, 5, tzinfo=UTC)
    assert A.to_datetime("2024-05-01T10:00:00Z").year == 2024
    assert A.to_datetime(dt.datetime(1601, 1, 1, tzinfo=UTC)) is None
    assert A.interval_days(-36288000000000) == pytest.approx(42.0)
    assert A.interval_days(dt.timedelta(days=-30)) == 30
    assert A.decode_uac(66048) == ["NORMAL_ACCOUNT", "DONT_EXPIRE_PASSWORD"]
    assert "DONT_REQ_PREAUTH" in A.decode_uac(4194816)
    assert A.rid_of("S-1-5-21-1-2-3-512") == 512
    assert A.decode_bits(0x24, A.TRUST_ATTRIBUTE_FLAGS) == ["QUARANTINED_DOMAIN", "WITHIN_FOREST"]


def test_sanitize_drops_every_secret_attribute():
    attrs = {name: "x" for name in ("unicodePwd", "UserPassword", "ntPwdHistory", "lmPwdHistory",
                                    "supplementalCredentials", "msDS-ManagedPassword", "ms-Mcs-AdmPwd",
                                    "msLAPS-Password", "msLAPS-EncryptedPassword", "dBCSPwd",
                                    "secretText", "hint")}
    attrs["mail"] = "a@example.test"
    assert A.sanitize(attrs) == {"mail": "a@example.test"}
    assert A.kept({**attrs, "title": "Ops"}) == {"mail": "a@example.test", "title": "Ops"}
    # none of them is ever requested either
    for wanted in (A.AD_USER_ATTRIBUTES, A.AD_GROUP_ATTRIBUTES, A.LDAP_USER_ATTRIBUTES):
        assert not {w.lower() for w in wanted} & A.SECRET_ATTRIBUTES


def test_collector_drops_secrets_a_misbehaving_server_returns():
    planted = "Leak-" + pysecrets.token_urlsafe(16)

    class FakeStandard:
        def paged_search(self, base, flt, scope, attributes, paged_size, generator):  # noqa: ANN001,ANN201
            if "objectClass=user" in flt:
                return iter([{"type": "searchResEntry", "dn": "CN=x,DC=example,DC=test", "attributes": {
                    "sAMAccountName": "x", "userAccountControl": 512, "unicodePwd": planted,
                    "msLAPS-Password": planted, "ms-Mcs-AdmPwd": planted, "mail": "x@example.test"}}])
            return iter([])

    class FakeConn:
        server = None
        extend = type("E", (), {"standard": FakeStandard()})()

    snap = ldap_collector.collect_ad(FakeConn(), {"base_dn": "DC=example,DC=test"})
    assert planted not in repr(snap)
    assert snap.principals["cn=x,dc=example,dc=test"].attributes == {"mail": "x@example.test"}


# ---------------------------------------------------------------------------
# Active Directory end to end
# ---------------------------------------------------------------------------
def test_ad_collection_privilege_detections_scores_and_assets(org_a, caplog):
    org_id = org_a[0]
    tokens = ad_tokens()
    ldap_collector.CONNECTION_FACTORY = ad_factory(tokens)
    web01 = make_asset(org_id, "web01", asset_type="server")
    ws01 = make_asset(org_id, "workstation-1", hostname="ws01", fqdn="ws01.example.test", asset_type="workstation")
    directory_id = make_directory(org_id, secret=tokens["bind"])
    caplog.set_level(logging.DEBUG)
    outcome = collect(org_id, directory_id)
    assert outcome["status"] == "ok", outcome
    p = principals(org_id)

    # inventory: users, groups (nested), computers, foreign principal
    assert {"alice", "carol", "svc_backup", "domain admins", "tier0 ops", "ws01$", "dc01$"} <= set(p)
    foreign = [r for r in p.values() if r.kind == "foreign"]
    assert len(foreign) == 1 and foreign[0].sid == "S-1-5-21-900-900-900-1105"
    assert p["reader"].kind == "user"

    # privilege comes from (nested) membership, with the path as the reason
    assert p["alice"].tier0 and any("Domain Admins" in r for r in p["alice"].privileged_reasons)
    assert p["carol"].tier0
    assert any("via Nested L2 > Tier0 Ops" in r for r in p["carol"].privileged_reasons)
    assert p["svc_backup"].privileged and not p["svc_backup"].tier0 and p["svc_backup"].is_service_account
    assert p["dc01$"].privileged and "domain controller" in p["dc01$"].privileged_reasons
    assert not p["ivan"].privileged and p["ivan"].admin_count
    assert not p["bob"].privileged

    kinds = {(d.kind, d.principal_id): d for d in detections(org_id)}

    def has(kind, name=None):  # noqa: ANN001,ANN202
        pid = p[name].id if name else None
        return any(k == kind and (name is None or pr == pid) for k, pr in kinds)

    assert has("kerberoastable", "svc_sql") and has("kerberoastable", "svc_backup")
    assert not has("kerberoastable", "krbtgt")
    assert has("asrep_roastable", "frank")
    assert has("password_not_required", "gina") and has("reversible_encryption", "gina") and has("des_only", "gina")
    assert has("protocol_transition_delegation", "henry")
    assert has("unconstrained_delegation", "app01$") and not has("unconstrained_delegation", "dc01$")
    assert has("password_never_expires", "alice") and has("password_never_expires", "svc_backup")
    assert has("excessive_privileges", "alice")          # Domain Admins + Enterprise Admins
    assert has("deep_nesting", "carol")
    assert has("nested_privileged_group", "tier0 ops")
    assert not has("nested_privileged_group", "domain admins")   # DA inside Administrators is by design
    assert has("computer_in_privileged_group", "ws01$")
    assert has("foreign_principal_in_privileged_group")
    assert has("disabled_in_privileged_group", "dave")
    assert has("privileged_service_account", "svc_backup")
    assert has("stale_admin_count", "ivan")
    assert has("inactive_account", "bob")
    assert not has("inactive_account", "dave")             # disabled accounts are not "inactive"
    sev = {d.kind: d.severity for d in detections(org_id) if d.principal_id == p["svc_backup"].id}
    assert sev["kerberoastable"] == "critical"             # privileged + SPN
    policy_kinds = {d.dedupe_key for d in detections(org_id) if d.kind in ("weak_password_policy", "excessive_trust")}
    assert {"weak_password_policy:domain_password:example:length",
            "weak_password_policy:domain_password:example:complexity",
            "weak_password_policy:domain_password:example:lockout",
            "weak_password_policy:fine_grained_password:pso-service:length",
            "excessive_trust:partner.example:bidirectional",
            "excessive_trust:partner.example:sid_filtering"} <= policy_kinds

    # scores are the sum of their explanation
    alice = p["alice"]
    assert alice.exposure_score == pytest.approx(min(100, sum(x["points"] for x in alice.exposure_explanation)))
    assert {"tier-0 privilege", "password never expires", "several tier-0 memberships"} <= \
        {x["reason"] for x in alice.exposure_explanation}
    assert p["dave"].exposure_score < 25 and any("disabled" in x["reason"] for x in p["dave"].exposure_explanation)

    # asset links only from directory data: managedBy and the admin-group pattern
    assert set(p["erin"].asset_ids) == {str(web01), str(ws01)}
    assert p["ws01$"].attributes["asset_id"] == str(ws01)
    assert p["alice"].asset_ids == []

    with SessionLocal() as session:
        set_tenant(session, org_id)
        policies = {(x.kind, x.name): x.data for x in session.execute(select(IdentityPolicy)).scalars()}
    assert policies[("domain_password", "example")]["min_length"] == 7
    assert policies[("fine_grained_password", "pso-service")]["complexity"] is False
    trust = policies[("trust", "partner.example")]
    assert trust["direction"] == "bidirectional" and trust["transitive"] and not trust["sid_filtering"]

    # no password, hash or LAPS value anywhere: database, logs
    blob = dump_identity_tables(org_id) + "\n" + caplog.text
    for value in tokens.values():
        assert value not in blob
    for attr in ("unicodePwd", "ntPwdHistory", "ms-Mcs-AdmPwd", "trustAuthIncoming", "userPassword"):
        assert attr not in blob


def test_recollection_reopens_and_auto_resolves(org_a):
    org_id = org_a[0]
    tokens = ad_tokens()
    ldap_collector.CONNECTION_FACTORY = ad_factory(tokens)
    directory_id = make_directory(org_id, secret=tokens["bind"])
    collect(org_id, directory_id)
    first = {d.dedupe_key: d for d in detections(org_id)}
    frank_key = next(k for k in first if k.startswith("asrep_roastable:"))
    svc_key = next(k for k in first if k.startswith("kerberoastable:cn=svc_sql"))
    with SessionLocal() as session:
        set_tenant(session, org_id)
        row = session.execute(select(IdentityDetection).where(IdentityDetection.dedupe_key == svc_key)).scalar_one()
        row.status = "resolved"
        session.commit()

    def fix_frank(entries):  # noqa: ANN001,ANN202
        return [(dn, {**a, "userAccountControl": 512} if a.get("sAMAccountName") == "frank" else a)
                for dn, a in entries]
    ldap_collector.CONNECTION_FACTORY = ad_factory(tokens, mutate=fix_frank)
    outcome = collect(org_id, directory_id)
    assert outcome["auto_resolved"] >= 1 and outcome["reopened"] == 1
    after = {d.dedupe_key: d for d in detections(org_id)}
    assert after[frank_key].status == "auto_resolved" and after[frank_key].resolved_at is not None
    assert after[svc_key].status == "open" and "Reopened" in after[svc_key].note
    assert len(after) == len(first)          # deduplicated, not duplicated


def test_failed_collection_keeps_data_and_never_leaks_the_password(org_a):
    org_id = org_a[0]
    password = "Wrong-" + pysecrets.token_urlsafe(12)

    def broken(cfg, pw):  # noqa: ANN001,ANN202
        raise RuntimeError(f"socket closed while sending {pw}")
    ldap_collector.CONNECTION_FACTORY = broken
    directory_id = make_directory(org_id, secret=password)
    outcome = collect(org_id, directory_id)
    assert outcome["status"] == "failed" and password not in outcome["error"]
    with SessionLocal() as session:
        set_tenant(session, org_id)
        row = session.get(IdentityDirectory, directory_id)
        assert row.last_status == "failed" and "[redacted]" in row.last_error


def test_generic_ldap_collection(org_a):
    org_id = org_a[0]
    tokens = ad_tokens()
    ldap_collector.CONNECTION_FACTORY = ad_factory(tokens, schema="ldap")
    cfg = {"host": "ldap.example.org", "base_dn": "dc=example,dc=org", "bind_dn": "cn=reader,dc=example,dc=org",
           "start_tls": True, "privileged_groups": ["admins", "wheel"]}
    directory_id = make_directory(org_id, kind="ldap", secret=tokens["bind"], config=cfg)
    assert collect(org_id, directory_id)["status"] == "ok"
    p = principals(org_id)
    assert p["ann"].privileged and "member of admins" in p["ann"].privileged_reasons
    assert p["ben"].privileged and "member of wheel" in p["ben"].privileged_reasons   # posix memberUid
    assert p["ann"].attributes.get("mail") == "ann@example.org"
    assert tokens["secret1"] not in dump_identity_tables(org_id)


def test_job_collects_only_due_directories(org_a, monkeypatch):
    org_id = org_a[0]
    # Only this test's tenant: directories other tests left behind must not be collected
    # (an Entra one would otherwise try the network).
    monkeypatch.setattr(service, "organization_ids", lambda session: [org_id])
    tokens = ad_tokens()
    ldap_collector.CONNECTION_FACTORY = ad_factory(tokens)
    due = make_directory(org_id, secret=tokens["bind"])
    recent = make_directory(org_id, secret=tokens["bind"])
    with SessionLocal() as session:
        set_tenant(session, org_id)
        session.get(IdentityDirectory, recent).last_attempt_at = dt.datetime.now(UTC)
        session.commit()
    summary = jobs.collect_due()
    assert "collected" in summary
    with SessionLocal() as session:
        set_tenant(session, org_id)
        assert session.get(IdentityDirectory, due).last_status == "ok"
        assert session.get(IdentityDirectory, recent).last_status == "never"


def test_privileged_principals_contract(org_a, org_b):
    org_id = org_a[0]
    tokens = ad_tokens()
    ldap_collector.CONNECTION_FACTORY = ad_factory(tokens)
    collect(org_id, make_directory(org_id, secret=tokens["bind"]))
    with SessionLocal() as session:
        items = service.privileged_principals(session, org_id)
        names = {i["name"] for i in items}
        assert {"alice", "carol", "svc_backup"} <= names and "bob" not in names
        assert not {"Domain Admins", "Tier0 Ops"} & names            # groups are not principals here
        assert set(items[0]) >= {"id", "directory_id", "kind", "name", "upn", "privileged_reasons",
                                 "exposure_score", "asset_ids", "enabled"}
        assert service.privileged_principals(session, org_b[0]) == []   # RLS: other tenant sees nothing
    enable("identity", False)
    with SessionLocal() as session:
        assert service.privileged_principals(session, org_id) == []
    enable("identity", True)


# ---------------------------------------------------------------------------
# Entra ID
# ---------------------------------------------------------------------------
def entra_transport(secret: str, *, sign_in=False, pim=False, ca=True, log: list | None = None):  # noqa: ANN001,ANN201
    """A Graph double. Records (method, path) and asserts the bearer token."""
    now = dt.datetime.now(UTC)
    iso = lambda days: (now + dt.timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731
    users_p1 = [
        {"id": "u-admin", "userPrincipalName": "admin@example.test", "displayName": "Admin", "accountEnabled": True,
         "userType": "Member", "createdDateTime": iso(-800), "passwordPolicies": "DisablePasswordExpiration",
         **({"signInActivity": {"lastSignInDateTime": iso(-2)}} if sign_in else {})},
        {"id": "u-guest", "userPrincipalName": "partner_example.org#EXT#@example.test", "displayName": "Guest",
         "accountEnabled": True, "userType": "Guest", "createdDateTime": iso(-300)},
    ]
    users_p2 = [
        {"id": "u-old", "userPrincipalName": "old@example.test", "displayName": "Old", "accountEnabled": True,
         "userType": "Member", "createdDateTime": iso(-800),
         **({"signInActivity": {"lastSignInDateTime": iso(-400)}} if sign_in else {})},
    ]
    secret_text = "Sx-" + pysecrets.token_urlsafe(24)
    responses = {
        "/v1.0/groups": [{"id": "g-ops", "displayName": "Cloud Ops", "isAssignableToRole": True,
                          "securityEnabled": True}],
        "/v1.0/groups/g-ops/members": [{"id": "u-guest"}],
        "/v1.0/servicePrincipals": [{"id": "sp-1", "appId": "app-1", "displayName": "Deploy Bot",
                                     "accountEnabled": True, "servicePrincipalType": "Application",
                                     "passwordCredentials": [{"keyId": "k1", "displayName": "ci",
                                                              "startDateTime": iso(-1000), "endDateTime": iso(10),
                                                              "secretText": secret_text, "hint": secret_text[:3]}],
                                     "keyCredentials": []}],
        "/v1.0/applications": [{"id": "a-1", "appId": "app-1", "displayName": "Deploy Bot",
                                "passwordCredentials": [{"keyId": "k2", "displayName": "old",
                                                         "startDateTime": iso(-900), "endDateTime": iso(-5),
                                                         "hint": secret_text[:3]}]}],
        "/v1.0/directoryRoles": [{"id": "r-ga", "displayName": "Global Administrator",
                                  "roleTemplateId": graph_collector_ga()},
                                 {"id": "r-sec", "displayName": "Security Reader", "roleTemplateId": "sr-template"}],
        "/v1.0/directoryRoles/r-ga/members": [{"id": "u-admin", "@odata.type": "#microsoft.graph.user"},
                                              {"id": "sp-1", "@odata.type": "#microsoft.graph.servicePrincipal"},
                                              {"id": "g-ops", "@odata.type": "#microsoft.graph.group"}],
        "/v1.0/directoryRoles/r-sec/members": [],
        "/v1.0/roleManagement/directory/roleEligibilityScheduleInstances": [
            {"principalId": "u-old", "roleDefinitionId": graph_collector_ga(), "directoryScopeId": "/"}],
        "/v1.0/roleManagement/directory/roleDefinitions": [
            {"id": graph_collector_ga(), "templateId": graph_collector_ga(), "displayName": "Global Administrator"}],
        "/v1.0/identity/conditionalAccess/policies": [
            {"id": "ca-1", "displayName": "MFA for admins", "state": "enabled",
             "conditions": {"users": {"includeRoles": [graph_collector_ga()]},
                            "applications": {"includeApplications": ["All"]}, "clientAppTypes": ["all"]},
             "grantControls": {"builtInControls": ["mfa"]}},
            {"id": "ca-2", "displayName": "Block legacy (report only)", "state": "enabledForReportingButNotEnforced",
             "conditions": {"users": {"includeUsers": ["All"]}, "applications": {"includeApplications": ["All"]},
                            "clientAppTypes": ["exchangeActiveSync", "other"]},
             "grantControls": {"builtInControls": ["block"]}}],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if log is not None:
            log.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.host == "login.microsoftonline.com":
            assert request.method == "POST" and request.url.path == f"/{TENANT}/oauth2/v2.0/token"
            form = dict(x.split("=", 1) for x in request.content.decode().split("&"))
            if form.get("client_secret") != secret:
                return httpx.Response(401, json={"error": "invalid_client"})
            return httpx.Response(200, json={"access_token": "tok-123", "expires_in": 3600})
        assert request.method == "GET"
        assert request.headers["authorization"] == "Bearer tok-123"
        path = request.url.path
        if path == "/v1.0/users":
            if "signInActivity" in request.url.params.get("$select", "") and not sign_in:
                return httpx.Response(403, json={"error": {"code": "Authorization_RequestDenied"}})
            if request.url.params.get("page") == "2":
                return httpx.Response(200, json={"value": users_p2})
            nxt = str(request.url.copy_with(params={**dict(request.url.params), "page": "2"}))
            return httpx.Response(200, json={"value": users_p1, "@odata.nextLink": nxt})
        if path.startswith("/v1.0/roleManagement") and not pim:
            return httpx.Response(403, json={"error": {"code": "AadPremiumLicenseRequired"}})
        if path == "/v1.0/identity/conditionalAccess/policies" and not ca:
            return httpx.Response(403, json={"error": {"code": "Forbidden"}})
        if path in responses:
            return httpx.Response(200, json={"value": responses[path]})
        if path == "/v1.0/organization":
            return httpx.Response(200, json={"value": [{"id": TENANT, "displayName": "Example"}]})
        return httpx.Response(404, json={"error": {"code": "NotFound"}})
    handler.secret_text = secret_text  # type: ignore[attr-defined]
    return httpx.MockTransport(handler), secret_text


def graph_collector_ga() -> str:
    return A.GLOBAL_ADMIN_TEMPLATE


def entra_config() -> dict:
    return {"tenant_id": TENANT, "client_id": CLIENT, "inactive_days": 90}


def test_entra_collection_fallbacks_and_detections(org_a, caplog):
    org_id = org_a[0]
    secret = "Client-" + pysecrets.token_urlsafe(20)
    calls: list = []
    graph_collector.TRANSPORT, secret_text = entra_transport(secret, log=calls)
    directory_id = make_directory(org_id, kind="entra", secret=secret, config=entra_config())
    caplog.set_level(logging.DEBUG)
    outcome = collect(org_id, directory_id)
    assert outcome["status"] == "ok", outcome
    with SessionLocal() as session:
        set_tenant(session, org_id)
        d = session.get(IdentityDirectory, directory_id)
        assert d.availability == {"signInActivity": False, "applications": True, "pim": False,
                                  "conditionalAccess": True}
    assert all(m == "GET" for m, path, _ in calls if not path.endswith("/token"))
    p = principals(org_id)
    assert {"admin@example.test", "old@example.test", "partner_example.org#ext#@example.test"} <= set(p)  # 2 pages
    assert p["admin@example.test"].tier0 and "DONT_EXPIRE_PASSWORD" in p["admin@example.test"].flags
    guest = p["partner_example.org#ext#@example.test"]
    assert guest.user_type == "guest" and guest.tier0
    assert any("via Cloud Ops" in r for r in guest.privileged_reasons)
    sps = [r for r in all_principals(org_id) if r.kind == "service_principal"]
    assert sps and sps[0].privileged and sps[0].credentials == [
        {"key_id": "k1", "display_name": "ci", "type": "password", "start": sps[0].credentials[0]["start"],
         "end": sps[0].credentials[0]["end"]}]
    kinds = {d.kind for d in detections(org_id)}
    assert {"no_mfa_policy", "legacy_auth_allowed", "guest_privileged", "credential_expiring",
            "credential_expired", "credential_long_lived", "privileged_app_secret"} <= kinds
    assert "inactive_account" not in kinds       # no sign-in data: inactivity is not guessed
    blob = dump_identity_tables(org_id) + caplog.text
    assert secret not in blob and secret_text not in blob
    assert "secretText" not in blob and '"hint"' not in blob


def test_entra_with_sign_in_activity_and_pim(org_a):
    org_id = org_a[0]
    secret = "Client-" + pysecrets.token_urlsafe(20)
    graph_collector.TRANSPORT, _ = entra_transport(secret, sign_in=True, pim=True)
    directory_id = make_directory(org_id, kind="entra", secret=secret, config=entra_config())
    assert collect(org_id, directory_id)["status"] == "ok"
    p = principals(org_id)
    assert "eligible for Global Administrator (PIM)" in p["old@example.test"].privileged_reasons
    kinds = {(d.kind, d.principal_id) for d in detections(org_id)}
    assert ("inactive_account", p["old@example.test"].id) in kinds
    assert ("permanent_tier0_assignment", p["admin@example.test"].id) in kinds


def test_entra_token_refusal_is_a_failed_collection(org_a):
    org_id = org_a[0]
    graph_collector.TRANSPORT, _ = entra_transport("the-right-one")
    directory_id = make_directory(org_id, kind="entra", secret="Wrong-" + pysecrets.token_urlsafe(8),
                                  config=entra_config())
    outcome = collect(org_id, directory_id)
    assert outcome["status"] == "failed" and "invalid_client" in outcome["error"]


def test_analysis_counts_trusts_and_global_admins():
    from veyrs.features.identity.snapshot import PrincipalRec, Snapshot

    snap = Snapshot(kind="ad")
    for i in range(5):
        snap.policies.append({"kind": "trust", "name": f"t{i}.example", "data": {
            "direction": "outbound", "transitive": False, "sid_filtering": True}})
    result = analysis.analyze(snap, {"max_trusts": 3})
    assert any(d.key == "excessive_trust:count" for d in result.detections)

    snap = Snapshot(kind="entra", availability={"conditionalAccess": False})
    snap.add(PrincipalRec(external_id="role:x", kind="role", name="Global Administrator",
                          attributes={"role_template": A.GLOBAL_ADMIN_TEMPLATE}))
    for i in range(7):
        snap.add(PrincipalRec(external_id=f"u{i}", kind="user", name=f"u{i}"))
        snap.edge("role:x", f"u{i}")
    result = analysis.analyze(snap, {"global_admin_limit": 5})
    keys = {d.key for d in result.detections}
    assert "excessive_privileges:global_admins" in keys
    assert "no_mfa_policy:all_users" not in keys       # CA unreadable: nothing is claimed
