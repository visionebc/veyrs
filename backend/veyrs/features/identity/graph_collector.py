"""Entra ID collector: Microsoft Graph v1.0 with client credentials, GET only.

The application registration needs only READ application permissions
(User.Read.All, Group.Read.All, Directory.Read.All, RoleManagement.Read.Directory,
Policy.Read.All, AuditLog.Read.All for sign-in activity, Application.Read.All).
Each optional surface that answers 401/403/400/404 (sign-in activity without a
P1 licence, PIM without P2, conditional access without Policy.Read.All) is
recorded in ``Snapshot.availability`` as not available -- that is a fact about
the tenant, not a failed collection.

Outbound calls: TLS through ``trust_store.httpx_verify()``, every base URL
checked by ``net_guard.check_url``, ``@odata.nextLink`` followed only when it
stays on the Graph origin, bounded pages and objects. ``TRANSPORT`` is the test
seam (an ``httpx.MockTransport``).

Application credentials are reduced to metadata (key id, name, type, start,
end); ``secretText``, ``hint`` and key material are dropped on read.
"""
from __future__ import annotations

import logging
from typing import Any
from urllib.parse import quote

from ...services import net_guard, trust_store
from ...services import outbound_proxy
from . import attributes as A
from .snapshot import IdentityCollectError, PrincipalRec, Snapshot

log = logging.getLogger("veyrs.identity.graph")

#: Test seam: an httpx transport used instead of the network.
TRANSPORT: Any = None

CLOUDS = {
    "global": ("https://login.microsoftonline.com", "https://graph.microsoft.com"),
    "usgov": ("https://login.microsoftonline.us", "https://graph.microsoft.us"),
    "china": ("https://login.chinacloudapi.cn", "https://microsoftgraph.chinacloudapi.cn"),
}
OPTIONAL_STATUS = (400, 401, 403, 404)


class _Optional(Exception):
    """An optional surface is not readable with this app's permissions or licence."""


class GraphClient:
    def __init__(self, cfg: dict[str, Any], secret: str | None):
        import httpx

        if not secret:
            raise IdentityCollectError("no client secret is stored for this directory")
        self.cfg = cfg
        login, graph = CLOUDS.get(cfg.get("cloud") or "global", CLOUDS["global"])
        self.login, self.graph = login, graph
        self.max_pages = int(cfg.get("max_pages") or 200)
        self.max_objects = int(cfg.get("max_objects") or 50000)
        if TRANSPORT is None:
            for url in (login, graph):
                try:
                    net_guard.check_url(url)
                except net_guard.OutboundBlocked as exc:
                    raise IdentityCollectError(f"outbound connection refused: {exc}") from exc
        self.http = httpx.Client(
            timeout=float(cfg.get("timeout_seconds") or 20),
            **outbound_proxy.client_kwargs(
                trust_store.httpx_verify(bool(cfg.get("verify_certificate", True))), TRANSPORT, guard=True),
            follow_redirects=False)
        self.token = self._token(secret)

    def close(self) -> None:
        self.http.close()

    def _token(self, secret: str) -> str:
        tenant = quote(str(self.cfg.get("tenant_id") or ""), safe="")
        response = self.http.post(f"{self.login}/{tenant}/oauth2/v2.0/token", data={
            "client_id": self.cfg.get("client_id") or "", "client_secret": secret,
            "scope": f"{self.graph}/.default", "grant_type": "client_credentials"})
        if response.status_code != 200:
            try:
                code = response.json().get("error") or response.status_code
            except ValueError:
                code = response.status_code
            raise IdentityCollectError(f"the token request was refused ({code})")
        token = (response.json() or {}).get("access_token")
        if not token:
            raise IdentityCollectError("the token response carried no access token")
        return token

    def get_all(self, path: str, *, optional: bool = False) -> list[dict]:
        url = f"{self.graph}{path}"
        out: list[dict] = []
        pages = 0
        while url and pages < self.max_pages and len(out) < self.max_objects:
            if not net_guard.same_origin(self.graph, url):
                raise IdentityCollectError("Graph returned a next page on another origin")
            response = self.http.get(url, headers={"Authorization": f"Bearer {self.token}",
                                                   "ConsistencyLevel": "eventual"})
            pages += 1
            if response.status_code != 200:
                if optional and response.status_code in OPTIONAL_STATUS:
                    raise _Optional(path)
                raise IdentityCollectError(f"GET {path.split('?')[0]} answered {response.status_code}")
            body = response.json() or {}
            out.extend(v for v in (body.get("value") or []) if isinstance(v, dict))
            url = body.get("@odata.nextLink")
        return out[: self.max_objects]


def _creds(app: dict) -> list[dict[str, Any]]:
    out = []
    for kind, field in (("password", "passwordCredentials"), ("certificate", "keyCredentials")):
        for cred in app.get(field) or []:
            if isinstance(cred, dict):
                out.append({"key_id": cred.get("keyId"), "display_name": cred.get("displayName"),
                            "type": kind, "start": cred.get("startDateTime"),
                            "end": cred.get("endDateTime")})
    return out


USER_SELECT = ("id,displayName,userPrincipalName,accountEnabled,userType,createdDateTime,"
               "onPremisesSyncEnabled,passwordPolicies,lastPasswordChangeDateTime,mail")


def test_connection(cfg: dict[str, Any], secret: str | None) -> dict[str, Any]:
    client = GraphClient(cfg, secret)
    try:
        org = client.get_all("/v1.0/organization?$select=id,displayName")
        return {"ok": True, "tenant": (org[0].get("displayName") if org else None)}
    finally:
        client.close()


def collect(cfg: dict[str, Any], secret: str | None) -> Snapshot:
    client = GraphClient(cfg, secret)
    snap = Snapshot(kind="entra")
    try:
        _collect(client, snap)
    finally:
        client.close()
    return snap


def _collect(client: GraphClient, snap: Snapshot) -> None:
    av = snap.availability
    try:
        users = client.get_all(f"/v1.0/users?$select={USER_SELECT},signInActivity&$top=999", optional=True)
        av["signInActivity"] = True
    except _Optional:
        av["signInActivity"] = False
        users = client.get_all(f"/v1.0/users?$select={USER_SELECT}&$top=999")
    for u in users:
        u = A.sanitize(u)
        activity = u.get("signInActivity") or {}
        moments = [A.to_datetime(activity.get(k)) for k in
                   ("lastSignInDateTime", "lastNonInteractiveSignInDateTime", "lastSuccessfulSignInDateTime")]
        moments = [m for m in moments if m]
        flags = []
        if "DisablePasswordExpiration" in str(u.get("passwordPolicies") or ""):
            flags.append("DONT_EXPIRE_PASSWORD")
        if "DisableStrongPassword" in str(u.get("passwordPolicies") or ""):
            flags.append("WEAK_PASSWORD_ALLOWED")
        if u.get("onPremisesSyncEnabled"):
            flags.append("SYNCED_FROM_ON_PREMISES")
        snap.add(PrincipalRec(
            external_id=str(u["id"]), kind="user",
            name=u.get("userPrincipalName") or u.get("displayName") or str(u["id"]),
            upn=u.get("userPrincipalName"), display_name=u.get("displayName"),
            enabled=u.get("accountEnabled") is not False,
            user_type=str(u.get("userType") or "member").lower(), flags=flags,
            last_logon_at=max(moments) if moments else None,
            pwd_last_set_at=A.to_datetime(u.get("lastPasswordChangeDateTime")),
            created_at=A.to_datetime(u.get("createdDateTime")),
            attributes={"mail": u["mail"]} if u.get("mail") else {}))

    for g in client.get_all("/v1.0/groups?$select=id,displayName,securityEnabled,isAssignableToRole,"
                            "groupTypes,mailEnabled&$top=999"):
        snap.add(PrincipalRec(external_id=str(g["id"]), kind="group",
                              name=g.get("displayName") or str(g["id"]),
                              display_name=g.get("displayName"),
                              attributes={"role_assignable": bool(g.get("isAssignableToRole")),
                                          "security_enabled": bool(g.get("securityEnabled"))}))

    for sp in client.get_all("/v1.0/servicePrincipals?$select=id,appId,displayName,servicePrincipalType,"
                             "accountEnabled,passwordCredentials,keyCredentials,appOwnerOrganizationId&$top=999"):
        snap.add(PrincipalRec(external_id=str(sp["id"]), kind="service_principal",
                              name=sp.get("displayName") or str(sp["id"]),
                              display_name=sp.get("displayName"),
                              enabled=sp.get("accountEnabled") is not False,
                              attributes={"app_id": sp.get("appId"),
                                          "type": sp.get("servicePrincipalType"),
                                          "owner_tenant": sp.get("appOwnerOrganizationId")},
                              credentials=_creds(sp)))
    try:
        apps = client.get_all("/v1.0/applications?$select=id,appId,displayName,passwordCredentials,"
                              "keyCredentials,signInAudience&$top=999", optional=True)
        av["applications"] = True
    except _Optional:
        apps = []
        av["applications"] = False
    for app in apps:
        snap.add(PrincipalRec(external_id=f"app:{app['id']}", kind="application",
                              name=app.get("displayName") or str(app["id"]),
                              display_name=app.get("displayName"),
                              attributes={"app_id": app.get("appId"),
                                          "audience": app.get("signInAudience")},
                              credentials=_creds(app)))

    role_groups: set[str] = set()
    for role in client.get_all("/v1.0/directoryRoles?$select=id,displayName,roleTemplateId"):
        template = str(role.get("roleTemplateId") or role["id"])
        role_ext = f"role:{template}"
        snap.add(PrincipalRec(external_id=role_ext, kind="role",
                              name=role.get("displayName") or template,
                              display_name=role.get("displayName"),
                              attributes={"role_template": template}))
        for member in client.get_all(f"/v1.0/directoryRoles/{quote(str(role['id']), safe='')}"
                                     "/members?$select=id"):
            snap.edge(role_ext, str(member.get("id")))
            if str(member.get("@odata.type") or "").endswith("group"):
                role_groups.add(str(member.get("id")))

    try:
        eligible = client.get_all("/v1.0/roleManagement/directory/roleEligibilityScheduleInstances"
                                  "?$select=principalId,roleDefinitionId,directoryScopeId", optional=True)
        av["pim"] = True
    except _Optional:
        eligible = []
        av["pim"] = False
    if eligible:
        definitions = {}
        try:
            for d in client.get_all("/v1.0/roleManagement/directory/roleDefinitions"
                                    "?$select=id,displayName,templateId", optional=True):
                definitions[str(d.get("templateId") or d.get("id"))] = d.get("displayName")
        except _Optional:
            pass
        for item in eligible:
            template = str(item.get("roleDefinitionId") or "")
            if not template:
                continue
            role_ext = f"role:{template}"
            snap.add(PrincipalRec(external_id=role_ext, kind="role",
                                  name=definitions.get(template) or template,
                                  display_name=definitions.get(template),
                                  attributes={"role_template": template}))
            snap.edge(role_ext, str(item.get("principalId")), "eligible")

    # Members of role-assignable groups and of groups holding a role (bounded).
    expand = [r for r in snap.principals.values() if r.kind == "group"
              and (r.attributes.get("role_assignable") or r.external_id in role_groups)][:200]
    for group in expand:
        for member in client.get_all(f"/v1.0/groups/{quote(group.external_id, safe='')}/members?$select=id"):
            snap.edge(group.external_id, str(member.get("id")))

    try:
        policies = client.get_all("/v1.0/identity/conditionalAccess/policies", optional=True)
        av["conditionalAccess"] = True
    except _Optional:
        policies = []
        av["conditionalAccess"] = False
    for p in policies:
        conditions = p.get("conditions") or {}
        users = conditions.get("users") or {}
        apps_cond = conditions.get("applications") or {}
        grant = p.get("grantControls") or {}
        snap.policies.append({"kind": "conditional_access", "name": p.get("displayName") or p.get("id"),
                              "data": {
            "id": p.get("id"), "state": p.get("state"),
            "include_users": users.get("includeUsers") or [],
            "include_roles": users.get("includeRoles") or [],
            "exclude_users_count": len(users.get("excludeUsers") or []),
            "exclude_groups_count": len(users.get("excludeGroups") or []),
            "include_applications": apps_cond.get("includeApplications") or [],
            "client_app_types": conditions.get("clientAppTypes") or [],
            "built_in_controls": grant.get("builtInControls") or [],
            "authentication_strength": bool(grant.get("authenticationStrength")),
        }})
