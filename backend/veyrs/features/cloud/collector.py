"""Live, read-only collection from a Kubernetes API server.

GET requests only, to the documented list endpoints, with the cluster's bearer
token. The token should belong to a service account bound to a read-only
ClusterRole (see docs/functional/cloud-security.md); this code cannot make the
token read-only, but it never issues a verb other than GET, which the tests
assert on the transport.

TLS: verification against the installation trust store (public roots plus the
private CAs in `services.trust_store`), plus the cluster's own CA PEM when the
operator stored one -- API servers are usually signed by a cluster-local CA.
`verify_tls=False` is the operator's explicit choice and is honoured.
The URL passes `services.net_guard.check_url` first (no metadata/link-local).
"""
from __future__ import annotations

import ssl
from typing import Any, Callable
from urllib.parse import urlencode

import certifi
import httpx

from ...services import net_guard, trust_store
from ...services import outbound_proxy

#: (path, kind stamped on each item -- list responses omit it)
ENDPOINTS = (
    ("/apis/rbac.authorization.k8s.io/v1/clusterroles", "ClusterRole"),
    ("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", "ClusterRoleBinding"),
    ("/apis/rbac.authorization.k8s.io/v1/roles", "Role"),
    ("/apis/rbac.authorization.k8s.io/v1/rolebindings", "RoleBinding"),
    ("/api/v1/serviceaccounts", "ServiceAccount"),
    ("/api/v1/pods", "Pod"),
)
PAGE_LIMIT = 500
MAX_PAGES = 40
MAX_OBJECTS = 50_000
TIMEOUT = 20.0


#: Test seam: a transport (httpx.MockTransport) used instead of the network.
_transport_override: httpx.BaseTransport | None = None


def set_transport(transport: httpx.BaseTransport | None) -> None:
    global _transport_override
    _transport_override = transport


class CollectError(RuntimeError):
    """Collection failed; the message never contains the token."""


def _verify(verify_tls: bool, ca_pem: str | None) -> ssl.SSLContext | bool:
    if not verify_tls:
        return False
    if not ca_pem:
        return trust_store.httpx_verify(True)
    ctx = ssl.create_default_context(cafile=certifi.where())
    extra = trust_store.extra_pem()
    if extra:
        ctx.load_verify_locations(cadata=extra)
    try:
        ctx.load_verify_locations(cadata=ca_pem)
    except ssl.SSLError as exc:
        raise CollectError(f"the cluster CA is not a valid PEM certificate: {exc.reason}") from None
    return ctx


def _strip(obj: dict) -> dict:
    """Keep what the analyzer reads; drop managedFields and bulky status."""
    meta = dict(obj.get("metadata") or {})
    meta.pop("managedFields", None)
    annotations = meta.get("annotations") or {}
    # last-applied-configuration repeats the whole object, Secrets' included.
    meta["annotations"] = {k: v for k, v in annotations.items()
                           if k != "kubectl.kubernetes.io/last-applied-configuration"}
    keep = {k: obj[k] for k in ("rules", "roleRef", "subjects", "aggregationRule",
                                "automountServiceAccountToken") if k in obj}
    if "spec" in obj:
        keep["spec"] = obj["spec"]
    return {**keep, "metadata": meta}


def collect(server_url: str, token: str, *, verify_tls: bool = True, ca_pem: str | None = None,
            transport: httpx.BaseTransport | None = None,
            check_url: Callable[[str], None] | None = None) -> list[dict]:
    """Every RBAC object, service account and pod the token may list."""
    base = server_url.rstrip("/")
    try:
        (check_url or net_guard.check_url)(base)
    except net_guard.OutboundBlocked as exc:
        raise CollectError(str(exc)) from None
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    objects: list[dict] = []
    kwargs: dict[str, Any] = {"timeout": TIMEOUT, "headers": headers, "follow_redirects": False}
    transport = transport or _transport_override
    if transport is not None:
        kwargs["transport"] = transport
    else:
        kwargs.update(outbound_proxy.client_kwargs(_verify(verify_tls, ca_pem)))
    with httpx.Client(**kwargs) as client:
        for path, kind in ENDPOINTS:
            cont: str | None = None
            for _page in range(MAX_PAGES):
                query = {"limit": PAGE_LIMIT, **({"continue": cont} if cont else {})}
                try:
                    response = client.get(f"{base}{path}?{urlencode(query)}")
                except httpx.HTTPError as exc:
                    raise CollectError(f"{path}: {exc.__class__.__name__}") from None
                if response.status_code == 403 and kind in ("ServiceAccount", "Pod"):
                    break   # RBAC-only token: workloads are optional
                if response.status_code != 200:
                    raise CollectError(f"{path}: HTTP {response.status_code}")
                try:
                    body = response.json()
                except ValueError:
                    raise CollectError(f"{path}: the response is not JSON") from None
                for item in body.get("items") or []:
                    if isinstance(item, dict):
                        objects.append({**_strip(item), "kind": kind})
                if len(objects) > MAX_OBJECTS:
                    raise CollectError(f"more than {MAX_OBJECTS} objects; upload a dump instead")
                cont = (body.get("metadata") or {}).get("continue") or None
                if not cont:
                    break
    return objects
