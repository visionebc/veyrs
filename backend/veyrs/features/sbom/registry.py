"""Public-registry presence check for dependency-confusion indicators.

OFF by default (tenant setting ``registry_check``). When on, a component whose
name matches one of the tenant's INTERNAL namespace patterns is looked up on
the public registry of its ecosystem; a hit means somebody published a package
under a name the tenant considers its own -- the precondition of a
dependency-confusion attack. Only a yes/no is kept. Outbound calls go through
the trust store and the outbound guard, bounded in count and time.
"""
from __future__ import annotations

import json
import logging
from typing import Any
from urllib.parse import quote

from ...services import net_guard, trust_store
from ...services import outbound_proxy

log = logging.getLogger("veyrs.sbom.registry")
MAX_LOOKUPS = 50


def lookup_url(ecosystem: str, name: str) -> str | None:
    if ecosystem == "npm":
        return "https://registry.npmjs.org/" + quote(name, safe="@").replace("/", "%2F")
    if ecosystem == "PyPI":
        return f"https://pypi.org/pypi/{quote(name, safe='')}/json"
    if ecosystem == "NuGet":
        return f"https://api.nuget.org/v3-flatcontainer/{quote(name.lower(), safe='')}/index.json"
    if ecosystem == "Maven" and ":" in name:
        group, artifact = name.split(":", 1)
        q = quote(f'g:"{group}" AND a:"{artifact}"', safe="")
        return f"https://search.maven.org/solrsearch/select?q={q}&rows=1&wt=json"
    return None


def exists_publicly(packages: list[tuple[str, str]], *, transport=None) -> dict[tuple[str, str], bool | None]:  # noqa: ANN001
    """{(ecosystem, name): True | False | None (unknown / not checked)}."""
    import httpx

    out: dict[tuple[str, str], bool | None] = {}
    kwargs: dict[str, Any] = {"timeout": 10.0, "headers": {"User-Agent": "VEYRS-SBOM"}}
    if transport is not None:
        kwargs["transport"] = transport
    else:
        kwargs.update(outbound_proxy.client_kwargs(trust_store.httpx_verify(), guard=True))
    with httpx.Client(**kwargs) as client:
        for i, (eco, name) in enumerate(packages):
            url = lookup_url(eco, name)
            if url is None or i >= MAX_LOOKUPS:
                out[(eco, name)] = None
                continue
            try:
                net_guard.check_url(url)
                resp = client.get(url)
            except Exception as exc:  # noqa: BLE001 - unknown, never "absent"
                log.info("registry lookup for %s:%s failed: %s", eco, name, exc.__class__.__name__)
                out[(eco, name)] = None
                continue
            if resp.status_code == 404:
                out[(eco, name)] = False
            elif resp.status_code == 200:
                if eco == "Maven":
                    try:
                        out[(eco, name)] = int(json.loads(resp.text)["response"]["numFound"]) > 0
                    except (ValueError, KeyError, TypeError):
                        out[(eco, name)] = None
                else:
                    out[(eco, name)] = True
            else:
                out[(eco, name)] = None
    return out
