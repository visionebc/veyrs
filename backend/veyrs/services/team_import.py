"""Teams that already exist somewhere else, brought in rather than retyped.

    NetBox tenants / sites / roles  --\\
                                       >-- Candidate[] -- plan() -- apply() -- teams
    LDAP or Active Directory groups --/     (no DB)      (read)     (writes)

Two providers because the answer to "who owns this host" lives in two
different places and neither is wrong:

* **NetBox** already says which *tenant* or *site* a device belongs to, and the
  asset sync stages that answer as `team_label` on every record. Importing the
  tenants themselves turns a label into a Team that findings, SLAs and
  escalation chains can actually hang off.
* **The directory** is where the humans are. An AD group is a team that already
  has the right people in it, maintained by somebody whose job that is.

What this may not do
--------------------
**It never deletes a team.** A team absent from the import is reported as
`orphan` and left alone. The alternative -- reconciling by deletion -- means a
filter typo, an expired bind password or a directory outage silently detaches
every finding, ticket and escalation chain that pointed at it, and nothing on
the screen would say so. Ownership is not a cache.

**It never creates a user.** Membership maps directory accounts to VEYRS
accounts that already exist. Provisioning from the directory is
`jit_provisioning`, which ships off for a reason (see `services/ldap_auth`);
an importer that created accounts as a side effect of importing a team would
be a way around that decision rather than a feature.
"""
from __future__ import annotations

import contextlib
import dataclasses
import logging
import re
import uuid
from typing import Any, Iterable, Iterator
from urllib.parse import urlsplit

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import Asset, Team, TeamMember, User
from ..models.cmdb import AssetSource, AssetSourceRecord
from . import audit, cmdb, ldap_auth
from .cmdb import CmdbError, _json_body, credentials_of

log = logging.getLogger("veyrs.team_import")

PROVIDERS: tuple[str, ...] = ("netbox", "ldap")

#: What in NetBox may stand for a team, and what it is called on screen. A
#: closed map for the same reason `NETBOX_COLLECTIONS` is one: a free-text path
#: that 404s reads to the operator as "NetBox is down".
#:
#: `tenancy.tenants` is first because it is the collection the asset driver
#: already reads into `team_label`, so importing it makes the labels resolve.
NETBOX_TEAM_COLLECTIONS: dict[str, dict[str, str]] = {
    "tenancy.tenants": {"path": "/api/tenancy/tenants/", "label": "Tenants"},
    "dcim.sites": {"path": "/api/dcim/sites/", "label": "Sites"},
    "tenancy.contact-groups": {"path": "/api/tenancy/contact-groups/",
                               "label": "Contact groups"},
    "dcim.device-roles": {"path": "/api/dcim/device-roles/", "label": "Device roles"},
}

#: Any other NetBox list may stand for a team too (0.61.0): contacts, contact
#: roles, regions, tenant groups, a plugin's list. The four above are only the
#: common answers. What keeps a free-text key from turning into a 404 that
#: reads as "NetBox is down" is that the console offers only what
#: `netbox_lists` found in NetBox's OWN API root, and that a list NetBox does
#: not have is named as such (`TeamImportInvalid`), never reported as an outage.
NETBOX_LIST_KEY = re.compile(r"^[a-z0-9][a-z0-9_-]*(\.[a-z0-9][a-z0-9_-]*){1,2}$")
#: Lists that are never a team and that a search must not offer: credentials
#: (tokens), NetBox's own config, and the apps that list machinery, not things.
NETBOX_LIST_EXCLUDED: frozenset[str] = frozenset({"users.tokens", "users.config"})
NETBOX_APPS_EXCLUDED: frozenset[str] = frozenset({"core", "status", "schema"})
MAX_LIST_RESULTS = 200

MAX_TEAMS = 500
PAGE_SIZE = 200
MAX_PAGES = 20
SLUG_MAX = 80
NAME_MAX = 160


class TeamImportError(RuntimeError):
    """A provider could not be reached, read, or understood."""


class TeamImportInvalid(TeamImportError):
    """The request names something that cannot exist (422, not 502)."""


@dataclasses.dataclass(frozen=True)
class Candidate:
    """One team a provider reported, before anything has been written."""

    slug: str
    name: str
    description: str | None = None
    email: str | None = None
    #: Where it came from, kept so a second import can tell its own rows from
    #: a team somebody typed by hand.
    external_ref: str | None = None
    member_usernames: tuple[str, ...] = ()


def slugify(value: str) -> str:
    """A team slug from a tenant name or a group CN.

    Not reversible and not meant to be: `teams.slug` is unique per tenant, so
    two directory groups that differ only in punctuation collide -- and that
    collision is REPORTED as a conflict rather than resolved by appending a
    number. A team called `soc-analysts-2` that nobody named is worse than a
    row the operator is asked about.
    """
    text = re.sub(r"[^a-z0-9]+", "-", (value or "").strip().lower()).strip("-")
    return text[:SLUG_MAX] or ""


# ---------------------------------------------------------------------------
# Providers
# ---------------------------------------------------------------------------
def netbox_list_path(collection: str) -> str:
    """The API path of a NetBox list key (`tenancy.contacts` -> `/api/tenancy/contacts/`)."""
    spec = NETBOX_TEAM_COLLECTIONS.get(collection)
    if spec is not None:
        return spec["path"]
    key = (collection or "").strip().lower()
    if (not NETBOX_LIST_KEY.match(key) or key in NETBOX_LIST_EXCLUDED
            or key.split(".")[0] in NETBOX_APPS_EXCLUDED):
        raise TeamImportInvalid(
            f"{collection!r} is not a NetBox list VEYRS can read teams from; "
            "search NetBox for the list and pick one it reports")
    return "/api/" + key.replace(".", "/") + "/"


@contextlib.contextmanager
def _netbox(source: AssetSource) -> Iterator[tuple[Any, dict[str, str]]]:
    """A signed-in NetBox client for one source: its token, or its username and
    password exchanged for a short-lived read-only token (the same two methods
    the asset driver accepts since 0.54.0; this reader only took a token)."""
    if source.driver != "netbox":
        raise TeamImportError(
            f"source {source.slug!r} is a {source.driver} source; teams can only "
            "be read from a NetBox source")
    credentials = credentials_of(source)
    token = str(credentials.get("token") or "").strip()
    username = str(credentials.get("username") or "").strip()
    password = str(credentials.get("password") or "")
    if not token and not (username and password):
        raise TeamImportError(
            "this NetBox source has no API token, and no username and password")
    import httpx  # local, like services/cmdb: `import veyrs` stays network-free

    try:
        with cmdb._client(cmdb.spec_for(source)) as client:
            issued = None if token else cmdb.netbox_provision(client, username, password)
            authorization = issued["authorization"] if issued else f"Token {token}"
            headers = {"Authorization": authorization, "Accept": "application/json"}
            try:
                yield client, headers
            finally:
                if issued:
                    cmdb.netbox_revoke(client, issued, headers)
    except CmdbError as exc:
        raise TeamImportError(str(exc)) from exc
    except httpx.HTTPError as exc:
        # Same wording as cmdb.fetch_records. Before 0.61.0 an unreachable
        # NetBox escaped as a 500 "internal server error" from this importer.
        base = str(getattr(source, "base_url", "") or "")
        host = urlsplit(base).netloc or base or "NetBox"
        raise TeamImportError(
            f"could not reach {host}: {exc or type(exc).__name__}. Check the base URL "
            "and that VEYRS can route to it.") from exc


def _api_children(body: Any, depth: int) -> list[tuple[str, ...]]:
    """The lists an API index names, as path segments after `/api/`.

    Read from the URL PATH, never the host: NetBox answers with the hostname it
    believes it has, which behind a proxy is not the one VEYRS reached.
    """
    if not isinstance(body, dict):
        return []
    out: list[tuple[str, ...]] = []
    for value in body.values():
        if not isinstance(value, str):
            continue
        path = urlsplit(value).path
        at = path.find("/api/")
        if at < 0:
            continue
        parts = tuple(p for p in path[at + 5:].split("/") if p)
        if len(parts) == depth and all(re.fullmatch(r"[a-z0-9][a-z0-9_-]*", p) for p in parts):
            out.append(parts)
    return out


def _list_label(parts: tuple[str, ...]) -> str:
    words = [p.replace("-", " ").replace("_", " ") for p in parts]
    if parts[0] == "plugins":
        return f"Plugin {words[1]} \u00b7 {words[2].capitalize()}"
    return f"{words[0].capitalize()} \u00b7 {words[1].capitalize()}"


def netbox_lists(source: AssetSource, query: str = "") -> dict[str, Any]:
    """Every list this NetBox publishes, filtered by `query` (all words must match).

    Discovered from NetBox's own API root, so a plugin's list or one added in a
    later NetBox release is offered without a VEYRS change, and nothing is
    offered that this NetBox does not have.
    """
    words = [w for w in (query or "").lower().split() if w]
    found: list[tuple[str, ...]] = []
    with _netbox(source) as (client, headers):
        root = _json_body(client.get("/api/", headers=headers), "reading the NetBox API root")
        for (app,) in _api_children(root, 1):
            if app in NETBOX_APPS_EXCLUDED:
                continue
            index = _json_body(client.get(f"/api/{app}/", headers=headers),
                               f"reading the NetBox {app} API")
            if app != "plugins":
                found.extend(_api_children(index, 2))
                continue
            for plugin in _api_children(index, 2):
                found.extend(_api_children(
                    _json_body(client.get("/api/" + "/".join(plugin) + "/", headers=headers),
                               f"reading the NetBox plugin {plugin[1]} API"), 3))
    lists = []
    for parts in sorted(set(found)):
        key = ".".join(parts)
        if key in NETBOX_LIST_EXCLUDED:
            continue
        label = _list_label(parts)
        haystack = f"{key} {label}".lower()
        if all(w in haystack for w in words):
            lists.append({"key": key, "label": label,
                          "path": "/api/" + "/".join(parts) + "/",
                          "common": key in NETBOX_TEAM_COLLECTIONS})
    return {"query": query or "", "total": len(lists), "lists": lists[:MAX_LIST_RESULTS],
            "truncated": len(lists) > MAX_LIST_RESULTS}


def _row_name(row: dict) -> str:
    """`name` where the list has one; NetBox's `display` for every other list."""
    for key in ("name", "display"):
        value = row.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _pick(row: dict, fields: dict[str, str] | None, target: str, fallback: Any) -> Any:
    """`fields[target]` read out of the row when the operator chose a path (0.66.0)."""
    if fields and fields.get(target):
        return cmdb.dig(row, fields[target])
    return fallback


def from_netbox(source: AssetSource, collection: str, query: str = "",
                fields: dict[str, str] | None = None) -> list[Candidate]:
    """Read one NetBox list as a list of candidate teams.

    `query` is NetBox's own filter (`group=security&status=active`) and
    `fields` names the path that holds each team attribute (`name`, `slug`,
    `description`, `email`) -- both from a NetBox template or chosen in the
    console (0.66.0). Without them: `name` (else `display`), NetBox's slug,
    description or title, email.
    """
    from .netbox_template import filter_params

    path = netbox_list_path(collection)
    out: list[Candidate] = []
    where = filter_params(query)
    offset = 0
    with _netbox(source) as (client, headers):
        for _ in range(MAX_PAGES):
            params = [("limit", PAGE_SIZE), ("offset", offset), *where]
            response = client.get(path, params=params, headers=headers)
            if response.status_code == 404:
                # A list this NetBox does not have, not an outage.
                raise TeamImportInvalid(
                    f"this NetBox has no list {path}; search NetBox for the list "
                    "and pick one it reports")
            body = _json_body(response, f"reading NetBox {collection}")
            rows = (body.get("results") if isinstance(body, dict) else body) or []
            for row in rows:
                if not isinstance(row, dict):
                    continue
                name = _pick(row, fields, "name", None) if fields else _row_name(row)
                name = str(name).strip() if isinstance(name, (str, int, float)) else ""
                if not name:
                    continue
                # NetBox has its own slug on most of these. Preferring it
                # keeps the two systems saying the same word, which is the
                # entire value of importing rather than retyping.
                raw_slug = _pick(row, fields, "slug", row.get("slug"))
                slug = slugify(raw_slug if isinstance(raw_slug, str) and raw_slug.strip() else name)
                if not slug:
                    continue
                email = _pick(row, fields, "email", row.get("email"))
                about = _pick(row, fields, "description",
                              row.get("description") or row.get("title") or "") or ""
                out.append(Candidate(
                    slug=slug,
                    name=name[:NAME_MAX],
                    description=(about.strip() if isinstance(about, str) else "") or None,
                    # Contacts carry an address; a team made from one is
                    # reachable at it from day one.
                    email=email.strip() if isinstance(email, str) and "@" in email else None,
                    external_ref=f"netbox:{collection}:{row.get('id')}",
                ))
            if len(out) >= MAX_TEAMS or not rows:
                break
            if not (isinstance(body, dict) and body.get("next")):
                break
            offset += len(rows)
    return out[:MAX_TEAMS]


def from_ldap(session: Session, organization_id: uuid.UUID, *,
              with_members: bool = False) -> list[Candidate]:
    """Read the directory's groups as candidate teams."""
    try:
        found = ldap_auth.groups(session, organization_id, with_members=with_members)
    except ldap_auth.LdapError as exc:
        raise TeamImportError(str(exc)) from exc
    out: list[Candidate] = []
    for group in found:
        slug = slugify(group.name)
        if not slug:
            continue
        out.append(Candidate(
            slug=slug,
            name=group.name[:NAME_MAX],
            description=group.description,
            email=group.email,
            external_ref=f"ldap:{group.dn}",
            member_usernames=group.member_usernames,
        ))
    return out


def collect(session: Session, organization_id: uuid.UUID, *, provider: str,
            source: AssetSource | None = None, collection: str | None = None,
            with_members: bool = False, query: str = "",
            fields: dict[str, str] | None = None) -> list[Candidate]:
    if provider == "netbox":
        if source is None or not collection:
            raise TeamImportError("the netbox provider needs a source and a collection")
        return from_netbox(source, collection, query, fields)
    if provider == "ldap":
        return from_ldap(session, organization_id, with_members=with_members)
    raise TeamImportError(f"unknown provider {provider!r}; expected one of {list(PROVIDERS)}")


# ---------------------------------------------------------------------------
# Plan and apply
# ---------------------------------------------------------------------------
def plan(session: Session, organization_id: uuid.UUID,
         candidates: Iterable[Candidate]) -> dict[str, Any]:
    """What an import would do. Writes nothing, and is what `apply` reports back.

    The same function backs the preview and the confirmation, so the screen the
    operator approved and the summary they are shown afterwards cannot describe
    two different things.
    """
    existing = {
        t.slug: t for t in session.execute(
            select(Team).where(Team.organization_id == organization_id)
        ).scalars()
    }
    rows: list[dict[str, Any]] = []
    seen: dict[str, Candidate] = {}
    for candidate in candidates:
        if candidate.slug in seen:
            rows.append({
                "slug": candidate.slug, "name": candidate.name, "action": "conflict",
                "detail": f"two source rows resolve to the slug {candidate.slug!r} "
                          f"({seen[candidate.slug].name!r} and {candidate.name!r}); "
                          "rename one of them at the source",
            })
            continue
        seen[candidate.slug] = candidate
        team = existing.get(candidate.slug)
        if team is None:
            rows.append({"slug": candidate.slug, "name": candidate.name,
                         "action": "create", "detail": None})
            continue
        changes = {
            field: getattr(candidate, field)
            for field in ("name", "description", "email")
            if getattr(candidate, field) and getattr(candidate, field) != getattr(team, field)
        }
        rows.append({
            "slug": candidate.slug, "name": candidate.name,
            "action": "update" if changes else "unchanged",
            "team_id": str(team.id),
            "detail": ", ".join(sorted(changes)) or None,
        })
    # Reported, never acted on. See the module docstring.
    for slug, team in sorted(existing.items()):
        if slug not in seen:
            rows.append({"slug": slug, "name": team.name, "action": "orphan",
                         "team_id": str(team.id),
                         "detail": "present in VEYRS, absent from this source; "
                                   "left untouched"})
    counts: dict[str, int] = {}
    for row in rows:
        counts[row["action"]] = counts.get(row["action"], 0) + 1
    return {"rows": rows, "counts": counts, "total": len(rows)}


def apply(session: Session, organization_id: uuid.UUID,
          candidates: Iterable[Candidate], *, provider: str,
          update_existing: bool = False, import_members: bool = False,
          actor_id: uuid.UUID | None = None,
          actor_label: str = "system") -> dict[str, Any]:
    """Create the teams that do not exist. Optionally reconcile the ones that do."""
    candidates = list(candidates)
    outcome = plan(session, organization_id, candidates)
    by_slug = {c.slug: c for c in candidates}
    existing = {
        t.slug: t for t in session.execute(
            select(Team).where(Team.organization_id == organization_id)
        ).scalars()
    }
    created: list[str] = []
    updated: list[str] = []
    for row in outcome["rows"]:
        candidate = by_slug.get(row["slug"])
        if candidate is None or row["action"] in ("orphan", "conflict"):
            continue
        team = existing.get(candidate.slug)
        if team is None:
            team = Team(
                organization_id=organization_id, slug=candidate.slug,
                name=candidate.name, description=candidate.description,
                email=candidate.email, escalation_chain={},
            )
            session.add(team)
            session.flush()
            existing[candidate.slug] = team
            created.append(candidate.slug)
        elif row["action"] == "update" and update_existing:
            # `manager_id`, `department_id` and `escalation_chain` are NEVER
            # touched. They are decisions somebody made inside VEYRS about who
            # gets paged; no external system knows them, so a sync that reset
            # them would be destroying data it cannot restore.
            team.name = candidate.name
            if candidate.description:
                team.description = candidate.description
            if candidate.email:
                team.email = candidate.email
            updated.append(candidate.slug)

    members = _sync_members(session, organization_id, by_slug, existing) \
        if import_members else {"added": 0, "unmatched": []}

    session.flush()
    audit.record(
        session, action="teams.imported", object_type="team",
        object_label=f"{provider}: {len(created)} created, {len(updated)} updated",
        organization_id=organization_id, actor_id=actor_id, actor_label=actor_label,
        changes={"provider": provider, "created": created, "updated": updated,
                 "counts": outcome["counts"], "members_added": members["added"]},
    )
    return {**outcome, "created": created, "updated": updated, "members": members}


def _sync_members(session: Session, organization_id: uuid.UUID,
                  by_slug: dict[str, Candidate],
                  teams: dict[str, Team]) -> dict[str, Any]:
    """Seat directory accounts on their team, where the account already exists.

    Matched on `username` first and `email` second, both lowercased -- the two
    identifiers `POST /auth/login` already accepts, so a person is seated under
    the same name they sign in with. Nobody is ever REMOVED from a team here:
    a person taken out of a group has usually changed job, not stopped owning
    the tickets already assigned to them.
    """
    wanted: dict[str, set[uuid.UUID]] = {}
    unmatched: list[str] = []
    lookup: dict[str, uuid.UUID] = {}
    for user in session.execute(
        select(User).where(User.organization_id == organization_id)
    ).scalars():
        if user.username:
            lookup[user.username.lower()] = user.id
        if user.email:
            lookup.setdefault(user.email.lower(), user.id)
            lookup.setdefault(user.email.lower().split("@")[0], user.id)

    for slug, candidate in by_slug.items():
        team = teams.get(slug)
        if team is None or not candidate.member_usernames:
            continue
        for name in candidate.member_usernames:
            user_id = lookup.get(name.lower())
            if user_id is None:
                if name not in unmatched:
                    unmatched.append(name)
                continue
            wanted.setdefault(slug, set()).add(user_id)

    added = 0
    for slug, user_ids in wanted.items():
        team = teams[slug]
        present = {
            m.user_id for m in session.execute(
                select(TeamMember).where(TeamMember.team_id == team.id)
            ).scalars()
        }
        for user_id in user_ids - present:
            session.add(TeamMember(organization_id=organization_id, team_id=team.id,
                                   user_id=user_id, role_in_team="member"))
            added += 1
    return {"added": added, "unmatched": unmatched[:50],
            "unmatched_total": len(unmatched)}


# ---------------------------------------------------------------------------
# Assigning assets to the teams that were just imported
# ---------------------------------------------------------------------------
def assign_from_records(session: Session, organization_id: uuid.UUID,
                        source: AssetSource, *, dry_run: bool = False,
                        overwrite: bool = False,
                        actor_id: uuid.UUID | None = None,
                        actor_label: str = "system") -> dict[str, Any]:
    """Point matched assets at the team their staged `team_label` names.

    Reads the STAGING rows, not the source: the label was captured by a sync
    that already happened, so this cannot disagree with what the operator
    reviewed, and it works while NetBox is unreachable.

    `Asset.team_id` is not in `PROMOTABLE_FIELDS` and this is not promotion --
    promotion copies description, this re-parents a host. It is a separate,
    explicitly-asked-for act, and `overwrite` is off so an asset somebody
    already assigned by hand keeps that assignment.
    """
    teams = {
        t.slug: t for t in session.execute(
            select(Team).where(Team.organization_id == organization_id)
        ).scalars()
    }
    by_name = {t.name.strip().lower(): t for t in teams.values()}
    records = session.execute(
        select(AssetSourceRecord).where(
            AssetSourceRecord.organization_id == organization_id,
            AssetSourceRecord.source_id == source.id,
            AssetSourceRecord.asset_id.isnot(None),
            AssetSourceRecord.team_label.isnot(None),
        )
    ).scalars().all()

    assigned = 0
    skipped_assigned = 0
    unknown_labels: list[str] = []
    for record in records:
        label = (record.team_label or "").strip()
        team = by_name.get(label.lower()) or teams.get(slugify(label))
        if team is None:
            if label and label not in unknown_labels:
                unknown_labels.append(label)
            continue
        asset = session.get(Asset, record.asset_id)
        if asset is None or asset.organization_id != organization_id:
            continue
        if asset.team_id == team.id:
            continue
        if asset.team_id is not None and not overwrite:
            skipped_assigned += 1
            continue
        if not dry_run:
            asset.team_id = team.id
        assigned += 1

    result = {
        "records": len(records), "assigned": assigned,
        "already_assigned_elsewhere": skipped_assigned,
        "unknown_labels": unknown_labels[:50],
        "unknown_labels_total": len(unknown_labels),
        "dry_run": dry_run,
    }
    if not dry_run and assigned:
        session.flush()
        audit.record(
            session, action="teams.assets_assigned", object_type="asset_source",
            object_id=source.id, object_label=source.slug,
            organization_id=organization_id, actor_id=actor_id,
            actor_label=actor_label, changes=result,
        )
    return result


def available(session: Session, organization_id: uuid.UUID) -> list[dict[str, Any]]:
    """What the console renders in the provider picker, and why one is greyed out."""
    sources = session.execute(
        select(AssetSource).where(
            AssetSource.organization_id == organization_id,
            AssetSource.driver == "netbox",
        ).order_by(AssetSource.name)
    ).scalars().all()
    ldap_state = ldap_auth.state(session, organization_id)
    team_count = session.execute(
        select(func.count(Team.id)).where(Team.organization_id == organization_id)
    ).scalar_one()
    # `ready` must mean "this can be read RIGHT NOW", not "a row exists". A
    # source with no API token answers 403 at fetch time, so a picker that
    # offers it sends the operator into a failed run to discover a missing
    # credential the server already knew about. `is_enabled` is deliberately
    # NOT part of it, for the same reason it is not part of the LDAP check
    # below: importing teams is a READ, and an estate may want the org chart
    # without also putting the source on the sync schedule.
    usable = [s for s in sources if s.credentials_enc and (s.base_url or "").strip()]
    return [
        {
            "provider": "netbox",
            "label": "NetBox",
            "ready": bool(usable),
            "detail": _netbox_detail(sources, usable),
            "sources": [{"id": str(s.id), "slug": s.slug, "name": s.name,
                         "is_enabled": s.is_enabled,
                         "credentials_set": bool(s.credentials_enc),
                         "usable": s in usable,
                         #: The teams part of the source's NetBox template (0.66.0).
                         "template_teams": (s.netbox_template or {}).get("teams")}
                        for s in sources],
            "collections": [{"key": k, "label": v["label"], "path": v["path"]}
                            for k, v in NETBOX_TEAM_COLLECTIONS.items()],
            #: Any other list can be found with GET /teams/import/netbox-lists.
            "searchable": True,
            "supports_members": False,
            "member_detail": "NetBox holds no accounts VEYRS can seat on a team",
            "existing_teams": team_count,
        },
        {
            "provider": "ldap",
            "label": "LDAP / Active Directory",
            "ready": bool(ldap_state.get("library_available") and ldap_state.get("host")),
            "detail": _ldap_detail(ldap_state),
            "sources": [],
            "collections": [],
            "supports_members": True,
            "member_detail": "seats accounts that already exist in VEYRS; "
                             "it never creates one",
            "existing_teams": team_count,
        },
    ]


def _netbox_detail(sources: list, usable: list) -> str | None:
    """Name the reason a NetBox import cannot run, rather than just refusing."""
    if not sources:
        return "no NetBox asset source is configured on this tenant"
    if usable:
        return None
    without_token = [s.name for s in sources if not s.credentials_enc]
    if without_token:
        return ("no API token (nor username and password) on %s; add one under "
                "Administration -> Asset sources (NetBox answers 403 without it)"
                % ", ".join(without_token))
    return "no base URL on the configured NetBox source"


def _ldap_detail(state: dict[str, Any]) -> str | None:
    if not state.get("library_available"):
        return "the `ldap3` package is not installed on this node"
    if not state.get("host"):
        return "no directory is configured; set one under Administration -> Directory"
    if not state.get("enabled"):
        # Importing teams is a READ. Requiring the directory to be enabled for
        # sign-in first would mean an estate cannot use AD as an org chart
        # without also handing it the login page.
        return "the directory is configured but not enabled for sign-in; "\
               "importing teams reads it either way"
    return None
