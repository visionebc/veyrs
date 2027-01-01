"""Identity exposure: read-only directory posture (AD, generic LDAP, Entra ID).

Collects users, groups (nested), computers, service accounts, directory roles,
password policies and trusts from a directory with a READ-ONLY account, works
out who is privileged, raises explainable detections (kerberoastable,
AS-REP roastable, delegation, inactive privileged accounts, weak policies,
missing MFA policies, risky memberships, excessive trusts) and scores every
principal. Passwords, hashes and secrets of principals are never requested
and never stored.

Import-light on purpose (see ``veyrs.modules``): only strings here.
"""
from ...modules import JobSpec, ModuleSpec

MODULE = ModuleSpec(
    key="identity",
    name="Identity exposure",
    domain="Exposure Management",
    description=("Read-only Active Directory, LDAP and Entra ID posture: privileged accounts, "
                 "service accounts, nested group membership, delegation, password and "
                 "conditional-access policies, trusts, detections and an explainable "
                 "exposure score per principal."),
    default_enabled=False,
    routers=("veyrs.features.identity.api:router",),
    models=("veyrs.features.identity.models",),
    global_tables=frozenset(),
    jobs=(
        JobSpec("identity.collect", "veyrs.features.identity.jobs:collect_due", 900,
                "Collect every enabled directory whose collection interval has elapsed."),
    ),
    console=("identity.js",),
    resource_note=("No directory binds or Microsoft Graph calls; the collection job stops. "
                   "Collected principals and detections stay in the database."),
)
