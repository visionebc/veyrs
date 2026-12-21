"""Software bills of materials: import, dependency graph, history, matching.

CycloneDX (JSON + XML 1.4-1.6) and SPDX (2.2/2.3 JSON + tag-value) import
with validation; components with purl/CPE/licenses/hashes; the dependency
graph with transitive dependencies; per-subject version history and diffs;
vulnerable components from OSV advisories and NVD CPE applicability; license
risk classes against a tenant policy; known malicious packages; dependency
confusion indicators; findings through the unified ingest; CycloneDX export.

Import-light on purpose (see ``veyrs.modules``): only strings here.
"""
from ...modules import JobSpec, ModuleSpec

MODULE = ModuleSpec(
    key="sbom",
    name="SBOM",
    domain="Application Security",
    description=("Software bills of materials (CycloneDX, SPDX): components, dependency graph, "
                 "version history and diffs, vulnerable and malicious components (OSV, NVD), "
                 "license risk policy, dependency-confusion indicators and CycloneDX export."),
    default_enabled=False,
    routers=("veyrs.features.sbom.api:router",),
    models=("veyrs.features.sbom.models",),
    global_tables=frozenset({"sbom_osv_advisories", "sbom_osv_packages"}),
    jobs=(
        JobSpec("sbom.rematch", "veyrs.features.sbom.jobs:rematch", 86400,
                "Re-match the latest version of every SBOM subject against OSV and NVD "
                "and refresh the findings of subjects linked to an asset."),
    ),
    console=("sbom.js", "sbom.css"),
    resource_note=("No daily re-match job and no OSV / public-registry calls; stored SBOMs, "
                   "their components and the local OSV table stay in the database."),
)
