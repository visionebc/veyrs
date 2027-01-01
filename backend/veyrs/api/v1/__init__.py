"""v1 API router assembly."""
from fastapi import APIRouter, Depends

from ... import modules as _modules

from . import attribution  # own line: keeps parallel feature merges trivial
from . import (
    admin, agents, ai, assets, auth, cmdb, compliance, cvss, engagements, findings,
    team_import,
    integrations, intel, knowledge, policies, reports, risk_register, satom_link, tickets, views,
)
from . import forge_link
from . import report_builder
from . import finding_environmental  # own line: keeps parallel feature merges trivial


def _gate(key: str, paths: tuple[str, ...] | None = None) -> list:
    """Built-in sections (veyrs.modules.BUILTIN_MODULES) answer 404
    `module_disabled` while switched off. `paths` narrows the guard where a
    router mixes the section with core routes: the reports router also serves
    the dashboards, the knowledge router also serves global search and the
    threat news."""
    return [Depends(_modules.module_guard(key, paths))]


api_router = APIRouter()
api_router.include_router(auth.router)
api_router.include_router(team_import.router)
api_router.include_router(admin.router)
api_router.include_router(cvss.router)
api_router.include_router(intel.router)
api_router.include_router(assets.router)
api_router.include_router(cmdb.router, dependencies=_gate('cmdb'))
api_router.include_router(attribution.router)  # before findings: /findings/changes
api_router.include_router(findings.router)
api_router.include_router(finding_environmental.router)
api_router.include_router(policies.router)
api_router.include_router(tickets.router)
api_router.include_router(knowledge.router, dependencies=_gate('knowledge', paths=('/knowledge', '/knowledge-publishing', '/documents')))
api_router.include_router(ai.router, dependencies=_gate('ai'))
api_router.include_router(compliance.router, dependencies=_gate('compliance'))
api_router.include_router(integrations.router)
api_router.include_router(engagements.router)
api_router.include_router(reports.router, dependencies=_gate('reports', paths=('/reports',)))
api_router.include_router(agents.router, dependencies=_gate('agents'))
api_router.include_router(satom_link.router)
api_router.include_router(forge_link.router)
api_router.include_router(views.router)
api_router.include_router(risk_register.router, dependencies=_gate('risk_register'))
api_router.include_router(report_builder.router, dependencies=_gate('reports'))

from . import fix_plan  # noqa: E402 - one self-contained line per feature router
api_router.include_router(fix_plan.router)

from . import updates as _updates  # noqa: E402 - software update (phase 52)
api_router.include_router(_updates.router)
from . import system as _system  # noqa: E402 - installed software, network access (phase 53)
api_router.include_router(_system.router)
from . import trust_store as _trust_store  # noqa: E402 - TLS trust store (0.40.0)
api_router.include_router(_trust_store.router)
from . import outbound_proxy as _outbound_proxy  # noqa: E402 - outbound HTTP(S) proxy (0.58.0)
api_router.include_router(_outbound_proxy.router)
from . import nvd_api_key as _nvd_api_key  # noqa: E402 - NVD API key in the console (0.93.6)
api_router.include_router(_nvd_api_key.router)
from . import intel_refresh as _intel_refresh  # noqa: E402 - refresh every feed now (0.59.0)
api_router.include_router(_intel_refresh.router)
from . import web_tls as _web_tls  # noqa: E402 - served web certificate (0.41.0)
api_router.include_router(_web_tls.router)

from . import organizations as _organizations  # noqa: E402 - organizations and who belongs to them (0.101.0)
api_router.include_router(_organizations.router)
from . import module_admin as _module_admin  # noqa: E402 - modules, jobs, languages
api_router.include_router(_module_admin.router)
from . import diagnostics as _diagnostics  # noqa: E402 - what runs vs what should (0.50.0)
api_router.include_router(_diagnostics.router)
from . import advisories as _advisories  # noqa: E402 - vendor advisories by hand (0.63.0)
api_router.include_router(_advisories.router)
from . import background_jobs as _background_jobs  # noqa: E402 - every console write is a job (0.68.0)
api_router.include_router(_background_jobs.router)
from . import exports as _exports  # noqa: E402 - export a console section as shown (0.86.0)
api_router.include_router(_exports.router)
from . import notification_admin as _notification_admin  # noqa: E402 - webhooks, template overrides (0.93.0)
api_router.include_router(_notification_admin.router)

# Optional modules (veyrs.modules): every feature package's routers, each
# behind its module guard. Mounted even while off, so the schema is complete
# and switching a module on needs no restart.
for _spec in _modules.registry().values():
    for _path in _spec.routers:
        api_router.include_router(
            _modules.resolve(_path),
            dependencies=[Depends(_modules.module_guard(_spec.key))],
        )

__all__ = ["api_router"]
