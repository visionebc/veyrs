---
title: API reference
purpose: Index of every HTTP operation VEYRS exposes, generated from the application.
scope: Machine-derived endpoint catalogue. Conventions, examples and error handling are in the API guide.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py, backend/veyrs/main.py, backend/veyrs/security/deps.py]
related: [API.md, reference/permissions.md]
---

# API reference

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.


**1009 operations** on **792 paths** in **44 tags**. The OpenAPI document is [openapi.json](../openapi.json) (also served live at `/api/v1/openapi.json`).

## Authentication classes

| Class | Operations | Meaning |
|---|---|---|
| Public | 9 | No credential. Reachable before sign-in (login, refresh, SSO, health). |
| Authenticated | 925 | `Authorization: Bearer <access token>` or `X-API-Key: veyrs_...`. Binds the caller's tenant (RLS) and applies its team scope. Permissions listed are additionally required; an empty list means any signed-in principal. |
| Platform admin | 58 | Authenticated **and** a platform administrator user (`veyrs platform-admin`). Installation-wide pages, not one organization. |
| Agent credential | 15 | A scan agent's own key, not a user token (`/agents/self/*`). |
| Signed webhook | 2 | No session; the body must carry a valid `X-VEYRS-Signature` HMAC-SHA256 made with the connector's inbound secret. |

> [!IMPORTANT]
> Permissions are read from each route's `require(...)` dependency. A few handlers check permissions inside the function body as well (for example per-report permissions); those checks are not visible here - read the handler.

## Tags

| Tag | Operations | Page |
|---|---|---|
| Attack paths | 17 | [attack-paths.md](attack-paths.md) |
| Business services | 20 | [business-services.md](business-services.md) |
| Change management | 22 | [change-management.md](change-management.md) |
| EASM | 21 | [easm.md](easm.md) |
| GRC | 41 | [grc.md](grc.md) |
| Remediation intelligence | 17 | [remediation-intelligence.md](remediation-intelligence.md) |
| Security events | 24 | [security-events.md](security-events.md) |
| Security orchestration | 30 | [security-orchestration.md](security-orchestration.md) |
| Sentinel | 37 | [sentinel.md](sentinel.md) |
| Threat hunting | 22 | [threat-hunting.md](threat-hunting.md) |
| Threat intelligence platform | 30 | [threat-intelligence-platform.md](threat-intelligence-platform.md) |
| UEBA | 13 | [ueba.md](ueba.md) |
| XDR | 16 | [xdr.md](xdr.md) |
| administration | 110 | [administration.md](administration.md) |
| agents | 39 | [agents.md](agents.md) |
| ai | 22 | [ai.md](ai.md) |
| asset sources | 30 | [asset-sources.md](asset-sources.md) |
| assets | 25 | [assets.md](assets.md) |
| authentication | 24 | [authentication.md](authentication.md) |
| background jobs | 4 | [background-jobs.md](background-jobs.md) |
| cases | 35 | [cases.md](cases.md) |
| cloud security | 18 | [cloud-security.md](cloud-security.md) |
| compliance | 16 | [compliance.md](compliance.md) |
| cvss | 9 | [cvss.md](cvss.md) |
| dashboards & reports | 18 | [dashboards-reports.md](dashboards-reports.md) |
| detection | 43 | [detection.md](detection.md) |
| dns review | 16 | [dns-review.md](dns-review.md) |
| engagements | 18 | [engagements.md](engagements.md) |
| forge | 5 | [forge.md](forge.md) |
| identity exposure | 13 | [identity-exposure.md](identity-exposure.md) |
| integrations | 25 | [integrations.md](integrations.md) |
| intelligence & knowledge | 20 | [intelligence-knowledge.md](intelligence-knowledge.md) |
| ip blocking | 20 | [ip-blocking.md](ip-blocking.md) |
| operations | 2 | [operations.md](operations.md) |
| policies | 20 | [policies.md](policies.md) |
| posture dashboards | 17 | [posture-dashboards.md](posture-dashboards.md) |
| risk register | 10 | [risk-register.md](risk-register.md) |
| satom | 5 | [satom.md](satom.md) |
| saved views | 4 | [saved-views.md](saved-views.md) |
| sbom | 20 | [sbom.md](sbom.md) |
| secrets exposure | 19 | [secrets-exposure.md](secrets-exposure.md) |
| threat intelligence | 25 | [threat-intelligence.md](threat-intelligence.md) |
| ticketing | 31 | [ticketing.md](ticketing.md) |
| vulnerability management | 36 | [vulnerability-management.md](vulnerability-management.md) |

## Every operation

| Method | Path | Tag | Auth |
|---|---|---|---|
| `DELETE` | [`/api/v1/admin/intel-refresh`](administration.md#delete-apiv1adminintel-refresh) | administration | Platform admin |
| `GET` | [`/api/v1/admin/intel-refresh`](administration.md#get-apiv1adminintel-refresh) | administration | Platform admin |
| `POST` | [`/api/v1/admin/intel-refresh`](administration.md#post-apiv1adminintel-refresh) | administration | Platform admin |
| `GET` | [`/api/v1/admin/modules`](administration.md#get-apiv1adminmodules) | administration | Platform admin |
| `PUT` | [`/api/v1/admin/modules/{key}`](administration.md#put-apiv1adminmoduleskey) | administration | Platform admin |
| `GET` | [`/api/v1/admin/nvd-api-key`](administration.md#get-apiv1adminnvd-api-key) | administration | Platform admin |
| `PUT` | [`/api/v1/admin/nvd-api-key`](administration.md#put-apiv1adminnvd-api-key) | administration | Platform admin |
| `GET` | [`/api/v1/admin/organizations`](administration.md#get-apiv1adminorganizations) | administration | Platform admin |
| `POST` | [`/api/v1/admin/organizations`](administration.md#post-apiv1adminorganizations) | administration | Platform admin |
| `GET` | [`/api/v1/admin/organizations/{org_id}`](administration.md#get-apiv1adminorganizationsorg_id) | administration | Platform admin |
| `POST` | [`/api/v1/admin/organizations/{org_id}/intake/{kind}/{item_id}/assign`](administration.md#post-apiv1adminorganizationsorg_idintakekinditem_idassign) | administration | Platform admin |
| `POST` | [`/api/v1/admin/organizations/{org_id}/members`](administration.md#post-apiv1adminorganizationsorg_idmembers) | administration | Platform admin |
| `DELETE` | [`/api/v1/admin/organizations/{org_id}/members/{member_id}`](administration.md#delete-apiv1adminorganizationsorg_idmembersmember_id) | administration | Platform admin |
| `PATCH` | [`/api/v1/admin/organizations/{org_id}/members/{member_id}`](administration.md#patch-apiv1adminorganizationsorg_idmembersmember_id) | administration | Platform admin |
| `POST` | [`/api/v1/admin/organizations/{org_id}/reactivate`](administration.md#post-apiv1adminorganizationsorg_idreactivate) | administration | Platform admin |
| `PUT` | [`/api/v1/admin/organizations/{org_id}/shared`](administration.md#put-apiv1adminorganizationsorg_idshared) | administration | Platform admin |
| `POST` | [`/api/v1/admin/organizations/{org_id}/suspend`](administration.md#post-apiv1adminorganizationsorg_idsuspend) | administration | Platform admin |
| `GET` | [`/api/v1/admin/outbound-proxy`](administration.md#get-apiv1adminoutbound-proxy) | administration | Platform admin |
| `PUT` | [`/api/v1/admin/outbound-proxy`](administration.md#put-apiv1adminoutbound-proxy) | administration | Platform admin |
| `POST` | [`/api/v1/admin/outbound-proxy/test`](administration.md#post-apiv1adminoutbound-proxytest) | administration | Platform admin |
| `GET` | [`/api/v1/admin/system/network`](administration.md#get-apiv1adminsystemnetwork) | administration | Platform admin |
| `GET` | [`/api/v1/admin/system/software`](administration.md#get-apiv1adminsystemsoftware) | administration | Platform admin |
| `GET` | [`/api/v1/admin/trust-store`](administration.md#get-apiv1admintrust-store) | administration | Platform admin |
| `POST` | [`/api/v1/admin/trust-store`](administration.md#post-apiv1admintrust-store) | administration | Platform admin |
| `POST` | [`/api/v1/admin/trust-store/probe`](administration.md#post-apiv1admintrust-storeprobe) | administration | Platform admin |
| `DELETE` | [`/api/v1/admin/trust-store/{ca_id}`](administration.md#delete-apiv1admintrust-storeca_id) | administration | Platform admin |
| `GET` | [`/api/v1/admin/trust-store/{ca_id}`](administration.md#get-apiv1admintrust-storeca_id) | administration | Platform admin |
| `PATCH` | [`/api/v1/admin/trust-store/{ca_id}`](administration.md#patch-apiv1admintrust-storeca_id) | administration | Platform admin |
| `GET` | [`/api/v1/admin/updates`](administration.md#get-apiv1adminupdates) | administration | Platform admin |
| `POST` | [`/api/v1/admin/updates/apply`](administration.md#post-apiv1adminupdatesapply) | administration | Platform admin |
| `PUT` | [`/api/v1/admin/updates/git`](administration.md#put-apiv1adminupdatesgit) | administration | Platform admin |
| `PUT` | [`/api/v1/admin/updates/methods`](administration.md#put-apiv1adminupdatesmethods) | administration | Platform admin |
| `POST` | [`/api/v1/admin/updates/uploads`](administration.md#post-apiv1adminupdatesuploads) | administration | Platform admin |
| `POST` | [`/api/v1/admin/updates/uploads/{upload_id}/finish`](administration.md#post-apiv1adminupdatesuploadsupload_idfinish) | administration | Platform admin |
| `PUT` | [`/api/v1/admin/updates/uploads/{upload_id}/{name}`](administration.md#put-apiv1adminupdatesuploadsupload_idname) | administration | Platform admin |
| `DELETE` | [`/api/v1/admin/updates/uploads/{version}`](administration.md#delete-apiv1adminupdatesuploadsversion) | administration | Platform admin |
| `GET` | [`/api/v1/admin/web-certificate`](administration.md#get-apiv1adminweb-certificate) | administration | Platform admin |
| `POST` | [`/api/v1/admin/web-certificate/certificate`](administration.md#post-apiv1adminweb-certificatecertificate) | administration | Platform admin |
| `POST` | [`/api/v1/admin/web-certificate/import`](administration.md#post-apiv1adminweb-certificateimport) | administration | Platform admin |
| `PUT` | [`/api/v1/admin/web-certificate/policy`](administration.md#put-apiv1adminweb-certificatepolicy) | administration | Platform admin |
| `POST` | [`/api/v1/admin/web-certificate/publish`](administration.md#post-apiv1adminweb-certificatepublish) | administration | Platform admin |
| `POST` | [`/api/v1/admin/web-certificate/requests`](administration.md#post-apiv1adminweb-certificaterequests) | administration | Platform admin |
| `POST` | [`/api/v1/admin/web-certificate/uninstall`](administration.md#post-apiv1adminweb-certificateuninstall) | administration | Platform admin |
| `DELETE` | [`/api/v1/admin/web-certificate/{cert_id}`](administration.md#delete-apiv1adminweb-certificatecert_id) | administration | Platform admin |
| `GET` | [`/api/v1/admin/web-certificate/{cert_id}/csr`](administration.md#get-apiv1adminweb-certificatecert_idcsr) | administration | Platform admin |
| `POST` | [`/api/v1/admin/web-certificate/{cert_id}/install`](administration.md#post-apiv1adminweb-certificatecert_idinstall) | administration | Platform admin |
| `GET` | [`/api/v1/advisories`](vulnerability-management.md#get-apiv1advisories) | vulnerability management | Authenticated |
| `POST` | [`/api/v1/advisories`](vulnerability-management.md#post-apiv1advisories) | vulnerability management | Authenticated |
| `POST` | [`/api/v1/advisories/parse`](vulnerability-management.md#post-apiv1advisoriesparse) | vulnerability management | Authenticated |
| `POST` | [`/api/v1/advisories/preview`](vulnerability-management.md#post-apiv1advisoriespreview) | vulnerability management | Authenticated |
| `GET` | [`/api/v1/advisories/{advisory_id}`](vulnerability-management.md#get-apiv1advisoriesadvisory_id) | vulnerability management | Authenticated |
| `GET` | [`/api/v1/advisories/{advisory_id}/impact`](vulnerability-management.md#get-apiv1advisoriesadvisory_idimpact) | vulnerability management | Authenticated |
| `POST` | [`/api/v1/advisories/{advisory_id}/recheck`](vulnerability-management.md#post-apiv1advisoriesadvisory_idrecheck) | vulnerability management | Authenticated |
| `GET` | [`/api/v1/agents`](agents.md#get-apiv1agents) | agents | Authenticated |
| `POST` | [`/api/v1/agents`](agents.md#post-apiv1agents) | agents | Authenticated |
| `POST` | [`/api/v1/agents/inventory`](agents.md#post-apiv1agentsinventory) | agents | Authenticated |
| `GET` | [`/api/v1/agents/jobs`](agents.md#get-apiv1agentsjobs) | agents | Authenticated |
| `POST` | [`/api/v1/agents/jobs`](agents.md#post-apiv1agentsjobs) | agents | Authenticated |
| `GET` | [`/api/v1/agents/jobs/summary`](agents.md#get-apiv1agentsjobssummary) | agents | Authenticated |
| `GET` | [`/api/v1/agents/jobs/{job_id}`](agents.md#get-apiv1agentsjobsjob_id) | agents | Authenticated |
| `POST` | [`/api/v1/agents/jobs/{job_id}/cancel`](agents.md#post-apiv1agentsjobsjob_idcancel) | agents | Authenticated |
| `GET` | [`/api/v1/agents/jobs/{job_id}/events`](agents.md#get-apiv1agentsjobsjob_idevents) | agents | Authenticated |
| `GET` | [`/api/v1/agents/local`](agents.md#get-apiv1agentslocal) | agents | Authenticated |
| `PUT` | [`/api/v1/agents/local/files/{kind}`](agents.md#put-apiv1agentslocalfileskind) | agents | Authenticated |
| `POST` | [`/api/v1/agents/local/off`](agents.md#post-apiv1agentslocaloff) | agents | Authenticated |
| `POST` | [`/api/v1/agents/local/on`](agents.md#post-apiv1agentslocalon) | agents | Authenticated |
| `POST` | [`/api/v1/agents/local/templates`](agents.md#post-apiv1agentslocaltemplates) | agents | Authenticated |
| `POST` | [`/api/v1/agents/maintenance/reap`](agents.md#post-apiv1agentsmaintenancereap) | agents | Authenticated |
| `POST` | [`/api/v1/agents/self/heartbeat`](agents.md#post-apiv1agentsselfheartbeat) | agents | Agent credential |
| `GET` | [`/api/v1/agents/self/installer`](agents.md#get-apiv1agentsselfinstaller) | agents | Agent credential |
| `POST` | [`/api/v1/agents/self/inventory`](agents.md#post-apiv1agentsselfinventory) | agents | Agent credential |
| `POST` | [`/api/v1/agents/self/jobs/claim`](agents.md#post-apiv1agentsselfjobsclaim) | agents | Agent credential |
| `POST` | [`/api/v1/agents/self/jobs/{job_id}/events`](agents.md#post-apiv1agentsselfjobsjob_idevents) | agents | Agent credential |
| `POST` | [`/api/v1/agents/self/jobs/{job_id}/fail`](agents.md#post-apiv1agentsselfjobsjob_idfail) | agents | Agent credential |
| `POST` | [`/api/v1/agents/self/jobs/{job_id}/lease`](agents.md#post-apiv1agentsselfjobsjob_idlease) | agents | Agent credential |
| `POST` | [`/api/v1/agents/self/jobs/{job_id}/result`](agents.md#post-apiv1agentsselfjobsjob_idresult) | agents | Agent credential |
| `POST` | [`/api/v1/agents/self/satom`](agents.md#post-apiv1agentsselfsatom) | agents | Agent credential |
| `POST` | [`/api/v1/agents/self/satom/devices`](agents.md#post-apiv1agentsselfsatomdevices) | agents | Agent credential |
| `POST` | [`/api/v1/agents/self/satom/events`](agents.md#post-apiv1agentsselfsatomevents) | agents | Agent credential |
| `POST` | [`/api/v1/agents/self/satom/servers`](agents.md#post-apiv1agentsselfsatomservers) | agents | Agent credential |
| `POST` | [`/api/v1/agents/self/satom/servers/client`](agents.md#post-apiv1agentsselfsatomserversclient) | agents | Agent credential |
| `POST` | [`/api/v1/agents/self/satom/servers/client/removed`](agents.md#post-apiv1agentsselfsatomserversclientremoved) | agents | Agent credential |
| `POST` | [`/api/v1/agents/self/satom/servers/scan`](agents.md#post-apiv1agentsselfsatomserversscan) | agents | Agent credential |
| `DELETE` | [`/api/v1/agents/{agent_id}`](agents.md#delete-apiv1agentsagent_id) | agents | Authenticated |
| `GET` | [`/api/v1/agents/{agent_id}`](agents.md#get-apiv1agentsagent_id) | agents | Authenticated |
| `PATCH` | [`/api/v1/agents/{agent_id}`](agents.md#patch-apiv1agentsagent_id) | agents | Authenticated |
| `GET` | [`/api/v1/agents/{agent_id}/devices`](agents.md#get-apiv1agentsagent_iddevices) | agents | Authenticated |
| `POST` | [`/api/v1/agents/{agent_id}/devices`](agents.md#post-apiv1agentsagent_iddevices) | agents | Authenticated |
| `POST` | [`/api/v1/agents/{agent_id}/devices/scan`](agents.md#post-apiv1agentsagent_iddevicesscan) | agents | Authenticated |
| `POST` | [`/api/v1/agents/{agent_id}/rotate-token`](agents.md#post-apiv1agentsagent_idrotate-token) | agents | Authenticated |
| `GET` | [`/api/v1/agents/{agent_id}/tools`](agents.md#get-apiv1agentsagent_idtools) | agents | Authenticated |
| `PATCH` | [`/api/v1/agents/{agent_id}/tools/{tool_name}`](agents.md#patch-apiv1agentsagent_idtoolstool_name) | agents | Authenticated |
| `POST` | [`/api/v1/ai/ask`](ai.md#post-apiv1aiask) | ai | Authenticated |
| `GET` | [`/api/v1/ai/audit`](ai.md#get-apiv1aiaudit) | ai | Authenticated |
| `GET` | [`/api/v1/ai/capabilities`](ai.md#get-apiv1aicapabilities) | ai | Authenticated |
| `GET` | [`/api/v1/ai/conversations`](ai.md#get-apiv1aiconversations) | ai | Authenticated |
| `GET` | [`/api/v1/ai/conversations/{conversation_id}`](ai.md#get-apiv1aiconversationsconversation_id) | ai | Authenticated |
| `POST` | [`/api/v1/ai/cve/{cve_id}/analysis`](ai.md#post-apiv1aicvecve_idanalysis) | ai | Authenticated |
| `POST` | [`/api/v1/ai/findings/{finding_id}/explain`](ai.md#post-apiv1aifindingsfinding_idexplain) | ai | Authenticated |
| `POST` | [`/api/v1/ai/findings/{finding_id}/remediation`](ai.md#post-apiv1aifindingsfinding_idremediation) | ai | Authenticated |
| `POST` | [`/api/v1/ai/findings/{finding_id}/suggest-team`](ai.md#post-apiv1aifindingsfinding_idsuggest-team) | ai | Authenticated |
| `POST` | [`/api/v1/ai/findings/{finding_id}/ticket-draft`](ai.md#post-apiv1aifindingsfinding_idticket-draft) | ai | Authenticated |
| `GET` | [`/api/v1/ai/policy`](ai.md#get-apiv1aipolicy) | ai | Authenticated |
| `PUT` | [`/api/v1/ai/policy`](ai.md#put-apiv1aipolicy) | ai | Authenticated |
| `GET` | [`/api/v1/ai/providers`](ai.md#get-apiv1aiproviders) | ai | Authenticated |
| `POST` | [`/api/v1/ai/providers`](ai.md#post-apiv1aiproviders) | ai | Authenticated |
| `POST` | [`/api/v1/ai/providers/test`](ai.md#post-apiv1aiproviderstest) | ai | Authenticated |
| `DELETE` | [`/api/v1/ai/providers/{provider_id}`](ai.md#delete-apiv1aiprovidersprovider_id) | ai | Authenticated |
| `PUT` | [`/api/v1/ai/providers/{provider_id}`](ai.md#put-apiv1aiprovidersprovider_id) | ai | Authenticated |
| `POST` | [`/api/v1/ai/providers/{provider_id}/test`](ai.md#post-apiv1aiprovidersprovider_idtest) | ai | Authenticated |
| `POST` | [`/api/v1/ai/scan`](ai.md#post-apiv1aiscan) | ai | Authenticated |
| `POST` | [`/api/v1/ai/search`](ai.md#post-apiv1aisearch) | ai | Authenticated |
| `GET` | [`/api/v1/ai/search/grammar`](ai.md#get-apiv1aisearchgrammar) | ai | Authenticated |
| `POST` | [`/api/v1/ai/threat-summary`](ai.md#post-apiv1aithreat-summary) | ai | Authenticated |
| `GET` | [`/api/v1/api-key-policy`](administration.md#get-apiv1api-key-policy) | administration | Authenticated |
| `PUT` | [`/api/v1/api-key-policy`](administration.md#put-apiv1api-key-policy) | administration | Authenticated |
| `GET` | [`/api/v1/api-keys`](administration.md#get-apiv1api-keys) | administration | Authenticated |
| `POST` | [`/api/v1/api-keys`](administration.md#post-apiv1api-keys) | administration | Authenticated |
| `DELETE` | [`/api/v1/api-keys/{key_id}`](administration.md#delete-apiv1api-keyskey_id) | administration | Authenticated |
| `GET` | [`/api/v1/asset-sources`](asset-sources.md#get-apiv1asset-sources) | asset sources | Authenticated |
| `POST` | [`/api/v1/asset-sources`](asset-sources.md#post-apiv1asset-sources) | asset sources | Authenticated |
| `GET` | [`/api/v1/asset-sources/compare`](asset-sources.md#get-apiv1asset-sourcescompare) | asset sources | Authenticated |
| `GET` | [`/api/v1/asset-sources/drivers`](asset-sources.md#get-apiv1asset-sourcesdrivers) | asset sources | Authenticated |
| `POST` | [`/api/v1/asset-sources/netbox-browse`](asset-sources.md#post-apiv1asset-sourcesnetbox-browse) | asset sources | Authenticated |
| `POST` | [`/api/v1/asset-sources/promote`](asset-sources.md#post-apiv1asset-sourcespromote) | asset sources | Authenticated |
| `GET` | [`/api/v1/asset-sources/records`](asset-sources.md#get-apiv1asset-sourcesrecords) | asset sources | Authenticated |
| `GET` | [`/api/v1/asset-sources/records/facets`](asset-sources.md#get-apiv1asset-sourcesrecordsfacets) | asset sources | Authenticated |
| `PATCH` | [`/api/v1/asset-sources/records/{record_id}`](asset-sources.md#patch-apiv1asset-sourcesrecordsrecord_id) | asset sources | Authenticated |
| `GET` | [`/api/v1/asset-sources/summary`](asset-sources.md#get-apiv1asset-sourcessummary) | asset sources | Authenticated |
| `DELETE` | [`/api/v1/asset-sources/{source_id}`](asset-sources.md#delete-apiv1asset-sourcessource_id) | asset sources | Authenticated |
| `GET` | [`/api/v1/asset-sources/{source_id}`](asset-sources.md#get-apiv1asset-sourcessource_id) | asset sources | Authenticated |
| `PATCH` | [`/api/v1/asset-sources/{source_id}`](asset-sources.md#patch-apiv1asset-sourcessource_id) | asset sources | Authenticated |
| `GET` | [`/api/v1/asset-sources/{source_id}/clear`](asset-sources.md#get-apiv1asset-sourcessource_idclear) | asset sources | Authenticated |
| `POST` | [`/api/v1/asset-sources/{source_id}/clear`](asset-sources.md#post-apiv1asset-sourcessource_idclear) | asset sources | Authenticated |
| `DELETE` | [`/api/v1/asset-sources/{source_id}/netbox-template`](asset-sources.md#delete-apiv1asset-sourcessource_idnetbox-template) | asset sources | Authenticated |
| `GET` | [`/api/v1/asset-sources/{source_id}/netbox-template`](asset-sources.md#get-apiv1asset-sourcessource_idnetbox-template) | asset sources | Authenticated |
| `PUT` | [`/api/v1/asset-sources/{source_id}/netbox-template`](asset-sources.md#put-apiv1asset-sourcessource_idnetbox-template) | asset sources | Authenticated |
| `POST` | [`/api/v1/asset-sources/{source_id}/netbox-template/plan`](asset-sources.md#post-apiv1asset-sourcessource_idnetbox-templateplan) | asset sources | Authenticated |
| `POST` | [`/api/v1/asset-sources/{source_id}/preview`](asset-sources.md#post-apiv1asset-sourcessource_idpreview) | asset sources | Authenticated |
| `POST` | [`/api/v1/asset-sources/{source_id}/promote-batch`](asset-sources.md#post-apiv1asset-sourcessource_idpromote-batch) | asset sources | Authenticated |
| `GET` | [`/api/v1/asset-sources/{source_id}/runs`](asset-sources.md#get-apiv1asset-sourcessource_idruns) | asset sources | Authenticated |
| `POST` | [`/api/v1/asset-sources/{source_id}/sync`](asset-sources.md#post-apiv1asset-sourcessource_idsync) | asset sources | Authenticated |
| `POST` | [`/api/v1/asset-sources/{source_id}/test`](asset-sources.md#post-apiv1asset-sourcessource_idtest) | asset sources | Authenticated |
| `POST` | [`/api/v1/asset-sources/{source_id}/upload`](asset-sources.md#post-apiv1asset-sourcessource_idupload) | asset sources | Authenticated |
| `GET` | [`/api/v1/assets`](assets.md#get-apiv1assets) | assets | Authenticated |
| `POST` | [`/api/v1/assets`](assets.md#post-apiv1assets) | assets | Authenticated |
| `POST` | [`/api/v1/assets/bulk-assign`](assets.md#post-apiv1assetsbulk-assign) | assets | Authenticated |
| `GET` | [`/api/v1/assets/catalog`](assets.md#get-apiv1assetscatalog) | assets | Authenticated |
| `PUT` | [`/api/v1/assets/catalog`](assets.md#put-apiv1assetscatalog) | assets | Authenticated |
| `GET` | [`/api/v1/assets/groups`](assets.md#get-apiv1assetsgroups) | assets | Authenticated |
| `POST` | [`/api/v1/assets/groups`](assets.md#post-apiv1assetsgroups) | assets | Authenticated |
| `DELETE` | [`/api/v1/assets/groups/{group_id}`](assets.md#delete-apiv1assetsgroupsgroup_id) | assets | Authenticated |
| `PUT` | [`/api/v1/assets/groups/{group_id}`](assets.md#put-apiv1assetsgroupsgroup_id) | assets | Authenticated |
| `GET` | [`/api/v1/assets/inventory/aliases`](assets.md#get-apiv1assetsinventoryaliases) | assets | Authenticated |
| `GET` | [`/api/v1/assets/inventory/coverage`](assets.md#get-apiv1assetsinventorycoverage) | assets | Authenticated |
| `POST` | [`/api/v1/assets/inventory/import`](assets.md#post-apiv1assetsinventoryimport) | assets | Authenticated |
| `POST` | [`/api/v1/assets/inventory/resolve`](assets.md#post-apiv1assetsinventoryresolve) | assets | Authenticated |
| `GET` | [`/api/v1/assets/services`](assets.md#get-apiv1assetsservices) | assets | Authenticated |
| `POST` | [`/api/v1/assets/services`](assets.md#post-apiv1assetsservices) | assets | Authenticated |
| `GET` | [`/api/v1/assets/synced-fields`](assets.md#get-apiv1assetssynced-fields) | assets | Authenticated |
| `DELETE` | [`/api/v1/assets/{asset_id}`](assets.md#delete-apiv1assetsasset_id) | assets | Authenticated |
| `GET` | [`/api/v1/assets/{asset_id}`](assets.md#get-apiv1assetsasset_id) | assets | Authenticated |
| `PATCH` | [`/api/v1/assets/{asset_id}`](assets.md#patch-apiv1assetsasset_id) | assets | Authenticated |
| `GET` | [`/api/v1/assets/{asset_id}/fix-plan`](assets.md#get-apiv1assetsasset_idfix-plan) | assets | Authenticated |
| `POST` | [`/api/v1/assets/{asset_id}/products`](assets.md#post-apiv1assetsasset_idproducts) | assets | Authenticated |
| `POST` | [`/api/v1/assets/{asset_id}/products/bulk`](assets.md#post-apiv1assetsasset_idproductsbulk) | assets | Authenticated |
| `DELETE` | [`/api/v1/assets/{asset_id}/products/{install_id}`](assets.md#delete-apiv1assetsasset_idproductsinstall_id) | assets | Authenticated |
| `POST` | [`/api/v1/assets/{asset_id}/rescan`](assets.md#post-apiv1assetsasset_idrescan) | assets | Authenticated |
| `GET` | [`/api/v1/assets/{asset_id}/synced`](assets.md#get-apiv1assetsasset_idsynced) | assets | Authenticated |
| `GET` | [`/api/v1/attack-paths/analyses`](attack-paths.md#get-apiv1attack-pathsanalyses) | Attack paths | Authenticated |
| `GET` | [`/api/v1/attack-paths/assets/{asset_id}`](attack-paths.md#get-apiv1attack-pathsassetsasset_id) | Attack paths | Authenticated |
| `POST` | [`/api/v1/attack-paths/flows`](attack-paths.md#post-apiv1attack-pathsflows) | Attack paths | Authenticated |
| `DELETE` | [`/api/v1/attack-paths/flows/{flow_id}`](attack-paths.md#delete-apiv1attack-pathsflowsflow_id) | Attack paths | Authenticated |
| `GET` | [`/api/v1/attack-paths/graph`](attack-paths.md#get-apiv1attack-pathsgraph) | Attack paths | Authenticated |
| `GET` | [`/api/v1/attack-paths/paths`](attack-paths.md#get-apiv1attack-pathspaths) | Attack paths | Authenticated |
| `GET` | [`/api/v1/attack-paths/paths/{path_id}`](attack-paths.md#get-apiv1attack-pathspathspath_id) | Attack paths | Authenticated |
| `POST` | [`/api/v1/attack-paths/recompute`](attack-paths.md#post-apiv1attack-pathsrecompute) | Attack paths | Authenticated |
| `GET` | [`/api/v1/attack-paths/relationships`](attack-paths.md#get-apiv1attack-pathsrelationships) | Attack paths | Authenticated |
| `POST` | [`/api/v1/attack-paths/relationships`](attack-paths.md#post-apiv1attack-pathsrelationships) | Attack paths | Authenticated |
| `DELETE` | [`/api/v1/attack-paths/relationships/{rel_id}`](attack-paths.md#delete-apiv1attack-pathsrelationshipsrel_id) | Attack paths | Authenticated |
| `GET` | [`/api/v1/attack-paths/settings`](attack-paths.md#get-apiv1attack-pathssettings) | Attack paths | Authenticated |
| `PUT` | [`/api/v1/attack-paths/settings`](attack-paths.md#put-apiv1attack-pathssettings) | Attack paths | Authenticated |
| `GET` | [`/api/v1/attack-paths/zones`](attack-paths.md#get-apiv1attack-pathszones) | Attack paths | Authenticated |
| `POST` | [`/api/v1/attack-paths/zones`](attack-paths.md#post-apiv1attack-pathszones) | Attack paths | Authenticated |
| `DELETE` | [`/api/v1/attack-paths/zones/{zone_id}`](attack-paths.md#delete-apiv1attack-pathszoneszone_id) | Attack paths | Authenticated |
| `PATCH` | [`/api/v1/attack-paths/zones/{zone_id}`](attack-paths.md#patch-apiv1attack-pathszoneszone_id) | Attack paths | Authenticated |
| `GET` | [`/api/v1/audit`](administration.md#get-apiv1audit) | administration | Authenticated |
| `GET` | [`/api/v1/auth-events`](administration.md#get-apiv1auth-events) | administration | Authenticated |
| `POST` | [`/api/v1/auth/login`](authentication.md#post-apiv1authlogin) | authentication | Public |
| `POST` | [`/api/v1/auth/logout`](authentication.md#post-apiv1authlogout) | authentication | Authenticated |
| `GET` | [`/api/v1/auth/me`](authentication.md#get-apiv1authme) | authentication | Authenticated |
| `POST` | [`/api/v1/auth/me/email`](authentication.md#post-apiv1authmeemail) | authentication | Authenticated |
| `POST` | [`/api/v1/auth/me/email/confirm`](authentication.md#post-apiv1authmeemailconfirm) | authentication | Authenticated |
| `PUT` | [`/api/v1/auth/me/locale`](authentication.md#put-apiv1authmelocale) | authentication | Authenticated |
| `GET` | [`/api/v1/auth/me/preferences`](authentication.md#get-apiv1authmepreferences) | authentication | Authenticated |
| `PATCH` | [`/api/v1/auth/me/preferences`](authentication.md#patch-apiv1authmepreferences) | authentication | Authenticated |
| `GET` | [`/api/v1/auth/me/scope`](authentication.md#get-apiv1authmescope) | authentication | Authenticated |
| `GET` | [`/api/v1/auth/mfa`](authentication.md#get-apiv1authmfa) | authentication | Authenticated |
| `POST` | [`/api/v1/auth/mfa/activate`](authentication.md#post-apiv1authmfaactivate) | authentication | Authenticated |
| `POST` | [`/api/v1/auth/mfa/disable`](authentication.md#post-apiv1authmfadisable) | authentication | Authenticated |
| `POST` | [`/api/v1/auth/mfa/enroll`](authentication.md#post-apiv1authmfaenroll) | authentication | Authenticated |
| `POST` | [`/api/v1/auth/mfa/recovery-codes`](authentication.md#post-apiv1authmfarecovery-codes) | authentication | Authenticated |
| `POST` | [`/api/v1/auth/mfa/send-code`](authentication.md#post-apiv1authmfasend-code) | authentication | Authenticated |
| `POST` | [`/api/v1/auth/oidc/exchange`](authentication.md#post-apiv1authoidcexchange) | authentication | Public |
| `GET` | [`/api/v1/auth/oidc/{org_slug}/start`](authentication.md#get-apiv1authoidcorg_slugstart) | authentication | Public |
| `POST` | [`/api/v1/auth/password`](authentication.md#post-apiv1authpassword) | authentication | Authenticated |
| `POST` | [`/api/v1/auth/password/forgot`](authentication.md#post-apiv1authpasswordforgot) | authentication | Public |
| `GET` | [`/api/v1/auth/password/policy`](authentication.md#get-apiv1authpasswordpolicy) | authentication | Authenticated |
| `POST` | [`/api/v1/auth/password/reset`](authentication.md#post-apiv1authpasswordreset) | authentication | Public |
| `POST` | [`/api/v1/auth/refresh`](authentication.md#post-apiv1authrefresh) | authentication | Public |
| `GET` | [`/api/v1/auth/sso`](authentication.md#get-apiv1authsso) | authentication | Public |
| `POST` | [`/api/v1/auth/switch`](authentication.md#post-apiv1authswitch) | authentication | Authenticated |
| `GET` | [`/api/v1/background-jobs`](background-jobs.md#get-apiv1background-jobs) | background jobs | Authenticated |
| `GET` | [`/api/v1/background-jobs/{job_id}`](background-jobs.md#get-apiv1background-jobsjob_id) | background jobs | Authenticated |
| `POST` | [`/api/v1/background-jobs/{job_id}/cancel`](background-jobs.md#post-apiv1background-jobsjob_idcancel) | background jobs | Authenticated |
| `GET` | [`/api/v1/background-jobs/{job_id}/result`](background-jobs.md#get-apiv1background-jobsjob_idresult) | background jobs | Authenticated |
| `GET` | [`/api/v1/business-services`](business-services.md#get-apiv1business-services) | Business services | Authenticated |
| `POST` | [`/api/v1/business-services`](business-services.md#post-apiv1business-services) | Business services | Authenticated |
| `GET` | [`/api/v1/business-services/for-assets`](business-services.md#get-apiv1business-servicesfor-assets) | Business services | Authenticated |
| `DELETE` | [`/api/v1/business-services/kpis/{kpi_id}`](business-services.md#delete-apiv1business-serviceskpiskpi_id) | Business services | Authenticated |
| `PATCH` | [`/api/v1/business-services/kpis/{kpi_id}`](business-services.md#patch-apiv1business-serviceskpiskpi_id) | Business services | Authenticated |
| `GET` | [`/api/v1/business-services/kpis/{kpi_id}/samples`](business-services.md#get-apiv1business-serviceskpiskpi_idsamples) | Business services | Authenticated |
| `POST` | [`/api/v1/business-services/kpis/{kpi_id}/test`](business-services.md#post-apiv1business-serviceskpiskpi_idtest) | Business services | Authenticated |
| `GET` | [`/api/v1/business-services/map`](business-services.md#get-apiv1business-servicesmap) | Business services | Authenticated |
| `GET` | [`/api/v1/business-services/settings`](business-services.md#get-apiv1business-servicessettings) | Business services | Authenticated |
| `PUT` | [`/api/v1/business-services/settings`](business-services.md#put-apiv1business-servicessettings) | Business services | Authenticated |
| `DELETE` | [`/api/v1/business-services/{service_id}`](business-services.md#delete-apiv1business-servicesservice_id) | Business services | Authenticated |
| `GET` | [`/api/v1/business-services/{service_id}`](business-services.md#get-apiv1business-servicesservice_id) | Business services | Authenticated |
| `PATCH` | [`/api/v1/business-services/{service_id}`](business-services.md#patch-apiv1business-servicesservice_id) | Business services | Authenticated |
| `POST` | [`/api/v1/business-services/{service_id}/components`](business-services.md#post-apiv1business-servicesservice_idcomponents) | Business services | Authenticated |
| `DELETE` | [`/api/v1/business-services/{service_id}/components/{asset_id}`](business-services.md#delete-apiv1business-servicesservice_idcomponentsasset_id) | Business services | Authenticated |
| `POST` | [`/api/v1/business-services/{service_id}/dependencies`](business-services.md#post-apiv1business-servicesservice_iddependencies) | Business services | Authenticated |
| `DELETE` | [`/api/v1/business-services/{service_id}/dependencies/{depends_on_id}`](business-services.md#delete-apiv1business-servicesservice_iddependenciesdepends_on_id) | Business services | Authenticated |
| `POST` | [`/api/v1/business-services/{service_id}/evaluate`](business-services.md#post-apiv1business-servicesservice_idevaluate) | Business services | Authenticated |
| `GET` | [`/api/v1/business-services/{service_id}/health`](business-services.md#get-apiv1business-servicesservice_idhealth) | Business services | Authenticated |
| `POST` | [`/api/v1/business-services/{service_id}/kpis`](business-services.md#post-apiv1business-servicesservice_idkpis) | Business services | Authenticated |
| `GET` | [`/api/v1/cases`](cases.md#get-apiv1cases) | cases | Authenticated |
| `POST` | [`/api/v1/cases`](cases.md#post-apiv1cases) | cases | Authenticated |
| `GET` | [`/api/v1/cases/meta`](cases.md#get-apiv1casesmeta) | cases | Authenticated |
| `GET` | [`/api/v1/cases/settings`](cases.md#get-apiv1casessettings) | cases | Authenticated |
| `PUT` | [`/api/v1/cases/settings`](cases.md#put-apiv1casessettings) | cases | Authenticated |
| `GET` | [`/api/v1/cases/summary`](cases.md#get-apiv1casessummary) | cases | Authenticated |
| `GET` | [`/api/v1/cases/{case_id}`](cases.md#get-apiv1casescase_id) | cases | Authenticated |
| `PATCH` | [`/api/v1/cases/{case_id}`](cases.md#patch-apiv1casescase_id) | cases | Authenticated |
| `POST` | [`/api/v1/cases/{case_id}/assign`](cases.md#post-apiv1casescase_idassign) | cases | Authenticated |
| `POST` | [`/api/v1/cases/{case_id}/escalate`](cases.md#post-apiv1casescase_idescalate) | cases | Authenticated |
| `GET` | [`/api/v1/cases/{case_id}/evidence`](cases.md#get-apiv1casescase_idevidence) | cases | Authenticated |
| `POST` | [`/api/v1/cases/{case_id}/evidence`](cases.md#post-apiv1casescase_idevidence) | cases | Authenticated |
| `GET` | [`/api/v1/cases/{case_id}/evidence/{ev_id}`](cases.md#get-apiv1casescase_idevidenceev_id) | cases | Authenticated |
| `GET` | [`/api/v1/cases/{case_id}/evidence/{ev_id}/download`](cases.md#get-apiv1casescase_idevidenceev_iddownload) | cases | Authenticated |
| `POST` | [`/api/v1/cases/{case_id}/evidence/{ev_id}/withdraw`](cases.md#post-apiv1casescase_idevidenceev_idwithdraw) | cases | Authenticated |
| `POST` | [`/api/v1/cases/{case_id}/links`](cases.md#post-apiv1casescase_idlinks) | cases | Authenticated |
| `DELETE` | [`/api/v1/cases/{case_id}/links/{link_id}`](cases.md#delete-apiv1casescase_idlinkslink_id) | cases | Authenticated |
| `POST` | [`/api/v1/cases/{case_id}/merge`](cases.md#post-apiv1casescase_idmerge) | cases | Authenticated |
| `GET` | [`/api/v1/cases/{case_id}/notes`](cases.md#get-apiv1casescase_idnotes) | cases | Authenticated |
| `POST` | [`/api/v1/cases/{case_id}/notes`](cases.md#post-apiv1casescase_idnotes) | cases | Authenticated |
| `GET` | [`/api/v1/cases/{case_id}/observables`](cases.md#get-apiv1casescase_idobservables) | cases | Authenticated |
| `POST` | [`/api/v1/cases/{case_id}/observables`](cases.md#post-apiv1casescase_idobservables) | cases | Authenticated |
| `POST` | [`/api/v1/cases/{case_id}/observables/lookup`](cases.md#post-apiv1casescase_idobservableslookup) | cases | Authenticated |
| `DELETE` | [`/api/v1/cases/{case_id}/observables/{obs_id}`](cases.md#delete-apiv1casescase_idobservablesobs_id) | cases | Authenticated |
| `PATCH` | [`/api/v1/cases/{case_id}/observables/{obs_id}`](cases.md#patch-apiv1casescase_idobservablesobs_id) | cases | Authenticated |
| `GET` | [`/api/v1/cases/{case_id}/related`](cases.md#get-apiv1casescase_idrelated) | cases | Authenticated |
| `GET` | [`/api/v1/cases/{case_id}/review`](cases.md#get-apiv1casescase_idreview) | cases | Authenticated |
| `PUT` | [`/api/v1/cases/{case_id}/review`](cases.md#put-apiv1casescase_idreview) | cases | Authenticated |
| `POST` | [`/api/v1/cases/{case_id}/status`](cases.md#post-apiv1casescase_idstatus) | cases | Authenticated |
| `GET` | [`/api/v1/cases/{case_id}/tasks`](cases.md#get-apiv1casescase_idtasks) | cases | Authenticated |
| `POST` | [`/api/v1/cases/{case_id}/tasks`](cases.md#post-apiv1casescase_idtasks) | cases | Authenticated |
| `PATCH` | [`/api/v1/cases/{case_id}/tasks/{task_id}`](cases.md#patch-apiv1casescase_idtaskstask_id) | cases | Authenticated |
| `POST` | [`/api/v1/cases/{case_id}/ticket`](cases.md#post-apiv1casescase_idticket) | cases | Authenticated |
| `GET` | [`/api/v1/cases/{case_id}/timeline`](cases.md#get-apiv1casescase_idtimeline) | cases | Authenticated |
| `GET` | [`/api/v1/cases/{case_id}/vulnerabilities`](cases.md#get-apiv1casescase_idvulnerabilities) | cases | Authenticated |
| `GET` | [`/api/v1/changes/calendar`](change-management.md#get-apiv1changescalendar) | Change management | Authenticated |
| `GET` | [`/api/v1/changes/next-window`](change-management.md#get-apiv1changesnext-window) | Change management | Authenticated |
| `GET` | [`/api/v1/changes/policies`](change-management.md#get-apiv1changespolicies) | Change management | Authenticated |
| `PUT` | [`/api/v1/changes/policies/{change_type}`](change-management.md#put-apiv1changespolicieschange_type) | Change management | Authenticated |
| `GET` | [`/api/v1/changes/requests`](change-management.md#get-apiv1changesrequests) | Change management | Authenticated |
| `POST` | [`/api/v1/changes/requests`](change-management.md#post-apiv1changesrequests) | Change management | Authenticated |
| `GET` | [`/api/v1/changes/requests/{change_id}`](change-management.md#get-apiv1changesrequestschange_id) | Change management | Authenticated |
| `PATCH` | [`/api/v1/changes/requests/{change_id}`](change-management.md#patch-apiv1changesrequestschange_id) | Change management | Authenticated |
| `POST` | [`/api/v1/changes/requests/{change_id}/backout`](change-management.md#post-apiv1changesrequestschange_idbackout) | Change management | Authenticated |
| `POST` | [`/api/v1/changes/requests/{change_id}/cancel`](change-management.md#post-apiv1changesrequestschange_idcancel) | Change management | Authenticated |
| `POST` | [`/api/v1/changes/requests/{change_id}/close`](change-management.md#post-apiv1changesrequestschange_idclose) | Change management | Authenticated |
| `POST` | [`/api/v1/changes/requests/{change_id}/complete`](change-management.md#post-apiv1changesrequestschange_idcomplete) | Change management | Authenticated |
| `POST` | [`/api/v1/changes/requests/{change_id}/decide`](change-management.md#post-apiv1changesrequestschange_iddecide) | Change management | Authenticated |
| `POST` | [`/api/v1/changes/requests/{change_id}/schedule`](change-management.md#post-apiv1changesrequestschange_idschedule) | Change management | Authenticated |
| `POST` | [`/api/v1/changes/requests/{change_id}/start`](change-management.md#post-apiv1changesrequestschange_idstart) | Change management | Authenticated |
| `POST` | [`/api/v1/changes/requests/{change_id}/submit`](change-management.md#post-apiv1changesrequestschange_idsubmit) | Change management | Authenticated |
| `POST` | [`/api/v1/changes/requests/{change_id}/verification`](change-management.md#post-apiv1changesrequestschange_idverification) | Change management | Authenticated |
| `POST` | [`/api/v1/changes/requests/{change_id}/verify-request`](change-management.md#post-apiv1changesrequestschange_idverify-request) | Change management | Authenticated |
| `GET` | [`/api/v1/changes/windows`](change-management.md#get-apiv1changeswindows) | Change management | Authenticated |
| `POST` | [`/api/v1/changes/windows`](change-management.md#post-apiv1changeswindows) | Change management | Authenticated |
| `DELETE` | [`/api/v1/changes/windows/{window_id}`](change-management.md#delete-apiv1changeswindowswindow_id) | Change management | Authenticated |
| `PATCH` | [`/api/v1/changes/windows/{window_id}`](change-management.md#patch-apiv1changeswindowswindow_id) | Change management | Authenticated |
| `GET` | [`/api/v1/cloud/analyses`](cloud-security.md#get-apiv1cloudanalyses) | cloud security | Authenticated |
| `DELETE` | [`/api/v1/cloud/analyses/{analysis_id}`](cloud-security.md#delete-apiv1cloudanalysesanalysis_id) | cloud security | Authenticated |
| `GET` | [`/api/v1/cloud/analyses/{analysis_id}`](cloud-security.md#get-apiv1cloudanalysesanalysis_id) | cloud security | Authenticated |
| `GET` | [`/api/v1/cloud/clusters`](cloud-security.md#get-apiv1cloudclusters) | cloud security | Authenticated |
| `POST` | [`/api/v1/cloud/clusters`](cloud-security.md#post-apiv1cloudclusters) | cloud security | Authenticated |
| `DELETE` | [`/api/v1/cloud/clusters/{cluster_id}`](cloud-security.md#delete-apiv1cloudclusterscluster_id) | cloud security | Authenticated |
| `GET` | [`/api/v1/cloud/clusters/{cluster_id}`](cloud-security.md#get-apiv1cloudclusterscluster_id) | cloud security | Authenticated |
| `PATCH` | [`/api/v1/cloud/clusters/{cluster_id}`](cloud-security.md#patch-apiv1cloudclusterscluster_id) | cloud security | Authenticated |
| `POST` | [`/api/v1/cloud/clusters/{cluster_id}/collect`](cloud-security.md#post-apiv1cloudclusterscluster_idcollect) | cloud security | Authenticated |
| `POST` | [`/api/v1/cloud/discovery/apply`](cloud-security.md#post-apiv1clouddiscoveryapply) | cloud security | Authenticated |
| `POST` | [`/api/v1/cloud/discovery/preview`](cloud-security.md#post-apiv1clouddiscoverypreview) | cloud security | Authenticated |
| `POST` | [`/api/v1/cloud/docker/analyze`](cloud-security.md#post-apiv1clouddockeranalyze) | cloud security | Authenticated |
| `GET` | [`/api/v1/cloud/overview`](cloud-security.md#get-apiv1cloudoverview) | cloud security | Authenticated |
| `POST` | [`/api/v1/cloud/posture/imports`](cloud-security.md#post-apiv1cloudpostureimports) | cloud security | Authenticated |
| `GET` | [`/api/v1/cloud/posture/overview`](cloud-security.md#get-apiv1cloudpostureoverview) | cloud security | Authenticated |
| `GET` | [`/api/v1/cloud/posture/runs`](cloud-security.md#get-apiv1cloudpostureruns) | cloud security | Authenticated |
| `GET` | [`/api/v1/cloud/posture/runs/{run_id}`](cloud-security.md#get-apiv1cloudposturerunsrun_id) | cloud security | Authenticated |
| `POST` | [`/api/v1/cloud/rbac/analyze`](cloud-security.md#post-apiv1cloudrbacanalyze) | cloud security | Authenticated |
| `GET` | [`/api/v1/compliance/assessments`](compliance.md#get-apiv1complianceassessments) | compliance | Authenticated |
| `POST` | [`/api/v1/compliance/assessments`](compliance.md#post-apiv1complianceassessments) | compliance | Authenticated |
| `GET` | [`/api/v1/compliance/assessments/{assessment_id}`](compliance.md#get-apiv1complianceassessmentsassessment_id) | compliance | Authenticated |
| `POST` | [`/api/v1/compliance/assessments/{assessment_id}/complete`](compliance.md#post-apiv1complianceassessmentsassessment_idcomplete) | compliance | Authenticated |
| `GET` | [`/api/v1/compliance/controls/{control_id}/chain`](compliance.md#get-apiv1compliancecontrolscontrol_idchain) | compliance | Authenticated |
| `POST` | [`/api/v1/compliance/controls/{control_id}/evidence`](compliance.md#post-apiv1compliancecontrolscontrol_idevidence) | compliance | Authenticated |
| `PUT` | [`/api/v1/compliance/controls/{control_id}/implementation`](compliance.md#put-apiv1compliancecontrolscontrol_idimplementation) | compliance | Authenticated |
| `POST` | [`/api/v1/compliance/controls/{control_id}/links`](compliance.md#post-apiv1compliancecontrolscontrol_idlinks) | compliance | Authenticated |
| `GET` | [`/api/v1/compliance/evidence`](compliance.md#get-apiv1complianceevidence) | compliance | Authenticated |
| `GET` | [`/api/v1/compliance/frameworks`](compliance.md#get-apiv1complianceframeworks) | compliance | Authenticated |
| `POST` | [`/api/v1/compliance/frameworks`](compliance.md#post-apiv1complianceframeworks) | compliance | Authenticated |
| `GET` | [`/api/v1/compliance/frameworks/{framework_id}/controls`](compliance.md#get-apiv1complianceframeworksframework_idcontrols) | compliance | Authenticated |
| `POST` | [`/api/v1/compliance/frameworks/{framework_id}/controls:import`](compliance.md#post-apiv1complianceframeworksframework_idcontrolsimport) | compliance | Authenticated |
| `GET` | [`/api/v1/compliance/frameworks/{framework_id}/coverage`](compliance.md#get-apiv1complianceframeworksframework_idcoverage) | compliance | Authenticated |
| `POST` | [`/api/v1/compliance/frameworks/{framework_id}/refresh-signals`](compliance.md#post-apiv1complianceframeworksframework_idrefresh-signals) | compliance | Authenticated |
| `GET` | [`/api/v1/compliance/signals`](compliance.md#get-apiv1compliancesignals) | compliance | Authenticated |
| `POST` | [`/api/v1/cvss/assist`](cvss.md#post-apiv1cvssassist) | cvss | Authenticated |
| `POST` | [`/api/v1/cvss/compare`](cvss.md#post-apiv1cvsscompare) | cvss | Authenticated |
| `POST` | [`/api/v1/cvss/explain`](cvss.md#post-apiv1cvssexplain) | cvss | Authenticated |
| `POST` | [`/api/v1/cvss/generate`](cvss.md#post-apiv1cvssgenerate) | cvss | Authenticated |
| `GET` | [`/api/v1/cvss/metrics/{version}`](cvss.md#get-apiv1cvssmetricsversion) | cvss | Authenticated |
| `POST` | [`/api/v1/cvss/score`](cvss.md#post-apiv1cvssscore) | cvss | Authenticated |
| `GET` | [`/api/v1/cvss/severity`](cvss.md#get-apiv1cvssseverity) | cvss | Authenticated |
| `POST` | [`/api/v1/cvss/validate`](cvss.md#post-apiv1cvssvalidate) | cvss | Authenticated |
| `GET` | [`/api/v1/cvss/versions`](cvss.md#get-apiv1cvssversions) | cvss | Authenticated |
| `GET` | [`/api/v1/dashboard/executive`](dashboards-reports.md#get-apiv1dashboardexecutive) | dashboards & reports | Authenticated |
| `GET` | [`/api/v1/dashboard/sla`](dashboards-reports.md#get-apiv1dashboardsla) | dashboards & reports | Authenticated |
| `GET` | [`/api/v1/dashboard/technical`](dashboards-reports.md#get-apiv1dashboardtechnical) | dashboards & reports | Authenticated |
| `GET` | [`/api/v1/dashboard/trends`](dashboards-reports.md#get-apiv1dashboardtrends) | dashboards & reports | Authenticated |
| `GET` | [`/api/v1/dashboards`](posture-dashboards.md#get-apiv1dashboards) | posture dashboards | Authenticated |
| `POST` | [`/api/v1/dashboards`](posture-dashboards.md#post-apiv1dashboards) | posture dashboards | Authenticated |
| `GET` | [`/api/v1/dashboards-reports/history`](posture-dashboards.md#get-apiv1dashboards-reportshistory) | posture dashboards | Authenticated |
| `GET` | [`/api/v1/dashboards-reports/history/{snapshot_id}/download`](posture-dashboards.md#get-apiv1dashboards-reportshistorysnapshot_iddownload) | posture dashboards | Authenticated |
| `GET` | [`/api/v1/dashboards-reports/run/{key}`](posture-dashboards.md#get-apiv1dashboards-reportsrunkey) | posture dashboards | Authenticated |
| `GET` | [`/api/v1/dashboards-reports/schedules`](posture-dashboards.md#get-apiv1dashboards-reportsschedules) | posture dashboards | Authenticated |
| `POST` | [`/api/v1/dashboards-reports/schedules`](posture-dashboards.md#post-apiv1dashboards-reportsschedules) | posture dashboards | Authenticated |
| `DELETE` | [`/api/v1/dashboards-reports/schedules/{schedule_id}`](posture-dashboards.md#delete-apiv1dashboards-reportsschedulesschedule_id) | posture dashboards | Authenticated |
| `PATCH` | [`/api/v1/dashboards-reports/schedules/{schedule_id}`](posture-dashboards.md#patch-apiv1dashboards-reportsschedulesschedule_id) | posture dashboards | Authenticated |
| `POST` | [`/api/v1/dashboards-reports/schedules/{schedule_id}/run`](posture-dashboards.md#post-apiv1dashboards-reportsschedulesschedule_idrun) | posture dashboards | Authenticated |
| `GET` | [`/api/v1/dashboards-reports/types`](posture-dashboards.md#get-apiv1dashboards-reportstypes) | posture dashboards | Authenticated |
| `POST` | [`/api/v1/dashboards/data`](posture-dashboards.md#post-apiv1dashboardsdata) | posture dashboards | Authenticated |
| `GET` | [`/api/v1/dashboards/widgets`](posture-dashboards.md#get-apiv1dashboardswidgets) | posture dashboards | Authenticated |
| `GET` | [`/api/v1/dashboards/widgets/{key}/data`](posture-dashboards.md#get-apiv1dashboardswidgetskeydata) | posture dashboards | Authenticated |
| `GET` | [`/api/v1/dashboards/{key}`](posture-dashboards.md#get-apiv1dashboardskey) | posture dashboards | Authenticated |
| `DELETE` | [`/api/v1/dashboards/{layout_id}`](posture-dashboards.md#delete-apiv1dashboardslayout_id) | posture dashboards | Authenticated |
| `PUT` | [`/api/v1/dashboards/{layout_id}`](posture-dashboards.md#put-apiv1dashboardslayout_id) | posture dashboards | Authenticated |
| `GET` | [`/api/v1/departments`](administration.md#get-apiv1departments) | administration | Authenticated |
| `POST` | [`/api/v1/departments`](administration.md#post-apiv1departments) | administration | Authenticated |
| `GET` | [`/api/v1/detection/alerts`](detection.md#get-apiv1detectionalerts) | detection | Authenticated |
| `POST` | [`/api/v1/detection/alerts/bulk`](detection.md#post-apiv1detectionalertsbulk) | detection | Authenticated |
| `GET` | [`/api/v1/detection/alerts/summary`](detection.md#get-apiv1detectionalertssummary) | detection | Authenticated |
| `GET` | [`/api/v1/detection/alerts/{alert_id}`](detection.md#get-apiv1detectionalertsalert_id) | detection | Authenticated |
| `PATCH` | [`/api/v1/detection/alerts/{alert_id}`](detection.md#patch-apiv1detectionalertsalert_id) | detection | Authenticated |
| `POST` | [`/api/v1/detection/alerts/{alert_id}/comments`](detection.md#post-apiv1detectionalertsalert_idcomments) | detection | Authenticated |
| `GET` | [`/api/v1/detection/alerts/{alert_id}/events`](detection.md#get-apiv1detectionalertsalert_idevents) | detection | Authenticated |
| `GET` | [`/api/v1/detection/attack/coverage`](detection.md#get-apiv1detectionattackcoverage) | detection | Authenticated |
| `GET` | [`/api/v1/detection/attack/techniques`](detection.md#get-apiv1detectionattacktechniques) | detection | Authenticated |
| `GET` | [`/api/v1/detection/exceptions`](detection.md#get-apiv1detectionexceptions) | detection | Authenticated |
| `POST` | [`/api/v1/detection/exceptions`](detection.md#post-apiv1detectionexceptions) | detection | Authenticated |
| `DELETE` | [`/api/v1/detection/exceptions/{xid}`](detection.md#delete-apiv1detectionexceptionsxid) | detection | Authenticated |
| `PATCH` | [`/api/v1/detection/exceptions/{xid}`](detection.md#patch-apiv1detectionexceptionsxid) | detection | Authenticated |
| `GET` | [`/api/v1/detection/hits`](detection.md#get-apiv1detectionhits) | detection | Authenticated |
| `GET` | [`/api/v1/detection/meta`](detection.md#get-apiv1detectionmeta) | detection | Authenticated |
| `GET` | [`/api/v1/detection/performance`](detection.md#get-apiv1detectionperformance) | detection | Authenticated |
| `GET` | [`/api/v1/detection/rules`](detection.md#get-apiv1detectionrules) | detection | Authenticated |
| `POST` | [`/api/v1/detection/rules`](detection.md#post-apiv1detectionrules) | detection | Authenticated |
| `POST` | [`/api/v1/detection/rules/starter`](detection.md#post-apiv1detectionrulesstarter) | detection | Authenticated |
| `DELETE` | [`/api/v1/detection/rules/{rule_id}`](detection.md#delete-apiv1detectionrulesrule_id) | detection | Authenticated |
| `GET` | [`/api/v1/detection/rules/{rule_id}`](detection.md#get-apiv1detectionrulesrule_id) | detection | Authenticated |
| `PATCH` | [`/api/v1/detection/rules/{rule_id}`](detection.md#patch-apiv1detectionrulesrule_id) | detection | Authenticated |
| `GET` | [`/api/v1/detection/rules/{rule_id}/diff`](detection.md#get-apiv1detectionrulesrule_iddiff) | detection | Authenticated |
| `POST` | [`/api/v1/detection/rules/{rule_id}/disable`](detection.md#post-apiv1detectionrulesrule_iddisable) | detection | Authenticated |
| `POST` | [`/api/v1/detection/rules/{rule_id}/enable`](detection.md#post-apiv1detectionrulesrule_idenable) | detection | Authenticated |
| `GET` | [`/api/v1/detection/rules/{rule_id}/history`](detection.md#get-apiv1detectionrulesrule_idhistory) | detection | Authenticated |
| `GET` | [`/api/v1/detection/rules/{rule_id}/hits`](detection.md#get-apiv1detectionrulesrule_idhits) | detection | Authenticated |
| `GET` | [`/api/v1/detection/rules/{rule_id}/runs`](detection.md#get-apiv1detectionrulesrule_idruns) | detection | Authenticated |
| `POST` | [`/api/v1/detection/rules/{rule_id}/test`](detection.md#post-apiv1detectionrulesrule_idtest) | detection | Authenticated |
| `GET` | [`/api/v1/detection/rules/{rule_id}/tests`](detection.md#get-apiv1detectionrulesrule_idtests) | detection | Authenticated |
| `POST` | [`/api/v1/detection/rules/{rule_id}/transition`](detection.md#post-apiv1detectionrulesrule_idtransition) | detection | Authenticated |
| `GET` | [`/api/v1/detection/rules/{rule_id}/versions`](detection.md#get-apiv1detectionrulesrule_idversions) | detection | Authenticated |
| `GET` | [`/api/v1/detection/rules/{rule_id}/versions/{vnum}`](detection.md#get-apiv1detectionrulesrule_idversionsvnum) | detection | Authenticated |
| `GET` | [`/api/v1/detection/settings`](detection.md#get-apiv1detectionsettings) | detection | Authenticated |
| `PUT` | [`/api/v1/detection/settings`](detection.md#put-apiv1detectionsettings) | detection | Authenticated |
| `POST` | [`/api/v1/detection/sigma/compile`](detection.md#post-apiv1detectionsigmacompile) | detection | Authenticated |
| `POST` | [`/api/v1/detection/sigma/import`](detection.md#post-apiv1detectionsigmaimport) | detection | Authenticated |
| `GET` | [`/api/v1/detection/sigma/logsources`](detection.md#get-apiv1detectionsigmalogsources) | detection | Authenticated |
| `GET` | [`/api/v1/detection/suppressions`](detection.md#get-apiv1detectionsuppressions) | detection | Authenticated |
| `POST` | [`/api/v1/detection/suppressions`](detection.md#post-apiv1detectionsuppressions) | detection | Authenticated |
| `DELETE` | [`/api/v1/detection/suppressions/{sid}`](detection.md#delete-apiv1detectionsuppressionssid) | detection | Authenticated |
| `PATCH` | [`/api/v1/detection/suppressions/{sid}`](detection.md#patch-apiv1detectionsuppressionssid) | detection | Authenticated |
| `POST` | [`/api/v1/detection/test`](detection.md#post-apiv1detectiontest) | detection | Authenticated |
| `GET` | [`/api/v1/dns-review/findings`](dns-review.md#get-apiv1dns-reviewfindings) | dns review | Authenticated |
| `POST` | [`/api/v1/dns-review/findings/{finding_id}/alert`](dns-review.md#post-apiv1dns-reviewfindingsfinding_idalert) | dns review | Authenticated |
| `POST` | [`/api/v1/dns-review/findings/{finding_id}/allow`](dns-review.md#post-apiv1dns-reviewfindingsfinding_idallow) | dns review | Authenticated |
| `POST` | [`/api/v1/dns-review/findings/{finding_id}/case`](dns-review.md#post-apiv1dns-reviewfindingsfinding_idcase) | dns review | Authenticated |
| `POST` | [`/api/v1/dns-review/findings/{finding_id}/detection`](dns-review.md#post-apiv1dns-reviewfindingsfinding_iddetection) | dns review | Authenticated |
| `GET` | [`/api/v1/dns-review/findings/{finding_id}/events`](dns-review.md#get-apiv1dns-reviewfindingsfinding_idevents) | dns review | Authenticated |
| `GET` | [`/api/v1/dns-review/lists`](dns-review.md#get-apiv1dns-reviewlists) | dns review | Authenticated |
| `PUT` | [`/api/v1/dns-review/lists/{key}`](dns-review.md#put-apiv1dns-reviewlistskey) | dns review | Platform admin |
| `POST` | [`/api/v1/dns-review/lists/{key}/download`](dns-review.md#post-apiv1dns-reviewlistskeydownload) | dns review | Platform admin |
| `POST` | [`/api/v1/dns-review/lists/{key}/upload`](dns-review.md#post-apiv1dns-reviewlistskeyupload) | dns review | Platform admin |
| `GET` | [`/api/v1/dns-review/new-domains`](dns-review.md#get-apiv1dns-reviewnew-domains) | dns review | Authenticated |
| `POST` | [`/api/v1/dns-review/review`](dns-review.md#post-apiv1dns-reviewreview) | dns review | Authenticated |
| `POST` | [`/api/v1/dns-review/review-file`](dns-review.md#post-apiv1dns-reviewreview-file) | dns review | Authenticated |
| `GET` | [`/api/v1/dns-review/rules`](dns-review.md#get-apiv1dns-reviewrules) | dns review | Authenticated |
| `POST` | [`/api/v1/dns-review/rules`](dns-review.md#post-apiv1dns-reviewrules) | dns review | Authenticated |
| `DELETE` | [`/api/v1/dns-review/rules/{rule_id}`](dns-review.md#delete-apiv1dns-reviewrulesrule_id) | dns review | Authenticated |
| `GET` | [`/api/v1/documents`](intelligence-knowledge.md#get-apiv1documents) | intelligence & knowledge | Authenticated |
| `POST` | [`/api/v1/documents`](intelligence-knowledge.md#post-apiv1documents) | intelligence & knowledge | Authenticated |
| `DELETE` | [`/api/v1/documents/{document_id}`](intelligence-knowledge.md#delete-apiv1documentsdocument_id) | intelligence & knowledge | Authenticated |
| `GET` | [`/api/v1/documents/{document_id}`](intelligence-knowledge.md#get-apiv1documentsdocument_id) | intelligence & knowledge | Authenticated |
| `PATCH` | [`/api/v1/documents/{document_id}`](intelligence-knowledge.md#patch-apiv1documentsdocument_id) | intelligence & knowledge | Authenticated |
| `GET` | [`/api/v1/easm/certificates`](easm.md#get-apiv1easmcertificates) | EASM | Authenticated |
| `GET` | [`/api/v1/easm/changes`](easm.md#get-apiv1easmchanges) | EASM | Authenticated |
| `POST` | [`/api/v1/easm/changes/{change_id}/acknowledge`](easm.md#post-apiv1easmchangeschange_idacknowledge) | EASM | Authenticated |
| `GET` | [`/api/v1/easm/hosts`](easm.md#get-apiv1easmhosts) | EASM | Authenticated |
| `GET` | [`/api/v1/easm/hosts/{host_id}`](easm.md#get-apiv1easmhostshost_id) | EASM | Authenticated |
| `POST` | [`/api/v1/easm/hosts/{host_id}/link`](easm.md#post-apiv1easmhostshost_idlink) | EASM | Authenticated |
| `POST` | [`/api/v1/easm/hosts/{host_id}/promote`](easm.md#post-apiv1easmhostshost_idpromote) | EASM | Authenticated |
| `GET` | [`/api/v1/easm/overview`](easm.md#get-apiv1easmoverview) | EASM | Authenticated |
| `GET` | [`/api/v1/easm/runs`](easm.md#get-apiv1easmruns) | EASM | Authenticated |
| `GET` | [`/api/v1/easm/scopes`](easm.md#get-apiv1easmscopes) | EASM | Authenticated |
| `POST` | [`/api/v1/easm/scopes`](easm.md#post-apiv1easmscopes) | EASM | Authenticated |
| `DELETE` | [`/api/v1/easm/scopes/{scope_id}`](easm.md#delete-apiv1easmscopesscope_id) | EASM | Authenticated |
| `GET` | [`/api/v1/easm/scopes/{scope_id}`](easm.md#get-apiv1easmscopesscope_id) | EASM | Authenticated |
| `PATCH` | [`/api/v1/easm/scopes/{scope_id}`](easm.md#patch-apiv1easmscopesscope_id) | EASM | Authenticated |
| `POST` | [`/api/v1/easm/scopes/{scope_id}/attest`](easm.md#post-apiv1easmscopesscope_idattest) | EASM | Authenticated |
| `POST` | [`/api/v1/easm/scopes/{scope_id}/revoke`](easm.md#post-apiv1easmscopesscope_idrevoke) | EASM | Authenticated |
| `POST` | [`/api/v1/easm/scopes/{scope_id}/run`](easm.md#post-apiv1easmscopesscope_idrun) | EASM | Authenticated |
| `POST` | [`/api/v1/easm/scopes/{scope_id}/verify`](easm.md#post-apiv1easmscopesscope_idverify) | EASM | Authenticated |
| `GET` | [`/api/v1/easm/services`](easm.md#get-apiv1easmservices) | EASM | Authenticated |
| `GET` | [`/api/v1/easm/settings`](easm.md#get-apiv1easmsettings) | EASM | Authenticated |
| `PUT` | [`/api/v1/easm/settings`](easm.md#put-apiv1easmsettings) | EASM | Authenticated |
| `GET` | [`/api/v1/engagements`](engagements.md#get-apiv1engagements) | engagements | Authenticated |
| `POST` | [`/api/v1/engagements`](engagements.md#post-apiv1engagements) | engagements | Authenticated |
| `GET` | [`/api/v1/engagements/dedupe-registry`](engagements.md#get-apiv1engagementsdedupe-registry) | engagements | Authenticated |
| `GET` | [`/api/v1/engagements/endpoints/search`](engagements.md#get-apiv1engagementsendpointssearch) | engagements | Authenticated |
| `GET` | [`/api/v1/engagements/findings/{finding_id}/endpoints`](engagements.md#get-apiv1engagementsfindingsfinding_idendpoints) | engagements | Authenticated |
| `POST` | [`/api/v1/engagements/findings/{finding_id}/endpoints/mitigate`](engagements.md#post-apiv1engagementsfindingsfinding_idendpointsmitigate) | engagements | Authenticated |
| `POST` | [`/api/v1/engagements/risk-acceptances`](engagements.md#post-apiv1engagementsrisk-acceptances) | engagements | Authenticated |
| `POST` | [`/api/v1/engagements/risk-acceptances/expire`](engagements.md#post-apiv1engagementsrisk-acceptancesexpire) | engagements | Authenticated |
| `GET` | [`/api/v1/engagements/risk-acceptances/list`](engagements.md#get-apiv1engagementsrisk-acceptanceslist) | engagements | Authenticated |
| `POST` | [`/api/v1/engagements/risk-acceptances/{acceptance_id}/approve`](engagements.md#post-apiv1engagementsrisk-acceptancesacceptance_idapprove) | engagements | Authenticated |
| `POST` | [`/api/v1/engagements/risk-acceptances/{acceptance_id}/reject`](engagements.md#post-apiv1engagementsrisk-acceptancesacceptance_idreject) | engagements | Authenticated |
| `POST` | [`/api/v1/engagements/risk-acceptances/{acceptance_id}/revoke`](engagements.md#post-apiv1engagementsrisk-acceptancesacceptance_idrevoke) | engagements | Authenticated |
| `GET` | [`/api/v1/engagements/tests/{test_id}`](engagements.md#get-apiv1engagementsteststest_id) | engagements | Authenticated |
| `PATCH` | [`/api/v1/engagements/tests/{test_id}`](engagements.md#patch-apiv1engagementsteststest_id) | engagements | Authenticated |
| `DELETE` | [`/api/v1/engagements/{engagement_id}`](engagements.md#delete-apiv1engagementsengagement_id) | engagements | Authenticated |
| `GET` | [`/api/v1/engagements/{engagement_id}`](engagements.md#get-apiv1engagementsengagement_id) | engagements | Authenticated |
| `PATCH` | [`/api/v1/engagements/{engagement_id}`](engagements.md#patch-apiv1engagementsengagement_id) | engagements | Authenticated |
| `GET` | [`/api/v1/engagements/{engagement_id}/tests`](engagements.md#get-apiv1engagementsengagement_idtests) | engagements | Authenticated |
| `GET` | [`/api/v1/events/fields`](security-events.md#get-apiv1eventsfields) | Security events | Authenticated |
| `POST` | [`/api/v1/events/ingest`](security-events.md#post-apiv1eventsingest) | Security events | Authenticated |
| `GET` | [`/api/v1/events/maintenance-windows`](security-events.md#get-apiv1eventsmaintenance-windows) | Security events | Authenticated |
| `POST` | [`/api/v1/events/maintenance-windows`](security-events.md#post-apiv1eventsmaintenance-windows) | Security events | Authenticated |
| `DELETE` | [`/api/v1/events/maintenance-windows/{window_id}`](security-events.md#delete-apiv1eventsmaintenance-windowswindow_id) | Security events | Authenticated |
| `PATCH` | [`/api/v1/events/maintenance-windows/{window_id}`](security-events.md#patch-apiv1eventsmaintenance-windowswindow_id) | Security events | Authenticated |
| `GET` | [`/api/v1/events/risk/entities`](security-events.md#get-apiv1eventsriskentities) | Security events | Authenticated |
| `GET` | [`/api/v1/events/risk/observations`](security-events.md#get-apiv1eventsriskobservations) | Security events | Authenticated |
| `POST` | [`/api/v1/events/risk/observations`](security-events.md#post-apiv1eventsriskobservations) | Security events | Authenticated |
| `POST` | [`/api/v1/events/search`](security-events.md#post-apiv1eventssearch) | Security events | Authenticated |
| `GET` | [`/api/v1/events/settings`](security-events.md#get-apiv1eventssettings) | Security events | Authenticated |
| `PUT` | [`/api/v1/events/settings`](security-events.md#put-apiv1eventssettings) | Security events | Authenticated |
| `GET` | [`/api/v1/events/sources`](security-events.md#get-apiv1eventssources) | Security events | Authenticated |
| `POST` | [`/api/v1/events/sources`](security-events.md#post-apiv1eventssources) | Security events | Authenticated |
| `GET` | [`/api/v1/events/sources/health`](security-events.md#get-apiv1eventssourceshealth) | Security events | Authenticated |
| `GET` | [`/api/v1/events/sources/kinds`](security-events.md#get-apiv1eventssourceskinds) | Security events | Authenticated |
| `POST` | [`/api/v1/events/sources/test-parse`](security-events.md#post-apiv1eventssourcestest-parse) | Security events | Authenticated |
| `DELETE` | [`/api/v1/events/sources/{source_id}`](security-events.md#delete-apiv1eventssourcessource_id) | Security events | Authenticated |
| `PATCH` | [`/api/v1/events/sources/{source_id}`](security-events.md#patch-apiv1eventssourcessource_id) | Security events | Authenticated |
| `GET` | [`/api/v1/events/trusted-networks`](security-events.md#get-apiv1eventstrusted-networks) | Security events | Authenticated |
| `POST` | [`/api/v1/events/trusted-networks`](security-events.md#post-apiv1eventstrusted-networks) | Security events | Authenticated |
| `DELETE` | [`/api/v1/events/trusted-networks/{network_id}`](security-events.md#delete-apiv1eventstrusted-networksnetwork_id) | Security events | Authenticated |
| `PATCH` | [`/api/v1/events/trusted-networks/{network_id}`](security-events.md#patch-apiv1eventstrusted-networksnetwork_id) | Security events | Authenticated |
| `GET` | [`/api/v1/events/{event_id}`](security-events.md#get-apiv1eventsevent_id) | Security events | Authenticated |
| `POST` | [`/api/v1/exports/section`](dashboards-reports.md#post-apiv1exportssection) | dashboards & reports | Authenticated |
| `GET` | [`/api/v1/findings`](vulnerability-management.md#get-apiv1findings) | vulnerability management | Authenticated |
| `GET` | [`/api/v1/findings-environmental/report`](vulnerability-management.md#get-apiv1findings-environmentalreport) | vulnerability management | Authenticated |
| `POST` | [`/api/v1/findings/bulk-assign`](vulnerability-management.md#post-apiv1findingsbulk-assign) | vulnerability management | Authenticated |
| `POST` | [`/api/v1/findings/bulk-transition`](vulnerability-management.md#post-apiv1findingsbulk-transition) | vulnerability management | Authenticated |
| `GET` | [`/api/v1/findings/changes`](vulnerability-management.md#get-apiv1findingschanges) | vulnerability management | Authenticated |
| `GET` | [`/api/v1/findings/groups`](vulnerability-management.md#get-apiv1findingsgroups) | vulnerability management | Authenticated |
| `GET` | [`/api/v1/findings/sources`](vulnerability-management.md#get-apiv1findingssources) | vulnerability management | Authenticated |
| `GET` | [`/api/v1/findings/{finding_id}`](vulnerability-management.md#get-apiv1findingsfinding_id) | vulnerability management | Authenticated |
| `DELETE` | [`/api/v1/findings/{finding_id}/accept-risk`](vulnerability-management.md#delete-apiv1findingsfinding_idaccept-risk) | vulnerability management | Authenticated |
| `POST` | [`/api/v1/findings/{finding_id}/accept-risk`](vulnerability-management.md#post-apiv1findingsfinding_idaccept-risk) | vulnerability management | Authenticated |
| `GET` | [`/api/v1/findings/{finding_id}/attribution`](vulnerability-management.md#get-apiv1findingsfinding_idattribution) | vulnerability management | Authenticated |
| `DELETE` | [`/api/v1/findings/{finding_id}/environmental`](vulnerability-management.md#delete-apiv1findingsfinding_idenvironmental) | vulnerability management | Authenticated |
| `GET` | [`/api/v1/findings/{finding_id}/environmental`](vulnerability-management.md#get-apiv1findingsfinding_idenvironmental) | vulnerability management | Authenticated |
| `PUT` | [`/api/v1/findings/{finding_id}/environmental`](vulnerability-management.md#put-apiv1findingsfinding_idenvironmental) | vulnerability management | Authenticated |
| `POST` | [`/api/v1/findings/{finding_id}/environmental/preview`](vulnerability-management.md#post-apiv1findingsfinding_idenvironmentalpreview) | vulnerability management | Authenticated |
| `POST` | [`/api/v1/findings/{finding_id}/environmental/propose`](vulnerability-management.md#post-apiv1findingsfinding_idenvironmentalpropose) | vulnerability management | Authenticated |
| `GET` | [`/api/v1/findings/{finding_id}/fix-plan`](vulnerability-management.md#get-apiv1findingsfinding_idfix-plan) | vulnerability management | Authenticated |
| `GET` | [`/api/v1/findings/{finding_id}/priority`](vulnerability-management.md#get-apiv1findingsfinding_idpriority) | vulnerability management | Authenticated |
| `POST` | [`/api/v1/findings/{finding_id}/remediation`](ticketing.md#post-apiv1findingsfinding_idremediation) | ticketing | Authenticated |
| `POST` | [`/api/v1/findings/{finding_id}/rescore`](vulnerability-management.md#post-apiv1findingsfinding_idrescore) | vulnerability management | Authenticated |
| `GET` | [`/api/v1/findings/{finding_id}/timeline`](vulnerability-management.md#get-apiv1findingsfinding_idtimeline) | vulnerability management | Authenticated |
| `POST` | [`/api/v1/findings/{finding_id}/transition`](vulnerability-management.md#post-apiv1findingsfinding_idtransition) | vulnerability management | Authenticated |
| `DELETE` | [`/api/v1/forge-link`](forge.md#delete-apiv1forge-link) | forge | Authenticated |
| `GET` | [`/api/v1/forge-link`](forge.md#get-apiv1forge-link) | forge | Authenticated |
| `PUT` | [`/api/v1/forge-link`](forge.md#put-apiv1forge-link) | forge | Authenticated |
| `GET` | [`/api/v1/forge-link/ips`](forge.md#get-apiv1forge-linkips) | forge | Authenticated |
| `GET` | [`/api/v1/forge-link/protection`](forge.md#get-apiv1forge-linkprotection) | forge | Authenticated |
| `GET` | [`/api/v1/grc/assessments`](grc.md#get-apiv1grcassessments) | GRC | Authenticated |
| `POST` | [`/api/v1/grc/assessments`](grc.md#post-apiv1grcassessments) | GRC | Authenticated |
| `GET` | [`/api/v1/grc/assessments/{assessment_id}`](grc.md#get-apiv1grcassessmentsassessment_id) | GRC | Authenticated |
| `POST` | [`/api/v1/grc/assessments/{assessment_id}/complete`](grc.md#post-apiv1grcassessmentsassessment_idcomplete) | GRC | Authenticated |
| `GET` | [`/api/v1/grc/assessments/{assessment_id}/results`](grc.md#get-apiv1grcassessmentsassessment_idresults) | GRC | Authenticated |
| `PUT` | [`/api/v1/grc/assessments/{assessment_id}/results/{control_id}`](grc.md#put-apiv1grcassessmentsassessment_idresultscontrol_id) | GRC | Authenticated |
| `GET` | [`/api/v1/grc/assessments/{assessment_id}/results/{control_id}/history`](grc.md#get-apiv1grcassessmentsassessment_idresultscontrol_idhistory) | GRC | Authenticated |
| `PUT` | [`/api/v1/grc/assessments/{assessment_id}/scope`](grc.md#put-apiv1grcassessmentsassessment_idscope) | GRC | Authenticated |
| `POST` | [`/api/v1/grc/assessments/{assessment_id}/snapshots`](grc.md#post-apiv1grcassessmentsassessment_idsnapshots) | GRC | Authenticated |
| `GET` | [`/api/v1/grc/assessments/{assessment_id}/snapshots/{snapshot_id}`](grc.md#get-apiv1grcassessmentsassessment_idsnapshotssnapshot_id) | GRC | Authenticated |
| `GET` | [`/api/v1/grc/attack/{technique_id}/controls`](grc.md#get-apiv1grcattacktechnique_idcontrols) | GRC | Authenticated |
| `GET` | [`/api/v1/grc/audit-packages`](grc.md#get-apiv1grcaudit-packages) | GRC | Authenticated |
| `POST` | [`/api/v1/grc/audit-packages`](grc.md#post-apiv1grcaudit-packages) | GRC | Authenticated |
| `GET` | [`/api/v1/grc/audit-packages/{package_id}/download`](grc.md#get-apiv1grcaudit-packagespackage_iddownload) | GRC | Authenticated |
| `GET` | [`/api/v1/grc/collectors`](grc.md#get-apiv1grccollectors) | GRC | Authenticated |
| `POST` | [`/api/v1/grc/collectors/run`](grc.md#post-apiv1grccollectorsrun) | GRC | Authenticated |
| `GET` | [`/api/v1/grc/controls/{control_id}`](grc.md#get-apiv1grccontrolscontrol_id) | GRC | Authenticated |
| `GET` | [`/api/v1/grc/exceptions`](grc.md#get-apiv1grcexceptions) | GRC | Authenticated |
| `POST` | [`/api/v1/grc/exceptions`](grc.md#post-apiv1grcexceptions) | GRC | Authenticated |
| `POST` | [`/api/v1/grc/exceptions/{exception_id}/decision`](grc.md#post-apiv1grcexceptionsexception_iddecision) | GRC | Authenticated |
| `GET` | [`/api/v1/grc/findings/{finding_id}/controls`](grc.md#get-apiv1grcfindingsfinding_idcontrols) | GRC | Authenticated |
| `POST` | [`/api/v1/grc/findings/{finding_id}/controls`](grc.md#post-apiv1grcfindingsfinding_idcontrols) | GRC | Authenticated |
| `DELETE` | [`/api/v1/grc/findings/{finding_id}/controls/{control_id}`](grc.md#delete-apiv1grcfindingsfinding_idcontrolscontrol_id) | GRC | Authenticated |
| `GET` | [`/api/v1/grc/frameworks/{framework_id}/controls`](grc.md#get-apiv1grcframeworksframework_idcontrols) | GRC | Authenticated |
| `GET` | [`/api/v1/grc/frameworks/{framework_id}/soa`](grc.md#get-apiv1grcframeworksframework_idsoa) | GRC | Authenticated |
| `GET` | [`/api/v1/grc/library`](grc.md#get-apiv1grclibrary) | GRC | Authenticated |
| `POST` | [`/api/v1/grc/library/seed`](grc.md#post-apiv1grclibraryseed) | GRC | Authenticated |
| `GET` | [`/api/v1/grc/mappings`](grc.md#get-apiv1grcmappings) | GRC | Authenticated |
| `GET` | [`/api/v1/grc/policies`](grc.md#get-apiv1grcpolicies) | GRC | Authenticated |
| `POST` | [`/api/v1/grc/policies`](grc.md#post-apiv1grcpolicies) | GRC | Authenticated |
| `GET` | [`/api/v1/grc/policies/{policy_id}`](grc.md#get-apiv1grcpoliciespolicy_id) | GRC | Authenticated |
| `PATCH` | [`/api/v1/grc/policies/{policy_id}`](grc.md#patch-apiv1grcpoliciespolicy_id) | GRC | Authenticated |
| `POST` | [`/api/v1/grc/policies/{policy_id}/retire`](grc.md#post-apiv1grcpoliciespolicy_idretire) | GRC | Authenticated |
| `POST` | [`/api/v1/grc/policies/{policy_id}/submit`](grc.md#post-apiv1grcpoliciespolicy_idsubmit) | GRC | Authenticated |
| `POST` | [`/api/v1/grc/policies/{policy_id}/versions`](grc.md#post-apiv1grcpoliciespolicy_idversions) | GRC | Authenticated |
| `POST` | [`/api/v1/grc/policies/{policy_id}/versions/{number}/approve`](grc.md#post-apiv1grcpoliciespolicy_idversionsnumberapprove) | GRC | Authenticated |
| `GET` | [`/api/v1/grc/posture`](grc.md#get-apiv1grcposture) | GRC | Authenticated |
| `GET` | [`/api/v1/grc/treatment-plans`](grc.md#get-apiv1grctreatment-plans) | GRC | Authenticated |
| `POST` | [`/api/v1/grc/treatment-plans`](grc.md#post-apiv1grctreatment-plans) | GRC | Authenticated |
| `DELETE` | [`/api/v1/grc/treatment-plans/{plan_id}`](grc.md#delete-apiv1grctreatment-plansplan_id) | GRC | Authenticated |
| `PATCH` | [`/api/v1/grc/treatment-plans/{plan_id}`](grc.md#patch-apiv1grctreatment-plansplan_id) | GRC | Authenticated |
| `GET` | [`/api/v1/hunting/coverage`](threat-hunting.md#get-apiv1huntingcoverage) | Threat hunting | Authenticated |
| `POST` | [`/api/v1/hunting/export`](threat-hunting.md#post-apiv1huntingexport) | Threat hunting | Authenticated |
| `GET` | [`/api/v1/hunting/hunts`](threat-hunting.md#get-apiv1huntinghunts) | Threat hunting | Authenticated |
| `POST` | [`/api/v1/hunting/hunts`](threat-hunting.md#post-apiv1huntinghunts) | Threat hunting | Authenticated |
| `DELETE` | [`/api/v1/hunting/hunts/{hunt_id}`](threat-hunting.md#delete-apiv1huntinghuntshunt_id) | Threat hunting | Authenticated |
| `GET` | [`/api/v1/hunting/hunts/{hunt_id}`](threat-hunting.md#get-apiv1huntinghuntshunt_id) | Threat hunting | Authenticated |
| `PATCH` | [`/api/v1/hunting/hunts/{hunt_id}`](threat-hunting.md#patch-apiv1huntinghuntshunt_id) | Threat hunting | Authenticated |
| `POST` | [`/api/v1/hunting/hunts/{hunt_id}/conclude`](threat-hunting.md#post-apiv1huntinghuntshunt_idconclude) | Threat hunting | Authenticated |
| `POST` | [`/api/v1/hunting/hunts/{hunt_id}/evidence`](threat-hunting.md#post-apiv1huntinghuntshunt_idevidence) | Threat hunting | Authenticated |
| `GET` | [`/api/v1/hunting/hunts/{hunt_id}/evidence/{evidence_id}`](threat-hunting.md#get-apiv1huntinghuntshunt_idevidenceevidence_id) | Threat hunting | Authenticated |
| `POST` | [`/api/v1/hunting/hunts/{hunt_id}/notes`](threat-hunting.md#post-apiv1huntinghuntshunt_idnotes) | Threat hunting | Authenticated |
| `POST` | [`/api/v1/hunting/hunts/{hunt_id}/queries`](threat-hunting.md#post-apiv1huntinghuntshunt_idqueries) | Threat hunting | Authenticated |
| `DELETE` | [`/api/v1/hunting/hunts/{hunt_id}/queries/{query_id}`](threat-hunting.md#delete-apiv1huntinghuntshunt_idqueriesquery_id) | Threat hunting | Authenticated |
| `POST` | [`/api/v1/hunting/hunts/{hunt_id}/queries/{query_id}/run`](threat-hunting.md#post-apiv1huntinghuntshunt_idqueriesquery_idrun) | Threat hunting | Authenticated |
| `POST` | [`/api/v1/hunting/pivot`](threat-hunting.md#post-apiv1huntingpivot) | Threat hunting | Authenticated |
| `GET` | [`/api/v1/hunting/saved-queries`](threat-hunting.md#get-apiv1huntingsaved-queries) | Threat hunting | Authenticated |
| `POST` | [`/api/v1/hunting/saved-queries`](threat-hunting.md#post-apiv1huntingsaved-queries) | Threat hunting | Authenticated |
| `DELETE` | [`/api/v1/hunting/saved-queries/{saved_id}`](threat-hunting.md#delete-apiv1huntingsaved-queriessaved_id) | Threat hunting | Authenticated |
| `PATCH` | [`/api/v1/hunting/saved-queries/{saved_id}`](threat-hunting.md#patch-apiv1huntingsaved-queriessaved_id) | Threat hunting | Authenticated |
| `GET` | [`/api/v1/hunting/templates`](threat-hunting.md#get-apiv1huntingtemplates) | Threat hunting | Authenticated |
| `POST` | [`/api/v1/hunting/templates`](threat-hunting.md#post-apiv1huntingtemplates) | Threat hunting | Authenticated |
| `DELETE` | [`/api/v1/hunting/templates/{template_id}`](threat-hunting.md#delete-apiv1huntingtemplatestemplate_id) | Threat hunting | Authenticated |
| `GET` | [`/api/v1/identity/detections`](identity-exposure.md#get-apiv1identitydetections) | identity exposure | Authenticated |
| `PATCH` | [`/api/v1/identity/detections/{detection_id}`](identity-exposure.md#patch-apiv1identitydetectionsdetection_id) | identity exposure | Authenticated |
| `GET` | [`/api/v1/identity/directories`](identity-exposure.md#get-apiv1identitydirectories) | identity exposure | Authenticated |
| `POST` | [`/api/v1/identity/directories`](identity-exposure.md#post-apiv1identitydirectories) | identity exposure | Authenticated |
| `DELETE` | [`/api/v1/identity/directories/{directory_id}`](identity-exposure.md#delete-apiv1identitydirectoriesdirectory_id) | identity exposure | Authenticated |
| `PATCH` | [`/api/v1/identity/directories/{directory_id}`](identity-exposure.md#patch-apiv1identitydirectoriesdirectory_id) | identity exposure | Authenticated |
| `POST` | [`/api/v1/identity/directories/{directory_id}/collect`](identity-exposure.md#post-apiv1identitydirectoriesdirectory_idcollect) | identity exposure | Authenticated |
| `POST` | [`/api/v1/identity/directories/{directory_id}/test`](identity-exposure.md#post-apiv1identitydirectoriesdirectory_idtest) | identity exposure | Authenticated |
| `GET` | [`/api/v1/identity/policies`](identity-exposure.md#get-apiv1identitypolicies) | identity exposure | Authenticated |
| `GET` | [`/api/v1/identity/principals`](identity-exposure.md#get-apiv1identityprincipals) | identity exposure | Authenticated |
| `GET` | [`/api/v1/identity/principals/{principal_id}`](identity-exposure.md#get-apiv1identityprincipalsprincipal_id) | identity exposure | Authenticated |
| `GET` | [`/api/v1/identity/privileged`](identity-exposure.md#get-apiv1identityprivileged) | identity exposure | Authenticated |
| `GET` | [`/api/v1/identity/summary`](identity-exposure.md#get-apiv1identitysummary) | identity exposure | Authenticated |
| `GET` | [`/api/v1/integrations/connectors`](integrations.md#get-apiv1integrationsconnectors) | integrations | Authenticated |
| `POST` | [`/api/v1/integrations/connectors`](integrations.md#post-apiv1integrationsconnectors) | integrations | Authenticated |
| `DELETE` | [`/api/v1/integrations/connectors/{connector_id}`](integrations.md#delete-apiv1integrationsconnectorsconnector_id) | integrations | Authenticated |
| `PATCH` | [`/api/v1/integrations/connectors/{connector_id}`](integrations.md#patch-apiv1integrationsconnectorsconnector_id) | integrations | Authenticated |
| `POST` | [`/api/v1/integrations/connectors/{connector_id}/inbound-secret`](integrations.md#post-apiv1integrationsconnectorsconnector_idinbound-secret) | integrations | Authenticated |
| `POST` | [`/api/v1/integrations/connectors/{connector_id}/pull`](integrations.md#post-apiv1integrationsconnectorsconnector_idpull) | integrations | Authenticated |
| `POST` | [`/api/v1/integrations/connectors/{connector_id}/push/{ticket_id}`](integrations.md#post-apiv1integrationsconnectorsconnector_idpushticket_id) | integrations | Authenticated |
| `POST` | [`/api/v1/integrations/connectors/{connector_id}/test`](integrations.md#post-apiv1integrationsconnectorsconnector_idtest) | integrations | Authenticated |
| `GET` | [`/api/v1/integrations/importers`](integrations.md#get-apiv1integrationsimporters) | integrations | Authenticated |
| `GET` | [`/api/v1/integrations/imports`](integrations.md#get-apiv1integrationsimports) | integrations | Authenticated |
| `POST` | [`/api/v1/integrations/imports`](integrations.md#post-apiv1integrationsimports) | integrations | Authenticated |
| `GET` | [`/api/v1/integrations/imports/{run_id}`](integrations.md#get-apiv1integrationsimportsrun_id) | integrations | Authenticated |
| `POST` | [`/api/v1/integrations/itsm/{organization_slug}/{connector_slug}/inbound`](integrations.md#post-apiv1integrationsitsmorganization_slugconnector_sluginbound) | integrations | Signed webhook |
| `GET` | [`/api/v1/integrations/links`](integrations.md#get-apiv1integrationslinks) | integrations | Authenticated |
| `POST` | [`/api/v1/integrations/links/{link_id}/refresh`](integrations.md#post-apiv1integrationslinkslink_idrefresh) | integrations | Authenticated |
| `POST` | [`/api/v1/integrations/links/{link_id}/unlink`](integrations.md#post-apiv1integrationslinkslink_idunlink) | integrations | Authenticated |
| `GET` | [`/api/v1/integrations/scanner-drivers`](integrations.md#get-apiv1integrationsscanner-drivers) | integrations | Authenticated |
| `GET` | [`/api/v1/integrations/scanners`](integrations.md#get-apiv1integrationsscanners) | integrations | Authenticated |
| `POST` | [`/api/v1/integrations/scanners`](integrations.md#post-apiv1integrationsscanners) | integrations | Authenticated |
| `DELETE` | [`/api/v1/integrations/scanners/{connector_id}`](integrations.md#delete-apiv1integrationsscannersconnector_id) | integrations | Authenticated |
| `PATCH` | [`/api/v1/integrations/scanners/{connector_id}`](integrations.md#patch-apiv1integrationsscannersconnector_id) | integrations | Authenticated |
| `GET` | [`/api/v1/integrations/scanners/{connector_id}/scans`](integrations.md#get-apiv1integrationsscannersconnector_idscans) | integrations | Authenticated |
| `POST` | [`/api/v1/integrations/scanners/{connector_id}/sync`](integrations.md#post-apiv1integrationsscannersconnector_idsync) | integrations | Authenticated |
| `POST` | [`/api/v1/integrations/scanners/{connector_id}/test`](integrations.md#post-apiv1integrationsscannersconnector_idtest) | integrations | Authenticated |
| `GET` | [`/api/v1/integrations/tickets/{ticket_id}/links`](integrations.md#get-apiv1integrationsticketsticket_idlinks) | integrations | Authenticated |
| `POST` | [`/api/v1/intel/articles`](intelligence-knowledge.md#post-apiv1intelarticles) | intelligence & knowledge | Authenticated |
| `GET` | [`/api/v1/intel/cve`](threat-intelligence.md#get-apiv1intelcve) | threat intelligence | Authenticated |
| `GET` | [`/api/v1/intel/cve/{cve_id}`](threat-intelligence.md#get-apiv1intelcvecve_id) | threat intelligence | Authenticated |
| `GET` | [`/api/v1/intel/cve/{cve_id}/epss-history`](threat-intelligence.md#get-apiv1intelcvecve_idepss-history) | threat intelligence | Authenticated |
| `GET` | [`/api/v1/intel/cve/{cve_id}/exposure`](threat-intelligence.md#get-apiv1intelcvecve_idexposure) | threat intelligence | Authenticated |
| `GET` | [`/api/v1/intel/cves/{cve_id}/exploitability`](threat-intelligence.md#get-apiv1intelcvescve_idexploitability) | threat intelligence | Authenticated |
| `GET` | [`/api/v1/intel/cves/{cve_id}/history`](threat-intelligence.md#get-apiv1intelcvescve_idhistory) | threat intelligence | Authenticated |
| `GET` | [`/api/v1/intel/cves/{cve_id}/timeline`](threat-intelligence.md#get-apiv1intelcvescve_idtimeline) | threat intelligence | Authenticated |
| `GET` | [`/api/v1/intel/cwe/{cwe_id}`](threat-intelligence.md#get-apiv1intelcwecwe_id) | threat intelligence | Authenticated |
| `GET` | [`/api/v1/intel/due`](threat-intelligence.md#get-apiv1inteldue) | threat intelligence | Authenticated |
| `GET` | [`/api/v1/intel/feed-sources`](threat-intelligence.md#get-apiv1intelfeed-sources) | threat intelligence | Authenticated |
| `GET` | [`/api/v1/intel/feed-sources/{key}`](threat-intelligence.md#get-apiv1intelfeed-sourceskey) | threat intelligence | Authenticated |
| `PUT` | [`/api/v1/intel/feed-sources/{key}`](threat-intelligence.md#put-apiv1intelfeed-sourceskey) | threat intelligence | Platform admin |
| `PUT` | [`/api/v1/intel/feed-sources/{key}/credential`](threat-intelligence.md#put-apiv1intelfeed-sourceskeycredential) | threat intelligence | Platform admin |
| `POST` | [`/api/v1/intel/feed-sources/{key}/sync`](threat-intelligence.md#post-apiv1intelfeed-sourceskeysync) | threat intelligence | Platform admin |
| `POST` | [`/api/v1/intel/feeds/epss`](threat-intelligence.md#post-apiv1intelfeedsepss) | threat intelligence | Platform admin |
| `POST` | [`/api/v1/intel/feeds/kev`](threat-intelligence.md#post-apiv1intelfeedskev) | threat intelligence | Platform admin |
| `POST` | [`/api/v1/intel/feeds/nvd`](threat-intelligence.md#post-apiv1intelfeedsnvd) | threat intelligence | Platform admin |
| `GET` | [`/api/v1/intel/feeds/runs`](threat-intelligence.md#get-apiv1intelfeedsruns) | threat intelligence | Authenticated |
| `GET` | [`/api/v1/intel/health`](threat-intelligence.md#get-apiv1intelhealth) | threat intelligence | Authenticated |
| `GET` | [`/api/v1/intel/history`](threat-intelligence.md#get-apiv1intelhistory) | threat intelligence | Authenticated |
| `GET` | [`/api/v1/intel/kev`](threat-intelligence.md#get-apiv1intelkev) | threat intelligence | Authenticated |
| `GET` | [`/api/v1/intel/lifecycle`](threat-intelligence.md#get-apiv1intellifecycle) | threat intelligence | Authenticated |
| `GET` | [`/api/v1/intel/news`](intelligence-knowledge.md#get-apiv1intelnews) | intelligence & knowledge | Authenticated |
| `GET` | [`/api/v1/intel/schedule`](threat-intelligence.md#get-apiv1intelschedule) | threat intelligence | Authenticated |
| `PUT` | [`/api/v1/intel/schedule`](threat-intelligence.md#put-apiv1intelschedule) | threat intelligence | Authenticated |
| `GET` | [`/api/v1/intel/sources`](intelligence-knowledge.md#get-apiv1intelsources) | intelligence & knowledge | Authenticated |
| `POST` | [`/api/v1/intel/sources`](intelligence-knowledge.md#post-apiv1intelsources) | intelligence & knowledge | Authenticated |
| `GET` | [`/api/v1/intel/vendors`](threat-intelligence.md#get-apiv1intelvendors) | threat intelligence | Authenticated |
| `GET` | [`/api/v1/ip-blocking/blocks`](ip-blocking.md#get-apiv1ip-blockingblocks) | ip blocking | Authenticated |
| `POST` | [`/api/v1/ip-blocking/blocks`](ip-blocking.md#post-apiv1ip-blockingblocks) | ip blocking | Authenticated |
| `PATCH` | [`/api/v1/ip-blocking/blocks/{block_id}`](ip-blocking.md#patch-apiv1ip-blockingblocksblock_id) | ip blocking | Authenticated |
| `POST` | [`/api/v1/ip-blocking/blocks/{block_id}/release`](ip-blocking.md#post-apiv1ip-blockingblocksblock_idrelease) | ip blocking | Authenticated |
| `GET` | [`/api/v1/ip-blocking/log`](ip-blocking.md#get-apiv1ip-blockinglog) | ip blocking | Authenticated |
| `GET` | [`/api/v1/ip-blocking/points`](ip-blocking.md#get-apiv1ip-blockingpoints) | ip blocking | Authenticated |
| `POST` | [`/api/v1/ip-blocking/points`](ip-blocking.md#post-apiv1ip-blockingpoints) | ip blocking | Authenticated |
| `DELETE` | [`/api/v1/ip-blocking/points/{point_id}`](ip-blocking.md#delete-apiv1ip-blockingpointspoint_id) | ip blocking | Authenticated |
| `PUT` | [`/api/v1/ip-blocking/points/{point_id}`](ip-blocking.md#put-apiv1ip-blockingpointspoint_id) | ip blocking | Authenticated |
| `POST` | [`/api/v1/ip-blocking/points/{point_id}/check`](ip-blocking.md#post-apiv1ip-blockingpointspoint_idcheck) | ip blocking | Authenticated |
| `POST` | [`/api/v1/ip-blocking/preview`](ip-blocking.md#post-apiv1ip-blockingpreview) | ip blocking | Authenticated |
| `GET` | [`/api/v1/ip-blocking/quarantine`](ip-blocking.md#get-apiv1ip-blockingquarantine) | ip blocking | Authenticated |
| `POST` | [`/api/v1/ip-blocking/quarantine/release`](ip-blocking.md#post-apiv1ip-blockingquarantinerelease) | ip blocking | Authenticated |
| `POST` | [`/api/v1/ip-blocking/refresh`](ip-blocking.md#post-apiv1ip-blockingrefresh) | ip blocking | Authenticated |
| `GET` | [`/api/v1/ip-blocking/settings`](ip-blocking.md#get-apiv1ip-blockingsettings) | ip blocking | Authenticated |
| `PUT` | [`/api/v1/ip-blocking/settings`](ip-blocking.md#put-apiv1ip-blockingsettings) | ip blocking | Authenticated |
| `GET` | [`/api/v1/ip-blocking/waf`](ip-blocking.md#get-apiv1ip-blockingwaf) | ip blocking | Authenticated |
| `POST` | [`/api/v1/ip-blocking/waf/{point_id}/rules`](ip-blocking.md#post-apiv1ip-blockingwafpoint_idrules) | ip blocking | Authenticated |
| `DELETE` | [`/api/v1/ip-blocking/waf/{point_id}/rules/{rule_id}`](ip-blocking.md#delete-apiv1ip-blockingwafpoint_idrulesrule_id) | ip blocking | Authenticated |
| `PUT` | [`/api/v1/ip-blocking/waf/{point_id}/rules/{rule_id}`](ip-blocking.md#put-apiv1ip-blockingwafpoint_idrulesrule_id) | ip blocking | Authenticated |
| `GET` | [`/api/v1/knowledge`](intelligence-knowledge.md#get-apiv1knowledge) | intelligence & knowledge | Authenticated |
| `POST` | [`/api/v1/knowledge`](intelligence-knowledge.md#post-apiv1knowledge) | intelligence & knowledge | Authenticated |
| `GET` | [`/api/v1/knowledge-publishing`](intelligence-knowledge.md#get-apiv1knowledge-publishing) | intelligence & knowledge | Authenticated |
| `GET` | [`/api/v1/knowledge/{article_id}`](intelligence-knowledge.md#get-apiv1knowledgearticle_id) | intelligence & knowledge | Authenticated |
| `PATCH` | [`/api/v1/knowledge/{article_id}`](intelligence-knowledge.md#patch-apiv1knowledgearticle_id) | intelligence & knowledge | Authenticated |
| `GET` | [`/api/v1/knowledge/{article_id}/publications`](intelligence-knowledge.md#get-apiv1knowledgearticle_idpublications) | intelligence & knowledge | Authenticated |
| `POST` | [`/api/v1/knowledge/{article_id}/publish`](intelligence-knowledge.md#post-apiv1knowledgearticle_idpublish) | intelligence & knowledge | Authenticated |
| `GET` | [`/api/v1/knowledge/{article_id}/revisions/{version}`](intelligence-knowledge.md#get-apiv1knowledgearticle_idrevisionsversion) | intelligence & knowledge | Authenticated |
| `POST` | [`/api/v1/knowledge/{article_id}/view`](intelligence-knowledge.md#post-apiv1knowledgearticle_idview) | intelligence & knowledge | Authenticated |
| `GET` | [`/api/v1/ldap`](administration.md#get-apiv1ldap) | administration | Authenticated |
| `PUT` | [`/api/v1/ldap`](administration.md#put-apiv1ldap) | administration | Authenticated |
| `POST` | [`/api/v1/ldap/test`](administration.md#post-apiv1ldaptest) | administration | Authenticated |
| `GET` | [`/api/v1/mfa-policy`](administration.md#get-apiv1mfa-policy) | administration | Authenticated |
| `PUT` | [`/api/v1/mfa-policy`](administration.md#put-apiv1mfa-policy) | administration | Authenticated |
| `GET` | [`/api/v1/notifications`](ticketing.md#get-apiv1notifications) | ticketing | Authenticated |
| `GET` | [`/api/v1/notifications/digest`](ticketing.md#get-apiv1notificationsdigest) | ticketing | Authenticated |
| `PUT` | [`/api/v1/notifications/digest`](ticketing.md#put-apiv1notificationsdigest) | ticketing | Authenticated |
| `POST` | [`/api/v1/notifications/digest/preview`](ticketing.md#post-apiv1notificationsdigestpreview) | ticketing | Authenticated |
| `POST` | [`/api/v1/notifications/digest/send`](ticketing.md#post-apiv1notificationsdigestsend) | ticketing | Authenticated |
| `POST` | [`/api/v1/notifications/dispatch`](ticketing.md#post-apiv1notificationsdispatch) | ticketing | Authenticated |
| `GET` | [`/api/v1/notifications/preferences`](ticketing.md#get-apiv1notificationspreferences) | ticketing | Authenticated |
| `PUT` | [`/api/v1/notifications/preferences`](ticketing.md#put-apiv1notificationspreferences) | ticketing | Authenticated |
| `GET` | [`/api/v1/notifications/templates`](administration.md#get-apiv1notificationstemplates) | administration | Authenticated |
| `DELETE` | [`/api/v1/notifications/templates/{event}/{locale}`](administration.md#delete-apiv1notificationstemplateseventlocale) | administration | Authenticated |
| `PUT` | [`/api/v1/notifications/templates/{event}/{locale}`](administration.md#put-apiv1notificationstemplateseventlocale) | administration | Authenticated |
| `GET` | [`/api/v1/notifications/webhooks`](administration.md#get-apiv1notificationswebhooks) | administration | Authenticated |
| `POST` | [`/api/v1/notifications/webhooks`](administration.md#post-apiv1notificationswebhooks) | administration | Authenticated |
| `DELETE` | [`/api/v1/notifications/webhooks/{webhook_id}`](administration.md#delete-apiv1notificationswebhookswebhook_id) | administration | Authenticated |
| `PATCH` | [`/api/v1/notifications/webhooks/{webhook_id}`](administration.md#patch-apiv1notificationswebhookswebhook_id) | administration | Authenticated |
| `POST` | [`/api/v1/notifications/webhooks/{webhook_id}/secret`](administration.md#post-apiv1notificationswebhookswebhook_idsecret) | administration | Authenticated |
| `POST` | [`/api/v1/notifications/{notification_id}/read`](ticketing.md#post-apiv1notificationsnotification_idread) | ticketing | Authenticated |
| `GET` | [`/api/v1/oidc`](administration.md#get-apiv1oidc) | administration | Authenticated |
| `PUT` | [`/api/v1/oidc`](administration.md#put-apiv1oidc) | administration | Authenticated |
| `POST` | [`/api/v1/oidc/test`](administration.md#post-apiv1oidctest) | administration | Authenticated |
| `GET` | [`/api/v1/organization`](administration.md#get-apiv1organization) | administration | Authenticated |
| `PATCH` | [`/api/v1/organization`](administration.md#patch-apiv1organization) | administration | Authenticated |
| `PUT` | [`/api/v1/organization/slug`](administration.md#put-apiv1organizationslug) | administration | Authenticated |
| `GET` | [`/api/v1/password-policy`](administration.md#get-apiv1password-policy) | administration | Authenticated |
| `PUT` | [`/api/v1/password-policy`](administration.md#put-apiv1password-policy) | administration | Authenticated |
| `GET` | [`/api/v1/permissions`](administration.md#get-apiv1permissions) | administration | Authenticated |
| `GET` | [`/api/v1/policies/assignment`](policies.md#get-apiv1policiesassignment) | policies | Authenticated |
| `POST` | [`/api/v1/policies/assignment`](policies.md#post-apiv1policiesassignment) | policies | Authenticated |
| `POST` | [`/api/v1/policies/assignment/test`](policies.md#post-apiv1policiesassignmenttest) | policies | Authenticated |
| `GET` | [`/api/v1/policies/code-owners`](policies.md#get-apiv1policiescode-owners) | policies | Authenticated |
| `PUT` | [`/api/v1/policies/code-owners`](policies.md#put-apiv1policiescode-owners) | policies | Authenticated |
| `POST` | [`/api/v1/policies/code-owners/import`](policies.md#post-apiv1policiescode-ownersimport) | policies | Authenticated |
| `POST` | [`/api/v1/policies/code-owners/resolve`](policies.md#post-apiv1policiescode-ownersresolve) | policies | Authenticated |
| `GET` | [`/api/v1/policies/escalation`](policies.md#get-apiv1policiesescalation) | policies | Authenticated |
| `POST` | [`/api/v1/policies/escalation`](policies.md#post-apiv1policiesescalation) | policies | Authenticated |
| `GET` | [`/api/v1/policies/sla`](policies.md#get-apiv1policiessla) | policies | Authenticated |
| `POST` | [`/api/v1/policies/sla`](policies.md#post-apiv1policiessla) | policies | Authenticated |
| `POST` | [`/api/v1/policies/sla/evaluate`](policies.md#post-apiv1policiesslaevaluate) | policies | Authenticated |
| `GET` | [`/api/v1/policies/sla/events`](policies.md#get-apiv1policiesslaevents) | policies | Authenticated |
| `GET` | [`/api/v1/policies/sla/summary`](policies.md#get-apiv1policiesslasummary) | policies | Authenticated |
| `DELETE` | [`/api/v1/policies/sla/{policy_id}`](policies.md#delete-apiv1policiesslapolicy_id) | policies | Authenticated |
| `PATCH` | [`/api/v1/policies/sla/{policy_id}`](policies.md#patch-apiv1policiesslapolicy_id) | policies | Authenticated |
| `GET` | [`/api/v1/radius`](administration.md#get-apiv1radius) | administration | Authenticated |
| `PUT` | [`/api/v1/radius`](administration.md#put-apiv1radius) | administration | Authenticated |
| `POST` | [`/api/v1/radius/test`](administration.md#post-apiv1radiustest) | administration | Authenticated |
| `GET` | [`/api/v1/remediation/cves/{cve_id}`](remediation-intelligence.md#get-apiv1remediationcvescve_id) | Remediation intelligence | Authenticated |
| `GET` | [`/api/v1/remediation/findings/{finding_id}`](remediation-intelligence.md#get-apiv1remediationfindingsfinding_id) | Remediation intelligence | Authenticated |
| `GET` | [`/api/v1/remediation/guidance`](remediation-intelligence.md#get-apiv1remediationguidance) | Remediation intelligence | Authenticated |
| `POST` | [`/api/v1/remediation/guidance`](remediation-intelligence.md#post-apiv1remediationguidance) | Remediation intelligence | Authenticated |
| `DELETE` | [`/api/v1/remediation/guidance/{guidance_id}`](remediation-intelligence.md#delete-apiv1remediationguidanceguidance_id) | Remediation intelligence | Authenticated |
| `PATCH` | [`/api/v1/remediation/guidance/{guidance_id}`](remediation-intelligence.md#patch-apiv1remediationguidanceguidance_id) | Remediation intelligence | Authenticated |
| `GET` | [`/api/v1/remediation/platforms`](remediation-intelligence.md#get-apiv1remediationplatforms) | Remediation intelligence | Authenticated |
| `GET` | [`/api/v1/remediation/scripts`](remediation-intelligence.md#get-apiv1remediationscripts) | Remediation intelligence | Authenticated |
| `POST` | [`/api/v1/remediation/scripts`](remediation-intelligence.md#post-apiv1remediationscripts) | Remediation intelligence | Authenticated |
| `DELETE` | [`/api/v1/remediation/scripts/{script_id}`](remediation-intelligence.md#delete-apiv1remediationscriptsscript_id) | Remediation intelligence | Authenticated |
| `GET` | [`/api/v1/remediation/scripts/{script_id}`](remediation-intelligence.md#get-apiv1remediationscriptsscript_id) | Remediation intelligence | Authenticated |
| `PATCH` | [`/api/v1/remediation/scripts/{script_id}`](remediation-intelligence.md#patch-apiv1remediationscriptsscript_id) | Remediation intelligence | Authenticated |
| `POST` | [`/api/v1/remediation/scripts/{script_id}/approve`](remediation-intelligence.md#post-apiv1remediationscriptsscript_idapprove) | Remediation intelligence | Authenticated |
| `GET` | [`/api/v1/remediation/scripts/{script_id}/download`](remediation-intelligence.md#get-apiv1remediationscriptsscript_iddownload) | Remediation intelligence | Authenticated |
| `POST` | [`/api/v1/remediation/scripts/{script_id}/polish`](remediation-intelligence.md#post-apiv1remediationscriptsscript_idpolish) | Remediation intelligence | Authenticated |
| `POST` | [`/api/v1/remediation/scripts/{script_id}/reject`](remediation-intelligence.md#post-apiv1remediationscriptsscript_idreject) | Remediation intelligence | Authenticated |
| `POST` | [`/api/v1/remediation/scripts/{script_id}/submit`](remediation-intelligence.md#post-apiv1remediationscriptsscript_idsubmit) | Remediation intelligence | Authenticated |
| `GET` | [`/api/v1/report-builder/catalog`](dashboards-reports.md#get-apiv1report-buildercatalog) | dashboards & reports | Authenticated |
| `POST` | [`/api/v1/report-builder/export`](dashboards-reports.md#post-apiv1report-builderexport) | dashboards & reports | Authenticated |
| `GET` | [`/api/v1/report-builder/queries`](dashboards-reports.md#get-apiv1report-builderqueries) | dashboards & reports | Authenticated |
| `POST` | [`/api/v1/report-builder/queries`](dashboards-reports.md#post-apiv1report-builderqueries) | dashboards & reports | Authenticated |
| `DELETE` | [`/api/v1/report-builder/queries/{query_id}`](dashboards-reports.md#delete-apiv1report-builderqueriesquery_id) | dashboards & reports | Authenticated |
| `GET` | [`/api/v1/report-builder/queries/{query_id}`](dashboards-reports.md#get-apiv1report-builderqueriesquery_id) | dashboards & reports | Authenticated |
| `PATCH` | [`/api/v1/report-builder/queries/{query_id}`](dashboards-reports.md#patch-apiv1report-builderqueriesquery_id) | dashboards & reports | Authenticated |
| `POST` | [`/api/v1/report-builder/queries/{query_id}/export`](dashboards-reports.md#post-apiv1report-builderqueriesquery_idexport) | dashboards & reports | Authenticated |
| `POST` | [`/api/v1/report-builder/queries/{query_id}/run`](dashboards-reports.md#post-apiv1report-builderqueriesquery_idrun) | dashboards & reports | Authenticated |
| `POST` | [`/api/v1/report-builder/run`](dashboards-reports.md#post-apiv1report-builderrun) | dashboards & reports | Authenticated |
| `GET` | [`/api/v1/reports`](dashboards-reports.md#get-apiv1reports) | dashboards & reports | Authenticated |
| `GET` | [`/api/v1/reports/{slug}`](dashboards-reports.md#get-apiv1reportsslug) | dashboards & reports | Authenticated |
| `GET` | [`/api/v1/reports/{slug}/export`](dashboards-reports.md#get-apiv1reportsslugexport) | dashboards & reports | Authenticated |
| `GET` | [`/api/v1/risk-register`](administration.md#get-apiv1risk-register) | administration | Authenticated |
| `PUT` | [`/api/v1/risk-register`](administration.md#put-apiv1risk-register) | administration | Authenticated |
| `GET` | [`/api/v1/risk/profiles`](vulnerability-management.md#get-apiv1riskprofiles) | vulnerability management | Authenticated |
| `POST` | [`/api/v1/risk/profiles`](vulnerability-management.md#post-apiv1riskprofiles) | vulnerability management | Authenticated |
| `POST` | [`/api/v1/risk/rescore`](vulnerability-management.md#post-apiv1riskrescore) | vulnerability management | Authenticated |
| `POST` | [`/api/v1/risk/simulate`](vulnerability-management.md#post-apiv1risksimulate) | vulnerability management | Authenticated |
| `GET` | [`/api/v1/risks`](risk-register.md#get-apiv1risks) | risk register | Authenticated |
| `POST` | [`/api/v1/risks`](risk-register.md#post-apiv1risks) | risk register | Authenticated |
| `GET` | [`/api/v1/risks/meta`](risk-register.md#get-apiv1risksmeta) | risk register | Authenticated |
| `GET` | [`/api/v1/risks/summary`](risk-register.md#get-apiv1riskssummary) | risk register | Authenticated |
| `DELETE` | [`/api/v1/risks/{risk_id}`](risk-register.md#delete-apiv1risksrisk_id) | risk register | Authenticated |
| `GET` | [`/api/v1/risks/{risk_id}`](risk-register.md#get-apiv1risksrisk_id) | risk register | Authenticated |
| `PATCH` | [`/api/v1/risks/{risk_id}`](risk-register.md#patch-apiv1risksrisk_id) | risk register | Authenticated |
| `POST` | [`/api/v1/risks/{risk_id}/links`](risk-register.md#post-apiv1risksrisk_idlinks) | risk register | Authenticated |
| `DELETE` | [`/api/v1/risks/{risk_id}/links/{link_id}`](risk-register.md#delete-apiv1risksrisk_idlinkslink_id) | risk register | Authenticated |
| `PUT` | [`/api/v1/risks/{risk_id}/raci`](risk-register.md#put-apiv1risksrisk_idraci) | risk register | Authenticated |
| `GET` | [`/api/v1/roles`](administration.md#get-apiv1roles) | administration | Authenticated |
| `POST` | [`/api/v1/roles`](administration.md#post-apiv1roles) | administration | Authenticated |
| `PATCH` | [`/api/v1/roles/{role_id}`](administration.md#patch-apiv1rolesrole_id) | administration | Authenticated |
| `GET` | [`/api/v1/satom-link`](satom.md#get-apiv1satom-link) | satom | Authenticated |
| `PUT` | [`/api/v1/satom-link`](satom.md#put-apiv1satom-link) | satom | Authenticated |
| `POST` | [`/api/v1/satom-link/code`](satom.md#post-apiv1satom-linkcode) | satom | Authenticated |
| `PUT` | [`/api/v1/satom-link/nuclei`](satom.md#put-apiv1satom-linknuclei) | satom | Authenticated |
| `POST` | [`/api/v1/satom-link/nuclei/scan`](satom.md#post-apiv1satom-linknucleiscan) | satom | Authenticated |
| `GET` | [`/api/v1/saved-views`](saved-views.md#get-apiv1saved-views) | saved views | Authenticated |
| `POST` | [`/api/v1/saved-views`](saved-views.md#post-apiv1saved-views) | saved views | Authenticated |
| `DELETE` | [`/api/v1/saved-views/{view_id}`](saved-views.md#delete-apiv1saved-viewsview_id) | saved views | Authenticated |
| `PATCH` | [`/api/v1/saved-views/{view_id}`](saved-views.md#patch-apiv1saved-viewsview_id) | saved views | Authenticated |
| `GET` | [`/api/v1/sbom/diff`](sbom.md#get-apiv1sbomdiff) | sbom | Authenticated |
| `POST` | [`/api/v1/sbom/import`](sbom.md#post-apiv1sbomimport) | sbom | Authenticated |
| `GET` | [`/api/v1/sbom/settings`](sbom.md#get-apiv1sbomsettings) | sbom | Authenticated |
| `PUT` | [`/api/v1/sbom/settings`](sbom.md#put-apiv1sbomsettings) | sbom | Authenticated |
| `GET` | [`/api/v1/sbom/subjects`](sbom.md#get-apiv1sbomsubjects) | sbom | Authenticated |
| `POST` | [`/api/v1/sbom/subjects`](sbom.md#post-apiv1sbomsubjects) | sbom | Authenticated |
| `DELETE` | [`/api/v1/sbom/subjects/{subject_id}`](sbom.md#delete-apiv1sbomsubjectssubject_id) | sbom | Authenticated |
| `GET` | [`/api/v1/sbom/subjects/{subject_id}`](sbom.md#get-apiv1sbomsubjectssubject_id) | sbom | Authenticated |
| `PATCH` | [`/api/v1/sbom/subjects/{subject_id}`](sbom.md#patch-apiv1sbomsubjectssubject_id) | sbom | Authenticated |
| `GET` | [`/api/v1/sbom/subjects/{subject_id}/versions`](sbom.md#get-apiv1sbomsubjectssubject_idversions) | sbom | Authenticated |
| `GET` | [`/api/v1/sbom/summary`](sbom.md#get-apiv1sbomsummary) | sbom | Authenticated |
| `DELETE` | [`/api/v1/sbom/versions/{version_id}`](sbom.md#delete-apiv1sbomversionsversion_id) | sbom | Authenticated |
| `GET` | [`/api/v1/sbom/versions/{version_id}`](sbom.md#get-apiv1sbomversionsversion_id) | sbom | Authenticated |
| `GET` | [`/api/v1/sbom/versions/{version_id}/components`](sbom.md#get-apiv1sbomversionsversion_idcomponents) | sbom | Authenticated |
| `GET` | [`/api/v1/sbom/versions/{version_id}/confusion`](sbom.md#get-apiv1sbomversionsversion_idconfusion) | sbom | Authenticated |
| `GET` | [`/api/v1/sbom/versions/{version_id}/export`](sbom.md#get-apiv1sbomversionsversion_idexport) | sbom | Authenticated |
| `GET` | [`/api/v1/sbom/versions/{version_id}/graph`](sbom.md#get-apiv1sbomversionsversion_idgraph) | sbom | Authenticated |
| `GET` | [`/api/v1/sbom/versions/{version_id}/licenses`](sbom.md#get-apiv1sbomversionsversion_idlicenses) | sbom | Authenticated |
| `POST` | [`/api/v1/sbom/versions/{version_id}/rescan`](sbom.md#post-apiv1sbomversionsversion_idrescan) | sbom | Authenticated |
| `GET` | [`/api/v1/sbom/versions/{version_id}/vulnerabilities`](sbom.md#get-apiv1sbomversionsversion_idvulnerabilities) | sbom | Authenticated |
| `GET` | [`/api/v1/scanning`](administration.md#get-apiv1scanning) | administration | Authenticated |
| `PUT` | [`/api/v1/scanning`](administration.md#put-apiv1scanning) | administration | Authenticated |
| `GET` | [`/api/v1/search`](intelligence-knowledge.md#get-apiv1search) | intelligence & knowledge | Authenticated |
| `GET` | [`/api/v1/search/semantic`](intelligence-knowledge.md#get-apiv1searchsemantic) | intelligence & knowledge | Authenticated |
| `GET` | [`/api/v1/secret-storage`](administration.md#get-apiv1secret-storage) | administration | Authenticated |
| `GET` | [`/api/v1/secrets-exposure/export`](secrets-exposure.md#get-apiv1secrets-exposureexport) | secrets exposure | Authenticated |
| `GET` | [`/api/v1/secrets-exposure/guidance`](secrets-exposure.md#get-apiv1secrets-exposureguidance) | secrets exposure | Authenticated |
| `POST` | [`/api/v1/secrets-exposure/import`](secrets-exposure.md#post-apiv1secrets-exposureimport) | secrets exposure | Authenticated |
| `GET` | [`/api/v1/secrets-exposure/repositories`](secrets-exposure.md#get-apiv1secrets-exposurerepositories) | secrets exposure | Authenticated |
| `POST` | [`/api/v1/secrets-exposure/repositories`](secrets-exposure.md#post-apiv1secrets-exposurerepositories) | secrets exposure | Authenticated |
| `DELETE` | [`/api/v1/secrets-exposure/repositories/{repo_id}`](secrets-exposure.md#delete-apiv1secrets-exposurerepositoriesrepo_id) | secrets exposure | Authenticated |
| `PATCH` | [`/api/v1/secrets-exposure/repositories/{repo_id}`](secrets-exposure.md#patch-apiv1secrets-exposurerepositoriesrepo_id) | secrets exposure | Authenticated |
| `POST` | [`/api/v1/secrets-exposure/repositories/{repo_id}/scan`](secrets-exposure.md#post-apiv1secrets-exposurerepositoriesrepo_idscan) | secrets exposure | Authenticated |
| `GET` | [`/api/v1/secrets-exposure/rules`](secrets-exposure.md#get-apiv1secrets-exposurerules) | secrets exposure | Authenticated |
| `POST` | [`/api/v1/secrets-exposure/scan`](secrets-exposure.md#post-apiv1secrets-exposurescan) | secrets exposure | Authenticated |
| `GET` | [`/api/v1/secrets-exposure/scans`](secrets-exposure.md#get-apiv1secrets-exposurescans) | secrets exposure | Authenticated |
| `GET` | [`/api/v1/secrets-exposure/scans/{job_id}`](secrets-exposure.md#get-apiv1secrets-exposurescansjob_id) | secrets exposure | Authenticated |
| `GET` | [`/api/v1/secrets-exposure/secrets`](secrets-exposure.md#get-apiv1secrets-exposuresecrets) | secrets exposure | Authenticated |
| `GET` | [`/api/v1/secrets-exposure/secrets/{secret_id}`](secrets-exposure.md#get-apiv1secrets-exposuresecretssecret_id) | secrets exposure | Authenticated |
| `PATCH` | [`/api/v1/secrets-exposure/secrets/{secret_id}`](secrets-exposure.md#patch-apiv1secrets-exposuresecretssecret_id) | secrets exposure | Authenticated |
| `GET` | [`/api/v1/secrets-exposure/secrets/{secret_id}/explain`](secrets-exposure.md#get-apiv1secrets-exposuresecretssecret_idexplain) | secrets exposure | Authenticated |
| `GET` | [`/api/v1/secrets-exposure/sightings`](secrets-exposure.md#get-apiv1secrets-exposuresightings) | secrets exposure | Authenticated |
| `GET` | [`/api/v1/secrets-exposure/summary`](secrets-exposure.md#get-apiv1secrets-exposuresummary) | secrets exposure | Authenticated |
| `POST` | [`/api/v1/secrets-exposure/sync`](secrets-exposure.md#post-apiv1secrets-exposuresync) | secrets exposure | Authenticated |
| `GET` | [`/api/v1/sentinel/actions`](sentinel.md#get-apiv1sentinelactions) | Sentinel | Authenticated |
| `GET` | [`/api/v1/sentinel/actions/{action_id}`](sentinel.md#get-apiv1sentinelactionsaction_id) | Sentinel | Authenticated |
| `POST` | [`/api/v1/sentinel/actions/{action_id}/approve`](sentinel.md#post-apiv1sentinelactionsaction_idapprove) | Sentinel | Authenticated |
| `POST` | [`/api/v1/sentinel/actions/{action_id}/reject`](sentinel.md#post-apiv1sentinelactionsaction_idreject) | Sentinel | Authenticated |
| `POST` | [`/api/v1/sentinel/actions/{action_id}/rollback`](sentinel.md#post-apiv1sentinelactionsaction_idrollback) | Sentinel | Authenticated |
| `GET` | [`/api/v1/sentinel/catalog`](sentinel.md#get-apiv1sentinelcatalog) | Sentinel | Authenticated |
| `GET` | [`/api/v1/sentinel/devices`](sentinel.md#get-apiv1sentineldevices) | Sentinel | Authenticated |
| `POST` | [`/api/v1/sentinel/devices`](sentinel.md#post-apiv1sentineldevices) | Sentinel | Authenticated |
| `DELETE` | [`/api/v1/sentinel/devices/{device_id}`](sentinel.md#delete-apiv1sentineldevicesdevice_id) | Sentinel | Authenticated |
| `PUT` | [`/api/v1/sentinel/devices/{device_id}`](sentinel.md#put-apiv1sentineldevicesdevice_id) | Sentinel | Authenticated |
| `POST` | [`/api/v1/sentinel/devices/{device_id}/check`](sentinel.md#post-apiv1sentineldevicesdevice_idcheck) | Sentinel | Authenticated |
| `GET` | [`/api/v1/sentinel/feed`](sentinel.md#get-apiv1sentinelfeed) | Sentinel | Authenticated |
| `POST` | [`/api/v1/sentinel/feed/rotate`](sentinel.md#post-apiv1sentinelfeedrotate) | Sentinel | Authenticated |
| `GET` | [`/api/v1/sentinel/incidents`](sentinel.md#get-apiv1sentinelincidents) | Sentinel | Authenticated |
| `GET` | [`/api/v1/sentinel/incidents/{incident_id}`](sentinel.md#get-apiv1sentinelincidentsincident_id) | Sentinel | Authenticated |
| `POST` | [`/api/v1/sentinel/incidents/{incident_id}/explain`](sentinel.md#post-apiv1sentinelincidentsincident_idexplain) | Sentinel | Authenticated |
| `POST` | [`/api/v1/sentinel/incidents/{incident_id}/propose`](sentinel.md#post-apiv1sentinelincidentsincident_idpropose) | Sentinel | Authenticated |
| `POST` | [`/api/v1/sentinel/incidents/{incident_id}/rescore`](sentinel.md#post-apiv1sentinelincidentsincident_idrescore) | Sentinel | Authenticated |
| `POST` | [`/api/v1/sentinel/incidents/{incident_id}/status`](sentinel.md#post-apiv1sentinelincidentsincident_idstatus) | Sentinel | Authenticated |
| `GET` | [`/api/v1/sentinel/metric-queries`](sentinel.md#get-apiv1sentinelmetric-queries) | Sentinel | Authenticated |
| `POST` | [`/api/v1/sentinel/metric-queries`](sentinel.md#post-apiv1sentinelmetric-queries) | Sentinel | Authenticated |
| `DELETE` | [`/api/v1/sentinel/metric-queries/{query_id}`](sentinel.md#delete-apiv1sentinelmetric-queriesquery_id) | Sentinel | Authenticated |
| `PUT` | [`/api/v1/sentinel/metric-queries/{query_id}`](sentinel.md#put-apiv1sentinelmetric-queriesquery_id) | Sentinel | Authenticated |
| `PUT` | [`/api/v1/sentinel/metrics-token`](sentinel.md#put-apiv1sentinelmetrics-token) | Sentinel | Authenticated |
| `GET` | [`/api/v1/sentinel/metrics/health`](sentinel.md#get-apiv1sentinelmetricshealth) | Sentinel | Authenticated |
| `POST` | [`/api/v1/sentinel/mode`](sentinel.md#post-apiv1sentinelmode) | Sentinel | Authenticated |
| `DELETE` | [`/api/v1/sentinel/peer`](sentinel.md#delete-apiv1sentinelpeer) | Sentinel | Authenticated |
| `GET` | [`/api/v1/sentinel/peer`](sentinel.md#get-apiv1sentinelpeer) | Sentinel | Authenticated |
| `PUT` | [`/api/v1/sentinel/peer`](sentinel.md#put-apiv1sentinelpeer) | Sentinel | Authenticated |
| `POST` | [`/api/v1/sentinel/peer/redelegate`](sentinel.md#post-apiv1sentinelpeerredelegate) | Sentinel | Authenticated |
| `POST` | [`/api/v1/sentinel/peer/revert`](sentinel.md#post-apiv1sentinelpeerrevert) | Sentinel | Authenticated |
| `POST` | [`/api/v1/sentinel/peer/sync`](sentinel.md#post-apiv1sentinelpeersync) | Sentinel | Authenticated |
| `PUT` | [`/api/v1/sentinel/policies/{action_type}`](sentinel.md#put-apiv1sentinelpoliciesaction_type) | Sentinel | Authenticated |
| `GET` | [`/api/v1/sentinel/settings`](sentinel.md#get-apiv1sentinelsettings) | Sentinel | Authenticated |
| `PUT` | [`/api/v1/sentinel/settings`](sentinel.md#put-apiv1sentinelsettings) | Sentinel | Authenticated |
| `GET` | [`/api/v1/sentinel/status`](sentinel.md#get-apiv1sentinelstatus) | Sentinel | Authenticated |
| `POST` | [`/api/v1/sentinel/sweep`](sentinel.md#post-apiv1sentinelsweep) | Sentinel | Authenticated |
| `GET` | [`/api/v1/soar/approvals`](security-orchestration.md#get-apiv1soarapprovals) | Security orchestration | Authenticated |
| `POST` | [`/api/v1/soar/approvals/{approval_id}/decide`](security-orchestration.md#post-apiv1soarapprovalsapproval_iddecide) | Security orchestration | Authenticated |
| `GET` | [`/api/v1/soar/catalogue`](security-orchestration.md#get-apiv1soarcatalogue) | Security orchestration | Authenticated |
| `POST` | [`/api/v1/soar/expression/test`](security-orchestration.md#post-apiv1soarexpressiontest) | Security orchestration | Authenticated |
| `POST` | [`/api/v1/soar/inbound/{organization_slug}/{webhook_slug}`](security-orchestration.md#post-apiv1soarinboundorganization_slugwebhook_slug) | Security orchestration | Signed webhook |
| `POST` | [`/api/v1/soar/kill-switch`](security-orchestration.md#post-apiv1soarkill-switch) | Security orchestration | Authenticated |
| `GET` | [`/api/v1/soar/playbooks`](security-orchestration.md#get-apiv1soarplaybooks) | Security orchestration | Authenticated |
| `POST` | [`/api/v1/soar/playbooks`](security-orchestration.md#post-apiv1soarplaybooks) | Security orchestration | Authenticated |
| `DELETE` | [`/api/v1/soar/playbooks/{playbook_id}`](security-orchestration.md#delete-apiv1soarplaybooksplaybook_id) | Security orchestration | Authenticated |
| `GET` | [`/api/v1/soar/playbooks/{playbook_id}`](security-orchestration.md#get-apiv1soarplaybooksplaybook_id) | Security orchestration | Authenticated |
| `PATCH` | [`/api/v1/soar/playbooks/{playbook_id}`](security-orchestration.md#patch-apiv1soarplaybooksplaybook_id) | Security orchestration | Authenticated |
| `GET` | [`/api/v1/soar/playbooks/{playbook_id}/diff`](security-orchestration.md#get-apiv1soarplaybooksplaybook_iddiff) | Security orchestration | Authenticated |
| `PUT` | [`/api/v1/soar/playbooks/{playbook_id}/draft`](security-orchestration.md#put-apiv1soarplaybooksplaybook_iddraft) | Security orchestration | Authenticated |
| `POST` | [`/api/v1/soar/playbooks/{playbook_id}/publish`](security-orchestration.md#post-apiv1soarplaybooksplaybook_idpublish) | Security orchestration | Authenticated |
| `POST` | [`/api/v1/soar/playbooks/{playbook_id}/revert`](security-orchestration.md#post-apiv1soarplaybooksplaybook_idrevert) | Security orchestration | Authenticated |
| `POST` | [`/api/v1/soar/playbooks/{playbook_id}/run`](security-orchestration.md#post-apiv1soarplaybooksplaybook_idrun) | Security orchestration | Authenticated |
| `POST` | [`/api/v1/soar/playbooks/{playbook_id}/validate`](security-orchestration.md#post-apiv1soarplaybooksplaybook_idvalidate) | Security orchestration | Authenticated |
| `GET` | [`/api/v1/soar/playbooks/{playbook_id}/versions`](security-orchestration.md#get-apiv1soarplaybooksplaybook_idversions) | Security orchestration | Authenticated |
| `GET` | [`/api/v1/soar/playbooks/{playbook_id}/versions/{number}`](security-orchestration.md#get-apiv1soarplaybooksplaybook_idversionsnumber) | Security orchestration | Authenticated |
| `GET` | [`/api/v1/soar/runs`](security-orchestration.md#get-apiv1soarruns) | Security orchestration | Authenticated |
| `GET` | [`/api/v1/soar/runs/{run_id}`](security-orchestration.md#get-apiv1soarrunsrun_id) | Security orchestration | Authenticated |
| `POST` | [`/api/v1/soar/runs/{run_id}/cancel`](security-orchestration.md#post-apiv1soarrunsrun_idcancel) | Security orchestration | Authenticated |
| `POST` | [`/api/v1/soar/runs/{run_id}/compensate`](security-orchestration.md#post-apiv1soarrunsrun_idcompensate) | Security orchestration | Authenticated |
| `GET` | [`/api/v1/soar/settings`](security-orchestration.md#get-apiv1soarsettings) | Security orchestration | Authenticated |
| `PUT` | [`/api/v1/soar/settings`](security-orchestration.md#put-apiv1soarsettings) | Security orchestration | Authenticated |
| `POST` | [`/api/v1/soar/starters`](security-orchestration.md#post-apiv1soarstarters) | Security orchestration | Authenticated |
| `GET` | [`/api/v1/soar/webhooks`](security-orchestration.md#get-apiv1soarwebhooks) | Security orchestration | Authenticated |
| `POST` | [`/api/v1/soar/webhooks`](security-orchestration.md#post-apiv1soarwebhooks) | Security orchestration | Authenticated |
| `DELETE` | [`/api/v1/soar/webhooks/{webhook_id}`](security-orchestration.md#delete-apiv1soarwebhookswebhook_id) | Security orchestration | Authenticated |
| `POST` | [`/api/v1/soar/webhooks/{webhook_id}/rotate`](security-orchestration.md#post-apiv1soarwebhookswebhook_idrotate) | Security orchestration | Authenticated |
| `GET` | [`/api/v1/system/diagnostics`](administration.md#get-apiv1systemdiagnostics) | administration | Platform admin |
| `DELETE` | [`/api/v1/system/diagnostics/nodes/{node_name}`](administration.md#delete-apiv1systemdiagnosticsnodesnode_name) | administration | Platform admin |
| `GET` | [`/api/v1/system/jobs`](administration.md#get-apiv1systemjobs) | administration | Platform admin |
| `GET` | [`/api/v1/system/modules`](administration.md#get-apiv1systemmodules) | administration | Authenticated |
| `GET` | [`/api/v1/system/schedule`](administration.md#get-apiv1systemschedule) | administration | Authenticated |
| `GET` | [`/api/v1/teams`](administration.md#get-apiv1teams) | administration | Authenticated |
| `POST` | [`/api/v1/teams`](administration.md#post-apiv1teams) | administration | Authenticated |
| `POST` | [`/api/v1/teams/import`](asset-sources.md#post-apiv1teamsimport) | asset sources | Authenticated |
| `POST` | [`/api/v1/teams/import/assign-assets`](asset-sources.md#post-apiv1teamsimportassign-assets) | asset sources | Authenticated |
| `POST` | [`/api/v1/teams/import/match-assets`](asset-sources.md#post-apiv1teamsimportmatch-assets) | asset sources | Authenticated |
| `POST` | [`/api/v1/teams/import/preview`](asset-sources.md#post-apiv1teamsimportpreview) | asset sources | Authenticated |
| `GET` | [`/api/v1/teams/import/providers`](asset-sources.md#get-apiv1teamsimportproviders) | asset sources | Authenticated |
| `PATCH` | [`/api/v1/teams/{team_id}`](administration.md#patch-apiv1teamsteam_id) | administration | Authenticated |
| `GET` | [`/api/v1/teams/{team_id}/members`](administration.md#get-apiv1teamsteam_idmembers) | administration | Authenticated |
| `DELETE` | [`/api/v1/teams/{team_id}/members/{user_id}`](administration.md#delete-apiv1teamsteam_idmembersuser_id) | administration | Authenticated |
| `PATCH` | [`/api/v1/teams/{team_id}/members/{user_id}`](administration.md#patch-apiv1teamsteam_idmembersuser_id) | administration | Authenticated |
| `POST` | [`/api/v1/teams/{team_id}/members/{user_id}`](administration.md#post-apiv1teamsteam_idmembersuser_id) | administration | Authenticated |
| `GET` | [`/api/v1/ticketing`](administration.md#get-apiv1ticketing) | administration | Authenticated |
| `PUT` | [`/api/v1/ticketing`](administration.md#put-apiv1ticketing) | administration | Authenticated |
| `GET` | [`/api/v1/tickets`](ticketing.md#get-apiv1tickets) | ticketing | Authenticated |
| `POST` | [`/api/v1/tickets`](ticketing.md#post-apiv1tickets) | ticketing | Authenticated |
| `GET` | [`/api/v1/tickets-metrics`](ticketing.md#get-apiv1tickets-metrics) | ticketing | Authenticated |
| `GET` | [`/api/v1/tickets/automation`](ticketing.md#get-apiv1ticketsautomation) | ticketing | Authenticated |
| `PUT` | [`/api/v1/tickets/automation`](ticketing.md#put-apiv1ticketsautomation) | ticketing | Authenticated |
| `POST` | [`/api/v1/tickets/automation/backfill`](ticketing.md#post-apiv1ticketsautomationbackfill) | ticketing | Authenticated |
| `POST` | [`/api/v1/tickets/automation/preview`](ticketing.md#post-apiv1ticketsautomationpreview) | ticketing | Authenticated |
| `GET` | [`/api/v1/tickets/comment-policy`](ticketing.md#get-apiv1ticketscomment-policy) | ticketing | Authenticated |
| `PUT` | [`/api/v1/tickets/comment-policy`](ticketing.md#put-apiv1ticketscomment-policy) | ticketing | Authenticated |
| `GET` | [`/api/v1/tickets/mentionable`](ticketing.md#get-apiv1ticketsmentionable) | ticketing | Authenticated |
| `GET` | [`/api/v1/tickets/{ticket_id}`](ticketing.md#get-apiv1ticketsticket_id) | ticketing | Authenticated |
| `POST` | [`/api/v1/tickets/{ticket_id}/comments`](ticketing.md#post-apiv1ticketsticket_idcomments) | ticketing | Authenticated |
| `DELETE` | [`/api/v1/tickets/{ticket_id}/comments/{comment_id}`](ticketing.md#delete-apiv1ticketsticket_idcommentscomment_id) | ticketing | Authenticated |
| `PATCH` | [`/api/v1/tickets/{ticket_id}/comments/{comment_id}`](ticketing.md#patch-apiv1ticketsticket_idcommentscomment_id) | ticketing | Authenticated |
| `POST` | [`/api/v1/tickets/{ticket_id}/transition`](ticketing.md#post-apiv1ticketsticket_idtransition) | ticketing | Authenticated |
| `POST` | [`/api/v1/tip/export/stix`](threat-intelligence-platform.md#post-apiv1tipexportstix) | Threat intelligence platform | Authenticated |
| `GET` | [`/api/v1/tip/feeds`](threat-intelligence-platform.md#get-apiv1tipfeeds) | Threat intelligence platform | Authenticated |
| `POST` | [`/api/v1/tip/feeds`](threat-intelligence-platform.md#post-apiv1tipfeeds) | Threat intelligence platform | Authenticated |
| `DELETE` | [`/api/v1/tip/feeds/{feed_id}`](threat-intelligence-platform.md#delete-apiv1tipfeedsfeed_id) | Threat intelligence platform | Authenticated |
| `PATCH` | [`/api/v1/tip/feeds/{feed_id}`](threat-intelligence-platform.md#patch-apiv1tipfeedsfeed_id) | Threat intelligence platform | Authenticated |
| `POST` | [`/api/v1/tip/feeds/{feed_id}/discover`](threat-intelligence-platform.md#post-apiv1tipfeedsfeed_iddiscover) | Threat intelligence platform | Authenticated |
| `GET` | [`/api/v1/tip/feeds/{feed_id}/runs`](threat-intelligence-platform.md#get-apiv1tipfeedsfeed_idruns) | Threat intelligence platform | Authenticated |
| `POST` | [`/api/v1/tip/feeds/{feed_id}/sync`](threat-intelligence-platform.md#post-apiv1tipfeedsfeed_idsync) | Threat intelligence platform | Authenticated |
| `GET` | [`/api/v1/tip/graph`](threat-intelligence-platform.md#get-apiv1tipgraph) | Threat intelligence platform | Authenticated |
| `POST` | [`/api/v1/tip/import/stix`](threat-intelligence-platform.md#post-apiv1tipimportstix) | Threat intelligence platform | Authenticated |
| `GET` | [`/api/v1/tip/indicators`](threat-intelligence-platform.md#get-apiv1tipindicators) | Threat intelligence platform | Authenticated |
| `POST` | [`/api/v1/tip/indicators`](threat-intelligence-platform.md#post-apiv1tipindicators) | Threat intelligence platform | Authenticated |
| `DELETE` | [`/api/v1/tip/indicators/{indicator_id}`](threat-intelligence-platform.md#delete-apiv1tipindicatorsindicator_id) | Threat intelligence platform | Authenticated |
| `GET` | [`/api/v1/tip/indicators/{indicator_id}`](threat-intelligence-platform.md#get-apiv1tipindicatorsindicator_id) | Threat intelligence platform | Authenticated |
| `PATCH` | [`/api/v1/tip/indicators/{indicator_id}`](threat-intelligence-platform.md#patch-apiv1tipindicatorsindicator_id) | Threat intelligence platform | Authenticated |
| `POST` | [`/api/v1/tip/indicators/{indicator_id}/revoke`](threat-intelligence-platform.md#post-apiv1tipindicatorsindicator_idrevoke) | Threat intelligence platform | Authenticated |
| `POST` | [`/api/v1/tip/lookup`](threat-intelligence-platform.md#post-apiv1tiplookup) | Threat intelligence platform | Authenticated |
| `GET` | [`/api/v1/tip/objects`](threat-intelligence-platform.md#get-apiv1tipobjects) | Threat intelligence platform | Authenticated |
| `POST` | [`/api/v1/tip/objects`](threat-intelligence-platform.md#post-apiv1tipobjects) | Threat intelligence platform | Authenticated |
| `DELETE` | [`/api/v1/tip/objects/{object_id}`](threat-intelligence-platform.md#delete-apiv1tipobjectsobject_id) | Threat intelligence platform | Authenticated |
| `GET` | [`/api/v1/tip/objects/{object_id}`](threat-intelligence-platform.md#get-apiv1tipobjectsobject_id) | Threat intelligence platform | Authenticated |
| `PATCH` | [`/api/v1/tip/objects/{object_id}`](threat-intelligence-platform.md#patch-apiv1tipobjectsobject_id) | Threat intelligence platform | Authenticated |
| `GET` | [`/api/v1/tip/relationships`](threat-intelligence-platform.md#get-apiv1tiprelationships) | Threat intelligence platform | Authenticated |
| `POST` | [`/api/v1/tip/relationships`](threat-intelligence-platform.md#post-apiv1tiprelationships) | Threat intelligence platform | Authenticated |
| `DELETE` | [`/api/v1/tip/relationships/{relationship_id}`](threat-intelligence-platform.md#delete-apiv1tiprelationshipsrelationship_id) | Threat intelligence platform | Authenticated |
| `GET` | [`/api/v1/tip/settings`](threat-intelligence-platform.md#get-apiv1tipsettings) | Threat intelligence platform | Authenticated |
| `PUT` | [`/api/v1/tip/settings`](threat-intelligence-platform.md#put-apiv1tipsettings) | Threat intelligence platform | Authenticated |
| `GET` | [`/api/v1/tip/sightings`](threat-intelligence-platform.md#get-apiv1tipsightings) | Threat intelligence platform | Authenticated |
| `POST` | [`/api/v1/tip/sightings`](threat-intelligence-platform.md#post-apiv1tipsightings) | Threat intelligence platform | Authenticated |
| `GET` | [`/api/v1/tip/stats`](threat-intelligence-platform.md#get-apiv1tipstats) | Threat intelligence platform | Authenticated |
| `GET` | [`/api/v1/ueba/anomalies`](ueba.md#get-apiv1uebaanomalies) | UEBA | Authenticated |
| `PATCH` | [`/api/v1/ueba/anomalies/{anomaly_id}`](ueba.md#patch-apiv1uebaanomaliesanomaly_id) | UEBA | Authenticated |
| `GET` | [`/api/v1/ueba/entities`](ueba.md#get-apiv1uebaentities) | UEBA | Authenticated |
| `GET` | [`/api/v1/ueba/entities/{entity_id}`](ueba.md#get-apiv1uebaentitiesentity_id) | UEBA | Authenticated |
| `PATCH` | [`/api/v1/ueba/entities/{entity_id}`](ueba.md#patch-apiv1uebaentitiesentity_id) | UEBA | Authenticated |
| `GET` | [`/api/v1/ueba/entities/{entity_id}/series`](ueba.md#get-apiv1uebaentitiesentity_idseries) | UEBA | Authenticated |
| `GET` | [`/api/v1/ueba/overview`](ueba.md#get-apiv1uebaoverview) | UEBA | Authenticated |
| `POST` | [`/api/v1/ueba/run`](ueba.md#post-apiv1uebarun) | UEBA | Authenticated |
| `GET` | [`/api/v1/ueba/settings`](ueba.md#get-apiv1uebasettings) | UEBA | Authenticated |
| `PUT` | [`/api/v1/ueba/settings`](ueba.md#put-apiv1uebasettings) | UEBA | Authenticated |
| `GET` | [`/api/v1/ueba/suppressions`](ueba.md#get-apiv1uebasuppressions) | UEBA | Authenticated |
| `POST` | [`/api/v1/ueba/suppressions`](ueba.md#post-apiv1uebasuppressions) | UEBA | Authenticated |
| `DELETE` | [`/api/v1/ueba/suppressions/{suppression_id}`](ueba.md#delete-apiv1uebasuppressionssuppression_id) | UEBA | Authenticated |
| `GET` | [`/api/v1/upgrade-path-rules`](policies.md#get-apiv1upgrade-path-rules) | policies | Authenticated |
| `POST` | [`/api/v1/upgrade-path-rules`](policies.md#post-apiv1upgrade-path-rules) | policies | Authenticated |
| `DELETE` | [`/api/v1/upgrade-path-rules/{rule_id}`](policies.md#delete-apiv1upgrade-path-rulesrule_id) | policies | Authenticated |
| `PATCH` | [`/api/v1/upgrade-path-rules/{rule_id}`](policies.md#patch-apiv1upgrade-path-rulesrule_id) | policies | Authenticated |
| `GET` | [`/api/v1/users`](administration.md#get-apiv1users) | administration | Authenticated |
| `POST` | [`/api/v1/users`](administration.md#post-apiv1users) | administration | Authenticated |
| `DELETE` | [`/api/v1/users/{user_id}`](administration.md#delete-apiv1usersuser_id) | administration | Authenticated |
| `GET` | [`/api/v1/users/{user_id}`](administration.md#get-apiv1usersuser_id) | administration | Authenticated |
| `PATCH` | [`/api/v1/users/{user_id}`](administration.md#patch-apiv1usersuser_id) | administration | Authenticated |
| `POST` | [`/api/v1/users/{user_id}/password`](administration.md#post-apiv1usersuser_idpassword) | administration | Authenticated |
| `POST` | [`/api/v1/users/{user_id}/require-password-change`](administration.md#post-apiv1usersuser_idrequire-password-change) | administration | Authenticated |
| `PUT` | [`/api/v1/users/{user_id}/scope`](administration.md#put-apiv1usersuser_idscope) | administration | Authenticated |
| `GET` | [`/api/v1/vulnerabilities`](vulnerability-management.md#get-apiv1vulnerabilities) | vulnerability management | Authenticated |
| `GET` | [`/api/v1/vulnerabilities/{vulnerability_id}`](vulnerability-management.md#get-apiv1vulnerabilitiesvulnerability_id) | vulnerability management | Authenticated |
| `POST` | [`/api/v1/vulnerabilities/{vulnerability_id}/accept-risk`](vulnerability-management.md#post-apiv1vulnerabilitiesvulnerability_idaccept-risk) | vulnerability management | Authenticated |
| `POST` | [`/api/v1/vulnerabilities/{vulnerability_id}/rescore`](vulnerability-management.md#post-apiv1vulnerabilitiesvulnerability_idrescore) | vulnerability management | Authenticated |
| `GET` | [`/api/v1/workflows`](ticketing.md#get-apiv1workflows) | ticketing | Authenticated |
| `POST` | [`/api/v1/workflows`](ticketing.md#post-apiv1workflows) | ticketing | Authenticated |
| `GET` | [`/api/v1/workflows/actions`](ticketing.md#get-apiv1workflowsactions) | ticketing | Authenticated |
| `GET` | [`/api/v1/workflows/runs`](ticketing.md#get-apiv1workflowsruns) | ticketing | Authenticated |
| `POST` | [`/api/v1/workflows/seed`](ticketing.md#post-apiv1workflowsseed) | ticketing | Authenticated |
| `PATCH` | [`/api/v1/workflows/{workflow_id}`](ticketing.md#patch-apiv1workflowsworkflow_id) | ticketing | Authenticated |
| `GET` | [`/api/v1/xdr/chains`](xdr.md#get-apiv1xdrchains) | XDR | Authenticated |
| `GET` | [`/api/v1/xdr/chains/{chain_id}`](xdr.md#get-apiv1xdrchainschain_id) | XDR | Authenticated |
| `POST` | [`/api/v1/xdr/chains/{chain_id}/status`](xdr.md#post-apiv1xdrchainschain_idstatus) | XDR | Authenticated |
| `GET` | [`/api/v1/xdr/connectors`](xdr.md#get-apiv1xdrconnectors) | XDR | Authenticated |
| `POST` | [`/api/v1/xdr/connectors`](xdr.md#post-apiv1xdrconnectors) | XDR | Authenticated |
| `DELETE` | [`/api/v1/xdr/connectors/{connector_id}`](xdr.md#delete-apiv1xdrconnectorsconnector_id) | XDR | Authenticated |
| `PATCH` | [`/api/v1/xdr/connectors/{connector_id}`](xdr.md#patch-apiv1xdrconnectorsconnector_id) | XDR | Authenticated |
| `POST` | [`/api/v1/xdr/connectors/{connector_id}/pull`](xdr.md#post-apiv1xdrconnectorsconnector_idpull) | XDR | Authenticated |
| `POST` | [`/api/v1/xdr/correlate`](xdr.md#post-apiv1xdrcorrelate) | XDR | Authenticated |
| `GET` | [`/api/v1/xdr/detections`](xdr.md#get-apiv1xdrdetections) | XDR | Authenticated |
| `GET` | [`/api/v1/xdr/detections/{detection_id}`](xdr.md#get-apiv1xdrdetectionsdetection_id) | XDR | Authenticated |
| `GET` | [`/api/v1/xdr/overview`](xdr.md#get-apiv1xdroverview) | XDR | Authenticated |
| `GET` | [`/api/v1/xdr/settings`](xdr.md#get-apiv1xdrsettings) | XDR | Authenticated |
| `PUT` | [`/api/v1/xdr/settings`](xdr.md#put-apiv1xdrsettings) | XDR | Authenticated |
| `GET` | [`/api/v1/xdr/signals`](xdr.md#get-apiv1xdrsignals) | XDR | Authenticated |
| `GET` | [`/api/v1/xdr/timeline/{entity_type}/{value}`](xdr.md#get-apiv1xdrtimelineentity_typevalue) | XDR | Authenticated |
| `GET` | [`/healthz`](operations.md#get-healthz) | operations | Public |
| `GET` | [`/readyz`](operations.md#get-readyz) | operations | Public |
