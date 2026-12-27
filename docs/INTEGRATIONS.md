---
title: Integrations
purpose: Entry point to everything VEYRS connects to; each integration has exactly one detailed document, listed here.
scope: Index only. The integration map, the status of each integration and the rules every integration shares are in integrations/README.md; each topic is documented once, in the page this index names.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/services/importers/, backend/veyrs/services/scanners.py, backend/veyrs/services/itsm.py, backend/veyrs/services/itsm_inbound.py, backend/veyrs/intel/feeds.py, backend/veyrs/services/agents.py, backend/veyrs/services/notifications.py, backend/veyrs/api/v1/notification_admin.py, backend/veyrs/services/ai/providers.py, backend/veyrs/services/outbound_proxy.py, integrations/]
related: [integrations/README.md, integrations/scanners.md, integrations/threat-intel.md, integrations/itsm-and-webhooks.md, integrations/agent.md, integrations/notifications.md, integrations/automation.md, integrations/extending.md, AI_SECURITY.md]
---

# Integrations

VEYRS receives (scanner exports, agent results, signed ITSM webhooks), pulls (threat feeds, scanner consoles, CMDB sources, ITSM status, module connectors) and pushes (tickets, Confluence pages, outbound webhooks, e-mail, prompts to AI models). Start with the [integration map](integrations/README.md): its diagram, the inventory with the implementation status of every integration, and the [rules every integration shares](integrations/README.md#rules-every-integration-shares) (credentials encrypted at rest, connectors created inert, absence is evidence not proof, no external system closes a finding, everything audited).

| Topic | The one document that covers it |
|---|---|
| Integration map, status table, shared rules | [integrations/README.md](integrations/README.md) |
| Scanner file import (the parser names, the review-before-import dry run, asset identity, reject reasons), deduplication, closure on reimport, scanner pull connectors, host inventory from a scan report | [integrations/scanners.md](integrations/scanners.md) |
| Functional rules of imports and connectors as a user sees them | [functional/integrations.md](functional/integrations.md) |
| NVD, EPSS, KEV and CWE feeds, the intelligence tick and the per-organization schedule, threat sources and articles | [integrations/threat-intel.md](integrations/threat-intel.md) |
| Pulled intelligence sources of the optional modules: `intel_plus` (default on) and `tip` | [Intelligence+](functional/intel-plus.md), [TIP](functional/threat-intelligence-platform.md) |
| ITSM connectors (ServiceNow, Jira, generic webhook), status pull, the signed inbound webhook, external ticketing mode, Confluence, CMDB sources, team import | [integrations/itsm-and-webhooks.md](integrations/itsm-and-webhooks.md) |
| Execution agents and the reference runner (`integrations/veyrs-agent/`), the SATOM inventory connection | [integrations/agent.md](integrations/agent.md) |
| Notification transports (in-app, e-mail, webhook), locales, the digest timer, Telegram sign-in codes, AI provider kinds | [integrations/notifications.md](integrations/notifications.md) |
| Outbound webhooks (management, payload, signature, retries) and notification template overrides (0.93.0) | [Notifications and digest](functional/notifications-digest.md#outbound-webhooks) |
| AI gateway, policy and providers; AI threat model | [AI gateway](functional/ai.md), [AI security](AI_SECURITY.md) |
| Timers, the `veyrs` CLI, SLA and escalation, auto-ticketing, workflows | [integrations/automation.md](integrations/automation.md) |
| Connectors of the optional modules: XDR (Microsoft Defender XDR, CrowdStrike Falcon, Wazuh indexer), identity collectors, cloud collectors, Sentinel's FortiGate/FortiWeb integration | [XDR](functional/xdr.md), [Identity exposure](functional/identity-exposure.md), [Cloud security](functional/cloud-security.md), [Sentinel](functional/sentinel.md) |
| Outbound proxy and TLS trust store used by every outbound HTTP client | [Outbound proxy](functional/outbound-proxy.md), [TLS trust store](functional/trust-store.md) |
| How to add a parser, connector, feed or agent tool | [integrations/extending.md](integrations/extending.md) |
| Endpoint-level request and response schemas | [API reference](api/reference/README.md) |
