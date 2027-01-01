---
title: VEYRS documentation overview
purpose: Introduce VEYRS and point to the documentation set.
scope: Product summary, status of the delivered phases, the six design commitments, quick start and the index of documents at 0.93.0.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/main.py, backend/veyrs/engines/risk.py, backend/veyrs/engines/cvss/common.py, backend/veyrs/services/engagements.py, backend/veyrs/services/ai/gateway.py, backend/veyrs/services/compliance.py, backend/veyrs/api/v1/schemas.py, install.sh, site/build.py]
related: [executive/overview.md, ARCHITECTURE.md, reference/glossary.md]
---

# VEYRS

**Unified Cybersecurity Risk Management**

VEYRS is not a vulnerability scanner or a vulnerability dashboard. It is the
spine that connects the things a security programme already has but cannot join:

```
CVE -> Product -> Version -> Asset -> Criticality -> Exposure -> EPSS ->
CVSS v4 -> KEV -> Threat Intelligence -> VEYRS Risk -> Responsible Team ->
Ticket -> SLA -> Escalation -> Change -> Remediation -> Verification ->
Compliance Evidence -> Audit
```

That chain is the product. Everything below exists to make it traversable in
both directions, in one query, per tenant.

## Status: 0.93.0

The ten original development phases are implemented, and later phases (up to
phase 59) extend them. What each capability does today, with its verification
status and limits, is in the [executive overview](executive/overview.md#capabilities);
what each release delivered is in the implementation plan (`IMPLEMENTATION_PLAN.md`, internal)
and the [Changelog](CHANGELOG.md). Since 0.47.0 VEYRS is a platform of switchable modules
(security events, detection, cases, SOAR, GRC, XDR, posture dashboards and
others; see [Modules](functional/modules.md)), and the console, NetBox
integration, ticketing and reporting grew release by release (see the
[Changelog](CHANGELOG.md)). The table below is the original phase plan. The test suite includes the complete official CVSS vector corpus; see
[Testing Guide](TESTING_GUIDE.md).

| Phase | State |
|---|---|
| 1-2 Core platform, CVSS engines, multi-tenancy, RBAC, audit | Complete |
| 3 Intelligence, assets, findings, risk engine | Complete |
| 4 Ticketing, ITIL, SLA, escalation, workflow, notifications | Complete |
| 5 Threat intel, document intelligence, knowledge, search | Complete |
| 6 AI gateway, guardrails, natural-language search | Complete |
| 7 Compliance (ISO 27001/27002, NIST CSF, CIS, custom) | Complete |
| 8 Importers (Nessus/Qualys/Greenbone/CSV/JSON), ITSM connectors | Complete |
| 9 Analytics, dashboards, reporting (JSON/CSV/XLSX/PDF; Word since 0.86.0) | Complete |
| 10 Hardening, rate limiting, backup/DR, production deployment | Complete |
| Operator console (plain JavaScript, `frontend/console/`) | Shipped. The API and its OpenAPI schema remain the integration interface |

## What makes it different

**1. Risk, not severity.** CVSS is an input, not the answer. The engine combines
CVSS v2/v3/v4, EPSS, CISA KEV, asset criticality, internet exposure, data
classification, business service and vulnerability age into four sub-scores and
one defensible number - with a stored explanation of every factor that moved it.

**2. A CVSS engine that is actually correct.** v2, v3.0, v3.1 and v4.0 are
implemented from the published algorithms, not approximated. Validated against
**4,379 official vectors** from FIRST's reference implementation. v4 uses
half-up rounding, because Python's default banker's rounding moved 43 of them.

**3. AI that cannot exceed the user.** Every capability maps to a permission the
caller must already hold. Confidential data cannot reach an external provider
under default policy. Secrets and PII are stripped before any model sees a
prompt. The model proposes structured output; VEYRS validates it against a
closed grammar and compiles the query itself.

**4. Honest compliance.** Catalogues ship as identifiers and titles only, with
the copyright position stated, and every coverage report carries a disclaimer
that cannot be turned off. Since 0.90.0 an automated signal only records
evidence and never changes a control's status: every status is a human claim.

**5. Imports that refuse to guess.** A scanner record whose asset cannot be
identified is rejected with a reason - never attached to a plausible neighbour.
A finding absent from an export is a stale candidate; it is moved to
`remediated` (as evidence of absence, not as a verified fix) only within the
scan test that ran, after the engagement type's number of consecutive absences
(1 for CI/CD, 2 for scheduled, never for interactive tests).

**6. Numbers that show their working.** Every ratio ships with its denominator;
every average with its sample size and a reliability flag.

## Quick start

```bash
curl -X POST https://veyrs.example.com/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"identifier":"you@example.com","password":"...","organization":"acme"}'

curl https://veyrs.example.com/api/v1/dashboard/executive \
  -H "Authorization: Bearer $TOKEN"
```

## Documentation

**Start here** - [User manual](manual/README.md) (every screen, step by step, with pictures) ·
[Operator Reference](USER_MANUAL.md) · [Daily tasks and their API calls](USER_GUIDE.md) ·
[Admin Guide](ADMIN_GUIDE.md) · [System Manual](SYSTEM_MANUAL.md)

**Architecture** - [Executive overview](executive/overview.md) ·
[Architecture](ARCHITECTURE.md) · [Architecture set](architecture/overview.md)
(layers, [C4](architecture/c4.md), [dependencies](architecture/dependencies.md),
[data flows](architecture/data-flows.md), [sequences](architecture/sequences.md),
[deployment](architecture/deployment.md)) · [Glossary](reference/glossary.md) ·
[Database](DATABASE.md) ·
[Schema reference](DATABASE_SCHEMA.md) · [API](API.md) ·
[Deployment](DEPLOYMENT.md) · [Development](DEVELOPMENT.md)

**Security** - [Security](SECURITY.md) · [Threat Model](THREAT_MODEL.md) ·
[AI Security](AI_SECURITY.md)

**Operations** - [Integrations](INTEGRATIONS.md) ·
[Disaster Recovery](DISASTER_RECOVERY.md) · [Changelog](CHANGELOG.md) ·
[Contributing](CONTRIBUTING.md)

## Stack

FastAPI · SQLAlchemy 2 · PostgreSQL 15+ (Row Level Security) · Redis ·
Argon2id · Fernet · reportlab · openpyxl · python-docx. Optional: Ollama or another model
provider for the AI features (no vector database ships).

Deployed either by `install.sh` (one script, Debian/Ubuntu · openSUSE/SLES ·
RHEL/Rocky/Alma) or by the container stack in `docker/` — see
[Architecture §14](ARCHITECTURE.md#14-deployment-architecture) and
[deployment architecture](architecture/deployment.md).

The documentation site you are reading, the Docs Center, is the one documentation
site of VEYRS: it is generated from `docs/` by a standard-library script
(`site/build.py`, about 1,150 lines) with **zero third-party dependencies** - a security product's
public host should not drag in a dependency tree that then needs auditing - and is
served under `/docs-center/` of the console host ([sites](frontend/sites.md)).
