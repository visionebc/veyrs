---
title: Dependencies
purpose: Show how the VEYRS backend modules depend on each other (derived from real imports) and which external libraries and system components VEYRS uses and where.
scope: Python imports under backend/veyrs, pinned Python packages, and runtime system components; it does not audit libraries for vulnerabilities.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs, site/devref/analyze.py, pyproject.toml, requirements.txt, requirements-dev.txt, docker/Dockerfile, docker/compose.yaml, install.sh]
related: [architecture/overview.md, architecture/c4.md, architecture/deployment.md]
---

# Dependencies

## 1. Internal module dependencies

### 1.1 Method

The graph is derived, not drawn from memory. Measured at 0.91.0: `backend/veyrs` holds 447 `.py` files, 248 of them in the optional-module packages under `features/`. The Docs Center analyzer (`site/devref/analyze.py`) parses every file with Python's `ast` module and records, per file, the `veyrs` modules it imports (`import_targets`; relative imports and imports inside functions included) and the reverse list (`imported_by`). The layer counts below are the number of (importing file, imported module) pairs between two directories, the same figures as the generated module dependency diagram; the circular-import groups are listed under Findings, circular imports. Reproduce the counts from the repository root (reads files only, about 20 s):

```bash
python3 - <<'PY'
import collections, pathlib, sys
sys.path.insert(0, "site/devref")
import analyze

a = analyze.Analyzer(pathlib.Path(".")).run()

def layer(mod):
    parts = mod.split(".")
    if len(parts) > 1 and a.mods.get("veyrs." + parts[1], "").endswith("__init__.py"):
        return parts[1]                                  # api, services, features, ...
    name = parts[1] if len(parts) > 1 else "pkg"
    return {"main": "main", "cli": "cli", "__main__": "cli"}.get(name, "core")

edges = collections.Counter()
for path, f in a.files.items():
    if path.startswith("backend/veyrs/") and path.endswith(".py"):
        for target in f["import_targets"]:
            if target.startswith("veyrs") and layer(f["module"]) != layer(target):
                edges[(layer(f["module"]), layer(target))] += 1
for (src, dst), n in sorted(edges.items()):
    print(f"{src} -> {dst}: {n}")
PY
```

`import_targets` does not say whether an import sits at module level or inside a function; the "m"/"l" labels in section 1.3 come from walking each file's `ast` and marking an import inside a `def` as "l". A regex such as `grep -rEn "^\s*(from|import) veyrs" backend/veyrs` is not a substitute: the codebase uses relative imports, and the only absolute `veyrs` import in code is `cli.py:368` (the other hits are docstrings).

### 1.2 Layer graph

```mermaid
flowchart TB
  main["main.py"]
  cli["cli.py"]
  api["api/v1"]
  feat["features (optional modules)"]
  sec["security"]
  svc["services"]
  eng["engines"]
  intel["intel"]
  data["data"]
  models["models"]
  core["core: config, db, modules, i18n, observability"]
  main --> api
  main -->|3| sec
  main --> core
  cli -->|22| svc
  cli -->|6| feat
  cli -->|3| sec
  cli --> intel
  cli --> eng
  cli --> models
  api -->|130| svc
  api -->|59| sec
  api -->|33| models
  api -->|2| eng
  feat -->|137| svc
  feat -->|103| models
  feat -->|39| sec
  feat -.->|4| api
  svc -->|131| models
  svc -->|32| sec
  svc -->|3| eng
  svc -->|1| data
  svc -.->|9 lazy| feat
  sec -->|8| models
  sec -.->|6 back edge| svc
  eng -->|2| models
  eng -.->|1 lazy, CLI wrapper| svc
  intel -->|6| svc
  svc -->|46| core
  sec -->|12| core
  api -->|15| core
  feat -->|148| core
  core -.->|12 lazy| feat
  models -.->|1| core
```

**Legend.** Boxes are directories (or `main.py`, `cli.py`); `core` is the top-level modules `config`, `db`, `modules`, `i18n`, `i18n_catalogs` and `observability`. Solid arrows are imports; the number is the count of (importing file, imported module) pairs. Dotted arrows are where the layering is not strictly downward:

- `security` imports `services`: `services.teams` (`security/scope.py:44`) and `services.agents` (`security/agent_auth.py:28`) at module level, and `services.trust_store` / `services.outbound_proxy` inside functions (`security/mfa_delivery.py:206-225`, `security/secret_vault.py:186,199`). `security/tenant_guard.py:53` also imports `cli` inside `strict_tables()`.
- `engines/risk.py` imports `services.risk` inside `run_cli()` (`engines/risk.py:806-808`).
- `services` imports feature models only inside functions: `services/network_requirements.py:583-633` (eight feature modules) and `services/notifications.py:384` (`features.dashboards.models`).
- `features` imports `api.v1`: `api.v1.uploads` from the `cloud`, `sbom` and `secrets_exposure` APIs, and `api.v1.updates.platform_admin` from `features/grc/api.py:23`.
- `core` imports `features` lazily (`modules.py:155`, `i18n_catalogs.py:52-58`); `db.py:120` imports `services.correlation` inside a commit hook; `models/__init__.py:151` imports `modules` at module level to load the feature models.

Apart from `main.py` and those four feature APIs, nothing imports `api`. `data` has no outgoing `veyrs` import; `models` has only the one to `modules`.

### 1.3 Service cluster

Most services are leaves: 28 of the 78 service modules (`services/ai` and `services/importers` counted as one each) import no other service, among them `audit`, `versions`, `dedupe`, `teams` and `trust_store`. One cluster is mutually dependent: the finding lifecycle. Edges below are import relations among services, each labelled "m" for module-level or "l" for function-local.

```mermaid
flowchart LR
  correlation["correlation"]
  workflow["workflow"]
  sla["sla"]
  ticketing["ticketing"]
  autoticket["autoticket"]
  remediation["remediation"]
  itsm["itsm"]
  risk["risk"]
  dedupe["dedupe"]
  importers["importers"]
  engagements["engagements"]
  agents["agents"]
  scanning["scanning"]
  pipeline["intel_pipeline"]
  correlation -->|l| workflow
  correlation -->|l| autoticket
  correlation -->|l| ticketing
  correlation -->|m| risk
  correlation -->|m| sla
  correlation -->|m| dedupe
  workflow -->|m| correlation
  workflow -->|m| sla
  workflow -->|m| ticketing
  workflow -->|l| remediation
  sla -->|l| workflow
  sla -->|l| ticketing
  risk -->|l| workflow
  ticketing -->|m| correlation
  autoticket -->|m| ticketing
  autoticket -->|m| remediation
  remediation -->|l| correlation
  remediation -->|m| ticketing
  remediation -->|l| itsm
  itsm -->|l| ticketing
  importers -->|m| correlation
  importers -->|l| engagements
  importers -->|l| dedupe
  engagements -->|l| correlation
  engagements -->|l| sla
  agents -->|l| importers
  agents -->|l| correlation
  agents -->|l| engagements
  agents -->|m| scanning
  scanning -->|l| agents
  pipeline -->|m| correlation
  pipeline -->|m| risk
```

**Legend.** Arrow `A -->|m| B` means module A imports B at module level; `|l|` means inside a function. Not every service edge is drawn (for example `correlation` also imports `appsec`, `intelligence` and `versions`). Services import each other by module, so correlation, workflow, ticketing, autoticket, remediation, sla, itsm and risk form a strongly connected component of eight modules. It loads only because the edges closing each cycle are function-local: `correlation` to `workflow`, `autoticket` and `ticketing` (`services/correlation.py:319,414,521,790,796`), `sla` to `workflow` and `ticketing` (`services/sla.py:619,875`), `risk` to `workflow` (`services/risk.py:186`, inside `score_finding`), `workflow` to `remediation` (`services/workflow.py:134`), `remediation` to `correlation` and `itsm` (`services/remediation.py:160,184`) and `itsm` to `ticketing` (`services/itsm.py:595`). The other service-level cycles are `agents` with `scanning` (`services/agents.py:50` module-level, `services/scanning.py:135` local)
and the five asset-source modules `cmdb`, `netbox_reader`, `netbox_template`, `synced_fields` and `team_import`. Edge kinds were derived with `ast` at 0.91.0.

At module granularity over the whole package (core, `security`, `db`, `models` and `modules` included) the generated circular-imports list reports nine groups: the lifecycle cluster above widens to 22 modules because `db`, `models`, `modules`, `security.scope`, `security.secrets` and `security.secret_vault` close loops through it, and a 30-module group joins `cli`, `security.deps`, `security.tenant_guard`, `services.digest` and the event, detection, SOAR, sentinel and TIP feature modules.

Fan-in (distinct importing service modules): `correlation` 12, `versions` 10, `audit` 9, `trust_store` 9, `ticketing` 7. Highest fan-out: `importers` 12, `cmdb` 12, `correlation` 9, `agents` 6, `workflow` 5. `audit` imports no other service; `risk` imports `priority_factors` and, inside `score_finding`, `workflow`; `notifications` imports `trust_store` inside a function.

### 1.4 Findings from the graph

| Finding | Evidence | Consequence |
|---|---|---|
| The lifecycle services form a cycle held together by late imports | `services/correlation.py:319,414,521,790,796`, `services/sla.py:619`, `services/risk.py:186`, `services/remediation.py:160,184`, `services/engagements.py:270,601` | A new module-level import among these eight can raise `ImportError` at startup. Add function-local imports, as the existing code does. |
| `agents` and `scanning` import each other; so do the five asset-source modules | strongly connected components of the parsed graph | Same caution. |
| `security` depends on `services` (and, lazily, on `cli`) | `security/scope.py:44`, `security/agent_auth.py:28`, `security/tenant_guard.py:53` | Security is not a leaf layer; do not import `security.scope` from `services.teams`. |
| Core services reach into optional modules | `services/network_requirements.py:583-633`, `services/notifications.py:384`, all function-local | The imports run whether or not the module is switched on; the feature models are always loaded (`models/__init__.py:151`). |
| `engines/risk.py` is not import-pure | `engines/risk.py:36` (module-level model import), `:806-808` (late database and service imports) | `evaluate()` is database-free; the file is not. |

## 2. External Python dependencies

Direct dependencies are declared with exact pins in `pyproject.toml`, including every third-party package VEYRS code imports (`certifi` and `starlette` too; `tests/test_phase24_dependencies.py` checks the imports); `requirements.txt` is the full resolved production lock (Python 3.11.2) so every node installs byte-identical software. The test tooling (`pytest` and what only it needs) is locked separately in `requirements-dev.txt`, which includes `requirements.txt`; a node that runs the suite installs it with `--require-hashes`. Update the files together (`scripts/freeze-deps.sh` writes both locks). Python 3.11 or newer is required (`requires-python`).

| Package | Pin | What VEYRS uses it for | Where |
|---|---|---|---|
| fastapi | 0.134.0 | HTTP framework, dependency injection, OpenAPI generation | `main.py`, `api/v1/*` (36 files), 64 files in all with the feature APIs |
| starlette | 1.3.1 (direct pin since 0.93.0) | Middleware base classes, `run_in_threadpool`, route matching | `observability.py`, `security/ratelimit.py`, `services/background_jobs.py` |
| uvicorn[standard] | 0.34.0 | ASGI server; `standard` brings `uvloop`, `httptools`, `websockets`, `watchfiles` | `infrastructure/systemd/veyrs-api.service`, `docker/entrypoint.sh` |
| python-multipart | 0.0.31 | Form and file upload parsing. Never imported by VEYRS; without it every upload endpoint fails at request time | scanner imports, document upload |
| pydantic | 2.10.4 | Request and response schemas | `api/v1/*` (28 files), 51 files in all |
| pydantic-settings | 2.7.0 | `Settings` from `VEYRS_*` environment and `.env` | `config.py` |
| SQLAlchemy | 2.0.36 | ORM and Core | 260 files (132 outside `features/`) |
| psycopg[binary] | 3.2.3 | PostgreSQL driver; selected by the `postgresql+psycopg://` URL, not imported directly | `config.py` default URL, `docker/init.sh` |
| redis | 5.2.1 | Rate-limit windows, short-lived MFA and inventory state, readiness ping | `security/ratelimit.py`, `security/mfa_delivery.py`, `services/software_inventory.py`, `services/diagnostics.py`, `main.py`, `cli.py` |
| argon2-cffi | 23.1.0 | Argon2id hashes for passwords, API keys, agent tokens | `security/auth.py` |
| cryptography | 50.0.0 | Fernet envelope for secrets at rest; X.509 parsing and chain checks for the trust store and the web certificate; HKDF for secret masking | `security/secrets.py`, `services/trust_store.py`, `services/web_tls.py`, `services/secret_mask.py` |
| PyJWT[crypto] | 2.15.1 | JWT encode and decode (HS256 access tokens), OIDC ID-token verification (RS/PS/ES against the provider JWKS; `at_hash` checked in `services/oidc_auth.py`). Replaced python-jose in 0.41.0 | `security/auth.py`, `services/oidc_auth.py` |
| email-validator | 2.3.0 | E-mail field validation | `api/v1/schemas.py` |
| ldap3 | 2.9.1 | LDAP and Active Directory authentication; imported lazily so a missing package degrades one page, not the API | `services/ldap_auth.py`, `features/identity/` (directory collector) |
| certifi | 2026.10.18 (direct pin since 0.93.0) | The public CA bundle the trust store starts from | `services/trust_store.py`, `services/web_tls.py`, `features/cloud/collector.py` |
| httpx | 0.28.1 | All outbound HTTP: feeds, ITSM, scanners, AI providers, vault, Telegram, CMDB, NetBox, OIDC, update checks | `intel/feeds.py`, `services/itsm.py`, `scanners.py`, `cmdb.py`, `team_import.py`, `netbox_template.py`, `outbound_proxy.py`, `oidc_auth.py`, `updates.py`, `ai/providers.py`, `ai/token_auth.py`, `security/secret_vault.py`, `mfa_delivery.py` (13 files outside `features/`, 26 in all) |
| reportlab | 5.0.0 | PDF report rendering | `services/reporting.py` |
| openpyxl | 3.1.5 | XLSX export and CMDB file import | `services/reporting.py`, `services/cmdb.py` |
| python-docx | 1.2.0 | DOCX text extraction for document intelligence; DOCX report export | `services/documents.py`, `services/reporting.py` |
| pypdf | 6.21.4 | PDF text extraction | `services/documents.py` |
| segno | 1.6.6 | Server-side SVG QR code for TOTP enrolment (no third-party script in the console) | `security/mfa.py` |
| pytest | 9.0.3 | Test runner (optional `dev` extra; locked in `requirements-dev.txt`, not in the production lock since 0.93.0) | `tests/` |

Notes:

- TOTP, RADIUS and the NVD, EPSS, KEV and CWE parsers are written on the standard library. `pyotp` was removed from the dependency set rather than adopted (`pyproject.toml` comment).
- `lxml` and `pillow` appear in `requirements.txt` as requirements of `python-docx` and `reportlab`; VEYRS code does not import them. `pillow` is also pinned directly in `pyproject.toml` so the lock cannot drift below the release that fixes its advisories (R-01).
- Since 0.41.0 `requirements.txt` carries sha256 hashes for every file of every pin and installs run with `--require-hashes` (R-21). `scripts/osv-check.py` queries OSV for every pin; `scripts/sbom.sh` writes a CycloneDX SBOM from the lock.
- XML from scanners and feeds is parsed through `services/xmlsafe.py`, which refuses entity declarations.
- Qdrant is not a dependency. `services/search.py` defines a `VectorBackend` interface with a `NullVectorBackend` default; no shipped code implements a vector client or calls `set_vector_backend` (only a test does), and `DocumentChunk.embedded` is never set, so `GET /api/v1/search/semantic` always answers with `mode: lexical` (`services/search.py:283-302`; see [overview](overview.md#4-patterns)).

## 3. System and service dependencies

| Component | Version | Required | Used for | Evidence |
|---|---|---|---|---|
| Python | 3.11 or newer | Yes | Runtime; the container image uses 3.11 | `pyproject.toml`, `docker/Dockerfile` |
| PostgreSQL | 15 or newer, UTF8 encoding | Yes | All state; RLS | `INSTALL.md`, `docker/compose.yaml` (`postgres:15-bookworm`) |
| Redis | 7 in the container stack | Yes (rate limiting degrades without it; `/readyz` fails) | Rate-limit windows, short-lived state | `main.py:readyz`, `security/ratelimit.py` |
| nginx | system package or 1.28 in the console image | Yes for the console | Static files and `/api/` proxy | `infrastructure/nginx-veyrs-console.conf`, `docker/Dockerfile` |
| systemd | host installs | Yes for native | Service, timers, updater path unit | `infrastructure/systemd/`, `integrations/systemd/` |
| Docker with the compose plugin | any current | Docker shape only | Container stack | `docker/veyrs-docker.sh` |
| nuclei | 3.11.1, SHA-256 pinned | Optional (agent image) | Reference scanner for the agent | `docker/Dockerfile` (`agent` stage) |
| Outbound HTTPS to NVD, FIRST, CISA, MITRE | n/a | For fresh intelligence | Feeds | `config.py` URL settings |
| SMTP | n/a | Optional | E-mail notifications and digests (the only transport besides in-app), e-mailed MFA codes | `services/notifications.py:486-489`, `security/mfa_delivery.py` |
| Telegram Bot API | n/a | Optional | MFA codes only | `security/mfa_delivery.py` |
| Vault or OpenBao (KV v2) | n/a | Optional | External secret store | `security/secret_vault.py` |
| AI providers, Ollama | n/a | Optional | AI capabilities | `services/ai/providers.py` |

The destinations VEYRS needs are enumerated by the product itself in **Administration, Network access** (`services/network_requirements.py`).

## 4. Frontend dependencies

None. The console is plain JavaScript with no package manager and no bundler; fonts (Inter, JetBrains Mono) are self-hosted under `frontend/console/fonts` so the CSP can stay `font-src 'self'` (`frontend/README.md`, `infrastructure/nginx-veyrs-console.conf`). The two static-site builders use only the Python standard library.

## Sources

- `pyproject.toml`, `requirements.txt`, `docker/Dockerfile`
- AST scan of `backend/veyrs/**/*.py` through `site/devref/analyze.py` (script above), at 0.91.0
