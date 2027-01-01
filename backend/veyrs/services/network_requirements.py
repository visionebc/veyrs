"""Every network destination VEYRS needs -- Administration > Network access.

A firewall team asks one question before an installation goes live: "which
addresses must this host reach, on which port, and what breaks if we say no?"
This module is the single answer, in three parts:

* ``REGISTRY`` -- the fixed destinations the product itself contacts, grouped
  by WHEN they are contacted (at run time, by the updater, by the installer,
  by the scan agent). Each row says what uses it, whether it is required, the
  setting that moves or disables it, and what to do on a host that cannot
  reach it. The run-time rows are resolved against the live settings, so a
  feed pointed at an internal mirror shows the mirror, not the default.
* ``platform_endpoints()`` -- the destinations THIS installation's settings
  add: database, Redis, mail relay, secret vault, local AI endpoint.
* ``configured_endpoints()`` -- what the operator configured inside the
  organization: ticketing, scanner and asset-source connectors, AI providers
  and the directory. Only enabled ones: a disabled connector contacts nothing.

`tests/test_phase53_system_inventory.py` scans the source for URL literals and
fails if a host appears in the code that is neither in ``REGISTRY`` nor in
``DOCUMENTATION_ONLY``: a new outbound call cannot ship without a row here.

The console loads nothing from the internet (no CDN, no web fonts, no
analytics); a test holds that too, so a browser needs to reach the VEYRS
host name and nothing else.
"""
from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import urlsplit

from ..config import settings
from ..i18n import N_

GROUPS: tuple[tuple[str, str], ...] = (
    ("intelligence", "Threat intelligence feeds (run time)"),
    ("updates", "Software updates (run time)"),
    ("ai", "External AI providers (run time, off by default)"),
    ("mfa", "Two-factor delivery (run time, only if configured)"),
    ("install", "Installation and upgrade (install time only)"),
    ("agent", "Scan agent (only on a node that runs veyrs-agent)"),
    ("modules", "Optional modules (run time, only while the module is on)"),
)


@dataclass(frozen=True)
class Destination:
    key: str
    group: str
    hosts: tuple[str, ...]
    purpose: str
    used_by: str
    need: str                       # required | recommended | optional
    offline: str                    # what to do on a host that cannot reach it
    port: int = 443
    protocol: str = "HTTPS"
    setting: str | None = None      # VEYRS_* variable that moves or disables it
    default_url: str | None = None  # the URL in the code, for the record
    note: str | None = None
    #: ``settings`` attribute holding the URL actually used, when there is one.
    attr: str | None = field(default=None, compare=False)
    #: Optional module (veyrs.modules key) that makes this call. The row is
    #: listed only while that module is on: a module that is off contacts nothing.
    module: str | None = None


REGISTRY: tuple[Destination, ...] = (
    # ---------------------------------------------------- intelligence ---
    Destination(
        "nvd", "intelligence", ("services.nvd.nist.gov",),
        "CVE records, CVSS vectors and CPE applicability (NVD API 2.0)",
        "veyrs-intel-sync.timer -> veyrs sync-nvd (hourly tick; runs when the feed is due)",
        "recommended",
        "Download the NVD 2.0 JSON elsewhere and POST it to /api/v1/intel/feeds/nvd. "
        "Without it, findings are matched against the CVEs already in the database only.",
        setting="VEYRS_NVD_API_URL", attr="nvd_api_url",
        default_url="https://services.nvd.nist.gov/rest/json/cves/2.0",
        note="Without an NVD API key (Threat intel > Schedule, or VEYRS_NVD_API_KEY) the NVD rate limit is 5 requests per 30 s; the sync is slower, not broken.",
    ),
    Destination(
        "epss", "intelligence", ("epss.empiricalsecurity.com",),
        "Daily EPSS exploitation-probability scores (the URL redirects to a dated file on the same host)",
        "veyrs-intel-sync.timer -> veyrs sync-epss",
        "recommended",
        "Download the CSV elsewhere and POST it to /api/v1/intel/feeds/epss. "
        "Without it, risk scores keep their last EPSS value.",
        setting="VEYRS_EPSS_CSV_URL", attr="epss_csv_url",
        default_url="https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
    ),
    Destination(
        "kev", "intelligence", ("www.cisa.gov",),
        "CISA Known Exploited Vulnerabilities catalog",
        "veyrs-intel-sync.timer -> veyrs sync-kev",
        "recommended",
        "Download the JSON elsewhere and POST it to /api/v1/intel/feeds/kev. "
        "Without it, no finding is flagged as known-exploited and KEV due dates are not applied.",
        setting="VEYRS_KEV_JSON_URL", attr="kev_json_url",
        default_url="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    ),
    Destination(
        "cwe", "intelligence", ("cwe.mitre.org",),
        "MITRE CWE catalog (weakness names and descriptions)",
        "veyrs-intel-sync.timer -> veyrs sync-cwe (rarely: the catalog changes a few times a year)",
        "optional",
        "Point VEYRS_CWE_CATALOG_URL at an internal copy of cwec_latest.xml.zip. "
        "Without it, CWE ids are shown without their names.",
        setting="VEYRS_CWE_CATALOG_URL", attr="cwe_catalog_url",
        default_url="https://cwe.mitre.org/data/xml/cwec_latest.xml.zip",
    ),
    # --------------------------------------------------------- updates ---
    Destination(
        "update-check", "updates", ("api.github.com",),
        "\"Is there a newer release?\" -- the Software update tab asks once an hour at most",
        "API (Administration > Software update)",
        "optional",
        "Set VEYRS_UPDATE_URL= (empty) to switch the check off; nothing else depends on it.",
        setting="VEYRS_UPDATE_URL", attr="update_url",
        default_url="https://api.github.com/repos/visionebc/veyrs/releases/latest",
    ),
    Destination(
        "update-download", "updates", ("github.com", "release-assets.githubusercontent.com"),
        "Release assets (SHA256SUMS, its signature, veyrs-setup.sh, the source tarball). "
        "github.com answers with a redirect to release-assets.githubusercontent.com: allow both.",
        "veyrs-updater.service (root, native installs only)",
        "optional",
        "Copy the release files to the host and update from them; see Software update.",
        setting="VEYRS_UPDATE_DOWNLOAD_BASE", attr="update_download_base",
        default_url="https://github.com/visionebc/veyrs/releases/download",
    ),
    # -------------------------------------------------------------- ai ---
    Destination(
        "ai-openai", "ai", ("api.openai.com",),
        "OpenAI models, when an AI provider of kind openai is enabled",
        "API (AI gateway)", "optional",
        "Use a local provider (Ollama or any OpenAI-compatible server on your network).",
        default_url="https://api.openai.com",
        note="Contacted only if VEYRS_AI_ALLOW_EXTERNAL=true AND the organization's AI policy allows external providers.",
    ),
    Destination(
        "ai-anthropic", "ai", ("api.anthropic.com",),
        "Anthropic models, when an AI provider of kind anthropic is enabled",
        "API (AI gateway)", "optional",
        "Use a local provider.",
        default_url="https://api.anthropic.com",
        note="Contacted only if VEYRS_AI_ALLOW_EXTERNAL=true AND the organization's AI policy allows external providers.",
    ),
    Destination(
        "ai-gemini", "ai", ("generativelanguage.googleapis.com",),
        "Google Gemini models, when an AI provider of kind gemini is enabled",
        "API (AI gateway)", "optional",
        "Use a local provider.",
        default_url="https://generativelanguage.googleapis.com",
        note="Contacted only if VEYRS_AI_ALLOW_EXTERNAL=true AND the organization's AI policy allows external providers.",
    ),
    # ------------------------------------------------------------- mfa ---
    Destination(
        "mfa-telegram", "mfa", ("api.telegram.org",),
        "Two-factor codes sent by a Telegram bot",
        "API (sign-in and two-factor enrolment)", "optional",
        "Use the authenticator app or e-mail codes. Accounts already on Telegram need a "
        "recovery code or `veyrs mfa-reset` while Telegram is unreachable.",
        setting="VEYRS_TELEGRAM_API_URL", attr="telegram_api_url",
        default_url="https://api.telegram.org",
        note="Contacted only when VEYRS_TELEGRAM_BOT_TOKEN is set. E-mail codes use the "
             "mail relay listed under this installation's own services.",
    ),
    # --------------------------------------------------------- install ---
    Destination(
        "install-release", "install", ("github.com", "release-assets.githubusercontent.com", "api.github.com"),
        "veyrs-setup.sh downloads the signed release; api.github.com only when --version is not given",
        "veyrs-setup.sh", "required",
        "Use the offline bundle (--source and --images): the installer then downloads nothing from GitHub.",
        default_url="https://github.com/visionebc/veyrs/releases/download",
    ),
    Destination(
        "install-pypi", "install", ("pypi.org", "files.pythonhosted.org"),
        "Python packages from requirements.txt (native installs: install.sh runs pip)",
        "install.sh (native mode), and every native update", "required",
        "The release's wheelhouse (veyrs-<version>-wheels-x86_64.tar.gz, used by --source/--wheels and by "
        "local updates), a pip mirror (PIP_INDEX_URL), or the Docker mode with the offline image bundle.",
        note="Not contacted in Docker mode: the packages are inside the image.",
    ),
    Destination(
        "install-os", "install", ("your distribution's package mirrors",),
        "Operating-system packages (PostgreSQL, Redis, nginx, curl, OpenSSH client, Docker on SUSE)",
        "install.sh / veyrs-setup.sh through apt, dnf or zypper", "required",
        "A local mirror or the distribution's installation media, as for any other package.",
        note="The host names are the ones in /etc/apt, /etc/yum.repos.d or /etc/zypp/repos.d, not VEYRS's.",
    ),
    Destination(
        "install-pgdg", "install", ("download.postgresql.org",),
        "PostgreSQL 15 repository on Red Hat family systems (Rocky, Alma, RHEL)",
        "install.sh (native mode, Red Hat family only)", "required",
        "Install PostgreSQL 15 from a local mirror first; install.sh then uses it.",
        default_url="https://download.postgresql.org/pub/repos/yum/reporpms/EL-9-x86_64/pgdg-redhat-repo-latest.noarch.rpm",
    ),
    Destination(
        "install-docker", "install", ("download.docker.com",),
        "Docker Engine and Compose on Debian, Ubuntu and Red Hat family systems (SUSE uses its own repositories)",
        "veyrs-setup.sh (Docker mode)", "required",
        "Install Docker Engine beforehand; the installer uses the one it finds.",
        default_url="https://download.docker.com/linux",
    ),
    Destination(
        "install-ghcr", "install", ("ghcr.io", "pkg-containers.githubusercontent.com"),
        "VEYRS container images (VEYRS_IMAGE_SOURCE=registry)",
        "veyrs-setup.sh / veyrs-docker (Docker mode)", "optional",
        "VEYRS_IMAGE_SOURCE=local with the offline image bundle (veyrs-images-<version>-amd64.tar.gz).",
    ),
    Destination(
        "install-dockerhub", "install", ("registry-1.docker.io", "auth.docker.io", "production.cloudflare.docker.com"),
        "Base images (python, nginx, postgres, redis) when images are built or pulled",
        "veyrs-setup.sh / veyrs-docker (Docker mode: build, or registry with the bundled database)", "optional",
        "The offline image bundle carries api, console, postgres and redis: nothing is pulled.",
    ),
    # ----------------------------------------------------------- agent ---
    Destination(
        "agent-console", "agent", ("the VEYRS host name (VEYRS_URL)",),
        "The agent polls for jobs and uploads results; it never accepts inbound connections",
        "veyrs-agent.service", "required",
        "None: an agent that cannot reach VEYRS cannot receive work.",
        note="Configured in /etc/veyrs-agent/agent.env.",
    ),
    Destination(
        "agent-targets", "agent", ("every target in the scan scope",),
        "The scan itself: nuclei and ZAP connect to the targets an operator schedules",
        "veyrs-agent.service", "required",
        "Scope the firewall rule to the networks you scan.",
    ),
    Destination(
        "agent-easm-passive", "agent",
        ("crt.sh", "s3.amazonaws.com", "blob.core.windows.net", "storage.googleapis.com"),
        "EASM module only: Certificate Transparency search (crt.sh) and HEAD requests to the "
        "cloud storage endpoints for bucket names derived from the organization's own domains",
        "veyrs-agent.service (built-in easm tool, veyrs_easm.py)", "optional",
        "Discovery still runs from DNS records and the built-in wordlist; set "
        "VEYRS_EASM_CT_URL to an internal CT mirror, or switch ct/cloud off on the scope.",
        setting="VEYRS_EASM_CT_URL", default_url="https://crt.sh/",
        note="Bucket hosts are <name>.s3.amazonaws.com and <name>.blob.core.windows.net.",
        module="easm",
    ),
    # ------------------------------------------------------- optional modules ---
    # Rows below are listed only while their module is on (registry()). Each
    # intel_plus source is also switchable on its own (Settings -> Intelligence
    # sources); `offline` says what the module does without it.
    Destination(
        "intel-plus-ghsa", "modules", ("api.github.com",),
        "GitHub Security Advisories (reviewed + malware), incremental by update time",
        "intel_plus source ghsa (jobs tick / veyrs intel-sources sync)", "recommended",
        "Switch the source off; OSV carries most GHSA records for the package ecosystems.",
        setting="VEYRS_GITHUB_ADVISORY_TOKEN", default_url="https://api.github.com/advisories",
        note="Without a token a run stops at the unauthenticated rate limit and resumes later.",
        module="intel_plus",
    ),
    Destination(
        "intel-plus-osv", "modules", ("osv-vulnerabilities.storage.googleapis.com",),
        "OSV per-ecosystem all.zip archives (conditional GET by ETag, daily; the largest download)",
        "intel_plus source osv", "recommended",
        "Switch the source off and load OSV exports offline with veyrs sbom osv-import FILE.",
        default_url="https://osv-vulnerabilities.storage.googleapis.com", module="intel_plus",
    ),
    Destination(
        "intel-plus-exploitdb", "modules", ("gitlab.com",),
        "Exploit-DB files_exploits.csv (EDB-ID to CVE references; no exploit code is fetched)",
        "intel_plus source exploitdb", "optional",
        "Switch the source off: public-exploit references then come from the other sources only.",
        default_url="https://gitlab.com/exploit-database/exploitdb/-/raw/main/", module="intel_plus",
    ),
    Destination(
        "intel-plus-metasploit", "modules", ("raw.githubusercontent.com",),
        "Metasploit module metadata (modules_metadata_base.json: names, ranks, CVE references)",
        "intel_plus source metasploit", "optional",
        "Switch the source off: the weaponized-exploit factor then never applies.",
        default_url="https://raw.githubusercontent.com/rapid7/metasploit-framework/", module="intel_plus",
    ),
    Destination(
        "intel-plus-vulncheck", "modules", ("api.vulncheck.com",),
        "VulnCheck KEV (exploited-in-the-wild beyond CISA KEV); contacted only with an API key",
        "intel_plus source vulncheck", "optional",
        "Leave the key empty: the source reports not_configured and is never contacted.",
        setting="VEYRS_VULNCHECK_API_KEY", default_url="https://api.vulncheck.com/v3/index/vulncheck-kev",
        module="intel_plus",
    ),
    Destination(
        "intel-plus-fortinet", "modules", ("filestore.fortinet.com",),
        "Fortinet PSIRT advisories (FortiGuard RSS)", "intel_plus source fortinet_psirt", "optional",
        "Switch the source off.", default_url="https://filestore.fortinet.com/fortiguard/rss/ir.xml",
        module="intel_plus",
    ),
    Destination(
        "intel-plus-msrc", "modules", ("api.msrc.microsoft.com",),
        "Microsoft Security Response Center CVRF documents (incl. \"Exploited: Yes\")",
        "intel_plus source msrc", "optional", "Switch the source off.",
        default_url="https://api.msrc.microsoft.com/cvrf/v3.0", module="intel_plus",
    ),
    Destination(
        "intel-plus-redhat", "modules", ("access.redhat.com",),
        "Red Hat security data API (CVE fix state per package)", "intel_plus source redhat",
        "optional", "Switch the source off.",
        default_url="https://access.redhat.com/hydra/rest/securitydata/cve.json", module="intel_plus",
    ),
    Destination(
        "intel-plus-cisa-ics", "modules", ("www.cisa.gov",),
        "CISA ICS advisories (source cisa_ics, off by default)", "intel_plus source cisa_ics",
        "optional", "Leave the source off (its default).",
        default_url="https://www.cisa.gov/cybersecurity-advisories/", module="intel_plus",
    ),
    Destination(
        "ip-blocking-cloudflare", "modules", ("api.cloudflare.com", "cloudflare-dns.com"),
        "Blocks at Cloudflare (its API), and whether a blocked site goes through Cloudflare (public DNS)",
        "ip_blocking job ip_blocking.apply, and Update in the console", "optional",
        "Connect only firewalls, or leave the module off (its default).",
        default_url="https://api.cloudflare.com/client/v4", module="ip_blocking",
    ),
    Destination(
        "dns-review-lists", "modules",
        ("ftp.ripe.net", "check.torproject.org", "raw.githubusercontent.com"),
        "Public address lists: country of registration, Tor exits, VPN and hosting providers",
        "dns_review job dns_review.lists", "optional",
        "Upload the same files by hand, or switch a list off (Settings > DNS and connections review).",
        default_url="https://ftp.ripe.net/pub/stats/ripencc/nro-stats/latest/nro-delegated-stats",
        module="dns_review",
    ),
    Destination(
        "tip-feeds", "modules", ("each TAXII 2.1 / MISP / CSV / STIX feed URL a tenant configures",),
        "Threat-intelligence feeds pulled by the tip module (listed per tenant under Configured connectors)",
        "tip job tip.feeds", "optional",
        "Import STIX bundles by hand (POST /tip/import/stix) or switch the feed off.", module="tip",
    ),
    Destination(
        "xdr-defender", "modules", ("login.microsoftonline.com", "graph.microsoft.com"),
        "Microsoft Defender XDR alerts and incidents through Microsoft Graph (client credentials)",
        "xdr job xdr.pull (connector kind defender)", "optional",
        "Leave the connector off; Defender alerts can still arrive as events (syslog / HTTP ingest).",
        default_url="https://graph.microsoft.com", module="xdr",
    ),
    Destination(
        "xdr-crowdstrike", "modules", ("api.crowdstrike.com", "api.us-2.crowdstrike.com",
                                       "api.eu-1.crowdstrike.com", "api.laggar.gcw.crowdstrike.com"),
        "CrowdStrike Falcon detections (OAuth2 client credentials); the host is the region's API",
        "xdr job xdr.pull (connector kind crowdstrike)", "optional",
        "Leave the connector off; set base_url on the connector for a region other than US-1.",
        default_url="https://api.crowdstrike.com", module="xdr",
    ),
    Destination(
        "identity-graph", "modules", ("login.microsoftonline.com", "graph.microsoft.com",
                                      "login.microsoftonline.us", "graph.microsoft.us",
                                      "login.chinacloudapi.cn", "microsoftgraph.chinacloudapi.cn"),
        "Entra ID directory collection (users, groups, roles, sign-in policy) through Microsoft "
        "Graph; the .us / chinacloudapi.cn hosts only for a directory in a national cloud",
        "identity job identity.collect (directory kind entra)", "optional",
        "Collect from an on-premises AD/LDAP directory instead (listed under Configured connectors).",
        default_url="https://graph.microsoft.com", module="identity",
    ),
    Destination(
        "sbom-osv-online", "modules", ("api.osv.dev",),
        "OSV querybatch for SBOM components (tenant setting osv_online, off by default)",
        "sbom version scan", "optional",
        "Leave osv_online off: matching uses intel_plus's OSV data or the local OSV store.",
        default_url="https://api.osv.dev", module="sbom",
    ),
    Destination(
        "sbom-registries", "modules", ("registry.npmjs.org", "pypi.org", "api.nuget.org",
                                       "search.maven.org"),
        "Dependency-confusion check: is an internal package name also published on the public "
        "registry (tenant setting registry_check, off by default)",
        "sbom version scan", "optional", "Leave registry_check off.", module="sbom",
    ),
    Destination(
        "local-scanner", "agent", ("github.com", "release-assets.githubusercontent.com",
                                   "codeload.github.com", "api.github.com"),
        "nuclei and its templates for the scanner on this server: when it is turned on, and "
        "the templates once a week while it is on",
        "Settings > Scanning agents", "optional",
        "Download the two ZIP files on another computer and upload them on that page.",
        default_url="https://github.com/projectdiscovery/nuclei/releases/download",
    ),
    Destination(
        "agent-nuclei-update", "agent", ("github.com", "api.github.com"),
        "nuclei checks for engine and template updates when it runs, unless told not to "
        "(third-party behaviour, documented by ProjectDiscovery, not measured by VEYRS)",
        "nuclei, run by veyrs-agent", "optional",
        "Install templates from a local copy (nuclei -update-template-dir) and set "
        "disable-update-check: true in the agent host's nuclei config.yaml.",
        default_url="https://github.com/projectdiscovery/nuclei/releases/download",
    ),
)

#: Hosts that appear in the source only as documentation or examples -- links
#: in comments, docstrings, reference tables, sample values. VEYRS never
#: connects to them. The guard test accepts a code host only if it is here
#: or in REGISTRY.
DOCUMENTATION_ONLY: frozenset[str] = frozenset({
    "www.first.org",          # CVSS specification references in engines/cvss
    "github.com",             # links in comments / Dockerfile labels (also in REGISTRY)
    "www.nist.gov",           # framework reference (data/frameworks.py)
    "nvd.nist.gov",           # "request an API key" link printed by install.sh
    "www.iso.org", "www.cisecurity.org",
    "json.schemastore.org",
    "cloud.tenable.com",      # default base URL of the tenable_io connector: see configured_endpoints()
    "acme.atlassian.net", "site.atlassian.net", "yourteam.atlassian.net",  # examples in help text
    "uploads.github.com",     # publish scripts (maintainer side)
    # links and schema references of the optional modules (never fetched)
    "cyclonedx.org", "spdx.github.io", "ossf.github.io", "osv.dev", "msrc.microsoft.com",
    "vulncheck.com", "www.exploit-db.com", "eur-lex.europa.eu", "www.pcisecuritystandards.org",
    "www.fedlex.admin.ch", "www.sepos.admin.ch",  # Swiss GRC catalogue source_url links (never fetched)
    "veyrs-docs.example.com", "veyrs.example.com",  # defaults/doc links of the reference deployment
})


def _host_port(url: str | None, default_port: int = 443) -> tuple[str | None, int | None]:
    if not url:
        return None, None
    try:
        parts = urlsplit(url.replace("+psycopg", ""))
        if not parts.hostname:
            return None, None
        port = parts.port or {"https": 443, "http": 80, "postgresql": 5432,
                              "redis": 6379, "rediss": 6380, "ldaps": 636, "ldap": 389}.get(parts.scheme, default_port)
        return parts.hostname, port
    except ValueError:
        return None, None


def _module_on(key: str | None) -> bool:
    if key is None:
        return True
    from .. import modules

    try:
        return modules.is_enabled(key)
    except KeyError:          # the module is not installed here
        return False


def registry() -> list[dict]:
    """REGISTRY resolved against the live settings; rows of optional modules
    that are off are left out (they contact nothing)."""
    rows = []
    for d in REGISTRY:
        if not _module_on(d.module):
            continue
        row = asdict(d)
        row["hosts"] = list(d.hosts)
        row.pop("attr", None)
        row["effective_url"] = None
        row["disabled"] = False
        if d.attr:
            url = str(getattr(settings, d.attr, "") or "")
            row["effective_url"] = url or None
            if not url.strip():
                row["disabled"] = True
            else:
                host, port = _host_port(url)
                if host and host not in d.hosts:
                    # Pointed at a mirror: the mirror IS the destination now.
                    row["hosts"] = [host]
                    row["port"] = port or d.port
                    row["moved"] = True
        if d.group == "ai":
            row["disabled"] = not settings.ai_allow_external
        if d.key == "mfa-telegram":
            row["disabled"] = not settings.telegram_bot_token
        rows.append(row)
    return rows


def platform_endpoints() -> list[dict]:
    """What this installation's own settings point at (mostly inside your network)."""
    rows: list[dict] = []

    def add(key: str, name: str, url_or_host: str | None, port: int | None, purpose: str,
            need: str, setting: str, **values: str) -> None:
        if not url_or_host:
            return
        # `purpose` stays a source string ({placeholders} filled by
        # overview()), so it can be translated as a whole.
        rows.append({"key": key, "name": name, "host": url_or_host, "port": port,
                     "purpose": purpose, "need": need, "setting": setting, "values": values})

    host, port = _host_port(settings.database_url, 5432)
    add("database", "PostgreSQL", host, port, N_("all state"), "required", "VEYRS_DATABASE_URL")
    host, port = _host_port(settings.redis_url, 6379)
    add("redis", "Redis", host, port, N_("rate limits, caches, job coordination"), "required",
        "VEYRS_REDIS_URL")
    if settings.smtp_host:
        add("smtp", N_("Mail relay"), settings.smtp_host, settings.smtp_port,
            N_("two-factor codes by e-mail, notifications and digests") if settings.notify_email_enabled
            else N_("two-factor codes by e-mail (notification e-mail is held)"),
            "optional", "VEYRS_SMTP_HOST / VEYRS_SMTP_PORT")
    if settings.secret_backend != "local" and settings.vault_addr:
        host, port = _host_port(settings.vault_addr, 8200)
        add("vault", N_("Secret vault"), host, port, N_("connector credentials (backend {backend})"),
            "required", "VEYRS_VAULT_ADDR", backend=settings.secret_backend)
    return rows


def configured_endpoints(session: Any, organization_id: uuid.UUID) -> list[dict]:
    """Enabled connectors of ONE organization. The session must be bound to it (RLS)."""
    from sqlalchemy import select

    from ..models.ai import AiProvider
    from ..models.cmdb import AssetSource
    from ..models.integration import ScannerConnector
    from ..models.ticketing import ItsmConnector

    rows: list[dict] = []
    defaults = {"tenable_io": "https://cloud.tenable.com", "openai": "https://api.openai.com",
                "anthropic": "https://api.anthropic.com", "gemini": "https://generativelanguage.googleapis.com"}

    def add(kind: str, name: str, driver: str, url: str | None, purpose: str) -> None:
        host, port = _host_port(url)
        rows.append({"kind": kind, "name": name, "driver": driver, "host": host, "port": port,
                     "purpose": purpose, "url_missing": host is None})

    for c in session.scalars(select(ItsmConnector).where(
            ItsmConnector.organization_id == organization_id, ItsmConnector.is_enabled.is_(True))):
        add(N_("Ticketing"), c.name, c.system, c.base_url, N_("tickets are created and synchronised there"))
    for c in session.scalars(select(ScannerConnector).where(
            ScannerConnector.organization_id == organization_id, ScannerConnector.is_enabled.is_(True))):
        add(N_("Scanner"), c.name, c.driver, c.base_url or defaults.get(c.driver),
            N_("scan results are pulled from it"))
    for c in session.scalars(select(AssetSource).where(
            AssetSource.organization_id == organization_id, AssetSource.is_enabled.is_(True))):
        if c.driver == "file":
            continue  # uploaded by hand: contacts nothing
        add(N_("Asset source"), c.name, c.driver, c.base_url, N_("assets are read from it"))
    for p in session.scalars(select(AiProvider).where(
            AiProvider.organization_id == organization_id, AiProvider.is_enabled.is_(True))):
        if p.kind == "deterministic":
            continue  # built in: contacts nothing
        add(N_("AI provider"), p.name, p.kind, p.base_url or defaults.get(p.kind),
            N_("external AI model") if p.is_external else N_("AI model on your network"))
    try:
        from . import oidc_auth

        ocfg = oidc_auth.config(session, organization_id)
        if ocfg.get("enabled") and ocfg.get("issuer"):
            add(N_("Single sign-on"), "OpenID Connect provider", "oidc", ocfg["issuer"],
                N_("discovery, signing keys and the code exchange (the browser goes there too)"))
    except Exception:  # noqa: BLE001 - the SSO tab reports its own problems
        pass
    try:
        from . import radius_auth

        rcfg = radius_auth.config(session, organization_id)
        if rcfg.get("enabled"):
            for server in rcfg.get("servers") or []:
                host, port = radius_auth._split(server)
                rows.append({"kind": "RADIUS", "name": "RADIUS (UDP)", "driver": "radius",
                             "host": host, "port": port,
                             "purpose": N_("sign-in and its second factor (Access-Challenge)"),
                             "url_missing": False})
    except Exception:  # noqa: BLE001 - the RADIUS tab reports its own problems
        pass
    try:
        from . import ldap_auth

        cfg = ldap_auth.config(session, organization_id)
        if cfg.get("enabled") and cfg.get("host"):
            rows.append({"kind": N_("Directory"), "name": "LDAP / Active Directory", "driver": "ldap",
                         "host": str(cfg["host"]), "port": int(cfg.get("port") or 636),
                         "purpose": N_("sign-in and team import"), "url_missing": False})
    except Exception:  # noqa: BLE001 - the page lists what it can; the directory has its own tab
        pass
    rows.extend(module_endpoints(session, organization_id))
    return rows


def _urls_in(config: dict | None, keys=("base_url", "url", "login_url", "graph_url", "server_url",
                                         "indexer_url", "host")) -> list[str]:
    out = []
    for k in keys:
        v = (config or {}).get(k)
        if isinstance(v, str) and v.strip():
            out.append(v if "://" in v else f"https://{v}")
    return out


def module_endpoints(session: Any, organization_id: uuid.UUID) -> list[dict]:
    """What THIS organization configured inside optional modules that are on:
    TIP feeds, XDR connectors, identity directories, Kubernetes clusters,
    secrets-exposure repositories, Sentinel's WAF devices, metrics endpoint
    and SATOM peer. A module that is off, or a disabled connector, contacts
    nothing and is not listed. The session must be bound to the tenant (RLS)."""
    from sqlalchemy import select

    rows: list[dict] = []

    def add(kind: str, name: str, driver: str, url: str | None, purpose: str, module: str,
            default_port: int = 443) -> None:
        host, port = _host_port(url, default_port)
        rows.append({"kind": kind, "name": name, "driver": driver, "host": host, "port": port,
                     "purpose": purpose, "url_missing": host is None, "module": module})

    def section(module: str, fn) -> None:  # noqa: ANN001
        if not _module_on(module):
            return
        try:
            with session.begin_nested():
                fn()
        except Exception:  # noqa: BLE001 - the module's own pages report its problems
            pass

    def tip() -> None:
        from ..features.tip.models import TipFeed

        for f in session.scalars(select(TipFeed).where(TipFeed.organization_id == organization_id,
                                                       TipFeed.enabled.is_(True))):
            add(N_("Threat-intelligence feed"), f.name, f.kind, f.url, N_("indicators are pulled from it"),
                "tip")

    def xdr() -> None:
        from ..features.xdr.connectors import CONFIG
        from ..features.xdr.models import XdrConnector

        for c in session.scalars(select(XdrConnector).where(XdrConnector.organization_id == organization_id,
                                                            XdrConnector.enabled.is_(True))):
            cfg = {**(CONFIG.get(c.kind, (set(), {}))[1]), **(c.config or {})}
            for url in _urls_in(cfg) or [None]:
                add(N_("XDR connector"), c.name, c.kind, url, N_("vendor alerts are pulled from it"), "xdr")

    def identity() -> None:
        from ..features.identity.models import IdentityDirectory

        for d in session.scalars(select(IdentityDirectory).where(
                IdentityDirectory.organization_id == organization_id, IdentityDirectory.enabled.is_(True))):
            cfg = d.config or {}
            if d.kind == "entra":
                add(N_("Identity directory"), d.name, d.kind, "https://graph.microsoft.com",
                    N_("directory objects are read (Microsoft Graph; see the national-cloud hosts above)"),
                    "identity")
            else:
                port = int(cfg.get("port") or (636 if cfg.get("use_ssl", True) else 389))
                add(N_("Identity directory"), d.name, d.kind,
                    f"ldaps://{cfg.get('host')}:{port}" if cfg.get("host") else None,
                    N_("directory objects are read (LDAP)"), "identity", default_port=port)

    def cloud() -> None:
        from ..features.cloud.models import CloudCluster

        for c in session.scalars(select(CloudCluster).where(CloudCluster.organization_id == organization_id)):
            add(N_("Kubernetes cluster"), c.name, "kubernetes", c.server_url,
                N_("RBAC and workload objects are read (GET only)"), "cloud")

    def secrets() -> None:
        from ..features.secrets_exposure.models import SecretRepository

        for r in session.scalars(select(SecretRepository).where(
                SecretRepository.organization_id == organization_id)):
            add(N_("Repository"), r.name, r.mode, r.url,
                N_("downloaded or cloned read-only to be scanned for secrets"), "secrets_exposure")

    def sentinel() -> None:
        from ..features.sentinel import config as scfg
        from ..features.sentinel.models import SentinelDevice, SentinelPeer

        for d in session.scalars(select(SentinelDevice).where(SentinelDevice.organization_id == organization_id)):
            if d.base_url:
                add(N_("WAF device"), d.name, d.product, d.base_url,
                    N_("capability check from the API; actions only from veyrs-responder"), "sentinel")
        url = scfg.get(session, organization_id, "metrics_url")
        if url:
            add(N_("Metrics endpoint"), "Sentinel metrics", "prometheus", url,
                N_("infrastructure metrics for the incident context"), "sentinel")
        for p in session.scalars(select(SentinelPeer).where(SentinelPeer.organization_id == organization_id)):
            add(N_("Sentinel peer"), "SATOM coordination", "satom", p.url,
                N_("delegation read-back and arming"), "sentinel")

    def ip_blocking() -> None:
        from ..features.ip_blocking.models import IpBlockPoint
        from ..features.ip_blocking.places import CF_API

        for p in session.scalars(select(IpBlockPoint).where(IpBlockPoint.organization_id == organization_id)):
            add(N_("IP blocking"), p.name, p.kind, p.base_url or CF_API,
                N_("addresses are blocked and unblocked there, and read back"), "ip_blocking")

    for module, fn in (("tip", tip), ("xdr", xdr), ("identity", identity), ("cloud", cloud),
                       ("secrets_exposure", secrets), ("sentinel", sentinel),
                       ("ip_blocking", ip_blocking)):
        section(module, fn)
    return rows


BROWSER_TEXT = ("The console loads nothing from the internet: no CDN, web font or analytics. "
                "A browser only needs to reach the VEYRS host name.")
INBOUND_TEXT = ("Inbound, users and agents reach VEYRS on 443 (or the port in VEYRS_HTTP_BIND); "
                "VEYRS needs no other inbound port.")
#: Display fields of the rows (veyrs.i18n_catalogs "network"): translated per
#: request; hosts, ports, settings, drivers and the names an operator gave
#: a connector are never touched.
_DISPLAY = frozenset({"label", "purpose", "used_by", "offline", "note", "kind"})


def _filled(row: dict, locale: str | None) -> dict:
    from .. import i18n

    out = {k: v for k, v in row.items() if k != "values"}
    out["purpose"] = i18n.gettext(row["purpose"], locale, **(row.get("values") or {}))
    return out


def overview(session: Any, organization_id: uuid.UUID, locale: str | None = None) -> dict:
    from .. import i18n

    def tr(rows: list[dict], *extra: str) -> list[dict]:
        keys = _DISPLAY | set(extra)
        return [i18n.localize(r, locale, keys) for r in rows]

    return {
        "groups": tr([{"key": k, "label": label} for k, label in GROUPS]),
        "destinations": tr(registry()),
        "platform": [_filled(r, locale) for r in tr(platform_endpoints(), "name")],
        "configured": tr(configured_endpoints(session, organization_id)),
        "browser": i18n.gettext(BROWSER_TEXT, locale),
        "inbound": i18n.gettext(INBOUND_TEXT, locale),
    }
