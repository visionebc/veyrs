"""VEYRS runtime configuration.

Everything is environment-driven (12-factor); `.env` is read for local runs.
Secrets never carry a usable default. An unset VEYRS_SECRET_KEY becomes a
random per-process key (fine for tests and a laptop), and
`assert_production_safe()` refuses to boot production like that.

Defaults name no deployment: an address, origin or URL that belongs to one
installation must come from that installation's environment, and production
refuses the ones that matter when they are unset.
"""
from __future__ import annotations

import os
import secrets
from functools import lru_cache
from typing import Literal

from pydantic import Field, PrivateAttr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


#: `.env` of the working directory, or None when this user may not read it: on a
#: native installation it is root's alone and systemd passes the settings on.
ENV_FILE = ".env" if os.access(".env", os.R_OK) else None


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="VEYRS_", env_file=ENV_FILE, extra="ignore", case_sensitive=False
    )

    # --- identity
    app_name: str = "VEYRS"
    version: str = "0.131.0"
    environment: Literal["development", "staging", "production"] = "development"
    debug: bool = False

    # --- crypto / sessions
    secret_key: str = Field(default="")
    #: Fernet key for reversible secrets at rest (see security/secrets.py).
    #: Empty => derived from secret_key, which is fine for dev and refused in prod.
    encryption_key: str = Field(default="")
    #: Earlier `VEYRS_ENCRYPTION_KEY` values, comma-separated, used to DECRYPT
    #: only. Set it while rotating the key so rows sealed under the old key stay
    #: readable until `veyrs secrets rekey --apply` has re-sealed them under
    #: `encryption_key`; then remove it. Never used to encrypt.
    encryption_key_previous: str = Field(default="")
    #: HMAC key for the fingerprints of exposed secrets (services/secret_mask.py).
    #: Empty => derived from encryption_key / secret_key with its own HKDF info.
    secret_fingerprint_key: str = Field(default="")
    #: Where reversible secrets live (security/secret_vault.py). `local` keeps
    #: them in the database under the Fernet key above and never contacts a
    #: vault; `mirror` writes both and reads the vault first; `vault` keeps the
    #: vault as the only copy. The vault's own settings below are deliberately
    #: environment-only: storing them in the database, encrypted by the very key
    #: this exists to take off the host, would protect nothing.
    secret_backend: Literal["local", "mirror", "vault"] = "local"
    vault_addr: str = ""
    vault_mount: str = "veyrs"
    vault_auth: Literal["approle", "token"] = "approle"
    vault_role_id: str = ""
    #: Paths to 0600 files, never the values: an environment variable is
    #: readable in /proc/<pid>/environ and in every `docker inspect`.
    vault_secret_id_file: str = ""
    vault_token_file: str = ""
    vault_ca_file: str = ""
    vault_namespace: str = ""
    vault_timeout: float = 5.0
    access_token_minutes: int = 30
    refresh_token_days: int = 14
    jwt_algorithm: Literal["HS256", "HS384", "HS512"] = "HS256"
    password_min_length: int = 12
    #: Comma-separated CIDR networks (e.g. an office or a jump host) whose
    #: sign-ins are never refused by the ACCOUNT-wide lock that a distributed
    #: guessing attack can trigger (security/lockout.py). The per-source
    #: back-off still applies to them. Empty = no exemption.
    lockout_exempt_networks: str = ""

    # --- API surface / outbound network
    #: Serve /docs, /redoc and the OpenAPI schema in production. Off by default:
    #: the schema is a map of every route. Always served in development.
    expose_openapi: bool = False
    #: Allow outbound connectors (CMDB, ITSM, scanners, Confluence, AI
    #: providers, webhooks) to reach private/RFC1918 addresses. On-premise
    #: deployments need it (NetBox, Jira on the LAN); set false for a cloud
    #: deployment that should only reach public services. Link-local and cloud
    #: metadata addresses are refused regardless.
    outbound_allow_private: bool = True
    #: Also allow loopback (127.0.0.0/8, ::1). Off: a connector pointed at the
    #: VEYRS host itself is almost always a mistake or an SSRF probe.
    outbound_allow_loopback: bool = False

    # --- storage
    database_url: str = "postgresql+psycopg://veyrs:veyrs@127.0.0.1:5432/veyrs"
    #: SEC-08: the login role the API and the workers connect as when it is not
    #: the table owner. `init-db` and `veyrs api-role --apply`, run as the owner,
    #: grant it DML everywhere and only SELECT/INSERT on the audit trails. The
    #: services get its URL from /opt/veyrs/.env.api (docs/security/hardening.md).
    api_db_role: str = ""
    redis_url: str = "redis://127.0.0.1:6379/0"
    #: Per-worker SQLAlchemy pool. The ceiling is workers x (pool_size +
    #: max_overflow): 4 x (8 + 12) = 80, under PostgreSQL's default
    #: max_connections of 100 with headroom for the CLI, timers and the agent.
    db_pool_size: int = 8
    db_max_overflow: int = 12

    # --- api surface
    api_prefix: str = "/api/v1"
    #: Browser origins allowed to call the API cross-origin. Empty = none, which
    #: is right whenever the console is served from the API's own host.
    cors_origins: str = ""
    rate_limit_per_minute: int = 240
    #: Strict budget for /auth/* , keyed per source IP. Deliberately separate:
    #: this is credential-stuffing defence and must bite long before the
    #: general limit. Raise it for offices that egress behind one NAT address,
    #: where 50 analysts signing in at 09:00 legitimately exceed the default.
    auth_rate_limit_per_minute: int = 10
    #: Bearer token required to read /metrics. Unset means the endpoint is open
    #: in development and refused outright in production - the exposition maps
    #: the whole API surface, so it is not public data.
    metrics_token: str = ""

    # --- intelligence feeds (all optional; the platform degrades, never breaks)
    nvd_api_key: str = ""
    nvd_api_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    epss_csv_url: str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
    kev_json_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    cwe_catalog_url: str = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
    feed_http_timeout: int = 60
    #: intel_plus sources. Optional credentials: without a GitHub
    #: token the advisory feed honours the unauthenticated rate limit; without
    #: a VulnCheck key that source reports "not configured". A value stored
    #: from the console (encrypted) is used when these are empty.
    github_advisory_token: str = ""
    vulncheck_api_key: str = ""
    #: Days of daily EPSS snapshots kept in `epss_history`, counted back from
    #: the newest scored day (not from today). A scored day is ~370,000 rows,
    #: about 80 MB: unpruned, the table grew ~30 GB a year. 0 keeps everything.
    epss_history_days: int = Field(default=365, ge=0)

    # --- retention (`veyrs prune`, run by the hourly tick). 0 keeps everything.
    #: audit_log, ai_audit_log and auth_events. A row younger than this is never deleted.
    retention_audit_days: int = Field(default=400, ge=0)
    #: refresh_tokens: deleted this many days after they expired or were revoked.
    retention_tokens_days: int = Field(default=30, ge=0)
    #: notifications: read ones, and delivered/failed e-mail/webhook rows.
    retention_notifications_days: int = Field(default=90, ge=0)
    #: workflow_runs, feed_runs, import_runs, asset_source_runs, finished agent_job_events.
    retention_runs_days: int = Field(default=180, ge=0)
    #: job_runs (module jobs, `veyrs jobs run-due`). Short: a 60-second job
    #: writes 1,440 rows a day; `job_state` keeps the last outcome regardless.
    retention_job_runs_days: int = Field(default=14, ge=0)
    #: finding_events, sla_events, risk_score_history of findings that are no longer open.
    retention_events_days: int = Field(default=730, ge=0)
    #: threat_articles (by publication date).
    retention_articles_days: int = Field(default=365, ge=0)
    #: Minutes without a successful hourly tick after which /intel/health reports it stale.
    tick_stale_minutes: int = Field(default=180, ge=10)

    # --- diagnostics (services/diagnostics, Administration > Diagnostics)
    #: What this app node is for. `primary` runs the singletons (scan agent,
    #: intelligence tick, digest, module jobs and module workers);
    #: `secondary` is a failover node: the API and the certificate installer
    #: only, the singletons installed but disabled until it is promoted. A
    #: single-node installation is `primary`. Diagnostics judges each node's
    #: units against this, so it must be set on every node of a pair.
    node_role: Literal["primary", "secondary"] = "primary"
    #: Where nginx serves the console from on this node; Diagnostics compares
    #: it with the checkout ("published console differs"). Empty = no check.
    diagnostics_console_docroot: str = "/var/www/veyrs-console"

    # --- AI gateway
    ai_allow_external: bool = False
    ai_allow_local: bool = True
    ai_max_data_classification: Literal["public", "internal", "confidential", "restricted"] = (
        "internal"
    )

    # --- notifications
    smtp_host: str = ""
    smtp_port: int = 25
    smtp_user: str = ""
    smtp_password: str = ""
    #: Required in production whenever smtp_host is set.
    smtp_from: str = ""
    smtp_starttls: bool = True
    #: The console's public URL (links in notifications). Required, https, in production.
    public_base_url: str = ""
    #: False holds every e-mail NOTIFICATION in the queue (it stays `pending`)
    #: while SMTP still carries two-factor codes. For turning on sign-in codes
    #: without releasing a backlog of old notifications in the same minute.
    notify_email_enabled: bool = True
    #: A notification e-mail still queued this many hours after it was created
    #: is not sent but marked `expired` (0 = no limit). After a dispatch outage
    #: (or an upgrade that starts dispatching, 0.41.0) a backlog of stale SLA
    #: and escalation mail must not reach people in one burst; the in-app copy
    #: of each event is unaffected.
    notify_email_max_age_hours: int = 48

    # --- two-factor delivery (security/mfa_delivery.py)
    #: A Telegram bot token (from @BotFather). Empty = Telegram codes are not offered.
    telegram_bot_token: str = ""
    telegram_api_url: str = "https://api.telegram.org"
    #: Shown in the console so people know which bot to open (e.g. VeyrsBot).
    telegram_bot_username: str = ""
    #: Lifetime of an e-mail / Telegram code, in seconds.
    mfa_code_ttl: int = Field(default=300, ge=60, le=900)

    # --- i18n
    default_locale: Literal["en", "es", "de", "fr", "it"] = "en"

    # --- software updates (services/updates.py, scripts/veyrs-updater.sh)
    #: Where the "is there a newer release?" check asks. EMPTY disables every
    #: network check -- the setting for an air-gapped installation.
    update_url: str = "https://api.github.com/repos/visionebc/veyrs/releases/latest"
    #: Base the root updater downloads release assets from (`<base>/v<X.Y.Z>/<asset>`).
    update_download_base: str = "https://github.com/visionebc/veyrs/releases/download"
    #: The API only WRITES a request here; the root `veyrs-updater.path` unit acts on it.
    update_spool: str = "/var/lib/veyrs/update-requests"
    #: A directory the root updater may install a release FROM (a USB disk, an
    #: NFS share): <dir>/v<X.Y.Z>/, <dir>/veyrs-<X.Y.Z>/ or the files in <dir>/.
    #: Empty = off. Not under /home or /root: the API cannot read those.
    update_local_dir: str = ""
    #: Where console uploads are staged. Empty = <install>/var/update-uploads,
    #: the one directory the API may write.
    update_upload_dir: str = ""
    #: Where the updater leaves one JSON per run (steps, outcome) for the console.
    update_status_dir: str = "/var/lib/veyrs/update-status"
    #: Command the updater runs before touching anything (e.g. scripts/backup.sh).
    #: Without it, or `update_skip_backup`, the updater refuses to update.
    update_pre_hook: str = ""
    update_skip_backup: bool = False
    #: Updates from a git repository (0.43.0): the repository the root updater
    #: clones the tag `v<X.Y.Z>` from (https://, ssh:// or file://). Set here,
    #: it pins the repository and locks the console field. Empty = a platform
    #: administrator may set one in the console, whose tags then install only if
    #: signed by a key in `update_git_allowed_signers` (else the installed
    #: release/allowed_signers): the console never chooses the signers (SEC-01).
    update_git_url: str = ""
    #: Access token for a private repository, sent as the password of HTTP
    #: Basic authentication (never in the URL, never on a command line).
    update_git_token: str = ""
    #: CA bundle for a repository served with a private certificate.
    update_git_ca_file: str = ""
    #: OpenSSH allowed_signers file: a tag is installed only if `git verify-tag`
    #: (gpg.format=ssh) accepts its signature. Empty = the installed
    #: release/allowed_signers. Host-only.
    update_git_allowed_signers: str = ""
    #: Install unsigned tags of the repository pinned with `update_git_url`. No
    #: effect on a repository set in the console, nor when signers are set.
    update_git_allow_unsigned: bool = False
    #: The scanner on this server (services/local_scanner). True where a `scanner`
    #: service runs beside the API (docker/compose.yaml); a host install is
    #: recognised by its veyrs-scanner.service. The directory is what the API
    #: writes and that service reads; empty = <install>/var/agent/local.
    local_scanner: bool = False
    local_scanner_dir: str = ""
    #: The address scans leave from as other hosts see it. In Docker the agent's
    #: own address is one of the stack network; veyrs-setup.sh writes the host's.
    host_address: str = ""
    #: `git` | `docker` | `native`; empty = detected. A `.git` in the install
    #: root always wins: that tree is managed by a git deploy, never self-updated.
    install_mode: str = ""

    #: True when no VEYRS_SECRET_KEY was supplied and a per-process key was made up.
    _secret_key_ephemeral: bool = PrivateAttr(default=False)

    @field_validator("secret_key")
    @classmethod
    def _require_secret(cls, value: str) -> str:
        if value and len(value) < 32:
            raise ValueError("VEYRS_SECRET_KEY must be at least 32 characters")
        return value

    @model_validator(mode="after")
    def _ephemeral_secret(self) -> "Settings":
        if not self.secret_key:
            # Ephemeral key: fine for tests, fatal for anything that must survive
            # a restart or run more than one worker (each would sign with its
            # own key). `assert_production_safe()` refuses production like this.
            self.secret_key = secrets.token_urlsafe(48)
            self._secret_key_ephemeral = True
        return self

    @property
    def secret_key_ephemeral(self) -> bool:
        return self._secret_key_ephemeral

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    def vault_problems(self, *, production: bool = False) -> list[str]:
        """What stops the configured secret backend from working, or [].

        Empty in `local` mode whatever the VEYRS_VAULT_* values say: local mode
        never contacts a vault, so a half-written vault block is not a fault yet.
        In `mirror` and `vault` mode an incomplete block is a credential nobody
        can store -- refused at boot in production rather than at the first
        connector save, which is where it would otherwise surface.
        """
        if self.secret_backend == "local":
            return []
        mode = f"secret_backend={self.secret_backend}"
        problems: list[str] = []
        addr = (self.vault_addr or "").strip()
        if not addr:
            problems.append(f"{mode} needs vault_addr")
        elif not addr.startswith(("https://", "http://")):
            problems.append("vault_addr must be an http(s) URL")
        elif production and not addr.startswith("https://"):
            # The token and every credential cross this link in clear otherwise.
            problems.append("vault_addr must be https in production")
        if not (self.vault_mount or "").strip("/"):
            problems.append(f"{mode} needs vault_mount")
        if self.vault_auth == "approle":
            if not self.vault_role_id:
                problems.append(f"{mode} with vault_auth=approle needs vault_role_id")
            if not self.vault_secret_id_file:
                problems.append(f"{mode} with vault_auth=approle needs vault_secret_id_file")
        elif not self.vault_token_file:
            problems.append(f"{mode} with vault_auth=token needs vault_token_file")
        if production:
            import os

            for name in ("vault_secret_id_file", "vault_token_file", "vault_ca_file"):
                path = getattr(self, name)
                if not path:
                    continue
                if name == "vault_token_file" and self.vault_auth != "token":
                    continue
                if name == "vault_secret_id_file" and self.vault_auth != "approle":
                    continue
                if not os.path.isfile(path):
                    problems.append(f"{name} {path} does not exist")
        return problems

    def assert_production_safe(self) -> None:
        problems = []
        if self.debug:
            problems.append("debug must be off in production")
        if self.secret_key_ephemeral:
            # A made-up key per process: every worker signs with its own, so
            # sessions fail intermittently and none survives a restart.
            problems.append("secret_key must be set (VEYRS_SECRET_KEY, 32+ characters)")
        if "veyrs:veyrs@" in self.database_url:
            problems.append("database_url still carries the bootstrap password")
        if not self.public_base_url.startswith("https://"):
            problems.append("public_base_url must be set and https")
        if self.smtp_host and not self.smtp_from:
            problems.append("smtp_from must be set when smtp_host is")
        if not self.encryption_key:
            # Derived keys are tied to secret_key: rotating the session secret
            # would silently orphan every stored third-party credential.
            problems.append("encryption_key must be set explicitly (run: veyrs keygen)")
        previous = [k.strip() for k in self.encryption_key_previous.split(",") if k.strip()]
        if self.encryption_key and self.encryption_key in previous:
            problems.append("encryption_key_previous must not contain the current encryption_key")
        problems.extend(self.vault_problems(production=True))
        if problems:
            raise RuntimeError("unsafe production configuration: " + "; ".join(problems))


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
