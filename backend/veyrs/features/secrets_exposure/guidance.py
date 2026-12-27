"""Remediation guidance per secret type: rotate, revoke, purge history.

Plain text only (no links fetched, no external calls). The order is always
the same and it matters: a credential that was committed is DISCLOSED --
removing it from the repository does not undo that, so the first step is
always to make the leaked value useless, and history purging comes last.
"""
from __future__ import annotations

from typing import Any

_PURGE = ("Remove the value from the repository history (git filter-repo or BFG), force-push the "
          "rewritten history, ask every clone to re-clone, and invalidate CI caches and build "
          "artifacts that may contain it. Purging is hygiene, not remediation: assume the value "
          "was already copied.")

GUIDANCE: dict[str, dict[str, str]] = {
    "aws_access_key_id": {
        "rotate": "Create a new access key for the IAM user or role, deploy it, then deactivate the leaked key.",
        "revoke": "Delete the leaked access key in IAM; review CloudTrail for its use since the first sighting.",
    },
    "aws_secret_access_key": {
        "rotate": "Create a new access key pair, deploy it, deactivate and delete the leaked pair.",
        "revoke": "Delete the key pair in IAM and review CloudTrail activity of the principal.",
    },
    "gcp_service_account_key": {
        "rotate": "Create a new key for the service account (or move to workload identity), deploy it.",
        "revoke": "Delete the leaked key id in IAM > Service accounts > Keys; review Cloud Audit Logs.",
    },
    "gcp_api_key": {
        "rotate": "Create a new API key with API and application restrictions, deploy it.",
        "revoke": "Delete or regenerate the leaked key in APIs & Services > Credentials.",
    },
    "azure_storage_connection_string": {
        "rotate": "Regenerate the exposed storage account key (key1/key2), switch clients to the other key first.",
        "revoke": "Regenerate both keys if the second may also be exposed; prefer Entra ID auth or SAS with expiry.",
    },
    "azure_sas_token": {
        "rotate": "Issue a new SAS with the shortest workable expiry and least permissions.",
        "revoke": "Revoke via the stored access policy, or rotate the account key that signed the SAS.",
    },
    "github_token": {
        "rotate": "Create a replacement token with the minimum scopes (prefer a fine-grained token or a GitHub App).",
        "revoke": "Revoke the token in the owner's settings (or the organization's credential management); review the audit log.",
    },
    "github_fine_grained_pat": {
        "rotate": "Create a replacement fine-grained token restricted to the needed repositories and permissions.",
        "revoke": "Revoke the token in Developer settings or via the organization's token approval page.",
    },
    "gitlab_token": {
        "rotate": "Create a replacement personal, project or group access token with an expiry and minimal scopes.",
        "revoke": "Revoke the token in the user's or project's Access Tokens page; review audit events.",
    },
    "slack_token": {
        "rotate": "Reinstall the app or regenerate the token in the Slack app configuration.",
        "revoke": "Revoke the token (auth.revoke) and review the workspace access logs.",
    },
    "slack_webhook": {
        "rotate": "Create a new incoming webhook for the channel and update the sender.",
        "revoke": "Remove the leaked webhook from the app's Incoming Webhooks configuration.",
    },
    "stripe_key": {
        "rotate": "Roll the key in the Stripe Dashboard (Developers > API keys) with an expiry for the old one.",
        "revoke": "Expire the old key immediately if abuse is possible; review the Dashboard logs and events.",
    },
    "private_key_pem": {
        "rotate": "Generate a new key pair, re-issue any certificate, deploy the new key, update authorized_keys/trust.",
        "revoke": "Revoke certificates issued for the key (CRL/OCSP) and remove the public key from every authorized_keys.",
    },
    "jwt": {
        "rotate": "Treat the token as stolen until it expires; rotate the signing key if it is long-lived.",
        "revoke": "Invalidate the session or refresh token server-side; shorten token lifetimes.",
    },
    "database_url_password": {
        "rotate": "Change the database user's password (or create a new user), update the application secret store.",
        "revoke": "Drop or lock the leaked credential; restrict network access to the database; review its logs.",
    },
    "npm_auth_token": {
        "rotate": "Create a new granular access token (read-only for installs) and update CI secrets.",
        "revoke": "Delete the leaked token on the registry (npm token revoke) and review published versions.",
    },
    "npm_auth_basic": {
        "rotate": "Change the registry account password and replace basic auth with a scoped token.",
        "revoke": "Invalidate the credential on the registry and review publishes made with it.",
    },
    "pypirc_password": {
        "rotate": "Replace the password with a project-scoped API token (and enable trusted publishing).",
        "revoke": "Change the account password, delete leaked tokens and review release history.",
    },
    "generic": {
        "rotate": "Identify the system the value belongs to and issue a replacement credential with least privilege.",
        "revoke": "Invalidate the leaked value at its issuer and review the issuer's access logs.",
    },
}


#: Rule names of other tools (Gitleaks rule ids, TruffleHog detector names,
#: Trivy rule ids), lower-cased with `-` -> `_`, folded by substring onto ours.
#: First match wins, so the more specific spelling comes first.
_ALIASES: tuple[tuple[str, str], ...] = (
    ("github_fine_grained", "github_fine_grained_pat"), ("github_pat", "github_token"),
    ("github", "github_token"), ("gitlab", "gitlab_token"),
    ("aws_secret", "aws_secret_access_key"), ("aws", "aws_access_key_id"),
    ("gcp_service", "gcp_service_account_key"), ("gcp_api", "gcp_api_key"),
    ("google_api", "gcp_api_key"), ("gcp", "gcp_service_account_key"),
    ("azure_storage", "azure_storage_connection_string"), ("azure_sas", "azure_sas_token"),
    ("slack_webhook", "slack_webhook"), ("slackwebhook", "slack_webhook"), ("slack", "slack_token"),
    ("stripe", "stripe_key"), ("private_key", "private_key_pem"), ("privatekey", "private_key_pem"),
    ("jwt", "jwt"), ("npm", "npm_auth_token"), ("pypi", "pypirc_password"),
    ("postgres", "database_url_password"), ("mysql", "database_url_password"),
    ("mongodb", "database_url_password"), ("redis", "database_url_password"),
    ("jdbc", "database_url_password"), ("uri", "database_url_password"),
)


def key_for(secret_type: str) -> str:
    norm = (secret_type or "").strip().lower().replace("-", "_").replace(" ", "_")
    if norm in GUIDANCE:
        return norm
    for needle, key in _ALIASES:
        if needle in norm:
            return key
    return "generic"


def for_type(secret_type: str) -> dict[str, Any]:
    key = key_for(secret_type)
    entry = GUIDANCE[key]
    return {"key": key, "rotate": entry["rotate"], "revoke": entry["revoke"], "purge_history": _PURGE,
            "order": ["revoke", "rotate", "purge_history"]}
