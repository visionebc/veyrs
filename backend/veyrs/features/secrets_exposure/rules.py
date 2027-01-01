"""The built-in secret detection rules and the text matcher.

Written from the providers' documented token formats (AWS IAM key ids, GitHub
and GitLab token prefixes, Slack, Stripe, Azure Storage connection strings and
SAS parameters, PEM armour, RFC 7519 JWTs, URL userinfo) -- no rule set copied
from another project.

`scan_text` never returns a matched value: every hit is reduced to
`secret_mask.describe()` inside this module, so the plaintext's lifetime ends
with the regular-expression match object.
"""
from __future__ import annotations

import base64
import dataclasses
import json
import math
import re
from collections.abc import Callable, Iterator
from typing import Any

from ...services import secret_mask

#: Values that are documentation, templates or variables, never credentials.
PLACEHOLDER_MARKERS = (
    "example", "placeholder", "changeme", "change_me", "your_", "your-", "yourtoken", "xxxx",
    "****", "dummy", "sample", "redacted", "<", ">", "${", "{{", "%(", "$(", "env:", "process.env",
    "os.environ", "getenv", "secret_here", "token_here", "password_here", "insert", "fake",
    "notreal", "not-a-real", "lorem",
)


def is_placeholder(value: str) -> bool:
    low = value.lower()
    if any(marker in low for marker in PLACEHOLDER_MARKERS):
        return True
    if len(set(value)) <= 2:            # "aaaaaaaa", "00000000"
        return True
    return low in {"password", "secret", "token", "none", "null", "true", "false", "pass",
                   "admin", "root", "test", "changeit"}


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _jwt_ok(value: str) -> bool:
    head = value.split(".", 1)[0]
    try:
        decoded = base64.urlsafe_b64decode(head + "=" * (-len(head) % 4))
        header = json.loads(decoded.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return False
    return isinstance(header, dict) and isinstance(header.get("alg"), str)


ENTROPY_THRESHOLD = 3.5


def _entropy_ok(value: str) -> bool:
    return shannon_entropy(value) >= ENTROPY_THRESHOLD


@dataclasses.dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    pattern: re.Pattern[str]
    #: Group holding the secret (the fingerprinted value).
    group: int = 1
    validate: Callable[[str], bool] | None = None
    #: Only files whose base name matches (e.g. `.npmrc`).
    filename: re.Pattern[str] | None = None
    #: The whole text must also contain this (cheap context check).
    context: re.Pattern[str] | None = None
    #: Placeholder check applies (off for structured tokens whose prefix fixes the format).
    placeholder_check: bool = True
    severity_of: Callable[[str], str] | None = None

    def public(self) -> dict[str, Any]:
        return {"id": self.id, "title": self.title, "severity": self.severity,
                "file_filter": self.filename.pattern if self.filename else None}


_PEM_KIND = r"(?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?"

RULES: tuple[Rule, ...] = (
    Rule("private_key_pem", "Private key (PEM)", "critical",
         re.compile(r"(-----BEGIN " + _PEM_KIND + r"PRIVATE KEY(?: BLOCK)?-----[\s\S]{16,16000}?"
                    r"-----END " + _PEM_KIND + r"PRIVATE KEY(?: BLOCK)?-----)"),
         placeholder_check=False),
    Rule("gcp_service_account_key", "Google Cloud service-account key (JSON)", "critical",
         re.compile(r'"private_key_id"\s*:\s*"([a-f0-9]{40})"'),
         context=re.compile(r'"type"\s*:\s*"service_account"')),
    Rule("aws_access_key_id", "AWS access key ID", "high",
         re.compile(r"(?<![A-Z0-9])((?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})(?![A-Z0-9])")),
    Rule("aws_secret_access_key", "AWS secret access key", "critical",
         re.compile(r"(?i)aws_?secret_?(?:access_?)?key[\"']?\s*[:=]\s*[\"']?"
                    r"([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])")),
    Rule("azure_storage_connection_string", "Azure Storage account key (connection string)", "critical",
         re.compile(r"DefaultEndpointsProtocol=https?;AccountName=[A-Za-z0-9]{3,24};"
                    r"AccountKey=([A-Za-z0-9+/]{86}==)"), placeholder_check=False),
    Rule("azure_sas_token", "Azure shared access signature", "high",
         re.compile(r"sv=\d{4}-\d{2}-\d{2}[^\s\"'<>]{0,600}?&sig=([A-Za-z0-9%+/=]{40,120})")),
    Rule("github_fine_grained_pat", "GitHub fine-grained personal access token", "critical",
         re.compile(r"(?<![A-Za-z0-9_])(github_pat_[A-Za-z0-9_]{82})(?![A-Za-z0-9_])"),
         placeholder_check=False),
    Rule("github_token", "GitHub token", "critical",
         re.compile(r"(?<![A-Za-z0-9_])((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36})(?![A-Za-z0-9_])"),
         placeholder_check=False),
    Rule("gitlab_token", "GitLab personal access token", "critical",
         re.compile(r"(?<![A-Za-z0-9_-])(glpat-[A-Za-z0-9_\-]{20})(?![A-Za-z0-9_\-])"),
         placeholder_check=False),
    Rule("slack_webhook", "Slack incoming webhook URL", "medium",
         re.compile(r"(https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{20,})")),
    Rule("slack_token", "Slack token", "high",
         re.compile(r"(?<![A-Za-z0-9])(xox[baprs]-[A-Za-z0-9]{8,}-[A-Za-z0-9-]{8,})")),
    Rule("stripe_key", "Stripe secret or restricted key", "critical",
         re.compile(r"(?<![A-Za-z0-9_])((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{24,99})(?![A-Za-z0-9])"),
         placeholder_check=False,
         severity_of=lambda v: "low" if "_test_" in v else "critical"),
    Rule("gcp_api_key", "Google API key", "high",
         re.compile(r"(?<![A-Za-z0-9_-])(AIza[0-9A-Za-z_\-]{35})(?![A-Za-z0-9_-])")),
    Rule("jwt", "JSON Web Token", "medium",
         re.compile(r"(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})"),
         validate=_jwt_ok, placeholder_check=False),
    Rule("database_url_password", "Database URL with a password", "high",
         re.compile(r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver)"
                    r"://[^:@\s/\"']{1,128}:([^@\s/\"']{3,256})@[^\s\"'/]+")),
    Rule("npm_auth_token", ".npmrc registry auth token", "high",
         re.compile(r"(?m)^\s*//[^\s:]+/:_authToken\s*=\s*[\"']?([^\s\"']{8,})")),
    Rule("npm_auth_basic", ".npmrc basic auth", "high",
         re.compile(r"(?m)^\s*(?://[^\s:]+/:)?_auth\s*=\s*[\"']?([A-Za-z0-9+/=]{8,})"),
         filename=re.compile(r"^\.?npmrc$")),
    Rule("pypirc_password", ".pypirc password", "high",
         re.compile(r"(?m)^\s*password\s*[:=]\s*(\S{6,})\s*$"),
         filename=re.compile(r"^\.?pypirc$")),
    Rule("generic_high_entropy", "High-entropy secret assignment", "medium",
         re.compile(r"(?i)(?:api[_-]?key|apikey|secret|token|passwd|password|pwd|auth[_-]?key|"
                    r"access[_-]?key|client[_-]?secret)[\w.-]{0,20}[\"']?\s*[:=]\s*[\"']"
                    r"([A-Za-z0-9+/=_\-.!@#$%^&*]{16,128})[\"']"),
         validate=_entropy_ok),
)

RULES_BY_ID = {r.id: r for r in RULES}


@dataclasses.dataclass
class Hit:
    """One masked match. There is deliberately no field for the value."""

    rule_id: str
    title: str
    severity: str
    line: int
    masked: dict[str, Any]


def scan_text(text: str, *, filename: str = "") -> Iterator[Hit]:
    """Every rule over one text; overlapping matches go to the earlier (more specific) rule."""
    base = filename.rsplit("/", 1)[-1].lower()
    claimed: list[tuple[int, int]] = []
    for rule in RULES:
        if rule.filename is not None and not rule.filename.match(base):
            continue
        if rule.context is not None and not rule.context.search(text):
            continue
        for match in rule.pattern.finditer(text):
            start, end = match.span(rule.group)
            if any(start < e and s < end for s, e in claimed):
                continue
            value = match.group(rule.group)
            if rule.placeholder_check and is_placeholder(value):
                continue
            if rule.validate is not None and not rule.validate(value):
                continue
            claimed.append((start, end))
            severity = rule.severity_of(value) if rule.severity_of else rule.severity
            masked = secret_mask.describe(value, rule.id)
            del value
            yield Hit(rule.id, rule.title, severity, text.count("\n", 0, start) + 1, masked)
