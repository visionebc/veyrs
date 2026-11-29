"""Masking of exposed secrets AT INGEST: what VEYRS may keep of a leaked credential.

A scanner that finds a credential hands VEYRS the credential itself (Gitleaks'
`Secret`, TruffleHog's `Raw`, the native secrets scanner's match). Storing it
would turn the vulnerability database into the most valuable copy of every
leaked key in the estate, so the plaintext is reduced here, in memory, before
anything is persisted, logged, returned or exported. What survives:

* ``type``        -- the rule that matched (``aws_access_key_id``, ``github_token``...);
* ``fingerprint`` -- ``v1:`` + HMAC-SHA256(installation key, secret), 32 hex
  characters. Equal secrets have equal fingerprints across tools, files and
  repositories, which is what deduplication across sources needs, and the HMAC
  key never leaves the host (it is not in the database), so a stolen database
  cannot be brute-forced back to short secrets;
* ``preview``     -- the first 4 and last 2 characters (``AKIA…7Q``), only when
  the secret is at least 12 characters long; shorter values show no character
  at all, because 6 characters of an 8-character password is most of it;
* ``length``      -- the length of the secret.

The installation key is ``VEYRS_SECRET_FINGERPRINT_KEY`` when set, else derived
from ``VEYRS_ENCRYPTION_KEY`` (or ``VEYRS_SECRET_KEY``) by HKDF-SHA256 with its
own info string. Changing the key changes every fingerprint: existing secrets
stay, new sightings of the same secret start a new record.

Tools that redact the secret themselves (Trivy prints ``****``) cannot be
fingerprinted on the value; ``location_fingerprint`` gives them a stable,
clearly distinguishable ``loc:`` identity from the place instead.
"""
from __future__ import annotations

import functools
import hashlib
import hmac
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..config import settings

_INFO = b"veyrs.secret-fingerprint.v1"
PREVIEW_MIN_LENGTH = 12
FINGERPRINT_PREFIX = "v1:"
LOCATION_PREFIX = "loc:"


@functools.lru_cache(maxsize=1)
def _key() -> bytes:
    material = (getattr(settings, "secret_fingerprint_key", "")
                or getattr(settings, "encryption_key", "") or settings.secret_key)
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_INFO).derive(
        material.encode("utf-8"))


def forget_key() -> None:
    """Drop the cached key (tests that change the settings)."""
    _key.cache_clear()


def fingerprint(secret: str) -> str:
    digest = hmac.new(_key(), secret.encode("utf-8", "surrogatepass"), hashlib.sha256)
    return FINGERPRINT_PREFIX + digest.hexdigest()[:32]


def location_fingerprint(*parts: Any) -> str:
    """Identity for a secret the tool already redacted: HMAC of where it is."""
    raw = "\x1f".join("" if p is None else str(p) for p in parts)
    digest = hmac.new(_key(), b"location\x1e" + raw.encode("utf-8"), hashlib.sha256)
    return LOCATION_PREFIX + digest.hexdigest()[:32]


def preview(secret: str) -> str:
    if len(secret) < PREVIEW_MIN_LENGTH:
        return "…"
    return f"{secret[:4]}…{secret[-2:]}"


def describe(secret: str | None, secret_type: str) -> dict[str, Any] | None:
    """The only representation of a secret VEYRS stores. None for no secret."""
    if not secret:
        return None
    value = str(secret)
    return {"type": secret_type or "generic", "fingerprint": fingerprint(value),
            "preview": preview(value), "length": len(value)}


def describe_redacted(secret_type: str, *location: Any) -> dict[str, Any]:
    """For tools that never hand over the value (Trivy)."""
    return {"type": secret_type or "generic", "fingerprint": location_fingerprint(*location),
            "preview": "…", "length": None}


def scrub(text: str | None, secret: str | None) -> str | None:
    """Remove every occurrence of the secret from a free-text field."""
    if text is None or not secret:
        return text
    return text.replace(str(secret), preview(str(secret)))
