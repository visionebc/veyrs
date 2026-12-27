"""The `easm` importer: misconfiguration findings from an EASM run.

Accepts ONLY the scope-checked document `service.handle_result()` produces
(`veyrs-easm-findings`). The raw engine output (`veyrs-easm`) is refused on
purpose: findings reach the unified ingest after the server has re-checked
every one of them against the authorized scope, never before.

Identity: `unique_id = easm:<check>:<host|ip|artifact>:<port>` (dedupe registry
entry `easm`: UNIQUE_ID_OR_HASH over plugin_id, asset, port). Cloud storage
findings name an artifact (`aws_s3:<bucket>`), flagged `host_is_artifact` so
the normalizer never splits it like a host:port.
"""
from __future__ import annotations

import json
from typing import Iterator

from ...services.importers.base import ParserError, ScanRecord

SEVERITIES = {"critical", "high", "medium", "low", "informational", "info"}


def parse_easm(payload: bytes) -> Iterator[ScanRecord]:
    try:
        doc = json.loads(payload.decode("utf-8") or "{}")
    except (ValueError, UnicodeDecodeError) as exc:
        raise ParserError(f"not an EASM findings document: {exc}") from None
    if not isinstance(doc, dict) or doc.get("format") != "veyrs-easm-findings":
        raise ParserError("an EASM result must pass the server's scope check before import "
                          "(expected format veyrs-easm-findings)")
    for f in doc.get("findings") or []:
        if not isinstance(f, dict) or not f.get("check_id"):
            continue
        host = f.get("host") if isinstance(f.get("host"), str) else None
        ip = f.get("ip") if isinstance(f.get("ip"), str) else None
        artifact = f.get("artifact") if isinstance(f.get("artifact"), str) else None
        port = f.get("port") if isinstance(f.get("port"), int) else None
        where = artifact or host or ip or ""
        severity = str(f.get("severity") or "info").lower()
        yield ScanRecord(
            hostname=artifact if artifact else (host if host and "." not in host else None),
            fqdn=host if host and "." in host and not artifact else None,
            ip_address=ip if not artifact else None,
            host_is_artifact=bool(artifact),
            title=str(f.get("title") or f["check_id"])[:500],
            plugin_id=str(f["check_id"])[:80],
            unique_id=f"easm:{f['check_id']}:{where}:{port or ''}"[:255],
            severity=severity if severity in SEVERITIES else "informational",
            description=str(f.get("description") or "")[:8000] or None,
            solution=str(f.get("solution") or "")[:4000] or None,
            port=port, protocol="tcp" if port else None,
            url=f.get("url") if isinstance(f.get("url"), str) else None,
            evidence={"easm": f.get("evidence") or {}, "check": f["check_id"]},
            raw={k: v for k, v in f.items() if k != "evidence"},
        )
