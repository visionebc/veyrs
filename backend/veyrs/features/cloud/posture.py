"""Posture-report summaries and the Prowler resource inventory (pure).

The findings themselves go through the core importers (one parser per format,
one deduplication identity, one reconciliation). This module only reads the
same bytes a second time for what the importers deliberately drop -- the PASS
rows, i.e. how much was evaluated -- and for the resource inventory that cloud
asset discovery registers.

Formats (documented outputs): Prowler OCSF JSON (``finding_info``,
``status_code``, ``cloud.provider``, ``cloud.account.uid``, ``resources[]``)
and Prowler's native JSON (``CheckID``, ``Status``, ``Provider``,
``AccountId``, ``Region``, ``ResourceId``/``ResourceArn``, ``ResourceType``,
``ResourceTags``), as an array or JSON Lines; kube-bench JSON (``Controls`` /
``Totals``); ``trivy k8s -f json`` (``ClusterName``, ``Resources``); Checkov
JSON (``check_type``, ``results.passed_checks``/``failed_checks``).
"""
from __future__ import annotations

import json
from typing import Any

SOURCES = ("prowler", "kube_bench", "trivy_k8s", "checkov")


class PostureInputError(ValueError):
    pass


def _rows(payload: bytes) -> list[Any]:
    text = payload.decode("utf-8-sig", errors="replace").strip()
    if not text:
        return []
    try:
        data = json.loads(text)
        return data if isinstance(data, list) else [data]
    except json.JSONDecodeError:
        rows = []
        for line in text.splitlines():
            line = line.strip()
            if line:
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return rows


def _bump(table: dict, key: Any) -> None:
    k = str(key) if key not in (None, "") else "unknown"
    table[k] = table.get(k, 0) + 1


def _sev(value: Any) -> str:
    text = str(value or "").strip().lower()
    return {"critical": "critical", "high": "high", "medium": "medium", "moderate": "medium",
            "low": "low", "informational": "informational", "info": "informational"}.get(text, "unknown")


def prowler_fields(row: dict) -> dict[str, Any]:
    """Normalise one Prowler row (OCSF or native) into the fields we count on."""
    cloud = row.get("cloud") if isinstance(row.get("cloud"), dict) else {}
    account = cloud.get("account") if isinstance(cloud.get("account"), dict) else {}
    resources = row.get("resources") if isinstance(row.get("resources"), list) else []
    metadata = row.get("metadata") if isinstance(row.get("metadata"), dict) else {}
    status = str(row.get("status_code") or row.get("Status") or row.get("status") or "").upper()
    service = (row.get("ServiceName") or row.get("service_name")
               or ((metadata.get("event_code") or "").split("_")[0] if metadata.get("event_code") else None)
               or ((row.get("CheckID") or row.get("check_id") or "").split("_")[0] or None))
    return {
        "provider": (cloud.get("provider") or row.get("Provider") or row.get("provider") or "").lower() or None,
        "account": account.get("uid") or row.get("AccountId") or row.get("account_uid"),
        "region": cloud.get("region") or row.get("Region") or row.get("region")
        or (resources[0].get("region") if resources and isinstance(resources[0], dict) else None),
        "service": service,
        "severity": _sev(row.get("severity") or row.get("Severity")),
        "status": "fail" if status in ("FAIL", "FAILED") else "pass" if status == "PASS"
        else "manual" if status == "MANUAL" else (status.lower() or "unknown"),
        "resources": resources,
    }


def _is_prowler(row: Any) -> bool:
    return isinstance(row, dict) and bool(
        row.get("CheckID") or row.get("check_id") or (row.get("finding_info") and row.get("status_code")))


def summarize(source: str, payload: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {"status": {}, "severity": {}, "provider": {}, "account": {},
                           "region": {}, "service": {}, "evaluated": 0}
    if source == "prowler":
        for row in _rows(payload):
            if not _is_prowler(row):
                continue
            f = prowler_fields(row)
            out["evaluated"] += 1
            _bump(out["status"], f["status"])
            if f["status"] == "fail":
                _bump(out["severity"], f["severity"])
            for key in ("provider", "account", "region", "service"):
                _bump(out[key], f[key])
    elif source == "checkov":
        rows = _rows(payload)
        for block in rows:
            if not isinstance(block, dict):
                continue
            results = block.get("results") or {}
            passed = len(results.get("passed_checks") or [])
            failed = results.get("failed_checks") or []
            out["evaluated"] += passed + len(failed)
            out["status"]["pass"] = out["status"].get("pass", 0) + passed
            out["status"]["fail"] = out["status"].get("fail", 0) + len(failed)
            _bump(out["service"], block.get("check_type"))
            for check in failed:
                if isinstance(check, dict):
                    _bump(out["severity"], _sev(check.get("severity")) if check.get("severity") else "medium")
    elif source == "kube_bench":
        rows = _rows(payload)
        doc = rows[0] if len(rows) == 1 and isinstance(rows[0], dict) else {"Controls": rows}
        controls = doc.get("Controls") if isinstance(doc.get("Controls"), list) else []
        for control in controls:
            if not isinstance(control, dict):
                continue
            _bump(out["service"], control.get("node_type") or control.get("text"))
            for group in control.get("tests") or []:
                for result in (group or {}).get("results") or []:
                    status = str((result or {}).get("status") or "").lower() or "unknown"
                    out["evaluated"] += 1
                    _bump(out["status"], status)
        out["provider"] = {"kubernetes": out["evaluated"]} if out["evaluated"] else {}
    elif source == "trivy_k8s":
        rows = _rows(payload)
        doc = rows[0] if rows and isinstance(rows[0], dict) else {}
        resources = doc.get("Resources") or ((doc.get("Vulnerabilities") or []) + (doc.get("Misconfigurations") or []))
        out["account"] = {str(doc.get("ClusterName") or "unknown"): len(resources)}
        out["provider"] = {"kubernetes": len(resources)} if resources else {}
        for resource in resources:
            if not isinstance(resource, dict):
                continue
            out["evaluated"] += 1
            _bump(out["region"], resource.get("Namespace"))
            _bump(out["service"], resource.get("Kind"))
            for result in resource.get("Results") or []:
                for key in ("Vulnerabilities", "Misconfigurations", "Secrets"):
                    for item in (result or {}).get(key) or []:
                        if not isinstance(item, dict):
                            continue
                        if key == "Misconfigurations" and str(item.get("Status") or "FAIL").upper() == "PASS":
                            _bump(out["status"], "pass")
                            continue
                        _bump(out["status"], "fail")
                        _bump(out["severity"], _sev(item.get("Severity")))
    else:
        raise PostureInputError(f"unsupported posture source {source!r}")
    return out


def _tags(value: Any) -> list[str]:
    """Prowler writes tags as a dict, a list of {key,value}, or a list of strings."""
    out: list[str] = []
    if isinstance(value, dict):
        out = [f"{k}={v}" if v not in (None, "") else str(k) for k, v in value.items()]
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, dict) and ("key" in item or "Key" in item):
                k, v = item.get("key", item.get("Key")), item.get("value", item.get("Value"))
                out.append(f"{k}={v}" if v not in (None, "") else str(k))
            elif isinstance(item, str):
                out.append(item)
    return sorted({t[:120] for t in out if t})[:50]


def prowler_resources(payload: bytes) -> list[dict[str, Any]]:
    """Every cloud resource a Prowler report names (PASS and FAIL rows alike),
    one entry per (provider, uid). Raises PostureInputError for a non-Prowler file."""
    rows = [r for r in _rows(payload) if _is_prowler(r)]
    if not rows:
        raise PostureInputError("no Prowler rows found (OCSF or native JSON expected)")
    found: dict[tuple[str, str], dict] = {}
    for row in rows:
        f = prowler_fields(row)
        provider = f["provider"] or "unknown"
        entries = []
        for res in f["resources"]:
            if isinstance(res, dict) and (res.get("uid") or res.get("name")):
                entries.append({"uid": res.get("uid") or res.get("name"), "name": res.get("name"),
                                "region": res.get("region") or f["region"], "type": res.get("type"),
                                "tags": _tags(res.get("labels") or res.get("tags"))})
        if not entries and (row.get("ResourceArn") or row.get("ResourceId") or row.get("resource_uid")):
            uid = row.get("ResourceArn") or row.get("ResourceId") or row.get("resource_uid")
            entries.append({"uid": uid, "name": row.get("ResourceName") or row.get("ResourceId"),
                            "region": f["region"], "type": row.get("ResourceType"),
                            "tags": _tags(row.get("ResourceTags"))})
        for entry in entries:
            uid = str(entry["uid"]).strip()
            if not uid:
                continue
            key = (provider, uid)
            current = found.setdefault(key, {"provider": provider, "uid": uid, "account": f["account"],
                                             "region": entry["region"], "resource_type": entry["type"],
                                             "name": entry["name"] or uid, "tags": [], "checks": 0,
                                             "failed": 0})
            current["checks"] += 1
            current["failed"] += 1 if f["status"] == "fail" else 0
            current["tags"] = sorted(set(current["tags"]) | set(entry["tags"]))[:50]
            for k, v in (("region", entry["region"]), ("resource_type", entry["type"]),
                         ("account", f["account"])):
                if not current.get(k) and v:
                    current[k] = v
    return sorted(found.values(), key=lambda r: (r["provider"], r["uid"]))
