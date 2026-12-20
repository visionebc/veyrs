"""Module jobs (run by `veyrs jobs run-due` only while intel_plus is on)."""
from __future__ import annotations

from ...db import SessionLocal
from . import service, sources


def recompute() -> str:
    with SessionLocal() as session:
        kev = service.sync_kev_history(session)
        result = service.recompute_pending(session)
    return (f"kev history +{kev}; re-scored {result['findings']} findings for "
            f"{result['cve_ids']} CVEs ({result['changed']} moved)")


def requested() -> str:
    with SessionLocal() as session:
        keys = sources.take_requests(session)
        if not keys:
            return "nothing requested"
        results = sources.run_due(session, keys=keys)
        result = service.recompute_pending(session)
    done = ", ".join(f"{r['source']}={r['status']}" for r in results)
    return f"{done}; re-scored {result['findings']} findings"
