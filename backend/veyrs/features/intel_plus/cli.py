"""`veyrs intel-sources list|due|sync|recompute` (import-light: argparse only).

`sync --due` is what scripts/sync-intel.sh runs on the hourly tick. While the
module is off every subcommand except `list` prints why and exits 0, so the
tick stays green and does nothing.
"""
from __future__ import annotations

import argparse


def add_parsers(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("intel-sources",
                       help="intel_plus sources: list | due | sync [--due|--all|KEY...] | recompute")
    s = p.add_subparsers(dest="intel_sources_cmd", required=True)
    s.add_parser("list", help="health, freshness and reliability of every source")
    s.add_parser("due", help="which sources the next tick would run, and why")
    sy = s.add_parser("sync", help="run sources now")
    sy.add_argument("keys", nargs="*", help="source keys (default: the due ones)")
    group = sy.add_mutually_exclusive_group()
    group.add_argument("--due", action="store_true", help="only the due sources (the tick)")
    group.add_argument("--all", action="store_true", help="every enabled, configured source")
    sy.add_argument("--no-rescore", action="store_true",
                    help="do not re-score findings afterwards (the recompute job will)")
    s.add_parser("recompute", help="record KEV history and re-score findings with new intel")


def _run(args: argparse.Namespace) -> int:
    from ...db import SessionLocal
    from . import service, sources

    cmd = args.intel_sources_cmd
    with SessionLocal() as session:
        if cmd == "list":
            for h in sources.all_health(session):
                rel = h["reliability"]
                rate = "-" if rel["success_rate"] is None else f"{rel['success_rate']:.0%}"
                print(f"{h['key']:<15} {h['status']:<15} {h['freshness']:<6} "
                      f"last ok {h['last_success_at'] or 'never':<32} success {rate:<5} "
                      f"items {h['items']}")
            return 0
        if not service.enabled():
            print("intel-sources: module intel_plus is off; nothing to do")
            return 0
        if cmd == "due":
            for spec in sources.REGISTRY.values():
                d = sources.decide(session, spec)
                print(f"{'DUE ' if d['due'] else 'skip'} {spec.key:<15} {d['reason']}")
            return 0
        if cmd == "recompute":
            kev = service.sync_kev_history(session)
            r = service.recompute_pending(session)
            print(f"kev history +{kev}; re-scored {r['findings']} findings for {r['cve_ids']} "
                  f"CVEs ({r['changed']} moved)")
            return 0
        unknown = [k for k in args.keys if k not in sources.REGISTRY]
        if unknown:
            print(f"unknown source(s): {', '.join(unknown)}; known: "
                  f"{', '.join(sources.REGISTRY)}")
            return 2
        results = sources.run_due(session, force_all=args.all,
                                  keys=args.keys or None)
        failed = 0
        for r in results:
            detail = r.get("error") or r.get("reason") or " ".join(
                f"{k}={v}" for k, v in r.items()
                if isinstance(v, int) and not isinstance(v, bool))
            print(f"{r['source']:<15} {r['status']:<14} {detail}")
            failed += r["status"] == "failed"
        if not args.no_rescore and any(r["status"] == "succeeded" for r in results):
            rr = service.recompute_pending(session)
            print(f"re-scored {rr['findings']} findings for {rr['cve_ids']} CVEs "
                  f"({rr['changed']} moved)")
        return 1 if failed else 0


HANDLERS = {"intel-sources": _run}
