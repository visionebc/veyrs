---
title: ADR 0016: Exposure management - EASM in the scan agent behind an authorization boundary, a potential-path attack graph, KPI-driven business services
purpose: Record why EASM probes run inside the scan agent as a built-in tool behind a three-point scope check, why attack paths are potential paths with explicit confidence, and why business-service health separates security impact from infrastructure failure by rule.
scope: The modules easm, attack_paths and bizservices (backend/veyrs/features/{easm,attack_paths,bizservices}) and integrations/veyrs-agent/veyrs_easm.py, checked against their code and tests at 0.45.0.
version: 0.45.0
verified: 2026-11-29
status: Implemented
sources: [integrations/veyrs-agent/veyrs_easm.py, integrations/veyrs-agent/veyrs_agent.py, backend/veyrs/services/agents.py, backend/veyrs/features/easm/service.py, backend/veyrs/features/attack_paths/builder.py, backend/veyrs/features/attack_paths/graph.py, backend/veyrs/features/bizservices/service.py, tests/test_mod_easm_engine.py, tests/test_mod_easm_api.py, tests/test_mod_attack_paths_api.py, tests/test_mod_bizservices_api.py]
related: [functional/easm.md, functional/attack-paths.md, functional/business-services.md, functional/agents.md]
---

# ADR 0016 - Exposure management

**Status:** Accepted · **Date:** 2026-11-29

## Context

VEYRS needed external attack surface discovery, an attack-path engine and
business-service health. EASM is the only one of the three that sends
packets to the outside world, so its first requirement is that it can never
probe something the organization does not own. The scan agent already
embodies a trust model (the server never sends a command line, the target is
authorized twice) and the API process must never probe anything.

## Decisions

1. **EASM runs in the scan agent, as a built-in tool, not as a worker job.**
   The agent design allows it: a tool is `{tool, target, profile, params}` and
   the agent builds the behaviour locally. A second standard-library file
   (`veyrs_easm.py`) speaks DNS, TLS and HTTP itself so that every probe goes
   through one choke point. The tool is declared only when the file is
   importable (capability check) and enabled per agent by an operator. A
   worker job was rejected: it would probe from the platform's own network
   with the platform's identity, and bypass the agent operator's local
   allowlist.
2. **The scope is checked three times.** At planning (only authorized scopes,
   only on an agent whose allowlist covers the whole scope), per probe in the
   engine (server scope AND the agent's local allowlist; names never widened
   by DNS; resolved non-public addresses never probed), and at intake (every
   result re-checked against the server's scope row; findings imported only
   in the scope-checked form, fail-closed). Ownership is a DNS TXT record
   observed by an agent or an audited, expiring attestation.
3. **Findings go through the unified ingest** with a scanner `easm` dedupe
   entry; inventory, history and changes live in the module's own tables.
   Agents gained one seam: `services/agents.register_result_handler(tool,
   fn)`, run before the import.
4. **Attack paths are potential paths.** Edges carry a probability heuristic
   and a confidence (confirmed / observed / inferred / unknown); a path's
   confidence is its weakest edge; API and console label every path as not an
   observed compromise. Positions are explicit: a zone flow lets hosts inside
   the source zone reach the destination's hosts on its ports; it does not
   place the attacker in the destination zone. Paths are Yen's k-shortest on
   -ln(p), bounded by hops, k and a total cap; a snapshot per recompute.
5. **Business-service health separates security impact from infrastructure
   failure by an explicit rule** (anomaly × attack signals) and stores the
   evidence used, rather than a score blend that would hide why.

## Consequences

- An EASM-capable agent must be allowed `*.domain` and the domain (or a
  supernet of the CIDRs) and usually has `require_asset_match` off; the scope
  page shows, per agent, why it does or does not cover a scope.
- Discovery depends on third-party passive sources (crt.sh, cloud storage
  endpoints) reached from the agent; both are optional per scope.
- Path likelihoods are for ranking, not risk quantification.
- The module catalogs extractor now reads `t()` calls inside template
  literals (it missed them), which also grew the events catalog.
