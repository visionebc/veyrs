"""Extra finding-priority factors contributed by optional modules.

The prioritization engine (engines/risk.py, services/risk.py) asks every
registered provider for its contribution when it scores findings. A provider
belongs to a module (attack paths, Sentinel / incidents, EASM exposure, TIP
sightings...) and is skipped while that module is off, so switching a module
off removes its factor from every score at the next recompute -- it never
leaves a stale bonus behind.

Contract for providers::

    def provider(session, organization_id, findings) -> dict[finding_id, Contribution]

`findings` is a list of Finding rows already loaded by the engine (tenant
bound). Return only the findings you have something to say about. Each factor
counts once per finding (the engine keeps the highest contribution per factor
name), `points` may be negative only when `evidence` proves a compensating
condition, and `evidence` must be specific enough for an analyst to verify it.
"""
from __future__ import annotations

import dataclasses
import logging
import uuid
from typing import Any, Callable

log = logging.getLogger("veyrs.priority_factors")


@dataclasses.dataclass(frozen=True)
class Contribution:
    points: float
    label: str
    evidence: dict[str, Any]
    confidence: str = "observed"  # confirmed | observed | inferred | unknown


Provider = Callable[[Any, uuid.UUID, list], dict]

_providers: dict[str, tuple[str, Provider]] = {}
#: factor name -> the fact it measures. Two providers for the same fact would
#: count it twice, so `register` refuses a second name for a concept.
_concepts: dict[str, str] = {}


class DuplicateConcept(ValueError):
    """A second factor name for a fact another factor already measures."""


def register(name: str, module_key: str, provider: Provider, *, concept: str | None = None) -> None:
    """Register (or replace) the provider for factor `name`, owned by `module_key`.

    `concept` names the fact the factor measures (default: the factor name).
    One fact, one factor: registering a different name for a concept that is
    already registered raises `DuplicateConcept` -- the owner of the data owns
    the factor, and the others must not re-score it under another name. A
    provider that measures the same fact as a built-in engine factor must use
    the built-in's name (say `exposure`), so the engine counts it once
    (engines/risk._context_factors adds only what exceeds the built-in).
    """
    concept = concept or name
    for other, other_concept in _concepts.items():
        if other_concept == concept and other != name:
            raise DuplicateConcept(
                f"priority factor {name!r} ({module_key}) measures {concept!r}, "
                f"already measured by {other!r}")
    _providers[name] = (module_key, provider)
    _concepts[name] = concept


def unregister(name: str) -> None:
    _providers.pop(name, None)
    _concepts.pop(name, None)


def concepts() -> dict[str, str]:
    """{factor name: concept} of every registered provider."""
    return dict(_concepts)


def providers() -> dict[str, tuple[str, Provider]]:
    return dict(_providers)


def contributions(session, organization_id: uuid.UUID, findings: list,
                  *, status: dict[str, str] | None = None) -> dict[Any, dict[str, Contribution]]:
    """{finding_id: {factor_name: Contribution}} from every enabled module.

    A provider that raises is logged and skipped: one broken optional module
    must never stop findings from being scored. Its work is rolled back to a
    SAVEPOINT, so a failed query inside a provider cannot poison the scoring
    transaction. `status`, when given, receives `{name: ok|off|failed}` so the
    score breakdown can say which providers took part.
    """
    from .. import modules

    out: dict[Any, dict[str, Contribution]] = {}
    if not findings:
        return out
    for name, (module_key, provider) in sorted(_providers.items()):
        try:
            enabled = modules.is_enabled(module_key)
        except KeyError:  # owner module not installed
            enabled = False
        if not enabled:
            if status is not None:
                status[name] = "off"
            continue
        savepoint = None
        try:
            savepoint = session.begin_nested() if session is not None else None
            result = provider(session, organization_id, findings) or {}
            if savepoint is not None:
                savepoint.commit()
        except Exception:  # noqa: BLE001
            log.exception("priority factor %s (%s) failed; skipped", name, module_key)
            if savepoint is not None and savepoint.is_active:
                savepoint.rollback()
            if status is not None:
                status[name] = "failed"
            continue
        if status is not None:
            status[name] = "ok"
        for finding_id, contribution in result.items():
            if isinstance(contribution, (Contribution, dict)):
                out.setdefault(finding_id, {})[name] = contribution
    return out
