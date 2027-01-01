"""Registrations of the detection module with other modules (``ModuleSpec.hooks``).

* ``events.rba.on_threshold`` -> a **risk notable**: when an entity's decayed
  risk crosses its threshold, one high-level alert summarises the
  contributions that got it there (deduplicated per entity, so an entity
  hovering around its threshold does not page twice in the dedupe window).
"""
from __future__ import annotations

import logging
import uuid

from sqlalchemy.orm import Session

from ... import modules
from ..events import rba

log = logging.getLogger("veyrs.detection.hooks")


@rba.on_threshold
def risk_notable(session: Session, org_id: uuid.UUID, entity, previous_score: float) -> None:  # noqa: ANN001
    if not modules.is_enabled("detection"):
        return
    from .alerts import SEV_RANK, raise_alert
    from .config import get_settings

    settings = get_settings(session, org_id)
    if not settings.get("rba_notables", True):
        return
    severity = settings.get("notable_severity") or "high"
    if entity.score >= 2 * entity.threshold and SEV_RANK.get(severity, 3) < SEV_RANK["critical"]:
        severity = "critical"
    contributions = sorted(entity.contributions or [], key=lambda c: -float(c.get("contribution") or 0))
    raise_alert(
        session, org_id, source_kind="rba", source_id=f"{entity.entity_type}:{entity.entity_value}"[:200],
        title=f"Risk notable: {entity.entity_type} {entity.entity_value} reached risk "
              f"{round(entity.score)} (threshold {round(entity.threshold)})",
        severity=severity,
        entities=[{"type": entity.entity_type, "value": entity.entity_value}],
        evidence={"score": round(float(entity.score), 2), "threshold": float(entity.threshold),
                  "previous_score": round(float(previous_score or 0), 2),
                  "observation_count": entity.observation_count,
                  "source_count": entity.source_count, "contributions": contributions[:15]},
        technique_ids=entity.technique_ids or [],
        dedupe_key=f"rba:{entity.entity_type}:{entity.entity_value}"[:300],
        description=("Several detections and signals added risk to this entity; together they "
                     "crossed the risk threshold. The contributions list what added the risk."))
