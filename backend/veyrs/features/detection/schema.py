"""Idempotent DDL of the detection module, applied by ``init-db``.

Rule versions are immutable: the logic that produced an alert must be
recoverable exactly, so an UPDATE of a version row is refused by the
database itself, not only by the API.
"""
from __future__ import annotations

STEPS: list[tuple[str, str]] = [
    ("version_immutable_fn", """
CREATE OR REPLACE FUNCTION veyrs_detection_version_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'detection rule versions are immutable';
END;
$$;
"""),
    ("version_immutable_trigger", """
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'trg_detection_rule_versions_immutable') THEN
    CREATE TRIGGER trg_detection_rule_versions_immutable
      BEFORE UPDATE ON detection_rule_versions
      FOR EACH ROW EXECUTE FUNCTION veyrs_detection_version_immutable();
  END IF;
END;
$$;
"""),
    ("alerts_entities_gin", """
CREATE INDEX IF NOT EXISTS ix_detection_alerts_entities
  ON detection_alerts USING gin (entities jsonb_path_ops);
"""),
]
