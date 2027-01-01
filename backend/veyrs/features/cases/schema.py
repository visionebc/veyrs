"""Idempotent DDL of the cases module, applied by ``init-db``.

Analyst notes are immutable: a correction is a new note that supersedes the
old one, so what an analyst wrote at the time stays readable. The database
refuses an UPDATE of a note, whatever the code path.
"""
from __future__ import annotations

STEPS: list[tuple[str, str]] = [
    ("note_immutable_fn", """
CREATE OR REPLACE FUNCTION veyrs_case_note_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'case notes are immutable; add a note that supersedes it';
END;
$$;
"""),
    ("note_immutable_trigger", """
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'trg_case_notes_immutable') THEN
    CREATE TRIGGER trg_case_notes_immutable
      BEFORE UPDATE ON case_notes
      FOR EACH ROW EXECUTE FUNCTION veyrs_case_note_immutable();
  END IF;
END;
$$;
"""),
    ("cases_entities_gin", """
CREATE INDEX IF NOT EXISTS ix_cases_entities ON cases USING gin (entities jsonb_path_ops);
"""),
]
