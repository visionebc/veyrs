"""Idempotent DDL of the SOAR module (applied by `init-db`, ModuleSpec.schema_steps).

Published playbook versions are immutable. The API never updates one, and
this trigger makes the database refuse it too: an "edit" of a published
version is a new version, with its own digest and its own audit record.
"""
from __future__ import annotations

STEPS: list[tuple[str, str]] = [
    ("version_immutable_fn", """
CREATE OR REPLACE FUNCTION veyrs_soar_version_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'soar_playbook_versions rows are immutable; publish a new version';
END $$
"""),
    ("version_immutable_trigger", """
DROP TRIGGER IF EXISTS soar_playbook_versions_immutable ON soar_playbook_versions;
CREATE TRIGGER soar_playbook_versions_immutable BEFORE UPDATE ON soar_playbook_versions
  FOR EACH ROW EXECUTE FUNCTION veyrs_soar_version_immutable()
"""),
]
