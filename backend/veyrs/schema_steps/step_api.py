"""Schema steps owned by the API workstream.

compliance_frameworks used to carry ONE global UNIQUE (slug, version). A custom
framework created by one organization therefore collided with another
organization's (a 409 that also revealed the other tenant's catalogue), and
nothing stopped an organization from shadowing a built-in. Uniqueness is now
scoped: built-ins (organization_id IS NULL) stay unique per (slug, version),
custom frameworks are unique per (organization_id, slug, version).

A framework with no organization is shared by every tenant, so only a built-in
catalogue may be one (0.87.5). Test fixtures once created global "Tiny"
frameworks in production; tenant cleanup cascades from `organizations` and
never reached them. NOT VALID: enforced on every new or changed row without
failing init-db on a database that still carries such leftovers.
"""

STEPS: list[tuple[str, str]] = [
    ("compliance_frameworks_drop_global_unique", """
        ALTER TABLE compliance_frameworks
            DROP CONSTRAINT IF EXISTS uq_compliance_frameworks_slug
    """),
    ("compliance_frameworks_drop_global_unique_default_name", """
        ALTER TABLE compliance_frameworks
            DROP CONSTRAINT IF EXISTS compliance_frameworks_slug_version_key
    """),
    ("compliance_frameworks_unique_builtin", """
        CREATE UNIQUE INDEX IF NOT EXISTS uq_compliance_frameworks_builtin
            ON compliance_frameworks (slug, version)
            WHERE organization_id IS NULL
    """),
    ("compliance_frameworks_unique_per_org", """
        CREATE UNIQUE INDEX IF NOT EXISTS uq_compliance_frameworks_org
            ON compliance_frameworks (organization_id, slug, version)
            WHERE organization_id IS NOT NULL
    """),
    ("compliance_frameworks_global_is_builtin", """
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_constraint
                           WHERE conname = 'ck_compliance_frameworks_global_is_builtin') THEN
                ALTER TABLE compliance_frameworks
                    ADD CONSTRAINT ck_compliance_frameworks_global_is_builtin
                    CHECK (is_builtin OR organization_id IS NOT NULL) NOT VALID;
            END IF;
        END $$
    """),
]
