"""Idempotent DDL for `security_events` (applied by `init-db`, see ModuleSpec.schema_steps).

`security_events` is RANGE-partitioned by day on `ts`. ``create_all`` never
sees it (it is not on ``Base.metadata``, see models.py); these steps create
the parent, its partitioned indexes, the RLS policy and the function that
creates a day partition (and the one that drops it). Both are SECURITY
DEFINER: since 0.94.0 the API may connect as a role that does not own the
table (SEC-08), and only the owner may attach or drop a partition.

**RLS on partitions.** A policy on a partitioned parent applies to queries
that go through the parent. A partition queried BY NAME is its own table with
its own RLS state, so `veyrs_security_events_partition()` enables + forces RLS
and creates the same `veyrs_tenant_isolation` policy on every partition it
creates, and the last step re-applies it to every existing partition (so a
changed predicate reaches old partitions on the next `init-db`). The predicate
is `cli.STRICT_POLICY`, the one every other tenant table uses.

`COPY FROM` is not used anywhere: PostgreSQL refuses it on RLS tables; the
insert path is one `INSERT ... SELECT FROM unnest(...)` per batch (store_pg.py).
"""
from __future__ import annotations

from ...cli import STRICT_POLICY

_POLICY_SQL = STRICT_POLICY.replace("'", "''")

STEPS: list[tuple[str, str]] = [
    ("refuse_unpartitioned", """
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE c.relname = 'security_events' AND n.nspname = current_schema()
               AND c.relkind <> 'p') THEN
    RAISE EXCEPTION 'security_events exists but is not partitioned; it must be '
                    'created by the events schema steps (drop the stray table first)';
  END IF;
END $$
"""),
    ("security_events", """
CREATE TABLE IF NOT EXISTS security_events (
  id uuid NOT NULL,
  ts timestamptz NOT NULL,
  ingested_at timestamptz NOT NULL DEFAULT now(),
  organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  source_id uuid,
  dataset varchar(120) NOT NULL,
  event_kind varchar(40),
  event_category varchar(60),
  event_type varchar(60),
  event_action varchar(160),
  event_outcome varchar(20),
  severity smallint NOT NULL DEFAULT 0,
  event_count integer NOT NULL DEFAULT 1,
  src_ip inet,
  src_port integer,
  src_geo_country varchar(2),
  dst_ip inet,
  dst_port integer,
  host_name varchar(255),
  host_ip inet,
  asset_id uuid,
  user_name varchar(255),
  user_domain varchar(255),
  process_name varchar(255),
  process_command_line text,
  process_pid bigint,
  parent_process_name varchar(255),
  parent_process_pid bigint,
  file_path text,
  file_sha256 varchar(64),
  url_full text,
  url_domain varchar(255),
  url_path text,
  http_method varchar(16),
  http_status_code smallint,
  user_agent text,
  network_protocol varchar(40),
  network_bytes bigint,
  network_packets bigint,
  network_direction varchar(20),
  rule_id varchar(160),
  rule_name text,
  threat_technique_ids text[],
  observer_vendor varchar(120),
  observer_product varchar(120),
  observer_name varchar(255),
  observer_serial varchar(120),
  message text,
  labels jsonb,
  in_maintenance boolean NOT NULL DEFAULT false,
  trusted_source boolean NOT NULL DEFAULT false,
  fingerprint varchar(64) NOT NULL,
  doc jsonb NOT NULL DEFAULT '{}'::jsonb,
  raw text,
  CONSTRAINT pk_security_events PRIMARY KEY (id, ts)
) PARTITION BY RANGE (ts)
"""),
    ("ix_ts_brin", "CREATE INDEX IF NOT EXISTS ix_security_events_ts_brin "
                   "ON security_events USING brin (ts)"),
    ("ix_org_ts", "CREATE INDEX IF NOT EXISTS ix_security_events_org_ts "
                  "ON security_events (organization_id, ts)"),
    ("ix_src_ip", "CREATE INDEX IF NOT EXISTS ix_security_events_src_ip "
                  "ON security_events (organization_id, src_ip, ts)"),
    ("ix_dst_ip", "CREATE INDEX IF NOT EXISTS ix_security_events_dst_ip "
                  "ON security_events (organization_id, dst_ip, ts)"),
    ("ix_host", "CREATE INDEX IF NOT EXISTS ix_security_events_host "
                "ON security_events (organization_id, host_name, ts)"),
    ("ix_user", "CREATE INDEX IF NOT EXISTS ix_security_events_user "
                "ON security_events (organization_id, user_name, ts)"),
    ("ix_dataset", "CREATE INDEX IF NOT EXISTS ix_security_events_dataset "
                   "ON security_events (organization_id, dataset, ts)"),
    ("rls_enable", "ALTER TABLE security_events ENABLE ROW LEVEL SECURITY"),
    ("rls_force", "ALTER TABLE security_events FORCE ROW LEVEL SECURITY"),
    ("rls_drop", "DROP POLICY IF EXISTS veyrs_tenant_isolation ON security_events"),
    ("rls_policy", f"CREATE POLICY veyrs_tenant_isolation ON security_events "
                   f"USING ({STRICT_POLICY}) WITH CHECK ({STRICT_POLICY})"),
    # Text -> numeric without raising (inlinable SQL, no exception block per row).
    ("fn_try_numeric", r"""
CREATE OR REPLACE FUNCTION veyrs_try_numeric(v text) RETURNS numeric
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
  SELECT CASE WHEN v ~ '^\s*[-+]?([0-9]+(\.[0-9]*)?|\.[0-9]+)([eE][-+]?[0-9]+)?\s*$'
              THEN v::numeric END
$$
"""),
    ("fn_try_inet", """
CREATE OR REPLACE FUNCTION veyrs_try_inet(v text) RETURNS inet
LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE AS $$
BEGIN
  IF v IS NULL OR v !~ '^[0-9A-Fa-f:.]+(/[0-9]{1,3})?$' THEN RETURN NULL; END IF;
  RETURN v::inet;
EXCEPTION WHEN others THEN RETURN NULL;
END $$
"""),
    ("fn_partition", f"""
CREATE OR REPLACE FUNCTION veyrs_security_events_partition(d date) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $fn$
DECLARE
  part text := 'security_events_p' || to_char(d, 'YYYYMMDD');
  lo timestamptz := (d::timestamp AT TIME ZONE 'UTC');
  hi timestamptz := ((d + 1)::timestamp AT TIME ZONE 'UTC');
  pred text := '{_POLICY_SQL}';
BEGIN
  IF to_regclass(part) IS NOT NULL THEN
    RETURN part;
  END IF;
  -- Two workers creating the same day must not race into "already exists".
  PERFORM pg_advisory_xact_lock(hashtext('veyrs_security_events_partition'));
  IF to_regclass(part) IS NOT NULL THEN
    RETURN part;
  END IF;
  EXECUTE format('CREATE TABLE %I PARTITION OF security_events FOR VALUES FROM (%L) TO (%L)',
                 part, lo, hi);
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', part);
  EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', part);
  EXECUTE format('CREATE POLICY veyrs_tenant_isolation ON %I USING (%s) WITH CHECK (%s)',
                 part, pred, pred);
  RETURN part;
END $fn$
"""),
    # SEC-08: owner-only DDL the API's non-owner role needs at run time, so both
    # functions run as their owner (SECURITY DEFINER, pinned search_path).
    ("fn_drop_partition", """
CREATE OR REPLACE FUNCTION veyrs_security_events_drop_partition(part text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $fn$
BEGIN
  IF part !~ '^security_events_p[0-9]{8}$' THEN
    RAISE EXCEPTION 'veyrs: % is not a security_events day partition', part
      USING ERRCODE = 'invalid_parameter_value';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
                 WHERE c.relname = part AND i.inhparent = 'security_events'::regclass) THEN
    RETURN false;
  END IF;
  EXECUTE format('DROP TABLE %I', part);
  RETURN true;
END $fn$
"""),
    ("partitions_initial", """
SELECT veyrs_security_events_partition(((now() AT TIME ZONE 'UTC')::date + i))
FROM generate_series(-1, 7) AS i
"""),
    ("partitions_rls", f"""
DO $$
DECLARE
  r record;
  pred text := '{_POLICY_SQL}';
BEGIN
  FOR r IN SELECT c.relname FROM pg_inherits i
           JOIN pg_class c ON c.oid = i.inhrelid
           JOIN pg_class p ON p.oid = i.inhparent
           WHERE p.relname = 'security_events'
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', r.relname);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', r.relname);
    EXECUTE format('DROP POLICY IF EXISTS veyrs_tenant_isolation ON %I', r.relname);
    EXECUTE format('CREATE POLICY veyrs_tenant_isolation ON %I USING (%s) WITH CHECK (%s)',
                   r.relname, pred, pred);
  END LOOP;
END $$
"""),
]

#: ClickHouse DDL (documented; applied by `veyrs`-independent tooling or by
#: `store_ch.ClickHouseStore.ensure_schema()`). `{db}` is the configured database.
CLICKHOUSE_DDL = """
CREATE TABLE IF NOT EXISTS {db}.security_events (
  id UUID,
  ts DateTime64(3, 'UTC'),
  ingested_at DateTime64(3, 'UTC'),
  organization_id UUID,
  source_id Nullable(UUID),
  dataset LowCardinality(String),
  event_kind LowCardinality(Nullable(String)),
  event_category LowCardinality(Nullable(String)),
  event_type LowCardinality(Nullable(String)),
  event_action Nullable(String),
  event_outcome LowCardinality(Nullable(String)),
  severity UInt8,
  event_count UInt32,
  src_ip Nullable(String),
  src_port Nullable(UInt16),
  src_geo_country LowCardinality(Nullable(String)),
  dst_ip Nullable(String),
  dst_port Nullable(UInt16),
  host_name Nullable(String),
  host_ip Nullable(String),
  asset_id Nullable(UUID),
  user_name Nullable(String),
  user_domain Nullable(String),
  process_name Nullable(String),
  process_command_line Nullable(String),
  process_pid Nullable(Int64),
  parent_process_name Nullable(String),
  parent_process_pid Nullable(Int64),
  file_path Nullable(String),
  file_sha256 Nullable(String),
  url_full Nullable(String),
  url_domain Nullable(String),
  url_path Nullable(String),
  http_method LowCardinality(Nullable(String)),
  http_status_code Nullable(UInt16),
  user_agent Nullable(String),
  network_protocol LowCardinality(Nullable(String)),
  network_bytes Nullable(Int64),
  network_packets Nullable(Int64),
  network_direction LowCardinality(Nullable(String)),
  rule_id Nullable(String),
  rule_name Nullable(String),
  threat_technique_ids Array(String),
  observer_vendor LowCardinality(Nullable(String)),
  observer_product LowCardinality(Nullable(String)),
  observer_name Nullable(String),
  observer_serial Nullable(String),
  message Nullable(String),
  labels String,
  in_maintenance Bool,
  trusted_source Bool,
  fingerprint String,
  doc String,
  raw Nullable(String)
) ENGINE = MergeTree
PARTITION BY toYYYYMMDD(ts)
ORDER BY (organization_id, ts)
TTL toDateTime(ts) + INTERVAL {retention_days} DAY DELETE
"""
