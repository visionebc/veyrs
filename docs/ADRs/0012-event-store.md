---
title: ADR 0012: Security events in partitioned PostgreSQL, ClickHouse optional, Redis Streams buffer, ECS-aligned schema
purpose: Record why the security-event store is a day-partitioned PostgreSQL table by default with ClickHouse as an option, why ingestion is buffered in Redis Streams, and why the event schema follows ECS names.
scope: The events module (backend/veyrs/features/events); checked against its code and tests at 0.45.0.
version: 0.45.0
verified: 2026-11-29
status: Implemented
sources: [backend/veyrs/features/events/schema.py, backend/veyrs/features/events/store/postgres.py, backend/veyrs/features/events/store/clickhouse.py, backend/veyrs/features/events/buffer.py, backend/veyrs/features/events/fields.py, tests/test_mod_events_storage.py, tests/test_mod_events_perf.py]
related: [functional/security-events.md, ADRs/0001-postgres-rls.md, ADRs/0007-stateless-app-nodes.md]
---

# ADR 0012 - Security events: partitioned PostgreSQL by default, ClickHouse optional, Redis Streams buffer, ECS-aligned schema

**Status:** Accepted · **Date:** 2026-11-29

## Context

The SOC modules (detection, Sentinel, UEBA, hunting, XDR, cases) need one
store of normalized security events per tenant, queryable with a pipe
language, fed by HTTP shippers and syslog devices. VEYRS today runs one
PostgreSQL database node shared by two stateless app nodes (ADR 0007) and
isolates tenants with forced RLS (ADR 0001). Most installations ingest well
under a few million events a day; a few will ingest far more.

## Decision

1. **Default store: a PostgreSQL table RANGE-partitioned by day on `ts`.**
   Hot fields are typed columns with BRIN on `ts` and btree indexes led by
   `organization_id`; the full normalized document is JSONB. Retention drops
   whole partitions (instant, no vacuum debt); a tenant with a shorter
   retention has its rows deleted. Tenant isolation is the same forced RLS
   policy as every other table, applied to the parent AND to every partition
   (a partition read by name is its own table). No new service to run, back
   up or secure.
2. **ClickHouse as an option** (`VEYRS_EVENT_STORE=clickhouse`) behind the same
   `EventStore` interface and the same VQL compiler with a second dialect, for
   installations beyond a few million events per day. It has no RLS, so the
   tenant predicate is injected by the compiler into every statement and the
   tenant value is bound by the store from the authenticated principal.
3. **Redis Streams as the ingestion buffer** (one stream per tenant, consumer
   group `ingest`). Redis is already a platform dependency. Receivers stay
   cheap and never wait on the database; workers scale out across nodes;
   unacknowledged entries survive a worker crash and are reclaimed. The stream
   is bounded and writers refuse (HTTP 429) instead of trimming: trimming would
   silently discard unprocessed events.
4. **ECS-aligned field names** (`source.ip`, `event.outcome`, `process.command_line`).
   Analysts and the parsers' source documentation already speak ECS; a VEYRS
   dialect of field names would be one more thing to learn. Only a subset is
   typed and indexed, `event.severity` is VEYRS's 0-100 scale, and VEYRS does
   not claim ECS conformance.

## Alternatives rejected

* **One un-partitioned table.** Retention would be `DELETE` + vacuum on the
  largest table in the database; partitions make expiry a catalogue operation.
* **OpenSearch/Elasticsearch.** A JVM cluster to run and secure, no RLS, and a
  second query language to support; licences of some distributions are not
  compatible with how VEYRS ships.
* **Kafka as the buffer.** Operationally heavy for the volumes in scope; Redis
  Streams give consumer groups and acknowledgement with what is already there.
* **COPY for inserts.** PostgreSQL refuses `COPY FROM` on tables with RLS; a
  single `INSERT ... SELECT FROM unnest(...)` per batch reaches ~3,700 mixed
  events/s per worker (tests/test_mod_events_perf.py), enough for the default.

## Consequences

* `security_events` cannot be an ORM model on `Base.metadata` (`create_all`
  would create it un-partitioned); it is a Core `Table` on a private metadata
  and created by the module's schema steps, which also refuse a stray
  un-partitioned table.
* Partitions must exist before rows arrive: created 7 days ahead by a job and
  on demand for older events.
* On ClickHouse, cross-batch duplicate counts are not updated and VQL lookups
  run in Python as the last command.

## Revisit when

An installation needs more than ~5 million events/day on PostgreSQL, or a
query pattern needs full-text indexing beyond `ILIKE` on `message`.

## Check against 0.45.0

Partitioning, RLS on every partition, cross-tenant isolation through the
parent and by partition name, the ClickHouse tenant injection and the
throughput figure are asserted in `tests/test_mod_events_storage.py` and
`tests/test_mod_events_perf.py`.
