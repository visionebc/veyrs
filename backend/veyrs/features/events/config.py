"""Installation-level settings of the security-events module (VEYRS_* env).

Kept in the module rather than in `veyrs.config` so the module owns its
configuration surface. Per-tenant settings (retention, RBA half-life, query
limits) live in the `event_settings` table (`service.get_settings`).
"""
from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from ...config import ENV_FILE


class EventsSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VEYRS_", env_file=ENV_FILE, extra="ignore",
                                      case_sensitive=False)

    #: Where events are stored: `postgres` (partitioned table, default) or
    #: `clickhouse` (HTTP interface; see docs/functional/security-events.md).
    event_store: Literal["postgres", "clickhouse"] = "postgres"
    clickhouse_url: str = ""
    clickhouse_database: str = "veyrs"
    clickhouse_user: str = "default"
    #: Path to a 0600 file holding the ClickHouse password (never the value).
    clickhouse_password_file: str = ""
    clickhouse_timeout: float = 30.0
    clickhouse_verify_tls: bool = True

    # --- installation caps
    #: Longest any tenant may keep events; partitions older than this are dropped.
    events_retention_days: int = Field(default=30, ge=1, le=3650)
    #: Day partitions created ahead of today.
    events_partitions_ahead: int = Field(default=7, ge=1, le=60)
    #: Events stamped further in the future than this are clamped to the receive time.
    events_max_future_skew_seconds: int = Field(default=86400, ge=60)
    #: Truncation of the stored `raw` record (bytes of UTF-8).
    events_raw_max_bytes: int = Field(default=8192, ge=256, le=1_048_576)

    # --- HTTP ingestion
    events_ingest_max_bytes: int = Field(default=10 * 1024 * 1024, ge=1024)
    events_ingest_max_records: int = Field(default=20000, ge=1)

    # --- Redis Streams buffer
    #: Max entries per tenant stream (one entry carries up to `events_entry_records`).
    events_stream_maxlen: int = Field(default=20000, ge=10)
    #: Redis memory one tenant's stream may use. shortcut: checked before each write,
    #: so one request (`events_ingest_max_bytes`) can overshoot it; the budget is per
    #: tenant, not for all of them together. Add a total when many tenants share a Redis.
    events_stream_max_bytes: int = Field(default=256 * 1024 * 1024, ge=1_048_576)
    events_entry_records: int = Field(default=500, ge=1, le=5000)
    #: Seconds a client is told to wait when the stream is full (429 Retry-After).
    events_retry_after_seconds: int = Field(default=5, ge=1)

    # --- worker
    events_worker_batch: int = Field(default=2000, ge=1)
    events_worker_block_ms: int = Field(default=2000, ge=10)
    #: A pending entry idle this long is reclaimed from a dead consumer.
    events_worker_reclaim_ms: int = Field(default=60000, ge=1000)

    # --- syslog receiver
    syslog_port: int = Field(default=5514, ge=1, le=65535)
    #: Bind address. The control on who may send is the sender -> source
    #: mapping (unknown senders are dropped), not the bind address.
    syslog_bind: str = "0.0.0.0"
    syslog_max_message_bytes: int = Field(default=65536, ge=480)
    syslog_tcp_max_connections: int = Field(default=512, ge=1)
    #: Seconds between reloads of the sender map.
    syslog_refresh_seconds: int = Field(default=30, ge=1)

    # --- query
    #: Bound on rows a subsearch (join) may return.
    vql_subsearch_max_rows: int = Field(default=10000, ge=1)
    vql_hard_max_rows: int = Field(default=50000, ge=1)


@lru_cache(maxsize=1)
def events_settings() -> EventsSettings:
    return EventsSettings()


def reload() -> EventsSettings:
    events_settings.cache_clear()
    return events_settings()
