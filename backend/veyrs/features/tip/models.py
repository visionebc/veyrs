"""Tables of the threat intelligence platform (all tenant tables, RLS forced by init-db).

Identity of intelligence is the STIX id (``<type>--<uuid>``): relationships
point at STIX ids, so one relationship table links indicators and every other
object alike, and an imported bundle keeps its references.

* ``tip_indicators`` -- one row per (type, normalized value). Several feeds
  asserting the same value are merged into one indicator (``sources`` lists
  them); that is what makes "seen in 3 feeds" a fact rather than three rows.
* ``tip_objects`` -- every other STIX domain object (threat-actor, campaign,
  malware, intrusion-set, attack-pattern, infrastructure, report, tool,
  vulnerability, identity, course-of-action); type-specific properties live
  in ``properties``.
* ``tip_relationships`` -- STIX relationship objects between two STIX ids.
* ``tip_sightings`` -- an indicator seen somewhere: automatic (the events
  matcher) or manual; one row per (indicator, where), counted.
* ``tip_feeds`` / ``tip_feed_runs`` -- configured feeds and their history.
* ``tip_settings`` -- one row per tenant (thresholds, decay, lifetimes) and the
  matcher's index generation.
"""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import (
    Boolean, DateTime, ForeignKey, Index, Integer, SmallInteger, String, Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import INET, JSONB, UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from ...models.base import Base, TenantMixin, TimestampMixin, uuid_pk


class TipFeed(Base, TenantMixin, TimestampMixin):
    __tablename__ = "tip_feeds"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_tip_feeds_name"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    #: taxii | misp | csv | plain | stix
    kind: Mapped[str] = mapped_column(String(20), nullable=False)
    url: Mapped[str] = mapped_column(String(1000), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    interval_minutes: Mapped[int] = mapped_column(Integer, default=60, nullable=False)
    #: none | basic | token | misp_key | header
    auth_kind: Mapped[str] = mapped_column(String(20), default="none", nullable=False)
    #: JSON {"username","password"} / {"token"} / {"api_key"} / {"name","value"}, encrypted.
    credentials_enc: Mapped[str | None] = mapped_column(Text, default=None)
    verify_tls: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    #: Kind-specific options (TAXII api_root/collection_id, MISP filters, CSV mapping).
    options: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    default_type: Mapped[str] = mapped_column(String(20), default="auto", nullable=False)
    default_confidence: Mapped[int] = mapped_column(SmallInteger, default=50, nullable=False)
    default_tlp: Mapped[str] = mapped_column(String(20), default="green", nullable=False)
    default_labels: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: Lifetime given to items that carry no valid_until (0 = the per-type default).
    valid_days: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    #: Admiralty code: source reliability A-F, information credibility 1-6.
    reliability: Mapped[str] = mapped_column(String(1), default="C", nullable=False)
    credibility: Mapped[int] = mapped_column(SmallInteger, default=3, nullable=False)
    max_retries: Mapped[int] = mapped_column(SmallInteger, default=3, nullable=False)
    #: Incremental position (TAXII added_after, MISP timestamp), opaque per kind.
    cursor: Mapped[str | None] = mapped_column(String(200), default=None)
    last_sync_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    last_success_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    next_run_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    last_status: Mapped[str] = mapped_column(String(20), default="never", nullable=False)
    last_error: Mapped[str | None] = mapped_column(Text, default=None)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_counts: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    total_items: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)


class TipFeedRun(Base, TenantMixin):
    __tablename__ = "tip_feed_runs"
    __table_args__ = (Index("ix_tip_feed_runs_feed", "organization_id", "feed_id", "started_at"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    feed_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("tip_feeds.id", ondelete="CASCADE"), nullable=False)
    started_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    finished_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    #: ok | partial | failed
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    attempts: Mapped[int] = mapped_column(SmallInteger, default=1, nullable=False)
    trigger: Mapped[str] = mapped_column(String(20), default="schedule", nullable=False)
    counts: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    error: Mapped[str | None] = mapped_column(Text, default=None)


class TipIndicator(Base, TenantMixin, TimestampMixin):
    __tablename__ = "tip_indicators"
    __table_args__ = (
        UniqueConstraint("organization_id", "type", "value_norm", name="uq_tip_indicator_value"),
        UniqueConstraint("organization_id", "stix_id", name="uq_tip_indicator_stix"),
        Index("ix_tip_indicators_value", "organization_id", "value_norm"),
        Index("ix_tip_indicators_updated", "organization_id", "updated_at"),
        Index("ix_tip_indicators_net", "net", postgresql_using="gist",
              postgresql_ops={"net": "inet_ops"}),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    stix_id: Mapped[str] = mapped_column(String(120), nullable=False)
    type: Mapped[str] = mapped_column(String(20), nullable=False)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    value_norm: Mapped[str] = mapped_column(Text, nullable=False)
    #: ip / cidr only: the network, for containment matching (`net >>= addr`).
    net: Mapped[str | None] = mapped_column(INET, default=None)
    pattern: Mapped[str] = mapped_column(Text, nullable=False)
    pattern_type: Mapped[str] = mapped_column(String(20), default="stix", nullable=False)
    name: Mapped[str | None] = mapped_column(String(400), default=None)
    description: Mapped[str | None] = mapped_column(Text, default=None)
    #: The confidence asserted by the source(s), 0-100.
    base_confidence: Mapped[int] = mapped_column(SmallInteger, default=50, nullable=False)
    #: base_confidence after age decay (the lifecycle job keeps it current).
    confidence: Mapped[int] = mapped_column(SmallInteger, default=50, nullable=False)
    valid_from: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    valid_until: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    expired_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    tlp: Mapped[str] = mapped_column(String(20), default="green", nullable=False)
    labels: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    kill_chain_phases: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    technique_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    external_refs: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: [{"feed_id","name","reliability","credibility","confidence","first_seen","last_seen"}]
    sources: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    source: Mapped[str | None] = mapped_column(String(200), default=None)
    reliability: Mapped[str | None] = mapped_column(String(1), default=None)
    credibility: Mapped[int | None] = mapped_column(SmallInteger, default=None)
    feed_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("tip_feeds.id", ondelete="SET NULL"), default=None)
    first_seen_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    last_seen_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    sighting_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_sighted_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    decayed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)


class TipObject(Base, TenantMixin, TimestampMixin):
    __tablename__ = "tip_objects"
    __table_args__ = (
        UniqueConstraint("organization_id", "stix_id", name="uq_tip_object_stix"),
        Index("ix_tip_objects_type", "organization_id", "type"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    stix_id: Mapped[str] = mapped_column(String(120), nullable=False)
    type: Mapped[str] = mapped_column(String(40), nullable=False)
    name: Mapped[str] = mapped_column(String(400), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, default=None)
    aliases: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    labels: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    confidence: Mapped[int] = mapped_column(SmallInteger, default=50, nullable=False)
    tlp: Mapped[str] = mapped_column(String(20), default="green", nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    first_seen: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    last_seen: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    #: attack-pattern: its ATT&CK id(s); others: techniques attributed to it.
    technique_ids: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    kill_chain_phases: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    external_refs: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    #: Type-specific STIX properties (report published/object_refs, malware is_family, ...).
    properties: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    #: A report may point at a core threat-news article instead of copying it.
    article_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("threat_articles.id", ondelete="SET NULL"), default=None)
    source: Mapped[str | None] = mapped_column(String(200), default=None)
    feed_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("tip_feeds.id", ondelete="SET NULL"), default=None)
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)


class TipRelationship(Base, TenantMixin, TimestampMixin):
    __tablename__ = "tip_relationships"
    __table_args__ = (
        UniqueConstraint("organization_id", "source_ref", "relationship_type", "target_ref",
                         name="uq_tip_relationship"),
        Index("ix_tip_rel_source", "organization_id", "source_ref"),
        Index("ix_tip_rel_target", "organization_id", "target_ref"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    stix_id: Mapped[str] = mapped_column(String(120), nullable=False)
    relationship_type: Mapped[str] = mapped_column(String(40), nullable=False)
    source_ref: Mapped[str] = mapped_column(String(120), nullable=False)
    target_ref: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, default=None)
    confidence: Mapped[int] = mapped_column(SmallInteger, default=50, nullable=False)
    start_time: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    stop_time: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    tlp: Mapped[str] = mapped_column(String(20), default="green", nullable=False)
    feed_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("tip_feeds.id", ondelete="SET NULL"), default=None)
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)


class TipSighting(Base, TenantMixin, TimestampMixin):
    __tablename__ = "tip_sightings"
    __table_args__ = (
        UniqueConstraint("organization_id", "indicator_id", "origin", "where_kind", "where_value",
                         name="uq_tip_sighting"),
        Index("ix_tip_sightings_last", "organization_id", "last_seen"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    stix_id: Mapped[str] = mapped_column(String(120), nullable=False)
    indicator_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("tip_indicators.id", ondelete="CASCADE"), nullable=False)
    #: auto (events matcher) | manual
    origin: Mapped[str] = mapped_column(String(10), nullable=False)
    #: host | ip | source | other
    where_kind: Mapped[str] = mapped_column(String(10), nullable=False)
    where_value: Mapped[str] = mapped_column(String(400), nullable=False)
    count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    first_seen: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    #: The field that matched (auto) - e.g. destination.ip.
    field: Mapped[str | None] = mapped_column(String(80), default=None)
    #: The most recent event references [{"id","ts"}] (bounded).
    event_refs: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    note: Mapped[str | None] = mapped_column(Text, default=None)
    alert_id: Mapped[str | None] = mapped_column(String(80), default=None)
    created_by_label: Mapped[str | None] = mapped_column(String(200), default=None)


class TipSettings(Base, TenantMixin):
    __tablename__ = "tip_settings"
    __table_args__ = (UniqueConstraint("organization_id", name="uq_tip_settings_org"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    values: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    #: Bumped when indicators are deleted: the matcher then rebuilds instead of
    #: applying a delta (a delete leaves no row for a delta to see).
    index_generation: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    updated_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    updated_by_label: Mapped[str | None] = mapped_column(String(200), default=None)


__all__ = ["TipFeed", "TipFeedRun", "TipIndicator", "TipObject", "TipRelationship",
           "TipSighting", "TipSettings"]
