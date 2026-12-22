"""SQLAlchemy 2 ORM schema for the central registry.

Portable across PostgreSQL (production) and SQLite (development/tests):
string UUIDs, JSON columns (JSONB on PostgreSQL) and timezone-aware datetimes that
are always returned in UTC.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    TypeDecorator,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class UTCDateTime(TypeDecorator[datetime]):
    """Timezone-aware datetime stored as UTC; naive values from SQLite get UTC attached."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Any) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("naive datetimes are not allowed; use timezone-aware UTC values")
        return value.astimezone(UTC)

    def process_result_value(self, value: datetime | None, dialect: Any) -> datetime | None:
        if value is None:
            return None
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


JSONType = JSON().with_variant(JSONB(), "postgresql")


def new_id() -> str:
    return str(uuid.uuid4())


def now_utc() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    type_annotation_map = {datetime: UTCDateTime, dict[str, Any]: JSONType, list[Any]: JSONType}


# --------------------------------------------------------------------- sources
class Source(Base):
    __tablename__ = "sources"

    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    name: Mapped[str] = mapped_column(String(300))
    adapter: Mapped[str] = mapped_column(String(50))
    mode: Mapped[str] = mapped_column(String(20), default="ingest")
    scope: Mapped[str] = mapped_column(String(120), default="public")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    reliability: Mapped[str] = mapped_column(String(1), default="F")
    license_spdx: Mapped[str | None] = mapped_column(String(100))
    redistribution: Mapped[str] = mapped_column(String(30), default="unknown")
    license_reviewed: Mapped[bool] = mapped_column(Boolean, default=False)
    tlp: Mapped[str] = mapped_column(String(20), default="clear")
    config_sha256: Mapped[str | None] = mapped_column(String(64))
    fetch_state: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    last_attempt_at: Mapped[datetime | None]
    last_success_at: Mapped[datetime | None]
    last_failure_at: Mapped[datetime | None]
    last_error: Mapped[str | None] = mapped_column(Text)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)
    last_upstream_version: Mapped[str | None] = mapped_column(String(200))
    last_artifact_sha256: Mapped[str | None] = mapped_column(String(64))
    updated_at: Mapped[datetime] = mapped_column(default=now_utc, onupdate=now_utc)


class FetchRun(Base):
    __tablename__ = "fetch_runs"
    __table_args__ = (Index("ix_fetch_runs_source_started", "source_id", "started_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    source_id: Mapped[str] = mapped_column(ForeignKey("sources.id"))
    job: Mapped[str] = mapped_column(String(50), default="ingest")
    started_at: Mapped[datetime] = mapped_column(default=now_utc)
    finished_at: Mapped[datetime | None]
    status: Mapped[str] = mapped_column(String(20), default="running")
    dry_run: Mapped[bool] = mapped_column(Boolean, default=False)
    artifacts: Mapped[int] = mapped_column(Integer, default=0)
    assertions_seen: Mapped[int] = mapped_column(Integer, default=0)
    indicators_new: Mapped[int] = mapped_column(Integer, default=0)
    assertions_updated: Mapped[int] = mapped_column(Integer, default=0)
    assertions_unchanged: Mapped[int] = mapped_column(Integer, default=0)
    rejected: Mapped[int] = mapped_column(Integer, default=0)
    conflicts: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(Text)
    details: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)


class RawArtifactRecord(Base):
    __tablename__ = "raw_artifacts"
    __table_args__ = (UniqueConstraint("source_id", "sha256", name="uq_raw_artifacts_source_sha"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    source_id: Mapped[str] = mapped_column(ForeignKey("sources.id"), index=True)
    run_id: Mapped[str | None] = mapped_column(ForeignKey("fetch_runs.id"))
    name: Mapped[str] = mapped_column(String(500))
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    size: Mapped[int] = mapped_column(Integer)
    media_type: Mapped[str] = mapped_column(String(200))
    storage_path: Mapped[str] = mapped_column(String(1000))
    upstream_url: Mapped[str | None] = mapped_column(String(2000))
    upstream_version: Mapped[str | None] = mapped_column(String(200))
    retrieved_at: Mapped[datetime] = mapped_column(default=now_utc)
    status: Mapped[str] = mapped_column(String(20), default="quarantined")
    rejection_reason: Mapped[str | None] = mapped_column(Text)
    integrity_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    integrity_method: Mapped[str] = mapped_column(String(40), default="none")
    integrity_detail: Mapped[str | None] = mapped_column(Text)


# ------------------------------------------------------------------ indicators
class Indicator(Base):
    """HAIDR's conclusion about one observable within one scope."""

    __tablename__ = "indicators"
    __table_args__ = (
        UniqueConstraint("scope", "observable_type", "value", name="uq_indicators_scope_type_value"),
        Index("ix_indicators_scope_status", "scope", "status"),
        Index("ix_indicators_approval", "approval_status"),
        Index("ix_indicators_tier", "tier"),
        Index("ix_indicators_valid_until", "valid_until"),
        Index("ix_indicators_last_seen", "last_seen"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    scope: Mapped[str] = mapped_column(String(120), default="public")
    observable_type: Mapped[str] = mapped_column(String(30))
    value: Mapped[str] = mapped_column(Text)
    pattern: Mapped[str] = mapped_column(Text)
    name: Mapped[str] = mapped_column(String(500))
    description: Mapped[str | None] = mapped_column(Text)
    stix_id: Mapped[str] = mapped_column(String(80), unique=True)
    stix_created: Mapped[datetime] = mapped_column(default=now_utc)
    stix_modified: Mapped[datetime] = mapped_column(default=now_utc)
    version: Mapped[int] = mapped_column(Integer, default=1)
    frameworks: Mapped[list[Any]] = mapped_column(JSONType, default=list)
    labels: Mapped[list[Any]] = mapped_column(JSONType, default=list)
    attack_techniques: Mapped[list[Any]] = mapped_column(JSONType, default=list)
    severity: Mapped[str | None] = mapped_column(String(20))
    confidence: Mapped[int] = mapped_column(Integer, default=0)
    confidence_rationale: Mapped[list[Any]] = mapped_column(JSONType, default=list)
    tier: Mapped[str] = mapped_column(String(20), default="quarantine")
    flags: Mapped[list[Any]] = mapped_column(JSONType, default=list)
    false_positive_risk: Mapped[str] = mapped_column(String(10), default="medium")
    first_seen: Mapped[datetime | None]
    last_seen: Mapped[datetime | None]
    valid_from: Mapped[datetime] = mapped_column(default=now_utc)
    valid_until: Mapped[datetime | None]
    review_due_at: Mapped[datetime | None]
    status: Mapped[str] = mapped_column(String(20), default="active")
    approval_status: Mapped[str] = mapped_column(String(20), default="pending")
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    revoked_at: Mapped[datetime | None]
    revocation_reason: Mapped[str | None] = mapped_column(Text)
    needs_reconciliation: Mapped[bool] = mapped_column(Boolean, default=False)
    tlp: Mapped[str] = mapped_column(String(20), default="clear")
    redistribution: Mapped[str] = mapped_column(String(30), default="unknown")
    published_hash: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(default=now_utc)
    updated_at: Mapped[datetime] = mapped_column(default=now_utc, onupdate=now_utc)

    assertions: Mapped[list[Assertion]] = relationship(
        back_populates="indicator", cascade="all, delete-orphan"
    )


class Assertion(Base):
    """One source's claim about an indicator, with the original upstream content."""

    __tablename__ = "assertions"
    __table_args__ = (
        UniqueConstraint("source_id", "indicator_id", "upstream_ref", name="uq_assertions_source_ind_ref"),
        Index("ix_assertions_source_ref", "source_id", "upstream_ref"),
        Index("ix_assertions_indicator", "indicator_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    indicator_id: Mapped[str] = mapped_column(ForeignKey("indicators.id", ondelete="CASCADE"))
    source_id: Mapped[str] = mapped_column(ForeignKey("sources.id"))
    artifact_id: Mapped[str | None] = mapped_column(ForeignKey("raw_artifacts.id"))
    upstream_ref: Mapped[str] = mapped_column(String(500))
    upstream_modified: Mapped[datetime | None]
    content_hash: Mapped[str] = mapped_column(String(64))
    raw: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    normalized: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    source_confidence: Mapped[int | None] = mapped_column(Integer)
    severity: Mapped[str | None] = mapped_column(String(20))
    frameworks: Mapped[list[Any]] = mapped_column(JSONType, default=list)
    labels: Mapped[list[Any]] = mapped_column(JSONType, default=list)
    indicator_types: Mapped[list[Any]] = mapped_column(JSONType, default=list)
    evidence: Mapped[list[Any]] = mapped_column(JSONType, default=list)
    evidence_keys: Mapped[list[Any]] = mapped_column(JSONType, default=list)
    asserted_revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    valid_from: Mapped[datetime | None]
    valid_until: Mapped[datetime | None]
    first_seen_at: Mapped[datetime] = mapped_column(default=now_utc)
    last_seen_at: Mapped[datetime] = mapped_column(default=now_utc)
    missing_since: Mapped[datetime | None]
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(default=now_utc)
    updated_at: Mapped[datetime] = mapped_column(default=now_utc, onupdate=now_utc)

    indicator: Mapped[Indicator] = relationship(back_populates="assertions")


class EvidenceLink(Base):
    """Index of original-report keys per assertion (corroboration without echo)."""

    __tablename__ = "evidence_links"

    assertion_id: Mapped[str] = mapped_column(
        ForeignKey("assertions.id", ondelete="CASCADE"), primary_key=True
    )
    evidence_key: Mapped[str] = mapped_column(String(1000), primary_key=True, index=True)
    source_name: Mapped[str | None] = mapped_column(String(300))
    url: Mapped[str | None] = mapped_column(String(2000))


class IndicatorVersion(Base):
    __tablename__ = "indicator_versions"
    __table_args__ = (UniqueConstraint("indicator_id", "version", name="uq_indicator_versions"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    indicator_id: Mapped[str] = mapped_column(ForeignKey("indicators.id", ondelete="CASCADE"), index=True)
    version: Mapped[int] = mapped_column(Integer)
    stix_modified: Mapped[datetime]
    snapshot: Mapped[dict[str, Any]] = mapped_column(JSONType)
    change_reason: Mapped[str] = mapped_column(String(200))
    actor: Mapped[str] = mapped_column(String(200), default="system")
    created_at: Mapped[datetime] = mapped_column(default=now_utc)


class StixObjectRecord(Base):
    """Non-indicator STIX objects (behavioural intelligence)."""

    __tablename__ = "stix_objects"
    __table_args__ = (
        UniqueConstraint("scope", "stix_id", "source_id", name="uq_stix_objects_scope_id_source"),
        Index("ix_stix_objects_type", "stix_type"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    scope: Mapped[str] = mapped_column(String(120), default="public")
    source_id: Mapped[str] = mapped_column(ForeignKey("sources.id"))
    stix_id: Mapped[str] = mapped_column(String(80))
    stix_type: Mapped[str] = mapped_column(String(50))
    name: Mapped[str | None] = mapped_column(String(500))
    stix_modified: Mapped[datetime | None]
    object: Mapped[dict[str, Any]] = mapped_column(JSONType)
    content_hash: Mapped[str] = mapped_column(String(64))
    frameworks: Mapped[list[Any]] = mapped_column(JSONType, default=list)
    tlp: Mapped[str] = mapped_column(String(20), default="clear")
    approval_status: Mapped[str] = mapped_column(String(20), default="pending")
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    first_seen_at: Mapped[datetime] = mapped_column(default=now_utc)
    last_seen_at: Mapped[datetime] = mapped_column(default=now_utc)
    missing_since: Mapped[datetime | None]
    created_at: Mapped[datetime] = mapped_column(default=now_utc)
    updated_at: Mapped[datetime] = mapped_column(default=now_utc, onupdate=now_utc)


class Conflict(Base):
    __tablename__ = "conflicts"
    __table_args__ = (Index("ix_conflicts_status", "status"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    indicator_id: Mapped[str] = mapped_column(ForeignKey("indicators.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(50))
    details: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    status: Mapped[str] = mapped_column(String(20), default="open")
    created_at: Mapped[datetime] = mapped_column(default=now_utc)
    resolved_at: Mapped[datetime | None]
    resolved_by: Mapped[str | None] = mapped_column(String(200))
    resolution: Mapped[str | None] = mapped_column(Text)


class Review(Base):
    __tablename__ = "reviews"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    indicator_id: Mapped[str | None] = mapped_column(
        ForeignKey("indicators.id", ondelete="CASCADE"), index=True
    )
    stix_object_id: Mapped[str | None] = mapped_column(ForeignKey("stix_objects.id", ondelete="CASCADE"))
    decision: Mapped[str] = mapped_column(String(30))
    analyst: Mapped[str] = mapped_column(String(200))
    reason: Mapped[str] = mapped_column(Text)
    previous_state: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    created_at: Mapped[datetime] = mapped_column(default=now_utc)


# ----------------------------------------------------------------- publication
class Publication(Base):
    __tablename__ = "publications"
    __table_args__ = (Index("ix_publications_collection_started", "collection", "started_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    release_id: Mapped[str | None] = mapped_column(String(100))
    collection: Mapped[str] = mapped_column(String(120))
    target: Mapped[str] = mapped_column(String(200))  # "file" or "taxii:<name>"
    status: Mapped[str] = mapped_column(String(20), default="pending")
    dry_run: Mapped[bool] = mapped_column(Boolean, default=False)
    object_count: Mapped[int] = mapped_column(Integer, default=0)
    published_count: Mapped[int] = mapped_column(Integer, default=0)
    failed_count: Mapped[int] = mapped_column(Integer, default=0)
    manifest_sha256: Mapped[str | None] = mapped_column(String(64))
    actor: Mapped[str] = mapped_column(String(200), default="system")
    started_at: Mapped[datetime] = mapped_column(default=now_utc)
    finished_at: Mapped[datetime | None]
    error: Mapped[str | None] = mapped_column(Text)
    details: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)


class PublicationCheckpoint(Base):
    """Per-object publication state; makes TAXII publication idempotent."""

    __tablename__ = "publication_checkpoints"
    __table_args__ = (
        UniqueConstraint("target", "collection", "stix_id", "stix_modified", name="uq_pub_checkpoints"),
        Index("ix_pub_checkpoints_status", "status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    target: Mapped[str] = mapped_column(String(200))
    collection: Mapped[str] = mapped_column(String(120))
    stix_id: Mapped[str] = mapped_column(String(80))
    stix_modified: Mapped[str] = mapped_column(String(40))  # STIX timestamp string, exact
    status: Mapped[str] = mapped_column(String(20), default="pending")  # pending|success|failed
    status_id: Mapped[str | None] = mapped_column(String(100))
    publication_id: Mapped[str | None] = mapped_column(ForeignKey("publications.id"))
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    last_error: Mapped[str | None] = mapped_column(Text)
    updated_at: Mapped[datetime] = mapped_column(default=now_utc, onupdate=now_utc)


# --------------------------------------------------------------- detections
class DetectionRuleRecord(Base):
    __tablename__ = "detection_rules"
    __table_args__ = (UniqueConstraint("rule_id", "version", "platform", name="uq_detection_rules"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    rule_id: Mapped[str] = mapped_column(String(120), index=True)
    version: Mapped[str] = mapped_column(String(40))
    platform: Mapped[str] = mapped_column(String(50))
    rule_format: Mapped[str] = mapped_column(String(30))
    title: Mapped[str] = mapped_column(String(500))
    source: Mapped[str] = mapped_column(String(200))
    source_ref: Mapped[str | None] = mapped_column(String(200))
    sha256: Mapped[str] = mapped_column(String(64))
    frameworks: Mapped[list[Any]] = mapped_column(JSONType, default=list)
    severity: Mapped[str | None] = mapped_column(String(20))
    confidence: Mapped[str | None] = mapped_column(String(20))
    attack_techniques: Mapped[list[Any]] = mapped_column(JSONType, default=list)
    required_telemetry: Mapped[list[Any]] = mapped_column(JSONType, default=list)
    status: Mapped[str] = mapped_column(String(20), default="experimental")
    validation_status: Mapped[str] = mapped_column(String(20), default="unvalidated")
    test_results: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    license: Mapped[str | None] = mapped_column(String(100))
    path: Mapped[str | None] = mapped_column(String(1000))
    last_update: Mapped[datetime] = mapped_column(default=now_utc)
    meta: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)


# -------------------------------------------------------------- operations
class JobRun(Base):
    __tablename__ = "job_runs"
    __table_args__ = (Index("ix_job_runs_job_started", "job", "started_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    job: Mapped[str] = mapped_column(String(50))
    started_at: Mapped[datetime] = mapped_column(default=now_utc)
    finished_at: Mapped[datetime | None]
    status: Mapped[str] = mapped_column(String(20), default="running")  # running|success|failed|skipped
    details: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    error: Mapped[str | None] = mapped_column(Text)


class AuditLog(Base):
    """Append-only, hash-chained audit trail (see governance.audit)."""

    __tablename__ = "audit_log"
    __table_args__ = (Index("ix_audit_entity", "entity_type", "entity_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    at: Mapped[datetime] = mapped_column(default=now_utc, index=True)
    actor: Mapped[str] = mapped_column(String(200))
    action: Mapped[str] = mapped_column(String(100))
    entity_type: Mapped[str] = mapped_column(String(50))
    entity_id: Mapped[str | None] = mapped_column(String(200))
    details: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64))
    entry_hash: Mapped[str] = mapped_column(String(64), unique=True)
