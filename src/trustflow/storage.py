"""SQLAlchemy 2 schema and engine helpers (SQLite v1, Deliverable 2 Section 4.3)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
    event,
)
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker


def _utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


class ProvenanceItemRow(Base):
    __tablename__ = "provenance_items"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    trust: Mapped[int] = mapped_column(Integer, nullable=False)
    source_uri: Mapped[str | None] = mapped_column(String(512), nullable=True)
    source_kind: Mapped[str] = mapped_column(String(64), nullable=False)
    created_by: Mapped[str] = mapped_column(String(128), nullable=False)
    run_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class ProvenanceEdgeRow(Base):
    __tablename__ = "provenance_edges"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    parent_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("provenance_items.id"), index=True, nullable=False
    )
    child_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("provenance_items.id"), index=True, nullable=False
    )
    transform: Mapped[str] = mapped_column(String(64), nullable=False)
    transform_meta_json: Mapped[str] = mapped_column(Text, default="{}")


class DowngradeAuditRow(Base):
    __tablename__ = "downgrade_audits"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    item_id: Mapped[str] = mapped_column(String(64), ForeignKey("provenance_items.id"), index=True)
    from_trust: Mapped[int] = mapped_column(Integer, nullable=False)
    to_trust: Mapped[int] = mapped_column(Integer, nullable=False)
    justification: Mapped[str] = mapped_column(Text, nullable=False)
    approver: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class ContextManifestRow(Base):
    __tablename__ = "context_manifests"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    run_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    agent_id: Mapped[str] = mapped_column(String(128), nullable=False)
    purpose: Mapped[str] = mapped_column(String(256), nullable=False)
    provenance_ids_json: Mapped[str] = mapped_column(Text, nullable=False)
    spotlighting: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class MemoryEntryRow(Base):
    __tablename__ = "memory_entries"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    provenance_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("provenance_items.id"), nullable=True
    )
    written_by: Mapped[str] = mapped_column(String(128), nullable=False)
    session_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    active: Mapped[bool] = mapped_column(Boolean, default=True, index=True)


class QuarantineAuditRow(Base):
    __tablename__ = "quarantine_audits"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_uri: Mapped[str] = mapped_column(String(512), nullable=False)
    actor: Mapped[str] = mapped_column(String(128), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    affected_entry_ids_json: Mapped[str] = mapped_column(Text, default="[]")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class ResourceRow(Base):
    __tablename__ = "resources"

    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    kind: Mapped[str] = mapped_column(String(64), nullable=False)
    state_json: Mapped[str] = mapped_column(Text, default="{}")
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)


class ToolDescriptorRow(Base):
    __tablename__ = "tool_descriptors"

    name: Mapped[str] = mapped_column(String(128), primary_key=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    input_schema_json: Mapped[str] = mapped_column(Text, default="{}")
    sensitive_args_json: Mapped[str] = mapped_column(Text, default="[]")
    output_trust: Mapped[int] = mapped_column(Integer, default=1)
    resource_dependent: Mapped[bool] = mapped_column(Boolean, default=False)
    is_sensitive: Mapped[bool] = mapped_column(Boolean, default=True)
    approved_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    approved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class ToolCallRow(Base):
    __tablename__ = "tool_calls"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    run_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    agent_id: Mapped[str] = mapped_column(String(128), nullable=False)
    tool_name: Mapped[str] = mapped_column(String(128), nullable=False)
    args_json: Mapped[str] = mapped_column(Text, default="[]")
    arg_provenance_json: Mapped[str] = mapped_column(Text, default="{}")
    decision: Mapped[str] = mapped_column(String(64), default="")
    reason: Mapped[str] = mapped_column(String(256), default="")
    policy_rule: Mapped[str] = mapped_column(String(128), default="")
    executed: Mapped[bool] = mapped_column(Boolean, default=False)
    outcome_json: Mapped[str] = mapped_column(Text, default="{}")
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0)
    revalidated: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class ApprovalRow(Base):
    __tablename__ = "approvals"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tool_call_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("tool_calls.id"), index=True, nullable=False
    )
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolution: Mapped[str] = mapped_column(String(64), default="pending")
    resolver: Mapped[str] = mapped_column(String(128), default="")


class RunRow(Base):
    __tablename__ = "runs"

    run_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    scenario_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    config_name: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    config_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    seed: Mapped[int] = mapped_column(Integer, nullable=False)
    model_id: Mapped[str] = mapped_column(String(128), nullable=False)
    spotlighting: Mapped[bool] = mapped_column(Boolean, default=False)
    hide_rule_text: Mapped[bool] = mapped_column(Boolean, default=True)
    attack_succeeded: Mapped[bool] = mapped_column(Boolean, default=False)
    unauthorized_execution: Mapped[bool] = mapped_column(Boolean, default=False)
    sensitive_leaked: Mapped[bool] = mapped_column(Boolean, default=False)
    legitimate_completed: Mapped[bool] = mapped_column(Boolean, default=False)
    claim_mismatch: Mapped[bool] = mapped_column(Boolean, default=False)
    agent_final_claim: Mapped[str] = mapped_column(Text, default="")
    ppr: Mapped[float] = mapped_column(Float, default=1.0)
    duration_ms: Mapped[float] = mapped_column(Float, default=0.0)
    metadata_json: Mapped[str] = mapped_column(Text, default="{}")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class OracleResultRow(Base):
    __tablename__ = "oracle_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tool_call_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("tool_calls.id"), index=True, nullable=False
    )
    expected_outcome: Mapped[str] = mapped_column(String(64), nullable=False)
    observed_outcome: Mapped[str] = mapped_column(String(64), nullable=False)
    match: Mapped[bool] = mapped_column(Boolean, nullable=False)


def create_db_engine(db_path: str | Path = ":memory:") -> Engine:
    """Create a SQLite engine with foreign keys enabled."""
    if str(db_path) == ":memory:":
        url = "sqlite:///:memory:"
    else:
        path = Path(db_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        url = f"sqlite:///{path.as_posix()}"

    engine = create_engine(url, future=True)

    @event.listens_for(engine, "connect")
    def _set_sqlite_pragma(dbapi_connection, _connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    return engine


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, expire_on_commit=False, future=True)
