"""SQLAlchemy ORM definitions for NetPulse's 7-table PostgreSQL metadata schema."""

from datetime import datetime, timezone
import uuid

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.dialects.postgresql import INET, JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    """Base class for all PostgreSQL ORM models."""


class CaptureSession(Base):
    """Represents a live capture, offline .pcap replay, or explicit sample-data session."""

    __tablename__ = "capture_sessions"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    mode: Mapped[str] = mapped_column(String(24), nullable=False)  # live | pcap_replay | sample
    is_sample: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    interface_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    interface_description: Mapped[str | None] = mapped_column(String(255), nullable=True)
    bpf_filter: Mapped[str | None] = mapped_column(String(255), nullable=True)
    source_file: Mapped[str | None] = mapped_column(String(255), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="running")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now, index=True)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    total_packets: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    total_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    metrics_1s: Mapped[list["TrafficMetric1s"]] = relationship(
        back_populates="session", cascade="all, delete-orphan"
    )
    metrics_1m: Mapped[list["TrafficMetric1m"]] = relationship(
        back_populates="session", cascade="all, delete-orphan"
    )
    endpoint_stats: Mapped[list["EndpointStat"]] = relationship(
        back_populates="session", cascade="all, delete-orphan"
    )
    anomaly_alerts: Mapped[list["AnomalyAlert"]] = relationship(back_populates="session")


class TrafficMetric1s(Base):
    """1-second aggregated packet and protocol counters (metadata only)."""

    __tablename__ = "traffic_metrics_1s"
    __table_args__ = (
        Index("ix_traffic_metrics_1s_session_time", "session_id", "bucket_time"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    session_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("capture_sessions.id", ondelete="CASCADE"), nullable=False
    )
    bucket_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    is_sample: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    packet_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    byte_count: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    tcp_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    udp_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    dns_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    icmp_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    other_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    syn_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    rst_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    http_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    https_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    unique_src_ips: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    unique_dst_ips: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    session: Mapped[CaptureSession] = relationship(back_populates="metrics_1s")


class TrafficMetric1m(Base):
    """1-minute rolled-up traffic telemetry for historical analytics."""

    __tablename__ = "traffic_metrics_1m"
    __table_args__ = (
        # Unique so the 1-minute rollup can be safely re-run (upsert)
        Index("ix_traffic_metrics_1m_session_time", "session_id", "bucket_time", unique=True),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    session_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("capture_sessions.id", ondelete="CASCADE"), nullable=False
    )
    bucket_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    is_sample: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    packet_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    byte_count: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    tcp_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    udp_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    dns_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    icmp_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    other_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    syn_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    rst_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    http_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    https_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    unique_src_ips: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    unique_dst_ips: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    avg_pps: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    peak_pps: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    avg_bps: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    peak_bps: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)

    session: Mapped[CaptureSession] = relationship(back_populates="metrics_1m")


class EndpointStat(Base):
    """Windowed 5-tuple / endpoint metadata without sensitive payloads."""

    __tablename__ = "endpoint_stats"
    __table_args__ = (
        Index("ix_endpoint_stats_session_window", "session_id", "window_start"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    session_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("capture_sessions.id", ondelete="CASCADE"), nullable=False
    )
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    is_sample: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    src_ip: Mapped[str] = mapped_column(INET, nullable=False, index=True)
    dst_ip: Mapped[str] = mapped_column(INET, nullable=False, index=True)
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str] = mapped_column(String(16), nullable=False)
    packet_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    byte_count: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    unique_dst_ports: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    session: Mapped[CaptureSession] = relationship(back_populates="endpoint_stats")


class HealthCheck(Base):
    """Active network latency, packet loss, and target availability logs."""

    __tablename__ = "health_checks"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now, index=True)
    target_name: Mapped[str] = mapped_column(String(120), nullable=False)
    target_host: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    probe_type: Mapped[str] = mapped_column(String(16), nullable=False)
    rtt_min_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    rtt_avg_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    rtt_max_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    jitter_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    packet_loss_pct: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    status: Mapped[str] = mapped_column(String(24), nullable=False)


class AnomalyAlert(Base):
    """Rule-based and ML behavioral anomaly indicators."""

    __tablename__ = "anomaly_alerts"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    session_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("capture_sessions.id", ondelete="SET NULL"), nullable=True
    )
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now, index=True)
    is_sample: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    detector_type: Mapped[str] = mapped_column(String(32), nullable=False)
    rule_or_model_name: Mapped[str] = mapped_column(String(100), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    score: Mapped[float | None] = mapped_column(Float, nullable=True)
    source_ip: Mapped[str | None] = mapped_column(INET, nullable=True, index=True)
    summary: Mapped[str] = mapped_column(String(255), nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    metrics_snapshot: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="open", index=True)

    session: Mapped[CaptureSession | None] = relationship(back_populates="anomaly_alerts")


class MLModelRecord(Base):
    """Tracks trained Isolation Forest models and baseline windows."""

    __tablename__ = "ml_models"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    version: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    artifact_path: Mapped[str] = mapped_column(String(255), nullable=False)
    trained_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)
    training_window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    training_window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    sample_count: Mapped[int] = mapped_column(Integer, nullable=False)
    contamination: Mapped[float] = mapped_column(Float, nullable=False)
    feature_names: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
