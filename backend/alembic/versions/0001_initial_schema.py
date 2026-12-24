"""Initial 7-table NetPulse PostgreSQL schema.

Revision ID: 0001_initial_schema
Revises: None
Create Date: 2026-12-16
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial_schema"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Create the approved 7-table schema with indexes and relationships."""
    op.create_table(
        "capture_sessions",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("mode", sa.String(length=24), nullable=False),
        sa.Column("is_sample", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("interface_name", sa.String(length=255), nullable=True),
        sa.Column("interface_description", sa.String(length=255), nullable=True),
        sa.Column("bpf_filter", sa.String(length=255), nullable=True),
        sa.Column("source_file", sa.String(length=255), nullable=True),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="running"),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("total_packets", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("total_bytes", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("error_message", sa.Text(), nullable=True),
    )
    op.create_index("ix_capture_sessions_is_sample", "capture_sessions", ["is_sample"])
    op.create_index("ix_capture_sessions_started_at", "capture_sessions", ["started_at"])

    op.create_table(
        "traffic_metrics_1s",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True, nullable=False),
        sa.Column(
            "session_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("capture_sessions.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("bucket_time", sa.DateTime(timezone=True), nullable=False),
        sa.Column("is_sample", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("packet_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("byte_count", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("tcp_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("udp_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("dns_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("icmp_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("other_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("syn_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("unique_src_ips", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("unique_dst_ips", sa.Integer(), nullable=False, server_default="0"),
    )
    op.create_index("ix_traffic_metrics_1s_bucket_time", "traffic_metrics_1s", ["bucket_time"])
    op.create_index("ix_traffic_metrics_1s_is_sample", "traffic_metrics_1s", ["is_sample"])
    op.create_index(
        "ix_traffic_metrics_1s_session_time", "traffic_metrics_1s", ["session_id", "bucket_time"]
    )

    op.create_table(
        "traffic_metrics_1m",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True, nullable=False),
        sa.Column(
            "session_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("capture_sessions.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("bucket_time", sa.DateTime(timezone=True), nullable=False),
        sa.Column("is_sample", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("packet_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("byte_count", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("tcp_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("udp_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("dns_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("icmp_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("other_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("syn_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("unique_src_ips", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("unique_dst_ips", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("avg_pps", sa.Float(), nullable=False, server_default="0"),
        sa.Column("peak_pps", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("avg_bps", sa.Float(), nullable=False, server_default="0"),
        sa.Column("peak_bps", sa.BigInteger(), nullable=False, server_default="0"),
    )
    op.create_index("ix_traffic_metrics_1m_bucket_time", "traffic_metrics_1m", ["bucket_time"])
    op.create_index("ix_traffic_metrics_1m_is_sample", "traffic_metrics_1m", ["is_sample"])
    op.create_index(
        "ix_traffic_metrics_1m_session_time", "traffic_metrics_1m", ["session_id", "bucket_time"]
    )

    op.create_table(
        "endpoint_stats",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True, nullable=False),
        sa.Column(
            "session_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("capture_sessions.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("is_sample", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("src_ip", postgresql.INET(), nullable=False),
        sa.Column("dst_ip", postgresql.INET(), nullable=False),
        sa.Column("src_port", sa.Integer(), nullable=True),
        sa.Column("dst_port", sa.Integer(), nullable=True),
        sa.Column("protocol", sa.String(length=16), nullable=False),
        sa.Column("packet_count", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("byte_count", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("unique_dst_ports", sa.Integer(), nullable=False, server_default="0"),
    )
    op.create_index("ix_endpoint_stats_window_start", "endpoint_stats", ["window_start"])
    op.create_index("ix_endpoint_stats_is_sample", "endpoint_stats", ["is_sample"])
    op.create_index("ix_endpoint_stats_src_ip", "endpoint_stats", ["src_ip"])
    op.create_index("ix_endpoint_stats_dst_ip", "endpoint_stats", ["dst_ip"])
    op.create_index(
        "ix_endpoint_stats_session_window", "endpoint_stats", ["session_id", "window_start"]
    )

    op.create_table(
        "health_checks",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True, nullable=False),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("target_name", sa.String(length=120), nullable=False),
        sa.Column("target_host", sa.String(length=255), nullable=False),
        sa.Column("probe_type", sa.String(length=16), nullable=False),
        sa.Column("rtt_min_ms", sa.Float(), nullable=True),
        sa.Column("rtt_avg_ms", sa.Float(), nullable=True),
        sa.Column("rtt_max_ms", sa.Float(), nullable=True),
        sa.Column("packet_loss_pct", sa.Float(), nullable=False, server_default="0"),
        sa.Column("status", sa.String(length=24), nullable=False),
    )
    op.create_index("ix_health_checks_checked_at", "health_checks", ["checked_at"])
    op.create_index("ix_health_checks_target_host", "health_checks", ["target_host"])

    op.create_table(
        "anomaly_alerts",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "session_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("capture_sessions.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("is_sample", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("detector_type", sa.String(length=32), nullable=False),
        sa.Column("rule_or_model_name", sa.String(length=100), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("score", sa.Float(), nullable=True),
        sa.Column("source_ip", postgresql.INET(), nullable=True),
        sa.Column("summary", sa.String(length=255), nullable=False),
        sa.Column("explanation", sa.Text(), nullable=False),
        sa.Column("metrics_snapshot", postgresql.JSONB(), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="open"),
    )
    op.create_index("ix_anomaly_alerts_detected_at", "anomaly_alerts", ["detected_at"])
    op.create_index("ix_anomaly_alerts_is_sample", "anomaly_alerts", ["is_sample"])
    op.create_index("ix_anomaly_alerts_severity", "anomaly_alerts", ["severity"])
    op.create_index("ix_anomaly_alerts_source_ip", "anomaly_alerts", ["source_ip"])
    op.create_index("ix_anomaly_alerts_status", "anomaly_alerts", ["status"])

    op.create_table(
        "ml_models",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("version", sa.String(length=64), nullable=False, unique=True),
        sa.Column("artifact_path", sa.String(length=255), nullable=False),
        sa.Column("trained_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("training_window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("training_window_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("sample_count", sa.Integer(), nullable=False),
        sa.Column("contamination", sa.Float(), nullable=False),
        sa.Column("feature_names", postgresql.JSONB(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("false")),
    )
    op.create_index("ix_ml_models_is_active", "ml_models", ["is_active"])


def downgrade() -> None:
    """Drop all 7 tables in reverse dependency order."""
    op.drop_table("ml_models")
    op.drop_table("anomaly_alerts")
    op.drop_table("health_checks")
    op.drop_table("endpoint_stats")
    op.drop_table("traffic_metrics_1m")
    op.drop_table("traffic_metrics_1s")
    op.drop_table("capture_sessions")
