"""Add HTTP/HTTPS/RST counters, probe jitter, and a unique rollup key.

Revision ID: 0002_analytics_columns
Revises: 0001_initial_schema
Create Date: 2026-12-24
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0002_analytics_columns"
down_revision: Union[str, Sequence[str], None] = "0001_initial_schema"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_TABLES = ("traffic_metrics_1s", "traffic_metrics_1m")
_COUNTERS = ("rst_count", "http_count", "https_count")


def upgrade() -> None:
    for table in _TABLES:
        for column in _COUNTERS:
            op.add_column(table, sa.Column(column, sa.Integer(), nullable=False, server_default="0"))
    op.add_column("health_checks", sa.Column("jitter_ms", sa.Float(), nullable=True))
    op.drop_index("ix_traffic_metrics_1m_session_time", table_name="traffic_metrics_1m")
    op.create_index(
        "ix_traffic_metrics_1m_session_time",
        "traffic_metrics_1m",
        ["session_id", "bucket_time"],
        unique=True,
    )


def downgrade() -> None:
    op.drop_index("ix_traffic_metrics_1m_session_time", table_name="traffic_metrics_1m")
    op.create_index(
        "ix_traffic_metrics_1m_session_time", "traffic_metrics_1m", ["session_id", "bucket_time"]
    )
    op.drop_column("health_checks", "jitter_ms")
    for table in _TABLES:
        for column in _COUNTERS:
            op.drop_column(table, column)
