"""Configurable PostgreSQL retention policy enforcement to prevent uncontrolled growth."""

from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.db.models import (
    AnomalyAlert,
    CaptureSession,
    EndpointStat,
    HealthCheck,
    TrafficMetric1m,
    TrafficMetric1s,
)


async def enforce_retention_policy(
    db: AsyncSession,
    settings: Settings,
    *,
    now: datetime | None = None,
) -> dict[str, int]:
    """Delete expired records according to configured RETENTION_*_DAYS settings."""
    ref_time = now or datetime.now(timezone.utc)

    rules = [
        ("traffic_metrics_1s", TrafficMetric1s, TrafficMetric1s.bucket_time, settings.retention_metrics_1s_days),
        ("traffic_metrics_1m", TrafficMetric1m, TrafficMetric1m.bucket_time, settings.retention_metrics_1m_days),
        ("endpoint_stats", EndpointStat, EndpointStat.window_start, settings.retention_endpoint_stats_days),
        ("health_checks", HealthCheck, HealthCheck.checked_at, settings.retention_health_checks_days),
        ("anomaly_alerts", AnomalyAlert, AnomalyAlert.detected_at, settings.retention_alerts_days),
    ]

    deleted_counts: dict[str, int] = {}
    for table_name, model, ts_column, days in rules:
        cutoff = ref_time - timedelta(days=days)
        stmt = delete(model).where(ts_column < cutoff)
        if hasattr(model, "session_id"):
            # An old .pcap file imported today has old packet timestamps; age it by import date.
            recent_imports = select(CaptureSession.id).where(
                CaptureSession.mode == "pcap_replay", CaptureSession.started_at >= cutoff
            )
            stmt = stmt.where(
                model.session_id.is_(None) | model.session_id.not_in(recent_imports)
            )
        result = await db.execute(stmt)
        deleted_counts[table_name] = int(result.rowcount or 0)

    await db.commit()
    return deleted_counts
