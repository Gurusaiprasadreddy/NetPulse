"""Efficient batch repository for capture sessions and packet metadata."""

from datetime import datetime, timezone
from typing import Any
import uuid

from sqlalchemy import insert, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import CaptureSession, EndpointStat, TrafficMetric1s


class MetadataRepository:
    """Handles PostgreSQL persistence and retrieval of metadata-only records."""

    def __init__(self, batch_size: int = 500) -> None:
        self._batch_size = batch_size

    async def create_session(
        self,
        db: AsyncSession,
        *,
        mode: str,
        is_sample: bool = False,
        interface_name: str | None = None,
        interface_description: str | None = None,
        bpf_filter: str | None = None,
        source_file: str | None = None,
    ) -> CaptureSession:
        """Create and persist a new capture/replay/sample session."""
        session_obj = CaptureSession(
            mode=mode,
            is_sample=is_sample,
            interface_name=interface_name,
            interface_description=interface_description,
            bpf_filter=bpf_filter,
            source_file=source_file,
            status="running",
            started_at=datetime.now(timezone.utc),
        )
        db.add(session_obj)
        await db.commit()
        await db.refresh(session_obj)
        return session_obj

    async def complete_session(
        self,
        db: AsyncSession,
        session_id: uuid.UUID,
        *,
        status: str = "stopped",
        total_packets: int = 0,
        total_bytes: int = 0,
        error_message: str | None = None,
    ) -> None:
        """Finalize session status and cumulative counters."""
        stmt = (
            update(CaptureSession)
            .where(CaptureSession.id == session_id)
            .values(
                status=status,
                ended_at=datetime.now(timezone.utc),
                total_packets=total_packets,
                total_bytes=total_bytes,
                error_message=error_message,
            )
        )
        await db.execute(stmt)
        await db.commit()

    async def insert_traffic_metrics_1s_batch(
        self,
        db: AsyncSession,
        rows: list[dict[str, Any]],
    ) -> int:
        """Batch-insert 1-second traffic metric rows cleanly."""
        if not rows:
            return 0
        for idx in range(0, len(rows), self._batch_size):
            chunk = rows[idx : idx + self._batch_size]
            await db.execute(insert(TrafficMetric1s), chunk)
        await db.commit()
        return len(rows)

    async def insert_endpoint_stats_batch(
        self,
        db: AsyncSession,
        rows: list[dict[str, Any]],
    ) -> int:
        """Batch-insert windowed 5-tuple endpoint metadata rows."""
        if not rows:
            return 0
        for idx in range(0, len(rows), self._batch_size):
            chunk = rows[idx : idx + self._batch_size]
            await db.execute(insert(EndpointStat), chunk)
        await db.commit()
        return len(rows)

    async def get_session(self, db: AsyncSession, session_id: uuid.UUID) -> CaptureSession | None:
        """Fetch a capture session by ID."""
        result = await db.execute(select(CaptureSession).where(CaptureSession.id == session_id))
        return result.scalar_one_or_none()

    async def get_metrics_1s(
        self,
        db: AsyncSession,
        session_id: uuid.UUID,
        limit: int = 1000,
    ) -> list[TrafficMetric1s]:
        """Retrieve 1-second metrics ordered chronologically for a session."""
        stmt = (
            select(TrafficMetric1s)
            .where(TrafficMetric1s.session_id == session_id)
            .order_by(TrafficMetric1s.bucket_time.asc())
            .limit(limit)
        )
        result = await db.execute(stmt)
        return list(result.scalars().all())

    async def get_endpoint_stats(
        self,
        db: AsyncSession,
        session_id: uuid.UUID,
        limit: int = 1000,
    ) -> list[EndpointStat]:
        """Retrieve endpoint metadata rows ordered by packet count descending."""
        stmt = (
            select(EndpointStat)
            .where(EndpointStat.session_id == session_id)
            .order_by(EndpointStat.packet_count.desc())
            .limit(limit)
        )
        result = await db.execute(stmt)
        return list(result.scalars().all())
