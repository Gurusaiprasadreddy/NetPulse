"""Roll 1-second metrics up into 1-minute rows for long-term history."""

from datetime import datetime
import uuid

from sqlalchemy import func, literal, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import TrafficMetric1m, TrafficMetric1s

_SUMMED = (
    "packet_count", "byte_count", "tcp_count", "udp_count", "dns_count", "icmp_count", "other_count",
    "syn_count", "rst_count", "http_count", "https_count",
)


async def rollup_session(db: AsyncSession, session_id: uuid.UUID, since: datetime | None = None) -> None:
    """Upsert 1-minute rows. Safe to repeat: the same minute is replaced, never duplicated."""
    s = TrafficMetric1s
    # A late packet can create a second row for the same second, so merge seconds first.
    per_second = select(
        s.bucket_time,
        func.bool_or(s.is_sample).label("is_sample"),
        *[func.sum(getattr(s, c)).label(c) for c in _SUMMED],
        func.max(s.unique_src_ips).label("unique_src_ips"),
        func.max(s.unique_dst_ips).label("unique_dst_ips"),
    ).where(s.session_id == session_id)
    if since is not None:
        per_second = per_second.where(s.bucket_time >= since.replace(second=0, microsecond=0))
    sec = per_second.group_by(s.bucket_time).subquery()

    minute = func.date_trunc("minute", sec.c.bucket_time)
    columns = {c: func.sum(sec.c[c]) for c in _SUMMED}
    columns |= {
        # Peak distinct addresses in any one second (distinct counts cannot be added up)
        "unique_src_ips": func.max(sec.c.unique_src_ips),
        "unique_dst_ips": func.max(sec.c.unique_dst_ips),
        "avg_pps": func.sum(sec.c.packet_count) / 60.0,
        "peak_pps": func.max(sec.c.packet_count),
        "avg_bps": func.sum(sec.c.byte_count) * 8 / 60.0,
        "peak_bps": func.max(sec.c.byte_count) * 8,
        "is_sample": func.bool_or(sec.c.is_sample),
    }
    query = select(literal(session_id, s.session_id.type), minute, *columns.values()).group_by(minute)
    stmt = insert(TrafficMetric1m).from_select(["session_id", "bucket_time", *columns], query)
    stmt = stmt.on_conflict_do_update(
        index_elements=["session_id", "bucket_time"], set_={c: stmt.excluded[c] for c in columns}
    )
    await db.execute(stmt)
    await db.commit()
