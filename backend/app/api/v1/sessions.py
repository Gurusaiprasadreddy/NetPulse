"""History: stored sessions and their analytics."""

import asyncio
import csv
import io
from typing import Any
import uuid

from fastapi import APIRouter, HTTPException, Query, Response
from sqlalchemy import case, func, literal, select, union_all

from app.api.deps import DbDep, MonitorDep
from app.db.models import AnomalyAlert, CaptureSession, EndpointStat, TrafficMetric1m, TrafficMetric1s
from app.services.alerts import alert_to_dict
from app.services.report import build_report

router = APIRouter(prefix="/sessions", tags=["History"])

_COUNTERS = ("packet_count", "byte_count", "tcp_count", "udp_count", "dns_count", "icmp_count", "other_count",
             "syn_count", "rst_count", "http_count", "https_count")


def session_to_dict(row: CaptureSession, alerts: int = 0) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "mode": row.mode,
        "is_sample": row.is_sample,
        "name": row.interface_name or row.source_file,
        "bpf_filter": row.bpf_filter,
        "status": row.status,
        "started_at": row.started_at.isoformat(),
        "ended_at": row.ended_at.isoformat() if row.ended_at else None,
        "total_packets": row.total_packets,
        "total_bytes": row.total_bytes,
        "error_message": row.error_message,
        "alert_count": alerts,
    }


def _fill_gaps(points: list[dict[str, Any]], step: int) -> list[dict[str, Any]]:
    """Add zero points for quiet periods so the time axis is not distorted."""
    if len(points) < 2 or (points[-1]["t"] - points[0]["t"]) / step > 5000:
        return points
    known = {int(p["t"]): p for p in points}
    return [
        known.get(t, {"t": t, "packets_per_s": 0, "bits_per_s": 0})
        for t in range(int(points[0]["t"]), int(points[-1]["t"]) + 1, step)
    ]


async def _get_or_404(db: DbDep, session_id: uuid.UUID) -> CaptureSession:
    row = await db.get(CaptureSession, session_id)
    if row is None:
        raise HTTPException(404, "Session not found")
    return row


@router.get("")
async def list_sessions(db: DbDep, limit: int = Query(50, ge=1, le=200)) -> list[dict[str, Any]]:
    counts = (
        select(AnomalyAlert.session_id, func.count().label("n")).group_by(AnomalyAlert.session_id).subquery()
    )
    rows = await db.execute(
        select(CaptureSession, func.coalesce(counts.c.n, 0))
        .outerjoin(counts, counts.c.session_id == CaptureSession.id)
        .order_by(CaptureSession.started_at.desc())
        .limit(limit)
    )
    return [session_to_dict(s, n) for s, n in rows]


@router.get("/{session_id}")
async def session_detail(session_id: uuid.UUID, db: DbDep) -> dict[str, Any]:
    """Timeline, protocol mix, busiest hosts and alerts for one session."""
    session = await _get_or_404(db, session_id)

    # Per-second detail while it is short and still stored, otherwise the 1-minute history
    seconds = await db.scalar(
        select(func.count()).select_from(TrafficMetric1s).where(TrafficMetric1s.session_id == session_id)
    )
    minutes = await db.scalar(
        select(func.count()).select_from(TrafficMetric1m).where(TrafficMetric1m.session_id == session_id)
    )
    model, step = (TrafficMetric1s, 1) if seconds and (seconds <= 1800 or not minutes) else (TrafficMetric1m, 60)
    rows = (await db.execute(
        select(model.bucket_time, *[func.sum(getattr(model, c)).label(c) for c in _COUNTERS])
        .where(model.session_id == session_id).group_by(model.bucket_time)
        .order_by(model.bucket_time).limit(5000)
    )).all()
    timeline = [
        {"t": r.bucket_time.timestamp(), "packets_per_s": round(r.packet_count / step, 2),
         "bits_per_s": round(int(r.byte_count) * 8 / step)}
        for r in rows
    ]
    timeline = _fill_gaps(timeline, step)
    totals = {c: sum(int(getattr(r, c)) for r in rows) for c in _COUNTERS}

    sent = select(EndpointStat.src_ip.label("ip"), EndpointStat.byte_count.label("sent"),
                  literal(0, EndpointStat.byte_count.type).label("received")).where(
        EndpointStat.session_id == session_id)
    received = select(EndpointStat.dst_ip, literal(0, EndpointStat.byte_count.type),
                      EndpointStat.byte_count).where(
        # Loopback traffic (same source and destination) is already counted as sent
        EndpointStat.session_id == session_id, EndpointStat.src_ip != EndpointStat.dst_ip)
    both = union_all(sent, received).subquery()
    hosts = await db.execute(
        select(func.host(both.c.ip).label("ip"), func.sum(both.c.sent).label("sent"),
               func.sum(both.c.received).label("received"))
        .group_by(both.c.ip).order_by(func.sum(both.c.sent + both.c.received).desc()).limit(10)
    )
    # The lower port number is normally the service (443), the higher one a temporary client port
    service_port = case(
        (EndpointStat.src_port < EndpointStat.dst_port, EndpointStat.src_port), else_=EndpointStat.dst_port
    )
    services = await db.execute(
        select(EndpointStat.protocol, service_port.label("port"), func.sum(EndpointStat.byte_count).label("bytes"),
               func.sum(EndpointStat.packet_count).label("packets"))
        .where(EndpointStat.session_id == session_id, service_port.is_not(None))
        .group_by(EndpointStat.protocol, service_port)
        .order_by(func.sum(EndpointStat.byte_count).desc()).limit(10)
    )
    alerts = (await db.scalars(
        select(AnomalyAlert).where(AnomalyAlert.session_id == session_id)
        .order_by(AnomalyAlert.detected_at).limit(200)
    )).all()
    return {
        "session": session_to_dict(session, len(alerts)),
        "step_seconds": step,
        "timeline": timeline,
        "totals": totals,
        "protocols": {name: totals[f"{name.lower()}_count"] for name in ("TCP", "UDP", "DNS", "ICMP", "OTHER")},
        "top_hosts": [{"ip": h.ip, "sent": int(h.sent), "received": int(h.received)} for h in hosts],
        "top_services": [
            {"protocol": s.protocol, "port": s.port, "bytes": int(s.bytes), "packets": int(s.packets)}
            for s in services
        ],
        "alerts": [alert_to_dict(a) for a in alerts],
    }


@router.get("/{session_id}/export.csv")
async def export_csv(session_id: uuid.UUID, db: DbDep) -> Response:
    """Per-minute metrics as a spreadsheet file."""
    await _get_or_404(db, session_id)
    columns = [c.name for c in TrafficMetric1m.__table__.columns if c.name not in {"id", "session_id"}]
    rows = await db.scalars(
        select(TrafficMetric1m).where(TrafficMetric1m.session_id == session_id).order_by(TrafficMetric1m.bucket_time)
    )
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(columns)
    writer.writerows([getattr(r, c) for c in columns] for r in rows)
    return Response(
        buffer.getvalue(), media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="netpulse-{session_id}.csv"'},
    )


@router.get("/{session_id}/report.pdf")
async def export_report(session_id: uuid.UUID, db: DbDep) -> Response:
    """Summary, charts and alerts of one session as a printable document."""
    content = await asyncio.to_thread(build_report, await session_detail(session_id, db))
    return Response(
        content, media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="netpulse-{session_id}.pdf"'},
    )


@router.delete("/{session_id}", status_code=204)
async def delete_session(session_id: uuid.UUID, db: DbDep, monitor: MonitorDep) -> None:
    """Delete a session with all its metrics and alerts."""
    if monitor.session_id == session_id:
        raise HTTPException(409, "This session is still running. Stop it first.")
    session = await _get_or_404(db, session_id)
    await db.execute(AnomalyAlert.__table__.delete().where(AnomalyAlert.session_id == session_id))
    await db.execute(CaptureSession.__table__.delete().where(CaptureSession.id == session.id))
    await db.commit()
