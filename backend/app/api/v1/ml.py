"""Train and inspect the Isolation Forest model."""

import asyncio
from datetime import datetime, timedelta, timezone
from typing import Any, Literal
import uuid

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import Row, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.anomaly.ml import FEATURE_LABELS, MIN_TRAINING_ROWS, save_model, train_model
from app.api.deps import DbDep, MonitorDep
from app.db.models import AnomalyAlert, CaptureSession, MLModelRecord, TrafficMetric1s

router = APIRouter(prefix="/ml", tags=["Machine learning"])

_COLUMNS = ("packet_count", "byte_count", "udp_count", "dns_count", "icmp_count", "syn_count",
            "unique_src_ips", "unique_dst_ips")
MAX_TRAINING_ROWS = 50_000
DEFAULT_HOURS = 72


class TrainRequest(BaseModel):
    source: Literal["live", "sample"] = "live"
    hours: int = Field(default=DEFAULT_HOURS, ge=1, le=168)
    contamination: float = Field(default=0.01, gt=0, le=0.2)


def _record_to_dict(r: MLModelRecord) -> dict[str, Any]:
    return {
        "version": r.version,
        "source": "sample" if r.version.startswith("sample") else "live",
        "trained_at": r.trained_at.isoformat(),
        "sample_count": r.sample_count,
        "contamination": r.contamination,
        "is_active": r.is_active,
    }


async def _main_interface(db: AsyncSession, hours: int) -> str | None:
    """The interface with the most stored live traffic. Mixing interfaces would blur what is normal."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    return await db.scalar(
        select(CaptureSession.interface_name)
        .join(TrafficMetric1s, TrafficMetric1s.session_id == CaptureSession.id)
        .where(CaptureSession.mode == "live", CaptureSession.bpf_filter.is_(None), TrafficMetric1s.bucket_time >= since)
        .group_by(CaptureSession.interface_name).order_by(func.count().desc()).limit(1)
    )


async def _training_rows(
    db: AsyncSession, source: str, hours: int, columns: tuple[str, ...], interface: str | None
) -> tuple[list[Row], int]:
    """Return the normal seconds, and how many others were left out for being close to a rule alert."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    m = TrafficMetric1s
    rows = (await db.execute(
        select(m.session_id, m.bucket_time, *[getattr(m, c) for c in columns])
        .join(CaptureSession, CaptureSession.id == m.session_id)
        .where(CaptureSession.mode == source, CaptureSession.bpf_filter.is_(None), m.bucket_time >= since,
               *([CaptureSession.interface_name == interface] if source == "live" else []))
        .order_by(m.bucket_time.desc()).limit(MAX_TRAINING_ROWS)
    )).all()
    alerts = await db.execute(
        select(AnomalyAlert.session_id, AnomalyAlert.detected_at)
        .where(AnomalyAlert.detected_at >= since, AnomalyAlert.detector_type == "rule",
               AnomalyAlert.status != "false_positive")
    )
    # An alert fires a little after the activity begins and the activity may continue afterwards
    attacked = {
        (session_id, int(at.timestamp()) + offset) for session_id, at in alerts for offset in range(-10, 16)
    }
    normal = [r for r in rows if (r.session_id, int(r.bucket_time.timestamp())) not in attacked]
    return normal, len(rows) - len(normal)


@router.get("/status")
async def ml_status(db: DbDep) -> dict[str, Any]:
    models = await db.scalars(select(MLModelRecord).order_by(MLModelRecord.trained_at.desc()).limit(10))
    available, excluded = {}, {}
    interface = await _main_interface(db, DEFAULT_HOURS)
    for source in ("live", "sample"):
        normal, excluded[source] = await _training_rows(db, source, DEFAULT_HOURS, (), interface)
        available[source] = len(normal)
    return {
        "models": [_record_to_dict(m) for m in models],
        "available_seconds": available,
        "excluded_seconds": excluded,
        "live_interface": interface,
        "minimum_seconds": MIN_TRAINING_ROWS,
        "features": list(FEATURE_LABELS.values()),
    }


@router.post("/train")
async def train(body: TrainRequest, db: DbDep, monitor: MonitorDep) -> dict[str, Any]:
    """Learn what normal traffic looks like. Seconds close to a rule alert are left out."""
    interface = await _main_interface(db, body.hours) if body.source == "live" else None
    clean, excluded = await _training_rows(db, body.source, body.hours, _COLUMNS, interface)
    if len(clean) < MIN_TRAINING_ROWS:
        raise HTTPException(
            400,
            f"Training needs at least {MIN_TRAINING_ROWS} normal seconds. {len(clean) + excluded} are stored and "
            f"{excluded} of them are too close to an alert to count as normal, which leaves "
            f"{len(clean)}. Capture a little longer.",
        )
    version = f"{body.source}-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:4]}"
    try:
        model = await asyncio.to_thread(
            train_model, [dict(r._mapping) for r in clean], version=version, source=body.source,
            contamination=body.contamination, interface=interface,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    path = await asyncio.to_thread(save_model, model)

    await db.execute(
        update(MLModelRecord).where(MLModelRecord.version.startswith(f"{body.source}-")).values(is_active=False)
    )
    record = MLModelRecord(
        version=version, artifact_path=path.name, trained_at=datetime.now(timezone.utc),
        training_window_start=clean[-1].bucket_time, training_window_end=clean[0].bucket_time,
        sample_count=len(clean), contamination=body.contamination, feature_names=list(FEATURE_LABELS), is_active=True,
    )
    db.add(record)
    await db.commit()
    monitor.use_model(model)
    return {**_record_to_dict(record), "excluded_seconds": excluded}
