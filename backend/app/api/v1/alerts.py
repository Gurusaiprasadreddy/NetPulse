"""Browse and triage alerts."""

from typing import Any, Literal
import uuid

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, IPvAnyAddress
from sqlalchemy import func, select, update

from app.api.deps import DbDep
from app.db.models import AnomalyAlert
from app.services.alerts import alert_to_dict

router = APIRouter(prefix="/alerts", tags=["Alerts"])

Status = Literal["open", "acknowledged", "false_positive"]


class AlertUpdate(BaseModel):
    status: Status


@router.get("")
async def list_alerts(
    db: DbDep,
    status: Status | None = None,
    severity: Literal["low", "medium", "high", "critical"] | None = None,
    include_sample: bool = True,
    source_ip: IPvAnyAddress | None = None,
    limit: int = Query(100, ge=1, le=500),
) -> dict[str, Any]:
    conditions = []
    if status:
        conditions.append(AnomalyAlert.status == status)
    if severity:
        conditions.append(AnomalyAlert.severity == severity)
    if source_ip:
        conditions.append(AnomalyAlert.source_ip == str(source_ip))
    if not include_sample:
        conditions.append(AnomalyAlert.is_sample.is_(False))
    rows = await db.scalars(
        select(AnomalyAlert).where(*conditions).order_by(AnomalyAlert.detected_at.desc()).limit(limit)
    )
    open_count = await db.scalar(select(func.count()).select_from(AnomalyAlert).where(AnomalyAlert.status == "open"))
    return {"alerts": [alert_to_dict(a) for a in rows], "open_count": open_count}


@router.post("/acknowledge-all")
async def acknowledge_all(db: DbDep) -> dict[str, int]:
    result = await db.execute(
        update(AnomalyAlert).where(AnomalyAlert.status == "open").values(status="acknowledged")
    )
    await db.commit()
    return {"updated": result.rowcount}


@router.patch("/{alert_id}")
async def update_alert(alert_id: uuid.UUID, body: AlertUpdate, db: DbDep) -> dict[str, Any]:
    alert = await db.get(AnomalyAlert, alert_id)
    if alert is None:
        raise HTTPException(404, "Alert not found")
    alert.status = body.status
    await db.commit()
    return alert_to_dict(alert)
