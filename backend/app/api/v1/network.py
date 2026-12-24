"""Network health: probe results, uptime and traceroute."""

import asyncio
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import case, func, select

from app.api.deps import DbDep, HealthDep
from app.db.models import HealthCheck
from app.health.probes import traceroute

router = APIRouter(prefix="/network", tags=["Network health"])
_traceroute_slot = asyncio.Semaphore(1)


class TracerouteRequest(BaseModel):
    host: str = Field(min_length=1, max_length=253)


@router.get("/health")
async def network_health(health: HealthDep) -> dict[str, Any]:
    """Latest latency, jitter and packet loss for every target."""
    return health.snapshot()


@router.get("/uptime")
async def uptime(db: DbDep, hours: int = Query(24, ge=1, le=720)) -> list[dict[str, Any]]:
    """Share of checks that got an answer. Only counts time while NetPulse was running."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    rows = await db.execute(
        select(
            HealthCheck.target_name,
            func.count().label("checks"),
            func.avg(case((HealthCheck.status == "down", 0.0), else_=100.0)).label("uptime"),
            func.avg(HealthCheck.rtt_avg_ms).label("rtt"),
            func.avg(HealthCheck.packet_loss_pct).label("loss"),
        )
        .where(HealthCheck.checked_at >= since)
        .group_by(HealthCheck.target_name)
        .order_by(HealthCheck.target_name)
    )
    return [
        {
            "target_name": r.target_name,
            "checks": r.checks,
            "uptime_pct": round(float(r.uptime), 2),
            "avg_rtt_ms": round(float(r.rtt), 2) if r.rtt is not None else None,
            "avg_loss_pct": round(float(r.loss), 2),
        }
        for r in rows
    ]


@router.post("/traceroute")
async def run_traceroute(body: TracerouteRequest) -> dict[str, Any]:
    """List the routers between this computer and a host."""
    async with _traceroute_slot:
        try:
            return await asyncio.to_thread(traceroute, body.host)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(403, "Traceroute needs administrator (root) rights on this system.") from exc
        except OSError as exc:
            raise HTTPException(400, f"Could not trace '{body.host}'. Check the name and your connection.") from exc
