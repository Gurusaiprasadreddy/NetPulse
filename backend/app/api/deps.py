"""Shared request dependencies."""

from collections.abc import AsyncIterator
from typing import Annotated

from fastapi import Depends, HTTPException, Request
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from app.services.health_monitor import HealthMonitor
from app.services.monitor import MonitorService

_DB_HINT = "The database is not available. Start it with: docker compose up -d postgres"


def get_monitor(request: Request) -> MonitorService:
    return request.app.state.monitor


def get_health_monitor(request: Request) -> HealthMonitor:
    return request.app.state.health_monitor


async def get_db(request: Request) -> AsyncIterator[AsyncSession]:
    factory = request.app.state.db_manager.session_factory
    if factory is None:
        raise HTTPException(503, _DB_HINT)
    try:
        async with factory() as db:
            yield db
    except (OSError, DBAPIError) as exc:
        if isinstance(exc, OSError) or exc.connection_invalidated:
            raise HTTPException(503, _DB_HINT) from exc
        raise


MonitorDep = Annotated[MonitorService, Depends(get_monitor)]
HealthDep = Annotated[HealthMonitor, Depends(get_health_monitor)]
DbDep = Annotated[AsyncSession, Depends(get_db)]
