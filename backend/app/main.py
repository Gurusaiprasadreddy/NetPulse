"""FastAPI application entrypoint for NetPulse."""

from contextlib import asynccontextmanager
import logging
from typing import AsyncIterator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.api.security import OriginGuardMiddleware
from app.api.v1.router import api_v1_router
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.db.session import DatabaseManager
from app.services.alerts import AlertService
from app.services.broadcast import Broadcaster
from app.services.health_monitor import HealthMonitor
from app.services.monitor import MonitorService

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Initialize and cleanly dispose shared backend resources."""
    settings = get_settings()
    configure_logging(settings.log_level)
    db_manager = DatabaseManager(settings)
    app.state.db_manager = db_manager
    broadcaster = Broadcaster()
    alerts = AlertService(db_manager, broadcaster)
    monitor = MonitorService(settings, db_manager, alerts, broadcaster)
    health_monitor = HealthMonitor(settings, db_manager, alerts, broadcaster)
    app.state.broadcaster = broadcaster
    app.state.monitor = monitor
    app.state.health_monitor = health_monitor
    await monitor.startup()
    health_monitor.start()
    if settings.sample_data_mode:
        await monitor.start_demo()
    logger.info("NetPulse backend started (env=%s)", settings.app_env)
    try:
        yield
    finally:
        await health_monitor.stop()
        await monitor.shutdown()
        await db_manager.dispose()
        logger.info("NetPulse backend stopped cleanly")


def create_app() -> FastAPI:
    """Create and configure the FastAPI application instance."""
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version="1.0.0",
        description="NetPulse – Intelligent Network Traffic Monitoring & Anomaly Detection System",
        lifespan=lifespan,
    )

    app.add_middleware(OriginGuardMiddleware, allowed_origins=settings.cors_origin_list)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_host_list)

    app.include_router(api_v1_router)
    return app


app = create_app()
