"""System status endpoint."""

import asyncio
from datetime import datetime, timedelta, timezone
import platform
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from sqlalchemy import func, select

from app.anomaly.rules import describe_rules
from app.api.deps import DbDep, HealthDep, MonitorDep
from app.capture.exceptions import CaptureError
from app.capture.interfaces import discover_interfaces
from app.core.config import get_settings
from app.db.models import AnomalyAlert, MLModelRecord

router = APIRouter(tags=["System"])


@router.get("/health")
async def get_system_health(request: Request) -> dict[str, Any]:
    """Return honest backend, database and feature status. Visitors who are not signed in only see the status."""
    settings = get_settings()
    db_manager = request.app.state.db_manager
    db_status = await db_manager.check_health()

    monitor = request.app.state.monitor.status()
    overall_status = "ok" if db_status["status"] == "connected" else "degraded"

    if not request.app.state.auth.allows(request):
        return {"status": overall_status}
    return {
        "status": overall_status,
        "version": request.app.version,
        "service": settings.app_name,
        "environment": settings.app_env,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "platform": {
            "os": platform.system(),
            "release": platform.release(),
            "python_version": platform.python_version(),
        },
        "database": db_status,
        "features": {
            "sample_data_mode": settings.sample_data_mode,
            "monitoring": monitor["mode"] or "stopped",
            "machine_learning": "active" if monitor["ml"]["active"] else "inactive",
            "health_monitor": "active" if settings.health_monitor_enabled else "disabled",
        },
        "retention_policy": settings.retention_policy,
    }


@router.get("/system/modules")
async def modules(request: Request, monitor: MonitorDep, health: HealthDep) -> list[dict[str, str]]:
    """State of every part of NetPulse: ok, idle (ready but not in use), off or error."""
    settings = get_settings()
    status = monitor.status()
    running = status["running"]
    db_manager = request.app.state.db_manager

    async def capture() -> tuple[str, str]:
        try:
            found = await asyncio.to_thread(discover_interfaces, settings.authorized_interface_list)
        except CaptureError as exc:
            return "error", str(exc)
        usable = sum(1 for i in found if i.ips and i.authorized and i.is_up)
        if not usable:
            return "error", "No connected network interface. Connect to a network and check that Npcap is installed."
        if status["mode"] == "live":
            return "ok", f"Capturing on {status['interface']}, {status['dropped_packets']:,} packets skipped"
        return "idle", f"Ready, {usable} connected interfaces"

    async def models() -> str | None:
        if db_manager.session_factory is None:
            return None
        try:
            async with db_manager.session_factory() as db:
                versions = await db.scalars(select(MLModelRecord.version).where(MLModelRecord.is_active))
                return ", ".join("demo traffic" if v.startswith("sample") else "your network" for v in versions)
        except Exception:
            return None

    (capture_state, capture_detail), database, trained = await asyncio.gather(
        capture(), db_manager.check_health(), models()
    )
    analysed = f"{monitor.analytics.total_packets:,} packets this session"
    targets = health.latest
    answering = sum(1 for t in targets if t["status"] != "down")
    notifier, ip_info = request.app.state.notifier, request.app.state.ip_info
    dashboards = request.app.state.broadcaster.subscriber_count
    if status["storage_error"]:
        storage = ("error", status["storage_error"])
    elif database["status"] == "connected":
        storage = ("ok", str(database["detail"]))
    else:
        storage = ("error", str(database["detail"]))
    rows = [
        ("Packet capture", capture_state, capture_detail),
        ("Protocol analysis", "ok" if running else "idle", analysed if running else "Starts with monitoring"),
        ("Traffic analytics", "ok" if running else "idle",
         f"{monitor.analytics.hosts(0)['total']:,} addresses tracked" if running else "Starts with monitoring"),
        ("Detection rules", "ok" if running else "idle", f"{len(describe_rules(settings))} rules loaded"),
        ("Machine learning", "ok" if status["ml"]["active"] else "idle" if trained else "off",
         f"Scoring with {status['ml']['model']}" if status["ml"]["active"]
         else f"Trained for {trained}" if trained else "No model trained yet"),
        ("Network health", "off" if not settings.health_monitor_enabled else "ok" if answering else
         "idle" if not targets else "error",
         "Switched off in .env" if not settings.health_monitor_enabled else
         f"{answering} of {len(targets)} targets answer" if targets else "First checks are running"),
        ("Database", *storage),
        ("Alert messages", "error" if notifier.last_error else "ok" if notifier.channels else "off",
         f"Last message failed. {notifier.last_error}" if notifier.last_error else
         f"Sends {settings.notify_min_severity} alerts and above by {' and '.join(notifier.channels)}"
         if notifier.channels else "Email and Telegram are not set up in .env"),
        ("IP owner lookup", "ok" if ip_info.ready else "idle" if ip_info.loading else "off",
         "Country and company come from a local file" if ip_info.ready else
         "Loading the list" if ip_info.loading else
         "Run backend/tools/download_ip_data.py to add country and company"),
        ("Login", "ok" if request.app.state.auth.required else "off",
         "Password required" if request.app.state.auth.required else
         "Not needed while only this computer can connect. Set APP_PASSWORD in .env to turn it on"),
        ("Live updates", "ok" if dashboards else "idle", f"{dashboards} dashboard(s) connected"),
    ]
    return [{"name": name, "state": state, "detail": detail} for name, state, detail in rows]


@router.post("/system/notifications/test")
async def test_notifications(request: Request) -> dict[str, str | None]:
    """Send a test message to every configured channel. Returns the error per channel, or null if it worked."""
    notifier = request.app.state.notifier
    if not notifier.channels:
        raise HTTPException(400, "Fill in the email or Telegram settings in .env first, then restart NetPulse.")
    return await notifier.send("NetPulse: test message", "Alerts from NetPulse will arrive here.")


@router.get("/detection/rules")
async def detection_rules(db: DbDep) -> list[dict[str, Any]]:
    """Active rules with their limits and how often each fired in the last 7 days."""
    since = datetime.now(timezone.utc) - timedelta(days=7)
    counts = dict((await db.execute(
        select(AnomalyAlert.rule_or_model_name, func.count())
        .where(AnomalyAlert.detected_at >= since).group_by(AnomalyAlert.rule_or_model_name)
    )).tuples().all())
    return [{**rule, "fired_7d": counts.get(rule["rule"], 0)} for rule in describe_rules(get_settings())]
