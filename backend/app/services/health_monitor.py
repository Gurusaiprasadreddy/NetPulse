"""Background loop that probes targets and warns when one goes down."""

import asyncio
from collections import defaultdict, deque
from datetime import datetime, timezone
import logging
from typing import Any

from app.anomaly.rules import Detection
from app.core.config import Settings
from app.db.models import HealthCheck
from app.db.session import DatabaseManager
from app.health.probes import ProbeResult, Target, parse_targets, run_probe
from app.services.alerts import AlertService
from app.services.broadcast import Broadcaster

logger = logging.getLogger(__name__)


class HealthMonitor:
    DOWN_AFTER = 2  # consecutive failures before alerting, so one lost packet is not an outage

    def __init__(self, settings: Settings, db: DatabaseManager, alerts: AlertService, out: Broadcaster) -> None:
        self._settings, self._db, self._alerts, self._out = settings, db, alerts, out
        self._task: asyncio.Task | None = None
        self._failures: dict[str, int] = defaultdict(int)
        self._ever_answered: set[str] = set()
        self.latest: list[dict[str, Any]] = []
        self.history: dict[str, deque] = defaultdict(lambda: deque(maxlen=60))

    def start(self) -> None:
        if self._settings.health_monitor_enabled:
            self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)

    async def _loop(self) -> None:
        while True:
            try:
                # Re-read every round: the gateway changes when you switch networks
                targets = await asyncio.to_thread(parse_targets, self._settings.health_target_list)
                await self.run_round(targets)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Health check round failed")
            await asyncio.sleep(self._settings.health_interval_seconds)

    async def run_round(self, targets: list[Target]) -> None:
        results = await asyncio.gather(*(asyncio.to_thread(run_probe, t) for t in targets))
        now = datetime.now(timezone.utc)
        self.latest = [{**r.as_dict(), "checked_at": now.isoformat()} for r in results]
        for r in results:
            self.history[r.target_name].append(
                {"t": now.isoformat(), "rtt": r.rtt_avg_ms, "loss": r.packet_loss_pct, "status": r.status}
            )
        self._out.publish("health", self.snapshot())
        detections = [d for r in results if (d := self._check_outage(r))]
        await self._alerts.record(detections)
        if self._db.session_factory is not None:
            try:
                async with self._db.session_factory() as db:
                    db.add_all([HealthCheck(checked_at=now, **r.as_dict()) for r in results])
                    await db.commit()
            except Exception as exc:
                logger.warning("Health results were not stored: %s", type(exc).__name__)

    def _check_outage(self, r: ProbeResult) -> Detection | None:
        if r.status != "down":
            self._failures[r.target_name] = 0
            self._ever_answered.add(r.target_name)
            return None
        self._failures[r.target_name] += 1
        if self._failures[r.target_name] != self.DOWN_AFTER:
            return None
        if r.target_name not in self._ever_answered:
            return Detection(
                rule="target_never_answered", category="connectivity", severity="low", detector_type="health",
                target=r.target_host, summary=f"No answer since start: {r.target_name}",
                explanation=(
                    f"{r.target_name} ({r.target_host}) has not answered since NetPulse started. If other targets "
                    "work, this network probably blocks this type of probe. Many offices and campuses block ping."
                ),
                metrics={"probe": r.probe_type, "packet_loss_pct": r.packet_loss_pct},
            )
        return Detection(
            rule="target_down", category="connectivity", severity="high", detector_type="health",
            target=r.target_host, summary=f"Not reachable: {r.target_name}",
            explanation=(
                f"{r.target_name} ({r.target_host}) did not answer {self.DOWN_AFTER} checks in a row. If the router "
                "also fails, the problem is your local network. If only one target fails, it may be down or may "
                "block this type of probe."
            ),
            metrics={"probe": r.probe_type, "packet_loss_pct": r.packet_loss_pct},
        )

    def snapshot(self) -> dict[str, Any]:
        names = {r["target_name"] for r in self.latest}
        return {
            "enabled": self._settings.health_monitor_enabled,
            "interval_seconds": self._settings.health_interval_seconds,
            "targets": self.latest,
            "history": {name: list(points) for name, points in self.history.items() if name in names},
        }
