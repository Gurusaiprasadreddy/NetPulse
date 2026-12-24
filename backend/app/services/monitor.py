"""Session orchestration: packets -> analytics -> detection -> storage -> dashboard."""

import asyncio
from datetime import datetime, timedelta, timezone
from itertools import groupby
import logging
from pathlib import Path
from typing import Any
import uuid

from sqlalchemy import select, update

from app.analytics.live import LiveAnalytics
from app.analytics.rollup import rollup_session
from app.anomaly.ml import MLDetector, TrainedModel, load_model
from app.anomaly.rules import Detection, RuleEngine
from app.capture.exceptions import CaptureError
from app.capture.pipeline import aggregate_metadata_windows, persist_packet_batch
from app.capture.simulator import LOCAL_IP, TrafficSimulator
from app.capture.sniffer import PacketCaptureEngine
from app.core.config import Settings
from app.db.models import CaptureSession, MLModelRecord
from app.db.repository import MetadataRepository
from app.db.retention import enforce_retention_policy
from app.db.session import DatabaseManager
from app.protocols.schemas import PacketMetadata
from app.services.alerts import AlertService
from app.services.broadcast import Broadcaster

logger = logging.getLogger(__name__)

STORE_EVERY_SECONDS = 10


def second_of(pkt: PacketMetadata) -> datetime:
    return pkt.timestamp.replace(microsecond=0)


class MonitorService:
    """Runs at most one live or demo session at a time."""

    def __init__(
        self, settings: Settings, db: DatabaseManager, alerts: AlertService, broadcaster: Broadcaster
    ) -> None:
        self._settings, self._db, self._alerts, self._out = settings, db, alerts, broadcaster
        self._repo = MetadataRepository(settings.db_batch_size)
        self._lock = asyncio.Lock()
        self._stop_requested = asyncio.Event()
        self._loop_task: asyncio.Task | None = None
        self._maintenance_task: asyncio.Task | None = None
        self._models: dict[str, TrainedModel] = {}
        self._reset()

    def _reset(self) -> None:
        self.mode: str | None = None
        self.session_id: uuid.UUID | None = None
        self.interface: str | None = None
        self.bpf_filter: str | None = None
        self.started_at: datetime | None = None
        self.analytics = LiveAnalytics()
        self._engine: PacketCaptureEngine | None = None
        self._simulator: TrafficSimulator | None = None
        self._rules = RuleEngine(self._settings)
        self._ml: MLDetector | None = None
        self._undetected: list[PacketMetadata] = []  # waiting for their second to complete
        self._unsaved: list[PacketMetadata] = []  # waiting for the next database write
        self._storage_error: str | None = None

    # ----- lifecycle -------------------------------------------------------

    async def startup(self) -> None:
        if self._db.session_factory is not None:
            try:
                async with self._db.session_factory() as db:
                    # Sessions left "running" by a crash or power loss
                    await db.execute(
                        update(CaptureSession)
                        .where(CaptureSession.status == "running")
                        .values(status="interrupted", ended_at=datetime.now(timezone.utc))
                    )
                    await db.commit()
                    records = await db.scalars(select(MLModelRecord).where(MLModelRecord.is_active))
                    for record in records:
                        try:
                            self.use_model(await asyncio.to_thread(load_model, record.artifact_path))
                        except Exception as exc:
                            logger.warning("Model %s could not be loaded: %s", record.version, exc)
            except Exception as exc:
                logger.warning("Database is not ready (%s). Live view works; nothing is saved.", type(exc).__name__)
        self._maintenance_task = asyncio.create_task(self._maintenance())

    async def shutdown(self) -> None:
        if self._maintenance_task is not None:
            self._maintenance_task.cancel()
            await asyncio.gather(self._maintenance_task, return_exceptions=True)
        await self.stop()

    def use_model(self, model: TrainedModel) -> None:
        self._models[model.source] = model
        if self.is_running and model.source == self._source:
            self._ml = self._detector()

    def _detector(self) -> MLDetector | None:
        model = self._models.get(self._source)
        if model is None or not model.fits(self.interface, self.bpf_filter):
            return None
        return MLDetector(model, self._settings.alert_cooldown_seconds)

    @property
    def is_running(self) -> bool:
        return self.mode is not None

    @property
    def _source(self) -> str:
        return "sample" if self.mode == "sample" else "live"

    # ----- start / stop ----------------------------------------------------

    async def start_live(self, interface: str, bpf_filter: str | None) -> None:
        async with self._lock:
            self._ensure_idle()
            engine = PacketCaptureEngine(
                self._settings.capture_queue_max_size, self._settings.authorized_interface_list
            )
            info = await asyncio.to_thread(engine.start, interface, bpf_filter)
            self._reset()
            self._engine = engine
            self.interface, self.bpf_filter = info.name, bpf_filter
            await self._begin("live", {ip for ip in info.ips}, interface_description=info.description)

    async def start_demo(self) -> None:
        async with self._lock:
            self._ensure_idle()
            self._reset()
            self._simulator = TrafficSimulator()
            self.interface = "Simulated office network"
            await self._begin("sample", {LOCAL_IP})

    def _ensure_idle(self) -> None:
        if self.is_running:
            raise CaptureError("Monitoring is already running. Stop it first.")

    async def _begin(self, mode: str, local_ips: set[str], interface_description: str | None = None) -> None:
        self.mode, self.started_at = mode, datetime.now(timezone.utc)
        self.analytics = LiveAnalytics(local_ips)
        self._ml = self._detector()
        if self._db.session_factory is not None:
            try:
                async with self._db.session_factory() as db:
                    row = await self._repo.create_session(
                        db, mode=mode, is_sample=mode == "sample", interface_name=self.interface,
                        interface_description=interface_description, bpf_filter=self.bpf_filter,
                    )
                self.session_id = row.id
            except Exception as exc:
                self._storage_error = f"Not saving: database error ({type(exc).__name__})"
        else:
            self._storage_error = "Not saving: no database is configured"
        self._stop_requested.clear()
        self._loop_task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        async with self._lock:
            if not self.is_running:
                return
            if self._loop_task is not None:
                # Ask politely: cancelling could interrupt a database write half way
                self._stop_requested.set()
                await asyncio.gather(self._loop_task, return_exceptions=True)
                self._loop_task = None
            await self._finish("stopped")

    async def _finish(self, status: str, error: str | None = None) -> None:
        try:
            if self._engine is not None:
                await asyncio.to_thread(self._engine.stop)
                rest = self._engine.drain_metadata(self._settings.capture_queue_max_size)
                self.analytics.ingest(rest)
                self._undetected.extend(rest)
            await self._detect(final=True)
            await self._save()
            if self.session_id is not None and self._db.session_factory is not None:
                async with self._db.session_factory() as db:
                    await self._repo.complete_session(
                        db, self.session_id, status=status, total_packets=self.analytics.total_packets,
                        total_bytes=self.analytics.total_bytes, error_message=error,
                    )
                    await rollup_session(db, self.session_id, since=self.started_at)
        except Exception:
            logger.exception("Session did not close cleanly")
        finally:
            self._reset()
            self._out.publish("status", self.status())

    # ----- the once-per-second loop ---------------------------------------

    async def _loop(self) -> None:
        ticks = 0
        next_tick = asyncio.get_running_loop().time()
        try:
            while True:
                next_tick = max(next_tick + 1, asyncio.get_running_loop().time())
                try:
                    delay = next_tick - asyncio.get_running_loop().time()
                    await asyncio.wait_for(self._stop_requested.wait(), timeout=max(delay, 0.01))
                    return
                except TimeoutError:
                    pass
                ticks += 1
                if self._simulator is not None:
                    # Up to the second that just ended, so timestamps are never in the future
                    packets = self._simulator.advance_to(datetime.now(timezone.utc) - timedelta(seconds=1))
                else:
                    assert self._engine is not None
                    packets = self._engine.drain_metadata(self._settings.capture_queue_max_size)
                self.analytics.ingest(packets)
                self._undetected.extend(packets)
                await self._detect()
                if ticks % STORE_EVERY_SECONDS == 0:
                    await self._save()
                self._out.publish("snapshot", self.snapshot())
                if self._engine is not None and not self._engine.is_running:
                    raise CaptureError("The network interface stopped delivering packets.")
        except Exception as exc:
            logger.exception("Monitoring stopped unexpectedly")
            # Runs outside this task so that _finish can complete normally
            self._crash_task = asyncio.create_task(self._handle_crash(str(exc)))

    async def _handle_crash(self, message: str) -> None:
        async with self._lock:
            if self.is_running:
                await self._finish("failed", message)
                self._out.publish("error", message)

    async def _detect(self, final: bool = False) -> None:
        """Run detectors on every second that is complete."""
        current = datetime.now(timezone.utc).replace(microsecond=0)
        ready = [p for p in self._undetected if final or second_of(p) < current]
        self._undetected = [p for p in self._undetected if not (final or second_of(p) < current)]
        for second, detections in self._run_detectors(ready, self._rules, self._ml):
            await self._alerts.record(
                detections, session_id=self.session_id, is_sample=self.mode == "sample", detected_at=second
            )
        self._unsaved.extend(ready)

    @staticmethod
    def _run_detectors(
        packets: list[PacketMetadata], rules: RuleEngine, ml: MLDetector | None
    ) -> list[tuple[datetime, list[Detection]]]:
        found = []
        for second, group in groupby(sorted(packets, key=lambda p: p.timestamp), key=second_of):
            batch = list(group)
            detections = rules.process(second, batch)
            if ml is not None:
                metric_rows, *_ = aggregate_metadata_windows(batch, uuid.UUID(int=0))
                detections += ml.process(second, metric_rows[0])
            if detections:
                found.append((second, detections))
        return found

    async def _save(self) -> None:
        packets, self._unsaved = self._unsaved, []
        if not packets or self.session_id is None or self._db.session_factory is None:
            return
        try:
            async with self._db.session_factory() as db:
                await persist_packet_batch(
                    db, self._repo, session_id=self.session_id, packets=packets,
                    max_endpoints_per_window=self._settings.max_endpoints_per_window,
                    endpoint_window_seconds=STORE_EVERY_SECONDS,
                )
            self._storage_error = None
        except Exception as exc:
            logger.exception("Could not store traffic metrics")
            self._storage_error = f"Last save failed: {type(exc).__name__}"

    # ----- .pcap import ----------------------------------------------------

    async def import_pcap(self, path: Path, display_name: str) -> dict[str, Any]:
        """Analyse a capture file (e.g. from Wireshark) as its own finished session."""
        if self._db.session_factory is None:
            raise CaptureError("Importing a capture file needs the database.")
        limit = self._settings.pcap_max_packets
        packets = await asyncio.to_thread(PacketCaptureEngine.read_pcap_file, path, limit)
        if not packets:
            raise CaptureError("The file contains no packets.")
        found = await asyncio.to_thread(
            self._run_detectors, packets, RuleEngine(self._settings), None
        )
        async with self._db.session_factory() as db:
            row = await self._repo.create_session(db, mode="pcap_replay", source_file=display_name[:255])
            try:
                _, _, count, size = await persist_packet_batch(
                    db, self._repo, session_id=row.id, packets=packets,
                    max_endpoints_per_window=self._settings.max_endpoints_per_window,
                    endpoint_window_seconds=STORE_EVERY_SECONDS,
                )
                await rollup_session(db, row.id)
                await self._repo.complete_session(
                    db, row.id, status="completed", total_packets=count, total_bytes=size
                )
            except Exception as exc:
                await db.rollback()
                await self._repo.complete_session(db, row.id, status="failed", error_message=type(exc).__name__)
                raise
        alerts = 0
        for second, detections in found:
            alerts += len(await self._alerts.record(detections, session_id=row.id, detected_at=second, notify=False))
        return {
            "session_id": str(row.id), "packets": count, "bytes": size, "alerts": alerts,
            "truncated": len(packets) >= limit,
        }

    # ----- upkeep ----------------------------------------------------------

    async def _maintenance(self) -> None:
        minutes = 0
        while True:
            await asyncio.sleep(60 if minutes else 5)
            if self._db.session_factory is not None:
                try:
                    async with self._db.session_factory() as db:
                        if self.session_id is not None:
                            await rollup_session(
                                db, self.session_id, since=datetime.now(timezone.utc) - timedelta(minutes=3)
                            )
                        if minutes % 60 == 0:
                            await enforce_retention_policy(db, self._settings)
                except Exception as exc:
                    logger.warning("Maintenance skipped: %s", type(exc).__name__)
            minutes += 1

    # ----- views -----------------------------------------------------------

    def status(self) -> dict[str, Any]:
        stats = self._engine.stats if self._engine else {}
        model = self._models.get(self._source)
        return {
            "running": self.is_running,
            "mode": self.mode,
            "session_id": str(self.session_id) if self.session_id else None,
            "interface": self.interface,
            "bpf_filter": self.bpf_filter,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "dropped_packets": stats.get("dropped_count", 0),
            "storage_error": self._storage_error,
            "ml": {
                "active": self._ml is not None,
                "model": self._ml.model.version if self._ml else None,
                "last_score": self._ml.last_score if self._ml else None,
                # Set when a model exists, so the dashboard can say why it is not used here
                "trained_on": (model.interface or "all interfaces") if model else None,
            },
        }

    def snapshot(self) -> dict[str, Any]:
        return {"status": self.status(), **self.analytics.snapshot()}
