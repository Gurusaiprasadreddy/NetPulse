"""Store detections and push them to dashboards."""

from datetime import datetime, timezone
import logging
from typing import Any
import uuid

from app.anomaly.rules import Detection
from app.db.models import AnomalyAlert
from app.db.session import DatabaseManager
from app.services.broadcast import Broadcaster
from app.services.notify import Notifier

logger = logging.getLogger(__name__)


def alert_to_dict(alert: AnomalyAlert) -> dict[str, Any]:
    return {
        "id": str(alert.id),
        "session_id": str(alert.session_id) if alert.session_id else None,
        "detected_at": alert.detected_at.isoformat(),
        "is_sample": alert.is_sample,
        "detector_type": alert.detector_type,
        "rule": alert.rule_or_model_name,
        "category": alert.category,
        "severity": alert.severity,
        "score": alert.score,
        "source_ip": str(alert.source_ip) if alert.source_ip else None,
        "summary": alert.summary,
        "explanation": alert.explanation,
        "metrics": alert.metrics_snapshot,
        "status": alert.status,
    }


class AlertService:
    def __init__(self, db: DatabaseManager, broadcaster: Broadcaster, notifier: Notifier | None = None) -> None:
        self._db = db
        self._broadcaster = broadcaster
        self._notifier = notifier

    async def record(
        self,
        detections: list[Detection],
        *,
        session_id: uuid.UUID | None = None,
        is_sample: bool = False,
        detected_at: datetime | None = None,
        notify: bool = True,
    ) -> list[dict[str, Any]]:
        if not detections:
            return []
        rows = [
            AnomalyAlert(
                id=uuid.uuid4(),
                session_id=session_id,
                detected_at=detected_at or datetime.now(timezone.utc),
                is_sample=is_sample,
                detector_type=d.detector_type,
                rule_or_model_name=d.rule,
                category=d.category,
                severity=d.severity,
                score=d.score,
                source_ip=d.source_ip,
                summary=d.summary[:255],
                explanation=d.explanation,
                metrics_snapshot={**d.metrics, "target": d.target},
                status="open",
            )
            for d in detections
        ]
        payloads = [alert_to_dict(row) for row in rows]
        if self._db.session_factory is not None:
            try:
                async with self._db.session_factory() as db:
                    db.add_all(rows)
                    await db.commit()
            except Exception:
                # Still show the alert live even if it could not be stored
                logger.exception("Could not store %d alert(s)", len(rows))
        if notify:
            for payload in payloads:
                self._broadcaster.publish("alert", payload)
                if self._notifier is not None:
                    self._notifier.submit(payload)
        return payloads
