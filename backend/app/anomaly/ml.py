"""Machine learning anomaly detection on per-second traffic features.

An Isolation Forest finds unusual combinations of values. It cannot rate a value beyond its training range as worse
than the edge of that range, so on its own it misses floods. A distance check covers those: it flags seconds that lie
far outside anything in the training data.
"""

from collections import deque
from dataclasses import dataclass
from datetime import datetime
import math
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from app.anomaly.rules import Detection

MODEL_DIR = Path(__file__).resolve().parents[2] / "data" / "models"
MIN_TRAINING_ROWS = 120

FEATURE_LABELS = {
    "log_packets": "packets per second",
    "log_bytes": "bytes per second",
    "avg_packet_size": "average packet size",
    "udp_ratio": "share of UDP",
    "dns_ratio": "share of DNS",
    "icmp_ratio": "share of ICMP",
    "syn_ratio": "share of connection requests (SYN)",
    "log_src_ips": "number of source addresses",
    "log_dst_ips": "number of destination addresses",
}
FEATURE_NAMES = list(FEATURE_LABELS)

# Smallest spread per feature. Without it, a single ping would be "extreme" to a model that has never seen one.
_MIN_SPREAD = np.array([0.1, 0.1, 20.0, 0.02, 0.02, 0.02, 0.02, 0.1, 0.1])
_MIN_DISTANCE_LIMIT = 6.0


def extract_features(row: dict[str, Any]) -> list[float]:
    """Turn one 1-second metric row into the model's input vector."""
    packets = max(int(row["packet_count"]), 1)
    return [
        math.log1p(row["packet_count"]),
        math.log1p(row["byte_count"]),
        row["byte_count"] / packets,
        row["udp_count"] / packets,
        row["dns_count"] / packets,
        row["icmp_count"] / packets,
        row["syn_count"] / packets,
        math.log1p(row["unique_src_ips"]),
        math.log1p(row["unique_dst_ips"]),
    ]


@dataclass
class TrainedModel:
    version: str
    source: str  # "live" or "sample": demo traffic must never define what is normal for you
    forest: IsolationForest
    mean: np.ndarray
    std: np.ndarray
    sample_count: int
    contamination: float
    distance_limit: float = _MIN_DISTANCE_LIMIT  # in standard deviations
    interface: str | None = None  # normal traffic differs per interface; None fits any

    def fits(self, interface: str | None, bpf_filter: str | None) -> bool:
        """A filter hides most traffic and another interface carries different traffic: both would look unusual."""
        return self.source == "sample" or (not bpf_filter and self.interface in (None, interface))

    def score(self, row: dict[str, Any]) -> tuple[float, list[dict[str, Any]]]:
        """Return (score, top reasons). A negative score means unusual."""
        x = np.array(extract_features(row))
        z = (x - self.mean) / self.std
        distance_score = max(1 - float(np.abs(z).max()) / self.distance_limit, -1.0)
        score = min(float(self.forest.decision_function(x.reshape(1, -1))[0]), distance_score)
        order = np.argsort(-np.abs(z))[:3]
        reasons = [
            {
                "feature": FEATURE_LABELS[FEATURE_NAMES[i]],
                "direction": "higher" if z[i] > 0 else "lower",
                "deviations": round(float(abs(z[i])), 1),
            }
            for i in order
        ]
        return score, reasons


def train_model(
    rows: list[dict[str, Any]], *, version: str, source: str, contamination: float = 0.01, interface: str | None = None
) -> TrainedModel:
    if len(rows) < MIN_TRAINING_ROWS:
        raise ValueError(
            f"Need at least {MIN_TRAINING_ROWS} seconds of traffic to learn from, but only {len(rows)} are stored."
        )
    x = np.array([extract_features(r) for r in rows])
    forest = IsolationForest(n_estimators=100, contamination=contamination, random_state=42)
    forest.fit(x)
    mean, std = x.mean(axis=0), np.maximum(x.std(axis=0), _MIN_SPREAD)
    # Bursty networks have wide normal swings, so the limit always stays above the largest one in the training data
    largest = float(np.abs((x - mean) / std).max())
    limit = max(_MIN_DISTANCE_LIMIT, 1.25 * largest)
    return TrainedModel(version, source, forest, mean, std, len(rows), contamination, limit, interface)


def save_model(model: TrainedModel) -> Path:
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    path = MODEL_DIR / f"{model.version}.joblib"
    joblib.dump(model, path)
    return path


def load_model(file_name: str) -> TrainedModel:
    """Load a model by bare file name. joblib files can run code, so only MODEL_DIR is trusted."""
    path = MODEL_DIR / Path(file_name).name
    model = joblib.load(path)
    if not isinstance(model, TrainedModel):
        raise ValueError(f"{path.name} is not a NetPulse model")
    return model


class MLDetector:
    """Raises an alert when several recent seconds look unusual to the model."""

    def __init__(self, model: TrainedModel, cooldown_seconds: int = 60) -> None:
        self.model = model
        self._cooldown = cooldown_seconds
        self._recent: deque[bool] = deque(maxlen=5)
        self._last_seen: dict[str, datetime] = {}  # by main cause, so a new kind of attack is not silenced
        self.last_score: float | None = None

    def process(self, second: datetime, row: dict[str, Any]) -> list[Detection]:
        score, reasons = self.model.score(row)
        self.last_score = round(score, 4)
        self._recent.append(score < 0)
        if score >= 0 or sum(self._recent) < 3:
            return []
        cause = reasons[0]["feature"]
        last = self._last_seen.get(cause)
        silent = last is not None and (second - last).total_seconds() < self._cooldown
        self._last_seen[cause] = second
        if silent:
            return []
        reason_text = "; ".join(f"{r['feature']} is {r['direction']} than usual" for r in reasons)
        return [Detection(
            rule="isolation_forest", category="unusual_pattern", severity="medium",
            score=round(score, 4), detector_type="ml",
            summary="Machine learning: traffic does not match your normal pattern",
            explanation=(
                f"At least 3 of the last 5 seconds looked unusual to a model trained on {self.model.sample_count} "
                f"seconds of earlier traffic. Biggest differences: {reason_text}. The model knows what is rare, "
                "not what is malicious, so treat this as a hint to investigate."
            ),
            metrics={"score": round(score, 4), "model": self.model.version, "reasons": reasons},
        )]
