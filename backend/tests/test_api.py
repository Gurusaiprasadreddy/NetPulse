"""End-to-end API tests against the separate netpulse_test database."""

from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
import time
import uuid

from fastapi.testclient import TestClient
import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap
from starlette.websockets import WebSocketDisconnect

import app.anomaly.ml as ml_module
from app.api.v1.sessions import _fill_gaps
from app.capture.pipeline import persist_packet_batch
from app.capture.simulator import TrafficSimulator
from app.db.repository import MetadataRepository
from app.main import create_app

API = "/api/v1"


@pytest.fixture
def client(require_db: None, tmp_path, monkeypatch) -> Iterator[TestClient]:
    monkeypatch.setattr(ml_module, "MODEL_DIR", tmp_path / "models")
    with TestClient(create_app()) as c:
        yield c


def test_demo_session_streams_and_is_stored(client: TestClient) -> None:
    assert client.post(f"{API}/capture/demo").json()["mode"] == "sample"
    assert client.post(f"{API}/capture/demo").status_code == 409
    with client.websocket_connect(f"{API}/ws/live") as ws:
        deadline = time.time() + 8
        while time.time() < deadline:
            msg = ws.receive_json()
            if msg["type"] == "snapshot" and msg["data"]["totals"]["packets"] > 0:
                break
        else:
            pytest.fail("no live packets arrived")
    session_id = client.get(f"{API}/capture/status").json()["session_id"]
    assert client.delete(f"{API}/sessions/{session_id}").status_code == 409  # still running
    time.sleep(2)
    assert client.post(f"{API}/capture/stop").json()["running"] is False

    detail = client.get(f"{API}/sessions/{session_id}").json()
    assert detail["session"]["status"] == "stopped"
    assert detail["session"]["is_sample"] is True
    # Everything that was counted live was also stored
    assert detail["totals"]["packet_count"] == detail["session"]["total_packets"] > 0
    assert sum(detail["protocols"].values()) == detail["totals"]["packet_count"]
    assert detail["top_hosts"][0]["ip"].count(".") == 3 and "/" not in detail["top_hosts"][0]["ip"]
    csv_lines = client.get(f"{API}/sessions/{session_id}/export.csv").text.splitlines()
    assert csv_lines[0].startswith("bucket_time") and len(csv_lines) >= 2
    assert client.delete(f"{API}/sessions/{session_id}").status_code == 204
    assert client.get(f"{API}/sessions/{session_id}").status_code == 404


def test_pcap_import_detects_port_scan_and_alert_triage(client: TestClient, tmp_path) -> None:
    scan = []
    for port in range(1, 61):
        pkt = Ether() / IP(src="10.0.0.66", dst="10.0.0.5") / TCP(sport=40000, dport=port, flags="S")
        pkt.time = 1_600_000_000 + port * 0.05  # 2020: old timestamps must survive retention
        scan.append(pkt)
    path = tmp_path / "scan.pcap"
    wrpcap(str(path), scan)
    result = client.post(f"{API}/capture/pcap", files={"file": ("scan.pcap", path.read_bytes())}).json()
    assert result["packets"] == 60 and result["alerts"] == 1 and result["truncated"] is False

    detail = client.get(f"{API}/sessions/{result['session_id']}").json()
    assert detail["session"]["is_sample"] is False
    alert = detail["alerts"][0]
    assert (alert["rule"], alert["source_ip"]) == ("port_scan", "10.0.0.66")
    updated = client.patch(f"{API}/alerts/{alert['id']}", json={"status": "acknowledged"})
    assert updated.json()["status"] == "acknowledged"
    assert client.patch(f"{API}/alerts/{alert['id']}", json={"status": "nonsense"}).status_code == 422
    listed = client.get(f"{API}/alerts", params={"status": "acknowledged"}).json()["alerts"]
    assert alert["id"] in [a["id"] for a in listed]
    client.delete(f"{API}/sessions/{result['session_id']}")


@pytest.mark.parametrize("name,data,code", [
    ("notes.txt", b"hello", 400),
    ("fake.pcap", b"this is not a capture file", 400),
])
def test_bad_uploads_are_rejected(client: TestClient, name: str, data: bytes, code: int) -> None:
    assert client.post(f"{API}/capture/pcap", files={"file": (name, data)}).status_code == code


def test_start_errors_are_readable(client: TestClient) -> None:
    r = client.post(f"{API}/capture/start", json={"interface": "NoSuchAdapter"})
    assert r.status_code == 400 and "not found" in r.json()["detail"]
    assert client.get(f"{API}/capture/status").json()["running"] is False


def test_training_needs_enough_data(client: TestClient) -> None:
    r = client.post(f"{API}/ml/train", json={"source": "live", "hours": 1})
    assert r.status_code == 400 and "at least" in r.json()["detail"]


def test_train_activate_and_reload_model(client: TestClient) -> None:
    async def seed_demo_history() -> uuid.UUID:
        repo, sim = MetadataRepository(), TrafficSimulator(include_attacks=False)
        start = datetime.now(timezone.utc) - timedelta(minutes=10)
        packets = [p for i in range(200) for p in sim.next_second(start + timedelta(seconds=i))]
        async with client.app.state.db_manager.session_factory() as db:
            session = await repo.create_session(db, mode="sample", is_sample=True)
            await persist_packet_batch(db, repo, session_id=session.id, packets=packets)
            await repo.complete_session(db, session.id)
            return session.id

    session_id = client.portal.call(seed_demo_history)
    result = client.post(f"{API}/ml/train", json={"source": "sample", "hours": 1})
    assert result.status_code == 200, result.text
    version = result.json()["version"]
    with TestClient(create_app()) as restarted:  # the model must survive a restart
        assert restarted.post(f"{API}/capture/demo").json()["ml"]["model"] == version
        demo_id = restarted.get(f"{API}/capture/status").json()["session_id"]
        restarted.post(f"{API}/capture/stop")
        restarted.delete(f"{API}/sessions/{demo_id}")
    client.delete(f"{API}/sessions/{session_id}")


def test_live_model_learns_from_and_applies_to_one_interface(client: TestClient) -> None:
    async def seed(interface: str, seconds: int, bpf_filter: str | None = None) -> uuid.UUID:
        repo, sim = MetadataRepository(), TrafficSimulator(include_attacks=False)
        start = datetime.now(timezone.utc) - timedelta(minutes=10)
        packets = [p for i in range(seconds) for p in sim.next_second(start + timedelta(seconds=i))]
        async with client.app.state.db_manager.session_factory() as db:
            row = await repo.create_session(db, mode="live", is_sample=False, interface_name=interface, bpf_filter=bpf_filter)
            await persist_packet_batch(db, repo, session_id=row.id, packets=packets)
            await repo.complete_session(db, row.id)
            return row.id

    ids = [client.portal.call(seed, *args) for args in (("Main", 150), ("Other", 40), ("Main", 60, "port 53"))]
    try:
        assert client.get(f"{API}/ml/status").json()["live_interface"] == "Main"
        assert client.post(f"{API}/ml/train", json={"source": "live", "hours": 1}).json()["sample_count"] <= 150
        model = client.app.state.monitor._models["live"]
        assert model.fits("Main", None)
        assert not model.fits("Other", None) and not model.fits("Main", "port 53")
    finally:
        for session_id in ids:
            client.delete(f"{API}/sessions/{session_id}")


def test_other_websites_cannot_control_the_api(client: TestClient) -> None:
    evil = {"Origin": "https://evil.example"}
    assert client.post(f"{API}/capture/stop", headers=evil).status_code == 403
    assert client.post(f"{API}/capture/stop", headers={"Origin": "http://localhost:5173"}).status_code == 200
    assert client.get(f"{API}/health", headers={"Host": "evil.example"}).status_code == 400
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(f"{API}/ws/live", headers=evil) as ws:
            ws.receive_json()


def test_traceroute_rejects_unsafe_input(client: TestClient) -> None:
    for host in ("-n 5", "a;b", "http://x"):
        assert client.post(f"{API}/network/traceroute", json={"host": host}).status_code == 400


def test_history_timeline_shows_quiet_seconds_as_zero() -> None:
    filled = _fill_gaps([{"t": 100.0, "packets_per_s": 5, "bits_per_s": 1}, {"t": 103.0, "packets_per_s": 7, "bits_per_s": 1}], 1)
    assert [p["packets_per_s"] for p in filled] == [5, 0, 0, 7]


def test_hosts_modules_and_rules(client: TestClient) -> None:
    idle = {m["name"]: m["state"] for m in client.get(f"{API}/system/modules").json()}
    assert idle["Database"] == "ok" and idle["Protocol analysis"] == "idle" and idle["Network health"] == "off"
    rules = client.get(f"{API}/detection/rules").json()
    assert len(rules) == 7 and all(r["limit"] and r["fired_7d"] >= 0 for r in rules)

    client.post(f"{API}/capture/demo")
    time.sleep(3)
    listed = client.get(f"{API}/analytics/hosts").json()
    assert listed["total"] == len(listed["hosts"]) > 3
    mine = next(h for h in listed["hosts"] if h["ip"] == "192.168.1.10")
    assert mine["scope"] == "this_computer"
    assert {h["scope"] for h in listed["hosts"]} >= {"internet", "local_network"}
    detail = client.get(f"{API}/analytics/hosts/192.168.1.10").json()
    assert detail["peers"] and detail["app_packets"]
    assert client.get(f"{API}/analytics/hosts/9.9.9.9").status_code == 404
    running = {m["name"]: m["state"] for m in client.get(f"{API}/system/modules").json()}
    assert running["Protocol analysis"] == running["Detection rules"] == "ok"
    session_id = client.get(f"{API}/capture/status").json()["session_id"]
    client.post(f"{API}/capture/stop")
    client.delete(f"{API}/sessions/{session_id}")
    assert client.get(f"{API}/alerts", params={"source_ip": "not-an-ip"}).status_code == 422
