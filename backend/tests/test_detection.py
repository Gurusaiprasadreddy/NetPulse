"""Detection tests: each attack is found, and normal traffic stays quiet."""

from datetime import datetime, timedelta, timezone

import pytest

from app.analytics.handshakes import HandshakeTracker
from app.analytics.live import LiveAnalytics
from app.anomaly.ml import MLDetector, train_model
from app.anomaly.rules import RuleEngine
from app.capture.pipeline import aggregate_metadata_windows
from app.capture.simulator import ATTACKS, CYCLE_SECONDS, TrafficSimulator
from app.core.config import Settings
from app.protocols.schemas import PacketMetadata

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


def tcp(ms: float, src: str, sport: int, dst: str, dport: int, flags: str, seq=0, ack=0) -> PacketMetadata:
    return PacketMetadata(
        timestamp=T0 + timedelta(milliseconds=ms), src_ip=src, src_port=sport, dst_ip=dst, dst_port=dport,
        protocol="TCP", packet_size=60, tcp_flags=flags, tcp_seq=seq, tcp_ack=ack,
    )


def run(seconds: int, attacks: bool, seed: int = 7) -> list[tuple[int, str]]:
    sim, engine = TrafficSimulator(seed=seed, include_attacks=attacks), RuleEngine(Settings(_env_file=None))
    hits = []
    for i in range(seconds):
        now = T0 + timedelta(seconds=i)
        hits += [(i, d.rule) for d in engine.process(now, sim.next_second(now))]
    return hits


@pytest.mark.parametrize("seed", [1, 7, 42])
def test_every_simulated_attack_is_found_once_during_its_window(seed: int) -> None:
    hits = run(CYCLE_SECONDS, attacks=True, seed=seed)
    assert sorted(r for _, r in hits) == sorted(name for _, _, name in ATTACKS)
    windows = {name: (start, end) for start, end, name in ATTACKS}
    for second, rule in hits:
        start, end = windows[rule]
        assert start <= second <= end


@pytest.mark.parametrize("seed", [1, 7, 42])
def test_normal_traffic_raises_no_rule_alerts(seed: int) -> None:
    assert run(600, attacks=False, seed=seed) == []


def test_busy_healthy_server_is_not_a_syn_flood() -> None:
    engine = RuleEngine(Settings(_env_file=None))
    packets = []
    for i in range(300):
        src = f"10.0.{i // 250}.{i % 250 + 1}"
        packets += [tcp(i, src, 5000, "10.9.9.9", 443, "S"), tcp(i, src, 5000, "10.9.9.9", 443, "A"),
                    tcp(i, src, 5000, "10.9.9.9", 443, "PA")]
    assert [d.rule for d in engine.process(T0, packets)] == []


def test_handshake_outcomes_and_rtt() -> None:
    t = HandshakeTracker(timeout_seconds=5)
    # Sequence number wraps around at 2**32
    t.observe(tcp(0, "a", 1, "s", 80, "S", seq=2**32 - 1))
    t.observe(tcp(20, "s", 80, "a", 1, "SA", seq=500, ack=0))
    t.observe(tcp(21, "a", 1, "s", 80, "A", seq=0, ack=501))
    t.observe(tcp(30, "a", 2, "s", 81, "S", seq=9))
    t.observe(tcp(31, "s", 81, "a", 2, "RA", ack=10))
    t.observe(tcp(40, "a", 3, "s", 82, "S", seq=9))
    t.observe(tcp(1040, "a", 3, "s", 82, "S", seq=9))
    t.expire(T0 + timedelta(seconds=30))
    snap = t.snapshot()
    assert snap["counts"] == {"established": 1, "refused": 1, "aborted": 0, "no_reply": 1, "half_open": 0}
    assert snap["median_rtt_ms"] == 20
    assert snap["recent"][0]["syn_retries"] == 1


def test_live_snapshot_counts_and_direction() -> None:
    live = LiveAnalytics(local_ips={"10.0.0.1"})
    live.ingest([tcp(0, "10.0.0.1", 1, "8.8.8.8", 443, "S"), tcp(5, "8.8.8.8", 443, "10.0.0.1", 1, "SA")])
    snap = live.snapshot(now=T0 + timedelta(seconds=1))
    assert snap["totals"] == {"packets": 2, "bytes": 120}
    assert len(snap["timeline"]) == 60
    assert snap["timeline"][-1]["bytes_in"] == snap["timeline"][-1]["bytes_out"] == 60
    assert snap["conversations"] == [{"a": "10.0.0.1", "b": "8.8.8.8", "packets": 2, "bytes": 120}]
    assert snap["protocols"]["TCP"] == 2


def _rows(seconds: int, attacks: bool, seed: int):
    sim, rows = TrafficSimulator(seed=seed, include_attacks=attacks), []
    for i in range(seconds):
        now = T0 + timedelta(seconds=i)
        metric, *_ = aggregate_metadata_windows(sim.next_second(now), None)
        rows.append(metric[0])
    return rows


def test_isolation_forest_learns_normal_and_flags_floods() -> None:
    model = train_model(_rows(600, False, seed=1), version="test", source="sample")
    detector = MLDetector(model)
    alerts = [
        (i, d) for i, row in enumerate(_rows(CYCLE_SECONDS, True, seed=2))
        for d in detector.process(T0 + timedelta(seconds=i), row)
    ]
    windows = [(start, end + 5) for start, end, _ in ATTACKS]
    assert any(115 <= i <= 122 for i, _ in alerts), "SYN flood should look unusual"
    assert all(any(s <= i <= e for s, e in windows) for i, _ in alerts)

    with pytest.raises(ValueError, match="at least"):
        train_model([], version="x", source="live")


def test_model_flags_every_flood_after_two_minutes_of_training() -> None:
    model = train_model(_rows(120, False, seed=3), version="test", source="sample")
    detector = MLDetector(model, cooldown_seconds=0)
    alerted = {i for i, row in enumerate(_rows(CYCLE_SECONDS, True, seed=4))
               if detector.process(T0 + timedelta(seconds=i), row)}
    for start, end, name in ATTACKS:
        if name != "arp_spoof":  # one packet: a case for the rule, not for traffic statistics
            assert alerted & set(range(start, end + 1)), f"{name} should look unusual"


def test_endpoint_window_merges_rows() -> None:
    packets = [tcp(i * 1000, "10.0.0.1", 1, "10.0.0.2", 80, "A") for i in range(10)]
    metrics, endpoints, *_ = aggregate_metadata_windows(packets, None, endpoint_window_seconds=10)
    assert len(metrics) == 10
    assert len(endpoints) == 1 and endpoints[0]["packet_count"] == 10


def _arp_requests(src: str, hosts: int) -> list[PacketMetadata]:
    return [PacketMetadata(timestamp=T0, src_ip=src, dst_ip=f"10.0.0.{i + 1}", protocol="ARP", packet_size=60)
            for i in range(hosts)]


def test_host_sweep_tolerates_routers_and_windows_update() -> None:
    engine = RuleEngine(Settings(_env_file=None))
    update_peers = [tcp(i, "10.0.0.7", 5000 + i, f"10.0.1.{i + 1}", 7680, "S") for i in range(30)]
    assert engine.process(T0, _arp_requests("10.0.0.254", 32) + update_peers) == []


def test_host_sweep_finds_real_scans() -> None:
    engine = RuleEngine(Settings(_env_file=None))
    ssh_hunt = [tcp(i, "10.0.0.8", 5000 + i, f"10.0.1.{i + 1}", 22, "S") for i in range(25)]
    found = engine.process(T0, _arp_requests("10.0.0.9", 200) + ssh_hunt)
    assert {(d.rule, d.source_ip) for d in found} == {("host_sweep", "10.0.0.8"), ("host_sweep", "10.0.0.9")}


def test_loopback_traffic_is_not_counted_twice() -> None:
    live = LiveAnalytics(local_ips={"127.0.0.1"})
    live.ingest([tcp(0, "127.0.0.1", 1, "127.0.0.1", 80, "S")])
    host = live.snapshot(now=T0 + timedelta(seconds=1))["top_talkers"][0]
    assert host["sent"] + host["received"] == 60


def test_host_registry_is_bounded() -> None:
    live = LiveAnalytics()
    live.MAX_HOSTS = 50
    live.ingest([tcp(i, f"10.1.{i // 250}.{i % 250}", 1, "10.0.0.1", 80, "S") for i in range(1000)])
    view = live.hosts()
    assert view["total"] <= 50
    assert any(h["ip"] == "10.0.0.1" for h in view["hosts"])  # active hosts are kept


def test_simulator_covers_every_second_once_despite_timer_drift():
    simulator = TrafficSimulator(include_attacks=False)
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    seconds = []
    # A late timer skips a second (1.9 to 3.1), an early one lands in the same second twice
    for offset in (0.0, 0.9, 1.9, 3.1, 4.0):
        packets = simulator.advance_to(start + timedelta(seconds=offset))
        seconds += sorted({int(p.timestamp.timestamp() - start.timestamp()) for p in packets})
    assert seconds == [0, 1, 2, 3, 4]
    assert simulator.advance_to(start + timedelta(hours=1))[0].timestamp >= start + timedelta(hours=1)


def feed(events: dict[int, list[PacketMetadata]], seconds: int) -> list[str]:
    """Play packets at the given seconds and return the alert summaries."""
    engine = RuleEngine(Settings(_env_file=None))
    return [
        d.summary for i in range(seconds) for d in engine.process(T0 + timedelta(seconds=i), events.get(i, []))
    ]


def icmp(src: str, dst: str, kind: int) -> PacketMetadata:
    return PacketMetadata(timestamp=T0, src_ip=src, dst_ip=dst, protocol="ICMP", packet_size=60, icmp_type=kind)


def test_many_accepted_connections_are_not_a_port_scan() -> None:
    """An FTP server opens a new connection to a new port for every file."""
    events = {
        i: [p for n in range(5) for p in (
            tcp(0, "10.0.0.1", 20, "10.0.0.2", 5000 + 5 * i + n, "S"),
            tcp(1, "10.0.0.2", 5000 + 5 * i + n, "10.0.0.1", 20, "SA"),
        )] for i in range(20)
    }
    assert feed(events, 20) == []


def test_slow_port_scan_is_found_once() -> None:
    events = {i * 15: [tcp(0, "10.0.0.1", 40000, "10.0.0.2", 100 + i, "S")] for i in range(20)}
    assert feed(events, 400) == ["Slow port scan: 10.0.0.1 probed 8 ports on 10.0.0.2"]


@pytest.mark.parametrize("flags", ["F", "", "FPU"])
def test_stealth_scan_needs_few_ports(flags: str) -> None:
    events = {i * 60: [tcp(0, "10.0.0.1", 40000, "10.0.0.2", 100 + i, flags)] for i in range(4)}
    assert feed(events, 240) == ["Stealth port scan: 10.0.0.1 probed 3 ports on 10.0.0.2"]


def test_udp_scan_is_found_through_unreachable_answers() -> None:
    def probe(port: int, src_port: int) -> list[PacketMetadata]:
        udp = PacketMetadata(timestamp=T0, src_ip="10.0.0.1", src_port=src_port, dst_ip="10.0.0.2", dst_port=port,
                             protocol="UDP", packet_size=60)
        return [udp, icmp("10.0.0.2", "10.0.0.1", 3)]

    assert len(feed({i: probe(100 + i, 40000) for i in range(12)}, 12)) == 1
    # A server answering too late gets the same "unreachable", but it is not scanning
    assert feed({i: probe(50000 + i, 443) for i in range(30)}, 30) == []


def test_slow_ping_sweep() -> None:
    events = {i * 10: [icmp("10.0.0.1", f"10.0.0.{i + 2}", 8)] for i in range(12)}
    assert feed(events, 130) == ["Slow host sweep: 10.0.0.1 pinged 10 hosts"]


def test_only_unrequested_ping_replies_are_a_flood() -> None:
    replies = [icmp(f"10.0.1.{n}", "10.0.0.2", 0) for n in range(60)]
    requests = [icmp("10.0.0.2", f"10.0.1.{n}", 8) for n in range(10)] * 6
    assert len(feed({0: replies, 5: replies}, 10)) == 1
    assert not [s for s in feed({0: requests + replies}, 10) if "reply" in s]


def test_flood_with_invented_senders_does_not_fill_the_memory() -> None:
    from app.anomaly import rules

    counter = rules._SlowCounter()
    for n in range(rules.MAX_TRACKED + 100):
        counter.add(n, 1, T0)
    assert len(counter._seen) == rules.MAX_TRACKED
