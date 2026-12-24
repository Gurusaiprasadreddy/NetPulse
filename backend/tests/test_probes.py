"""Ping packet building, reply matching and probe statistics."""

import platform
import socket
import struct

import pytest

from app.core.config import Settings
from app.health.icmp import build_echo_request, checksum, parse_icmp_reply, send_echo
from app.health.probes import Target, parse_targets, run_probe, summarize
from app.services.health_monitor import HealthMonitor


def test_checksum_of_a_valid_packet_is_zero() -> None:
    assert checksum(build_echo_request(7, 9)) == 0
    assert checksum(bytes.fromhex("0001f203f4f5f6f7")) == 0x220D  # RFC 1071 example


def test_reply_matching() -> None:
    ip = b"\x45" + b"\0" * 19
    reply = struct.pack("!BBHHH", 0, 0, 0, 7, 9)
    assert parse_icmp_reply(ip + reply, 7, 9) == "reply"
    assert parse_icmp_reply(ip + reply, 7, 10) is None
    expired = struct.pack("!BBHI", 11, 0, 0, 0) + ip + build_echo_request(7, 9)[:8]
    assert parse_icmp_reply(ip + expired, 7, 9) == "ttl_expired"
    assert parse_icmp_reply(b"short", 7, 9) is None


def test_summary_statistics() -> None:
    t = Target("t", "h", "icmp")
    r = summarize(t, [10, 14, None, 12])
    assert (r.packet_loss_pct, r.rtt_min_ms, r.rtt_avg_ms, r.rtt_max_ms, r.jitter_ms) == (25, 10, 12, 14, 3)
    assert r.status == "degraded"
    assert summarize(t, [None, None]).status == "down"
    assert summarize(t, [5, 5]).status == "up"


def test_target_parsing() -> None:
    assert parse_targets(["icmp:1.1.1.1", "tcp:a.com:443", "dns:b.com"]) == [
        Target("Ping 1.1.1.1", "1.1.1.1", "icmp"),
        Target("TCP a.com:443", "a.com", "tcp", 443),
        Target("DNS lookup b.com", "b.com", "dns"),
    ]
    for bad in ("tcp:a.com", "ftp:x", "icmp:a b"):
        with pytest.raises(ValueError):
            parse_targets([bad])


def test_tcp_probe_against_local_server() -> None:
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
        assert run_probe(Target("t", "127.0.0.1", "tcp", port)).status == "up"
    assert run_probe(Target("t", "127.0.0.1", "tcp", port)).status == "down"


@pytest.mark.skipif(platform.system() != "Windows", reason="raw sockets need root elsewhere")
def test_ping_localhost() -> None:
    reply = send_echo("127.0.0.1")
    assert reply.status == "reply" and reply.address == "127.0.0.1"


def test_outage_alert_only_after_two_failures_and_softer_if_never_reachable() -> None:
    monitor = HealthMonitor(Settings(_env_file=None), None, None, None)
    t = Target("t", "h", "icmp")
    down, up = summarize(t, [None]), summarize(t, [5])
    assert monitor._check_outage(down) is None
    assert monitor._check_outage(down).severity == "low"  # never answered: probably blocked
    assert monitor._check_outage(up) is None
    assert monitor._check_outage(down) is None
    assert monitor._check_outage(down).rule == "target_down"
    assert monitor._check_outage(down) is None  # one outage, one alert
