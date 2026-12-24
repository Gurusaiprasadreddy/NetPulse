"""Tests for independent PacketCaptureEngine lifecycle, .pcap replay, and sample mode."""

from pathlib import Path
import socket
import time

import pytest
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from app.capture.exceptions import CaptureError, InvalidFilterError
from app.capture.interfaces import discover_interfaces
from app.capture.sample_data import generate_sample_packets
from app.capture.sniffer import PacketCaptureEngine


def test_sample_data_mode_distinct_from_live_traffic() -> None:
    """Sample packets must always be flagged is_sample=True."""
    samples = generate_sample_packets(count=15)
    assert len(samples) == 15
    assert all(pkt.is_sample is True for pkt in samples)
    protocols = {pkt.protocol for pkt in samples}
    assert {"TCP", "UDP", "DNS", "ICMP", "ICMPv6", "ARP"}.issubset(protocols)


def test_pcap_file_reading_and_error_handling(tmp_path: Path) -> None:
    """Capture engine should read .pcap files accurately and reject invalid paths/filters."""
    pcap_path = tmp_path / "fixture.pcap"
    pkts = [
        Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1000, dport=80, flags="S"),
        Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=2000, dport=5353),
        Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / ICMP(type=8, code=0),
    ]
    wrpcap(str(pcap_path), pkts)

    records = PacketCaptureEngine.read_pcap_file(pcap_path)
    assert len(records) == 3
    assert [r.protocol for r in records] == ["TCP", "UDP", "ICMP"]
    assert all(r.is_sample is False for r in records)

    with pytest.raises(CaptureError):
        PacketCaptureEngine.read_pcap_file(tmp_path / "does_not_exist.pcap")

    engine = PacketCaptureEngine()
    with pytest.raises(InvalidFilterError):
        engine.start(next(i.name for i in discover_interfaces() if i.is_up), bpf_filter="tcp; rm -rf /")


def test_live_capture_start_and_stop_on_loopback() -> None:
    """Start and stop live capture on local loopback interface while sending controlled UDP traffic."""
    loopbacks = [i for i in discover_interfaces() if i.is_loopback]
    if not loopbacks:
        pytest.skip("No loopback interface available on this host")

    engine = PacketCaptureEngine(max_queue_size=1000)
    iface = engine.start(loopbacks[0].name, bpf_filter="udp port 54321")
    assert engine.is_running is True
    assert iface.is_loopback is True

    # Generate authorized local loopback UDP datagrams
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for _ in range(5):
            sock.sendto(b"netpulse-stage3-probe", ("127.0.0.1", 54321))
        time.sleep(0.6)
    finally:
        sock.close()
        final_stats = engine.stop()

    assert engine.is_running is False
    assert final_stats["running"] is False
    drained = engine.drain_metadata()
    assert final_stats["captured_count"] == len(drained) == 5  # each packet once
    assert all(pkt.is_sample is False for pkt in drained)
