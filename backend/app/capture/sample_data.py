"""Explicit sample-data generator for testing without live packet capture.

Every record produced here is strictly flagged with is_sample=True so it can never be
mistaken for real captured network traffic.
"""

from datetime import datetime, timedelta, timezone

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import ARP, Ether

from app.protocols.parser import parse_packet
from app.protocols.schemas import PacketMetadata


def generate_sample_packets(
    count: int = 20,
    start_time: datetime | None = None,
) -> list[PacketMetadata]:
    """Build deterministic synthetic packets spanning TCP, UDP, DNS, ICMP, IPv6, and ARP."""
    base_time = start_time or datetime.now(timezone.utc).replace(microsecond=0)

    templates = [
        Ether() / IP(src="192.0.2.10", dst="198.51.100.20") / TCP(sport=51000, dport=443, flags="S"),
        Ether() / IP(src="198.51.100.20", dst="192.0.2.10") / TCP(sport=443, dport=51000, flags="SA"),
        Ether() / IP(src="192.0.2.10", dst="198.51.100.20") / TCP(sport=51000, dport=443, flags="PA") / (b"X" * 120),
        Ether() / IP(src="192.0.2.10", dst="192.0.2.1") / UDP(sport=53512, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.invalid")),
        Ether() / IP(src="192.0.2.1", dst="192.0.2.10") / UDP(sport=53, dport=53512) / DNS(qr=1, qd=DNSQR(qname="example.invalid")),
        Ether() / IP(src="192.0.2.15", dst="203.0.113.5") / UDP(sport=40000, dport=123) / (b"NTP_SAMPLE" * 4),
        Ether() / IP(src="192.0.2.10", dst="192.0.2.1") / ICMP(type=8, code=0),
        Ether() / IPv6(src="2001:db8::10", dst="2001:db8::20") / TCP(sport=52000, dport=80, flags="S"),
        Ether() / IPv6(src="2001:db8::10", dst="2001:db8::1") / ICMPv6EchoRequest(),
        Ether() / ARP(psrc="192.0.2.10", pdst="192.0.2.1"),
    ]

    metadata_list: list[PacketMetadata] = []
    for idx in range(count):
        pkt = templates[idx % len(templates)].copy()
        pkt.time = (base_time + timedelta(milliseconds=idx * 250)).timestamp()
        metadata_list.append(parse_packet(pkt, is_sample=True))

    return metadata_list
