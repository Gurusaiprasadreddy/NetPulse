"""The fast parser must agree with Scapy, which serves as the reference."""

import random

import pytest
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest, ICMPv6ND_NS, IPv6, IPv6ExtHdrHopByHop
from scapy.layers.l2 import ARP, Dot1Q, Ether, GRE, Loopback
from scapy.packet import Raw

from app.capture.sniffer import parse_raw
from app.protocols.fast_parser import LINK_ETHERNET, parse_frame
from app.protocols.parser import parse_packet

V4 = {"src": "192.0.2.1", "dst": "198.51.100.2"}
V6 = {"src": "2001:db8::1", "dst": "2001:db8:0:0:1::2"}
QUERY = DNS(rd=1, qd=DNSQR(qname="www.example.com"))
FRAMES = {
    "tcp syn": Ether() / IP(**V4) / TCP(sport=50000, dport=443, flags="S", seq=2**32 - 1),
    "tcp ecn": Ether() / IP(**V4) / TCP(sport=50000, dport=22, flags="SEC"),
    "tcp options": Ether() / IP(**V4) / TCP(dport=8000, flags="PA", options=[("MSS", 1460), ("WScale", 7)]) / Raw(b"GET / HTTP/1.1\r\n"),
    "http reply": Ether() / IP(**V4) / TCP(sport=9999, dport=50000, flags="PA") / Raw(b"HTTP/1.1 200 OK\r\n"),
    "ip options": Ether() / IP(**V4, options=[b"\x94\x04\x00\x00"]) / UDP(sport=1, dport=123) / Raw(b"x"),
    "dns query": Ether() / IP(**V4) / UDP(sport=40000, dport=53) / QUERY,
    "dns reply": Ether() / IP(**V4) / UDP(sport=53, dport=40000) / DNS(qr=1, qd=DNSQR(qname="a.example")),
    "dns over tcp": Ether() / IP(**V4) / TCP(sport=40000, dport=53, flags="PA") / QUERY,
    "tcp 53 syn": Ether() / IP(**V4) / TCP(sport=40000, dport=53, flags="S"),
    "mdns": Ether() / IP(**V4) / UDP(sport=5353, dport=5353) / QUERY,
    "empty 5353": Ether() / IP(**V4) / UDP(sport=5353, dport=5353),
    "quic": Ether() / IP(**V4) / UDP(sport=443, dport=60000) / Raw(b"q" * 50),
    "ping": Ether() / IP(**V4) / ICMP(type=8),
    "icmp unreachable": Ether() / IP(**V4) / ICMP(type=3, code=3) / IP(**V4) / UDP(sport=5, dport=6),
    "fragment": Ether() / IP(**V4, frag=100, proto=17) / Raw(b"y" * 30),
    "gre tunnel": Ether() / IP(**V4) / GRE() / IP(**V4) / TCP(dport=80),
    "ipv6 tcp": Ether() / IPv6(**V6) / TCP(sport=50000, dport=80, flags="A"),
    "ipv6 dns": Ether() / IPv6(**V6) / UDP(sport=50000, dport=53) / QUERY,
    "ipv6 ping": Ether() / IPv6(**V6) / ICMPv6EchoRequest(),
    "ipv6 neighbour": Ether() / IPv6(**V6) / ICMPv6ND_NS(tgt="2001:db8::9"),
    "ipv6 extension": Ether() / IPv6(**V6) / IPv6ExtHdrHopByHop() / UDP(sport=1, dport=2),
    "arp request": Ether() / ARP(op=1, hwsrc="02:00:00:00:00:01", psrc="192.0.2.1", pdst="192.0.2.9"),
    "arp reply": Ether() / ARP(op=2, hwsrc="02:00:00:00:00:01", psrc="192.0.2.1", pdst="192.0.2.9"),
    "vlan": Ether() / Dot1Q(vlan=5) / IP(**V4) / TCP(dport=443, flags="S"),
    "unknown": Ether(type=0x88B5) / Raw(b"\x01\x02\x03\x04"),
    "padded": Ether() / IP(**V4) / TCP(sport=1, dport=2, flags="A") / Raw(b""),
}


def reference(frame: bytes, layer) -> dict:
    packet = layer(frame)
    packet.time = 1_700_000_000.25
    return parse_packet(packet).model_dump()


@pytest.mark.parametrize("name", FRAMES)
def test_matches_scapy(name: str) -> None:
    raw = bytes(FRAMES[name])
    if name == "padded":
        raw += b"\0" * 6  # Ethernet pads short frames to 60 bytes
    assert parse_raw(raw, Ether, 1_700_000_000.25).model_dump() == reference(raw, Ether)


def test_loopback_header() -> None:
    raw = bytes(Loopback(type=2) / IP(**V4) / TCP(dport=443, flags="S"))
    raw = b"\x02\0\0\0" + raw[4:]
    assert parse_raw(raw, Loopback, 1_700_000_000.25).model_dump() == reference(raw, Loopback)


def test_common_traffic_does_not_need_scapy() -> None:
    for name in ("tcp syn", "dns query", "ping", "ipv6 tcp", "arp request", "quic"):
        assert parse_frame(bytes(FRAMES[name]), LINK_ETHERNET, 0.0) is not None, name


def test_damaged_frames_never_crash() -> None:
    rng = random.Random(1)
    originals = [bytes(f) for f in FRAMES.values()]
    for _ in range(4000):
        data = bytearray(rng.choice(originals))
        for _ in range(rng.randint(1, 6)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        parse_raw(bytes(data[: rng.randint(0, len(data))]), Ether, 1_700_000_000.0)
