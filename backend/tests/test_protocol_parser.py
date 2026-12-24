"""Unit tests for metadata-only protocol parsing using controlled Scapy fixtures."""

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

from app.protocols.parser import parse_packet


def test_parse_ipv4_tcp_strips_sensitive_payload() -> None:
    """IPv4 TCP parser should extract 5-tuple & flags while discarding payload secrets."""
    secret = b"SECRET_API_TOKEN=do_not_store_me"
    pkt = Ether() / IP(src="192.0.2.10", dst="198.51.100.5") / TCP(sport=54321, dport=443, flags="PA") / Raw(secret)
    meta = parse_packet(pkt, is_sample=False)

    assert meta.ip_version == 4
    assert meta.src_ip == "192.0.2.10"
    assert meta.dst_ip == "198.51.100.5"
    assert meta.protocol == "TCP"
    assert meta.src_port == 54321
    assert meta.dst_port == 443
    assert meta.tcp_flags == "PA"
    assert meta.packet_size == len(pkt)
    assert meta.is_sample is False
    assert "SECRET_API_TOKEN" not in str(meta.model_dump())


def test_parse_ipv6_tcp_and_icmpv6() -> None:
    """IPv6 TCP and ICMPv6 packets should decode cleanly."""
    tcp6 = Ether() / IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP(sport=12345, dport=80, flags="S")
    meta_tcp6 = parse_packet(tcp6)
    assert meta_tcp6.ip_version == 6
    assert meta_tcp6.protocol == "TCP"
    assert meta_tcp6.src_port == 12345
    assert meta_tcp6.dst_port == 80

    icmp6 = Ether() / IPv6(src="2001:db8::1", dst="2001:db8::2") / ICMPv6EchoRequest()
    meta_icmp6 = parse_packet(icmp6)
    assert meta_icmp6.ip_version == 6
    assert meta_icmp6.protocol == "ICMPv6"


def test_parse_udp_dns_and_icmp_ipv4() -> None:
    """UDP, DNS query/response, and ICMPv4 packets should classify accurately."""
    udp_pkt = Ether() / IP(src="192.0.2.1", dst="192.0.2.2") / UDP(sport=5000, dport=123)
    meta_udp = parse_packet(udp_pkt)
    assert meta_udp.protocol == "UDP"
    assert meta_udp.src_port == 5000
    assert meta_udp.dst_port == 123

    dns_query = Ether() / IP(src="192.0.2.1", dst="8.8.8.8") / UDP(sport=51000, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.com"))
    meta_dns_q = parse_packet(dns_query)
    assert meta_dns_q.protocol == "DNS"
    assert meta_dns_q.dns_is_response is False

    dns_resp = Ether() / IP(src="8.8.8.8", dst="192.0.2.1") / UDP(sport=53, dport=51000) / DNS(qr=1, qd=DNSQR(qname="example.com"))
    meta_dns_r = parse_packet(dns_resp)
    assert meta_dns_r.protocol == "DNS"
    assert meta_dns_r.dns_is_response is True

    icmp_pkt = Ether() / IP(src="192.0.2.1", dst="192.0.2.2") / ICMP(type=8, code=0)
    meta_icmp = parse_packet(icmp_pkt)
    assert meta_icmp.protocol == "ICMP"
    assert meta_icmp.icmp_type == 8
    assert meta_icmp.icmp_code == 0


def test_parse_arp_and_unsupported_protocol_gracefully() -> None:
    """ARP and unknown non-IP frames should degrade cleanly without errors."""
    arp_pkt = Ether() / ARP(psrc="192.0.2.10", pdst="192.0.2.1")
    meta_arp = parse_packet(arp_pkt)
    assert meta_arp.protocol == "ARP"
    assert meta_arp.src_ip == "192.0.2.10"
    assert meta_arp.dst_ip == "192.0.2.1"

    unknown_pkt = Ether(type=0x88B5) / Raw(b"\x01\x02\x03\x04")
    meta_unknown = parse_packet(unknown_pkt)
    assert meta_unknown.protocol == "OTHER"
    assert meta_unknown.ip_version is None
    assert meta_unknown.packet_size == len(unknown_pkt)
