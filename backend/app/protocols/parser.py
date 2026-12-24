"""Metadata-only protocol parser built on Scapy packet layers."""

from datetime import datetime, timezone

from scapy.layers.dns import DNS
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import (
    ICMPv6EchoReply,
    ICMPv6EchoRequest,
    ICMPv6ND_NA,
    ICMPv6ND_NS,
    IPv6,
)
from scapy.layers.l2 import ARP
from scapy.packet import Packet

from app.protocols.schemas import PacketMetadata, ProtocolName

HTTP_PREFIXES = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"HTTP/1.")
TCP_SERVICES = {
    20: "FTP", 21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP", 80: "HTTP", 110: "POP3",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 587: "SMTP", 993: "IMAPS", 3306: "MYSQL",
    3389: "RDP", 5432: "POSTGRES", 6379: "REDIS", 8080: "HTTP", 8443: "HTTPS",
}
UDP_SERVICES = {
    67: "DHCP", 68: "DHCP", 123: "NTP", 137: "NETBIOS", 161: "SNMP", 443: "QUIC",
    1900: "SSDP", 3478: "STUN", 5355: "LLMNR", 51820: "WIREGUARD",
}

_ICMPV6_LAYERS = (ICMPv6EchoRequest, ICMPv6EchoReply, ICMPv6ND_NS, ICMPv6ND_NA)


def _extract_timestamp(pkt: Packet) -> datetime:
    """Convert Scapy packet epoch timestamp to timezone-aware UTC datetime."""
    raw_time = getattr(pkt, "time", None)
    if raw_time is None:
        return datetime.now(timezone.utc)
    try:
        return datetime.fromtimestamp(float(raw_time), tz=timezone.utc)
    except (TypeError, ValueError, OSError):
        return datetime.now(timezone.utc)


def _extract_packet_size(pkt: Packet) -> int:
    """Return total captured frame length in bytes."""
    wirelen = getattr(pkt, "wirelen", None)
    if isinstance(wirelen, int) and wirelen >= 0:
        return wirelen
    try:
        return len(pkt)
    except Exception:
        return 0


def _guess_app_protocol(layer: Packet, services: dict[int, str]) -> str | None:
    """Name the application protocol. Payload is only peeked at and is never returned."""
    if services is TCP_SERVICES and bytes(layer.payload)[:8].startswith(HTTP_PREFIXES):
        return "HTTP"
    # The server side of a connection normally owns the well-known (lower) port.
    low, high = sorted((int(layer.sport), int(layer.dport)))
    return services.get(low) or services.get(high)


def _extract_dns_name(dns: DNS) -> str | None:
    """Return the queried DNS name (first question only)."""
    try:
        question = dns.qd[0] if dns.qd else None
        if question is None:
            return None
        return question.qname.decode("utf-8", "replace").rstrip(".")[:253] or None
    except (AttributeError, IndexError, TypeError):
        return None


def parse_packet(pkt: Packet, *, is_sample: bool = False) -> PacketMetadata:
    """Decode L2/L3/L4 header metadata from a Scapy packet without retaining payload bytes."""
    timestamp = _extract_timestamp(pkt)
    packet_size = _extract_packet_size(pkt)

    ip_version: int | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    protocol: ProtocolName = "OTHER"
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: str | None = None
    icmp_type: int | None = None
    icmp_code: int | None = None
    dns_is_response: bool | None = None
    app_protocol: str | None = None
    tcp_seq: int | None = None
    tcp_ack: int | None = None
    dns_query: str | None = None
    arp_reply_mac: str | None = None

    try:
        if pkt.haslayer(IP):
            ip_layer = pkt.getlayer(IP)
            ip_version = 4
            src_ip = str(ip_layer.src)
            dst_ip = str(ip_layer.dst)
        elif pkt.haslayer(IPv6):
            ip6_layer = pkt.getlayer(IPv6)
            ip_version = 6
            src_ip = str(ip6_layer.src)
            dst_ip = str(ip6_layer.dst)
        elif pkt.haslayer(ARP):
            arp_layer = pkt.getlayer(ARP)
            protocol = "ARP"
            src_ip = str(arp_layer.psrc) if getattr(arp_layer, "psrc", None) else None
            dst_ip = str(arp_layer.pdst) if getattr(arp_layer, "pdst", None) else None
            if arp_layer.op == 2:
                arp_reply_mac = str(arp_layer.hwsrc)

        if pkt.haslayer(TCP):
            tcp_layer = pkt.getlayer(TCP)
            src_port = int(tcp_layer.sport)
            dst_port = int(tcp_layer.dport)
            tcp_flags = str(tcp_layer.flags)
            tcp_seq = int(tcp_layer.seq)
            tcp_ack = int(tcp_layer.ack)
            if pkt.haslayer(DNS) or src_port == 53 or dst_port == 53:
                protocol = "DNS"
                if pkt.haslayer(DNS):
                    dns_is_response = bool(pkt.getlayer(DNS).qr)
            else:
                protocol = "TCP"
                app_protocol = _guess_app_protocol(tcp_layer, TCP_SERVICES)
        elif pkt.haslayer(UDP):
            udp_layer = pkt.getlayer(UDP)
            src_port = int(udp_layer.sport)
            dst_port = int(udp_layer.dport)
            if pkt.haslayer(DNS) or src_port == 53 or dst_port == 53:
                protocol = "DNS"
                if pkt.haslayer(DNS):
                    dns_is_response = bool(pkt.getlayer(DNS).qr)
            else:
                protocol = "UDP"
                app_protocol = _guess_app_protocol(udp_layer, UDP_SERVICES)
        elif pkt.haslayer(ICMP):
            icmp_layer = pkt.getlayer(ICMP)
            protocol = "ICMP"
            icmp_type = int(icmp_layer.type)
            icmp_code = int(icmp_layer.code)
        elif any(pkt.haslayer(layer) for layer in _ICMPV6_LAYERS) or (
            ip_version == 6 and pkt.haslayer(IPv6) and getattr(pkt.getlayer(IPv6), "nh", None) == 58
        ):
            protocol = "ICMPv6"
            for layer_cls in _ICMPV6_LAYERS:
                if pkt.haslayer(layer_cls):
                    icmp6 = pkt.getlayer(layer_cls)
                    icmp_type = getattr(icmp6, "type", None)
                    icmp_code = getattr(icmp6, "code", None)
                    break
        if protocol == "DNS":
            app_protocol = "DNS"
            if pkt.haslayer(DNS):
                dns_query = _extract_dns_name(pkt.getlayer(DNS))
    except Exception:
        # Malformed or unsupported packet fields degrade safely to OTHER metadata
        protocol = "OTHER"

    return PacketMetadata(
        timestamp=timestamp,
        ip_version=ip_version,  # type: ignore[arg-type]
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=protocol,
        src_port=src_port,
        dst_port=dst_port,
        packet_size=packet_size,
        tcp_flags=tcp_flags,
        icmp_type=icmp_type,
        icmp_code=icmp_code,
        dns_is_response=dns_is_response,
        app_protocol=app_protocol,
        tcp_seq=tcp_seq,
        tcp_ack=tcp_ack,
        dns_query=dns_query,
        arp_reply_mac=arp_reply_mac,
        is_sample=is_sample,
    )
