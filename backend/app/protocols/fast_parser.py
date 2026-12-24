"""Fast header parser that reads the raw bytes of common frames directly.

Scapy understands hundreds of protocols but is slow. Almost all real traffic is plain Ethernet
carrying IPv4, IPv6 or ARP, so those are decoded here with `struct`. `parse_frame` returns None
for anything unusual, and the caller falls back to Scapy. Tests check that both parsers agree.

Header layouts (byte offsets):
  Ethernet  0 destination MAC | 6 source MAC | 12 EtherType
  IPv4      0 version+length | 2 total length | 6 flags+fragment | 9 protocol | 12 source | 16 destination
  IPv6      4 payload length | 6 next header | 8 source | 24 destination
  TCP       0 source port | 2 destination port | 4 sequence | 8 acknowledgement | 12 length+flags
  UDP       0 source port | 2 destination port | 4 length | 6 checksum
"""

from datetime import datetime, timezone
from socket import AF_INET6, inet_ntoa, inet_ntop
from struct import unpack_from

from app.protocols.parser import HTTP_PREFIXES, TCP_SERVICES, UDP_SERVICES
from app.protocols.schemas import PacketMetadata

LINK_ETHERNET = "ethernet"
LINK_LOOPBACK = "loopback"  # Npcap/BSD: 4-byte address family instead of an Ethernet header

_FLAG_LETTERS = "FSRPAUECN"
_TCP_FLAGS = ["".join(c for i, c in enumerate(_FLAG_LETTERS) if bits >> i & 1) for bits in range(512)]
_DNS_PORTS = {53, 5353}
_NO_VALUES = dict.fromkeys(PacketMetadata.model_fields)


def _record(timestamp: float, size: int, **values) -> PacketMetadata:
    # model_construct skips validation: every value below comes from fixed-width integers
    fields = _NO_VALUES | values
    fields["timestamp"] = datetime.fromtimestamp(timestamp, timezone.utc)
    fields["packet_size"] = size
    fields["is_sample"] = False
    return PacketMetadata.model_construct(**fields)


def _dns_question(message: bytes) -> tuple[bool | None, str | None]:
    """Return (is_response, first queried name)."""
    if len(message) < 12:
        return None, None
    is_response = bool(message[2] & 0x80)
    if unpack_from("!H", message, 4)[0] == 0:
        return is_response, None
    labels, pos = [], 12
    while pos < len(message) and (length := message[pos]):
        if length > 63 or pos + 1 + length > len(message) or len(labels) > 127:
            return is_response, None  # compressed or damaged name
        labels.append(message[pos + 1 : pos + 1 + length])
        pos += 1 + length
    return is_response, b".".join(labels).decode("utf-8", "replace")[:253] or None


def parse_frame(data: bytes, link: str, timestamp: float, size: int | None = None) -> PacketMetadata | None:
    """Decode one frame, or return None when Scapy should handle it."""
    size = len(data) if size is None else size
    if link == LINK_LOOPBACK:
        if len(data) < 4:
            return None
        family = int.from_bytes(data[:4], "little")
        ether_type, pos = {2: 0x0800, 10: 0x86DD, 24: 0x86DD, 28: 0x86DD, 30: 0x86DD}.get(family, 0), 4
    else:
        if len(data) < 14:
            return None
        ether_type, pos = unpack_from("!H", data, 12)[0], 14
        while ether_type in (0x8100, 0x88A8) and len(data) >= pos + 4:  # VLAN tag
            ether_type = unpack_from("!H", data, pos + 2)[0]
            pos += 4

    if ether_type == 0x0800:
        return _parse_ipv4(data, pos, timestamp, size)
    if ether_type == 0x86DD:
        return _parse_ipv6(data, pos, timestamp, size)
    if ether_type == 0x0806 and len(data) >= pos + 28:
        hw_type, proto_type, hw_len, proto_len, op = unpack_from("!HHBBH", data, pos)
        if (hw_type, proto_type, hw_len, proto_len) != (1, 0x0800, 6, 4):
            return None
        return _record(
            timestamp, size, protocol="ARP",
            src_ip=inet_ntoa(data[pos + 14 : pos + 18]), dst_ip=inet_ntoa(data[pos + 24 : pos + 28]),
            arp_reply_mac=data[pos + 8 : pos + 14].hex(":") if op == 2 else None,
        )
    return None


def _parse_ipv4(data: bytes, pos: int, timestamp: float, size: int) -> PacketMetadata | None:
    if len(data) < pos + 20 or data[pos] >> 4 != 4:
        return None
    header = (data[pos] & 0x0F) * 4
    total = unpack_from("!H", data, pos + 2)[0]
    if header < 20 or (total and total < header):
        return None
    ip = {"ip_version": 4, "src_ip": inet_ntoa(data[pos + 12 : pos + 16]), "dst_ip": inet_ntoa(data[pos + 16 : pos + 20])}
    if unpack_from("!H", data, pos + 6)[0] & 0x1FFF:
        # Later fragments carry no port numbers
        return _record(timestamp, size, protocol="OTHER", **ip)
    # The length excludes Ethernet padding. It is 0 when the network card splits large sends itself.
    end = pos + total if total else len(data)
    return _parse_transport(data[pos + header : end], data[pos + 9], timestamp, size, ip)


def _parse_ipv6(data: bytes, pos: int, timestamp: float, size: int) -> PacketMetadata | None:
    if len(data) < pos + 40 or data[pos] >> 4 != 6:
        return None
    length = unpack_from("!H", data, pos + 4)[0]
    ip = {
        "ip_version": 6,
        "src_ip": inet_ntop(AF_INET6, data[pos + 8 : pos + 24]),
        "dst_ip": inet_ntop(AF_INET6, data[pos + 24 : pos + 40]),
    }
    end = pos + 40 + length if length else len(data)
    return _parse_transport(data[pos + 40 : end], data[pos + 6], timestamp, size, ip)


def _parse_transport(segment: bytes, protocol: int, timestamp: float, size: int, ip: dict) -> PacketMetadata | None:
    if protocol == 6 and len(segment) >= 20:
        sport, dport, seq, ack, offset_flags = unpack_from("!HHIIH", segment)
        payload = segment[(offset_flags >> 12) * 4 :]
        tcp = {"src_port": sport, "dst_port": dport, "tcp_seq": seq, "tcp_ack": ack,
               "tcp_flags": _TCP_FLAGS[offset_flags & 0x1FF]}
        if sport == 53 or dport == 53:
            response, name = _dns_question(payload[2:])  # TCP adds a 2-byte length first
            return _record(timestamp, size, protocol="DNS", app_protocol="DNS", dns_is_response=response,
                           dns_query=name, **tcp, **ip)
        app = "HTTP" if payload.startswith(HTTP_PREFIXES) else _service(TCP_SERVICES, sport, dport)
        return _record(timestamp, size, protocol="TCP", app_protocol=app, **tcp, **ip)
    if protocol == 17 and len(segment) >= 8:
        sport, dport = unpack_from("!HH", segment)
        ports = {"src_port": sport, "dst_port": dport}
        if (sport in _DNS_PORTS or dport in _DNS_PORTS) and (len(segment) >= 20 or 53 in (sport, dport)):
            response, name = _dns_question(segment[8:])
            return _record(timestamp, size, protocol="DNS", app_protocol="DNS", dns_is_response=response,
                           dns_query=name, **ports, **ip)
        return _record(timestamp, size, protocol="UDP", app_protocol=_service(UDP_SERVICES, sport, dport), **ports, **ip)
    if protocol in (1, 58) and len(segment) >= 4:
        name = "ICMP" if protocol == 1 else "ICMPv6"
        return _record(timestamp, size, protocol=name, icmp_type=segment[0], icmp_code=segment[1], **ip)
    if protocol == 2:  # IGMP
        return _record(timestamp, size, protocol="OTHER", **ip)
    return None


def _service(services: dict[int, str], sport: int, dport: int) -> str | None:
    low, high = (sport, dport) if sport < dport else (dport, sport)
    return services.get(low) or services.get(high)
