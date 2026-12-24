"""Typed metadata-only packet schema (no application payloads stored)."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

ProtocolName = Literal["TCP", "UDP", "DNS", "ICMP", "ICMPv6", "ARP", "OTHER"]


class PacketMetadata(BaseModel):
    """Privacy-preserving packet header metadata extracted from a frame."""

    timestamp: datetime
    ip_version: Literal[4, 6] | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    protocol: ProtocolName
    src_port: int | None = None
    dst_port: int | None = None
    packet_size: int = Field(ge=0)
    tcp_flags: str | None = None
    icmp_type: int | None = None
    icmp_code: int | None = None
    dns_is_response: bool | None = None
    # Application protocol guessed from ports / the first payload bytes (HTTP, HTTPS, QUIC, SSH...)
    app_protocol: str | None = None
    # Needed to match SYN -> SYN-ACK -> ACK when analysing TCP handshakes
    tcp_seq: int | None = None
    tcp_ack: int | None = None
    # Shown in the live view only; never written to the database
    dns_query: str | None = None
    # Sender claim in ARP replies, used for ARP-spoofing detection
    arp_reply_mac: str | None = None
    is_sample: bool = False
