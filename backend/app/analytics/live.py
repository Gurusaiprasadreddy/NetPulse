"""In-memory rolling analytics that feed the real-time dashboard."""

from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress
from typing import Any

from app.analytics.handshakes import HandshakeTracker
from app.protocols.schemas import PacketMetadata

_DOCUMENTATION = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
PROTOCOLS = ("TCP", "UDP", "DNS", "ICMP", "OTHER")


def protocol_group(protocol: str) -> str:
    """Fold ICMPv6 into ICMP and ARP into OTHER, matching the database counters."""
    if protocol == "ICMPv6":
        return "ICMP"
    return protocol if protocol in PROTOCOLS else "OTHER"


def is_private_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def address_scope(ip: str, is_local: bool = False) -> str:
    """Classify an address for people: this computer, group traffic, local network or internet."""
    if is_local:
        return "this_computer"
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return "internet"
    if address.is_multicast or ip == "255.255.255.255":
        return "group"
    # Demo servers use addresses reserved for documentation (RFC 5737). Treat them as internet.
    if any(address in net for net in _DOCUMENTATION if net.version == address.version):
        return "internet"
    return "local_network" if address.is_private or address.is_link_local else "internet"


@dataclass(slots=True)
class _Second:
    packets: int = 0
    bytes: int = 0
    bytes_in: int = 0
    bytes_out: int = 0
    protocols: Counter = field(default_factory=Counter)
    apps: Counter = field(default_factory=Counter)
    flows: dict[tuple[str, str], list[int]] = field(default_factory=dict)  # (src, dst) -> [pkts, bytes]


@dataclass(slots=True)
class _Host:
    """Everything seen for one IP address during the session."""

    first_seen: datetime
    last_seen: datetime
    packets: int = 0
    sent: int = 0
    received: int = 0
    apps: Counter = field(default_factory=Counter)


class LiveAnalytics:
    """Keeps the last few minutes of traffic in per-second buckets."""

    MAX_FLOWS_PER_SECOND = 2000
    MAX_HOSTS = 5000

    def __init__(self, local_ips: set[str] | None = None, retain_seconds: int = 300) -> None:
        self._local_ips = local_ips or set()
        self._retain = retain_seconds
        self._seconds: dict[int, _Second] = {}
        self.recent_packets: deque[dict[str, Any]] = deque(maxlen=100)
        self.recent_dns: deque[dict[str, Any]] = deque(maxlen=30)
        self.handshakes = HandshakeTracker()
        self._hosts: dict[str, _Host] = {}
        self.total_packets = 0
        self.total_bytes = 0

    def ingest(self, packets: list[PacketMetadata]) -> None:
        for pkt in packets:
            self.total_packets += 1
            self.total_bytes += pkt.packet_size
            sec = self._seconds.setdefault(int(pkt.timestamp.timestamp()), _Second())
            sec.packets += 1
            sec.bytes += pkt.packet_size
            sec.protocols[protocol_group(pkt.protocol)] += 1
            sec.apps[pkt.app_protocol or pkt.protocol] += 1
            if pkt.src_ip in self._local_ips:
                sec.bytes_out += pkt.packet_size
            else:
                sec.bytes_in += pkt.packet_size
            if pkt.src_ip and pkt.dst_ip:
                key = (pkt.src_ip, pkt.dst_ip)
                flow = sec.flows.get(key)
                if flow is not None:
                    flow[0] += 1
                    flow[1] += pkt.packet_size
                elif len(sec.flows) < self.MAX_FLOWS_PER_SECOND:
                    sec.flows[key] = [1, pkt.packet_size]
                sender = self._host(pkt.src_ip, pkt.timestamp)
                sender.packets += 1
                sender.sent += pkt.packet_size
                sender.apps[pkt.app_protocol or pkt.protocol] += 1
                if pkt.src_ip != pkt.dst_ip:
                    receiver = self._host(pkt.dst_ip, pkt.timestamp)
                    receiver.packets += 1
                    receiver.received += pkt.packet_size
                    receiver.apps[pkt.app_protocol or pkt.protocol] += 1
            if pkt.tcp_flags:
                self.handshakes.observe(pkt)
            if pkt.dns_query:
                self.recent_dns.appendleft(
                    {
                        "time": pkt.timestamp.isoformat(),
                        "name": pkt.dns_query,
                        "is_response": bool(pkt.dns_is_response),
                        "client": pkt.dst_ip if pkt.dns_is_response else pkt.src_ip,
                    }
                )

        for pkt in packets[-self.recent_packets.maxlen :]:
            self.recent_packets.appendleft(
                {
                    "time": pkt.timestamp.isoformat(),
                    "src": pkt.src_ip,
                    "src_port": pkt.src_port,
                    "dst": pkt.dst_ip,
                    "dst_port": pkt.dst_port,
                    "protocol": pkt.protocol,
                    "app": pkt.app_protocol,
                    "size": pkt.packet_size,
                    "flags": pkt.tcp_flags,
                }
            )

    def _host(self, ip: str, seen: datetime) -> _Host:
        host = self._hosts.get(ip)
        if host is None:
            if len(self._hosts) >= self.MAX_HOSTS:
                # A scan or flood with fake addresses must not use up all memory: forget the stalest
                for old in sorted(self._hosts, key=lambda i: self._hosts[i].last_seen)[: self.MAX_HOSTS // 10]:
                    del self._hosts[old]
            host = self._hosts[ip] = _Host(seen, seen)
        host.last_seen = max(host.last_seen, seen)
        return host

    def _host_row(self, ip: str, host: _Host) -> dict[str, Any]:
        return {
            "ip": ip,
            "scope": address_scope(ip, ip in self._local_ips),
            "packets": host.packets,
            "sent": host.sent,
            "received": host.received,
            "first_seen": host.first_seen.isoformat(),
            "last_seen": host.last_seen.isoformat(),
            "apps": [name for name, _ in host.apps.most_common(3)],
        }

    def hosts(self, limit: int = 500) -> dict[str, Any]:
        """Every address seen in this session, busiest first."""
        ranked = sorted(self._hosts.items(), key=lambda i: i[1].sent + i[1].received, reverse=True)
        return {"total": len(ranked), "hosts": [self._host_row(ip, h) for ip, h in ranked[:limit]]}

    def host_detail(self, ip: str) -> dict[str, Any] | None:
        """One address: its applications this session and its peers in the last few minutes."""
        host = self._hosts.get(ip)
        if host is None:
            return None
        peers: dict[str, list[int]] = {}
        for sec in self._seconds.values():
            for (src, dst), (pkts, size) in sec.flows.items():
                if ip in (src, dst):
                    peer = peers.setdefault(dst if src == ip else src, [0, 0])
                    peer[0] += pkts
                    peer[1] += size
        top = sorted(peers.items(), key=lambda i: i[1][1], reverse=True)[:15]
        return {
            **self._host_row(ip, host),
            "app_packets": [{"name": n, "packets": c} for n, c in host.apps.most_common(8)],
            "peer_window_seconds": self._retain,
            "peers": [{"ip": peer, "packets": p, "bytes": b} for peer, (p, b) in top],
        }

    def snapshot(self, now: datetime | None = None, window: int = 60) -> dict[str, Any]:
        """Return a JSON-ready summary of the last `window` seconds."""
        now = now or datetime.now(timezone.utc)
        now_s = int(now.timestamp())
        self.handshakes.expire(now)
        for old in [s for s in self._seconds if s < now_s - self._retain]:
            del self._seconds[old]

        timeline: list[dict[str, Any]] = []
        protocols: Counter[str] = Counter()
        apps: Counter[str] = Counter()
        pairs: dict[tuple[str, str], list[int]] = {}
        hosts: dict[str, dict[str, int]] = {}
        empty = _Second()

        # The current second is still filling up, so stop one second earlier.
        for s in range(now_s - window, now_s):
            sec = self._seconds.get(s, empty)
            timeline.append(
                {
                    "t": s,
                    "packets": sec.packets,
                    "bytes_in": sec.bytes_in,
                    "bytes_out": sec.bytes_out,
                    **{name: sec.protocols.get(name, 0) for name in PROTOCOLS},
                }
            )
            protocols.update(sec.protocols)
            apps.update(sec.apps)
            for (src, dst), (pkts, size) in sec.flows.items():
                pair = pairs.setdefault((src, dst) if src < dst else (dst, src), [0, 0])
                pair[0] += pkts
                pair[1] += size
                sender = hosts.setdefault(src, {"packets": 0, "sent": 0, "received": 0})
                sender["packets"] += pkts
                sender["sent"] += size
                if src == dst:
                    continue  # loopback: already counted as sent
                receiver = hosts.setdefault(dst, {"packets": 0, "sent": 0, "received": 0})
                receiver["packets"] += pkts
                receiver["received"] += size

        last = timeline[-3:]
        count = len(last) or 1
        top_hosts = sorted(hosts.items(), key=lambda i: i[1]["sent"] + i[1]["received"], reverse=True)[:10]
        top_pairs = sorted(pairs.items(), key=lambda i: i[1][1], reverse=True)[:25]
        return {
            "time": now.isoformat(),
            "window_seconds": window,
            "rates": {
                "packets_per_s": round(sum(p["packets"] for p in last) / count, 1),
                "bits_in_per_s": round(sum(p["bytes_in"] for p in last) * 8 / count),
                "bits_out_per_s": round(sum(p["bytes_out"] for p in last) * 8 / count),
            },
            "totals": {"packets": self.total_packets, "bytes": self.total_bytes},
            "timeline": timeline,
            "protocols": {name: protocols.get(name, 0) for name in PROTOCOLS},
            "app_protocols": [{"name": n, "packets": c} for n, c in apps.most_common(8)],
            "active_hosts": len(hosts),
            "top_talkers": [
                {"ip": ip, "is_local": ip in self._local_ips, "is_private": is_private_ip(ip), **stats}
                for ip, stats in top_hosts
            ],
            "conversations": [
                {"a": a, "b": b, "packets": pkts, "bytes": size} for (a, b), (pkts, size) in top_pairs
            ],
            "handshakes": self.handshakes.snapshot(),
            "recent_packets": list(self.recent_packets)[:40],
            "recent_dns": list(self.recent_dns)[:15],
        }
