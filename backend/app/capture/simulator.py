"""Demo traffic simulator: a small office network with scripted attacks.

Nothing is sent on the network. Every record is flagged is_sample=True.
"""

from datetime import datetime, timedelta, timezone
import random

from app.protocols.schemas import PacketMetadata

LOCAL_IP = "192.168.1.10"
GATEWAY = "192.168.1.1"
ATTACKER = "192.168.1.66"
SERVER = "192.168.1.20"
_CLIENTS = [LOCAL_IP, "192.168.1.11", "192.168.1.12", SERVER]
# RFC 5737 documentation ranges, so no real server is ever implicated
_SITES = [f"203.0.113.{i}" for i in range(5, 17)] + [f"198.51.100.{i}" for i in range(20, 28)]
_NAMES = ["mail.example.com", "cdn.example.net", "docs.example.org", "api.example.com", "video.example.net"]

# (first second, last second, attack) within each repeating cycle
CYCLE_SECONDS = 240
ATTACKS = [
    (45, 52, "port_scan"),
    (80, 86, "dns_burst"),
    (115, 122, "syn_flood"),
    (150, 156, "icmp_flood"),
    (185, 193, "traffic_spike"),
    (220, 221, "arp_spoof"),
]


def active_attack(tick: int) -> str | None:
    """Ground truth: which attack (if any) runs at this second."""
    offset = tick % CYCLE_SECONDS
    return next((name for start, end, name in ATTACKS if start <= offset <= end), None)


class TrafficSimulator:
    def __init__(self, seed: int = 7, include_attacks: bool = True) -> None:
        self._rng = random.Random(seed)
        self._include_attacks = include_attacks
        self.tick = 0
        self._last_second: datetime | None = None

    def advance_to(self, now: datetime) -> list[PacketMetadata]:
        """Simulate every clock second up to `now` once, even when the caller's timer drifts."""
        now = now.replace(microsecond=0)
        last = self._last_second
        # After a long pause (computer asleep) continue from now instead of catching up
        second = now if last is None or abs((now - last).total_seconds()) > 5 else last + timedelta(seconds=1)
        out: list[PacketMetadata] = []
        while second <= now:
            out.extend(self.next_second(second))
            self._last_second = second
            second += timedelta(seconds=1)
        return out

    def next_second(self, second: datetime | None = None) -> list[PacketMetadata]:
        base = (second or datetime.now(timezone.utc)).replace(microsecond=0)
        out: list[PacketMetadata] = []
        self._normal(base, out)
        attack = active_attack(self.tick) if self._include_attacks else None
        if attack:
            getattr(self, f"_{attack}")(base, out)
        self.tick += 1
        out.sort(key=lambda p: p.timestamp)
        return out

    def _pkt(self, base: datetime, offset_ms: float, **fields) -> PacketMetadata:
        fields.setdefault("ip_version", 4)
        time = base + timedelta(milliseconds=min(max(offset_ms, 0.0), 999.9))
        return PacketMetadata(timestamp=time, is_sample=True, **fields)

    def _normal(self, base: datetime, out: list[PacketMetadata]) -> None:
        rng = self._rng
        for _ in range(rng.randint(2, 6)):
            self._web_session(base, out)
        for _ in range(rng.randint(0, 3)):
            client = rng.choice(_CLIENTS)
            sport, name, t = rng.randint(49152, 65535), rng.choice(_NAMES), rng.uniform(0, 900)
            common = {"protocol": "DNS", "app_protocol": "DNS", "dns_query": name}
            out.append(self._pkt(base, t, src_ip=client, dst_ip=GATEWAY, src_port=sport, dst_port=53,
                                 packet_size=78, dns_is_response=False, **common))
            out.append(self._pkt(base, t + rng.uniform(5, 40), src_ip=GATEWAY, dst_ip=client, src_port=53,
                                 dst_port=sport, packet_size=142, dns_is_response=True, **common))
        client, site = rng.choice(_CLIENTS), rng.choice(_SITES)
        for _ in range(rng.randint(0, 12)):
            out.append(self._pkt(base, rng.uniform(0, 999), src_ip=site, dst_ip=client, src_port=443, dst_port=50443,
                                 packet_size=1292, protocol="UDP", app_protocol="QUIC"))
        if self.tick % 5 == 0:
            for src, dst, kind, t in ((LOCAL_IP, GATEWAY, 8, 100), (GATEWAY, LOCAL_IP, 0, 103)):
                out.append(self._pkt(base, t, src_ip=src, dst_ip=dst, protocol="ICMP", icmp_type=kind,
                                     icmp_code=0, packet_size=74))
        if self.tick % 20 == 0:
            out.append(self._pkt(base, 10, src_ip=GATEWAY, dst_ip=LOCAL_IP, protocol="ARP", packet_size=60,
                                 ip_version=None, arp_reply_mac="02:00:00:00:00:01"))

    def _web_session(self, base: datetime, out: list[PacketMetadata]) -> None:
        rng = self._rng
        client, site = rng.choice(_CLIENTS), rng.choice(_SITES)
        sport = rng.randint(49152, 65535)
        port, app = (80, "HTTP") if rng.random() < 0.15 else (443, "HTTPS")
        rtt, t = rng.uniform(12, 60), rng.uniform(0, 500)
        c_isn, s_isn = rng.getrandbits(32), rng.getrandbits(32)
        up = {"src_ip": client, "dst_ip": site, "src_port": sport, "dst_port": port,
              "protocol": "TCP", "app_protocol": app}
        down = {"src_ip": site, "dst_ip": client, "src_port": port, "dst_port": sport,
                "protocol": "TCP", "app_protocol": app}
        after = {"tcp_seq": (c_isn + 1) % 2**32, "tcp_ack": (s_isn + 1) % 2**32}
        out.append(self._pkt(base, t, packet_size=66, tcp_flags="S", tcp_seq=c_isn, tcp_ack=0, **up))
        out.append(self._pkt(base, t + rtt, packet_size=66, tcp_flags="SA", tcp_seq=s_isn,
                             tcp_ack=(c_isn + 1) % 2**32, **down))
        out.append(self._pkt(base, t + rtt + 0.3, packet_size=54, tcp_flags="A", **after, **up))
        out.append(self._pkt(base, t + rtt + 1, packet_size=rng.randint(300, 700), tcp_flags="PA", **after, **up))
        for i in range(rng.randint(3, 14)):
            out.append(self._pkt(base, t + 2 * rtt + i * 2, packet_size=rng.randint(700, 1514),
                                 tcp_flags="A", **down))
        out.append(self._pkt(base, t + 2 * rtt + 40, packet_size=54, tcp_flags="A", **up))

    def _tcp_syn(self, base: datetime, t: float, src: str, dst: str, port: int, app: str | None = None):
        rng = self._rng
        return self._pkt(base, t, src_ip=src, dst_ip=dst, src_port=rng.randint(1024, 65535), dst_port=port,
                         protocol="TCP", app_protocol=app, tcp_flags="S", tcp_seq=rng.getrandbits(32), tcp_ack=0,
                         packet_size=60)

    def _port_scan(self, base: datetime, out: list[PacketMetadata]) -> None:
        for i in range(12):
            syn = self._tcp_syn(base, i * 75, ATTACKER, SERVER, self._rng.randint(1, 10000))
            out.append(syn)
            out.append(self._pkt(base, i * 75 + 0.4, src_ip=SERVER, dst_ip=ATTACKER, src_port=syn.dst_port,
                                 dst_port=syn.src_port, protocol="TCP", tcp_flags="RA", tcp_seq=0,
                                 tcp_ack=(syn.tcp_seq + 1) % 2**32, packet_size=54))

    def _syn_flood(self, base: datetime, out: list[PacketMetadata]) -> None:
        out.extend(self._tcp_syn(base, i * 6, ATTACKER, SERVER, 80, "HTTP") for i in range(160))

    def _icmp_flood(self, base: datetime, out: list[PacketMetadata]) -> None:
        out.extend(
            self._pkt(base, i * 8, src_ip=ATTACKER, dst_ip=SERVER, protocol="ICMP", icmp_type=8, icmp_code=0,
                      packet_size=1066)
            for i in range(120)
        )

    def _dns_burst(self, base: datetime, out: list[PacketMetadata]) -> None:
        for i in range(45):
            name = "".join(self._rng.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=24)) + ".example.net"
            out.append(self._pkt(base, i * 20, src_ip="192.168.1.12", dst_ip=GATEWAY,
                                 src_port=self._rng.randint(49152, 65535), dst_port=53, protocol="DNS",
                                 app_protocol="DNS", dns_query=name, dns_is_response=False, packet_size=96))

    def _traffic_spike(self, base: datetime, out: list[PacketMetadata]) -> None:
        out.extend(
            self._pkt(base, i * 0.6, src_ip=_SITES[0], dst_ip=LOCAL_IP, src_port=443, dst_port=51515,
                      protocol="TCP", app_protocol="HTTPS", tcp_flags="A", packet_size=1514)
            for i in range(1600)
        )

    def _arp_spoof(self, base: datetime, out: list[PacketMetadata]) -> None:
        out.append(self._pkt(base, 500, src_ip=GATEWAY, dst_ip=LOCAL_IP, protocol="ARP", packet_size=60,
                             ip_version=None, arp_reply_mac="02:00:00:00:00:66"))
