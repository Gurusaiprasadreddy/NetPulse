"""Rule-based anomaly detection over a sliding 10-second window.

The engine is a pure state machine: feed it one second of packets at a time with
`process()`. Live capture, .pcap import, the demo and the tests all use it identically.
"""

from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime
import ipaddress
import math
from typing import Any

from app.core.config import Settings
from app.protocols.schemas import PacketMetadata

WINDOW_SECONDS = 10

# Measured on a real campus network: gateways routinely ARP for 20-30 hosts in 10 seconds, and
# Windows Update shares downloads with many LAN peers on TCP 7680. Demand far more for these.
NOISY_SWEEP_FACTORS = {"ARP": 5, "TCP port 7680": 5}


def describe_rules(cfg: Settings) -> list[dict[str, Any]]:
    """The active rules and their limits, for display."""
    window = f"in {WINDOW_SECONDS} seconds"
    rows = [
        ("port_scan", "Port scan", "medium", f"{cfg.rule_port_scan_ports} ports {window}",
         "One host tries many ports on one target, looking for open services", "RULE_PORT_SCAN_PORTS"),
        ("host_sweep", "Host sweep", "medium", f"{cfg.rule_host_sweep_hosts} hosts {window}",
         "One host contacts many machines the same way, looking for devices", "RULE_HOST_SWEEP_HOSTS"),
        ("syn_flood", "SYN flood", "critical", f"{cfg.rule_syn_flood_syns} SYNs {window}",
         "Many connections are started and never finished", "RULE_SYN_FLOOD_SYNS"),
        ("icmp_flood", "ICMP flood", "high", f"{cfg.rule_icmp_flood_echoes} pings {window}",
         "Far more pings than normal reach one host", "RULE_ICMP_FLOOD_ECHOES"),
        ("dns_burst", "DNS burst", "medium", f"{cfg.rule_dns_burst_queries} lookups {window}",
         "One host asks for an unusual number of names", "RULE_DNS_BURST_QUERIES"),
        ("traffic_spike", "Traffic spike", "medium",
         f"3 times normal and {cfg.rule_spike_min_bytes_per_s * 8 / 1e6:g} Mbps for 3 seconds",
         "Traffic jumps far above the learned baseline", "RULE_SPIKE_MIN_BYTES_PER_S"),
        ("arp_spoof", "ARP spoofing", "high", "Any change of hardware address",
         "An IP address suddenly belongs to a different device", None),
    ]
    keys = ("rule", "name", "severity", "limit", "description", "setting")
    return [dict(zip(keys, row)) for row in rows]


@dataclass(slots=True)
class Detection:
    """One finding, written so a beginner can understand what happened and why."""

    rule: str
    category: str
    severity: str  # low | medium | high | critical
    summary: str
    explanation: str
    source_ip: str | None = None
    target: str | None = None
    score: float | None = None
    metrics: dict[str, Any] = field(default_factory=dict)
    detector_type: str = "rule"


@dataclass(slots=True)
class _SecondFacts:
    """Compact per-second facts so raw packets need not be kept for the whole window."""

    time: datetime
    syn_ports: dict[tuple[str, str], set[int]]  # (src, dst) -> ports probed
    sweep_hosts: dict[tuple[str, str], set[str]]  # (src, probe kind) -> hosts contacted
    syn_targets: Counter  # (dst, port) -> SYN count
    syn_sources: dict[tuple[str, int], Counter]
    other_tcp_targets: Counter  # (dst, port) -> non-SYN segments
    icmp_targets: Counter
    icmp_sources: dict[str, Counter]
    dns_sources: Counter


class TrafficBaseline:
    """Learns the normal byte rate with an exponentially weighted mean and variance."""

    def __init__(self, alpha: float = 0.05, warmup: int = 30) -> None:
        self._alpha = alpha
        self._warmup = warmup
        self.samples = 0
        self.mean = 0.0
        self.variance = 0.0

    def z_score(self, value: float) -> float | None:
        if self.samples < self._warmup:
            return None
        return (value - self.mean) / max(math.sqrt(self.variance), self.mean * 0.1, 1.0)

    def update(self, value: float) -> None:
        self.samples += 1
        if self.samples == 1:
            self.mean = value
            return
        if self.samples > self._warmup:
            # Clip extremes so an attack cannot instantly redefine "normal", while a
            # genuine new traffic level is still learned gradually.
            value = min(value, self.mean + 3 * max(math.sqrt(self.variance), self.mean * 0.1, 1.0))
        alpha = max(self._alpha, 1 / self.samples)
        delta = value - self.mean
        self.mean += alpha * delta
        self.variance = (1 - alpha) * (self.variance + alpha * delta * delta)


def _is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _is_multicast_or_broadcast(ip: str) -> bool:
    try:
        return ip.endswith(".255") or ipaddress.ip_address(ip).is_multicast
    except ValueError:
        return False


class RuleEngine:
    """Seven explainable detectors plus duplicate suppression."""

    def __init__(self, settings: Settings) -> None:
        self._cfg = settings
        self._window: deque[_SecondFacts] = deque()
        self._last_alert: dict[tuple[str, str | None, str | None], datetime] = {}
        self._baseline = TrafficBaseline()
        self._spike_run = 0
        self._ip_to_mac: dict[str, str] = {}

    def process(self, second: datetime, packets: list[PacketMetadata]) -> list[Detection]:
        facts, arp_changes = self._extract(second, packets)
        self._window.append(facts)
        while (second - self._window[0].time).total_seconds() >= WINDOW_SECONDS:
            self._window.popleft()

        found = [
            *self._port_scan(),
            *self._host_sweep(),
            *self._syn_flood(),
            *self._icmp_flood(),
            *self._dns_burst(),
            *self._traffic_spike(sum(p.packet_size for p in packets)),
            *arp_changes,
        ]
        return [d for d in found if self._not_recently_reported(d, second)]

    def _not_recently_reported(self, d: Detection, now: datetime) -> bool:
        key = (d.rule, d.source_ip, d.target)
        last = self._last_alert.get(key)
        # Refresh while the activity continues, so one long attack is one alert.
        self._last_alert[key] = now
        if len(self._last_alert) > 5000:
            cutoff = self._cfg.alert_cooldown_seconds
            self._last_alert = {
                k: t for k, t in self._last_alert.items() if (now - t).total_seconds() < cutoff
            }
        return last is None or (now - last).total_seconds() >= self._cfg.alert_cooldown_seconds

    def _extract(
        self, second: datetime, packets: list[PacketMetadata]
    ) -> tuple[_SecondFacts, list[Detection]]:
        f = _SecondFacts(
            second, defaultdict(set), defaultdict(set), Counter(), defaultdict(Counter),
            Counter(), Counter(), defaultdict(Counter), Counter(),
        )
        arp: list[Detection] = []
        for p in packets:
            if p.arp_reply_mac and p.src_ip and p.src_ip != "0.0.0.0":
                arp.extend(self._arp_spoof(p.src_ip, p.arp_reply_mac))
            if not p.src_ip or not p.dst_ip:
                continue
            if p.protocol == "ARP":
                if p.arp_reply_mac is None and p.src_ip != p.dst_ip:
                    f.sweep_hosts[(p.src_ip, "ARP")].add(p.dst_ip)
            elif p.tcp_flags is not None and p.dst_port is not None:
                service = (p.dst_ip, p.dst_port)
                if "S" in p.tcp_flags and "A" not in p.tcp_flags:
                    f.syn_ports[(p.src_ip, p.dst_ip)].add(p.dst_port)
                    f.sweep_hosts[(p.src_ip, f"TCP port {p.dst_port}")].add(p.dst_ip)
                    f.syn_targets[service] += 1
                    f.syn_sources[service][p.src_ip] += 1
                else:
                    f.other_tcp_targets[service] += 1
            elif (p.protocol == "ICMP" and p.icmp_type == 8) or (
                p.protocol == "ICMPv6" and p.icmp_type == 128
            ):
                f.icmp_targets[p.dst_ip] += 1
                f.icmp_sources[p.dst_ip][p.src_ip] += 1
                f.sweep_hosts[(p.src_ip, "ping")].add(p.dst_ip)
            # Port 53 only: mDNS/LLMNR chatter on the LAN is not a DNS query to a resolver.
            if p.protocol == "DNS" and p.dst_port == 53 and not p.dns_is_response:
                f.dns_sources[p.src_ip] += 1
        return f, arp

    def _merged_sets(self, attr: str) -> dict[Any, set]:
        merged: dict[Any, set] = defaultdict(set)
        for sec in self._window:
            for key, values in getattr(sec, attr).items():
                merged[key] |= values
        return merged

    def _merged_counts(self, attr: str) -> Counter:
        merged: Counter = Counter()
        for sec in self._window:
            merged.update(getattr(sec, attr))
        return merged

    def _main_source(self, attr: str, key: Any) -> tuple[str, int]:
        sources: Counter = Counter()
        for sec in self._window:
            sources.update(getattr(sec, attr).get(key, {}))
        return sources.most_common(1)[0][0], len(sources)

    def _port_scan(self) -> list[Detection]:
        limit = self._cfg.rule_port_scan_ports
        out = []
        for (src, dst), ports in self._merged_sets("syn_ports").items():
            if len(ports) >= limit:
                out.append(Detection(
                    rule="port_scan", category="reconnaissance",
                    severity="high" if len(ports) >= limit * 3 else "medium",
                    source_ip=src, target=dst, score=len(ports) / limit,
                    summary=f"Port scan: {src} probed {len(ports)} ports on {dst}",
                    explanation=(
                        f"{src} sent connection requests (TCP SYN) to {len(ports)} different ports on {dst} "
                        f"within {WINDOW_SECONDS} seconds; the limit is {limit}. Normal programs use one or two "
                        "ports. Trying many is how tools such as nmap look for open services."
                    ),
                    metrics={"distinct_ports": len(ports), "threshold": limit, "sample_ports": sorted(ports)[:20]},
                ))
        return out

    def _host_sweep(self) -> list[Detection]:
        out = []
        for (src, kind), hosts in self._merged_sets("sweep_hosts").items():
            limit = self._cfg.rule_host_sweep_hosts * NOISY_SWEEP_FACTORS.get(kind, 1)
            targets = {h for h in hosts if not _is_multicast_or_broadcast(h)}
            # Browsers open connections to many public servers, so be stricter there.
            if sum(_is_public(h) for h in targets) > len(targets) / 2:
                limit *= 4
            if len(targets) >= limit:
                out.append(Detection(
                    rule="host_sweep", category="reconnaissance", severity="medium",
                    source_ip=src, target=kind, score=len(targets) / limit,
                    summary=f"Host sweep: {src} contacted {len(targets)} hosts ({kind})",
                    explanation=(
                        f"{src} tried to reach {len(targets)} different machines using {kind} within "
                        f"{WINDOW_SECONDS} seconds; the limit is {limit}. This pattern is used to discover which "
                        "devices exist on a network. Routers and network scanners can do it legitimately."
                    ),
                    metrics={"distinct_hosts": len(targets), "threshold": limit, "method": kind},
                ))
        return out

    def _syn_flood(self) -> list[Detection]:
        limit = self._cfg.rule_syn_flood_syns
        other = self._merged_counts("other_tcp_targets")
        out = []
        for (dst, port), syns in self._merged_counts("syn_targets").items():
            ratio = syns / (other[(dst, port)] + 1)
            # A busy but healthy server also sees ACK/data packets, so its ratio stays below 1.
            if syns >= limit and ratio >= 2:
                src, n_sources = self._main_source("syn_sources", (dst, port))
                out.append(Detection(
                    rule="syn_flood", category="denial_of_service", severity="critical",
                    source_ip=src if n_sources == 1 else None, target=f"{dst}:{port}", score=syns / limit,
                    summary=f"SYN flood: {syns} half-finished connections to {dst}:{port}",
                    explanation=(
                        f"{dst}:{port} received {syns} SYN packets from {n_sources} source(s) in "
                        f"{WINDOW_SECONDS} seconds, but almost no follow-up packets. In a normal handshake each SYN "
                        "is followed by an ACK. Leaving them unfinished fills the server's connection table."
                    ),
                    metrics={"syn_count": syns, "non_syn_count": other[(dst, port)], "sources": n_sources,
                             "threshold": limit},
                ))
        return out

    def _icmp_flood(self) -> list[Detection]:
        limit = self._cfg.rule_icmp_flood_echoes
        out = []
        for dst, count in self._merged_counts("icmp_targets").items():
            if count >= limit:
                src, n_sources = self._main_source("icmp_sources", dst)
                out.append(Detection(
                    rule="icmp_flood", category="denial_of_service", severity="high",
                    source_ip=src if n_sources == 1 else None, target=dst, score=count / limit,
                    summary=f"ICMP flood: {count} pings to {dst} in {WINDOW_SECONDS}s",
                    explanation=(
                        f"{dst} received {count} ping requests from {n_sources} source(s) in {WINDOW_SECONDS} "
                        f"seconds; the limit is {limit}. A normal ping sends about one per second. A flood tries to "
                        "use up the target's bandwidth."
                    ),
                    metrics={"echo_requests": count, "sources": n_sources, "threshold": limit},
                ))
        return out

    def _dns_burst(self) -> list[Detection]:
        limit = self._cfg.rule_dns_burst_queries
        return [
            Detection(
                rule="dns_burst", category="suspicious_dns", severity="medium",
                source_ip=src, score=count / limit,
                summary=f"DNS burst: {src} sent {count} queries in {WINDOW_SECONDS}s",
                explanation=(
                    f"{src} sent {count} DNS lookups in {WINDOW_SECONDS} seconds; the limit is {limit}. Malware "
                    "searching for its control server, or data being smuggled out through DNS, looks like this. "
                    "Opening many browser tabs at once can also cause it."
                ),
                metrics={"queries": count, "threshold": limit},
            )
            for src, count in self._merged_counts("dns_sources").items()
            if count >= limit
        ]

    def _traffic_spike(self, byte_rate: int) -> list[Detection]:
        z = self._baseline.z_score(byte_rate)
        normal = self._baseline.mean
        self._baseline.update(byte_rate)
        is_spike = (
            z is not None
            and z >= 4
            and byte_rate >= 3 * normal
            and byte_rate >= self._cfg.rule_spike_min_bytes_per_s
        )
        self._spike_run = self._spike_run + 1 if is_spike else 0
        if self._spike_run < 3:  # ignore one-second blips
            return []
        return [Detection(
            rule="traffic_spike", category="congestion", severity="medium", score=round(z or 0, 1),
            summary=f"Traffic spike: {byte_rate * 8 / 1e6:.1f} Mbps, normally {normal * 8 / 1e6:.2f} Mbps",
            explanation=(
                f"Traffic stayed far above the learned baseline for 3 seconds: {byte_rate * 8 / 1e6:.1f} Mbps "
                f"against a usual {normal * 8 / 1e6:.2f} Mbps (z-score {z:.1f}). Common causes are large downloads, "
                "backups and video calls. It can also be data theft or a flood."
            ),
            metrics={"bytes_per_s": byte_rate, "baseline_bytes_per_s": round(normal), "z_score": round(z or 0, 1)},
        )]

    def _arp_spoof(self, ip: str, mac: str) -> list[Detection]:
        previous = self._ip_to_mac.get(ip)
        if previous is None and len(self._ip_to_mac) >= 5000:
            self._ip_to_mac.clear()
        self._ip_to_mac[ip] = mac
        if previous is None or previous == mac:
            return []
        return [Detection(
            rule="arp_spoof", category="spoofing", severity="high", source_ip=ip, target=ip,
            summary=f"Possible ARP spoofing: {ip} changed hardware address",
            explanation=(
                f"{ip} was at {previous} and now claims to be at {mac}. ARP maps IP addresses to hardware (MAC) "
                "addresses without checking who answers, so an attacker can impersonate your router. A device "
                "swap or a reassigned address looks the same."
            ),
            metrics={"previous_mac": previous, "new_mac": mac},
        )]
