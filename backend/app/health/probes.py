"""Active probes: ICMP ping, TCP connect, DNS lookup and traceroute."""

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
import re
import socket
import time
from typing import Any

from app.health.icmp import send_echo

_HOST_PATTERN = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$")
SLOW_RTT_MS = 250


@dataclass(frozen=True, slots=True)
class Target:
    name: str
    host: str
    probe: str  # icmp | tcp | dns
    port: int | None = None


@dataclass(slots=True)
class ProbeResult:
    target_name: str
    target_host: str
    probe_type: str
    status: str  # up | degraded | down
    packet_loss_pct: float
    rtt_min_ms: float | None = None
    rtt_avg_ms: float | None = None
    rtt_max_ms: float | None = None
    jitter_ms: float | None = None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def validate_host(host: str) -> str:
    host = host.strip()
    if not _HOST_PATTERN.match(host):
        raise ValueError("Enter a plain hostname or IPv4 address, for example example.com or 8.8.8.8.")
    return host


def default_gateway() -> str | None:
    """Return the router's IP address from the routing table."""
    try:
        from scapy.all import conf

        gateway = conf.route.route("0.0.0.0")[2]
        return gateway if gateway and gateway != "0.0.0.0" else None
    except Exception:
        return None


def parse_targets(items: list[str]) -> list[Target]:
    """Parse 'gateway', 'icmp:host', 'tcp:host:port' and 'dns:name'."""
    targets = []
    for item in items:
        if item.lower() == "gateway":
            gateway = default_gateway()
            if gateway:
                targets.append(Target("Router (gateway)", gateway, "icmp"))
            continue
        kind, _, rest = item.partition(":")
        kind = kind.lower()
        if kind == "tcp":
            host, _, port = rest.rpartition(":")
            if not port.isdigit() or not 0 < int(port) < 65536:
                raise ValueError(f"Health target '{item}' needs a port, for example tcp:example.com:443")
            targets.append(Target(f"TCP {rest}", validate_host(host), "tcp", int(port)))
        elif kind == "icmp":
            targets.append(Target(f"Ping {rest}", validate_host(rest), "icmp"))
        elif kind == "dns":
            targets.append(Target(f"DNS lookup {rest}", validate_host(rest), "dns"))
        else:
            raise ValueError(f"Unknown health target '{item}'")
    return targets


def summarize(target: Target, rtts: list[float | None]) -> ProbeResult:
    """Combine attempts into loss, min/avg/max latency and jitter."""
    ok = [r for r in rtts if r is not None]
    loss = round(100 * (len(rtts) - len(ok)) / len(rtts), 1)
    result = ProbeResult(target.name, target.host, target.probe, "down", loss)
    if not ok:
        return result
    average = sum(ok) / len(ok)
    # Jitter: average change in delay between consecutive answers
    gaps = [abs(b - a) for a, b in zip(ok, ok[1:])]
    result.rtt_min_ms, result.rtt_avg_ms, result.rtt_max_ms = round(min(ok), 2), round(average, 2), round(max(ok), 2)
    result.jitter_ms = round(sum(gaps) / len(gaps), 2) if gaps else None
    result.status = "degraded" if loss > 0 or average > SLOW_RTT_MS else "up"
    return result


def _ping(host: str) -> float | None:
    reply = send_echo(host)
    return reply.rtt_ms if reply.status == "reply" else None


def _tcp_connect(host: str, port: int) -> float | None:
    """Time a full TCP three-way handshake."""
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=2):
            return (time.perf_counter() - start) * 1000
    except OSError:
        return None


def _dns_lookup(name: str) -> float | None:
    """Time a lookup through the system resolver (repeat answers may come from its cache)."""
    start = time.perf_counter()
    try:
        socket.getaddrinfo(name, None, socket.AF_INET)
        return (time.perf_counter() - start) * 1000
    except OSError:
        return None


def run_probe(target: Target, attempts: int = 4) -> ProbeResult:
    """Probe one target. Blocking: call it from a worker thread."""
    if target.probe == "icmp":
        try:
            address = socket.gethostbyname(target.host)
        except OSError:
            return summarize(target, [None])
        attempt: Callable[[], float | None] = lambda: _ping(address)
    elif target.probe == "tcp":
        attempt, attempts = lambda: _tcp_connect(target.host, target.port or 443), 2
    else:
        attempt, attempts = lambda: _dns_lookup(target.host), 1
    rtts = []
    for i in range(attempts):
        if i:
            time.sleep(0.1)
        rtts.append(attempt())
    return summarize(target, rtts)


def traceroute(host: str, max_hops: int = 30) -> dict[str, Any]:
    """Find each router on the path by sending pings whose TTL runs out one hop further each time."""
    address = socket.gethostbyname(validate_host(host))

    def probe(ttl: int):
        # Routers may drop or rate-limit these replies, so silence once does not mean silence always
        for _ in range(4):
            reply = send_echo(address, ttl=ttl, timeout=1.0)
            if reply.status != "timeout":
                break
        return ttl, reply

    hops: list[dict[str, Any]] = []
    reached = False
    with ThreadPoolExecutor(max_workers=15) as pool:
        for ttl, reply in pool.map(probe, range(1, max_hops + 1)):
            if reached:
                continue
            hops.append({
                "hop": ttl,
                "ip": reply.address,
                "rtt_ms": round(reply.rtt_ms, 1) if reply.rtt_ms is not None else None,
                "status": reply.status,
            })
            reached = reply.status in {"reply", "unreachable"} and reply.address is not None
    if not reached:
        while len(hops) > 1 and hops[-1]["status"] == hops[-2]["status"] == "timeout":
            hops.pop()
    return {"host": host, "address": address, "reached": bool(hops) and hops[-1]["status"] == "reply", "hops": hops}
