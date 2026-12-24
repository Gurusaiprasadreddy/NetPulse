"""Passive TCP three-way-handshake analysis: SYN -> SYN-ACK -> ACK."""

from collections import Counter, OrderedDict, deque
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from app.protocols.schemas import PacketMetadata

_SEQ_MOD = 2**32
FlowKey = tuple[str, int, str, int]  # client ip, client port, server ip, server port


@dataclass(slots=True)
class _Pending:
    syn_time: datetime
    client_isn: int
    server_isn: int | None = None
    synack_time: datetime | None = None
    syn_retries: int = 0


class HandshakeTracker:
    """Follows each new connection and measures how long the handshake took."""

    def __init__(self, timeout_seconds: float = 6.0, max_pending: int = 5000, history: int = 40) -> None:
        self._timeout = timeout_seconds
        self._max_pending = max_pending
        self._pending: OrderedDict[FlowKey, _Pending] = OrderedDict()
        self.counts: Counter[str] = Counter()
        self.recent: deque[dict[str, Any]] = deque(maxlen=history)
        self._rtts: deque[float] = deque(maxlen=200)

    def observe(self, pkt: PacketMetadata) -> None:
        flags = pkt.tcp_flags
        if not flags or pkt.src_ip is None or pkt.dst_ip is None or pkt.src_port is None or pkt.dst_port is None:
            return
        forward: FlowKey = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port)
        reverse: FlowKey = (pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port)

        if "S" in flags and "A" not in flags:
            known = self._pending.get(forward)
            if known is not None and known.client_isn == pkt.tcp_seq:
                known.syn_retries += 1  # same SYN sent again: the first one got no answer
                return
            self._pending[forward] = _Pending(pkt.timestamp, pkt.tcp_seq or 0)
            if len(self._pending) > self._max_pending:
                key, oldest = self._pending.popitem(last=False)
                self._finish(key, oldest, "no_reply", None)
        elif "S" in flags:
            entry = self._pending.get(reverse)
            if entry is not None and pkt.tcp_ack == (entry.client_isn + 1) % _SEQ_MOD:
                entry.synack_time = pkt.timestamp
                entry.server_isn = pkt.tcp_seq
        elif "R" in flags:
            entry = self._pending.pop(reverse, None)
            if entry is not None:
                self._finish(reverse, entry, "refused", pkt.timestamp)
            elif (entry := self._pending.pop(forward, None)) is not None:
                self._finish(forward, entry, "aborted", pkt.timestamp)
        elif "A" in flags:
            entry = self._pending.get(forward)
            if (
                entry is not None
                and entry.server_isn is not None
                and pkt.tcp_ack == (entry.server_isn + 1) % _SEQ_MOD
            ):
                del self._pending[forward]
                self._finish(forward, entry, "established", pkt.timestamp)

    def expire(self, now: datetime) -> None:
        """Close handshakes that never finished (dropped packets, firewalls or SYN floods)."""
        while self._pending:
            key, entry = next(iter(self._pending.items()))
            if (now - entry.syn_time).total_seconds() < self._timeout:
                break
            del self._pending[key]
            self._finish(key, entry, "half_open" if entry.synack_time else "no_reply", None)

    def _finish(self, key: FlowKey, entry: _Pending, outcome: str, end: datetime | None) -> None:
        self.counts[outcome] += 1
        rtt = None
        if entry.synack_time is not None:
            rtt = max(0.0, (entry.synack_time - entry.syn_time).total_seconds() * 1000)
        total = max(0.0, (end - entry.syn_time).total_seconds() * 1000) if end else None
        if outcome == "established" and rtt is not None:
            self._rtts.append(rtt)
        self.recent.appendleft(
            {
                "time": entry.syn_time.isoformat(),
                "client": f"{key[0]}:{key[1]}",
                "server": f"{key[2]}:{key[3]}",
                "outcome": outcome,
                "syn_to_synack_ms": round(rtt, 2) if rtt is not None else None,
                "total_ms": round(total, 2) if total is not None else None,
                "syn_retries": entry.syn_retries,
            }
        )

    def snapshot(self) -> dict[str, Any]:
        rtts = sorted(self._rtts)
        return {
            "counts": {
                name: self.counts[name]
                for name in ("established", "refused", "aborted", "no_reply", "half_open")
            },
            "pending": len(self._pending),
            "median_rtt_ms": round(rtts[len(rtts) // 2], 2) if rtts else None,
            "recent": list(self.recent)[:15],
        }
