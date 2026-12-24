"""Independent metadata-only aggregation & PostgreSQL persistence pipeline."""

from collections import defaultdict
from datetime import datetime, timezone
from typing import Any
import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from app.db.repository import MetadataRepository
from app.protocols.schemas import PacketMetadata


def aggregate_metadata_windows(
    packets: list[PacketMetadata],
    session_id: uuid.UUID,
    *,
    max_endpoints_per_window: int = 500,
    endpoint_window_seconds: int = 1,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], int, int]:
    """Aggregate PacketMetadata into 1-second metric buckets and bounded endpoint metadata rows.

    Endpoint (5-tuple) rows may use a wider window than metrics to keep the table small.
    """
    if not packets:
        return [], [], 0, 0

    buckets: dict[datetime, dict[str, Any]] = {}
    src_ips_by_bucket: dict[datetime, set[str]] = defaultdict(set)
    dst_ips_by_bucket: dict[datetime, set[str]] = defaultdict(set)

    # Key: (bucket_time, src_ip, dst_ip, src_port, dst_port, protocol, is_sample)
    endpoints_by_bucket: dict[datetime, dict[tuple, dict[str, Any]]] = defaultdict(dict)
    dst_ports_by_src: dict[tuple[datetime, str], set[int]] = defaultdict(set)

    total_packets = 0
    total_bytes = 0

    for pkt in packets:
        bucket_time = pkt.timestamp.replace(microsecond=0)
        window_time = bucket_time
        if endpoint_window_seconds > 1:
            epoch = int(bucket_time.timestamp())
            window_time = datetime.fromtimestamp(epoch - epoch % endpoint_window_seconds, tz=timezone.utc)
        total_packets += 1
        total_bytes += pkt.packet_size

        if bucket_time not in buckets:
            buckets[bucket_time] = {
                "session_id": session_id,
                "bucket_time": bucket_time,
                "is_sample": pkt.is_sample,
                "packet_count": 0,
                "byte_count": 0,
                "tcp_count": 0,
                "udp_count": 0,
                "dns_count": 0,
                "icmp_count": 0,
                "other_count": 0,
                "syn_count": 0,
                "rst_count": 0,
                "http_count": 0,
                "https_count": 0,
                "unique_src_ips": 0,
                "unique_dst_ips": 0,
            }

        b = buckets[bucket_time]
        b["packet_count"] += 1
        b["byte_count"] += pkt.packet_size
        if pkt.is_sample:
            b["is_sample"] = True

        if pkt.protocol == "TCP":
            b["tcp_count"] += 1
        elif pkt.protocol == "UDP":
            b["udp_count"] += 1
        elif pkt.protocol == "DNS":
            b["dns_count"] += 1
        elif pkt.protocol in {"ICMP", "ICMPv6"}:
            b["icmp_count"] += 1
        else:
            b["other_count"] += 1

        if pkt.tcp_flags and "S" in pkt.tcp_flags and "A" not in pkt.tcp_flags:
            b["syn_count"] += 1
        if pkt.tcp_flags and "R" in pkt.tcp_flags:
            b["rst_count"] += 1
        if pkt.app_protocol == "HTTP":
            b["http_count"] += 1
        elif pkt.app_protocol in {"HTTPS", "QUIC"}:
            b["https_count"] += 1

        if pkt.src_ip:
            src_ips_by_bucket[bucket_time].add(pkt.src_ip)
        if pkt.dst_ip:
            dst_ips_by_bucket[bucket_time].add(pkt.dst_ip)

        # Endpoint metadata only stored for packets with valid IP addresses (PostgreSQL INET)
        if pkt.src_ip and pkt.dst_ip:
            if pkt.dst_port is not None:
                dst_ports_by_src[(window_time, pkt.src_ip)].add(pkt.dst_port)
            ep_key = (
                pkt.src_ip,
                pkt.dst_ip,
                pkt.src_port,
                pkt.dst_port,
                pkt.protocol,
                pkt.is_sample,
            )
            bucket_eps = endpoints_by_bucket[window_time]
            if ep_key not in bucket_eps:
                bucket_eps[ep_key] = {
                    "session_id": session_id,
                    "window_start": window_time,
                    "is_sample": pkt.is_sample,
                    "src_ip": pkt.src_ip,
                    "dst_ip": pkt.dst_ip,
                    "src_port": pkt.src_port,
                    "dst_port": pkt.dst_port,
                    "protocol": pkt.protocol,
                    "packet_count": 0,
                    "byte_count": 0,
                    "unique_dst_ports": 0,
                }
            bucket_eps[ep_key]["packet_count"] += 1
            bucket_eps[ep_key]["byte_count"] += pkt.packet_size

    metric_rows: list[dict[str, Any]] = []
    endpoint_rows: list[dict[str, Any]] = []

    for bucket_time in sorted(buckets):
        row = buckets[bucket_time]
        row["unique_src_ips"] = len(src_ips_by_bucket[bucket_time])
        row["unique_dst_ips"] = len(dst_ips_by_bucket[bucket_time])
        metric_rows.append(row)

    for window_time in sorted(endpoints_by_bucket):
        bucket_ep_list = list(endpoints_by_bucket[window_time].values())
        for ep in bucket_ep_list:
            ep["unique_dst_ports"] = len(dst_ports_by_src[(window_time, ep["src_ip"])])
        # Cap endpoint rows per window to top flows by packet_count to prevent DB bloat
        bucket_ep_list.sort(key=lambda item: item["packet_count"], reverse=True)
        endpoint_rows.extend(bucket_ep_list[:max_endpoints_per_window])

    return metric_rows, endpoint_rows, total_packets, total_bytes


async def persist_packet_batch(
    db: AsyncSession,
    repository: MetadataRepository,
    *,
    session_id: uuid.UUID,
    packets: list[PacketMetadata],
    max_endpoints_per_window: int = 500,
    endpoint_window_seconds: int = 1,
) -> tuple[int, int, int, int]:
    """Aggregate PacketMetadata and batch-insert into PostgreSQL."""
    metric_rows, endpoint_rows, total_packets, total_bytes = aggregate_metadata_windows(
        packets,
        session_id,
        max_endpoints_per_window=max_endpoints_per_window,
        endpoint_window_seconds=endpoint_window_seconds,
    )
    inserted_metrics = await repository.insert_traffic_metrics_1s_batch(db, metric_rows)
    inserted_endpoints = await repository.insert_endpoint_stats_batch(db, endpoint_rows)
    return inserted_metrics, inserted_endpoints, total_packets, total_bytes
