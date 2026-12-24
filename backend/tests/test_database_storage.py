"""PostgreSQL integration tests for 7-table metadata storage and retention cleanup."""

from datetime import datetime, timedelta, timezone

import pytest

from app.capture.pipeline import persist_packet_batch
from app.capture.sample_data import generate_sample_packets
from app.core.config import Settings, get_settings
from app.db.models import TrafficMetric1s
from app.db.repository import MetadataRepository
from app.db.retention import enforce_retention_policy
from app.db.session import DatabaseManager
from app.protocols.schemas import PacketMetadata


async def test_postgresql_metadata_storage_and_retention(require_db: None) -> None:
    """Verify session persistence, batch insertion, sample separation, and retention cleanup."""
    settings = get_settings()
    if not settings.effective_database_url:
        pytest.skip("PostgreSQL credentials are not configured in .env")

    db_manager = DatabaseManager(settings)
    assert db_manager.session_factory is not None
    repo = MetadataRepository(batch_size=100)

    created_session_ids = []
    try:
        async with db_manager.session_factory() as db:
            # 1. Sample data session (explicitly flagged is_sample=True)
            sample_session = await repo.create_session(
                db, mode="sample", is_sample=True, source_file="synthetic_generator"
            )
            created_session_ids.append(sample_session.id)

            sample_pkts = generate_sample_packets(count=10)
            m_count, e_count, tot_pkts, tot_bytes = await persist_packet_batch(
                db, repo, session_id=sample_session.id, packets=sample_pkts
            )
            await repo.complete_session(
                db, sample_session.id, status="stopped", total_packets=tot_pkts, total_bytes=tot_bytes
            )

            assert m_count >= 1
            assert e_count >= 1
            assert tot_pkts == 10

            stored_session = await repo.get_session(db, sample_session.id)
            assert stored_session is not None
            assert stored_session.is_sample is True
            assert stored_session.total_packets == 10

            stored_metrics = await repo.get_metrics_1s(db, sample_session.id)
            assert sum(m.packet_count for m in stored_metrics) == 10
            assert all(m.is_sample is True for m in stored_metrics)

            # 2. Retention cleanup verification (insert an expired row and ensure only it is removed)
            now = datetime.now(timezone.utc)
            expired_time = now - timedelta(days=settings.retention_metrics_1s_days + 5)
            real_session = await repo.create_session(
                db, mode="live", is_sample=False, source_file="retention_test"
            )
            created_session_ids.append(real_session.id)

            db.add(
                TrafficMetric1s(
                    session_id=real_session.id,
                    bucket_time=expired_time,
                    is_sample=False,
                    packet_count=5,
                    byte_count=500,
                )
            )
            await db.commit()

            fresh_pkt = PacketMetadata(
                timestamp=now,
                ip_version=4,
                src_ip="192.0.2.50",
                dst_ip="198.51.100.50",
                protocol="TCP",
                src_port=1111,
                dst_port=443,
                packet_size=128,
                tcp_flags="S",
                is_sample=False,
            )
            await persist_packet_batch(db, repo, session_id=real_session.id, packets=[fresh_pkt])

            deleted = await enforce_retention_policy(db, settings, now=now)
            assert deleted["traffic_metrics_1s"] >= 1

            remaining = await repo.get_metrics_1s(db, real_session.id)
            assert len(remaining) == 1
            assert remaining[0].packet_count == 1
            assert remaining[0].is_sample is False
    finally:
        # Clean up test records so local database remains tidy
        async with db_manager.session_factory() as db:
            for sid in created_session_ids:
                obj = await repo.get_session(db, sid)
                if obj is not None:
                    await db.delete(obj)
            await db.commit()
        await db_manager.dispose()
