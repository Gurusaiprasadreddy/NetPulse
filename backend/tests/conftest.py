"""Point every test at a separate `netpulse_test` database so real captures are never touched."""

import asyncio
import os
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import create_async_engine

from app.core.config import get_settings
from app.services import ipinfo

BACKEND_DIR = Path(__file__).resolve().parents[1]
TEST_DB = "netpulse_test"

os.environ["HEALTH_MONITOR_ENABLED"] = "false"
os.environ["ALLOWED_HOSTS"] = "localhost,127.0.0.1,testserver"
# The developer's own .env must not lock the tests out or make them send real messages
for name in ("APP_PASSWORD", "SMTP_HOST", "ALERT_EMAIL_TO", "TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID"):
    os.environ[name] = ""
ipinfo.DATA_FILE = Path("not-loaded-in-tests")  # reading the full list takes seconds per test


async def _ensure_test_database(url: str) -> None:
    engine = create_async_engine(url, isolation_level="AUTOCOMMIT")
    try:
        async with engine.connect() as conn:
            exists = await conn.scalar(
                text("SELECT 1 FROM pg_database WHERE datname = :name"), {"name": TEST_DB}
            )
            if not exists:
                await conn.execute(text(f'CREATE DATABASE "{TEST_DB}"'))
    finally:
        await engine.dispose()


def pytest_configure(config: pytest.Config) -> None:
    get_settings.cache_clear()
    url = get_settings().effective_database_url
    config.netpulse_db_ready = False  # type: ignore[attr-defined]
    if url:
        test_url = make_url(url).set(database=TEST_DB).render_as_string(hide_password=False)
        os.environ["DATABASE_URL"] = test_url
        get_settings.cache_clear()  # must happen before migrating, or the real DB is migrated
        assert TEST_DB in (get_settings().effective_database_url or "")
        try:
            asyncio.run(_ensure_test_database(url))
            from alembic import command
            from alembic.config import Config

            alembic_cfg = Config(str(BACKEND_DIR / "alembic.ini"))
            alembic_cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
            command.upgrade(alembic_cfg, "head")
            config.netpulse_db_ready = True  # type: ignore[attr-defined]
        except Exception as exc:  # PostgreSQL not running: DB tests are skipped, not failed
            print(f"PostgreSQL unavailable, database tests will be skipped: {type(exc).__name__}: {exc}")
    get_settings.cache_clear()


@pytest.fixture
def require_db(request: pytest.FixtureRequest) -> None:
    if not request.config.netpulse_db_ready:  # type: ignore[attr-defined]
        pytest.skip("PostgreSQL is not reachable")
