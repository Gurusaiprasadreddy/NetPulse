"""Async SQLAlchemy engine management and PostgreSQL connectivity checks."""

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import Settings


class DatabaseManager:
    """Manages optional async PostgreSQL engine lifecycle without hardcoded credentials."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self.engine: AsyncEngine | None = None
        self.session_factory: async_sessionmaker[AsyncSession] | None = None

        db_url = settings.effective_database_url
        if db_url:
            self.engine = create_async_engine(db_url, pool_pre_ping=True)
            self.session_factory = async_sessionmaker(self.engine, expire_on_commit=False)

    async def check_health(self) -> dict[str, str | bool]:
        """Verify live PostgreSQL connectivity via SELECT 1."""
        if self.engine is None:
            return {
                "configured": False,
                "status": "not_configured",
                "detail": "Set POSTGRES_USER and POSTGRES_PASSWORD (or DATABASE_URL) in .env.",
            }

        try:
            async with self.engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
            return {
                "configured": True,
                "status": "connected",
                "detail": f"Connected to {self._settings.postgres_host}:{self._settings.postgres_port}/{self._settings.postgres_db}",
            }
        except Exception as exc:
            return {
                "configured": True,
                "status": "unreachable",
                "detail": f"PostgreSQL connection failed: {type(exc).__name__}",
            }

    async def dispose(self) -> None:
        """Close the database connection pool cleanly."""
        if self.engine is not None:
            await self.engine.dispose()
