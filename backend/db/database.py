"""Async SQLAlchemy database connection, session management, and schema bootstrap.

Defaults to SQLite via aiosqlite for zero-setup local deployment.
To switch to PostgreSQL, update DATABASE_URL to:
    postgresql+asyncpg://user:password@host:5432/sentinelgate
"""

from __future__ import annotations

from collections.abc import AsyncGenerator

from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from backend.config import get_settings


class Base(DeclarativeBase):
    """Declarative base for all ORM models."""


_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


def get_engine(database_url: str | None = None) -> AsyncEngine:
    """Create or return the singleton async SQLAlchemy engine."""
    global _engine, _session_factory
    if _engine is None or database_url is not None:
        url = database_url or get_settings().database_url
        connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
        engine = create_async_engine(
            url,
            echo=False,
            future=True,
            connect_args=connect_args,
        )
        if database_url is not None:
            return engine
        _engine = engine
        _session_factory = async_sessionmaker(
            bind=_engine,
            class_=AsyncSession,
            expire_on_commit=False,
        )
    return _engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    """Return the async session factory, initializing the engine if needed."""
    global _session_factory
    if _session_factory is None:
        get_engine()
    assert _session_factory is not None
    return _session_factory


async def _ensure_sqlite_columns(conn) -> None:
    """Safely add newly introduced columns when upgrading an existing SQLite audit DB."""
    if not str(conn.engine.url).startswith("sqlite"):
        return
    result = await conn.execute(text("PRAGMA table_info(audit_logs)"))
    existing_cols = {row[1] for row in result.fetchall()}
    if not existing_cols:
        return
    if "session_id" not in existing_cols:
        await conn.execute(
            text(
                "ALTER TABLE audit_logs ADD COLUMN session_id VARCHAR(128) NOT NULL DEFAULT 'anonymous'"
            )
        )
    if "client_ip" not in existing_cols:
        await conn.execute(
            text(
                "ALTER TABLE audit_logs ADD COLUMN client_ip VARCHAR(64) NOT NULL DEFAULT '127.0.0.1'"
            )
        )


async def init_db(engine: AsyncEngine | None = None) -> None:
    """Create all database tables (audit_logs, banned_sessions) and migrate SQLite columns."""
    from backend.db import models  # noqa: F401 - ensures ORM metadata is registered

    target_engine = engine or get_engine()
    async with target_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await _ensure_sqlite_columns(conn)


async def close_db() -> None:
    """Dispose the database engine cleanly on shutdown."""
    global _engine, _session_factory
    if _engine is not None:
        await _engine.dispose()
        _engine = None
        _session_factory = None


async def get_db_session() -> AsyncGenerator[AsyncSession, None]:
    """FastAPI dependency yielding an async database session."""
    factory = get_session_factory()
    async with factory() as session:
        yield session
