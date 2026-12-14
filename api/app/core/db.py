"""TimescaleDB connection pool and query/transaction helpers."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Sequence

from psycopg import AsyncConnection
from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool

DEFAULT_TIMEOUT_S = 2.0


def create_pool(dsn: str, min_size: int = 2, max_size: int = 10) -> AsyncConnectionPool:
    """Create the shared async pool without opening connections yet."""
    return AsyncConnectionPool(dsn, min_size=min_size, max_size=max_size, open=False)


async def open_pool(pool: AsyncConnectionPool) -> None:
    await pool.open(wait=False)


async def close_pool(pool: AsyncConnectionPool) -> None:
    await pool.close()


async def fetch_one(
    pool: AsyncConnectionPool,
    query: str,
    params: Sequence[Any] | None = None,
    *,
    timeout: float = DEFAULT_TIMEOUT_S,
) -> tuple[Any, ...] | None:
    async with pool.connection(timeout=timeout) as conn:
        cur = await conn.execute(query, params)
        return await cur.fetchone()


async def fetch_all(
    pool: AsyncConnectionPool,
    query: str,
    params: Sequence[Any] | None = None,
    *,
    timeout: float = DEFAULT_TIMEOUT_S,
) -> list[tuple[Any, ...]]:
    async with pool.connection(timeout=timeout) as conn:
        cur = await conn.execute(query, params)
        return await cur.fetchall()


async def execute(
    pool: AsyncConnectionPool,
    query: str,
    params: Sequence[Any] | None = None,
    *,
    timeout: float = DEFAULT_TIMEOUT_S,
) -> int:
    """Run a statement and return affected row count."""
    async with pool.connection(timeout=timeout) as conn:
        cur = await conn.execute(query, params)
        return cur.rowcount


@asynccontextmanager
async def transaction(
    pool: AsyncConnectionPool, *, timeout: float = DEFAULT_TIMEOUT_S
) -> AsyncIterator[AsyncConnection]:
    """Yield a connection inside a transaction; commit on exit, rollback on error."""
    async with pool.connection(timeout=timeout) as conn:
        async with conn.transaction():
            yield conn


async def fetch_dict_one(
    conn: AsyncConnection,
    query: str,
    params: Sequence[Any] | None = None,
) -> dict[str, Any] | None:
    async with conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(query, params)
        return await cur.fetchone()


async def fetch_dict_all(
    conn: AsyncConnection,
    query: str,
    params: Sequence[Any] | None = None,
) -> list[dict[str, Any]]:
    async with conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(query, params)
        return await cur.fetchall()
