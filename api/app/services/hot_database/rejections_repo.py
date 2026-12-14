"""Minimal rejection proofs: one row, pseudonymized sender, never payload."""

from __future__ import annotations

from typing import Any

from psycopg import AsyncConnection

from app.core.db import fetch_dict_all, fetch_dict_one


async def insert_rejection(
    conn: AsyncConnection,
    *,
    batch_id: str | None,
    sender_pseudo: str,
    cause: str,
    http_code: int,
) -> int:
    cur = await conn.execute(
        "INSERT INTO rejections (batch_id, sender_pseudo, cause, http_code) "
        "VALUES (%s, %s, %s, %s) RETURNING id",
        (batch_id, sender_pseudo, cause, http_code),
    )
    row = await cur.fetchone()
    return int(row[0])


async def count_rejections(conn: AsyncConnection) -> int:
    row = await fetch_dict_one(conn, "SELECT count(*) AS total FROM rejections")
    return int(row["total"]) if row else 0


async def list_recent(conn: AsyncConnection, limit: int = 100) -> list[dict[str, Any]]:
    return await fetch_dict_all(
        conn,
        "SELECT id, at, batch_id, sender_pseudo, cause, http_code "
        "FROM rejections ORDER BY id DESC LIMIT %s",
        (limit,),
    )
