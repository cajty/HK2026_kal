"""Integrity incidents: detection, repair closure and listing."""

from __future__ import annotations

from typing import Any

from psycopg import AsyncConnection

from app.core.db import fetch_dict_all, fetch_dict_one

_INCIDENT_COLUMNS = (
    "id, detected_at, batch_id::text AS batch_id, node, object_key, "
    "expected_sha256, found_sha256, status, resolved_at"
)


async def create_incident(
    conn: AsyncConnection,
    *,
    batch_id: str | None,
    node: str,
    object_key: str,
    expected_sha256: str,
    found_sha256: str | None,
) -> int:
    cur = await conn.execute(
        "INSERT INTO integrity_incidents (batch_id, node, object_key, expected_sha256, found_sha256) "
        "VALUES (%s, %s, %s, %s, %s) RETURNING id",
        (str(batch_id) if batch_id else None, node, object_key, expected_sha256, found_sha256),
    )
    row = await cur.fetchone()
    return int(row[0])


async def close_incident(conn: AsyncConnection, incident_id: int, *, status: str = "restored") -> bool:
    if status not in ("restored", "failed"):
        raise ValueError("status doit être restored ou failed")
    row = await fetch_dict_one(
        conn,
        "UPDATE integrity_incidents SET status = %s, resolved_at = now() "
        "WHERE id = %s AND status = 'open' RETURNING id",
        (status, incident_id),
    )
    return row is not None


async def get_incident(conn: AsyncConnection, incident_id: int) -> dict[str, Any] | None:
    return await fetch_dict_one(
        conn,
        f"SELECT {_INCIDENT_COLUMNS} FROM integrity_incidents WHERE id = %s",
        (incident_id,),
    )


async def list_open(conn: AsyncConnection) -> list[dict[str, Any]]:
    return await fetch_dict_all(
        conn,
        f"SELECT {_INCIDENT_COLUMNS} FROM integrity_incidents WHERE status = 'open' ORDER BY id ASC",
    )


async def list_recent(conn: AsyncConnection, limit: int = 100) -> list[dict[str, Any]]:
    return await fetch_dict_all(
        conn,
        f"SELECT {_INCIDENT_COLUMNS} FROM integrity_incidents ORDER BY id DESC LIMIT %s",
        (limit,),
    )


async def count_open(conn: AsyncConnection) -> int:
    row = await fetch_dict_one(
        conn, "SELECT count(*) AS total FROM integrity_incidents WHERE status = 'open'"
    )
    return int(row["total"]) if row else 0


async def count_by_status(conn: AsyncConnection) -> dict[str, int]:
    rows = await fetch_dict_all(
        conn,
        "SELECT status, count(*) AS total FROM integrity_incidents GROUP BY status",
    )
    return {str(row["status"]): int(row["total"]) for row in rows}
