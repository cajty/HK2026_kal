"""Durable outbox/pending jobs: enqueue, claim with SKIP LOCKED, retry/fail/done."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from psycopg import AsyncConnection
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from app.core.db import fetch_dict_all, fetch_dict_one

_JOB_COLUMNS = (
    "id, job_type, node, batch_id::text AS batch_id, object_key, payload, status, "
    "attempts, available_at, locked_at, locked_by, last_error, created_at, updated_at, completed_at"
)


async def enqueue(
    conn: AsyncConnection,
    *,
    job_type: str,
    object_key: str,
    node: str = "",
    batch_id: str | None = None,
    payload: dict[str, Any] | None = None,
    available_at: Any = None,
) -> int:
    """Insert a pending job, deduped against active (pending/running) jobs."""
    row = await fetch_dict_one(
        conn,
        "INSERT INTO outbox_jobs (job_type, node, batch_id, object_key, payload, available_at) "
        "VALUES (%s, %s, %s, %s, %s, COALESCE(%s, now())) "
        "ON CONFLICT (job_type, object_key, node) WHERE status IN ('pending', 'running') DO NOTHING "
        "RETURNING id",
        (job_type, node, str(batch_id) if batch_id else None, object_key, Jsonb(payload or {}), available_at),
    )
    if row is not None:
        return int(row["id"])
    existing = await fetch_dict_one(
        conn,
        "SELECT id FROM outbox_jobs WHERE job_type = %s AND object_key = %s AND node = %s "
        "AND status IN ('pending', 'running') LIMIT 1",
        (job_type, object_key, node),
    )
    if existing is None:
        raise RuntimeError("outbox: conflit sans job actif retrouvé")
    return int(existing["id"])


async def claim_pending(
    conn: AsyncConnection,
    *,
    worker: str,
    limit: int = 10,
    job_types: Sequence[str] | None = None,
) -> list[dict[str, Any]]:
    """Atomically claim pending jobs (SKIP LOCKED), mark running and increment attempts."""
    returning = (
        "RETURNING j.id, j.job_type, j.node, j.batch_id::text AS batch_id, j.object_key, "
        "j.payload, j.attempts, j.available_at, j.created_at"
    )
    if job_types:
        query = (
            "WITH claimed AS (SELECT id FROM outbox_jobs WHERE status = 'pending' "
            "AND available_at <= now() AND job_type = ANY(%s) "
            "ORDER BY available_at ASC, id ASC FOR UPDATE SKIP LOCKED LIMIT %s) "
            "UPDATE outbox_jobs j SET status = 'running', locked_at = now(), locked_by = %s, "
            "attempts = j.attempts + 1, updated_at = now() FROM claimed c "
            f"WHERE j.id = c.id {returning}"
        )
        params: tuple[Any, ...] = (list(job_types), limit, worker)
    else:
        query = (
            "WITH claimed AS (SELECT id FROM outbox_jobs WHERE status = 'pending' "
            "AND available_at <= now() ORDER BY available_at ASC, id ASC "
            "FOR UPDATE SKIP LOCKED LIMIT %s) "
            "UPDATE outbox_jobs j SET status = 'running', locked_at = now(), locked_by = %s, "
            "attempts = j.attempts + 1, updated_at = now() FROM claimed c "
            f"WHERE j.id = c.id {returning}"
        )
        params = (limit, worker)
    async with conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(query, params)
        return await cur.fetchall()


async def mark_done(conn: AsyncConnection, job_id: int, *, clear_payload: bool = False) -> bool:
    payload_sql = ", payload = '{}'::jsonb" if clear_payload else ""
    row = await fetch_dict_one(
        conn,
        "UPDATE outbox_jobs SET status = 'done', completed_at = now(), updated_at = now(), "
        "locked_at = NULL, locked_by = NULL, last_error = NULL" + payload_sql + " "
        "WHERE id = %s AND status = 'running' RETURNING id",
        (job_id,),
    )
    return row is not None


async def update_payload(conn: AsyncConnection, job_id: int, payload: dict[str, Any]) -> bool:
    row = await fetch_dict_one(
        conn,
        "UPDATE outbox_jobs SET payload = %s, updated_at = now() "
        "WHERE id = %s AND status = 'running' RETURNING id",
        (Jsonb(payload), job_id),
    )
    return row is not None


async def reschedule_job(
    conn: AsyncConnection, job_id: int, *, error: str, delay_s: float = 1.0
) -> bool:
    row = await fetch_dict_one(
        conn,
        "UPDATE outbox_jobs SET status = 'pending', available_at = now() + make_interval(secs => %s), "
        "last_error = %s, updated_at = now(), locked_at = NULL, locked_by = NULL "
        "WHERE id = %s AND status = 'running' RETURNING id",
        (delay_s, error[:1000], job_id),
    )
    return row is not None


async def mark_failed(conn: AsyncConnection, job_id: int, *, error: str) -> bool:
    row = await fetch_dict_one(
        conn,
        "UPDATE outbox_jobs SET status = 'failed', last_error = %s, completed_at = now(), "
        "updated_at = now(), locked_at = NULL, locked_by = NULL "
        "WHERE id = %s AND status = 'running' RETURNING id",
        (error[:1000], job_id),
    )
    return row is not None


async def release_stale(conn: AsyncConnection, *, older_than_s: float = 60.0) -> int:
    async with conn.cursor() as cur:
        await cur.execute(
            "UPDATE outbox_jobs SET status = 'pending', available_at = now(), updated_at = now(), "
            "locked_at = NULL, locked_by = NULL "
            "WHERE status = 'running' AND locked_at < now() - make_interval(secs => %s) RETURNING id",
            (older_than_s,),
        )
        return len(await cur.fetchall())


async def pending_count(conn: AsyncConnection, node: str | None = None) -> int:
    if node is None:
        row = await fetch_dict_one(
            conn, "SELECT count(*) AS total FROM outbox_jobs WHERE status IN ('pending', 'running')"
        )
    else:
        row = await fetch_dict_one(
            conn,
            "SELECT count(*) AS total FROM outbox_jobs "
            "WHERE status IN ('pending', 'running') AND node = %s",
            (node,),
        )
    return int(row["total"]) if row else 0


async def list_jobs(
    conn: AsyncConnection,
    *,
    status: str | None = None,
    node: str | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if status is not None:
        clauses.append("status = %s")
        params.append(status)
    if node is not None:
        clauses.append("node = %s")
        params.append(node)
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(limit)
    return await fetch_dict_all(
        conn,
        f"SELECT {_JOB_COLUMNS} FROM outbox_jobs {where} ORDER BY id ASC LIMIT %s",
        tuple(params),
    )
