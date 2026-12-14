"""Cleaned, pseudonymized event rows in the Hot hypertable."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from psycopg import AsyncConnection

from app.core import timeutil
from app.core.db import fetch_dict_all, fetch_dict_one

_EVENT_COLUMNS = (
    "received_at, log_id, batch_id, event_ts, source_type, source_node, src_ip_pseudo, "
    "dst_ip_pseudo, subject_pseudo, actor_pseudo, action, status, event_type, "
    "content_masked, leaf_index, leaf_hash"
)

_ARCHIVE_COLUMNS = (
    "log_id, event_ts, source_type, source_node, src_ip_pseudo, dst_ip_pseudo, "
    "subject_pseudo, actor_pseudo, action, status, event_type, content_masked, "
    "leaf_index, leaf_hash, encrypted_personal"
)


def _event_row(batch_id: str, event: Mapping[str, Any]) -> tuple[Any, ...]:
    event_ts = event["event_ts"]
    if isinstance(event_ts, str):
        event_ts = timeutil.parse_iso8601(event_ts)
    return (
        str(event["log_id"]),
        str(batch_id),
        event_ts,
        event["source_type"],
        event.get("source_node"),
        event.get("src_ip_pseudo"),
        event.get("dst_ip_pseudo"),
        event.get("subject_pseudo"),
        event.get("actor_pseudo"),
        event.get("action"),
        event.get("status"),
        event.get("event_type"),
        event.get("content_masked"),
        int(event["leaf_index"]),
        event["leaf_hash"],
        event.get("encrypted_personal"),
    )


async def insert_events_many(
    conn: AsyncConnection,
    batches: Sequence[tuple[str, Sequence[Mapping[str, Any]]]],
) -> int:
    """Insert cleaned events for several batches in one COPY (group commit path)."""
    rows: list[tuple[Any, ...]] = []
    for batch_id, events in batches:
        for event in events:
            rows.append(_event_row(batch_id, event))
    if not rows:
        return 0
    async with conn.cursor() as cur:
        async with cur.copy(
            "COPY events (log_id, batch_id, event_ts, source_type, source_node, "
            "src_ip_pseudo, dst_ip_pseudo, subject_pseudo, actor_pseudo, action, status, "
            "event_type, content_masked, leaf_index, leaf_hash, encrypted_personal) FROM STDIN"
        ) as copy:
            formatter = copy.formatter
            chunks = []
            append = chunks.append
            for row in rows:
                data = formatter.write_row(row)
                if data:
                    append(data)
            if chunks:
                joined = b"".join(chunks) if isinstance(chunks[0], (bytes, bytearray)) else "".join(chunks)
                await copy.write(joined)
    return len(rows)


async def insert_events(
    conn: AsyncConnection,
    batch_id: str,
    events: Sequence[Mapping[str, Any]],
) -> int:
    """Insert cleaned/pseudonymized events for one batch."""
    return await insert_events_many(conn, [(batch_id, events)])


async def fetch_batch(conn: AsyncConnection, batch_id: str) -> list[dict[str, Any]]:
    return await fetch_dict_all(
        conn,
        f"SELECT {_EVENT_COLUMNS} FROM events WHERE batch_id = %s ORDER BY leaf_index ASC",
        (str(batch_id),),
    )


async def fetch_by_log_id(conn: AsyncConnection, log_id: str) -> dict[str, Any] | None:
    return await fetch_dict_one(
        conn,
        f"SELECT {_EVENT_COLUMNS} FROM events WHERE log_id = %s ORDER BY received_at DESC LIMIT 1",
        (str(log_id),),
    )


async def fetch_archive_rows(conn: AsyncConnection, batch_id: str) -> list[dict[str, Any]]:
    return await fetch_dict_all(
        conn,
        f"SELECT {_ARCHIVE_COLUMNS} FROM events WHERE batch_id = %s ORDER BY leaf_index ASC",
        (str(batch_id),),
    )


async def fetch_archive_rows_for_batches(
    conn: AsyncConnection, batch_ids: Sequence[str]
) -> dict[str, list[dict[str, Any]]]:
    if not batch_ids:
        return {}
    rows = await fetch_dict_all(
        conn,
        f"SELECT batch_id::text AS batch_id, {_ARCHIVE_COLUMNS} FROM events "
        "WHERE batch_id = ANY(%s) ORDER BY batch_id, leaf_index ASC",
        (list(batch_ids),),
    )
    grouped: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        grouped.setdefault(str(row["batch_id"]), []).append(row)
    return grouped


async def count_events(conn: AsyncConnection) -> int:
    row = await fetch_dict_one(conn, "SELECT count(*) AS total FROM events")
    return int(row["total"]) if row else 0


async def search_by_pseudos(
    conn: AsyncConnection, pseudos: Sequence[str], *, limit: int, offset: int
) -> list[dict[str, Any]]:
    return await fetch_dict_all(
        conn,
        f"SELECT {_EVENT_COLUMNS} FROM events "
        "WHERE src_ip_pseudo = ANY(%s) OR dst_ip_pseudo = ANY(%s) "
        "OR subject_pseudo = ANY(%s) OR actor_pseudo = ANY(%s) "
        "ORDER BY received_at DESC, leaf_index ASC LIMIT %s OFFSET %s",
        (list(pseudos), list(pseudos), list(pseudos), list(pseudos), limit, offset),
    )


async def search_by_leaf_hash(
    conn: AsyncConnection, leaf_hash: str, *, limit: int, offset: int
) -> list[dict[str, Any]]:
    return await fetch_dict_all(
        conn,
        f"SELECT {_EVENT_COLUMNS} FROM events WHERE leaf_hash = %s "
        "ORDER BY received_at DESC LIMIT %s OFFSET %s",
        (leaf_hash, limit, offset),
    )


async def leaf_hashes_for_batch(conn: AsyncConnection, batch_id: str) -> list[str]:
    rows = await fetch_dict_all(
        conn,
        "SELECT leaf_hash FROM events WHERE batch_id = %s ORDER BY leaf_index ASC",
        (str(batch_id),),
    )
    return [str(row["leaf_hash"]) for row in rows]
