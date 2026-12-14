"""Custody chain links: one row per accepted batch, serialized by advisory lock."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from psycopg import AsyncConnection
from psycopg.types.json import Jsonb

from app import hklib
from app.core.db import fetch_dict_all, fetch_dict_one

CUSTODY_CHAIN_LOCK_ID = 20260001
INTEGRITY_STATUSES = ("pending", "valid", "corrupt", "restored", "failed")

_CUSTODY_COLUMNS = (
    "seq, batch_id::text AS batch_id, source_module, key_fingerprint, created_at, "
    "received_at, event_count, payload_hash, merkle_root, previous_hash, current_hash, "
    "signature_valid, pow_nonce, pow_difficulty, pow_validated_at, storage, "
    "integrity_status, last_verified_at"
)


async def lock_chain(conn: AsyncConnection) -> None:
    await conn.execute("SELECT pg_advisory_xact_lock(%s)", (CUSTODY_CHAIN_LOCK_ID,))


async def batch_exists(conn: AsyncConnection, batch_id: str) -> bool:
    row = await fetch_dict_one(conn, "SELECT 1 AS found FROM custody WHERE batch_id = %s LIMIT 1", (str(batch_id),))
    return row is not None


async def get_head_hash(conn: AsyncConnection) -> str:
    row = await fetch_dict_one(conn, "SELECT current_hash FROM custody ORDER BY seq DESC LIMIT 1")
    return row["current_hash"] if row else hklib.GENESIS_HASH


async def find_by_hash(conn: AsyncConnection, hash_hex: str) -> dict[str, Any] | None:
    return await fetch_dict_one(
        conn,
        f"SELECT {_CUSTODY_COLUMNS} FROM custody "
        "WHERE payload_hash = %s OR merkle_root = %s OR current_hash = %s LIMIT 1",
        (hash_hex, hash_hex, hash_hex),
    )


async def get_links_by_batch_ids(
    conn: AsyncConnection, batch_ids: Sequence[str]
) -> dict[str, dict[str, Any]]:
    if not batch_ids:
        return {}
    rows = await fetch_dict_all(
        conn,
        f"SELECT {_CUSTODY_COLUMNS} FROM custody WHERE batch_id = ANY(%s)",
        (list(batch_ids),),
    )
    return {str(row["batch_id"]): row for row in rows}


async def get_link(conn: AsyncConnection, batch_id: str) -> dict[str, Any] | None:
    return await fetch_dict_one(
        conn,
        f"SELECT {_CUSTODY_COLUMNS} FROM custody WHERE batch_id = %s",
        (str(batch_id),),
    )


async def insert_link(
    conn: AsyncConnection,
    *,
    batch_id: str,
    source_module: str,
    key_fingerprint: str,
    created_at: str,
    event_count: int,
    payload_hash: str,
    merkle_root: str,
    previous_hash: str,
    current_hash: str,
    signature_valid: bool,
    pow_nonce: int,
    pow_difficulty: int,
    storage: dict[str, Any] | None = None,
) -> int:
    cur = await conn.execute(
        "INSERT INTO custody (batch_id, source_module, key_fingerprint, created_at, event_count, "
        "payload_hash, merkle_root, previous_hash, current_hash, signature_valid, pow_nonce, "
        "pow_difficulty, storage) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING seq",
        (
            str(batch_id),
            source_module,
            key_fingerprint,
            created_at,
            event_count,
            payload_hash,
            merkle_root,
            previous_hash,
            current_hash,
            signature_valid,
            pow_nonce,
            pow_difficulty,
            Jsonb(storage or {}),
        ),
    )
    row = await cur.fetchone()
    return int(row[0])


async def merge_storage(conn: AsyncConnection, batch_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
    row = await fetch_dict_one(
        conn,
        "UPDATE custody SET storage = storage || %s::jsonb WHERE batch_id = %s RETURNING storage",
        (Jsonb(patch), str(batch_id)),
    )
    return row["storage"] if row else None


async def set_integrity_status(
    conn: AsyncConnection,
    batch_id: str,
    status: str,
    *,
    verified_at: Any = None,
) -> bool:
    if status not in INTEGRITY_STATUSES:
        raise ValueError(f"statut d'intégrité inconnu: {status}")
    row = await fetch_dict_one(
        conn,
        "UPDATE custody SET integrity_status = %s, "
        "last_verified_at = COALESCE(%s, last_verified_at) "
        "WHERE batch_id = %s RETURNING seq",
        (status, verified_at, str(batch_id)),
    )
    return row is not None


async def list_recent_links(conn: AsyncConnection, limit: int = 100) -> list[dict[str, Any]]:
    return await fetch_dict_all(
        conn,
        f"SELECT {_CUSTODY_COLUMNS} FROM custody ORDER BY seq DESC LIMIT %s",
        (limit,),
    )


async def list_for_verification(conn: AsyncConnection, limit: int = 500) -> list[dict[str, Any]]:
    """Recent links (tamper detection) plus oldest stale links (full rotation)."""
    recent_limit = max(1, (limit * 4) // 5)
    stale_limit = max(0, limit - recent_limit)
    recent = await fetch_dict_all(
        conn,
        f"SELECT {_CUSTODY_COLUMNS} FROM custody ORDER BY seq DESC LIMIT %s",
        (recent_limit,),
    )
    stale = await fetch_dict_all(
        conn,
        f"SELECT {_CUSTODY_COLUMNS} FROM custody "
        "ORDER BY last_verified_at ASC NULLS FIRST, seq DESC LIMIT %s",
        (stale_limit,),
    ) if stale_limit else []
    seen: set[int] = set()
    merged: list[dict[str, Any]] = []
    for row in [*recent, *stale]:
        seq = int(row["seq"])
        if seq not in seen:
            seen.add(seq)
            merged.append(row)
    return merged


async def list_links(conn: AsyncConnection, *, after_seq: int = 0, limit: int = 1000) -> list[dict[str, Any]]:
    return await fetch_dict_all(
        conn,
        f"SELECT {_CUSTODY_COLUMNS} FROM custody WHERE seq > %s ORDER BY seq ASC LIMIT %s",
        (after_seq, limit),
    )


async def count_links(conn: AsyncConnection) -> int:
    row = await fetch_dict_one(conn, "SELECT count(*) AS total FROM custody")
    return int(row["total"]) if row else 0
