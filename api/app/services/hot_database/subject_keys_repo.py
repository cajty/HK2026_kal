"""Per-subject wrapped data keys for crypto-erasure."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from psycopg import AsyncConnection

from app.core.db import fetch_dict_all, fetch_dict_one


async def get_key(conn: AsyncConnection, subject_pseudo: str) -> dict[str, Any] | None:
    return await fetch_dict_one(
        conn,
        "SELECT subject_pseudo, wrapped_key, created_at, destroyed_at "
        "FROM subject_keys WHERE subject_pseudo = %s",
        (subject_pseudo,),
    )


async def get_keys(conn: AsyncConnection, pseudos: list[str]) -> dict[str, dict[str, Any]]:
    if not pseudos:
        return {}
    rows = await fetch_dict_all(
        conn,
        "SELECT subject_pseudo, wrapped_key, created_at, destroyed_at "
        "FROM subject_keys WHERE subject_pseudo = ANY(%s)",
        (list(pseudos),),
    )
    return {str(row["subject_pseudo"]): row for row in rows}


async def create_if_absent(conn: AsyncConnection, subject_pseudo: str, wrapped_key: bytes) -> bool:
    row = await fetch_dict_one(
        conn,
        "INSERT INTO subject_keys (subject_pseudo, wrapped_key) VALUES (%s, %s) "
        "ON CONFLICT (subject_pseudo) DO NOTHING RETURNING subject_pseudo",
        (subject_pseudo, wrapped_key),
    )
    return row is not None


async def create_many_if_absent(
    conn: AsyncConnection, entries: Sequence[tuple[str, bytes]]
) -> set[str]:
    """Bulk create wrapped keys; return pseudonyms actually inserted (conflicts omitted)."""
    if not entries:
        return set()
    pseudos = [pseudo for pseudo, _ in entries]
    wrapped = [wrapped_key for _, wrapped_key in entries]
    rows = await fetch_dict_all(
        conn,
        "INSERT INTO subject_keys (subject_pseudo, wrapped_key) "
        "SELECT pseudo, key FROM unnest(%s::text[], %s::bytea[]) AS t(pseudo, key) "
        "ON CONFLICT (subject_pseudo) DO NOTHING RETURNING subject_pseudo",
        (pseudos, wrapped),
    )
    return {str(row["subject_pseudo"]) for row in rows}


async def destroy_key(conn: AsyncConnection, subject_pseudo: str) -> bool:
    """Crypto-erase: NULL wrapped_key and set destroyed_at once; never touches archives."""
    row = await fetch_dict_one(
        conn,
        "UPDATE subject_keys SET wrapped_key = NULL, destroyed_at = now() "
        "WHERE subject_pseudo = %s AND destroyed_at IS NULL RETURNING subject_pseudo",
        (subject_pseudo,),
    )
    return row is not None


async def get_status(conn: AsyncConnection, subject_pseudo: str) -> dict[str, Any] | None:
    row = await fetch_dict_one(
        conn,
        "SELECT (wrapped_key IS NOT NULL) AS has_wrapped_key, destroyed_at "
        "FROM subject_keys WHERE subject_pseudo = %s",
        (subject_pseudo,),
    )
    if row is None:
        return None
    return {
        "subject_pseudo": subject_pseudo,
        "erased": row["destroyed_at"] is not None,
        "has_wrapped_key": row["has_wrapped_key"],
        "destroyed_at": row["destroyed_at"],
    }
