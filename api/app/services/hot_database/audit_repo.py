"""Chained audit log: SHA256(previous_hash + canonical line), append/list/verify."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

from psycopg import AsyncConnection
from psycopg.types.json import Jsonb

from app import hklib
from app.core import timeutil
from app.core.db import fetch_dict_all, fetch_dict_one
from app.core.hashing import hash_equal

AUDIT_CHAIN_LOCK_ID = 20260002

_AUDIT_COLUMNS = (
    "seq, at, action, role, case_id, reason, result, details, previous_hash, current_hash"
)


def _at_iso(value: datetime | str) -> str:
    dt = timeutil.parse_iso8601(value) if isinstance(value, str) else value
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def audit_content(
    *,
    at: datetime | str,
    action: str,
    role: str | None,
    case_id: str | None,
    reason: str | None,
    result: str,
    details: Mapping[str, Any] | None,
) -> dict[str, Any]:
    return {
        "at": _at_iso(at),
        "action": action,
        "role": role,
        "case_id": case_id,
        "reason": reason,
        "result": result,
        "details": dict(details or {}),
    }


def audit_line_hash(previous_hash: str, content: Mapping[str, Any]) -> str:
    return hklib.sha256_hex(previous_hash.encode("utf-8") + hklib.canonical_json(dict(content)))


async def append_audit(
    conn: AsyncConnection,
    *,
    action: str,
    result: str,
    role: str | None = None,
    case_id: str | None = None,
    reason: str | None = None,
    details: Mapping[str, Any] | None = None,
    at: datetime | str | None = None,
) -> dict[str, Any]:
    await conn.execute("SELECT pg_advisory_xact_lock(%s)", (AUDIT_CHAIN_LOCK_ID,))
    head = await fetch_dict_one(conn, "SELECT current_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
    previous_hash = head["current_hash"] if head else hklib.GENESIS_HASH
    at_dt = timeutil.now_utc() if at is None else (
        timeutil.parse_iso8601(at) if isinstance(at, str) else at
    )
    if at_dt.tzinfo is None:
        at_dt = at_dt.replace(tzinfo=timezone.utc)
    at_dt = at_dt.astimezone(timezone.utc)
    safe_details = dict(details or {})
    content = audit_content(
        at=at_dt,
        action=action,
        role=role,
        case_id=case_id,
        reason=reason,
        result=result,
        details=safe_details,
    )
    current_hash = audit_line_hash(previous_hash, content)
    row = await fetch_dict_one(
        conn,
        "INSERT INTO audit_log (at, action, role, case_id, reason, result, details, "
        "previous_hash, current_hash) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) "
        "RETURNING seq, at",
        (
            at_dt,
            action,
            role,
            case_id,
            reason,
            result,
            Jsonb(safe_details),
            previous_hash,
            current_hash,
        ),
    )
    return {
        "seq": row["seq"],
        "at": row["at"],
        "action": action,
        "role": role,
        "case_id": case_id,
        "reason": reason,
        "result": result,
        "details": safe_details,
        "previous_hash": previous_hash,
        "current_hash": current_hash,
    }


async def verify_audit_chain(conn: AsyncConnection) -> bool:
    rows = await fetch_dict_all(
        conn, f"SELECT {_AUDIT_COLUMNS} FROM audit_log ORDER BY seq ASC"
    )
    previous = hklib.GENESIS_HASH
    for row in rows:
        if not hash_equal(previous, row["previous_hash"]):
            return False
        content = audit_content(
            at=row["at"],
            action=row["action"],
            role=row["role"],
            case_id=row["case_id"],
            reason=row["reason"],
            result=row["result"],
            details=row["details"],
        )
        if not hash_equal(audit_line_hash(previous, content), row["current_hash"]):
            return False
        previous = row["current_hash"]
    return True


async def list_audit(
    conn: AsyncConnection,
    *,
    action: str | None = None,
    result: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if action is not None:
        clauses.append("action = %s")
        params.append(action)
    if result is not None:
        clauses.append("result = %s")
        params.append(result)
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    params.extend([limit, offset])
    return await fetch_dict_all(
        conn,
        f"SELECT {_AUDIT_COLUMNS} FROM audit_log {where} ORDER BY seq DESC LIMIT %s OFFSET %s",
        tuple(params),
    )


async def count_audit(conn: AsyncConnection) -> int:
    row = await fetch_dict_one(conn, "SELECT count(*) AS total FROM audit_log")
    return int(row["total"]) if row else 0
