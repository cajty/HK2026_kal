"""Chained audit log append, filter and paginate."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from datetime import datetime
from typing import Any

from psycopg import AsyncConnection

from app.core import timeutil
from app.core.auth import header_value
from app.core.constants import HEADER_ROLE, FORENSIC_PAGE_LIMIT, INVESTIGATOR_ROLE
from app.core.logging import get_logger, sanitize_for_log
from app.core.metrics import metrics
from app.services.hot_database import audit_repo

DEFAULT_LIMIT = 50
logger = get_logger("hk.audit")


async def refresh_audit_chain_valid(conn: AsyncConnection) -> bool:
    """Recompute the audit chain and publish hk_chain_valid{chain=\"audit\"}."""
    valid = await audit_repo.verify_audit_chain(conn)
    metrics.chain_valid.labels(chain="audit").set(1 if valid else 0)
    return valid


async def audit_chain_watch(app: Any, interval_s: float = 5.0) -> None:
    """Publish hk_chain_valid{chain=\"audit\"} at startup and periodically."""
    while True:
        try:
            async with app.state.db.connection(timeout=2) as conn:
                await refresh_audit_chain_valid(conn)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - watcher must keep running
            logger.error("audit chain watch error", error=type(exc).__name__)
        await asyncio.sleep(interval_s)


async def record_audit(
    conn: AsyncConnection,
    action: str,
    result: str,
    *,
    role: str | None = None,
    case_id: str | None = None,
    reason: str | None = None,
    details: Mapping[str, Any] | None = None,
    at: datetime | str | None = None,
) -> dict[str, Any]:
    """Append one chained audit line and update dashboard G metrics.

    Details are sanitized so personal identifiers/secrets are never stored.
    """
    safe_details = sanitize_for_log(dict(details or {}))
    if not isinstance(safe_details, dict):
        safe_details = {}
    row = await audit_repo.append_audit(
        conn,
        action=action,
        result=result,
        role=role,
        case_id=case_id,
        reason=reason,
        details=safe_details,
        at=at,
    )
    metrics.audit_entries.labels(action=action, result=result).inc()
    await refresh_audit_chain_valid(conn)
    return row


def _serialize_entry(row: Mapping[str, Any]) -> dict[str, Any]:
    at = row.get("at")
    return {
        "seq": row.get("seq"),
        "at": timeutil.isoformat_utc(at) if isinstance(at, datetime) else at,
        "action": row.get("action"),
        "role": row.get("role"),
        "case_id": row.get("case_id"),
        "reason": row.get("reason"),
        "result": row.get("result"),
        "details": row.get("details") or {},
        "previous_hash": row.get("previous_hash"),
        "current_hash": row.get("current_hash"),
    }


async def list_access(
    conn: AsyncConnection,
    *,
    headers: Mapping[str, str] | None,
    action: str | None = None,
    result: str | None = None,
    limit: int = DEFAULT_LIMIT,
    offset: int = 0,
) -> tuple[int, dict[str, Any]]:
    """GET /audit/access: investigator role required, filtered and paginated."""
    role = header_value(headers, HEADER_ROLE, strip=True).lower()
    if role != INVESTIGATOR_ROLE:
        metrics.forensic_access.labels(result="denied").inc()
        metrics.forensic_denials.labels(reason="role").inc()
        await record_audit(
            conn,
            "audit_access",
            "denied",
            details={"cause": "role"},
        )
        return 403, {"detail": "rôle investigator requis", "cause": "role"}

    bounded_limit = max(1, min(int(limit), FORENSIC_PAGE_LIMIT))
    bounded_offset = max(0, int(offset))
    rows = await audit_repo.list_audit(
        conn,
        action=action,
        result=result,
        limit=bounded_limit,
        offset=bounded_offset,
    )
    total = await audit_repo.count_audit(conn)
    entries = [_serialize_entry(row) for row in rows]
    metrics.forensic_access.labels(result="allowed").inc()
    await record_audit(
        conn,
        "audit_access",
        "allowed",
        role=INVESTIGATOR_ROLE,
        details={
            "filter_action": action,
            "filter_result": result,
            "limit": bounded_limit,
            "offset": bounded_offset,
            "returned": len(entries),
        },
    )
    chain_valid = await refresh_audit_chain_valid(conn)
    return 200, {
        "entries": entries,
        "pagination": {
            "limit": bounded_limit,
            "offset": bounded_offset,
            "total": total,
            "count": len(entries),
        },
        "chain_valid": chain_valid,
    }
