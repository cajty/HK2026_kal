"""Crypto-erasure: destroy subject key, keep WORM/hash/custody untouched, status only."""

from __future__ import annotations

from typing import Any

from psycopg import AsyncConnection

from app.core import auth, hashing, pseudonym, timeutil
from app.core.db import fetch_dict_one
from app.core.metrics import metrics
from app.services.gateway import audit as audit_service
from app.services.gateway import cleaning
from app.services.hot_database import subject_keys_repo


async def _refresh_privacy_metrics(conn: AsyncConnection) -> None:
    row = await fetch_dict_one(
        conn,
        "SELECT count(*) FILTER (WHERE destroyed_at IS NULL) AS active, "
        "count(*) FILTER (WHERE destroyed_at IS NOT NULL) AS erased FROM subject_keys",
    ) or {}
    metrics.privacy_subjects.labels(state="active").set(int(row.get("active") or 0))
    metrics.privacy_subjects.labels(state="erased").set(int(row.get("erased") or 0))


async def erase(
    conn: AsyncConnection,
    app: Any,
    *,
    subject_id: str,
    headers: Any,
) -> tuple[int, dict[str, Any]]:
    """POST /privacy/erase/{subject_id}: Bearer jury + both approvals; destroys wrapped key."""
    settings = app.state.settings
    if not auth.is_jury_token(headers, settings.jury_token):
        metrics.privacy_erasure.labels(result="failed").inc()
        await audit_service.record_audit(
            conn, "erase", "failed", details={"cause": "auth"}
        )
        return 403, {"detail": "jeton jury requis", "cause": "auth"}
    if not auth.has_both_approvals(headers, settings.approval_a, settings.approval_b):
        metrics.privacy_erasure.labels(result="failed").inc()
        await audit_service.record_audit(
            conn, "erase", "failed", details={"cause": "approval"}
        )
        return 403, {"detail": "deux approbations requises", "cause": "approval"}

    subject_pseudo = pseudonym.pseudonymize(settings.hmac_key, subject_id)
    row = await subject_keys_repo.get_key(conn, subject_pseudo)
    if row is None:
        metrics.privacy_erasure.labels(result="failed").inc()
        await audit_service.record_audit(
            conn,
            "erase",
            "failed",
            details={"cause": "unknown_subject", "subject_pseudo": subject_pseudo},
        )
        return 404, {"detail": "sujet inconnu", "cause": "unknown_subject"}

    if row.get("destroyed_at") is not None or row.get("wrapped_key") is None:
        await _refresh_privacy_metrics(conn)
        return 200, {"status": "erased", "erased": True, "already_erased": True}

    key_ref = hashing.sha256_hex(bytes(row["wrapped_key"]))[:16]
    destroyed = await subject_keys_repo.destroy_key(conn, subject_pseudo)
    cleaning.invalidate_subject_key(subject_pseudo)
    if not destroyed:
        metrics.privacy_erasure.labels(result="failed").inc()
        await audit_service.record_audit(
            conn,
            "erase",
            "failed",
            details={"cause": "destroy_failed", "subject_pseudo": subject_pseudo},
        )
        return 500, {"detail": "échec de l'effacement", "cause": "destroy_failed"}
    after = await subject_keys_repo.get_key(conn, subject_pseudo)
    destroyed_at = after.get("destroyed_at") if after else None
    destroyed_iso = timeutil.isoformat_utc(destroyed_at) if destroyed_at is not None else None
    await _refresh_privacy_metrics(conn)
    await audit_service.record_audit(
        conn,
        "erase",
        "success",
        details={
            "subject_pseudo": subject_pseudo,
            "reference": key_ref,
            "destroyed_at": destroyed_iso,
        },
    )
    metrics.privacy_erasure.labels(result="success").inc()
    return 200, {
        "status": "erased",
        "erased": True,
        "subject_pseudo": subject_pseudo,
        "destroyed_at": destroyed_iso,
        "reference": key_ref,
    }


async def status(conn: AsyncConnection, app: Any, *, subject_id: str) -> tuple[int, dict[str, Any]]:
    """GET /privacy/status/{subject_id}: says whether erasure happened, nothing else."""
    settings = app.state.settings
    subject_pseudo = pseudonym.pseudonymize(settings.hmac_key, subject_id)
    row = await subject_keys_repo.get_status(conn, subject_pseudo)
    if row is None:
        return 200, {"status": "unknown", "erased": False}
    if row["erased"]:
        return 200, {"status": "erased", "erased": True}
    return 200, {"status": "active", "erased": False}
