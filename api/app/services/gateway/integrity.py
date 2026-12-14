"""Integrity verifier: re-read recent N1 objects and compare to trusted hash."""

from __future__ import annotations

import asyncio
import time
from typing import Any

from app.core import hashing, timeutil
from app.core.logging import get_logger
from app.core.metrics import metrics
from app import hklib
from app.core.db import fetch_dict_all, fetch_dict_one
from app.core.object_keys import batch_key
from app.services.gateway import audit as audit_service, proof
from app.services.hot_database import custody_repo, integrity_repo
from app.services.n1_storage import store as n1_store
from app.services.n2_storage import restore as n2_restore
from app.services.n2_storage import store as n2_store

VERIFY_BATCH_LIMIT = 500
VERIFY_CONCURRENCY = 8
logger = get_logger("hk.integrity")


def expected_sha256_for_link(clients: dict[str, Any], link: dict[str, Any]) -> str | None:
    """Expected hash from custody storage (N2/N3 entries) or N2 manifest — never N1."""
    storage = link.get("storage") or {}
    for node in ("n2", "n3"):
        entry = storage.get(node) or {}
        sha = entry.get("sha256")
        if isinstance(sha, str) and len(sha) == 64:
            return sha
    client_n2 = clients.get("n2")
    if client_n2 is not None:
        manifest = n2_store.read_manifest(client_n2, str(link["batch_id"]))
        sha = manifest.get("object_sha256")
        if isinstance(sha, str) and len(sha) == 64:
            return sha
    return None


def verify_link_sync(clients: dict[str, Any], link: dict[str, Any]) -> dict[str, Any]:
    """Read one N1 object and compare its SHA-256 to expected (never N1 hash)."""
    batch_id = str(link["batch_id"])
    expected = expected_sha256_for_link(clients, link)
    if expected is None:
        return {
            "batch_id": batch_id,
            "object_key": batch_key(batch_id),
            "expected_sha256": None,
            "found_sha256": None,
            "ok": False,
            "error": "expected_hash_missing",
        }
    data = n1_store.read_batch(clients["n1"], batch_id)
    actual = hashing.sha256_hex(data)
    return {
        "batch_id": batch_id,
        "object_key": batch_key(batch_id),
        "expected_sha256": expected,
        "found_sha256": actual,
        "ok": hashing.hash_equal(expected, actual),
        "error": None,
    }


async def verify_links(clients: dict[str, Any], links: list[dict[str, Any]]) -> list[dict[str, Any]]:
    semaphore = asyncio.Semaphore(VERIFY_CONCURRENCY)

    async def one(link: dict[str, Any]) -> dict[str, Any]:
        async with semaphore:
            try:
                return await asyncio.to_thread(verify_link_sync, clients, link)
            except Exception as exc:  # noqa: BLE001 - node errors reported per link
                batch_id = str(link.get("batch_id"))
                return {
                    "batch_id": batch_id,
                    "object_key": batch_key(batch_id),
                    "expected_sha256": None,
                    "found_sha256": None,
                    "ok": False,
                    "error": type(exc).__name__,
                }

    return await asyncio.gather(*(one(link) for link in links))


async def handle_mismatch(
    app: Any, result: dict[str, Any], *, emit_metrics: bool = True
) -> dict[str, Any]:
    """Incident + audit, restore byte-identical from N2 as new N1 version, close incident."""
    batch_id = str(result["batch_id"])
    object_key = result["object_key"]
    detected_at = timeutil.now_utc()
    async with app.state.db.connection(timeout=2) as conn:
        async with conn.transaction():
            incident_id = await integrity_repo.create_incident(
                conn,
                batch_id=batch_id,
                node="n1",
                object_key=object_key,
                expected_sha256=result["expected_sha256"],
                found_sha256=result["found_sha256"],
            )
            await custody_repo.set_integrity_status(conn, batch_id, "corrupt", verified_at=detected_at)
            await audit_service.record_audit(
                conn,
                "integrity_incident",
                "failed",
                details={
                    "incident_id": incident_id,
                    "batch_id": batch_id,
                    "node": "n1",
                    "expected_sha256": result["expected_sha256"],
                    "found_sha256": result["found_sha256"],
                },
            )
    if emit_metrics:
        metrics.integrity_incidents.inc()
    try:
        restored = await asyncio.to_thread(
            n2_restore.restore_to_n1,
            app.state.minio["n1"],
            app.state.minio["n2"],
            batch_id,
        )
    except Exception as exc:  # noqa: BLE001 - N2 may be unavailable; incident stays open
        logger.error("restore failed", batch_id=batch_id, error=type(exc).__name__)
        async with app.state.db.connection(timeout=2) as conn:
            async with conn.transaction():
                await audit_service.record_audit(
                    conn,
                    "restore",
                    "failed",
                    details={"incident_id": incident_id, "batch_id": batch_id, "node": "n1"},
                )
        return {"incident_id": incident_id, "restored": False, "error": type(exc).__name__}

    restored_at = timeutil.now_utc()
    async with app.state.db.connection(timeout=2) as conn:
        async with conn.transaction():
            await integrity_repo.close_incident(conn, incident_id, status="restored")
            await custody_repo.merge_storage(
                conn,
                batch_id,
                {
                    "n1": {
                        "key": restored.object_key,
                        "version_id": restored.version_id,
                        "sha256": restored.sha256,
                        "size": restored.size,
                    }
                },
            )
            await custody_repo.set_integrity_status(conn, batch_id, "restored", verified_at=restored_at)
            await audit_service.record_audit(
                conn,
                "restore",
                "success",
                details={
                    "incident_id": incident_id,
                    "batch_id": batch_id,
                    "source": "n2",
                    "target": "n1",
                },
            )
    if emit_metrics:
        metrics.restorations.labels(source="n2", target="n1").inc()
    return {
        "incident_id": incident_id,
        "restored": True,
        "batch_id": batch_id,
        "version_id": restored.version_id,
        "sha256": restored.sha256,
    }


async def refresh_custody_chain_metric(conn: Any) -> bool:
    valid = await verify_custody_chain(conn)
    metrics.chain_valid.labels(chain="custody").set(1 if valid else 0)
    return valid


def _is_ok_result(item: dict[str, Any]) -> bool:
    return bool(item.get("ok")) and item.get("error") is None


def _is_read_result(item: dict[str, Any]) -> bool:
    return item.get("found_sha256") is not None


def _is_mismatch(item: dict[str, Any]) -> bool:
    return (
        item.get("error") is None
        and item.get("found_sha256") is not None
        and not item.get("ok")
    )


def _ok_batches(results: list[dict[str, Any]]) -> list[str]:
    return [item["batch_id"] for item in results if _is_ok_result(item)]


def _count_reads(results: list[dict[str, Any]]) -> int:
    return sum(1 for item in results if _is_read_result(item))


def _mismatches(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [item for item in results if _is_mismatch(item)]


async def _mark_valid_links(app: Any, ok_batches: list[str], verified_at: datetime) -> None:
    if not ok_batches:
        return
    async with app.state.db.connection(timeout=2) as conn:
        async with conn.transaction():
            # Un seul UPDATE pour tout le lot : évite 300-500 allers-retours SQL par passage.
            await conn.execute(
                "UPDATE custody SET integrity_status = 'valid', "
                "last_verified_at = COALESCE(%s, last_verified_at) "
                "WHERE batch_id = ANY(%s::uuid[])",
                (verified_at, ok_batches),
            )


async def _handle_mismatches(
    app: Any, mismatches: list[dict[str, Any]], *, emit_metrics: bool
) -> None:
    for item in mismatches:
        outcome = await handle_mismatch(app, item, emit_metrics=emit_metrics)
        item["incident_id"] = outcome.get("incident_id")
        item["restored"] = bool(outcome.get("restored"))


async def _update_integrity_runtime(
    app: Any, read_count: int, duration_s: float, chain_valid: bool
) -> None:
    async with app.state.db.connection(timeout=2) as conn:
        async with conn.transaction():
            await conn.execute(
                "UPDATE integrity_runtime SET last_verification = now(), "
                "objects_verified_total = objects_verified_total + %s, "
                "last_duration_seconds = %s, chain_valid = %s WHERE id = 1",
                (read_count, duration_s, bool(chain_valid)),
            )


def _emit_integrity_metrics(read_count: int, duration_s: float) -> None:
    if read_count:
        metrics.integrity_objects_verified.inc(read_count)
    metrics.integrity_verification_seconds.observe(duration_s)
    metrics.integrity_last_verification.set(time.time())


async def verify_objects_once(
    app: Any, *, limit: int = VERIFY_BATCH_LIMIT, emit_metrics: bool = True
) -> list[dict[str, Any]]:
    """One verifier pass; marks OK links valid, repairs mismatches from N2."""
    started = time.perf_counter()
    async with app.state.db.connection(timeout=2) as conn:
        links = await custody_repo.list_for_verification(conn, limit=limit)
        chain_valid = await refresh_custody_chain_metric(conn)
    results = await verify_links(app.state.minio, links)
    verified_at = timeutil.now_utc()
    await _mark_valid_links(app, _ok_batches(results), verified_at)
    read_count = _count_reads(results)
    mismatches = _mismatches(results)
    await _handle_mismatches(app, mismatches, emit_metrics=emit_metrics)
    duration_s = time.perf_counter() - started
    await _update_integrity_runtime(app, read_count, duration_s, chain_valid)
    if emit_metrics:
        _emit_integrity_metrics(read_count, duration_s)
    if mismatches:
        logger.warning("integrity mismatches detected", count=len(mismatches))
    return results

_LAST_INTEGRITY_METRICS: dict[str, Any] = {}


def _int_or_zero(value: Any) -> int:
    if value is None:
        return 0
    return int(value)


def _float_or_zero(value: Any) -> float:
    if value is None:
        return 0.0
    return float(value)


def _dict_or_empty(value: dict[str, Any] | None) -> dict[str, Any]:
    if value is None:
        return {}
    return value


def _publish_runtime_timestamp(row: dict[str, Any]) -> None:
    ts = float(row["last_verification"].timestamp())
    prev_ts = _LAST_INTEGRITY_METRICS.get("ts")
    if prev_ts != ts:
        metrics.integrity_verification_seconds.observe(_float_or_zero(row.get("last_duration_seconds")))
        metrics.integrity_last_verification.set(ts)
        _LAST_INTEGRITY_METRICS["ts"] = ts


def _publish_runtime_objects(row: dict[str, Any]) -> None:
    total_obj = _int_or_zero(row.get("objects_verified_total"))
    prev_obj = int(_LAST_INTEGRITY_METRICS.get("objects", 0))
    if total_obj > prev_obj:
        metrics.integrity_objects_verified.inc(total_obj - prev_obj)
    _LAST_INTEGRITY_METRICS["objects"] = max(prev_obj, total_obj)


def _publish_runtime_row(row: dict[str, Any] | None) -> None:
    if row is None:
        return
    if row.get("last_verification") is None:
        return
    _publish_runtime_timestamp(row)
    _publish_runtime_objects(row)
    metrics.chain_valid.labels(chain="custody").set(1 if row["chain_valid"] else 0)


def _publish_count_entry(key: str, total: int, prev: int, metric: Any) -> None:
    if total <= prev:
        return
    if key == "incidents":
        metric.inc(total - prev)
    else:
        metric.labels(source="n2", target="n1").inc(total - prev)


def _publish_db_counts(counts: dict[str, Any]) -> None:
    entries = (("incidents", metrics.integrity_incidents), ("restored", metrics.restorations))
    for key, metric in entries:
        total = _int_or_zero(counts.get(key))
        prev = int(_LAST_INTEGRITY_METRICS.get(key, 0))
        _publish_count_entry(key, total, prev, metric)
        _LAST_INTEGRITY_METRICS[key] = max(prev, total)


async def refresh_integrity_metrics_from_db(conn: Any) -> None:
    row = await fetch_dict_one(
        conn,
        "SELECT last_verification, objects_verified_total, last_duration_seconds, chain_valid "
        "FROM integrity_runtime WHERE id = 1",
    )
    _publish_runtime_row(row)
    counts = await fetch_dict_one(
        conn,
        "SELECT (SELECT count(*) FROM integrity_incidents) AS incidents, "
        "(SELECT count(*) FROM integrity_incidents WHERE status = 'restored') AS restored",
    )
    _publish_db_counts(_dict_or_empty(counts))

async def integrity_metrics_loop(app: Any, *, interval_s: float = 0.5) -> None:
    while True:
        try:
            async with app.state.db.connection(timeout=2) as conn:
                await refresh_integrity_metrics_from_db(conn)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            logger.error("integrity metrics error", error=type(exc).__name__)
        await asyncio.sleep(interval_s)


async def integrity_verifier_loop(app: Any) -> None:
    interval_s = max(0.1, float(getattr(app.state.settings, "integrity_interval_s", 10)))
    worker_metrics = getattr(app.state, "emit_metrics", False)
    while True:
        try:
            await verify_objects_once(app, emit_metrics=worker_metrics)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - verifier must keep running
            logger.error("integrity verifier error", error=type(exc).__name__)
        await asyncio.sleep(interval_s)


async def verify_custody_chain(conn: Any) -> bool:
    """Recompute the full custody hash chain from DB rows."""
    previous = hklib.GENESIS_HASH
    after_seq = 0
    while True:
        links = await custody_repo.list_links(conn, after_seq=after_seq, limit=1000)
        if not links:
            return True
        for link in links:
            if not hashing.hash_equal(link["previous_hash"], previous):
                return False
            expected = proof.custody_hash_for_link(link)
            if not hashing.hash_equal(expected, link["current_hash"]):
                return False
            previous = link["current_hash"]
            after_seq = int(link["seq"])
        if len(links) < 1000:
            return True


def _age_seconds(value: datetime | None, now: datetime) -> float | None:
    if value is None:
        return None
    return round((now - value).total_seconds(), 3)


def _iso_or_none(value: datetime | None) -> str | None:
    if value is None:
        return None
    return timeutil.isoformat_utc(value)


def _custody_block(row: dict[str, Any], oldest_age_s: float | None) -> dict[str, Any]:
    return {
        "total": _int_or_zero(row.get("total")),
        "valid": _int_or_zero(row.get("valid")),
        "pending": _int_or_zero(row.get("pending")),
        "corrupt": _int_or_zero(row.get("corrupt")),
        "restored": _int_or_zero(row.get("restored")),
        "failed": _int_or_zero(row.get("failed")),
        "never_verified": _int_or_zero(row.get("never_verified")),
        "oldest_verification_age_seconds": oldest_age_s,
    }


def _incident_block(counts: dict[str, Any]) -> dict[str, Any]:
    return {
        "open": _int_or_zero(counts.get("open")),
        "restored": _int_or_zero(counts.get("restored")),
        "failed": _int_or_zero(counts.get("failed")),
        "total": sum(counts.values()),
    }


async def integrity_status(app: Any) -> dict[str, Any]:
    """GET /integrity/status: last verification, incidents, restorations, chain validity."""
    async with app.state.db.connection(timeout=2) as conn:
        custody_row = _dict_or_empty(await fetch_dict_one(
            conn,
            "SELECT count(*) AS total, "
            "count(*) FILTER (WHERE integrity_status = 'valid') AS valid, "
            "count(*) FILTER (WHERE integrity_status = 'pending') AS pending, "
            "count(*) FILTER (WHERE integrity_status = 'corrupt') AS corrupt, "
            "count(*) FILTER (WHERE integrity_status = 'restored') AS restored, "
            "count(*) FILTER (WHERE integrity_status = 'failed') AS failed, "
            "count(*) FILTER (WHERE last_verified_at IS NULL) AS never_verified, "
            "max(last_verified_at) AS last_verified_at, "
            "min(last_verified_at) AS oldest_verified_at "
            "FROM custody",
        ))
        incident_counts = await integrity_repo.count_by_status(conn)
        chain_valid = await refresh_custody_chain_metric(conn)
    last_verified_at = custody_row.get("last_verified_at")
    oldest_verified_at = custody_row.get("oldest_verified_at")
    now = timeutil.now_utc()
    return {
        "timestamp": timeutil.isoformat_utc(now),
        "last_verification_timestamp": _iso_or_none(last_verified_at),
        "verification_age_seconds": _age_seconds(last_verified_at, now),
        "interval_seconds": int(getattr(app.state.settings, "integrity_interval_s", 10)),
        "chain_valid": chain_valid,
        "custody": _custody_block(custody_row, _age_seconds(oldest_verified_at, now)),
        "incidents": _incident_block(incident_counts),
        "restorations": _int_or_zero(incident_counts.get("restored")),
    }

def _count_where(items: list[dict[str, Any]], predicate: Any) -> int:
    count = 0
    for item in items:
        if predicate(item):
            count += 1
    return count


def _is_result_ok(item: dict[str, Any]) -> bool:
    return bool(item.get("ok"))


def _is_result_restored(item: dict[str, Any]) -> bool:
    return bool(item.get("restored"))


def _is_result_error(item: dict[str, Any]) -> bool:
    return item.get("error") is not None


async def verify_now(app: Any) -> dict[str, Any]:
    """POST /integrity/verify: run an immediate verifier pass and summarize."""
    results = await verify_objects_once(app, emit_metrics=False)
    async with app.state.db.connection(timeout=2) as conn:
        await refresh_integrity_metrics_from_db(conn)
    status = await integrity_status(app)
    return {
        "timestamp": status["timestamp"],
        "checked": len(results),
        "verified": _count_where(results, _is_result_ok),
        "mismatches": _count_where(results, _is_mismatch),
        "restored": _count_where(results, _is_result_restored),
        "errors": _count_where(results, _is_result_error),
        "chain_valid": status["chain_valid"],
        "last_verification_timestamp": status["last_verification_timestamp"],
    }