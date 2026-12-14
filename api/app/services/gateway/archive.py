"""Durable archive pipeline: outbox enqueue + background N1/N2/N3 workers."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import zlib
from collections.abc import Callable, Sequence
from typing import Any

import msgspec
from psycopg import AsyncConnection
from psycopg.types.json import Jsonb

from app import hklib
from app.core import hashing, manifest as manifest_mod, timeutil
from app.core.constants import NODES
from app.core.db import fetch_dict_all
from app.core.logging import get_logger
from app.core.metrics import metrics
from app.core.object_keys import batch_key
from app.services.hot_database import custody_repo, events_repo, outbox_repo
from app.services.n1_storage import store as n1_store
from app.services.n2_storage import store as n2_store
from app.services.n3_storage import store as n3_store

ARCHIVE_JOB_TYPE = "archive"
logger = get_logger("hk.archive")


def encode_archive_payload(archived_bytes: bytes) -> str:
    return base64.b64encode(zlib.compress(archived_bytes, level=1)).decode("ascii")


def decode_archive_payload(encoded: str) -> bytes:
    return zlib.decompress(base64.b64decode(encoded.encode("ascii")))


def manifest_from_archive(archived_bytes: bytes) -> dict[str, Any]:
    """Rebuild the N2/N3 manifest from an exact archived object plus its leaf hashes."""
    archive = json.loads(archived_bytes.decode("utf-8"))
    logs = archive.get("logs")
    if not isinstance(logs, list) or not logs:
        raise ValueError("archive sans logs")
    leaves = [event.get("leaf_hash") for event in logs]
    if any(not isinstance(leaf, str) or len(leaf) != 64 for leaf in leaves):
        raise ValueError("feuille Merkle invalide dans l'archive")
    leaf_bytes = [bytes.fromhex(leaf) for leaf in leaves]
    root = hklib.merkle_root(leaf_bytes)
    if not hashing.hash_equal(root, archive.get("merkle_root")):
        raise ValueError("racine Merkle de l'archive incohérente")
    batch_id = str(archive["batch_id"])
    manifest = {
        "batch_id": batch_id,
        "object_key": batch_key(batch_id),
        "object_sha256": hashing.sha256_hex(archived_bytes),
        "payload_hash": archive["payload_hash"],
        "merkle_root": archive["merkle_root"],
        "leaves": leaves,
        "leaf_count": len(leaves),
    }
    if not hashing.hash_equal(manifest["payload_hash"], archive["payload_hash"]):
        raise ValueError("payload_hash invalide")
    return manifest


def build_archive_from_db(
    custody: dict[str, Any], rows: list[dict[str, Any]]
) -> tuple[bytes, dict[str, Any], bytes]:
    """Rebuild archived cleaned object + manifest from durable Hot rows."""
    logs: list[dict[str, Any]] = []
    for row in rows:
        event_ts = row["event_ts"]
        logs.append({
            "log_id": str(row["log_id"]),
            "timestamp": timeutil.isoformat_utc(event_ts) if hasattr(event_ts, "isoformat") else str(event_ts),
            "source_type": row["source_type"],
            "source_node": row["source_node"],
            "src_ip_pseudo": row["src_ip_pseudo"],
            "dst_ip_pseudo": row["dst_ip_pseudo"],
            "subject_pseudo": row["subject_pseudo"],
            "actor_pseudo": row["actor_pseudo"],
            "action": row["action"],
            "status": row["status"],
            "event_type": row["event_type"],
            "content_masked": row["content_masked"],
            "leaf_index": int(row["leaf_index"]),
            "leaf_hash": row["leaf_hash"],
            "encrypted_personal": row["encrypted_personal"],
        })
    batch_id = str(custody["batch_id"])
    archive = {
        "batch_id": batch_id,
        "created_at": custody["created_at"],
        "source_module": custody["source_module"],
        "payload_hash": custody["payload_hash"],
        "merkle_root": custody["merkle_root"],
        "logs": logs,
    }
    archived_bytes = msgspec.json.encode(archive)
    leaves = [str(row["leaf_hash"]) for row in rows]
    manifest = {
        "batch_id": batch_id,
        "object_key": batch_key(batch_id),
        "object_sha256": hashing.sha256_hex(archived_bytes),
        "payload_hash": custody["payload_hash"],
        "merkle_root": custody["merkle_root"],
        "leaves": leaves,
        "leaf_count": len(leaves),
    }
    manifest_bytes = msgspec.json.encode(manifest)
    return archived_bytes, manifest, manifest_bytes


def write_archive_node(
    client: Any,
    node: str,
    batch_id: str,
    archived_bytes: bytes,
    manifest: dict[str, Any] | None = None,
    manifest_bytes: bytes | None = None,
    *,
    assume_new: bool = False,
) -> dict[str, Any]:
    """Write exact archived bytes (and manifest) to one node; return custody storage metadata."""
    if node == "n1":
        stored = n1_store.store_batch(client, batch_id, archived_bytes)
        return {
            "key": stored.key,
            "version_id": stored.version_id,
            "sha256": stored.sha256,
            "size": stored.size,
        }
    if node in ("n2", "n3"):
        manifest_doc = manifest or manifest_from_archive(archived_bytes)
        module = n2_store if node == "n2" else n3_store
        stored = module.store_batch_with_manifest(
            client,
            batch_id,
            archived_bytes,
            manifest_doc,
            manifest_bytes=manifest_bytes,
            verify=False,
            assume_new=assume_new,
        )
        return {
            "key": stored.object_key,
            "manifest_key": stored.manifest_key,
            "sha256": stored.object_sha256,
            "manifest_sha256": stored.manifest_sha256,
            "size": stored.object_size,
        }
    raise ValueError(f"nœud inconnu: {node}")


def prepare_archive_payload(
    batch_id: str,
    archived_bytes: bytes,
    *,
    payload_hash: str,
    merkle_root: str,
    leaves: list[str],
) -> dict[str, Any]:
    """Compress archive + prebuilt manifest in one worker thread (off request event loop)."""
    manifest = {
        "batch_id": str(batch_id),
        "object_key": batch_key(str(batch_id)),
        "object_sha256": hashing.sha256_hex(archived_bytes),
        "payload_hash": payload_hash,
        "merkle_root": merkle_root,
        "leaves": leaves,
        "leaf_count": len(leaves),
    }
    manifest_bytes = manifest_mod.manifest_bytes(manifest)
    return {
        "archive_z": encode_archive_payload(archived_bytes),
        "manifest_z": encode_archive_payload(manifest_bytes),
        "remaining": list(NODES),
        "completed": {},
    }


def process_archive_nodes(
    clients: dict[str, Any],
    batch_id: str,
    archived_bytes: bytes,
    manifest: dict[str, Any],
    manifest_bytes: bytes | None,
    payload: dict[str, Any],
    *,
    assume_new: bool = False,
    write_node: Callable[..., dict[str, Any]] = write_archive_node,
) -> tuple[dict[str, dict[str, Any]], list[str], list[str]]:
    remaining = list(payload.get("remaining") or NODES)
    completed = dict(payload.get("completed") or {})
    errors: list[str] = []
    for node in list(remaining):
        client = clients.get(node)
        if client is None:
            errors.append(f"{node}:absent")
            continue
        try:
            if manifest_bytes is not None and write_node is write_archive_node:
                completed[node] = write_node(
                    client,
                    node,
                    batch_id,
                    archived_bytes,
                    manifest,
                    manifest_bytes,
                    assume_new=assume_new,
                )
            else:
                completed[node] = write_node(client, node, batch_id, archived_bytes, manifest)
            remaining.remove(node)
        except Exception as exc:  # noqa: BLE001 - one node outage must not stop others
            errors.append(f"{node}:{type(exc).__name__}")
    return completed, remaining, errors


def process_archive_job_data(
    clients: dict[str, Any],
    batch_id: str,
    payload: dict[str, Any],
    *,
    assume_new: bool = False,
    write_node: Callable[..., dict[str, Any]] = write_archive_node,
) -> tuple[dict[str, dict[str, Any]], list[str], list[str]]:
    """Perform pending node writes from one archive job payload (sync, thread-safe)."""
    archived_bytes = decode_archive_payload(payload["archive_z"])
    manifest_bytes = (
        decode_archive_payload(payload["manifest_z"]) if payload.get("manifest_z") else None
    )
    if manifest_bytes is not None:
        manifest = manifest_mod.parse_manifest(manifest_bytes)
    else:
        manifest = manifest_from_archive(archived_bytes)
    completed, remaining, errors = process_archive_nodes(
        clients,
        batch_id,
        archived_bytes,
        manifest,
        manifest_bytes,
        payload,
        assume_new=assume_new,
        write_node=write_node,
    )
    attempted = list(payload.get("remaining") or NODES)
    for node in attempted:
        result = "ok" if node not in remaining else "failed"
        metrics.replication_writes.labels(node=node, result=result).inc()
    return completed, remaining, errors


async def record_replication_stats(
    conn: AsyncConnection,
    *,
    ok_nodes: list[str],
    failed_nodes: list[str],
) -> None:
    for node in ok_nodes:
        await conn.execute(
            "INSERT INTO replication_stats (node, result, total) VALUES (%s, 'ok', 1) "
            "ON CONFLICT (node, result) DO UPDATE SET total = replication_stats.total + 1",
            (node,),
        )
    for node in failed_nodes:
        await conn.execute(
            "INSERT INTO replication_stats (node, result, total) VALUES (%s, 'failed', 1) "
            "ON CONFLICT (node, result) DO UPDATE SET total = replication_stats.total + 1",
            (node,),
        )


async def record_replication_stats_counts(
    conn: AsyncConnection, counts: dict[tuple[str, str], int]
) -> None:
    for (node, result), total in counts.items():
        if total <= 0:
            continue
        await conn.execute(
            "INSERT INTO replication_stats (node, result, total) VALUES (%s, %s, %s) "
            "ON CONFLICT (node, result) DO UPDATE SET total = replication_stats.total + EXCLUDED.total",
            (node, result, total),
        )


async def enqueue_archive_job(
    conn: AsyncConnection,
    batch_id: str,
    archived_bytes: bytes | None = None,
    *,
    prepared: dict[str, Any] | None = None,
) -> int:
    """Durable archive job enqueued in the same transaction as acceptance."""
    if prepared is not None:
        payload = prepared
    elif archived_bytes is not None:
        payload = {
            "archive_z": encode_archive_payload(archived_bytes),
            "remaining": list(NODES),
            "completed": {},
        }
    else:
        payload = {"remaining": list(NODES), "completed": {}}
    return await outbox_repo.enqueue(
        conn,
        job_type=ARCHIVE_JOB_TYPE,
        object_key=batch_key(batch_id),
        node="",
        batch_id=str(batch_id),
        payload=payload,
    )


async def enqueue_archive_jobs(
    conn: AsyncConnection,
    entries: Sequence[tuple[str, dict[str, Any]]],
) -> int:
    """Enqueue archive jobs with prebuilt payloads in one INSERT (group commit)."""
    if not entries:
        return 0
    ids = [str(batch_id) for batch_id, _ in entries]
    keys = [batch_key(batch_id) for batch_id, _ in entries]
    payloads = [
        msgspec.json.encode(payload).decode("utf-8") for _, payload in entries
    ]
    cur = await conn.execute(
        "INSERT INTO outbox_jobs (job_type, node, batch_id, object_key, payload) "
        "SELECT %s, '', b::uuid, k, p::jsonb "
        "FROM unnest(%s::text[], %s::text[], %s::text[]) AS t(b, k, p) "
        "ON CONFLICT (job_type, object_key, node) WHERE status IN ('pending', 'running') DO NOTHING",
        (ARCHIVE_JOB_TYPE, ids, keys, payloads),
    )
    return cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0


async def _process_job(
    app: Any,
    job: dict[str, Any],
    *,
    custody: dict[str, Any] | None = None,
    rows: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    job_id = int(job["id"])
    payload = job.get("payload") or {}
    batch_id = job.get("batch_id")
    if not batch_id:
        return {"job": job, "error": "archive batch_id manquant"}
    assume_new = int(job.get("attempts") or 1) == 1
    try:
        if "archive_z" in payload:
            completed, remaining, errors = await asyncio.to_thread(
                process_archive_job_data,
                app.state.minio,
                str(batch_id),
                payload,
                assume_new=assume_new,
            )
        else:
            if custody is None or not rows:
                async with app.state.db.connection(timeout=2) as conn:
                    custody = await custody_repo.get_link(conn, str(batch_id))
                    rows = await events_repo.fetch_archive_rows(conn, str(batch_id))
            if custody is None or not rows:
                return {"job": job, "error": "archive source manquante"}
            archived_bytes, manifest, manifest_bytes = await asyncio.to_thread(
                build_archive_from_db, custody, rows
            )
            completed, remaining, errors = await asyncio.to_thread(
                process_archive_nodes,
                app.state.minio,
                str(batch_id),
                archived_bytes,
                manifest,
                manifest_bytes,
                payload,
                assume_new=assume_new,
            )
    except Exception as exc:  # noqa: BLE001 - invalid durable payload/source
        logger.error("archive job invalid", job_id=job_id, error=type(exc).__name__)
        return {"job": job, "error": "archive payload invalide"}
    return {
        "job": job,
        "completed": completed,
        "remaining": remaining,
        "errors": errors,
    }


def _job_payload(job: dict[str, Any]) -> dict[str, Any]:
    payload = job.get("payload")
    return payload if payload is not None else {}


def _attempted_nodes(payload: dict[str, Any]) -> list[str]:
    remaining = payload.get("remaining")
    return list(remaining if remaining is not None else NODES)


def _ok_nodes(attempted: list[str], remaining: list[str]) -> list[str]:
    return [node for node in attempted if node not in remaining]


def _failed_nodes(attempted: list[str], remaining: list[str]) -> list[str]:
    return [node for node in attempted if node in remaining]


def _new_completed(ok_nodes: list[str], completed: dict[str, Any]) -> dict[str, Any]:
    return {node: completed[node] for node in ok_nodes if node in completed}


def _split_outcome(
    job: dict[str, Any], outcome: dict[str, Any]
) -> tuple[dict[str, Any], list[str], list[str], dict[str, Any], list[str]]:
    payload = _job_payload(job)
    attempted = _attempted_nodes(payload)
    remaining = outcome["remaining"]
    completed = outcome["completed"]
    return payload, _ok_nodes(attempted, remaining), _failed_nodes(attempted, remaining), completed, remaining


def _bump_stats(stats: dict[tuple[str, str], int], ok_nodes: list[str], failed_nodes: list[str]) -> None:
    for node in ok_nodes:
        stats[(node, "ok")] = stats.get((node, "ok"), 0) + 1
    for node in failed_nodes:
        stats[(node, "failed")] = stats.get((node, "failed"), 0) + 1


def _retry_payload(
    payload: dict[str, Any], remaining: list[str], completed: dict[str, Any]
) -> dict[str, Any]:
    new_payload: dict[str, Any] = {"remaining": remaining, "completed": completed}
    if "archive_z" in payload:
        new_payload["archive_z"] = payload["archive_z"]
        if "manifest_z" in payload:
            new_payload["manifest_z"] = payload["manifest_z"]
    return new_payload


async def _reschedule_job(
    conn: AsyncConnection,
    job: dict[str, Any],
    job_id: int,
    payload: dict[str, Any],
    remaining: list[str],
    completed: dict[str, Any],
    errors: list[str],
) -> None:
    await outbox_repo.update_payload(conn, job_id, _retry_payload(payload, remaining, completed))
    attempts = int(job.get("attempts") or 1)
    delay_s = min(2.0, 0.2 * (2 ** min(attempts - 1, 4)))
    error_text = ";".join(errors)[:500] or "archive incomplète"
    await outbox_repo.reschedule_job(conn, job_id, error=error_text, delay_s=delay_s)


async def _apply_outcome(
    conn: AsyncConnection, outcome: dict[str, Any], stats: dict[tuple[str, str], int]
) -> None:
    job = outcome["job"]
    job_id = int(job["id"])
    error = outcome.get("error")
    if error:
        await outbox_repo.mark_failed(conn, job_id, error=error)
        return
    payload, ok_nodes, failed_nodes, completed, remaining = _split_outcome(job, outcome)
    _bump_stats(stats, ok_nodes, failed_nodes)
    new_completed = _new_completed(ok_nodes, completed)
    if new_completed:
        await custody_repo.merge_storage(conn, str(job["batch_id"]), new_completed)
    if remaining:
        await _reschedule_job(
            conn, job, job_id, payload, remaining, completed, outcome["errors"]
        )
    else:
        await outbox_repo.mark_done(conn, job_id, clear_payload=True)


async def _apply_outcomes(app: Any, outcomes: list[dict[str, Any]]) -> None:
    stats: dict[tuple[str, str], int] = {}
    async with app.state.db.connection(timeout=2) as conn:
        async with conn.transaction():
            for outcome in outcomes:
                await _apply_outcome(conn, outcome, stats)
            if stats:
                await record_replication_stats_counts(conn, stats)

async def process_pending_archive_jobs(
    app: Any, *, limit: int = 10, worker_id: str | None = None
) -> int:
    worker = worker_id or f"archive-{os.getpid()}"
    async with app.state.db.connection(timeout=2) as conn:
        async with conn.transaction():
            jobs = await outbox_repo.claim_pending(
                conn, worker=worker, limit=limit, job_types=[ARCHIVE_JOB_TYPE]
            )
    if not jobs:
        return 0
    source_ids = [
        str(job["batch_id"])
        for job in jobs
        if "archive_z" not in (job.get("payload") or {}) and job.get("batch_id")
    ]
    links: dict[str, dict[str, Any]] = {}
    rows_by_batch: dict[str, list[dict[str, Any]]] = {}
    if source_ids:
        async with app.state.db.connection(timeout=2) as conn:
            links = await custody_repo.get_links_by_batch_ids(conn, source_ids)
            rows_by_batch = await events_repo.fetch_archive_rows_for_batches(conn, source_ids)
    semaphore = asyncio.Semaphore(5)

    async def run(job: dict[str, Any]) -> dict[str, Any]:
        async with semaphore:
            batch_id = str(job.get("batch_id")) if job.get("batch_id") else ""
            return await _process_job(
                app,
                job,
                custody=links.get(batch_id),
                rows=rows_by_batch.get(batch_id),
            )

    outcomes = await asyncio.gather(*(run(job) for job in jobs))
    await _apply_outcomes(app, list(outcomes))
    return len(jobs)


async def archive_worker_loop(app: Any, *, interval_s: float = 0.1, limit: int = 10) -> None:
    """Poll durable archive outbox continuously; N-node outages stay pending and retry."""
    worker_id = f"archive-{os.getpid()}"
    tick = 0
    while True:
        try:
            if tick % 50 == 0:
                async with app.state.db.connection(timeout=2) as conn:
                    async with conn.transaction():
                        await outbox_repo.release_stale(conn, older_than_s=5.0)
            processed = await process_pending_archive_jobs(app, limit=limit, worker_id=worker_id)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - worker must keep running
            logger.error("archive worker error", error=type(exc).__name__)
            processed = 0
        tick += 1
        if processed == 0:
            await asyncio.sleep(interval_s)
        else:
            await asyncio.sleep(0)


async def archive_replication_snapshot(conn: AsyncConnection) -> dict[str, dict[str, float | int]]:
    """Pending archive count and oldest pending age per node from durable outbox."""
    rows = await fetch_dict_all(
        conn,
        "SELECT n.node, count(j.id) AS pending, "
        "COALESCE(EXTRACT(EPOCH FROM now() - min(j.created_at)), 0) AS lag "
        "FROM (VALUES ('n1'), ('n2'), ('n3')) AS n(node) "
        "LEFT JOIN outbox_jobs j ON j.job_type = 'archive' "
        "AND j.status IN ('pending', 'running') "
        "AND j.payload->'remaining' @> jsonb_build_array(n.node) "
        "GROUP BY n.node ORDER BY n.node",
    )
    snapshot: dict[str, dict[str, float | int]] = {
        node: {"pending": 0, "lag_seconds": 0.0} for node in NODES
    }
    for row in rows:
        node = row["node"]
        snapshot[node] = {
            "pending": int(row["pending"] or 0),
            "lag_seconds": max(0.0, float(row["lag"] or 0)),
        }
    return snapshot


_LAST_WRITE_STATS: dict[tuple[str, str], int] = {}


async def refresh_replication_write_metrics(conn: AsyncConnection) -> None:
    rows = await fetch_dict_all(conn, "SELECT node, result, total FROM replication_stats")
    for row in rows:
        key = (str(row["node"]), str(row["result"]))
        total = int(row["total"] or 0)
        previous = _LAST_WRITE_STATS.get(key, 0)
        delta = total - previous
        if delta > 0:
            metrics.replication_writes.labels(node=key[0], result=key[1]).inc(delta)
        _LAST_WRITE_STATS[key] = max(previous, total)


async def refresh_archive_metrics(conn: AsyncConnection) -> dict[str, dict[str, float | int]]:
    await refresh_replication_write_metrics(conn)
    snapshot = await archive_replication_snapshot(conn)
    for node, values in snapshot.items():
        metrics.replication_pending.labels(node=node).set(int(values["pending"]))
        metrics.replication_lag.labels(node=node).set(round(float(values["lag_seconds"]), 3))
    return snapshot


async def replication_metrics_loop(app: Any, *, interval_s: float = 0.5) -> None:
    while True:
        try:
            async with app.state.db.connection(timeout=2) as conn:
                await refresh_archive_metrics(conn)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            logger.error("replication metrics error", error=type(exc).__name__)
        await asyncio.sleep(interval_s)
