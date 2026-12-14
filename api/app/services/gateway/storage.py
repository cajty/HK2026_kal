"""GET /storage/status: real state of N1/N2/N3 (counts, sizes, lag, lock mode)."""

from __future__ import annotations

import asyncio
from typing import Any

from psycopg.types.json import Jsonb

from app.core import timeutil
from app.core.constants import BUCKET, NODES, WORM_NODES
from app.core.db import fetch_dict_one
from app.core.metrics import metrics
from app.core.storage import bucket_exists

LIST_TIMEOUT_S = 2.0


def _list_node_objects(client: Any) -> tuple[int, int]:
    objects = list(client.list_objects(BUCKET, recursive=True))
    return len(objects), sum(int(getattr(obj, "size", 0) or 0) for obj in objects)


async def _probe_lock_mode(client: Any, node: str) -> str | None:
    if node not in WORM_NODES:
        return None
    config = await asyncio.wait_for(
        asyncio.to_thread(client.get_object_lock_config, BUCKET), timeout=LIST_TIMEOUT_S
    )
    return str(config.mode) if config.mode is not None else None


async def _probe_node(client: Any, node: str) -> tuple[bool, int, int, str | None]:
    healthy = False
    object_count = 0
    size_bytes = 0
    object_lock_mode: str | None = None
    try:
        ok = await asyncio.wait_for(asyncio.to_thread(bucket_exists, client, BUCKET), timeout=LIST_TIMEOUT_S)
        if ok:
            object_count, size_bytes = await asyncio.wait_for(
                asyncio.to_thread(_list_node_objects, client), timeout=LIST_TIMEOUT_S
            )
            healthy = True
            object_lock_mode = await _probe_lock_mode(client, node)
    except Exception:  # noqa: BLE001 - unavailable node must still produce schema response
        healthy = False
    return healthy, object_count, size_bytes, object_lock_mode


def _extract_lag(row: dict[str, Any] | None) -> float:
    if row is None:
        return 0.0
    lag = row.get("lag")
    if lag is None:
        return 0.0
    return max(0.0, float(lag))


def _extract_last_sync(row: dict[str, Any] | None) -> str | None:
    if row is None:
        return None
    last_sync = row.get("last_sync")
    if last_sync is None:
        return None
    return timeutil.isoformat_utc(last_sync)


async def _fetch_db_state(app: Any, node: str) -> tuple[float, str | None]:
    lag_seconds = 0.0
    last_sync_at = None
    try:
        async with app.state.db.connection(timeout=2) as conn:
            lag_row = await fetch_dict_one(
                conn,
                "SELECT COALESCE(EXTRACT(EPOCH FROM now() - min(created_at)), 0) AS lag "
                "FROM outbox_jobs WHERE job_type = 'archive' AND status IN ('pending', 'running') "
                "AND payload->'remaining' @> %s::jsonb",
                (Jsonb([node]),),
            )
            lag_seconds = _extract_lag(lag_row)
            sync_row = await fetch_dict_one(
                conn,
                "SELECT max(received_at) AS last_sync FROM custody WHERE storage ? %s",
                (node,),
            )
            last_sync_at = _extract_last_sync(sync_row)
    except Exception:  # noqa: BLE001
        pass
    return lag_seconds, last_sync_at


def _worm_lock_mode(node: str, mode: str | None) -> str | None:
    return mode if node in WORM_NODES else None


async def _node_stats(app: Any, node: str) -> dict[str, Any]:
    client = app.state.minio[node]
    healthy, object_count, size_bytes, object_lock_mode = await _probe_node(client, node)
    metrics.storage_healthy.labels(node=node).set(1 if healthy else 0)
    lag_seconds, last_sync_at = await _fetch_db_state(app, node)
    return {
        "healthy": healthy,
        "object_count": int(object_count),
        "size_bytes": int(size_bytes),
        "replication_lag_seconds": round(lag_seconds, 3),
        "last_sync_at": last_sync_at,
        "object_lock_mode": _worm_lock_mode(node, object_lock_mode),
    }

async def storage_status(app: Any) -> dict[str, Any]:
    nodes = await asyncio.gather(*(_node_stats(app, node) for node in NODES))
    return {
        "timestamp": timeutil.isoformat_utc(),
        "nodes": dict(zip(NODES, nodes)),
    }
