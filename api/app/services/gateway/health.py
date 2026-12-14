"""Health checks and background watchers for the gateway."""

from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone

from fastapi import FastAPI

from app.core.constants import BUCKET, NODES
from app.core.db import fetch_one
from app.core.metrics import metrics
from app.core.storage import bucket_exists


async def check_hot(app: FastAPI) -> dict:
    start = time.perf_counter()
    try:
        await fetch_one(app.state.db, "SELECT 1")
        return {"status": "healthy", "latency_ms": round((time.perf_counter() - start) * 1000, 2)}
    except Exception as exc:  # noqa: BLE001
        return {"status": "unhealthy", "detail": type(exc).__name__}


async def check_minio(app: FastAPI, node: str) -> dict:
    start = time.perf_counter()
    try:
        ok = await asyncio.wait_for(asyncio.to_thread(bucket_exists, app.state.minio[node], BUCKET), timeout=2)
        status = "healthy" if ok else "degraded"
        metrics.storage_healthy.labels(node=node).set(1 if ok else 0)
        return {"status": status, "latency_ms": round((time.perf_counter() - start) * 1000, 2)}
    except Exception as exc:  # noqa: BLE001
        metrics.storage_healthy.labels(node=node).set(0)
        return {"status": "unhealthy", "detail": type(exc).__name__}


async def health_payload(app: FastAPI) -> tuple[dict, int]:
    hot = await check_hot(app)
    nodes = await asyncio.gather(*(check_minio(app, node) for node in NODES))
    dependencies = {"hot": hot, **dict(zip(NODES, nodes))}
    states = [dep["status"] for dep in dependencies.values()]
    if hot["status"] != "healthy":
        status = "unhealthy"
    elif all(state == "healthy" for state in states):
        status = "healthy"
    else:
        status = "degraded"
    body = {
        "status": status,
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "dependencies": dependencies,
    }
    return body, 503 if status == "unhealthy" else 200


async def storage_watch(app: FastAPI) -> None:
    while True:
        await asyncio.gather(*(check_minio(app, node) for node in NODES))
        await asyncio.sleep(5)


async def db_watch(app: FastAPI) -> None:
    """Toutes les 10 s : quelques compteurs lus directement en base pour le tableau de bord."""
    while True:
        try:
            row = await fetch_one(
                app.state.db,
                "SELECT (SELECT count(*) FROM custody),"
                " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NULL),"
                " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NOT NULL),"
                " (SELECT count(*) FROM integrity_incidents WHERE status = 'open')",
            )
            links, active, erased, open_incidents = row
            metrics.custody_chain_length.set(links)
            metrics.privacy_subjects.labels(state="active").set(active)
            metrics.privacy_subjects.labels(state="erased").set(erased)
            metrics.integrity_incidents_open.set(open_incidents)
        except Exception:  # noqa: BLE001 - la base peut redémarrer ; on réessaie
            pass
        await asyncio.sleep(10)
