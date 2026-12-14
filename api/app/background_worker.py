"""Background worker process: durable archive replication jobs only."""

from __future__ import annotations

import asyncio
import signal
from types import SimpleNamespace

import uvloop

from app.config import Settings
from app.core.db import close_pool, create_pool, open_pool
from app.core.storage import create_clients
from app.services.gateway.archive import archive_worker_loop
from app.services.gateway.integrity import integrity_verifier_loop


async def _main() -> None:
    settings = Settings()
    pool = create_pool(settings.db_dsn)
    await open_pool(pool)
    app = SimpleNamespace(
        state=SimpleNamespace(
            settings=settings,
            db=pool,
            minio=create_clients(settings.minio_user, settings.minio_password),
            emit_metrics=False,
        )
    )
    tasks = [
        asyncio.create_task(archive_worker_loop(app)),
        asyncio.create_task(integrity_verifier_loop(app)),
    ]
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:
            pass
    await stop.wait()
    for task in tasks:
        task.cancel()
    for task in tasks:
        try:
            await task
        except asyncio.CancelledError:
            pass
    await close_pool(pool)


if __name__ == "__main__":
    uvloop.run(_main())
