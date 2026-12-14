"""API HK 2026 : assemblage FastAPI, lifespan et inclusion des routeurs.

Les routes HTTP minces vivent dans `app/routes/*`, la logique dans `app/services/gateway/*`.
Les calculs communs (signature, PoW, Merkle, chaîne de garde, pseudonyme) sont dans `app/hklib.py`.
"""

from __future__ import annotations

import asyncio
import gc
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request

from app.config import Settings
from app.core.constants import DENIAL_REASONS, NODES, REJECTION_CAUSES
from app.core.db import close_pool, create_pool, open_pool
from app.core.metrics import metrics
from app.core.storage import create_clients
from app.routes import audit, forensics, health, ingest, integrity, privacy, storage
from app.services.gateway.archive import replication_metrics_loop
from app.services.gateway.audit import audit_chain_watch
from app.services.gateway.integrity import integrity_metrics_loop
from app.services.gateway.health import db_watch, storage_watch
from app.services.gateway.ingest import GroupCommitter, pow_window_watch


def _init_label_sets(team_slug: str = "inconnue") -> None:
    """Crée chaque série à 0 pour que Grafana affiche les panneaux dès le démarrage."""
    for result in ("accepted", "rejected"):
        metrics.batches.labels(result=result)
        metrics.pow_validations.labels(result=result)
    for node in NODES:
        metrics.replication_lag.labels(node=node).set(0)
        metrics.storage_healthy.labels(node=node).set(0)
    metrics.restorations.labels(source="n2", target="n1")
    for kind in ("token", "password", "cookie", "key"):
        metrics.secret_redactions.labels(kind=kind)
    for result in ("success", "failed"):
        metrics.privacy_erasure.labels(result=result)
    for result in ("allowed", "denied"):
        metrics.forensic_access.labels(result=result)
    metrics.pow_difficulty.set(6)
    # Tableau de bord : les compteurs démarrent à 0. hk_chain_valid n'est PAS initialisé :
    # tant que l'équipe ne le calcule pas, Grafana affiche « pas de mesure » plutôt qu'un faux 1.
    metrics.build_info.labels(team=team_slug).set(1)
    for cause in REJECTION_CAUSES:
        metrics.rejections.labels(cause=cause)
    for reason in DENIAL_REASONS:
        metrics.forensic_denials.labels(reason=reason)
    # Série 5xx à 0 pour que le panneau « Erreurs du serveur » affiche 0 (pas « pas de mesure »).
    metrics.http_requests.labels(route="/ingest/batch", method="POST", code="500")
    for node in NODES:
        metrics.replication_pending.labels(node=node).set(0)
        for result in ("ok", "failed"):
            metrics.replication_writes.labels(node=node, result=result)
    metrics.pow_window_events.set(0)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = Settings()
    app.state.settings = settings
    app.state.db = create_pool(settings.db_dsn, min_size=10, max_size=10)
    await open_pool(app.state.db)
    try:
        await app.state.db.wait(timeout=5.0)
    except Exception:  # noqa: BLE001 - le pool se remplira à la demande
        pass
    app.state.minio = create_clients(settings.minio_user, settings.minio_password)
    _init_label_sets(settings.team_slug)
    committer = GroupCommitter(app.state.db, max_group=8)
    await committer.start()
    app.state.ingest_committer = committer
    watchers = [
        asyncio.create_task(storage_watch(app)),
        asyncio.create_task(db_watch(app)),
        asyncio.create_task(pow_window_watch()),
        asyncio.create_task(replication_metrics_loop(app)),
        asyncio.create_task(integrity_metrics_loop(app)),
        asyncio.create_task(audit_chain_watch(app)),
    ]
    # À vous : démarrer ici vos tâches de fond (vérificateur d'intégrité, réplication...).
    yield
    await committer.stop()
    for watcher in watchers:
        watcher.cancel()
    await close_pool(app.state.db)


gc.disable()

app = FastAPI(title="HK 2026 - Chronique de confiance", lifespan=lifespan)

for _module in (health, ingest, storage, integrity, forensics, privacy, audit):
    app.include_router(_module.router)


@app.middleware("http")
async def http_metrics(request: Request, call_next):
    """Compte chaque requête par route (gabarit, pas l'URL brute), méthode et code HTTP."""
    start = time.perf_counter()
    code = 500
    try:
        response = await call_next(request)
        code = response.status_code
        return response
    finally:
        route = getattr(request.scope.get("route"), "path", "autre")
        metrics.http_requests.labels(route=route, method=request.method, code=str(code)).inc()
        metrics.http_duration.labels(route=route).observe(time.perf_counter() - start)
