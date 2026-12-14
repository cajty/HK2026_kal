"""POST /ingest/batch."""

import orjson
from fastapi import APIRouter, Request
from fastapi.responses import ORJSONResponse

from app.services.gateway.ingest import process_batch_with_pool

router = APIRouter()


@router.post("/ingest/batch")
async def ingest_batch(request: Request):
    try:
        raw = orjson.loads(await request.body())
    except (ValueError, UnicodeDecodeError):
        raw = None
    client_ip = request.client.host if request.client else None
    status_code, body = await process_batch_with_pool(
        request.app.state.db,
        raw,
        settings=request.app.state.settings,
        client_ip=client_ip,
        committer=getattr(request.app.state, "ingest_committer", None),
    )
    return ORJSONResponse(body, status_code=status_code)
