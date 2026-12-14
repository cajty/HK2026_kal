"""POST /privacy/erase/{subject_id} and GET /privacy/status/{subject_id}."""

from fastapi import APIRouter, Request
from fastapi.responses import ORJSONResponse

from app.core.db import transaction
from app.services.gateway import privacy as privacy_service

router = APIRouter()


@router.post("/privacy/erase/{subject_id}")
async def privacy_erase(subject_id: str, request: Request):
    async with transaction(request.app.state.db) as conn:
        status_code, body = await privacy_service.erase(
            conn, request.app, subject_id=subject_id, headers=request.headers
        )
    return ORJSONResponse(body, status_code=status_code)


@router.get("/privacy/status/{subject_id}")
async def privacy_status(subject_id: str, request: Request):
    async with request.app.state.db.connection(timeout=2) as conn:
        status_code, body = await privacy_service.status(
            conn, request.app, subject_id=subject_id
        )
    return ORJSONResponse(body, status_code=status_code)
