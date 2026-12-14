"""GET /storage/status."""

from fastapi import APIRouter, Request
from fastapi.responses import ORJSONResponse

from app.services.gateway import storage as storage_service

router = APIRouter()


@router.get("/storage/status")
async def storage_status(request: Request):
    body = await storage_service.storage_status(request.app)
    return ORJSONResponse(body)
