"""GET /health and GET /metrics."""

from fastapi import APIRouter, Request
from fastapi.responses import ORJSONResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from app.services.gateway.health import health_payload

router = APIRouter()


@router.get("/health")
async def health(request: Request):
    body, status_code = await health_payload(request.app)
    return ORJSONResponse(body, status_code=status_code)


@router.get("/metrics")
async def prometheus_metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)
