"""GET /integrity/status and POST /integrity/verify."""

from fastapi import APIRouter, Request
from fastapi.responses import ORJSONResponse

from app.core.auth import is_jury_token
from app.services.gateway import integrity as integrity_service

router = APIRouter()


@router.get("/integrity/status")
async def integrity_status(request: Request):
    body = await integrity_service.integrity_status(request.app)
    return ORJSONResponse(body)


@router.post("/integrity/verify")
async def integrity_verify(request: Request):
    if not is_jury_token(request.headers, request.app.state.settings.jury_token):
        return ORJSONResponse({"detail": "jeton jury requis", "cause": "auth"}, status_code=403)
    body = await integrity_service.verify_now(request.app)
    return ORJSONResponse(body)
