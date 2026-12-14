"""GET /audit/access."""

from fastapi import APIRouter, Request
from fastapi.responses import ORJSONResponse

from app.core.db import transaction
from app.services.gateway import audit as audit_service

router = APIRouter()


@router.get("/audit/access")
async def audit_access(
    request: Request,
    action: str | None = None,
    result: str | None = None,
    limit: int = audit_service.DEFAULT_LIMIT,
    offset: int = 0,
):
    async with transaction(request.app.state.db) as conn:
        status_code, body = await audit_service.list_access(
            conn,
            headers=request.headers,
            action=action,
            result=result,
            limit=limit,
            offset=offset,
        )
    return ORJSONResponse(body, status_code=status_code)
