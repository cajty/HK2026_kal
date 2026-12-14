"""GET /forensics/search."""

from fastapi import APIRouter, Query, Request
from fastapi.responses import ORJSONResponse

from app.core.constants import FORENSIC_PAGE_LIMIT
from app.core.db import transaction
from app.services.gateway import forensics as forensics_service

router = APIRouter()


@router.get("/forensics/search")
async def forensics_search(
    request: Request,
    q: str = Query(..., min_length=1, max_length=512),
    limit: int = FORENSIC_PAGE_LIMIT,
    offset: int = 0,
):
    async with transaction(request.app.state.db) as conn:
        status_code, body = await forensics_service.search(
            conn,
            request.app,
            headers=request.headers,
            q=q,
            limit=limit,
            offset=offset,
        )
    return ORJSONResponse(body, status_code=status_code)
