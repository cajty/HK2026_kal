"""HTTP response helpers shared by thin route modules."""

from __future__ import annotations

from fastapi.responses import JSONResponse

from app.core.errors import AppError, app_error_response, error_response

__all__ = ["app_error_response", "error_response", "not_implemented"]


def not_implemented(part: str) -> JSONResponse:
    """Standard 501 response while a SUJET.md part is not coded yet."""
    return JSONResponse({"detail": f"non codé ({part} de SUJET.md)"}, status_code=501)
