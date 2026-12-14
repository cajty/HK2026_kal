"""AppError types (HTTP status + cause) and single HTTP error response builder."""

from __future__ import annotations

from fastapi.responses import JSONResponse


class AppError(Exception):
    status_code = 500
    cause = "internal"

    def __init__(self, detail: str = "", *, status_code: int | None = None, cause: str | None = None):
        self.detail = detail or self.__class__.__name__
        if status_code is not None:
            self.status_code = status_code
        if cause is not None:
            self.cause = cause
        super().__init__(self.detail)


# The 7 ingest checks (SUJET.md partie 2), first failure wins.
class StructureError(AppError):
    status_code = 422
    cause = "structure"


class PowError(AppError):
    status_code = 429
    cause = "pow"


class HashError(AppError):
    status_code = 422
    cause = "hash"


class UnknownKeyError(AppError):
    status_code = 403
    cause = "key"


class SignatureError(AppError):
    status_code = 403
    cause = "signature"


class ClockError(AppError):
    status_code = 422
    cause = "clock"


class ReplayError(AppError):
    status_code = 409
    cause = "replay"


def error_response(
    status_code: int,
    detail: str,
    *,
    cause: str | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    body: dict[str, str] = {"detail": detail}
    if cause is not None:
        body["cause"] = cause
    return JSONResponse(body, status_code=status_code, headers=headers)


def app_error_response(exc: AppError) -> JSONResponse:
    return error_response(exc.status_code, exc.detail, cause=exc.cause)
