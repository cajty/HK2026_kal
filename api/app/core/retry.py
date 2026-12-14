"""Retry/backoff helper for transient MinIO and DB failures."""

from __future__ import annotations

import time
from typing import Any, Callable, TypeVar

T = TypeVar("T")
TRANSIENT_S3_CODES = frozenset(("SlowDown", "RequestTimeout", "InternalError", "ServiceUnavailable"))


def is_transient_error(exc: BaseException) -> bool:
    if isinstance(exc, (ConnectionError, TimeoutError, OSError)):
        return True
    response = getattr(exc, "response", None)
    status = getattr(response, "status", None)
    if isinstance(status, int) and status >= 500:
        return True
    if getattr(exc, "code", None) in TRANSIENT_S3_CODES:
        return True
    return type(exc).__module__.startswith("urllib3")


def retry_call(
    func: Callable[..., T],
    *args: Any,
    attempts: int = 3,
    base_delay_s: float = 0.05,
    max_delay_s: float = 1.0,
    retry_if: Callable[[BaseException], bool] | None = None,
    **kwargs: Any,
) -> T:
    """Call func with short exponential backoff on transient failures."""
    if attempts < 1:
        raise ValueError("attempts must be >= 1")
    should_retry = retry_if or is_transient_error
    for attempt in range(attempts):
        try:
            return func(*args, **kwargs)
        except Exception as exc:  # noqa: BLE001 - classified below
            if attempt == attempts - 1 or not should_retry(exc):
                raise
            time.sleep(min(max_delay_s, base_delay_s * (2 ** attempt)))
    raise AssertionError("unreachable")
