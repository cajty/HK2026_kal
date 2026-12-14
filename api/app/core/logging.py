"""Safe logger that never prints IP, subject_id, secrets or payload."""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping
from typing import Any

SENSITIVE_KEYS = frozenset({
    "authorization", "cookie", "password", "passwd", "secret", "token", "key",
    "hmac_key", "master_key", "approval_a", "approval_b", "db_password", "minio_password",
    "src_ip", "dst_ip", "ip", "subject_id", "actor", "free_text", "content",
    "payload", "logs", "log", "body", "signature", "wrapped_key", "private_key",
})
_SENSITIVE_RE = re.compile(
    r"(^|_)(src_ip|dst_ip|subject_id|actor|free_text|content|payload|log|logs|token|password|passwd|"
    r"secret|cookie|key|authorization|approval|hmac|master|private)(_|$)",
    re.IGNORECASE,
)
MAX_VALUE_LENGTH = 256


def _is_sensitive_key(key: str) -> bool:
    lowered = str(key).lower()
    return lowered in SENSITIVE_KEYS or bool(_SENSITIVE_RE.search(lowered))


def _redact_key(key: str | None) -> bool:
    return key is not None and _is_sensitive_key(key)


def _truncate(value: str) -> str:
    if len(value) > MAX_VALUE_LENGTH:
        return value[:MAX_VALUE_LENGTH] + "...[truncated]"
    return value


def _sanitize_container(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(k): sanitize_for_log(v, key=str(k)) for k, v in value.items()}
    return [sanitize_for_log(item) for item in value]


def _is_plain_scalar(value: Any) -> bool:
    return value is None or isinstance(value, (int, float, bool))


def sanitize_for_log(value: Any, *, key: str | None = None) -> Any:
    if _redact_key(key):
        return "[REDACTED]"
    if isinstance(value, (Mapping, list, tuple)):
        return _sanitize_container(value)
    if isinstance(value, str):
        return _truncate(value)
    if _is_plain_scalar(value):
        return value
    return f"<{type(value).__name__}>"


def format_safe(message: str, **fields: Any) -> str:
    safe_message = str(message)[:MAX_VALUE_LENGTH]
    if not fields:
        return safe_message
    parts = [f"{key}={sanitize_for_log(value, key=key)!r}" for key, value in sorted(fields.items())]
    return f"{safe_message} " + " ".join(parts)


class SafeLogger:
    """Logger wrapper that sanitizes structured fields before formatting."""

    def __init__(self, name: str):
        self._logger = logging.getLogger(name)

    def debug(self, message: str, **fields: Any) -> None:
        self._logger.debug(format_safe(message, **fields))

    def info(self, message: str, **fields: Any) -> None:
        self._logger.info(format_safe(message, **fields))

    def warning(self, message: str, **fields: Any) -> None:
        self._logger.warning(format_safe(message, **fields))

    def error(self, message: str, **fields: Any) -> None:
        self._logger.error(format_safe(message, **fields))


def get_logger(name: str) -> SafeLogger:
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(levelname)s %(name)s %(message)s"))
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False
    return SafeLogger(name)
