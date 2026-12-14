"""Check X-HK-Role, Case-ID, Reason, Approval A/B and jury Bearer token in one place."""

from __future__ import annotations

import hmac
from collections.abc import Mapping
from dataclasses import dataclass

from app.core.constants import (
    HEADER_APPROVAL_A,
    HEADER_APPROVAL_B,
    HEADER_CASE_ID,
    HEADER_REASON,
    HEADER_ROLE,
    INVESTIGATOR_ROLE,
    REASON_MAX_LENGTH,
    REASON_MIN_LENGTH,
)


def header_value(headers: Mapping[str, str] | None, name: str, *, strip: bool = False) -> str:
    if not headers:
        return ""
    value = headers.get(name)
    if value is None:
        lowered = name.lower()
        for key, candidate in headers.items():
            if str(key).lower() == lowered:
                value = candidate
                break
    text = str(value) if value is not None else ""
    return text.strip() if strip else text


def _safe_equal(provided: str, expected: str) -> bool:
    if not provided or not expected:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def bearer_token(headers: Mapping[str, str] | None) -> str | None:
    value = header_value(headers, "Authorization")
    scheme, separator, token = value.partition(" ")
    if not separator or scheme.lower() != "bearer":
        return None
    token = token.strip()
    return token or None


def is_jury_token(headers: Mapping[str, str] | None, expected: str) -> bool:
    token = bearer_token(headers)
    return token is not None and _safe_equal(token, expected)


def has_both_approvals(headers: Mapping[str, str] | None, approval_a: str, approval_b: str) -> bool:
    return _safe_equal(header_value(headers, HEADER_APPROVAL_A), approval_a) and _safe_equal(
        header_value(headers, HEADER_APPROVAL_B), approval_b
    )


@dataclass(frozen=True)
class ForensicHeaders:
    role: str
    case_id: str
    reason: str


def validate_forensic_headers(headers: Mapping[str, str] | None) -> tuple[ForensicHeaders | None, str | None]:
    """Return (validated headers, None) or (None, denial reason role|case|reason)."""
    role = header_value(headers, HEADER_ROLE, strip=True)
    if role != INVESTIGATOR_ROLE:
        return None, "role"
    case_id = header_value(headers, HEADER_CASE_ID, strip=True)
    if not case_id:
        return None, "case"
    reason = header_value(headers, HEADER_REASON, strip=True)
    if not (REASON_MIN_LENGTH <= len(reason) <= REASON_MAX_LENGTH):
        return None, "reason"
    return ForensicHeaders(role=role, case_id=case_id, reason=reason), None
