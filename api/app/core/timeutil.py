"""Server UTC clock and freshness +/-120s check helper."""

from __future__ import annotations

import time
from datetime import datetime, timezone

from app.core.constants import FRESHNESS_WINDOW_S


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def isoformat_utc(value: datetime | None = None) -> str:
    dt = now_utc() if value is None else value
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_iso8601(value: str) -> datetime:
    """Parse an ISO-8601 timestamp with timezone (Z accepted), return UTC datetime."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("horodatage vide")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        raise ValueError("fuseau horaire requis")
    return dt.astimezone(timezone.utc)


def unix_now() -> float:
    return time.time()


def age_seconds(value: str | datetime, *, now: datetime | None = None) -> float:
    dt = parse_iso8601(value) if isinstance(value, str) else value
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    ref = now or now_utc()
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    return (ref - dt).total_seconds()


def is_fresh(created_at: str, *, now: datetime | None = None, window_s: float = FRESHNESS_WINDOW_S) -> bool:
    """True if created_at is less than window_s from server clock (past or future)."""
    try:
        delta = age_seconds(created_at, now=now)
    except (ValueError, TypeError, OverflowError):
        return False
    return abs(delta) < window_s
