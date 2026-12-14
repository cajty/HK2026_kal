"""SHA-256 hex of exact bytes, event leaf hash and hash-compare helper."""

from __future__ import annotations

import hmac
from collections.abc import Mapping
from typing import Any

from app import hklib


def sha256_hex(data: bytes) -> str:
    return hklib.sha256_hex(data)


def sha256_bytes(data: bytes) -> bytes:
    return bytes.fromhex(hklib.sha256_hex(data))


def event_leaf_hash(event: Mapping[str, Any]) -> str:
    """SHA256(canonical_json(event)) as lowercase hex (same rule as Merkle leaves)."""
    return hklib.merkle_leaves([event])[0].hex()


def hash_equal(left: str | None, right: str | None) -> bool:
    """Constant-time comparison for hex digests."""
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))
