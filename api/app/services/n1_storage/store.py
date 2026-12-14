"""Read/write/verify archived objects in MinIO N1 (versioned)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.core import hashing
from app.core.object_keys import batch_key
from app.core.storage import read_object, stat_object, write_object


@dataclass(frozen=True)
class StoredObject:
    key: str
    version_id: str | None
    sha256: str
    size: int


def store_batch(client: Any, batch_id: str, archived_bytes: bytes) -> StoredObject:
    """Write archived object to versioned N1 (new version allowed for repairs)."""
    key = batch_key(batch_id)
    result = write_object(client, key, archived_bytes, immutable=False)
    return StoredObject(
        key=key,
        version_id=getattr(result, "version_id", None),
        sha256=hashing.sha256_hex(archived_bytes),
        size=len(archived_bytes),
    )


def read_batch(client: Any, batch_id: str, *, version_id: str | None = None) -> bytes:
    return read_object(client, batch_key(batch_id), version_id=version_id)


def stat_batch(client: Any, batch_id: str, *, version_id: str | None = None) -> Any:
    return stat_object(client, batch_key(batch_id), version_id=version_id)


def verify_batch(
    client: Any, batch_id: str, expected_sha256: str, *, version_id: str | None = None
) -> bool:
    data = read_batch(client, batch_id, version_id=version_id)
    return hashing.hash_equal(hashing.sha256_hex(data), expected_sha256)
