"""Provide healthy copy from N2 to repair N1."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.core import hashing, manifest as manifest_mod
from app.core.object_keys import batch_key
from app.services.n1_storage import store as n1_store
from app.services.n2_storage import store as n2_store


@dataclass(frozen=True)
class RestoreResult:
    batch_id: str
    object_key: str
    version_id: str | None
    sha256: str
    size: int


def read_bytes_identical(n2_client: Any, batch_id: str) -> bytes:
    """Read N2 archived object and verify it against N2 manifest (never N1)."""
    data = n2_store.read_batch(n2_client, batch_id)
    manifest = n2_store.read_manifest(n2_client, batch_id)
    if manifest.get("object_key") != batch_key(batch_id):
        raise ValueError("manifeste N2 ne correspond pas au lot demandé")
    if not manifest_mod.verify_manifest(manifest, data):
        raise ValueError("objet N2 incohérent avec son manifeste")
    return data


def restore_to_n1(n1_client: Any, n2_client: Any, batch_id: str) -> RestoreResult:
    """Write byte-identical N2 object as a new version in N1 and verify readback."""
    data = read_bytes_identical(n2_client, batch_id)
    stored = n1_store.store_batch(n1_client, batch_id, data)
    readback = n1_store.read_batch(n1_client, batch_id, version_id=stored.version_id)
    if not hashing.hash_equal(hashing.sha256_hex(readback), stored.sha256):
        raise RuntimeError("relecture N1 non identique à N2 après restauration")
    return RestoreResult(
        batch_id=str(batch_id),
        object_key=stored.key,
        version_id=stored.version_id,
        sha256=stored.sha256,
        size=stored.size,
    )
