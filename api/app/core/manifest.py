"""Build, parse and verify archive manifests (Merkle leaves, root, payload_hash, object hash)."""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

from app import hklib
from app.core.hashing import hash_equal, sha256_hex
from app.core.object_keys import batch_key

REQUIRED_FIELDS = (
    "batch_id",
    "object_key",
    "object_sha256",
    "payload_hash",
    "merkle_root",
    "leaves",
    "leaf_count",
)


def build_manifest(batch_id: str, logs: Sequence[dict[str, Any]], archived_bytes: bytes) -> dict[str, Any]:
    leaf_bytes = hklib.merkle_leaves(list(logs))
    leaves = [leaf.hex() for leaf in leaf_bytes]
    return {
        "batch_id": str(batch_id),
        "object_key": batch_key(batch_id),
        "object_sha256": sha256_hex(archived_bytes),
        "payload_hash": hklib.payload_hash(list(logs)),
        "merkle_root": hklib.merkle_root(leaf_bytes),
        "leaves": leaves,
        "leaf_count": len(leaves),
    }


def manifest_bytes(manifest: dict[str, Any]) -> bytes:
    return hklib.canonical_json(manifest)


def parse_manifest(raw: bytes | str) -> dict[str, Any]:
    text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("manifeste doit être un objet JSON")
    missing = [field for field in REQUIRED_FIELDS if field not in data]
    if missing:
        raise ValueError(f"manifeste incomplet: {', '.join(missing)}")
    return data


def _manifest_has_fields(manifest: object) -> bool:
    if not isinstance(manifest, dict):
        return False
    for field in REQUIRED_FIELDS:
        if field not in manifest:
            return False
    return True


def _raw_leaf_list_valid(manifest: dict[str, Any]) -> bool:
    leaves = manifest.get("leaves")
    if not isinstance(leaves, list):
        return False
    if not leaves:
        return False
    return len(leaves) == manifest.get("leaf_count")


def _decode_leaves(leaves: list[Any]) -> list[bytes] | None:
    leaf_bytes = [bytes.fromhex(leaf) for leaf in leaves]
    for leaf in leaf_bytes:
        if len(leaf) != 32:
            return None
    return leaf_bytes


def _logs_match(manifest: dict[str, Any], logs: Sequence[dict[str, Any]]) -> bool:
    log_list = list(logs)
    expected_leaves = [leaf.hex() for leaf in hklib.merkle_leaves(log_list)]
    if expected_leaves != manifest.get("leaves"):
        return False
    return hash_equal(manifest.get("payload_hash"), hklib.payload_hash(log_list))


def _verify_manifest_hashes(
    manifest: dict[str, Any], leaf_bytes: list[bytes], logs: Sequence[dict[str, Any]] | None
) -> bool:
    if not hash_equal(manifest.get("merkle_root"), hklib.merkle_root(leaf_bytes)):
        return False
    if not hash_equal(manifest.get("object_key"), batch_key(str(manifest.get("batch_id")))):
        return False
    if logs is None:
        return True
    return _logs_match(manifest, logs)


def _verify_manifest_checked(
    manifest: dict[str, Any],
    archived_bytes: bytes,
    logs: Sequence[dict[str, Any]] | None,
) -> bool:
    if not hash_equal(manifest.get("object_sha256"), sha256_hex(archived_bytes)):
        return False
    if not _raw_leaf_list_valid(manifest):
        return False
    leaf_bytes = _decode_leaves(manifest["leaves"])
    if leaf_bytes is None:
        return False
    return _verify_manifest_hashes(manifest, leaf_bytes, logs)


def verify_manifest(
    manifest: dict[str, Any],
    archived_bytes: bytes,
    *,
    logs: Sequence[dict[str, Any]] | None = None,
) -> bool:
    """Check object hash against exact bytes, and leaves/root consistency."""
    if not _manifest_has_fields(manifest):
        return False
    try:
        return _verify_manifest_checked(manifest, archived_bytes, logs)
    except (ValueError, TypeError):
        return False
