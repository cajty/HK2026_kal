"""Canonical MinIO object keys: batches/<batch_id>.json and manifest keys."""

from __future__ import annotations

import uuid

from app.core.constants import BATCH_KEY_PREFIX, MANIFEST_KEY_PREFIX


def _normalize_uuid(value: str) -> str:
    return str(uuid.UUID(str(value)))


def batch_key(batch_id: str) -> str:
    return f"{BATCH_KEY_PREFIX}/{_normalize_uuid(batch_id)}.json"


def manifest_key(batch_id: str) -> str:
    return f"{MANIFEST_KEY_PREFIX}/{_normalize_uuid(batch_id)}.json"


def _parse_key(key: str, prefix: str) -> str:
    if not isinstance(key, str) or not key.startswith(prefix + "/") or not key.endswith(".json"):
        raise ValueError(f"clé invalide pour préfixe {prefix}")
    return _normalize_uuid(key[len(prefix) + 1 : -len(".json")])


def batch_id_from_key(key: str) -> str:
    return _parse_key(key, BATCH_KEY_PREFIX)


def manifest_id_from_key(key: str) -> str:
    return _parse_key(key, MANIFEST_KEY_PREFIX)
