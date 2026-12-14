"""Clean accepted batches: minimize, pseudonymize, mask secrets, encrypt personal data."""

from __future__ import annotations

import base64
import os
import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from psycopg import AsyncConnection

import msgspec
from secretmask import MaskConfig, SecretMask
from secretmask._patterns import BUILTIN_PATTERNS as _SECRETMASK_PATTERNS

from app import hklib
from app.core import hashing, pseudonym
from app.core.db import transaction as db_transaction
from app.core.metrics import metrics
from app.services.hot_database import subject_keys_repo

NONCE_BYTES = 12
DATA_KEY_BYTES = 32

# Ordered so larger structured secrets are masked before generic assignments.
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "key",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.I | re.S),
        "[SECRET:key]",
    ),
    (
        "key",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "[SECRET:key]",
    ),
    (
        "key",
        re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{8,}\b"),
        "[SECRET:key]",
    ),
    (
        "token",
        re.compile(r"(?i)\bBearer\s+(?!\[SECRET[ _:])[A-Za-z0-9._~+/=-]{6,}"),
        "[SECRET:token]",
    ),
    (
        "cookie",
        re.compile(r"(?i)(\b(?:Set-)?Cookie\s*:\s*)(?!\[SECRET[ _:])[^;\r\n]+"),
        r"\1[SECRET:cookie]",
    ),
    (
        "cookie",
        re.compile(r"(?i)\b(session[_-]?id|sessionid|csrf[_-]?token)([\"']?)\s*([=:])\s*(?:\"[^\"]*\"|'[^']*'|(?!\[SECRET[ _:])[^\s;,]+)"),
        "[SECRET:cookie]",
    ),
    (
        "password",
        re.compile(r"(?i)\b(password|passwd|pwd)([\"']?)\s*([=:])\s*(?:\"[^\"]*\"|'[^']*'|(?!\[SECRET[ _:])[^\s,;&]+)"),
        "[SECRET:password]",
    ),
    (
        "key",
        re.compile(r"(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?key|client[_-]?secret)([\"']?)\s*([=:])\s*(?:\"[^\"]*\"|'[^']*'|(?!\[SECRET[ _:])[^\s,;&]+)"),
        "[SECRET:key]",
    ),
)



_SECRETMASK_KINDS: dict[str, str] = {
    "private_key": "key",
    "aws_key": "key",
    "openai_key": "key",
    "stripe_key": "key",
    "google_api_key": "key",
    "bearer": "token",
    "basic_auth": "token",
    "github_token": "token",
    "github_pat": "token",
    "jwt": "token",
    "slack_token": "token",
    "slack_webhook": "token",
    "password": "password",
    "url_credentials": "password",
}
_SECRETMASK = SecretMask(MaskConfig(
    strategy="label",
    use_builtin_patterns=False,
    mask_credit_cards=False,
    extra_patterns=tuple(
        (name, regex) for name, regex in _SECRETMASK_PATTERNS if name != "email"
    ),
))
_SECRETMASK_LABEL_RE = re.compile(r"<redacted:([A-Za-z0-9_.-]+)>")
_SECRET_PLACEHOLDER_RE = re.compile(r"\[SECRET:(token|password|cookie|key)\]")
_SENTINEL_RE = re.compile(r"\x00(\d+)\x00")


def _secretmask_kind(name: str, text: str, start: int) -> str | None:
    kind = _SECRETMASK_KINDS.get(name)
    if kind is not None:
        return kind
    if name not in ("assignment", "connection_string"):
        return None
    context = text[max(0, start - 80):start].lower()
    if any(word in context for word in ("password", "passwd", "passphrase", "pwd")):
        return "password"
    if "cookie" in context or "session" in context:
        return "cookie"
    if "token" in context or "authorization" in context:
        return "token"
    return "key"


def _secretmask_pass(text: str, counts: dict[str, int]) -> str:
    """Extra detector layer (secretmask): map labels to [SECRET:kind] and count."""
    saved: list[str] = []

    def _protect(match: re.Match[str]) -> str:
        saved.append(match.group(0))
        return f"\x00{len(saved) - 1}\x00"

    protected = _SECRET_PLACEHOLDER_RE.sub(_protect, text)
    masked = _SECRETMASK.mask_text(protected)

    def _label(match: re.Match[str]) -> str:
        kind = _secretmask_kind(match.group(1), masked, match.start())
        if kind is None:
            return match.group(0)
        counts[kind] += 1
        return f"[SECRET:{kind}]"

    masked = _SECRETMASK_LABEL_RE.sub(_label, masked)
    if saved:
        masked = _SENTINEL_RE.sub(lambda m: saved[int(m.group(1))], masked)
    return masked

_SECRET_KINDS = ("token", "password", "cookie", "key")


@lru_cache(maxsize=4096)
def _mask_text_cached(text: str) -> tuple[str, tuple[int, int, int, int]]:
    counts = {"token": 0, "password": 0, "cookie": 0, "key": 0}
    cleaned = text
    for kind, pattern, replacement in _SECRET_PATTERNS:
        cleaned, number = pattern.subn(replacement, cleaned)
        if number:
            counts[kind] += number
    cleaned = _secretmask_pass(cleaned, counts)
    return cleaned, tuple(counts[kind] for kind in _SECRET_KINDS)


def mask_secrets(text: str) -> tuple[str, dict[str, int]]:
    """Replace secrets in free_text before any storage; count by kind."""
    cleaned, packed = _mask_text_cached(text)
    counts = dict(zip(_SECRET_KINDS, packed))
    for kind, number in counts.items():
        if number:
            metrics.secret_redactions.labels(kind=kind).inc(number)
    return cleaned, counts

def _kek(master_key: str) -> bytes:
    return hashing.sha256_bytes(master_key.encode("utf-8"))


def wrap_subject_key(master_key: str, subject_pseudo: str, data_key: bytes) -> bytes:
    nonce = os.urandom(NONCE_BYTES)
    ciphertext = AESGCM(_kek(master_key)).encrypt(nonce, data_key, subject_pseudo.encode("utf-8"))
    return nonce + ciphertext


def unwrap_subject_key(master_key: str, subject_pseudo: str, wrapped_key: bytes) -> bytes:
    nonce, ciphertext = wrapped_key[:NONCE_BYTES], wrapped_key[NONCE_BYTES:]
    return AESGCM(_kek(master_key)).decrypt(nonce, ciphertext, subject_pseudo.encode("utf-8"))


_PERSONAL_FIELDS = ("src_ip", "dst_ip", "subject_id", "actor", "free_text")


def _encode_personal(payload: dict[str, Any]) -> bytes:
    parts = []
    for field in _PERSONAL_FIELDS:
        raw = str(payload.get(field, "")).encode("utf-8")
        parts.append(len(raw).to_bytes(4, "big") + raw)
    return b"".join(parts)


def _decode_personal(raw: bytes) -> dict[str, str]:
    offset = 0
    out: dict[str, str] = {}
    for field in _PERSONAL_FIELDS:
        length = int.from_bytes(raw[offset : offset + 4], "big")
        offset += 4
        out[field] = raw[offset : offset + length].decode("utf-8")
        offset += length
    return out


def encrypt_personal(data_key: bytes, subject_pseudo: str, payload: dict[str, Any]) -> bytes:
    nonce = os.urandom(NONCE_BYTES)
    plaintext = _encode_personal(payload)
    return nonce + AESGCM(data_key).encrypt(nonce, plaintext, subject_pseudo.encode("utf-8"))


def decrypt_personal(data_key: bytes, subject_pseudo: str, blob: bytes) -> dict[str, Any]:
    nonce, ciphertext = blob[:NONCE_BYTES], blob[NONCE_BYTES:]
    plaintext = AESGCM(data_key).decrypt(nonce, ciphertext, subject_pseudo.encode("utf-8"))
    return _decode_personal(plaintext)


@dataclass(frozen=True)
class CleanedBatch:
    batch_id: str
    payload_hash: str
    merkle_root: str
    events: list[dict[str, Any]]
    event_rows: list[dict[str, Any]]
    archive: dict[str, Any]
    redactions: dict[str, int]

    @property
    def archive_bytes(self) -> bytes:
        return msgspec.json.encode(self.archive)


_SUBJECT_KEY_CACHE: dict[str, bytes] = {}


def invalidate_subject_key(subject_pseudo: str) -> None:
    _SUBJECT_KEY_CACHE.pop(subject_pseudo, None)


def _prepare_events(
    original_logs: list[dict[str, Any]], hmac_key: str
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    redactions = {"token": 0, "password": 0, "cookie": 0, "key": 0}
    prepared: list[dict[str, Any]] = []
    for index, event in enumerate(original_logs):
        masked_text, counts = mask_secrets(event["free_text"])
        for kind, count in counts.items():
            redactions[kind] += count
        prepared.append(_prepared_item(index, event, masked_text, hmac_key))
    return prepared, redactions


def _prepared_item(
    index: int, event: dict[str, Any], masked_text: str, hmac_key: str
) -> dict[str, Any]:
    return {
        "index": index,
        "event": event,
        "masked_text": masked_text,
        "src_pseudo": pseudonym.pseudonymize(hmac_key, event["src_ip"]),
        "dst_pseudo": pseudonym.pseudonymize(hmac_key, event["dst_ip"]),
        "subject_pseudo": pseudonym.pseudonymize(hmac_key, event["subject_id"]),
        "actor_pseudo": pseudonym.pseudonymize(hmac_key, event["actor"]),
    }


def _collect_subject_keys(
    prepared: list[dict[str, Any]],
) -> tuple[dict[str, bytes], list[str]]:
    """Sorted pseudo order avoids deadlocks under concurrency; reuse cached keys."""
    unique_subjects = sorted({item["subject_pseudo"] for item in prepared})
    data_keys: dict[str, bytes] = {}
    to_load: list[str] = []
    for pseudo in unique_subjects:
        cached_key = _SUBJECT_KEY_CACHE.get(pseudo)
        if cached_key is not None:
            data_keys[pseudo] = cached_key
        else:
            to_load.append(pseudo)
    return data_keys, to_load


def _apply_existing_key(
    pseudo: str, row: dict[str, Any] | None, master_key: str, data_keys: dict[str, bytes]
) -> bool:
    """Store existing key (or fresh random key for erased rows); True if row missing."""
    if row is None:
        return True
    if row.get("destroyed_at") is not None or row.get("wrapped_key") is None:
        _SUBJECT_KEY_CACHE.pop(pseudo, None)
        data_keys[pseudo] = os.urandom(DATA_KEY_BYTES)
    else:
        key = unwrap_subject_key(master_key, pseudo, row["wrapped_key"])
        _SUBJECT_KEY_CACHE[pseudo] = key
        data_keys[pseudo] = key
    return False


async def _load_existing_keys(
    conn: AsyncConnection, to_load: list[str], master_key: str, data_keys: dict[str, bytes]
) -> list[str]:
    existing = await subject_keys_repo.get_keys(conn, to_load) if to_load else {}
    missing: list[str] = []
    for pseudo in to_load:
        if _apply_existing_key(pseudo, existing.get(pseudo), master_key, data_keys):
            missing.append(pseudo)
    return missing


async def _create_missing_keys(
    conn: AsyncConnection, missing: list[str], master_key: str, data_keys: dict[str, bytes]
) -> list[str]:
    if not missing:
        return []
    generated = {pseudo: os.urandom(DATA_KEY_BYTES) for pseudo in missing}
    entries = [(pseudo, wrap_subject_key(master_key, pseudo, key)) for pseudo, key in generated.items()]
    inserted = await subject_keys_repo.create_many_if_absent(conn, entries)
    conflicted: list[str] = []
    for pseudo in missing:
        if pseudo in inserted:
            data_keys[pseudo] = generated[pseudo]
        else:
            conflicted.append(pseudo)
    return conflicted


def _apply_conflict_key(
    pseudo: str, row: dict[str, Any] | None, master_key: str, data_keys: dict[str, bytes]
) -> None:
    if row is not None and row.get("destroyed_at") is None and row.get("wrapped_key") is not None:
        key = unwrap_subject_key(master_key, pseudo, row["wrapped_key"])
        _SUBJECT_KEY_CACHE[pseudo] = key
        data_keys[pseudo] = key
    else:
        data_keys[pseudo] = os.urandom(DATA_KEY_BYTES)


async def _resolve_conflicts(
    conn: AsyncConnection, conflicted: list[str], master_key: str, data_keys: dict[str, bytes]
) -> None:
    if not conflicted:
        return
    rows = await subject_keys_repo.get_keys(conn, conflicted)
    for pseudo in conflicted:
        _apply_conflict_key(pseudo, rows.get(pseudo), master_key, data_keys)


async def _resolve_subject_data_keys(
    conn: AsyncConnection, prepared: list[dict[str, Any]], master_key: str
) -> dict[str, bytes]:
    data_keys, to_load = _collect_subject_keys(prepared)
    missing = await _load_existing_keys(conn, to_load, master_key, data_keys)
    conflicted = await _create_missing_keys(conn, missing, master_key, data_keys)
    await _resolve_conflicts(conn, conflicted, master_key, data_keys)
    return data_keys


def _encrypt_personal(
    event: dict[str, Any], masked_text: str, cipher: AESGCM, subject_aad: bytes
) -> str:
    personal_bytes = _encode_personal({
        "src_ip": event["src_ip"],
        "dst_ip": event["dst_ip"],
        "subject_id": event["subject_id"],
        "actor": event["actor"],
        "free_text": masked_text,
    })
    nonce = os.urandom(NONCE_BYTES)
    encrypted = nonce + cipher.encrypt(nonce, personal_bytes, subject_aad)
    return base64.b64encode(encrypted).decode("ascii")


def _archive_event_dict(item: dict[str, Any], leaf_hash: str, encrypted_b64: str) -> dict[str, Any]:
    event = item["event"]
    return {
        "log_id": event["log_id"],
        "timestamp": event["timestamp"],
        "source_type": event["source_type"],
        "source_node": event["source_node"],
        "src_ip_pseudo": item["src_pseudo"],
        "dst_ip_pseudo": item["dst_pseudo"],
        "subject_pseudo": item["subject_pseudo"],
        "actor_pseudo": item["actor_pseudo"],
        "action": event["action"],
        "status": event["status"],
        "event_type": event["event_type"],
        "content_masked": item["masked_text"],
        "leaf_index": item["index"],
        "leaf_hash": leaf_hash,
        "encrypted_personal": encrypted_b64,
    }


def _event_row_dict(item: dict[str, Any], leaf_hash: str, encrypted_b64: str) -> dict[str, Any]:
    event = item["event"]
    return {
        "log_id": event["log_id"],
        "event_ts": event["timestamp"],
        "source_type": event["source_type"],
        "source_node": event["source_node"],
        "src_ip_pseudo": item["src_pseudo"],
        "dst_ip_pseudo": item["dst_pseudo"],
        "subject_pseudo": item["subject_pseudo"],
        "actor_pseudo": item["actor_pseudo"],
        "action": event["action"],
        "status": event["status"],
        "event_type": event["event_type"],
        "content_masked": item["masked_text"],
        "leaf_index": item["index"],
        "leaf_hash": leaf_hash,
        "encrypted_personal": encrypted_b64,
    }


def _assemble_cleaned(
    batch: dict[str, Any],
    prepared: list[dict[str, Any]],
    redactions: dict[str, int],
    data_keys: dict[str, bytes],
    leaf_bytes: list[bytes],
    *,
    build_archive: bool,
) -> CleanedBatch:
    merkle_root = hklib.merkle_root(leaf_bytes)
    ciphers = {
        pseudo: (AESGCM(key), pseudo.encode("utf-8")) for pseudo, key in data_keys.items()
    }
    archive_events: list[dict[str, Any]] = []
    event_rows: list[dict[str, Any]] = []
    for item in prepared:
        cipher, subject_aad = ciphers[item["subject_pseudo"]]
        encrypted_b64 = _encrypt_personal(
            item["event"], item["masked_text"], cipher, subject_aad
        )
        leaf_hash = leaf_bytes[item["index"]].hex()
        if build_archive:
            archive_events.append(_archive_event_dict(item, leaf_hash, encrypted_b64))
        event_rows.append(_event_row_dict(item, leaf_hash, encrypted_b64))
    archive = {
        "batch_id": batch["batch_id"],
        "created_at": batch["created_at"],
        "source_module": batch["source_module"],
        "payload_hash": batch["payload_hash"],
        "merkle_root": merkle_root,
        "logs": archive_events,
    }
    return CleanedBatch(
        batch_id=batch["batch_id"],
        payload_hash=batch["payload_hash"],
        merkle_root=merkle_root,
        events=archive_events,
        event_rows=event_rows,
        archive=archive,
        redactions=redactions,
    )


async def clean_batch(
    conn: AsyncConnection,
    batch: dict[str, Any],
    *,
    hmac_key: str,
    master_key: str,
    build_archive: bool = True,
    leaf_bytes: list[bytes] | None = None,
) -> CleanedBatch:
    """Build cleaned events + archived object (never the raw received batch)."""
    original_logs = batch["logs"]
    if leaf_bytes is None:
        leaf_bytes = hklib.merkle_leaves(original_logs)
    prepared, redactions = _prepare_events(original_logs, hmac_key)
    data_keys = await _resolve_subject_data_keys(conn, prepared, master_key)
    return _assemble_cleaned(
        batch, prepared, redactions, data_keys, leaf_bytes, build_archive=build_archive
    )


async def clean_batch_with_pool(
    pool: Any,
    batch: dict[str, Any],
    *,
    hmac_key: str,
    master_key: str,
    build_archive: bool = False,
    leaf_bytes: list[bytes] | None = None,
) -> CleanedBatch:
    """CPU cleaning outside the commit transaction; DB touched only for new subject keys."""
    original_logs = batch["logs"]
    if leaf_bytes is None:
        leaf_bytes = hklib.merkle_leaves(original_logs)
    prepared, redactions = _prepare_events(original_logs, hmac_key)
    data_keys, to_load = _collect_subject_keys(prepared)
    if to_load:
        async with db_transaction(pool) as conn:
            missing = await _load_existing_keys(conn, to_load, master_key, data_keys)
            conflicted = await _create_missing_keys(conn, missing, master_key, data_keys)
            await _resolve_conflicts(conn, conflicted, master_key, data_keys)
    return _assemble_cleaned(
        batch, prepared, redactions, data_keys, leaf_bytes, build_archive=build_archive
    )
