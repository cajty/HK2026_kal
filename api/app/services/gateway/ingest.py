"""The 7 ingest checks in order; accept 202 or reject code + rejections row."""

from __future__ import annotations

import asyncio
import hashlib
import orjson
import re
import threading
import time
import uuid
from collections import deque
from collections.abc import Callable
from datetime import datetime
from functools import lru_cache
from typing import Annotated, Any, Literal

import msgspec
from psycopg import AsyncConnection
from psycopg_pool import PoolTimeout

from app import hklib
from app.config import Settings
from app.core import hashing, pseudonym, timeutil
from app.core.db import transaction as db_transaction
from app.core.constants import (
    POW_DIFFICULTY_NORMAL,
    POW_DIFFICULTY_PEAK,
    POW_WINDOW_MAX_EVENTS,
    POW_WINDOW_S,
)
from app.core.logging import get_logger
from app.core.metrics import metrics
from app.core.errors import (
    AppError,
    ClockError,
    HashError,
    PowError,
    ReplayError,
    SignatureError,
    StructureError,
    UnknownKeyError,
)
from app.services.gateway import archive, cleaning, proof
from app.services.hot_database import custody_repo, events_repo, rejections_repo

logger = get_logger("hk.ingest")

BATCH_KEYS = frozenset({
    "batch_id", "created_at", "source_module", "public_key", "payload_hash",
    "signature", "pow_challenge", "pow_nonce", "pow_difficulty", "logs",
})
EVENT_KEYS = frozenset({
    "log_id", "timestamp", "source_type", "source_node", "src_ip", "dst_ip",
    "subject_id", "actor", "action", "status", "free_text", "event_type",
})
EVENT_TYPES = frozenset(("normal", "ddos", "brute_force", "sqli", "secret_leak"))
SOURCE_TYPES = frozenset(("http", "ssh", "db"))
_BASE64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_UUID_PATTERN = r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
_DATETIME_PATTERN = (
    r"^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d"
    r"(?:\.\d{1,6})?(?:[Zz]|[+-](?:[01]\d|2[0-3]):[0-5]\d)$"
)
_UUID_RE = re.compile(_UUID_PATTERN)
_DATETIME_RE = re.compile(_DATETIME_PATTERN)


class _EventShape(msgspec.Struct, forbid_unknown_fields=True):
    """Strict typed event schema validated in C by msgspec."""

    log_id: str
    timestamp: str
    source_type: Literal["http", "ssh", "db"]
    source_node: Annotated[str, msgspec.Meta(min_length=1, max_length=64)]
    src_ip: Annotated[str, msgspec.Meta(min_length=2, max_length=45)]
    dst_ip: Annotated[str, msgspec.Meta(min_length=2, max_length=45)]
    subject_id: Annotated[str, msgspec.Meta(min_length=1, max_length=128)]
    actor: Annotated[str, msgspec.Meta(min_length=1, max_length=128)]
    action: Annotated[str, msgspec.Meta(min_length=1, max_length=512)]
    status: Annotated[int, msgspec.Meta(ge=0, le=599)]
    free_text: Annotated[str, msgspec.Meta(max_length=4096)]
    event_type: Literal["normal", "ddos", "brute_force", "sqli", "secret_leak"]


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_uuid(value: Any) -> bool:
    return isinstance(value, str) and bool(_UUID_RE.match(value))


def _is_datetime(value: Any) -> bool:
    return isinstance(value, str) and bool(_DATETIME_RE.match(value))


def _is_str(value: Any, min_len: int = 0, max_len: int | None = None) -> bool:
    if not isinstance(value, str):
        return False
    if len(value) < min_len:
        return False
    return max_len is None or len(value) <= max_len


def _valid_event_envelope(event: Any) -> bool:
    return isinstance(event, dict) and len(event) == 12 and set(event) == EVENT_KEYS


def _valid_event(event: Any) -> bool:
    if not _valid_event_envelope(event):
        return False
    try:
        shape = msgspec.convert(event, type=_EventShape, strict=True)
    except (msgspec.ValidationError, TypeError):
        return False
    return bool(_UUID_RE.match(shape.log_id)) and bool(_DATETIME_RE.match(shape.timestamp))

def _valid_b64_field(value: Any, min_len: int, max_len: int) -> bool:
    return _is_str(value, min_len, max_len) and bool(_BASE64_RE.match(value))


def _valid_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64_RE.match(value))


def _valid_pow_nonce(value: Any) -> bool:
    return _is_int(value) and value >= 0


def _valid_pow_difficulty(value: Any) -> bool:
    return _is_int(value) and value in (6, 8)


def _require(condition: bool, field: str) -> None:
    if not condition:
        raise StructureError(f"structure invalide: {field}")


def _validate_envelope_fields(raw: dict[str, Any]) -> None:
    _require(_is_uuid(raw["batch_id"]), "batch_id")
    _require(_is_datetime(raw["created_at"]), "created_at")
    _require(_is_str(raw["source_module"], 1, 64), "source_module")
    _require(_valid_b64_field(raw["public_key"], 80, 1024), "public_key")
    _require(_valid_hex64(raw["payload_hash"]), "payload_hash")
    _require(_valid_b64_field(raw["signature"], 80, 256), "signature")
    _require(_is_str(raw["pow_challenge"], 8, 128), "pow_challenge")
    _require(_valid_pow_nonce(raw["pow_nonce"]), "pow_nonce")
    _require(_valid_pow_difficulty(raw["pow_difficulty"]), "pow_difficulty")


def _validate_logs(logs: Any) -> None:
    if not isinstance(logs, list) or not (1 <= len(logs) <= 500):
        raise StructureError("structure invalide: logs")
    try:
        shaped = msgspec.convert(logs, type=list[_EventShape], strict=True)
    except (msgspec.ValidationError, TypeError):
        raise StructureError("structure invalide: événement") from None
    if not all(_UUID_RE.match(shape.log_id) and _DATETIME_RE.match(shape.timestamp) for shape in shaped):
        raise StructureError("structure invalide: événement")


def validate_structure(raw: Any) -> dict[str, Any]:
    """Check 1 (422 structure): JSON schema shape of batch and all events, 1..500 logs."""
    if not isinstance(raw, dict) or set(raw) != BATCH_KEYS:
        raise StructureError("structure invalide: clés d'enveloppe")
    _validate_envelope_fields(raw)
    _validate_logs(raw["logs"])
    return raw

class PowWindow:
    """Sliding 1 s window of received events; server difficulty 6 or 8 bits."""

    def __init__(self, window_s: float = POW_WINDOW_S, max_events: int = POW_WINDOW_MAX_EVENTS):
        self.window_s = window_s
        self.max_events = max_events
        self._entries: deque[tuple[float, int]] = deque()
        self._total = 0
        self._lock = threading.Lock()

    def _purge_locked(self, now: float) -> int:
        cutoff = now - self.window_s
        while self._entries and self._entries[0][0] <= cutoff:
            _, count = self._entries.popleft()
            self._total -= count
        return self._total

    def _required_for(self, total: int) -> int:
        return POW_DIFFICULTY_PEAK if total > self.max_events else POW_DIFFICULTY_NORMAL

    def add_events(self, event_count: int, *, now: float | None = None) -> int:
        """Count current batch too, update gauges, return required difficulty for this batch."""
        if event_count < 0:
            raise ValueError("event_count doit être >= 0")
        t = time.monotonic() if now is None else float(now)
        with self._lock:
            self._entries.append((t, event_count))
            self._total += event_count
            total = self._purge_locked(t)
            required = self._required_for(total)
            metrics.pow_window_events.set(total)
            metrics.pow_difficulty.set(required)
            return required

    def refresh(self, *, now: float | None = None) -> int:
        """Purge expired entries and update gauges; returns current window count."""
        t = time.monotonic() if now is None else float(now)
        with self._lock:
            total = self._purge_locked(t)
            metrics.pow_window_events.set(total)
            metrics.pow_difficulty.set(self._required_for(total))
            return total

    def reset(self) -> None:
        with self._lock:
            self._entries.clear()
            self._total = 0
            metrics.pow_window_events.set(0)
            metrics.pow_difficulty.set(POW_DIFFICULTY_NORMAL)


pow_window = PowWindow()


async def pow_window_watch(interval_s: float = 0.2) -> None:
    """Keep hk_pow_window_events and hk_pow_difficulty fresh during quiet periods."""
    while True:
        pow_window.refresh()
        await asyncio.sleep(interval_s)


def check_pow(raw: dict[str, Any], required_difficulty: int = POW_DIFFICULTY_NORMAL) -> None:
    """Check 2 (429 pow) on announced payload_hash; client pow_difficulty is ignored."""
    if not hklib.pow_ok(raw["pow_challenge"], raw["payload_hash"], raw["pow_nonce"], required_difficulty):
        metrics.pow_validations.labels(result="rejected").inc()
        raise PowError("preuve de travail insuffisante")
    metrics.pow_validations.labels(result="accepted").inc()


def check_hash(raw: dict[str, Any]) -> None:
    """Check 3 (422 hash): SHA-256 of canonical logs equals announced payload_hash."""
    actual = hklib.payload_hash(raw["logs"])
    if not hashing.hash_equal(actual, raw["payload_hash"]):
        raise HashError("hash du contenu incohérent")


def canonical_logs_and_leaves(logs: list[dict[str, Any]]) -> tuple[bytes, list[bytes]]:
    """Canonical JSON of logs (orjson = exact bytes of hklib.canonical_json) and Merkle leaves once."""
    events = [orjson.dumps(event, option=orjson.OPT_SORT_KEYS) for event in logs]
    canonical = b"[" + b",".join(events) + b"]"
    leaves = [hashlib.sha256(event).digest() for event in events]
    return canonical, leaves


@lru_cache(maxsize=64)
def _cached_key_fingerprint(public_key_b64: str) -> str:
    return hklib.key_fingerprint(public_key_b64)


@lru_cache(maxsize=64)
def _cached_public_key(public_key_b64: str) -> Any:
    return hklib.load_public_key(public_key_b64)


def check_key(raw: dict[str, Any], expected_fingerprint: str) -> None:
    """Check 4 (403 key): envelope key fingerprint equals trusted fingerprint."""
    try:
        fingerprint = _cached_key_fingerprint(raw["public_key"])
    except Exception as exc:  # noqa: BLE001 - malformed base64/DER
        raise UnknownKeyError("clé publique invalide") from exc
    if not hashing.hash_equal(fingerprint, expected_fingerprint.lower()):
        raise UnknownKeyError("empreinte de clé refusée")


def check_signature(raw: dict[str, Any]) -> None:
    """Check 5 (403 signature): ECDSA P-256 DER signature over canonical logs."""
    try:
        public_key = _cached_public_key(raw["public_key"])
    except Exception as exc:  # noqa: BLE001
        raise SignatureError("signature invalide") from exc
    if not hklib.verify_signature(public_key, raw["logs"], raw["signature"]):
        raise SignatureError("signature invalide")


def check_freshness(raw: dict[str, Any], *, now: datetime | None = None) -> None:
    """Check 6 (422 clock): created_at within +/-120 s of server clock."""
    if not timeutil.is_fresh(raw["created_at"], now=now):
        raise ClockError("horodatage hors fenêtre")


async def check_replay(conn: AsyncConnection, batch_id: str) -> None:
    """Check 7 (409 replay): batch_id was never previously accepted."""
    if await custody_repo.batch_exists(conn, batch_id):
        raise ReplayError("lot déjà accepté")


def _precheck_batch_full(
    raw: Any,
    *,
    expected_fingerprint: str,
    required_difficulty: int = POW_DIFFICULTY_NORMAL,
    difficulty_provider: Callable[[int], int] | None = None,
    now: datetime | None = None,
) -> tuple[dict[str, Any], int, list[bytes]]:
    """Checks 1-6 in exact order; canonical bytes + Merkle leaves computed once for reuse."""
    batch = validate_structure(raw)
    required = required_difficulty
    if difficulty_provider is not None:
        required = difficulty_provider(len(batch["logs"]))
    check_pow(batch, required)
    canonical, leaves = canonical_logs_and_leaves(batch["logs"])
    actual = hklib.sha256_hex(canonical)
    if not hashing.hash_equal(actual, batch["payload_hash"]):
        raise HashError("hash du contenu incohérent")
    check_key(batch, expected_fingerprint)
    try:
        public_key = _cached_public_key(batch["public_key"])
    except Exception as exc:  # noqa: BLE001
        raise SignatureError("signature invalide") from exc
    try:
        sig_ok = hklib.verify_signature(
            public_key, batch["logs"], batch["signature"], canonical_bytes=canonical
        )
    except Exception:  # noqa: BLE001
        sig_ok = False
    if not sig_ok:
        raise SignatureError("signature invalide")
    check_freshness(batch, now=now)
    return batch, required, leaves


def _precheck_batch(
    raw: Any,
    *,
    expected_fingerprint: str,
    required_difficulty: int = POW_DIFFICULTY_NORMAL,
    difficulty_provider: Callable[[int], int] | None = None,
    now: datetime | None = None,
) -> tuple[dict[str, Any], int]:
    """Checks 1-6 in exact order (pure CPU, no DB connection needed)."""
    batch, required, _ = _precheck_batch_full(
        raw,
        expected_fingerprint=expected_fingerprint,
        required_difficulty=required_difficulty,
        difficulty_provider=difficulty_provider,
        now=now,
    )
    return batch, required


async def validate_batch(
    conn: AsyncConnection,
    raw: Any,
    *,
    expected_fingerprint: str,
    required_difficulty: int = POW_DIFFICULTY_NORMAL,
    difficulty_provider: Callable[[int], int] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Run the 7 checks in exact order; first failure raises its AppError."""
    batch, _, _leaves = _precheck_batch_full(
        raw,
        expected_fingerprint=expected_fingerprint,
        required_difficulty=required_difficulty,
        difficulty_provider=difficulty_provider,
        now=now,
    )
    await check_replay(conn, batch["batch_id"])
    return batch


def _extract_batch_id(raw: Any) -> str | None:
    if isinstance(raw, dict):
        value = raw.get("batch_id")
        if isinstance(value, str) and 0 < len(value) <= 128:
            return value
    return None


def _extract_source_module(raw: Any) -> str:
    if isinstance(raw, dict):
        value = raw.get("source_module")
        if isinstance(value, str):
            return value[:64]
    return ""


async def record_rejection(
    conn: AsyncConnection,
    raw: Any,
    exc: Any,
    *,
    client_ip: str | None,
    hmac_key: str,
) -> dict[str, Any]:
    """Reject path: only one rejections row (pseudonymized sender) + hk_rejections_total{cause}."""
    batch_id = _extract_batch_id(raw)
    source_module = _extract_source_module(raw)
    sender_pseudo = pseudonym.sender_pseudonym(hmac_key, source_module, client_ip or "")
    rejection_id = await rejections_repo.insert_rejection(
        conn,
        batch_id=batch_id,
        sender_pseudo=sender_pseudo,
        cause=exc.cause,
        http_code=exc.status_code,
    )
    metrics.rejections.labels(cause=exc.cause).inc()
    return {
        "id": rejection_id,
        "batch_id": batch_id,
        "sender_pseudo": sender_pseudo,
        "cause": exc.cause,
        "http_code": exc.status_code,
    }


async def record_acceptance(
    conn: AsyncConnection,
    batch: dict[str, Any],
    *,
    key_fingerprint: str,
    pow_difficulty: int,
    start_time: float,
    hmac_key: str,
    master_key: str,
    leaf_bytes: list[bytes] | None = None,
) -> dict[str, Any]:
    """Accepted path: clean events, custody link (serialized chain), metrics."""
    logs = batch["logs"]
    p0 = time.perf_counter()
    cleaned = await cleaning.clean_batch(
        conn, batch, hmac_key=hmac_key, master_key=master_key,
        build_archive=False, leaf_bytes=leaf_bytes,
    )
    p1 = time.perf_counter()
    # Heavy writes happen before the serialized custody chain lock section.
    await events_repo.insert_events(conn, batch["batch_id"], cleaned.event_rows)
    p2 = time.perf_counter()
    await archive.enqueue_archive_job(conn, batch["batch_id"])
    p3 = time.perf_counter()
    link = await proof.append_custody_link(
        conn,
        batch,
        key_fingerprint=key_fingerprint,
        pow_difficulty=pow_difficulty,
        storage={},
        merkle_root=cleaned.merkle_root,
    )
    p4 = time.perf_counter()
    if p4 - start_time > 0.045:
        logger.info(
            "ingest slow phases",
            total_ms=round((p4 - start_time) * 1000, 1),
            pre_ms=round((p0 - start_time) * 1000, 1),
            clean_ms=round((p1 - p0) * 1000, 1),
            events_ms=round((p2 - p1) * 1000, 1),
            outbox_ms=round((p3 - p2) * 1000, 1),
            custody_ms=round((p4 - p3) * 1000, 1),
        )
    metrics.logs_accepted.inc(len(logs))
    metrics.batches.labels(result="accepted").inc()
    return {
        "status": "accepted",
        "batch_id": batch["batch_id"],
        "seq": link["seq"],
        "merkle_root": link["merkle_root"],
        "current_hash": link["current_hash"],
    }


def _rejection_result(exc: AppError) -> tuple[int, dict[str, Any]]:
    metrics.batches.labels(result="rejected").inc()
    logger.warning(
        "ingest rejected",
        cause=exc.cause,
        http_code=exc.status_code,
    )
    return exc.status_code, {"detail": exc.detail, "cause": exc.cause}


async def process_batch(
    conn: AsyncConnection,
    raw: Any,
    *,
    settings: Settings,
    client_ip: str | None,
    now: datetime | None = None,
) -> tuple[int, dict[str, Any]]:
    """Validate and either record acceptance (202) or rejection (error code)."""
    start_time = time.perf_counter()
    if isinstance(raw, dict) and isinstance(raw.get("logs"), list):
        metrics.logs_received.inc(len(raw["logs"]))
    try:
        batch, required, leaves = _precheck_batch_full(
            raw,
            expected_fingerprint=settings.generator_key_fingerprint,
            difficulty_provider=pow_window.add_events,
            now=now,
        )
        await check_replay(conn, batch["batch_id"])
    except AppError as exc:
        await record_rejection(
            conn,
            raw,
            exc,
            client_ip=client_ip,
            hmac_key=settings.hmac_key,
        )
        return _rejection_result(exc)

    result = await record_acceptance(
        conn,
        batch,
        key_fingerprint=settings.generator_key_fingerprint,
        pow_difficulty=required,
        start_time=start_time,
        hmac_key=settings.hmac_key,
        master_key=settings.master_key,
        leaf_bytes=leaves,
    )
    metrics.ingestion_seconds.observe(time.perf_counter() - start_time)
    logger.info(
        "ingest accepted",
        batch_id=batch["batch_id"],
        event_count=len(batch["logs"]),
        pow_difficulty=required,
        duration_ms=round((time.perf_counter() - start_time) * 1000, 2),
    )
    return 202, result


async def _record_rejection_with_pool(
    pool: Any,
    raw: Any,
    exc: AppError,
    *,
    settings: Settings,
    client_ip: str | None,
) -> None:
    try:
        async with db_transaction(pool) as conn:
            await record_rejection(
                conn, raw, exc, client_ip=client_ip, hmac_key=settings.hmac_key
            )
    except PoolTimeout:
        logger.warning("ingest rejection not persisted", cause=exc.cause)


async def _accept_with_pool(
    pool: Any,
    raw: Any,
    batch: dict[str, Any],
    required: int,
    *,
    start_time: float,
    settings: Settings,
    client_ip: str | None,
    leaves: list[bytes] | None = None,
) -> tuple[int, dict[str, Any]]:
    try:
        async with db_transaction(pool) as conn:
            try:
                await check_replay(conn, batch["batch_id"])
            except AppError as exc:
                await record_rejection(
                    conn, raw, exc, client_ip=client_ip, hmac_key=settings.hmac_key
                )
                return _rejection_result(exc)
            result = await record_acceptance(
                conn,
                batch,
                key_fingerprint=settings.generator_key_fingerprint,
                pow_difficulty=required,
                start_time=start_time,
                hmac_key=settings.hmac_key,
                master_key=settings.master_key,
                leaf_bytes=leaves,
            )
            logger.info(
                "ingest accepted",
                batch_id=batch["batch_id"],
                event_count=len(batch["logs"]),
                pow_difficulty=required,
                duration_ms=round((time.perf_counter() - start_time) * 1000, 2),
            )
    except PoolTimeout:
        logger.warning("ingest db timeout")
        return 429, {"detail": "surcharge temporaire"}
    # Observe only after transaction COMMIT succeeds (durable Hot write).
    metrics.ingestion_seconds.observe(time.perf_counter() - start_time)
    return 202, result


class _PendingBatch:
    __slots__ = (
        "raw", "batch", "required", "cleaned", "archive_payload",
        "start_time", "cleaned_at", "settings", "client_ip", "future",
    )

    def __init__(
        self,
        raw: Any,
        batch: dict[str, Any],
        required: int,
        cleaned: Any,
        archive_payload: dict[str, Any],
        start_time: float,
        cleaned_at: float,
        settings: Settings,
        client_ip: str | None,
        future: asyncio.Future[tuple[int, dict[str, Any]]],
    ) -> None:
        self.raw = raw
        self.batch = batch
        self.required = required
        self.cleaned = cleaned
        self.archive_payload = archive_payload
        self.start_time = start_time
        self.cleaned_at = cleaned_at
        self.settings = settings
        self.client_ip = client_ip
        self.future = future


class _PreparedBatch:
    __slots__ = (
        "pending", "cleaned", "queued_at", "events_ms", "outbox_ms",
        "custody_ms", "link", "response",
    )

    def __init__(
        self,
        pending: _PendingBatch,
        cleaned: Any,
        queued_at: float,
    ) -> None:
        self.pending = pending
        self.cleaned = cleaned
        self.queued_at = queued_at
        self.events_ms = 0.0
        self.outbox_ms = 0.0
        self.custody_ms = 0.0
        self.link: dict[str, Any] = {}
        self.response: dict[str, Any] = {}


def _prepare_archive_payload(
    cleaned: Any,
    batch_id: str,
    payload_hash: str,
    leaves: list[str],
) -> dict[str, Any]:
    return archive.prepare_archive_payload(
        batch_id,
        cleaned.archive_bytes,
        payload_hash=payload_hash,
        merkle_root=cleaned.merkle_root,
        leaves=leaves,
    )


async def _existing_batch_ids(conn: AsyncConnection, batch_ids: list[str]) -> set[str]:
    if not batch_ids:
        return set()
    cur = await conn.execute(
        "SELECT batch_id::text FROM custody WHERE batch_id = ANY(%s)", (batch_ids,)
    )
    return {str(row[0]) for row in await cur.fetchall()}


class GroupCommitter:
    """Coalesce concurrent accepted batches into one transaction and one custody lock."""

    def __init__(self, pool: Any, *, max_group: int = 8) -> None:
        self._pool = pool
        self._max_group = max_group
        self._queue: asyncio.Queue[_PendingBatch] = asyncio.Queue(maxsize=256)
        self._task: asyncio.Task[None] | None = None
        self._active: list[_PendingBatch] = []

    async def start(self) -> None:
        if self._task is None:
            self._task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        if self._task is None:
            return
        self._task.cancel()
        try:
            await self._task
        except asyncio.CancelledError:
            pass
        self._task = None
        pending_left = list(self._active)
        self._active.clear()
        while True:
            try:
                pending_left.append(self._queue.get_nowait())
            except asyncio.QueueEmpty:
                break
        for pending in pending_left:
            if not pending.future.done():
                pending.future.set_result((429, {"detail": "surcharge temporaire"}))

    async def submit(
        self,
        raw: Any,
        batch: dict[str, Any],
        required: int,
        cleaned: Any,
        archive_payload: dict[str, Any],
        *,
        start_time: float,
        cleaned_at: float,
        settings: Settings,
        client_ip: str | None,
    ) -> tuple[int, dict[str, Any]]:
        future: asyncio.Future[tuple[int, dict[str, Any]]] = (
            asyncio.get_running_loop().create_future()
        )
        pending = _PendingBatch(
            raw, batch, required, cleaned, archive_payload,
            start_time, cleaned_at, settings, client_ip, future,
        )
        try:
            await asyncio.wait_for(self._queue.put(pending), timeout=1.0)
        except asyncio.TimeoutError:
            return 429, {"detail": "surcharge temporaire"}
        return await future

    async def _run(self) -> None:
        try:
            while True:
                first = await self._queue.get()
                # Let already-ready requests join the group before draining.
                await asyncio.sleep(0)
                group = [first]
                while len(group) < self._max_group:
                    try:
                        group.append(self._queue.get_nowait())
                    except asyncio.QueueEmpty:
                        break
                self._active = group
                try:
                    await self._commit_group(group)
                except asyncio.CancelledError:
                    self._resolve_group(group, 429, {"detail": "surcharge temporaire"})
                    raise
                finally:
                    self._active = []
        except asyncio.CancelledError:
            raise

    @staticmethod
    def _resolve_group(
        group: list[_PendingBatch], code: int, body: dict[str, Any]
    ) -> None:
        for pending in group:
            if not pending.future.done():
                pending.future.set_result((code, body))

    async def _prepare_group(
        self,
        conn: AsyncConnection,
        group: list[_PendingBatch],
        group_started_at: float,
    ) -> tuple[list[_PreparedBatch], list[tuple[_PendingBatch, AppError]]]:
        ids = [str(pending.batch["batch_id"]) for pending in group]
        seen = await _existing_batch_ids(conn, ids)
        accepted: list[_PreparedBatch] = []
        rejected: list[tuple[_PendingBatch, AppError]] = []
        for pending in group:
            batch_id = str(pending.batch["batch_id"])
            if batch_id in seen:
                exc = ReplayError("lot déjà accepté")
                await record_rejection(
                    conn,
                    pending.raw,
                    exc,
                    client_ip=pending.client_ip,
                    hmac_key=pending.settings.hmac_key,
                )
                rejected.append((pending, exc))
                continue
            seen.add(batch_id)
            accepted.append(_PreparedBatch(pending, pending.cleaned, group_started_at))
        return accepted, rejected

    async def _write_accepted(
        self,
        conn: AsyncConnection,
        accepted: list[_PreparedBatch],
    ) -> None:
        if not accepted:
            return
        t0 = time.perf_counter()
        await events_repo.insert_events_many(
            conn,
            [(prep.pending.batch["batch_id"], prep.cleaned.event_rows) for prep in accepted],
        )
        t1 = time.perf_counter()
        await archive.enqueue_archive_jobs(
            conn,
            [
                (str(prep.pending.batch["batch_id"]), prep.pending.archive_payload)
                for prep in accepted
            ],
        )
        t2 = time.perf_counter()
        await custody_repo.lock_chain(conn)
        previous_hash = await custody_repo.get_head_hash(conn)
        if not previous_hash:
            previous_hash = hklib.GENESIS_HASH
        for prep in accepted:
            pending = prep.pending
            link = await proof.append_custody_link_with_head(
                conn,
                pending.batch,
                previous_hash,
                pending.settings.generator_key_fingerprint,
                pending.required,
                merkle_root=prep.cleaned.merkle_root,
            )
            previous_hash = link["current_hash"]
            prep.link = link
            prep.events_ms = (t1 - t0) * 1000.0
            prep.outbox_ms = (t2 - t1) * 1000.0
            prep.response = {
                "status": "accepted",
                "batch_id": pending.batch["batch_id"],
                "seq": link["seq"],
                "merkle_root": link["merkle_root"],
                "current_hash": link["current_hash"],
            }
        t3 = time.perf_counter()
        for prep in accepted:
            prep.custody_ms = (t3 - t2) * 1000.0

    def _finish_accepted(
        self, accepted: list[_PreparedBatch], committed_at: float, commit_ms: float = 0.0
    ) -> None:
        for prep in accepted:
            pending = prep.pending
            total_ms = (committed_at - pending.start_time) * 1000.0
            if total_ms > 45.0:
                logger.info(
                    "ingest slow phases",
                    total_ms=round(total_ms, 1),
                    pre_ms=round((pending.cleaned_at - pending.start_time) * 1000.0, 1),
                    wait_ms=round((prep.queued_at - pending.cleaned_at) * 1000.0, 1),
                    events_ms=round(prep.events_ms, 1),
                    outbox_ms=round(prep.outbox_ms, 1),
                    custody_ms=round(prep.custody_ms, 1),
                    commit_ms=round(commit_ms, 1),
                    group=len(accepted),
                )
            metrics.logs_accepted.inc(len(pending.batch["logs"]))
            metrics.batches.labels(result="accepted").inc()
            metrics.ingestion_seconds.observe(committed_at - pending.start_time)
            logger.info(
                "ingest accepted",
                batch_id=pending.batch["batch_id"],
                event_count=len(pending.batch["logs"]),
                pow_difficulty=pending.required,
                duration_ms=round(total_ms, 2),
                group=len(accepted),
            )
            if not pending.future.done():
                pending.future.set_result((202, prep.response))

    async def _commit_group(self, group: list[_PendingBatch]) -> None:
        accepted: list[_PreparedBatch] = []
        rejected: list[tuple[_PendingBatch, AppError]] = []
        group_started_at = time.perf_counter()
        before_commit = group_started_at
        try:
            async with db_transaction(self._pool) as conn:
                await conn.execute("SET LOCAL synchronous_commit = off")
                accepted, rejected = await self._prepare_group(conn, group, group_started_at)
                await self._write_accepted(conn, accepted)
                before_commit = time.perf_counter()
        except PoolTimeout:
            logger.warning("ingest group db timeout")
            self._resolve_group(group, 429, {"detail": "surcharge temporaire"})
            return
        except Exception as exc:  # noqa: BLE001 - never leave a future hanging
            logger.error("ingest group commit failed", error=type(exc).__name__)
            self._resolve_group(group, 429, {"detail": "surcharge temporaire"})
            return
        committed_at = time.perf_counter()
        commit_ms = (committed_at - before_commit) * 1000.0
        self._finish_accepted(accepted, committed_at, commit_ms)
        for pending, exc in rejected:
            code, body = _rejection_result(exc)
            if not pending.future.done():
                pending.future.set_result((code, body))


async def process_batch_with_pool(
    pool: Any,
    raw: Any,
    *,
    settings: Settings,
    client_ip: str | None,
    now: datetime | None = None,
    committer: GroupCommitter | None = None,
) -> tuple[int, dict[str, Any]]:
    """Checks 1-6 run before DB; accepted batches group-commit when committer available."""
    start_time = time.perf_counter()
    if isinstance(raw, dict) and isinstance(raw.get("logs"), list):
        metrics.logs_received.inc(len(raw["logs"]))
    try:
        batch, required, leaves = _precheck_batch_full(
            raw,
            expected_fingerprint=settings.generator_key_fingerprint,
            difficulty_provider=pow_window.add_events,
            now=now,
        )
    except AppError as exc:
        await _record_rejection_with_pool(
            pool, raw, exc, settings=settings, client_ip=client_ip
        )
        return _rejection_result(exc)

    if committer is not None:
        try:
            cleaned = await cleaning.clean_batch_with_pool(
                pool,
                batch,
                hmac_key=settings.hmac_key,
                master_key=settings.master_key,
                build_archive=True,
                leaf_bytes=leaves,
            )
        except PoolTimeout:
            logger.warning("ingest clean db timeout")
            return 429, {"detail": "surcharge temporaire"}
        archive_payload = await asyncio.to_thread(
            _prepare_archive_payload,
            cleaned,
            str(batch["batch_id"]),
            batch["payload_hash"],
            [event["leaf_hash"] for event in cleaned.events],
        )
        cleaned_at = time.perf_counter()
        return await committer.submit(
            raw,
            batch,
            required,
            cleaned,
            archive_payload,
            start_time=start_time,
            cleaned_at=cleaned_at,
            settings=settings,
            client_ip=client_ip,
        )
    return await _accept_with_pool(
        pool,
        raw,
        batch,
        required,
        start_time=start_time,
        settings=settings,
        client_ip=client_ip,
        leaves=leaves,
    )
