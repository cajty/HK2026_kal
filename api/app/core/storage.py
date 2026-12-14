"""Shared MinIO client helpers: read/write objects, retries, WORM guard."""

from __future__ import annotations

import io
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

import urllib3
from minio import Minio
from minio.commonconfig import COMPLIANCE
from minio.error import S3Error

from app.core import hashing
from app.core import manifest as manifest_mod
from app.core.constants import BUCKET, MINIO_HOSTS, NODES, WORM_NODES
from app.core.object_keys import batch_key, manifest_key
from app.core.retry import retry_call


class StorageError(RuntimeError):
    """Shared storage layer failure."""


class WormViolationError(StorageError):
    """Attempt to overwrite or delete a WORM-protected object."""


def is_worm_node(node: str) -> bool:
    return node in WORM_NODES


def create_client(host: str, access_key: str, secret_key: str, *, secure: bool = False) -> Minio:
    http_client = urllib3.PoolManager(
        timeout=urllib3.Timeout(connect=0.5, read=3.0),
        retries=urllib3.Retry(total=0),
        maxsize=32,
    )
    return Minio(
        host,
        access_key=access_key,
        secret_key=secret_key,
        secure=secure,
        http_client=http_client,
    )


def create_clients(
    access_key: str, secret_key: str, hosts: dict[str, str] | None = None, *, secure: bool = False
) -> dict[str, Minio]:
    return {
        node: create_client(host, access_key, secret_key, secure=secure)
        for node, host in (hosts or MINIO_HOSTS).items()
    }


def _status_code(exc: BaseException) -> int | None:
    response = getattr(exc, "response", None)
    return getattr(response, "status", None)


def _is_not_found(exc: BaseException) -> bool:
    return isinstance(exc, S3Error) and (
        exc.code in ("NoSuchKey", "NoSuchObject", "NoSuchVersion") or _status_code(exc) == 404
    )


def object_exists(client: Minio, object_key: str, *, bucket: str = BUCKET, version_id: str | None = None) -> bool:
    try:
        retry_call(client.stat_object, bucket, object_key, version_id=version_id)
        return True
    except S3Error as exc:
        if _is_not_found(exc):
            return False
        raise


def bucket_exists(client: Minio, bucket: str = BUCKET) -> bool:
    return retry_call(client.bucket_exists, bucket)


def stat_object(client: Minio, object_key: str, *, bucket: str = BUCKET, version_id: str | None = None) -> Any:
    return retry_call(client.stat_object, bucket, object_key, version_id=version_id)


def write_object(
    client: Minio,
    object_key: str,
    data: bytes,
    *,
    bucket: str = BUCKET,
    content_type: str = "application/json",
    metadata: dict[str, str] | None = None,
    immutable: bool = False,
) -> Any:
    """Write bytes; immutable=True refuses to overwrite an existing object (WORM guard)."""
    if immutable and object_exists(client, object_key, bucket=bucket):
        raise WormViolationError(f"objet déjà présent, écrasement interdit : {object_key}")

    def _put() -> Any:
        return client.put_object(
            bucket, object_key, io.BytesIO(data), len(data), content_type=content_type, metadata=metadata
        )

    return retry_call(_put)


def read_object(
    client: Minio, object_key: str, *, bucket: str = BUCKET, version_id: str | None = None
) -> bytes:
    def _get() -> bytes:
        response = client.get_object(bucket, object_key, version_id=version_id)
        try:
            return response.read()
        finally:
            response.close()
            response.release_conn()

    return retry_call(_get)


def ensure_worm_bucket(client: Minio, *, bucket: str = BUCKET, min_days: int = 1) -> Any:
    """Check the bucket is locked COMPLIANCE for at least min_days (cached per client)."""
    cache = getattr(client, "_hk_worm_verified", None)
    if isinstance(cache, dict) and cache.get("bucket") == bucket and cache.get("min_days") == min_days:
        return cache["config"]
    config = retry_call(client.get_object_lock_config, bucket)
    if config.mode != COMPLIANCE:
        raise WormViolationError(f"{bucket}: Object Lock doit être COMPLIANCE (trouvé {config.mode!r})")
    days = config.duration[0] if config.duration else 0
    if days < min_days:
        raise WormViolationError(f"{bucket}: rétention {days} j < {min_days} j")
    if isinstance(client, Minio):
        try:
            client._hk_worm_verified = {"bucket": bucket, "min_days": min_days, "config": config}
        except Exception:  # noqa: BLE001 - slots-based clients still work uncached
            pass
    return config


@dataclass(frozen=True)
class StoredArchive:
    node: str
    object_key: str
    manifest_key: str
    object_sha256: str
    object_size: int
    manifest_sha256: str
    object_written: bool
    manifest_written: bool


def _write_worm_once(client: Any, key: str, data: bytes, *, assume_new: bool = False) -> bool:
    """Write once to WORM; identical existing object is accepted idempotently."""
    if assume_new:
        write_object(client, key, data, immutable=False)
        return True
    expected = hashing.sha256_hex(data)
    if object_exists(client, key):
        existing = read_object(client, key)
        if not hashing.hash_equal(hashing.sha256_hex(existing), expected):
            raise WormViolationError(f"objet WORM différent déjà présent : {key}")
        return False
    try:
        write_object(client, key, data, immutable=True)
        return True
    except WormViolationError:
        if object_exists(client, key):
            existing = read_object(client, key)
            if hashing.hash_equal(hashing.sha256_hex(existing), expected):
                return False
        raise


def store_archive_with_manifest(
    client: Any,
    node: str,
    batch_id: str,
    archived_bytes: bytes,
    manifest: dict[str, Any],
    *,
    manifest_bytes: bytes | None = None,
    verify: bool = True,
    assume_new: bool = False,
    check_worm: bool = True,
) -> StoredArchive:
    """Write archived object + prebuilt manifest to WORM node, never overwriting differing bytes."""
    if manifest.get("object_key") != batch_key(batch_id) or str(manifest.get("batch_id")) != str(batch_id):
        raise ValueError("manifeste rattaché à un autre lot")
    if verify and not manifest_mod.verify_manifest(manifest, archived_bytes):
        raise ValueError("manifeste incohérent avec l'objet archivé")
    if check_worm:
        ensure_worm_bucket(client)
    m_bytes = manifest_bytes if manifest_bytes is not None else manifest_mod.manifest_bytes(manifest)
    o_key = batch_key(batch_id)
    m_key = manifest_key(batch_id)
    object_written = _write_worm_once(client, o_key, archived_bytes, assume_new=assume_new)
    manifest_written = _write_worm_once(client, m_key, m_bytes, assume_new=assume_new)
    return StoredArchive(
        node=node,
        object_key=o_key,
        manifest_key=m_key,
        object_sha256=manifest["object_sha256"],
        object_size=len(archived_bytes),
        manifest_sha256=hashing.sha256_hex(m_bytes),
        object_written=object_written,
        manifest_written=manifest_written,
    )


def store_archive_and_manifest(
    client: Any,
    node: str,
    batch_id: str,
    original_logs: Sequence[dict[str, Any]],
    archived_bytes: bytes,
    *,
    check_worm: bool = True,
) -> StoredArchive:
    """Write archived object + manifest to WORM node, never overwriting differing bytes."""
    manifest = manifest_mod.build_manifest(batch_id, original_logs, archived_bytes)
    return store_archive_with_manifest(
        client, node, batch_id, archived_bytes, manifest, check_worm=check_worm
    )


def read_archive_batch(client: Any, batch_id: str) -> bytes:
    return read_object(client, batch_key(batch_id))


def read_archive_manifest_raw(client: Any, batch_id: str) -> bytes:
    return read_object(client, manifest_key(batch_id))


def read_archive_manifest(client: Any, batch_id: str, *, node: str) -> dict[str, Any]:
    manifest = manifest_mod.parse_manifest(read_archive_manifest_raw(client, batch_id))
    if manifest.get("object_key") != batch_key(batch_id):
        raise ValueError(f"manifeste {node.upper()} rattaché à un autre lot")
    return manifest


def verify_archive_batch(
    client: Any, node: str, batch_id: str, *, archived_bytes: bytes | None = None
) -> bool:
    data = read_archive_batch(client, batch_id) if archived_bytes is None else archived_bytes
    manifest = read_archive_manifest(client, batch_id, node=node)
    return manifest_mod.verify_manifest(manifest, data)


class ArchiveStore:
    """Node-bound facade over the shared WORM archive helpers (N2/N3)."""

    def __init__(self, node: str) -> None:
        self.node = node

    def store_batch_with_manifest(
        self,
        client: Any,
        batch_id: str,
        archived_bytes: bytes,
        manifest: dict[str, Any],
        *,
        manifest_bytes: bytes | None = None,
        verify: bool = True,
        assume_new: bool = False,
        check_worm: bool = True,
    ) -> StoredArchive:
        return store_archive_with_manifest(
            client, self.node, batch_id, archived_bytes, manifest,
            manifest_bytes=manifest_bytes, verify=verify, assume_new=assume_new, check_worm=check_worm,
        )

    def store_batch_and_manifest(
        self,
        client: Any,
        batch_id: str,
        original_logs: Sequence[dict[str, Any]],
        archived_bytes: bytes,
        *,
        check_worm: bool = True,
    ) -> StoredArchive:
        return store_archive_and_manifest(
            client, self.node, batch_id, original_logs, archived_bytes, check_worm=check_worm
        )

    def read_batch(self, client: Any, batch_id: str) -> bytes:
        return read_archive_batch(client, batch_id)

    def read_manifest_raw(self, client: Any, batch_id: str) -> bytes:
        return read_archive_manifest_raw(client, batch_id)

    def read_manifest(self, client: Any, batch_id: str) -> dict[str, Any]:
        return read_archive_manifest(client, batch_id, node=self.node)

    def verify_batch(self, client: Any, batch_id: str, *, archived_bytes: bytes | None = None) -> bool:
        return verify_archive_batch(client, self.node, batch_id, archived_bytes=archived_bytes)


def bind_archive_store(namespace: dict[str, Any], node: str) -> None:
    """Expose the shared archive API in a node storage module namespace."""
    store = ArchiveStore(node)
    namespace["StoredArchive"] = StoredArchive
    for name in (
        "store_batch_with_manifest",
        "store_batch_and_manifest",
        "read_batch",
        "read_manifest_raw",
        "read_manifest",
        "verify_batch",
    ):
        namespace[name] = getattr(store, name)
