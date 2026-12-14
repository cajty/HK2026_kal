"""Unit tests for N1/N2/N3 storage service thin rules (fake MinIO client)."""

from __future__ import annotations

import sys
import types
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

try:  # real MinIO in the API image
    from minio.error import S3Error  # type: ignore
except ModuleNotFoundError:  # lightweight stubs for host-side unit run
    class S3Error(Exception):  # type: ignore
        def __init__(self, code, message, resource, request_id, host_id, response, *args, **kwargs):
            self.code = code
            self.response = response
            super().__init__(message)

    minio_mod = types.ModuleType("minio")
    minio_mod.Minio = object
    commonconfig = types.ModuleType("minio.commonconfig")
    commonconfig.COMPLIANCE = "COMPLIANCE"
    error_mod = types.ModuleType("minio.error")
    error_mod.S3Error = S3Error
    sys.modules["minio"] = minio_mod
    sys.modules["minio.commonconfig"] = commonconfig
    sys.modules["minio.error"] = error_mod

from app.core import hashing, manifest as manifest_mod  # noqa: E402
from app.core.object_keys import batch_key, manifest_key  # noqa: E402
from app.core.storage import WormViolationError  # noqa: E402
from app.services.n1_storage import store as n1_store  # noqa: E402
from app.services.n2_storage import restore as n2_restore  # noqa: E402
from app.services.n2_storage import store as n2_store  # noqa: E402
from app.services.n3_storage import store as n3_store  # noqa: E402

BUCKET = "logs"


class FakeHTTPResponse:
    def __init__(self, data: bytes):
        self._data = data

    def read(self) -> bytes:
        return self._data

    def close(self) -> None:
        pass

    def release_conn(self) -> None:
        pass


class FakeClient:
    def __init__(self) -> None:
        self.objects: dict[tuple[str, str], list[bytes]] = {}
        self.versions: dict[str, tuple[str, str, int]] = {}
        self._counter = 0
        self.lock_mode = "COMPLIANCE"
        self.lock_days = 365

    def _missing(self) -> S3Error:
        response = SimpleNamespace(status=404)
        return S3Error("NoSuchKey", "missing", None, None, None, response)

    def _resolve(self, bucket: str, key: str, version_id: str | None) -> bytes | None:
        if version_id is not None:
            b, k, index = self.versions[version_id]
            return self.objects[(b, k)][index]
        versions = self.objects.get((bucket, key))
        return versions[-1] if versions else None

    def stat_object(self, bucket: str, key: str, version_id: str | None = None):
        data = self._resolve(bucket, key, version_id)
        if data is None:
            raise self._missing()
        return SimpleNamespace(size=len(data), version_id=version_id)

    def put_object(self, bucket, key, data, length, content_type="", metadata=None):
        raw = data.read()
        assert len(raw) == length
        versions = self.objects.setdefault((bucket, key), [])
        index = len(versions)
        versions.append(raw)
        self._counter += 1
        version_id = f"v{self._counter}"
        self.versions[version_id] = (bucket, key, index)
        return SimpleNamespace(version_id=version_id)

    def get_object(self, bucket, key, version_id=None):
        data = self._resolve(bucket, key, version_id)
        if data is None:
            raise self._missing()
        return FakeHTTPResponse(data)

    def get_object_lock_config(self, bucket):
        return SimpleNamespace(mode=self.lock_mode, duration=(self.lock_days, "Days"))


class StorageServicesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.batch_id = str(uuid.uuid4())
        self.logs = [{"log_id": "a", "x": 1}, {"log_id": "b", "x": 2}]
        self.archived = b'{"batch_id":"' + self.batch_id.encode() + b'","logs":[]}'

    def test_n1_versioned_write_read_and_repair(self) -> None:
        client = FakeClient()
        first = n1_store.store_batch(client, self.batch_id, self.archived)
        self.assertEqual(first.key, batch_key(self.batch_id))
        self.assertEqual(first.sha256, hashing.sha256_hex(self.archived))
        self.assertEqual(first.size, len(self.archived))
        self.assertEqual(n1_store.read_batch(client, self.batch_id), self.archived)
        self.assertTrue(n1_store.verify_batch(client, self.batch_id, first.sha256))
        self.assertFalse(n1_store.verify_batch(client, self.batch_id, "0" * 64))

        repaired = b'{"repaired":true}'
        second = n1_store.store_batch(client, self.batch_id, repaired)
        self.assertNotEqual(first.version_id, second.version_id)
        self.assertEqual(len(client.objects[(BUCKET, batch_key(self.batch_id))]), 2)
        self.assertEqual(n1_store.read_batch(client, self.batch_id), repaired)
        self.assertEqual(n1_store.read_batch(client, self.batch_id, version_id=first.version_id), self.archived)

    def test_n2_worm_store_manifest_idempotent_and_guard(self) -> None:
        client = FakeClient()
        result = n2_store.store_batch_and_manifest(client, self.batch_id, self.logs, self.archived)
        self.assertEqual(result.node, "n2")
        self.assertEqual(result.object_key, batch_key(self.batch_id))
        self.assertEqual(result.manifest_key, manifest_key(self.batch_id))
        self.assertTrue(result.object_written)
        self.assertTrue(result.manifest_written)
        self.assertEqual(result.object_sha256, hashing.sha256_hex(self.archived))
        self.assertEqual(n2_store.read_batch(client, self.batch_id), self.archived)
        manifest = n2_store.read_manifest(client, self.batch_id)
        expected = manifest_mod.build_manifest(self.batch_id, self.logs, self.archived)
        self.assertEqual(manifest, expected)
        self.assertTrue(n2_store.verify_batch(client, self.batch_id))
        self.assertFalse(n2_store.verify_batch(client, self.batch_id, archived_bytes=b"tampered"))

        again = n2_store.store_batch_and_manifest(client, self.batch_id, self.logs, self.archived)
        self.assertFalse(again.object_written)
        self.assertFalse(again.manifest_written)
        self.assertEqual(len(client.objects[(BUCKET, batch_key(self.batch_id))]), 1)

        with self.assertRaises(WormViolationError):
            n2_store.store_batch_and_manifest(client, self.batch_id, self.logs, b"different")
        self.assertEqual(len(client.objects[(BUCKET, batch_key(self.batch_id))]), 1)

        bad_lock = FakeClient()
        bad_lock.lock_mode = "GOVERNANCE"
        with self.assertRaises(WormViolationError):
            n2_store.store_batch_and_manifest(bad_lock, self.batch_id, self.logs, self.archived)

    def test_n3_worm_store(self) -> None:
        client = FakeClient()
        result = n3_store.store_batch_and_manifest(client, self.batch_id, self.logs, self.archived)
        self.assertEqual(result.node, "n3")
        self.assertTrue(result.object_written and result.manifest_written)
        self.assertEqual(n3_store.read_batch(client, self.batch_id), self.archived)
        self.assertTrue(n3_store.verify_batch(client, self.batch_id))
        again = n3_store.store_batch_and_manifest(client, self.batch_id, self.logs, self.archived)
        self.assertFalse(again.object_written or again.manifest_written)
        with self.assertRaises(WormViolationError):
            n3_store.store_batch_and_manifest(client, self.batch_id, self.logs, b"changed")

    def test_n2_restore_to_n1_writes_new_version_identical(self) -> None:
        n2_client = FakeClient()
        n2_store.store_batch_and_manifest(n2_client, self.batch_id, self.logs, self.archived)
        n1_client = FakeClient()
        corrupt = n1_store.store_batch(n1_client, self.batch_id, b"corrupted bytes")
        self.assertFalse(n1_store.verify_batch(n1_client, self.batch_id, "0" * 64))

        restored = n2_restore.restore_to_n1(n1_client, n2_client, self.batch_id)
        self.assertEqual(restored.batch_id, self.batch_id)
        self.assertEqual(restored.object_key, batch_key(self.batch_id))
        self.assertEqual(restored.sha256, hashing.sha256_hex(self.archived))
        self.assertEqual(restored.size, len(self.archived))
        self.assertNotEqual(restored.version_id, corrupt.version_id)
        self.assertEqual(n1_store.read_batch(n1_client, self.batch_id), self.archived)
        self.assertEqual(len(n1_client.objects[(BUCKET, batch_key(self.batch_id))]), 2)
        self.assertEqual(n2_store.read_batch(n2_client, self.batch_id), self.archived)

    def test_restore_refuses_inconsistent_n2(self) -> None:
        n2_client = FakeClient()
        n2_store.store_batch_and_manifest(n2_client, self.batch_id, self.logs, self.archived)
        n2_client.objects[(BUCKET, batch_key(self.batch_id))] = [b"tampered"]
        with self.assertRaises(ValueError):
            n2_restore.read_bytes_identical(n2_client, self.batch_id)
        n1_client = FakeClient()
        with self.assertRaises(ValueError):
            n2_restore.restore_to_n1(n1_client, n2_client, self.batch_id)
        self.assertEqual(n1_client.objects, {})


if __name__ == "__main__":
    unittest.main()
