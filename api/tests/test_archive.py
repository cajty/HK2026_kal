"""Archive pipeline tests: payload encoding, archive manifest, outbox enqueue and N2-down retry."""

from __future__ import annotations

import asyncio
import sys
import types
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

try:  # real MinIO in API image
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

from app import hklib  # noqa: E402
from app.config import Settings  # noqa: E402
from app.core import db, manifest as manifest_mod  # noqa: E402
from app.core.constants import NODES  # noqa: E402
from app.services.gateway import archive  # noqa: E402
from app.services.hot_database import outbox_repo  # noqa: E402
from app.services.n2_storage import store as n2_store  # noqa: E402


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

    def _missing(self) -> S3Error:
        return S3Error("NoSuchKey", "missing", None, None, None, SimpleNamespace(status=404))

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
        versions.append(raw)
        self._counter += 1
        version_id = f"v{self._counter}"
        self.versions[version_id] = (bucket, key, len(versions) - 1)
        return SimpleNamespace(version_id=version_id)

    def get_object(self, bucket, key, version_id=None):
        data = self._resolve(bucket, key, version_id)
        if data is None:
            raise self._missing()
        return FakeHTTPResponse(data)

    def get_object_lock_config(self, bucket):
        return SimpleNamespace(mode="COMPLIANCE", duration=(365, "Days"))


class DownClient:
    def __getattr__(self, name):
        def fail(*args, **kwargs):
            raise ConnectionError("node down")
        return fail


class ArchiveTest(unittest.TestCase):
    def setUp(self) -> None:
        self.batch_id = str(uuid.uuid4())
        self.original_logs = [
            {"log_id": "a", "action": "login", "status": 200},
            {"log_id": "b", "action": "logout", "status": 200},
        ]
        leaves = hklib.merkle_leaves(self.original_logs)
        archive_doc = {
            "batch_id": self.batch_id,
            "created_at": "2026-01-01T12:00:00Z",
            "source_module": "generator-dev",
            "payload_hash": hklib.payload_hash(self.original_logs),
            "merkle_root": hklib.merkle_root(leaves),
            "logs": [
                {
                    "log_id": event["log_id"],
                    "leaf_index": index,
                    "leaf_hash": leaf.hex(),
                    "content_masked": "ok",
                }
                for index, (event, leaf) in enumerate(zip(self.original_logs, leaves))
            ],
        }
        self.archived_bytes = hklib.canonical_json(archive_doc)

    def test_payload_encoding_and_manifest_from_archive(self) -> None:
        encoded = archive.encode_archive_payload(self.archived_bytes)
        self.assertEqual(archive.decode_archive_payload(encoded), self.archived_bytes)
        manifest = archive.manifest_from_archive(self.archived_bytes)
        expected = manifest_mod.build_manifest(self.batch_id, self.original_logs, self.archived_bytes)
        self.assertEqual(manifest, expected)
        self.assertTrue(manifest_mod.verify_manifest(manifest, self.archived_bytes))

    def test_n2_down_keeps_batch_pending_and_retries_other_nodes(self) -> None:
        n1, n2, n3 = FakeClient(), DownClient(), FakeClient()
        clients = {"n1": n1, "n2": n2, "n3": n3}
        payload = {
            "archive_z": archive.encode_archive_payload(self.archived_bytes),
            "remaining": list(NODES),
            "completed": {},
        }
        completed, remaining, errors = archive.process_archive_job_data(
            clients, self.batch_id, payload
        )
        self.assertEqual(remaining, ["n2"])
        self.assertEqual(set(completed), {"n1", "n3"})
        self.assertTrue(any(error.startswith("n2:") for error in errors))
        # retry with N2 back up, only pending node remains
        n2_back = FakeClient()
        clients["n2"] = n2_back
        payload2 = {
            "archive_z": payload["archive_z"],
            "remaining": remaining,
            "completed": completed,
        }
        completed2, remaining2, errors2 = archive.process_archive_job_data(
            clients, self.batch_id, payload2
        )
        self.assertEqual(remaining2, [])
        self.assertEqual(errors2, [])
        self.assertEqual(set(completed2), {"n1", "n2", "n3"})
        self.assertTrue(n2_store.verify_batch(n2_back, self.batch_id))

    def test_enqueue_archive_job_in_db(self) -> None:
        async def run() -> None:
            settings = Settings()
            pool = db.create_pool(settings.db_dsn)
            await db.open_pool(pool)
            try:
                try:
                    async with pool.connection() as conn:
                        async with conn.transaction():
                            job_id = await archive.enqueue_archive_job(
                                conn, self.batch_id, self.archived_bytes
                            )
                            row = await db.fetch_dict_one(
                                conn,
                                "SELECT id, job_type, batch_id::text AS batch_id, node, "
                                "object_key, payload, status FROM outbox_jobs WHERE id = %s",
                                (job_id,),
                            )
                            self.assertEqual(row["job_type"], "archive")
                            self.assertEqual(row["batch_id"], self.batch_id)
                            self.assertEqual(row["status"], "pending")
                            self.assertEqual(row["payload"]["remaining"], list(NODES))
                            self.assertEqual(
                                archive.decode_archive_payload(row["payload"]["archive_z"]),
                                self.archived_bytes,
                            )
                            raise _Rollback()
                except _Rollback:
                    pass
            finally:
                await db.close_pool(pool)

        class _Rollback(Exception):
            pass

        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
