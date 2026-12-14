"""Replication metrics: writes on node outcomes, pending and lag gauges from outbox."""

import asyncio
import sys
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
try:
    from prometheus_client import REGISTRY

    from app.config import Settings
    from app.core import db
    from app.services.gateway import archive
    from app.services.hot_database import outbox_repo
except ModuleNotFoundError as exc:
    raise unittest.SkipTest(str(exc))


def _sample(name, labels=None):
    return REGISTRY.get_sample_value(name, labels) or 0.0


class ReplicationMetricsTest(unittest.TestCase):
    def test_pending_and_lag_gauges_from_transaction(self) -> None:
        async def run() -> None:
            settings = Settings()
            pool = db.create_pool(settings.db_dsn)
            await db.open_pool(pool)
            try:
                try:
                    async with pool.connection() as conn:
                        async with conn.transaction():
                            await outbox_repo.enqueue(
                                conn,
                                job_type="archive",
                                object_key=f"batches/{uuid.uuid4()}.json",
                                node="",
                                payload={"remaining": ["n2"], "completed": {}, "archive_z": "eA=="},
                            )
                            snapshot = await archive.refresh_archive_metrics(conn)
                            self.assertGreaterEqual(snapshot["n2"]["pending"], 1)
                            self.assertGreaterEqual(snapshot["n2"]["lag_seconds"], 0.0)
                            self.assertGreaterEqual(
                                _sample("hk_replication_pending_objects", {"node": "n2"}), 1.0
                            )
                            lag = _sample("hk_replication_lag_seconds", {"node": "n2"})
                            self.assertGreaterEqual(lag, 0.0)
                            raise _Rollback()
                except _Rollback:
                    pass
            finally:
                await db.close_pool(pool)

        class _Rollback(Exception):
            pass

        asyncio.run(run())

    def test_writes_metric_on_success_and_failure(self) -> None:
        async def run() -> None:
            from app import hklib
            from app.services.gateway import archive as archive_mod

            class FakeClient:
                def __init__(self):
                    self.docs = {}
                def get_object_lock_config(self, bucket):
                    return type("Cfg", (), {"mode": "COMPLIANCE", "duration": (365, "Days")})()
                def stat_object(self, bucket, key, version_id=None):
                    from minio.error import S3Error
                    from types import SimpleNamespace
                    raise S3Error("NoSuchKey", "missing", None, None, None, SimpleNamespace(status=404))
                def put_object(self, bucket, key, data, length, content_type="", metadata=None):
                    self.docs[(bucket, key)] = data.read()
                    return type("R", (), {"version_id": "v1"})()
                def get_object(self, bucket, key, version_id=None):
                    raise AssertionError

            class Down:
                def __getattr__(self, name):
                    def fail(*args, **kwargs):
                        raise ConnectionError("down")
                    return fail

            batch_id = str(uuid.uuid4())
            logs = [{"log_id": "a", "action": "x", "status": 200}]
            leaves = hklib.merkle_leaves(logs)
            doc = {
                "batch_id": batch_id,
                "created_at": "2026-01-01T12:00:00Z",
                "source_module": "gen",
                "payload_hash": hklib.payload_hash(logs),
                "merkle_root": hklib.merkle_root(leaves),
                "logs": [{"leaf_hash": leaves[0].hex(), "leaf_index": 0}],
            }
            archived = hklib.canonical_json(doc)
            payload = {
                "archive_z": archive_mod.encode_archive_payload(archived),
                "remaining": ["n1", "n2", "n3"],
                "completed": {},
            }
            before_ok = _sample("hk_replication_writes_total", {"node": "n1", "result": "ok"})
            before_fail = _sample("hk_replication_writes_total", {"node": "n2", "result": "failed"})
            completed, remaining, errors = archive_mod.process_archive_job_data(
                {"n1": FakeClient(), "n2": Down(), "n3": FakeClient()}, batch_id, payload
            )
            self.assertEqual(remaining, ["n2"])
            self.assertEqual(_sample("hk_replication_writes_total", {"node": "n1", "result": "ok"}) - before_ok, 1.0)
            self.assertEqual(
                _sample("hk_replication_writes_total", {"node": "n2", "result": "failed"}) - before_fail, 1.0
            )

        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
