"""GET /storage/status service test against live Hot + MinIO nodes."""

import asyncio
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
try:
    from app.config import Settings
    from app.core import db
    from app.core.storage import create_clients
    from app.services.gateway import storage as storage_service
except ModuleNotFoundError as exc:
    raise unittest.SkipTest(str(exc))


class StorageStatusTest(unittest.TestCase):
    def test_schema_shape_live_nodes(self) -> None:
        async def run() -> None:
            settings = Settings()
            pool = db.create_pool(settings.db_dsn)
            await db.open_pool(pool)
            app = SimpleNamespace(state=SimpleNamespace(
                settings=settings,
                db=pool,
                minio=create_clients(settings.minio_user, settings.minio_password),
            ))
            try:
                body = await storage_service.storage_status(app)
            finally:
                await db.close_pool(pool)

            self.assertIn("timestamp", body)
            self.assertIsInstance(body["timestamp"], str)
            self.assertTrue(body["timestamp"].endswith("Z"))
            self.assertEqual(set(body["nodes"]), {"n1", "n2", "n3"})
            for node, stats in body["nodes"].items():
                self.assertIsInstance(stats["healthy"], bool, node)
                self.assertIsInstance(stats["object_count"], int, node)
                self.assertGreaterEqual(stats["object_count"], 0)
                self.assertIsInstance(stats["size_bytes"], int, node)
                self.assertGreaterEqual(stats["size_bytes"], 0)
                self.assertIsInstance(stats["replication_lag_seconds"], (int, float), node)
                self.assertGreaterEqual(stats["replication_lag_seconds"], 0)
                if node in ("n2", "n3"):
                    self.assertIn(stats["object_lock_mode"], ("COMPLIANCE", None))
                else:
                    self.assertIsNone(stats["object_lock_mode"])
            self.assertTrue(body["nodes"]["n1"]["healthy"])

        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
