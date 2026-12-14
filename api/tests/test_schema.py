"""Schema smoke test: 001 tables preserved, 002 outbox_jobs present."""

import asyncio
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
try:
    from app.config import Settings  # noqa: E402
    from app.core import db  # noqa: E402
except ModuleNotFoundError as exc:  # host without DB deps
    raise unittest.SkipTest(str(exc))

BASE_TABLES = {"events", "custody", "rejections", "audit_log", "integrity_incidents", "subject_keys"}
OUTBOX_COLUMNS = {
    "id", "job_type", "node", "batch_id", "object_key", "payload", "status", "attempts",
    "available_at", "locked_at", "locked_by", "last_error", "created_at", "updated_at", "completed_at",
}
OUTBOX_INDEXES = {
    "outbox_jobs_pkey", "outbox_jobs_claim_idx", "outbox_jobs_status_idx",
    "outbox_jobs_node_status_idx", "outbox_jobs_batch_idx", "outbox_jobs_object_idx",
    "outbox_jobs_active_uniq",
}


class SchemaTest(unittest.TestCase):
    def test_migrations_schema(self) -> None:
        async def run() -> None:
            settings = Settings()
            pool = db.create_pool(settings.db_dsn)
            await db.open_pool(pool)
            try:
                tables = {
                    row[0]
                    for row in await db.fetch_all(
                        pool, "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'"
                    )
                }
                self.assertTrue((BASE_TABLES | {"outbox_jobs"}).issubset(tables), tables)
                columns = {
                    row[0]
                    for row in await db.fetch_all(
                        pool,
                        "SELECT column_name FROM information_schema.columns WHERE table_name = 'outbox_jobs'",
                    )
                }
                self.assertTrue(OUTBOX_COLUMNS.issubset(columns), columns)
                indexes = {
                    row[0]
                    for row in await db.fetch_all(
                        pool, "SELECT indexname FROM pg_indexes WHERE tablename = 'outbox_jobs'"
                    )
                }
                self.assertTrue(OUTBOX_INDEXES.issubset(indexes), indexes)
                unique_def = await db.fetch_one(
                    pool,
                    "SELECT indexdef FROM pg_indexes WHERE indexname = 'outbox_jobs_active_uniq'",
                )
                self.assertIn("UNIQUE", unique_def[0])
                self.assertIn("WHERE", unique_def[0])
            finally:
                await db.close_pool(pool)

        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
