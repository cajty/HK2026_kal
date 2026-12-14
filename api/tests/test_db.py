"""DB pool/helper smoke test against the running Hot database."""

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


class DbTest(unittest.TestCase):
    def test_pool_helpers(self) -> None:
        async def run() -> None:
            settings = Settings()
            pool = db.create_pool(settings.db_dsn)
            await db.open_pool(pool)
            try:
                self.assertEqual(await db.fetch_one(pool, "SELECT %s::int", (42,)), (42,))
                self.assertEqual(await db.fetch_all(pool, "SELECT unnest(ARRAY[1, 2])"), [(1,), (2,)])
                async with db.transaction(pool) as conn:
                    cur = await conn.execute("SELECT 'tx'")
                    self.assertEqual(await cur.fetchone(), ("tx",))
            finally:
                await db.close_pool(pool)

        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
