"""Proof helpers: Merkle per hklib spec and serialized custody chain writer."""

import asyncio
import sys
import unittest
import uuid
from pathlib import Path
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
try:
    from app import hklib
    from app.config import Settings
    from app.core import db
    from app.services.gateway import proof
    from app.services.hot_database import custody_repo
except ModuleNotFoundError as exc:  # host without DB deps
    raise unittest.SkipTest(str(exc))


def _logs(count: int = 5) -> list[dict]:
    return [{"log_id": f"l{i}", "action": f"a{i}", "status": 200 + i} for i in range(count)]


def _batch(logs: list[dict], batch_id: str | None = None) -> dict:
    return {
        "batch_id": batch_id or str(uuid.uuid4()),
        "created_at": "2026-01-01T12:00:00Z",
        "source_module": "generator-dev",
        "payload_hash": hklib.payload_hash(logs),
        "pow_nonce": 123,
        "logs": logs,
    }


class MerkleAndHashTest(unittest.TestCase):
    def test_merkle_matches_hklib(self) -> None:
        logs = _logs(5)
        leaves = hklib.merkle_leaves(logs)
        root = hklib.merkle_root(leaves)
        computed = proof.compute_merkle(logs)
        self.assertEqual(computed["leaves"], [leaf.hex() for leaf in leaves])
        self.assertEqual(computed["root"], root)
        self.assertEqual(computed["leaf_count"], len(logs))
        for index in range(len(logs)):
            item = proof.merkle_proof(logs, index)
            self.assertEqual(item["leaf_hash"], leaves[index].hex())
            self.assertEqual(item["siblings"], hklib.merkle_proof(leaves, index))
            self.assertEqual(item["root"], root)
            self.assertTrue(item["valid"])
            self.assertTrue(hklib.verify_merkle_proof(item["leaf_hash"], item["siblings"], root))
        with self.assertRaises(IndexError):
            proof.merkle_proof(logs, len(logs))

    def test_custody_hash_matches_hklib(self) -> None:
        logs = _logs(3)
        batch = _batch(logs)
        root = proof.compute_merkle(logs)["root"]
        expected = hklib.custody_hash(
            hklib.GENESIS_HASH,
            batch["batch_id"],
            batch["payload_hash"],
            root,
            batch["created_at"],
            batch["source_module"],
            batch["pow_nonce"],
            6,
        )
        self.assertEqual(proof.custody_hash_for_batch(hklib.GENESIS_HASH, batch, root, 6), expected)
        link = {
            "previous_hash": hklib.GENESIS_HASH,
            "batch_id": batch["batch_id"],
            "payload_hash": batch["payload_hash"],
            "merkle_root": root,
            "created_at": batch["created_at"],
            "source_module": batch["source_module"],
            "pow_nonce": batch["pow_nonce"],
            "pow_difficulty": 6,
        }
        self.assertEqual(proof.custody_hash_for_link(link), expected)
        self.assertEqual(link["previous_hash"], "0" * 64)


class CustodyWriterTest(unittest.TestCase):
    def test_first_link_starts_from_genesis(self) -> None:
        logs = _logs(2)
        batch = _batch(logs)
        root = proof.compute_merkle(logs)["root"]
        with patch.object(proof.custody_repo, "lock_chain", new=AsyncMock()) as lock, \
                patch.object(proof.custody_repo, "get_head_hash", new=AsyncMock(return_value=hklib.GENESIS_HASH)), \
                patch.object(proof.custody_repo, "insert_link", new=AsyncMock(return_value=1)) as insert:
            result = asyncio.run(proof.append_custody_link(object(), batch, "ABCD", 6))
        lock.assert_awaited_once()
        insert.assert_awaited_once()
        kwargs = insert.call_args.kwargs
        self.assertEqual(kwargs["previous_hash"], hklib.GENESIS_HASH)
        self.assertEqual(kwargs["key_fingerprint"], "abcd")
        self.assertEqual(kwargs["merkle_root"], root)
        self.assertEqual(kwargs["event_count"], 2)
        self.assertEqual(kwargs["current_hash"], proof.custody_hash_for_batch(hklib.GENESIS_HASH, batch, root, 6))
        self.assertEqual(result["seq"], 1)
        self.assertEqual(result["previous_hash"], hklib.GENESIS_HASH)
        self.assertEqual(result["current_hash"], kwargs["current_hash"])
        self.assertEqual(result["merkle_root"], root)

    def test_two_links_serialized_in_live_transaction(self) -> None:
        async def run() -> None:
            settings = Settings()
            pool = db.create_pool(settings.db_dsn)
            await db.open_pool(pool)
            try:
                try:
                    async with pool.connection() as conn:
                        async with conn.transaction():
                            head_before = await custody_repo.get_head_hash(conn)
                            batch1 = _batch(_logs(2))
                            batch2 = _batch(_logs(3))
                            link1 = await proof.append_custody_link(
                                conn, batch1, "f" * 64, 6, storage={"n1": {"key": "batches/a.json"}}
                            )
                            link2 = await proof.append_custody_link(conn, batch2, "e" * 64, 8)
                            self.assertEqual(link1["previous_hash"], head_before)
                            self.assertEqual(link2["previous_hash"], link1["current_hash"])
                            row1 = await custody_repo.get_link(conn, batch1["batch_id"])
                            row2 = await custody_repo.get_link(conn, batch2["batch_id"])
                            self.assertEqual(row1["current_hash"], link1["current_hash"])
                            self.assertEqual(row2["previous_hash"], link1["current_hash"])
                            self.assertEqual(proof.custody_hash_for_link(row1), row1["current_hash"])
                            self.assertEqual(proof.custody_hash_for_link(row2), row2["current_hash"])
                            self.assertEqual(row1["storage"], {"n1": {"key": "batches/a.json"}})
                            self.assertEqual(row2["pow_difficulty"], 8)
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
