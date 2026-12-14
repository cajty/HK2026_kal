"""Repo smoke tests against Hot DB, all inside a rolled-back transaction."""

import asyncio
import sys
import unittest
import uuid
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
try:
    from app.config import Settings  # noqa: E402
    from app.core import db  # noqa: E402
    from app.services.hot_database import (  # noqa: E402
        audit_repo,
        custody_repo,
        events_repo,
        integrity_repo,
        outbox_repo,
        rejections_repo,
        subject_keys_repo,
    )
except ModuleNotFoundError as exc:  # host without DB deps
    raise unittest.SkipTest(str(exc))


class _Rollback(Exception):
    pass


class ReposTest(unittest.TestCase):
    def test_all_repos_in_transaction(self) -> None:
        async def run() -> None:
            settings = Settings()
            pool = db.create_pool(settings.db_dsn)
            await db.open_pool(pool)
            try:
                try:
                    async with pool.connection() as conn:
                        async with conn.transaction():
                            await self._exercise(conn)
                            raise _Rollback()
                except _Rollback:
                    pass
            finally:
                await db.close_pool(pool)

        asyncio.run(run())

    async def _exercise(self, conn) -> None:
        batch_id = str(uuid.uuid4())
        log_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc)

        # events
        leaf = "a" * 64
        count = await events_repo.insert_events(conn, batch_id, [{
            "log_id": log_id,
            "event_ts": now,
            "source_type": "http",
            "source_node": "gen",
            "src_ip_pseudo": "p" * 16,
            "dst_ip_pseudo": "q" * 16,
            "subject_pseudo": "s" * 16,
            "actor_pseudo": "t" * 16,
            "action": "login",
            "status": 200,
            "event_type": "normal",
            "content_masked": "ok",
            "leaf_index": 0,
            "leaf_hash": leaf,
        }])
        self.assertEqual(count, 1)
        fetched = await events_repo.fetch_batch(conn, batch_id)
        self.assertEqual(len(fetched), 1)
        self.assertEqual(fetched[0]["leaf_hash"], leaf)
        self.assertIsNotNone(await events_repo.fetch_by_log_id(conn, log_id))

        # custody
        self.assertFalse(await custody_repo.batch_exists(conn, batch_id))
        await custody_repo.lock_chain(conn)
        head = await custody_repo.get_head_hash(conn)
        await custody_repo.insert_link(
            conn,
            batch_id=batch_id,
            source_module="gen",
            key_fingerprint="f" * 64,
            created_at=now.isoformat().replace("+00:00", "Z"),
            event_count=1,
            payload_hash="h" * 64,
            merkle_root="r" * 64,
            previous_hash=head,
            current_hash="c" * 64,
            signature_valid=True,
            pow_nonce=7,
            pow_difficulty=6,
        )
        self.assertTrue(await custody_repo.batch_exists(conn, batch_id))
        link = await custody_repo.get_link(conn, batch_id)
        self.assertEqual(link["batch_id"], batch_id)
        storage = await custody_repo.merge_storage(conn, batch_id, {"n1": {"key": "batches/x.json"}})
        self.assertIn("n1", storage)
        self.assertTrue(await custody_repo.set_integrity_status(conn, batch_id, "valid", verified_at=now))
        self.assertEqual((await custody_repo.get_link(conn, batch_id))["integrity_status"], "valid")
        with self.assertRaises(ValueError):
            await custody_repo.set_integrity_status(conn, batch_id, "bogus")
        self.assertGreaterEqual(len(await custody_repo.list_recent_links(conn, 5)), 1)

        # rejections
        rej_id = await rejections_repo.insert_rejection(
            conn, batch_id=batch_id, sender_pseudo="a" * 16, cause="pow", http_code=429
        )
        self.assertGreater(rej_id, 0)
        recent_rej = await rejections_repo.list_recent(conn, 5)
        self.assertTrue(any(r["id"] == rej_id for r in recent_rej))
        self.assertGreaterEqual(await rejections_repo.count_rejections(conn), 1)

        # subject_keys
        pseudo = "subject-" + uuid.uuid4().hex[:8]
        self.assertTrue(await subject_keys_repo.create_if_absent(conn, pseudo, b"wrapped"))
        self.assertFalse(await subject_keys_repo.create_if_absent(conn, pseudo, b"wrapped2"))
        self.assertEqual((await subject_keys_repo.get_key(conn, pseudo))["wrapped_key"], b"wrapped")
        status = await subject_keys_repo.get_status(conn, pseudo)
        self.assertEqual((status["erased"], status["has_wrapped_key"]), (False, True))
        self.assertTrue(await subject_keys_repo.destroy_key(conn, pseudo))
        self.assertFalse(await subject_keys_repo.destroy_key(conn, pseudo))
        status = await subject_keys_repo.get_status(conn, pseudo)
        self.assertEqual((status["erased"], status["has_wrapped_key"]), (True, False))
        self.assertIsNone(await subject_keys_repo.get_status(conn, "missing-" + pseudo))

        # integrity incidents
        incident_id = await integrity_repo.create_incident(
            conn, batch_id=batch_id, node="n1", object_key="batches/x.json",
            expected_sha256="e" * 64, found_sha256="z" * 64,
        )
        self.assertTrue(any(i["id"] == incident_id for i in await integrity_repo.list_open(conn)))
        self.assertTrue(await integrity_repo.close_incident(conn, incident_id))
        self.assertFalse(await integrity_repo.close_incident(conn, incident_id))
        self.assertEqual((await integrity_repo.get_incident(conn, incident_id))["status"], "restored")

        # outbox jobs
        job_id = await outbox_repo.enqueue(
            conn, job_type="archive", node="n1", batch_id=batch_id, object_key="batches/o.json"
        )
        self.assertEqual(
            await outbox_repo.enqueue(
                conn, job_type="archive", node="n1", batch_id=batch_id, object_key="batches/o.json"
            ),
            job_id,
        )
        claimed = await outbox_repo.claim_pending(conn, worker="test", limit=1, job_types=["archive"])
        self.assertEqual(len(claimed), 1)
        self.assertEqual(claimed[0]["id"], job_id)
        self.assertEqual(claimed[0]["attempts"], 1)
        self.assertTrue(await outbox_repo.reschedule_job(conn, job_id, error="n2 down", delay_s=0))
        self.assertFalse(await outbox_repo.reschedule_job(conn, job_id, error="not running", delay_s=0))
        claimed_again = await outbox_repo.claim_pending(conn, worker="test", limit=1, job_types=["archive"])
        self.assertEqual(claimed_again[0]["id"], job_id)
        self.assertEqual(claimed_again[0]["attempts"], 2)
        self.assertTrue(await outbox_repo.mark_done(conn, job_id))
        self.assertFalse(await outbox_repo.mark_done(conn, job_id))
        await outbox_repo.enqueue(
            conn, job_type="archive", node="n2", batch_id=batch_id, object_key="batches/o.json"
        )
        self.assertGreaterEqual(await outbox_repo.pending_count(conn, "n2"), 1)
        self.assertGreaterEqual(len(await outbox_repo.list_jobs(conn, node="n2")), 1)
        await outbox_repo.release_stale(conn, older_than_s=0)

        # audit chain
        first = await audit_repo.append_audit(
            conn, action="forensic_denied", result="denied", reason="role", details={"x": 1}
        )
        second = await audit_repo.append_audit(
            conn, action="forensic_search", result="allowed", role="investigator",
            case_id="CASE-1", reason="justification assez longue", details={"count": 2},
        )
        self.assertEqual(second["previous_hash"], first["current_hash"])
        self.assertTrue(await audit_repo.verify_audit_chain(conn))
        listed = await audit_repo.list_audit(conn, action="forensic_search", limit=5)
        self.assertEqual(listed[0]["seq"], second["seq"])
        await conn.execute(
            "UPDATE audit_log SET current_hash = %s WHERE seq = %s", ("0" * 64, second["seq"])
        )
        self.assertFalse(await audit_repo.verify_audit_chain(conn))


if __name__ == "__main__":
    unittest.main()
