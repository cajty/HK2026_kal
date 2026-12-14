"""Audit service + GET /audit/access tests."""

import asyncio
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
try:
    from app.config import Settings
    from app.core import db
    from app.services.gateway import audit as audit_service
except ModuleNotFoundError as exc:  # host without API deps
    raise unittest.SkipTest(str(exc))


def _sample(name: str, labels: dict[str, str] | None = None) -> float:
    from prometheus_client import REGISTRY

    return REGISTRY.get_sample_value(name, labels) or 0.0


class AuditServiceTest(unittest.TestCase):
    def test_record_audit_sanitizes_details_and_updates_metrics(self) -> None:
        async def run() -> None:
            appended = {"seq": 1, "at": "2026-01-01T12:00:00Z", "action": "forensic_search", "result": "allowed"}
            before_entries = _sample("hk_audit_entries_total", {"action": "forensic_search", "result": "allowed"})
            with patch.object(audit_service.audit_repo, "append_audit", new=AsyncMock(return_value=appended)) as append, \
                    patch.object(audit_service.audit_repo, "verify_audit_chain", new=AsyncMock(return_value=True)):
                row = await audit_service.record_audit(
                    object(),
                    "forensic_search",
                    "allowed",
                    role="investigator",
                    case_id="CASE-1",
                    reason="justification assez longue",
                    details={"count": 2, "subject_id": "person-1", "src_ip": "203.0.113.9"},
                )
            self.assertEqual(row, appended)
            kwargs = append.await_args.kwargs
            self.assertEqual(kwargs["action"], "forensic_search")
            self.assertEqual(kwargs["result"], "allowed")
            self.assertEqual(kwargs["details"], {"count": 2, "subject_id": "[REDACTED]", "src_ip": "[REDACTED]"})
            self.assertEqual(
                _sample("hk_audit_entries_total", {"action": "forensic_search", "result": "allowed"})
                - before_entries,
                1.0,
            )
            self.assertEqual(_sample("hk_chain_valid", {"chain": "audit"}), 1.0)

        asyncio.run(run())

    def test_list_access_denied_without_role_is_audited(self) -> None:
        async def run() -> None:
            before_access = _sample("hk_forensic_access_total", {"result": "denied"})
            before_reason = _sample("hk_forensic_denials_total", {"reason": "role"})
            with patch.object(audit_service.audit_repo, "append_audit", new=AsyncMock(return_value={})) as append, \
                    patch.object(audit_service.audit_repo, "verify_audit_chain", new=AsyncMock(return_value=True)):
                status, body = await audit_service.list_access(object(), headers={})
            self.assertEqual(status, 403)
            self.assertEqual(body["cause"], "role")
            self.assertEqual(append.await_args.kwargs["action"], "audit_access")
            self.assertEqual(append.await_args.kwargs["result"], "denied")
            self.assertEqual(
                _sample("hk_forensic_access_total", {"result": "denied"}) - before_access, 1.0
            )
            self.assertEqual(
                _sample("hk_forensic_denials_total", {"reason": "role"}) - before_reason, 1.0
            )

        asyncio.run(run())

    def test_list_access_filters_paginates_and_serializes(self) -> None:
        async def run() -> None:
            row = {
                "seq": 7,
                "at": datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc),
                "action": "forensic_search",
                "role": "investigator",
                "case_id": "CASE-1",
                "reason": "justification assez longue",
                "result": "allowed",
                "details": {"count": 1},
                "previous_hash": "0" * 64,
                "current_hash": "a" * 64,
            }
            before_allowed = _sample("hk_forensic_access_total", {"result": "allowed"})
            with patch.object(audit_service.audit_repo, "list_audit", new=AsyncMock(return_value=[row])) as list_mock, \
                    patch.object(audit_service.audit_repo, "count_audit", new=AsyncMock(return_value=42)), \
                    patch.object(audit_service.audit_repo, "append_audit", new=AsyncMock(return_value={})) as append, \
                    patch.object(audit_service.audit_repo, "verify_audit_chain", new=AsyncMock(return_value=True)):
                status, body = await audit_service.list_access(
                    object(),
                    headers={"x-hk-role": "Investigator"},
                    action="forensic_search",
                    result="allowed",
                    limit=500,
                    offset=-3,
                )
            self.assertEqual(status, 200)
            list_kwargs = list_mock.await_args.kwargs
            self.assertEqual(list_kwargs["action"], "forensic_search")
            self.assertEqual(list_kwargs["result"], "allowed")
            self.assertEqual(list_kwargs["limit"], 100)
            self.assertEqual(list_kwargs["offset"], 0)
            self.assertEqual(body["entries"][0]["at"], "2026-01-01T12:00:00Z")
            self.assertEqual(body["entries"][0]["seq"], 7)
            self.assertEqual(
                body["pagination"], {"limit": 100, "offset": 0, "total": 42, "count": 1}
            )
            self.assertTrue(body["chain_valid"])
            self.assertEqual(append.await_args.kwargs["action"], "audit_access")
            self.assertEqual(append.await_args.kwargs["result"], "allowed")
            self.assertEqual(
                _sample("hk_forensic_access_total", {"result": "allowed"}) - before_allowed, 1.0
            )

        asyncio.run(run())


class AuditDbTest(unittest.TestCase):
    def test_live_append_list_and_rollback(self) -> None:
        async def run() -> None:
            settings = Settings()
            pool = db.create_pool(settings.db_dsn)
            await db.open_pool(pool)
            try:
                try:
                    async with pool.connection() as conn:
                        async with conn.transaction():
                            row = await audit_service.record_audit(
                                conn,
                                "test_audit_event",
                                "allowed",
                                role="investigator",
                                details={"count": 1, "actor": "secret-actor"},
                            )
                            self.assertEqual(row["details"]["actor"], "[REDACTED]")
                            status, body = await audit_service.list_access(
                                conn,
                                headers={"X-HK-Role": "investigator"},
                                action="test_audit_event",
                                limit=10,
                            )
                            self.assertEqual(status, 200)
                            self.assertTrue(any(e["seq"] == row["seq"] for e in body["entries"]))
                            self.assertTrue(body["chain_valid"])
                            denied_status, denied_body = await audit_service.list_access(conn, headers={})
                            self.assertEqual((denied_status, denied_body["cause"]), (403, "role"))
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
