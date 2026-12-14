"""Forensic access control and crypto-erasure tests."""

import asyncio
import base64
import sys
import unittest
import unittest.mock
import uuid
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
try:
    from prometheus_client import REGISTRY

    from app import hklib
    from app.config import Settings
    from app.services.gateway import forensics
except ModuleNotFoundError as exc:
    raise unittest.SkipTest(str(exc))


def _sample(name, labels=None):
    return REGISTRY.get_sample_value(name, labels) or 0.0


class ForensicsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.settings = Settings()
        self.app = SimpleNamespace(state=SimpleNamespace(settings=self.settings, minio={}))
        self.log_id = str(uuid.uuid4())
        self.batch_id = str(uuid.uuid4())
        leaf = "a" * 64
        self.event = {
            "log_id": self.log_id,
            "batch_id": self.batch_id,
            "leaf_index": 0,
            "leaf_hash": leaf,
            "content_masked": "debug: Authorization: Bearer [SECRET:token]",
            "subject_pseudo": "s" * 16,
        }
        self.custody = {
            "batch_id": self.batch_id,
            "source_module": "generator-dev",
            "received_at": datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc),
            "storage": {"n1": {"sha256": "b" * 64}},
            "signature_valid": True,
            "integrity_status": "valid",
            "merkle_root": leaf,
        }
        self.headers = {
            "X-HK-Role": "investigator",
            "X-HK-Case-ID": "CASE-2026-01",
            "X-HK-Reason": "justification suffisamment longue",
        }

    def _run_search(self, headers, *, q=None, limit=100, offset=0, decrypt=False, extra_patches=None):
        async def run():
            audit = AsyncMock(return_value={})
            ctx = [
                patch.object(forensics.events_repo, "fetch_by_log_id", new=AsyncMock(return_value=self.event)),
                patch.object(forensics.custody_repo, "get_link", new=AsyncMock(return_value=self.custody)),
                patch.object(
                    forensics.events_repo,
                    "leaf_hashes_for_batch",
                    new=AsyncMock(return_value=[self.event["leaf_hash"]]),
                ),
                patch.object(forensics, "verify_custody_chain", new=AsyncMock(return_value=True)),
                patch.object(forensics.audit_service, "record_audit", new=audit),
            ]
            if decrypt:
                ctx.extend([
                    patch.object(
                        forensics.subject_keys_repo,
                        "get_key",
                        new=AsyncMock(return_value={"wrapped_key": b"wrapped", "destroyed_at": None}),
                    ),
                    patch.object(forensics, "_load_archive_logs", return_value={
                        self.log_id: {"encrypted_personal": base64.b64encode(b"blob").decode()}
                    }),
                    patch.object(forensics.cleaning, "unwrap_subject_key", return_value=b"k" * 32),
                    patch.object(
                        forensics.cleaning,
                        "decrypt_personal",
                        return_value={"src_ip": "203.0.113.10", "free_text": "masked"},
                    ),
                ])
            if extra_patches:
                ctx.extend(extra_patches)
            for p in ctx:
                p.start()
            try:
                status, body = await forensics.search(
                    object(), self.app, headers=headers, q=q or self.log_id, limit=limit, offset=offset
                )
            finally:
                for p in reversed(ctx):
                    p.stop()
            return status, body, audit

        return asyncio.run(run())

    def test_missing_headers_403_audited(self) -> None:
        before_denied = _sample("hk_forensic_access_total", {"result": "denied"})
        before_reason = _sample("hk_forensic_denials_total", {"reason": "role"})
        status, body, audit = self._run_search({})
        self.assertEqual(status, 403)
        self.assertEqual(body["cause"], "role")
        self.assertEqual(audit.await_args.args[1], "forensic_denied")
        self.assertEqual(audit.await_args.args[2], "denied")
        self.assertEqual(_sample("hk_forensic_access_total", {"result": "denied"}) - before_denied, 1.0)
        self.assertEqual(_sample("hk_forensic_denials_total", {"reason": "role"}) - before_reason, 1.0)

        for missing, reason in (
            ("X-HK-Role", "role"),
            ("X-HK-Case-ID", "case"),
            ("X-HK-Reason", "reason"),
        ):
            headers = dict(self.headers)
            headers.pop(missing)
            status, body, _ = self._run_search(headers)
            self.assertEqual((status, body["cause"]), (403, reason))

    def test_single_approval_is_refused(self) -> None:
        headers = dict(self.headers, **{"X-HK-Approval-A": self.settings.approval_a})
        status, body, audit = self._run_search(headers)
        self.assertEqual(status, 403)
        self.assertEqual(body["cause"], "approval")
        self.assertEqual(audit.await_args.args[1], "forensic_denied")

    def test_mass_export_refused(self) -> None:
        before = _sample("hk_forensic_denials_total", {"reason": "export"})
        status, body, _ = self._run_search(self.headers, limit=500)
        self.assertEqual(status, 429)
        self.assertEqual(body["cause"], "export")
        self.assertEqual(_sample("hk_forensic_denials_total", {"reason": "export"}) - before, 1.0)

    def test_masked_proof_shape_and_audit(self) -> None:
        status, body, audit = self._run_search(self.headers)
        self.assertEqual(status, 200)
        self.assertEqual(body["query"], self.log_id)
        self.assertIn("log", body)
        self.assertIn("merkle_proof", body)
        self.assertIn("custody", body)
        self.assertEqual(body["log"]["log_id"], self.log_id)
        self.assertEqual(body["log"]["content"], self.event["content_masked"])
        self.assertTrue(body["merkle_proof"]["valid"])
        self.assertTrue(body["custody"]["signature_valid"])
        self.assertTrue(body["custody"]["chain_valid"])
        self.assertEqual(body["custody"]["storage_nodes"], ["n1"])
        self.assertTrue(body["masked"])
        self.assertFalse(body["decrypted"])
        self.assertEqual(audit.await_args.args[1], "forensic_search")
        self.assertEqual(audit.await_args.args[2], "allowed")

    def test_both_approvals_decrypt_and_audit(self) -> None:
        headers = dict(
            self.headers,
            **{
                "X-HK-Approval-A": self.settings.approval_a,
                "X-HK-Approval-B": self.settings.approval_b,
            },
        )
        status, body, audit = self._run_search(headers, decrypt=True)
        self.assertEqual(status, 200)
        self.assertFalse(body["masked"])
        self.assertTrue(body["decrypted"])
        self.assertIn("203.0.113.10", body["log"]["content"])
        actions = [(c.args[1], c.args[2]) for c in audit.await_args_list]
        self.assertEqual(actions, [("forensic_search", "allowed"), ("forensic_decrypt", "allowed")])


class PrivacyEraseTest(unittest.TestCase):
    def setUp(self) -> None:
        self.settings = Settings()
        self.app = SimpleNamespace(state=SimpleNamespace(settings=self.settings))
        self.subject_id = "person-test-42"
        self.pseudo = hklib.pseudonym(self.settings.hmac_key, self.subject_id)
        self.headers = {
            "Authorization": f"Bearer {self.settings.jury_token}",
            "X-HK-Approval-A": self.settings.approval_a,
            "X-HK-Approval-B": self.settings.approval_b,
        }

    def test_erase_requires_jury_and_both_approvals(self) -> None:
        from app.services.gateway import privacy, audit as audit_service

        before_failed = _sample("hk_privacy_erasure_total", {"result": "failed"})

        async def run(headers):
            with patch.object(audit_service, "record_audit", new=AsyncMock(return_value={})) as audit:
                status, body = await privacy.erase(
                    object(), self.app, subject_id=self.subject_id, headers=headers
                )
            return status, body, audit

        status, body, audit = asyncio.run(run({}))
        self.assertEqual((status, body["cause"]), (403, "auth"))
        self.assertEqual((audit.await_args.args[1], audit.await_args.args[2]), ("erase", "failed"))

        no_b = dict(self.headers)
        no_b.pop("X-HK-Approval-B")
        status, body, _ = asyncio.run(run(no_b))
        self.assertEqual((status, body["cause"]), (403, "approval"))
        self.assertEqual(
            _sample("hk_privacy_erasure_total", {"result": "failed"}) - before_failed, 2.0
        )

    def test_erase_destroys_key_and_audits_without_personal_data(self) -> None:
        from app.services.gateway import privacy, audit as audit_service

        before_ok = _sample("hk_privacy_erasure_total", {"result": "success"})
        destroyed_at = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

        async def run():
            audit = AsyncMock(return_value={})
            with patch.object(
                privacy.subject_keys_repo, "get_key", new=AsyncMock(side_effect=[
                    {"wrapped_key": b"wrapped-key-bytes", "destroyed_at": None},
                    {"wrapped_key": None, "destroyed_at": destroyed_at},
                ])
            ), patch.object(
                privacy.subject_keys_repo, "destroy_key", new=AsyncMock(return_value=True)
            ) as destroy, patch.object(
                privacy, "_refresh_privacy_metrics", new=AsyncMock()
            ), patch.object(audit_service, "record_audit", new=audit):
                status, body = await privacy.erase(
                    object(), self.app, subject_id=self.subject_id, headers=self.headers
                )
            return status, body, destroy, audit

        status, body, destroy, audit = asyncio.run(run())
        self.assertEqual(status, 200)
        self.assertTrue(body["erased"])
        self.assertEqual(body["subject_pseudo"], self.pseudo)
        destroy.assert_awaited_once_with(unittest.mock.ANY, self.pseudo)
        details = audit.await_args.kwargs["details"]
        self.assertEqual(details["subject_pseudo"], self.pseudo)
        self.assertEqual(len(details["reference"]), 16)
        self.assertNotIn(self.subject_id, str(details))
        self.assertEqual(audit.await_args.args[1], "erase")
        self.assertEqual(audit.await_args.args[2], "success")
        self.assertEqual(
            _sample("hk_privacy_erasure_total", {"result": "success"}) - before_ok, 1.0
        )

    def test_status_reports_only_erased_flag(self) -> None:
        from app.services.gateway import privacy

        async def run(row):
            with patch.object(
                privacy.subject_keys_repo, "get_status", new=AsyncMock(return_value=row)
            ):
                return await privacy.status(object(), self.app, subject_id=self.subject_id)

        status, body = asyncio.run(run({"erased": True, "has_wrapped_key": False, "destroyed_at": datetime.now(timezone.utc)}))
        self.assertEqual((status, body), (200, {"status": "erased", "erased": True}))
        status, body = asyncio.run(run({"erased": False, "has_wrapped_key": True, "destroyed_at": None}))
        self.assertEqual((status, body), (200, {"status": "active", "erased": False}))
        status, body = asyncio.run(run(None))
        self.assertEqual((status, body), (200, {"status": "unknown", "erased": False}))


if __name__ == "__main__":
    unittest.main()
