"""Corruption detection and automatic repair tests (verifier core)."""

from __future__ import annotations

import asyncio
import sys
import types
import unittest
import unittest.mock
import uuid
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
try:
    from minio.error import S3Error  # type: ignore
except ModuleNotFoundError:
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
from app.core import db, hashing  # noqa: E402
from app.services.gateway import integrity  # noqa: E402
from app.services.n1_storage import store as n1_store  # noqa: E402
from app.services.n2_storage import store as n2_store  # noqa: E402
from app.services.n3_storage import store as n3_store  # noqa: E402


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


class IntegrityVerifierTest(unittest.TestCase):
    def setUp(self) -> None:
        self.batch_id = str(uuid.uuid4())
        self.logs = [{"log_id": "a", "action": "login", "status": 200}]
        leaves = hklib.merkle_leaves(self.logs)
        doc = {
            "batch_id": self.batch_id,
            "created_at": "2026-01-01T12:00:00Z",
            "source_module": "gen",
            "payload_hash": hklib.payload_hash(self.logs),
            "merkle_root": hklib.merkle_root(leaves),
            "logs": [{"leaf_hash": leaves[0].hex(), "leaf_index": 0}],
        }
        self.archived = hklib.canonical_json(doc)
        self.sha = hashing.sha256_hex(self.archived)

    def _clients(self):
        n1, n2, n3 = FakeClient(), FakeClient(), FakeClient()
        n1_store.store_batch(n1, self.batch_id, self.archived)
        n2_store.store_batch_and_manifest(n2, self.batch_id, self.logs, self.archived)
        n3_store.store_batch_and_manifest(n3, self.batch_id, self.logs, self.archived)
        return {"n1": n1, "n2": n2, "n3": n3}

    def test_valid_object_and_tamper_detection(self) -> None:
        clients = self._clients()
        link = {"batch_id": self.batch_id, "storage": {"n2": {"sha256": self.sha}}}
        result = integrity.verify_link_sync(clients, link)
        self.assertTrue(result["ok"])
        self.assertEqual(result["expected_sha256"], self.sha)
        self.assertEqual(result["found_sha256"], self.sha)

        key = ("logs", n1_store.batch_key(self.batch_id))
        clients["n1"].objects[key][-1] = clients["n1"].objects[key][-1] + b" "
        tampered = integrity.verify_link_sync(clients, link)
        self.assertFalse(tampered["ok"])
        self.assertEqual(tampered["expected_sha256"], self.sha)
        self.assertNotEqual(tampered["found_sha256"], self.sha)

    def test_expected_hash_from_n2_manifest_or_refused(self) -> None:
        clients = self._clients()
        link = {"batch_id": self.batch_id, "storage": {}}
        result = integrity.verify_link_sync(clients, link)
        self.assertTrue(result["ok"])
        self.assertEqual(result["expected_sha256"], self.sha)

        only_n1 = {"batch_id": self.batch_id, "storage": {"n1": {"sha256": self.sha}}}
        no_n2 = {"n1": clients["n1"]}
        refused = integrity.verify_link_sync(no_n2, only_n1)
        self.assertFalse(refused["ok"])
        self.assertEqual(refused["error"], "expected_hash_missing")

    def test_verify_links_parallel_results(self) -> None:
        clients = self._clients()
        links = [
            {"batch_id": self.batch_id, "storage": {"n2": {"sha256": self.sha}}},
            {"batch_id": str(uuid.uuid4()), "storage": {"n2": {"sha256": self.sha}}},
        ]
        results = asyncio.run(integrity.verify_links(clients, links))
        self.assertTrue(results[0]["ok"])
        self.assertFalse(results[1]["ok"])
        self.assertIsNotNone(results[1]["error"])


class FakeTx:
    async def __aenter__(self):
        return None

    async def __aexit__(self, exc_type, exc, tb):
        return False


class FakeConn:
    def transaction(self):
        return FakeTx()


class FakeConnCtx:
    async def __aenter__(self):
        return FakeConn()

    async def __aexit__(self, exc_type, exc, tb):
        return False


class FakeDB:
    def connection(self, timeout=2):
        return FakeConnCtx()


class MismatchRepairTest(unittest.TestCase):
    def test_mismatch_records_incident_restores_and_closes(self) -> None:
        from unittest.mock import AsyncMock, patch

        from prometheus_client import REGISTRY

        from app.core.metrics import metrics
        from app.services.gateway import audit as audit_service

        result = {
            "batch_id": str(uuid.uuid4()),
            "object_key": "batches/x.json",
            "expected_sha256": "a" * 64,
            "found_sha256": "b" * 64,
            "ok": False,
            "error": None,
        }
        app = SimpleNamespace(state=SimpleNamespace(db=FakeDB(), minio={"n1": object(), "n2": object()}))
        restored = SimpleNamespace(object_key=result["object_key"], version_id="v-restored", sha256="a" * 64, size=10)
        before_inc = REGISTRY.get_sample_value("hk_integrity_incidents_total") or 0.0
        before_rest = REGISTRY.get_sample_value("hk_restorations_total", {"source": "n2", "target": "n1"}) or 0.0

        async def run():
            with patch.object(integrity.integrity_repo, "create_incident", new=AsyncMock(return_value=7)), \
                    patch.object(integrity.integrity_repo, "close_incident", new=AsyncMock(return_value=True)) as close, \
                    patch.object(integrity.custody_repo, "set_integrity_status", new=AsyncMock(return_value=True)) as set_status, \
                    patch.object(integrity.custody_repo, "merge_storage", new=AsyncMock(return_value={})) as merge, \
                    patch.object(audit_service, "record_audit", new=AsyncMock(return_value={})) as audit, \
                    patch.object(integrity.n2_restore, "restore_to_n1", return_value=restored):
                outcome = await integrity.handle_mismatch(app, result)
            return outcome, close, set_status, merge, audit

        outcome, close, set_status, merge, audit = asyncio.run(run())
        self.assertTrue(outcome["restored"])
        self.assertEqual(outcome["incident_id"], 7)
        close.assert_awaited_once_with(unittest.mock.ANY, 7, status="restored")
        statuses = [call.args[2] for call in set_status.await_args_list]
        self.assertEqual(statuses, ["corrupt", "restored"])
        self.assertIn("n1", merge.await_args.args[2])
        self.assertEqual(merge.await_args.args[2]["n1"]["version_id"], "v-restored")
        actions = [(call.args[1], call.args[2]) for call in audit.await_args_list]
        self.assertEqual(actions, [("integrity_incident", "failed"), ("restore", "success")])
        self.assertEqual((REGISTRY.get_sample_value("hk_integrity_incidents_total") or 0.0) - before_inc, 1.0)
        self.assertEqual(
            (REGISTRY.get_sample_value("hk_restorations_total", {"source": "n2", "target": "n1"}) or 0.0)
            - before_rest,
            1.0,
        )

    def test_restore_failure_keeps_incident_open_and_audits_failure(self) -> None:
        from unittest.mock import AsyncMock, patch

        from app.services.gateway import audit as audit_service

        result = {
            "batch_id": str(uuid.uuid4()),
            "object_key": "batches/x.json",
            "expected_sha256": "a" * 64,
            "found_sha256": "b" * 64,
            "ok": False,
            "error": None,
        }
        app = SimpleNamespace(state=SimpleNamespace(db=FakeDB(), minio={"n1": object(), "n2": object()}))

        async def run():
            with patch.object(integrity.integrity_repo, "create_incident", new=AsyncMock(return_value=8)), \
                    patch.object(integrity.integrity_repo, "close_incident", new=AsyncMock()) as close, \
                    patch.object(integrity.custody_repo, "set_integrity_status", new=AsyncMock(return_value=True)), \
                    patch.object(audit_service, "record_audit", new=AsyncMock(return_value={})) as audit, \
                    patch.object(integrity.n2_restore, "restore_to_n1", side_effect=ConnectionError("n2 down")):
                outcome = await integrity.handle_mismatch(app, result)
            return outcome, close, audit

        outcome, close, audit = asyncio.run(run())
        self.assertFalse(outcome["restored"])
        self.assertEqual(outcome["error"], "ConnectionError")
        close.assert_not_awaited()
        self.assertEqual(
            [(call.args[1], call.args[2]) for call in audit.await_args_list],
            [("integrity_incident", "failed"), ("restore", "failed")],
        )


class IntegrityStatusServiceTest(unittest.TestCase):
    def test_status_shape_and_verify_now_summary(self) -> None:
        from unittest.mock import AsyncMock, patch

        async def run() -> None:
            settings = Settings()
            pool = db.create_pool(settings.db_dsn)
            await db.open_pool(pool)
            app = SimpleNamespace(state=SimpleNamespace(settings=settings, db=pool))
            try:
                body = await integrity.integrity_status(app)
                self.assertIsInstance(body["timestamp"], str)
                self.assertIsInstance(body["chain_valid"], bool)
                for key in ("last_verification_timestamp", "verification_age_seconds", "interval_seconds"):
                    self.assertIn(key, body)
                custody = body["custody"]
                self.assertIn("total", custody)
                self.assertIn("never_verified", custody)
                self.assertIn("oldest_verification_age_seconds", custody)
                self.assertIn("open", body["incidents"])
                self.assertIn("restored", body["incidents"])
                self.assertIsInstance(body["restorations"], int)

                sample_results = [
                    {"batch_id": "a", "object_key": "k", "expected_sha256": "e", "found_sha256": "e", "ok": True, "error": None},
                    {"batch_id": "b", "object_key": "k", "expected_sha256": "e", "found_sha256": "f", "ok": False, "error": None, "restored": True},
                    {"batch_id": "c", "object_key": "k", "expected_sha256": None, "found_sha256": None, "ok": False, "error": "NoSuchKey"},
                ]
                with patch.object(integrity, "verify_objects_once", new=AsyncMock(return_value=sample_results)):
                    summary = await integrity.verify_now(app)
                self.assertEqual(summary["checked"], 3)
                self.assertEqual(summary["verified"], 1)
                self.assertEqual(summary["mismatches"], 1)
                self.assertEqual(summary["restored"], 1)
                self.assertEqual(summary["errors"], 1)
                self.assertIn("chain_valid", summary)
            finally:
                await db.close_pool(pool)

        asyncio.run(run())


class IntegrityMetricsTest(unittest.TestCase):
    def test_chain_metric_and_verify_pass_metrics(self) -> None:
        from unittest.mock import AsyncMock, patch

        from prometheus_client import REGISTRY

        async def run() -> None:
            settings = Settings()
            pool = db.create_pool(settings.db_dsn)
            await db.open_pool(pool)
            app = SimpleNamespace(state=SimpleNamespace(settings=settings, db=pool, minio={}))
            try:
                result = {
                    "batch_id": str(uuid.uuid4()),
                    "object_key": "batches/x.json",
                    "expected_sha256": "a" * 64,
                    "found_sha256": "a" * 64,
                    "ok": True,
                    "error": None,
                }
                before_obj = REGISTRY.get_sample_value("hk_integrity_objects_verified_total") or 0.0
                before_dur = REGISTRY.get_sample_value("hk_integrity_verification_duration_seconds_count") or 0.0
                with patch.object(integrity, "verify_links", new=AsyncMock(return_value=[result])):
                    results = await integrity.verify_objects_once(app)
                self.assertEqual(len(results), 1)
                self.assertEqual(
                    (REGISTRY.get_sample_value("hk_integrity_objects_verified_total") or 0.0) - before_obj,
                    1.0,
                )
                self.assertEqual(
                    (REGISTRY.get_sample_value("hk_integrity_verification_duration_seconds_count") or 0.0)
                    - before_dur,
                    1.0,
                )
                self.assertIsNotNone(
                    REGISTRY.get_sample_value("hk_integrity_last_verification_timestamp")
                )
                self.assertEqual(REGISTRY.get_sample_value("hk_chain_valid", {"chain": "custody"}), 1.0)

                tampered = {
                    "seq": 1,
                    "batch_id": str(uuid.uuid4()),
                    "previous_hash": "0" * 64,
                    "payload_hash": "a" * 64,
                    "merkle_root": "b" * 64,
                    "created_at": "2026-01-01T12:00:00Z",
                    "source_module": "gen",
                    "pow_nonce": 1,
                    "pow_difficulty": 6,
                    "current_hash": "c" * 64,
                }
                async with pool.connection() as conn:
                    with patch.object(
                        integrity.custody_repo, "list_links", new=AsyncMock(return_value=[tampered])
                    ):
                        self.assertFalse(await integrity.refresh_custody_chain_metric(conn))
                self.assertEqual(REGISTRY.get_sample_value("hk_chain_valid", {"chain": "custody"}), 0.0)
            finally:
                await db.close_pool(pool)

        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
