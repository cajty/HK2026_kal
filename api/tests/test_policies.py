"""Unit tests for ingest checks, redaction, Merkle and custody rules."""

import asyncio
import base64
import json
import os
import re
from dataclasses import replace
import sys
import unittest
import uuid
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    from app import hklib
    from app.config import Settings
    from app.core import db, errors
    from app.core.metrics import metrics
    from app.services.gateway import cleaning, ingest
    from app.services.hot_database import events_repo, rejections_repo, subject_keys_repo
except ModuleNotFoundError as exc:  # host without API deps
    raise unittest.SkipTest(str(exc))


def _solve_pow(challenge: str, payload_hash: str, bits: int = 6) -> int:
    nonce = 0
    while not hklib.pow_ok(challenge, payload_hash, nonce, bits):
        nonce += 1
    return nonce


def _other_signature(logs: list[dict]) -> tuple[str, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    pub = base64.b64encode(
        key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    ).decode()
    sig = base64.b64encode(
        key.sign(hklib.canonical_json(logs), ec.ECDSA(hashes.SHA256()))
    ).decode()
    return pub, sig


def make_batch(*, created_at: str = "2026-01-01T12:00:00Z") -> tuple[dict, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    pub = base64.b64encode(
        key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    ).decode()
    event = {
        "log_id": str(uuid.uuid4()),
        "timestamp": "2026-01-01T11:59:59Z",
        "source_type": "http",
        "source_node": "generator-a",
        "src_ip": "203.0.113.10",
        "dst_ip": "10.0.0.8",
        "subject_id": "person-1",
        "actor": "svc",
        "action": "login",
        "status": 200,
        "free_text": "ok",
        "event_type": "normal",
    }
    logs = [event]
    payload_hash = hklib.payload_hash(logs)
    signature = base64.b64encode(key.sign(hklib.canonical_json(logs), ec.ECDSA(hashes.SHA256()))).decode()
    challenge = "challenge-1234"
    batch = {
        "batch_id": str(uuid.uuid4()),
        "created_at": created_at,
        "source_module": "generator-dev",
        "public_key": pub,
        "payload_hash": payload_hash,
        "signature": signature,
        "pow_challenge": challenge,
        "pow_nonce": _solve_pow(challenge, payload_hash, 6),
        "pow_difficulty": 6,
        "logs": logs,
    }
    return batch, hklib.key_fingerprint(pub)


class IngestChecksTest(unittest.TestCase):
    def _run(self, coro):
        return asyncio.run(coro)

    def _validate(self, batch, fp, *, now=None, replay=False, required=6):
        async def go():
            with patch.object(ingest.custody_repo, "batch_exists", new=AsyncMock(return_value=replay)):
                return await ingest.validate_batch(
                    object(), batch, expected_fingerprint=fp, required_difficulty=required, now=now
                )
        return self._run(go())

    def _assert_error(self, batch, fp, exc_type, *, now=None, replay=False, required=6):
        with self.assertRaises(exc_type) as ctx:
            try:
                self._validate(batch, fp, now=now, replay=replay, required=required)
            except exc_type:
                raise
        return ctx.exception

    def test_valid_batch_passes_all_checks(self) -> None:
        batch, fp = make_batch()
        now = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
        self.assertEqual(self._validate(batch, fp, now=now), batch)

    def test_structure_failures(self) -> None:
        batch, fp = make_batch()
        for mutate in (
            lambda b: b.pop("logs"),
            lambda b: b.update(extra=1),
            lambda b: b.update(logs=[]),
            lambda b: b.update(payload_hash="ABC"),
            lambda b: b.update(batch_id="not-a-uuid"),
            lambda b: b.update(created_at="2026-01-01T12:00:00"),
            lambda b: b["logs"][0].update(status=True),
            lambda b: b["logs"][0].update(event_type="other"),
            lambda b: b["logs"][0].pop("actor"),
            lambda b: b.update(pow_nonce=-1),
            lambda b: b.update(pow_difficulty=7),
        ):
            broken, _ = make_batch()
            mutate(broken)
            err = self._assert_error(broken, fp, errors.StructureError)
            self.assertEqual((err.status_code, err.cause), (422, "structure"))

    def test_first_failure_wins_in_exact_order(self) -> None:
        now = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

        # 2 pow before hash/key/signature/clock
        b, fp = make_batch(created_at="2020-01-01T00:00:00Z")
        b["payload_hash"] = "0" * 64
        b["pow_nonce"] = 0
        while hklib.pow_ok(b["pow_challenge"], b["payload_hash"], b["pow_nonce"], 6):
            b["pow_nonce"] += 1
        err = self._assert_error(b, "f" * 64, errors.PowError, now=now)
        self.assertEqual((err.status_code, err.cause), (429, "pow"))

        # 3 hash before key/signature/clock (PoW valid on announced hash)
        b, fp = make_batch(created_at="2020-01-01T00:00:00Z")
        b["payload_hash"] = "0" * 64
        b["pow_nonce"] = _solve_pow(b["pow_challenge"], b["payload_hash"], 6)
        err = self._assert_error(b, "f" * 64, errors.HashError, now=now)
        self.assertEqual((err.status_code, err.cause), (422, "hash"))

        # 4 key before signature/clock
        b, fp = make_batch(created_at="2020-01-01T00:00:00Z")
        err = self._assert_error(b, "f" * 64, errors.UnknownKeyError, now=now)
        self.assertEqual((err.status_code, err.cause), (403, "key"))

        # 5 signature before clock
        b, fp = make_batch(created_at="2020-01-01T00:00:00Z")
        other_pub, other_sig = _other_signature(b["logs"])
        b["signature"] = other_sig
        err = self._assert_error(b, fp, errors.SignatureError, now=now)
        self.assertEqual((err.status_code, err.cause), (403, "signature"))

        # 6 clock before replay
        b, fp = make_batch(created_at="2020-01-01T00:00:00Z")
        err = self._assert_error(b, fp, errors.ClockError, now=now, replay=True)
        self.assertEqual((err.status_code, err.cause), (422, "clock"))

        # 7 replay last
        b, fp = make_batch()
        err = self._assert_error(b, fp, errors.ReplayError, now=now, replay=True)
        self.assertEqual((err.status_code, err.cause), (409, "replay"))

    def test_client_pow_difficulty_is_ignored(self) -> None:
        batch, fp = make_batch()
        now = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
        batch["pow_difficulty"] = 8  # client claims 8, nonce only satisfies server 6
        nonce = 0
        while not (
            hklib.pow_ok(batch["pow_challenge"], batch["payload_hash"], nonce, 6)
            and not hklib.pow_ok(batch["pow_challenge"], batch["payload_hash"], nonce, 8)
        ):
            nonce += 1
        batch["pow_nonce"] = nonce
        self.assertEqual(self._validate(batch, fp, now=now, required=6), batch)
        self._assert_error(batch, fp, errors.PowError, now=now, required=8)


class RejectPathTest(unittest.TestCase):
    def test_reject_writes_only_rejection_row_and_metric(self) -> None:
        from prometheus_client import REGISTRY

        async def run() -> None:
            settings = Settings()
            pool = db.create_pool(settings.db_dsn)
            await db.open_pool(pool)
            try:
                try:
                    async with pool.connection() as conn:
                        async with conn.transaction():
                            before = await db.fetch_dict_one(
                                conn,
                                "SELECT (SELECT count(*) FROM events) AS events, "
                                "(SELECT count(*) FROM custody) AS custody, "
                                "(SELECT count(*) FROM outbox_jobs) AS outbox",
                            )
                            metric_before = REGISTRY.get_sample_value(
                                "hk_rejections_total", {"cause": "pow"}
                            ) or 0.0
                            raw = {
                                "batch_id": "bad-batch-id",
                                "source_module": "generator-secret",
                                "logs": [{"free_text": "TOP_SECRET_PAYLOAD"}],
                            }
                            result = await ingest.record_rejection(
                                conn,
                                raw,
                                errors.PowError("preuve de travail insuffisante"),
                                client_ip="203.0.113.9",
                                hmac_key=settings.hmac_key,
                            )
                            expected_sender = hklib.pseudonym(
                                settings.hmac_key, "generator-secret|203.0.113.9", 16
                            )
                            self.assertEqual(result["sender_pseudo"], expected_sender)
                            self.assertEqual(len(result["sender_pseudo"]), 16)
                            rows = await rejections_repo.list_recent(conn, 1)
                            self.assertEqual(rows[0]["id"], result["id"])
                            self.assertEqual(rows[0]["sender_pseudo"], expected_sender)
                            self.assertEqual(rows[0]["batch_id"], "bad-batch-id")
                            self.assertEqual(rows[0]["cause"], "pow")
                            self.assertEqual(rows[0]["http_code"], 429)
                            self.assertNotIn("TOP_SECRET_PAYLOAD", json.dumps(rows[0], default=str))
                            after = await db.fetch_dict_one(
                                conn,
                                "SELECT (SELECT count(*) FROM events) AS events, "
                                "(SELECT count(*) FROM custody) AS custody, "
                                "(SELECT count(*) FROM outbox_jobs) AS outbox",
                            )
                            self.assertEqual(before, after)
                            metric_after = REGISTRY.get_sample_value(
                                "hk_rejections_total", {"cause": "pow"}
                            ) or 0.0
                            self.assertEqual(metric_after - metric_before, 1.0)
                            self.assertEqual(metrics.rejections.labels(cause="pow")._value.get(), metric_after)
                            raise _Rollback()
                except _Rollback:
                    pass
            finally:
                await db.close_pool(pool)

        class _Rollback(Exception):
            pass

        asyncio.run(run())


class PowWindowTest(unittest.TestCase):
    def test_sliding_window_threshold_and_return_to_6(self) -> None:
        from prometheus_client import REGISTRY

        window = ingest.PowWindow()
        self.assertEqual(window.add_events(20_000, now=100.0), 6)
        self.assertEqual(REGISTRY.get_sample_value("hk_pow_window_events"), 20_000.0)
        self.assertEqual(REGISTRY.get_sample_value("hk_pow_difficulty"), 6.0)

        self.assertEqual(window.add_events(1, now=100.001), 8)
        self.assertEqual(REGISTRY.get_sample_value("hk_pow_window_events"), 20_001.0)
        self.assertEqual(REGISTRY.get_sample_value("hk_pow_difficulty"), 8.0)

        # one second later the first 20k entry expired; current batch still counted
        self.assertEqual(window.add_events(500, now=101.0), 6)
        self.assertEqual(REGISTRY.get_sample_value("hk_pow_window_events"), 501.0)
        self.assertEqual(REGISTRY.get_sample_value("hk_pow_difficulty"), 6.0)

        self.assertEqual(window.refresh(now=102.0), 0)
        self.assertEqual(REGISTRY.get_sample_value("hk_pow_window_events"), 0.0)
        self.assertEqual(REGISTRY.get_sample_value("hk_pow_difficulty"), 6.0)

    def test_difficulty_provider_runs_after_structure(self) -> None:
        batch, fp = make_batch()
        now = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
        calls: list[int] = []

        def provider(n: int) -> int:
            calls.append(n)
            return 6

        async def go(raw, diff_provider):
            with patch.object(ingest.custody_repo, "batch_exists", new=AsyncMock(return_value=False)):
                return await ingest.validate_batch(
                    object(), raw, expected_fingerprint=fp, difficulty_provider=diff_provider, now=now
                )

        with self.assertRaises(errors.StructureError):
            asyncio.run(go({}, lambda n: (_ for _ in ()).throw(AssertionError("called"))))
        self.assertEqual(asyncio.run(go(batch, provider)), batch)
        self.assertEqual(calls, [1])

        nonce = 0
        while not (
            hklib.pow_ok(batch["pow_challenge"], batch["payload_hash"], nonce, 6)
            and not hklib.pow_ok(batch["pow_challenge"], batch["payload_hash"], nonce, 8)
        ):
            nonce += 1
        batch["pow_nonce"] = nonce
        with self.assertRaises(errors.PowError):
            asyncio.run(go(batch, lambda n: 8))


class AcceptPathTest(unittest.TestCase):
    def test_accept_returns_202_metrics_and_custody_link(self) -> None:
        from prometheus_client import REGISTRY

        async def run() -> None:
            batch, fp = make_batch()
            settings = replace(Settings(), generator_key_fingerprint=fp)
            now = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
            pool = db.create_pool(settings.db_dsn)
            await db.open_pool(pool)
            try:
                try:
                    async with pool.connection() as conn:
                        async with conn.transaction():
                            def sample(name: str, labels=None) -> float:
                                return REGISTRY.get_sample_value(name, labels) or 0.0

                            head_before = await ingest.custody_repo.get_head_hash(conn)
                            before = {
                                "received": sample("hk_logs_received_total"),
                                "accepted": sample("hk_logs_accepted_total"),
                                "batches": sample("hk_batches_total", {"result": "accepted"}),
                                "pow_ok": sample("hk_pow_validations_total", {"result": "accepted"}),
                                "ing_count": sample("hk_ingestion_seconds_count"),
                            }
                            status, body = await ingest.process_batch(
                                conn, batch, settings=settings, client_ip="203.0.113.9", now=now
                            )
                            self.assertEqual(status, 202)
                            self.assertEqual(body["status"], "accepted")
                            self.assertEqual(body["batch_id"], batch["batch_id"])

                            link = await ingest.custody_repo.get_link(conn, batch["batch_id"])
                            self.assertIsNotNone(link)
                            self.assertEqual(link["previous_hash"], head_before)
                            self.assertEqual(link["merkle_root"], hklib.merkle_root(hklib.merkle_leaves(batch["logs"])))
                            self.assertEqual(
                                link["current_hash"],
                                hklib.custody_hash(
                                    link["previous_hash"],
                                    batch["batch_id"],
                                    batch["payload_hash"],
                                    link["merkle_root"],
                                    batch["created_at"],
                                    batch["source_module"],
                                    batch["pow_nonce"],
                                    6,
                                ),
                            )
                            self.assertEqual(link["signature_valid"], True)
                            self.assertEqual(link["integrity_status"], "pending")
                            rows = await events_repo.fetch_batch(conn, batch["batch_id"])
                            self.assertEqual(len(rows), 1)
                            self.assertEqual(rows[0]["content_masked"], "ok")
                            self.assertNotIn("203.0.113.10", str(rows[0]))
                            self.assertNotIn("person-1", str(rows[0]))
                            keys = await subject_keys_repo.get_key(conn, rows[0]["subject_pseudo"])
                            self.assertIsNotNone(keys)
                            self.assertIsNotNone(keys["wrapped_key"])

                            self.assertEqual(sample("hk_logs_received_total") - before["received"], float(len(batch["logs"])))
                            self.assertEqual(sample("hk_logs_accepted_total") - before["accepted"], float(len(batch["logs"])))
                            self.assertEqual(sample("hk_batches_total", {"result": "accepted"}) - before["batches"], 1.0)
                            self.assertEqual(sample("hk_pow_validations_total", {"result": "accepted"}) - before["pow_ok"], 1.0)
                            self.assertEqual(sample("hk_ingestion_seconds_count") - before["ing_count"], 1.0)
                            raise _Rollback()
                except _Rollback:
                    pass
            finally:
                await db.close_pool(pool)
                ingest.pow_window.reset()

        class _Rollback(Exception):
            pass

        asyncio.run(run())


class CleaningTest(unittest.TestCase):
    def test_mask_secrets_variants_and_scan_clean(self) -> None:
        from prometheus_client import REGISTRY

        scan = re.compile(
            r"(bearer\s+[a-z0-9._~+/-]{12,}|(?<!\[)(password|passwd|pwd|secret|api[_-]?key|sessionid)\s*[=:]\s*(?!\[SECRET:)[^\s\[]|"
            r"-----BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16})",
            re.I,
        )
        before = REGISTRY.get_sample_value("hk_secret_redactions_total", {"kind": "token"}) or 0.0
        cases = [
            ("debug: Authorization: Bearer HKDEV-token-1000-eyJhbGciOiJIUzI1NiJ9",
             "debug: Authorization: [SECRET:token]", {"token": 1}),
            ("login failed for admin password=HKDEV-pass-1001!",
             "login failed for admin [SECRET:password]", {"password": 1}),
            ("upstream error, Cookie: session_id=HKDEV-cookie-1002; Path=/; HttpOnly",
             "upstream error, Cookie: [SECRET:cookie]; Path=/; HttpOnly", {"cookie": 1}),
            ("config dump api_key=HKDEV-apikey-1003-sk_test_51Hx",
             "config dump [SECRET:key]", {"key": 1}),
            ("stack trace -----BEGIN PRIVATE KEY----- HKDEV-privkey-1004 -----END PRIVATE KEY-----",
             "stack trace [SECRET:key]", {"key": 1}),
            ('json "password":"hunter2" here', 'json "[SECRET:password] here', {"password": 1}),
            ("aws AKIAABCDEFGHIJKLMNOP leaked", "aws [SECRET:key] leaked", {"key": 1}),
            ("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3In0.abcdef123456 ok",
             "jwt [SECRET:token] ok", {"token": 1}),
            ("gh token ghp_" + "A" * 36, "gh token [SECRET:token]", {"token": 1}),
            ("db postgres://app:s3cr3tPw@db:5432/main",
             "db postgres://app:[SECRET:password]@db:5432/main", {"password": 1}),
        ]
        for raw, expected, counts in cases:
            masked, got = cleaning.mask_secrets(raw)
            self.assertEqual(masked, expected, raw)
            self.assertEqual(got, {k: counts.get(k, 0) for k in ("token", "password", "cookie", "key")}, raw)
            self.assertIsNone(scan.search(masked), masked)
        after = REGISTRY.get_sample_value("hk_secret_redactions_total", {"kind": "token"}) or 0.0
        expected_tokens = sum(counts.get("token", 0) for _, _, counts in cases)
        self.assertEqual(after - before, float(expected_tokens))

    def test_clean_batch_archive_and_encryption(self) -> None:
        from prometheus_client import REGISTRY

        async def run() -> None:
            batch, _ = make_batch()
            event = batch["logs"][0]
            event["free_text"] = "login failed for admin password=HKDEV-pass-9999!"
            event["src_ip"] = "198.51.100.77"
            event["dst_ip"] = "10.1.2.3"
            event["subject_id"] = "person-secret-id"
            event["actor"] = "user-secret-actor"
            settings = Settings()
            before = REGISTRY.get_sample_value("hk_secret_redactions_total", {"kind": "password"}) or 0.0
            pool = db.create_pool(settings.db_dsn)
            await db.open_pool(pool)
            try:
                try:
                    async with pool.connection() as conn:
                        async with conn.transaction():
                            cleaned = await cleaning.clean_batch(
                                conn, batch, hmac_key=settings.hmac_key, master_key=settings.master_key
                            )
                            ev = cleaned.archive["logs"][0]
                            self.assertEqual(ev["content_masked"], "login failed for admin [SECRET:password]")
                            raw_archive = cleaned.archive_bytes.decode("utf-8")
                            for plain in ("HKDEV-pass-9999", "198.51.100.77", "10.1.2.3", "person-secret-id", "user-secret-actor"):
                                self.assertNotIn(plain, raw_archive)
                            self.assertEqual(ev["src_ip_pseudo"], hklib.pseudonym(settings.hmac_key, "198.51.100.77"))
                            self.assertEqual(ev["dst_ip_pseudo"], hklib.pseudonym(settings.hmac_key, "10.1.2.3"))
                            self.assertEqual(ev["subject_pseudo"], hklib.pseudonym(settings.hmac_key, "person-secret-id"))
                            self.assertEqual(ev["actor_pseudo"], hklib.pseudonym(settings.hmac_key, "user-secret-actor"))
                            self.assertEqual(ev["leaf_hash"], hklib.merkle_leaves(batch["logs"])[0].hex())
                            self.assertEqual(cleaned.redactions, {"token": 0, "password": 1, "cookie": 0, "key": 0})
                            self.assertNotIn("src_ip", ev)
                            self.assertNotIn("free_text", ev)
                            self.assertIn("encrypted_personal", cleaned.event_rows[0])
                            self.assertEqual(cleaned.event_rows[0]["content_masked"], ev["content_masked"])

                            wrapped_row = await subject_keys_repo.get_key(conn, ev["subject_pseudo"])
                            self.assertIsNotNone(wrapped_row)
                            data_key = cleaning.unwrap_subject_key(
                                settings.master_key, ev["subject_pseudo"], wrapped_row["wrapped_key"]
                            )
                            blob = base64.b64decode(ev["encrypted_personal"])
                            personal = cleaning.decrypt_personal(data_key, ev["subject_pseudo"], blob)
                            self.assertEqual(personal["src_ip"], "198.51.100.77")
                            self.assertEqual(personal["subject_id"], "person-secret-id")
                            self.assertEqual(personal["free_text"], "login failed for admin [SECRET:password]")
                            with self.assertRaises(Exception):
                                cleaning.decrypt_personal(os.urandom(32), ev["subject_pseudo"], blob)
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
