"""Unit tests for shared core helpers."""

import hashlib
import io
import json
import logging
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
try:
    from app import hklib
    from app.core import auth, constants, errors, hashing, logging as safe_logging
    from app.core import manifest, object_keys, pseudonym, rest, retry, timeutil
except ModuleNotFoundError as exc:  # host without API deps
    raise unittest.SkipTest(str(exc))


class ConstantsAndErrorsTest(unittest.TestCase):
    def test_limits(self) -> None:
        self.assertEqual(constants.FRESHNESS_WINDOW_S, 120.0)
        self.assertEqual(constants.MAX_EVENTS, 500)
        self.assertEqual(constants.POW_WINDOW_MAX_EVENTS, 20_000)
        self.assertEqual((constants.POW_DIFFICULTY_NORMAL, constants.POW_DIFFICULTY_PEAK), (6, 8))
        self.assertEqual(set(constants.REJECTION_CAUSES), {"structure", "pow", "hash", "key", "signature", "clock", "replay"})
        self.assertEqual(set(constants.DENIAL_REASONS), {"role", "case", "reason", "approval", "export"})

    def test_error_types_and_response(self) -> None:
        cases = {
            errors.StructureError: (422, "structure"),
            errors.PowError: (429, "pow"),
            errors.HashError: (422, "hash"),
            errors.UnknownKeyError: (403, "key"),
            errors.SignatureError: (403, "signature"),
            errors.ClockError: (422, "clock"),
            errors.ReplayError: (409, "replay"),
        }
        for cls, (code, cause) in cases.items():
            exc = cls("boom")
            self.assertEqual((exc.status_code, exc.cause, exc.detail), (code, cause, "boom"))
            response = errors.app_error_response(exc)
            self.assertEqual(response.status_code, code)
            self.assertEqual(json.loads(response.body), {"detail": "boom", "cause": cause})

    def test_rest_helpers(self) -> None:
        response = rest.not_implemented("partie 2")
        self.assertEqual(response.status_code, 501)
        self.assertIn("partie 2", json.loads(response.body)["detail"])
        response = rest.error_response(403, "denied", cause="role")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(json.loads(response.body), {"detail": "denied", "cause": "role"})


class TimeUtilTest(unittest.TestCase):
    def test_parse_and_freshness(self) -> None:
        now = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
        self.assertEqual(timeutil.parse_iso8601("2026-01-01T12:00:00Z"), now)
        self.assertEqual(timeutil.parse_iso8601("2026-01-01T13:00:00+01:00"), now)
        with self.assertRaises(ValueError):
            timeutil.parse_iso8601("2026-01-01T12:00:00")

        def stamp(delta_s: float) -> str:
            return timeutil.isoformat_utc(now + timedelta(seconds=delta_s))

        self.assertTrue(timeutil.is_fresh(stamp(-119), now=now))
        self.assertFalse(timeutil.is_fresh(stamp(-120), now=now))
        self.assertTrue(timeutil.is_fresh(stamp(119), now=now))
        self.assertFalse(timeutil.is_fresh(stamp(121), now=now))
        self.assertFalse(timeutil.is_fresh("not-a-date", now=now))


class PseudonymAndHashTest(unittest.TestCase):
    def test_pseudonym_wraps_hklib(self) -> None:
        self.assertEqual(pseudonym.pseudonymize("k", "203.0.113.10"), hklib.pseudonym("k", "203.0.113.10"))
        self.assertEqual(
            pseudonym.sender_pseudonym("k", "gen", "203.0.113.10"),
            hklib.pseudonym("k", "gen|203.0.113.10", 16),
        )
        self.assertEqual(pseudonym.pseudonymize("k", "value", 32), hklib.pseudonym("k", "value", 32))
        form = pseudonym.safe_log_form("k", "secret-subject", label="subject")
        self.assertNotIn("secret-subject", form)
        self.assertTrue(form.startswith("subject=pseudo:"))

    def test_hashing(self) -> None:
        data = b"exact bytes"
        self.assertEqual(hashing.sha256_hex(data), hashlib.sha256(data).hexdigest())
        self.assertEqual(hashing.sha256_bytes(data), hashlib.sha256(data).digest())
        event = {"log_id": "1", "action": "login"}
        self.assertEqual(hashing.event_leaf_hash(event), hklib.merkle_leaves([event])[0].hex())
        self.assertTrue(hashing.hash_equal("ab", "ab"))
        self.assertFalse(hashing.hash_equal("ab", "cd"))
        self.assertFalse(hashing.hash_equal(None, "ab"))


class ObjectKeysAndManifestTest(unittest.TestCase):
    def test_keys(self) -> None:
        bid = "6f2c5d67-8a5e-4c77-9f50-8b0637ab5e11"
        self.assertEqual(object_keys.batch_key(bid.upper()), f"batches/{bid}.json")
        self.assertEqual(object_keys.manifest_key(bid), f"manifests/{bid}.json")
        self.assertEqual(object_keys.batch_id_from_key(f"batches/{bid}.json"), bid)
        self.assertEqual(object_keys.manifest_id_from_key(f"manifests/{bid}.json"), bid)
        with self.assertRaises(ValueError):
            object_keys.batch_id_from_key("batches/not-a-uuid.json")
        with self.assertRaises(ValueError):
            object_keys.batch_key("../evil")

    def test_manifest_roundtrip_and_verify(self) -> None:
        logs = [{"log_id": "a", "x": 1}, {"log_id": "b", "x": 2}]
        archived = hklib.canonical_json({"logs": logs})
        m = manifest.build_manifest("6f2c5d67-8a5e-4c77-9f50-8b0637ab5e11", logs, archived)
        self.assertTrue(manifest.verify_manifest(m, archived, logs=logs))
        self.assertEqual(manifest.parse_manifest(manifest.manifest_bytes(m)), m)
        self.assertFalse(manifest.verify_manifest(m, archived + b" ", logs=logs))
        tampered = dict(m, merkle_root="0" * 64)
        self.assertFalse(manifest.verify_manifest(tampered, archived))
        self.assertFalse(manifest.verify_manifest(m, archived, logs=logs[:1]))
        with self.assertRaises(ValueError):
            manifest.parse_manifest(b"{}")


class AuthTest(unittest.TestCase):
    def setUp(self) -> None:
        self.headers = {
            "Authorization": "Bearer jury-token",
            "X-HK-Role": "investigator",
            "X-HK-Case-ID": "CASE-42",
            "X-HK-Reason": "x" * 20,
            "X-HK-Approval-A": "approval-a",
            "X-HK-Approval-B": "approval-b",
        }

    def test_jury_bearer(self) -> None:
        self.assertTrue(auth.is_jury_token(self.headers, "jury-token"))
        self.assertFalse(auth.is_jury_token(self.headers, "other"))
        self.assertFalse(auth.is_jury_token({"Authorization": "Basic jury-token"}, "jury-token"))
        self.assertFalse(auth.is_jury_token({}, "jury-token"))
        self.assertFalse(auth.is_jury_token(self.headers, ""))

    def test_approvals(self) -> None:
        self.assertTrue(auth.has_both_approvals(self.headers, "approval-a", "approval-b"))
        self.assertFalse(auth.has_both_approvals(self.headers, "approval-a", "wrong"))
        partial = {k: v for k, v in self.headers.items() if k != "X-HK-Approval-B"}
        self.assertFalse(auth.has_both_approvals(partial, "approval-a", "approval-b"))

    def test_forensic_headers(self) -> None:
        parsed, denied = auth.validate_forensic_headers(self.headers)
        self.assertIsNotNone(parsed)
        self.assertIsNone(denied)
        self.assertEqual((parsed.role, parsed.case_id, parsed.reason), ("investigator", "CASE-42", "x" * 20))
        for key, reason in (("X-HK-Role", "role"), ("X-HK-Case-ID", "case"), ("X-HK-Reason", "reason")):
            headers = dict(self.headers)
            headers.pop(key)
            self.assertEqual(auth.validate_forensic_headers(headers), (None, reason))
        short = dict(self.headers, **{"X-HK-Reason": "x" * 19})
        self.assertEqual(auth.validate_forensic_headers(short), (None, "reason"))
        long_reason = dict(self.headers, **{"X-HK-Reason": "x" * 301})
        self.assertEqual(auth.validate_forensic_headers(long_reason), (None, "reason"))


class LoggingAndRetryTest(unittest.TestCase):
    def test_safe_logger_redacts(self) -> None:
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        logger = logging.getLogger("hk-test-safe")
        logger.setLevel(logging.INFO)
        logger.addHandler(handler)
        try:
            safe_logging.get_logger("hk-test-safe").info(
                "batch accepted",
                src_ip="203.0.113.10",
                subject_id="person-1",
                token="top-secret",
                payload={"free_text": "password=hunter2"},
                count=3,
            )
        finally:
            logger.removeHandler(handler)
        output = stream.getvalue()
        self.assertIn("count=3", output)
        for secret in ("203.0.113.10", "person-1", "top-secret", "hunter2"):
            self.assertNotIn(secret, output)
        self.assertEqual(safe_logging.sanitize_for_log({"a": 1}, key="free_text"), "[REDACTED]")

    def test_retry_call(self) -> None:
        calls = {"n": 0}

        def flaky() -> str:
            calls["n"] += 1
            if calls["n"] < 2:
                raise TimeoutError("slow")
            return "ok"

        self.assertEqual(retry.retry_call(flaky, attempts=3, base_delay_s=0), "ok")
        self.assertEqual(calls["n"], 2)

        def bad() -> None:
            raise ValueError("no")

        with self.assertRaises(ValueError):
            retry.retry_call(bad, attempts=3)
        with self.assertRaises(ValueError):
            retry.retry_call(lambda: None, attempts=0)


if __name__ == "__main__":
    unittest.main()
