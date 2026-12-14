"""Shared storage helper rules: retry and WORM overwrite guard."""

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
try:
    from app.core import storage  # noqa: E402
except ModuleNotFoundError as exc:  # host without MinIO deps
    raise unittest.SkipTest(str(exc))


class FakeClient:
    def __init__(self) -> None:
        self.puts: list[tuple] = []
        self.lock_mode = "COMPLIANCE"
        self.lock_days = 365

    def put_object(self, *args, **kwargs):
        self.puts.append((args, kwargs))
        return "written"

    def get_object_lock_config(self, bucket):
        return type("Cfg", (), {"mode": self.lock_mode, "duration": (self.lock_days, "Days")})()


class StorageTest(unittest.TestCase):
    def test_retry_retries_transient_error(self) -> None:
        calls = {"n": 0}

        def flaky() -> str:
            calls["n"] += 1
            if calls["n"] < 3:
                raise ConnectionError("down")
            return "ok"

        self.assertEqual(storage.retry_call(flaky, attempts=3, base_delay_s=0), "ok")
        self.assertEqual(calls["n"], 3)

    def test_retry_stops_on_non_transient_error(self) -> None:
        calls = {"n": 0}

        def bad() -> str:
            calls["n"] += 1
            raise ValueError("bad")

        with self.assertRaises(ValueError):
            storage.retry_call(bad, attempts=3, base_delay_s=0)
        self.assertEqual(calls["n"], 1)

    def test_immutable_refuses_overwrite(self) -> None:
        client = FakeClient()
        with patch.object(storage, "object_exists", return_value=True):
            with self.assertRaises(storage.WormViolationError):
                storage.write_object(client, "batches/x.json", b"{}", immutable=True)
        self.assertEqual(client.puts, [])

    def test_immutable_writes_new_object(self) -> None:
        client = FakeClient()
        with patch.object(storage, "object_exists", return_value=False):
            self.assertEqual(storage.write_object(client, "batches/x.json", b"{}", immutable=True), "written")
        self.assertEqual(len(client.puts), 1)

    def test_ensure_worm_bucket(self) -> None:
        client = FakeClient()
        self.assertEqual(storage.ensure_worm_bucket(client).mode, "COMPLIANCE")
        client.lock_mode = "GOVERNANCE"
        with self.assertRaises(storage.WormViolationError):
            storage.ensure_worm_bucket(client)
        client.lock_mode = "COMPLIANCE"
        client.lock_days = 0
        with self.assertRaises(storage.WormViolationError):
            storage.ensure_worm_bucket(client, min_days=1)

    def test_create_client_has_fail_fast_timeouts(self) -> None:
        client = storage.create_client("localhost:9000", "a", "b")
        timeout = client._http.connection_pool_kw["timeout"]
        self.assertEqual(timeout.connect_timeout, 0.5)
        self.assertEqual(timeout.read_timeout, 3.0)
        retries = client._http.connection_pool_kw["retries"]
        self.assertEqual(retries.total, 0)


if __name__ == "__main__":
    unittest.main()
