"""App must be assembled in main.py with routers from app.routes."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
try:
    from fastapi import APIRouter

    from app import main
    from app.routes import audit, forensics, health, ingest, integrity, privacy, storage
except ModuleNotFoundError as exc:  # host without FastAPI deps
    raise unittest.SkipTest(str(exc))


ROUTERS = (health, ingest, storage, integrity, forensics, privacy, audit)
EXPECTED = {
    ("/health", "GET"),
    ("/metrics", "GET"),
    ("/ingest/batch", "POST"),
    ("/storage/status", "GET"),
    ("/integrity/status", "GET"),
    ("/integrity/verify", "POST"),
    ("/forensics/search", "GET"),
    ("/privacy/erase/{subject_id}", "POST"),
    ("/privacy/status/{subject_id}", "GET"),
    ("/audit/access", "GET"),
}


class RoutesTest(unittest.TestCase):
    def test_each_route_module_exposes_router(self) -> None:
        for module in ROUTERS:
            self.assertIsInstance(module.router, APIRouter, module.__name__)

    def test_app_includes_expected_routes(self) -> None:
        found = {
            (route.path, method)
            for route in main.app.routes
            if hasattr(route, "methods")
            for method in route.methods
        }
        self.assertTrue(EXPECTED.issubset(found), EXPECTED - found)


if __name__ == "__main__":
    unittest.main()
