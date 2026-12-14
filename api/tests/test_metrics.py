"""Metric names, types and labels must match the official contracts."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.core.metrics import metrics  # noqa: E402

# attribute -> (exposed name, labelnames, type)
EXPECTED = {
    # 14 required metrics
    "logs_received": ("hk_logs_received_total", (), "counter"),
    "logs_accepted": ("hk_logs_accepted_total", (), "counter"),
    "batches": ("hk_batches_total", ("result",), "counter"),
    "ingestion_seconds": ("hk_ingestion_seconds", (), "histogram"),
    "pow_validations": ("hk_pow_validations_total", ("result",), "counter"),
    "pow_difficulty": ("hk_pow_difficulty", (), "gauge"),
    "replication_lag": ("hk_replication_lag_seconds", ("node",), "gauge"),
    "storage_healthy": ("hk_storage_healthy", ("node",), "gauge"),
    "integrity_last_verification": ("hk_integrity_last_verification_timestamp", (), "gauge"),
    "integrity_incidents": ("hk_integrity_incidents_total", (), "counter"),
    "restorations": ("hk_restorations_total", ("source", "target"), "counter"),
    "secret_redactions": ("hk_secret_redactions_total", ("kind",), "counter"),
    "privacy_erasure": ("hk_privacy_erasure_total", ("result",), "counter"),
    "forensic_access": ("hk_forensic_access_total", ("result",), "counter"),
    # 15 dashboard metrics
    "http_requests": ("hk_http_requests_total", ("route", "method", "code"), "counter"),
    "http_duration": ("hk_http_request_duration_seconds", ("route",), "histogram"),
    "build_info": ("hk_build_info", ("team",), "gauge"),
    "custody_chain_length": ("hk_custody_chain_length", (), "gauge"),
    "privacy_subjects": ("hk_privacy_subjects", ("state",), "gauge"),
    "integrity_incidents_open": ("hk_integrity_incidents_open", (), "gauge"),
    "rejections": ("hk_rejections_total", ("cause",), "counter"),
    "pow_window_events": ("hk_pow_window_events", (), "gauge"),
    "replication_writes": ("hk_replication_writes_total", ("node", "result"), "counter"),
    "replication_pending": ("hk_replication_pending_objects", ("node",), "gauge"),
    "integrity_objects_verified": ("hk_integrity_objects_verified_total", (), "counter"),
    "integrity_verification_seconds": ("hk_integrity_verification_duration_seconds", (), "histogram"),
    "chain_valid": ("hk_chain_valid", ("chain",), "gauge"),
    "audit_entries": ("hk_audit_entries_total", ("action", "result"), "counter"),
    "forensic_denials": ("hk_forensic_denials_total", ("reason",), "counter"),
}


class MetricsTest(unittest.TestCase):
    def test_exact_names_labels_and_types(self) -> None:
        self.assertEqual(len(EXPECTED), 29)
        for attr, (name, labels, kind) in EXPECTED.items():
            metric = getattr(metrics, attr)
            expected_base = name[: -len("_total")] if kind == "counter" else name
            self.assertEqual(metric._name, expected_base, attr)
            self.assertEqual(metric._type, kind, attr)
            self.assertEqual(tuple(metric._labelnames), labels, attr)


if __name__ == "__main__":
    unittest.main()
