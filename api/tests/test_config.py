"""Settings must read the official HK_* environment variable names exactly."""

import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.config import Settings  # noqa: E402

ENV = {
    "HK_TEAM_SLUG": "mon-equipe",
    "HK_PUBLIC_PORT": "19443",
    "HK_GRAFANA_PORT": "19300",
    "HK_GRAFANA_ADMIN_PASSWORD": "grafana-secret",
    "HK_GENERATOR_PUBLIC_KEY_B64": "cHVibGljLWtleQ==",
    "HK_GENERATOR_KEY_FINGERPRINT": "ABCDEF0123456789",
    "HK_JURY_TOKEN": "jury-secret",
    "HK_APPROVAL_A": "approval-a-secret",
    "HK_APPROVAL_B": "approval-b-secret",
    "HK_HMAC_KEY": "hmac-secret",
    "HK_MASTER_KEY": "master-secret",
    "HK_DB_NAME": "hk_db",
    "HK_DB_USER": "hk_user",
    "HK_DB_PASSWORD": "db-secret",
    "HK_MINIO_ROOT_USER": "minio-user",
    "HK_MINIO_ROOT_PASSWORD": "minio-secret",
    "HK_HOT_RETENTION_HOURS": "12",
    "HK_WORM_RETENTION_DAYS": "30",
    "HK_INTEGRITY_INTERVAL_SECONDS": "5",
}


class SettingsTest(unittest.TestCase):
    def test_reads_exact_env_names(self) -> None:
        with patch.dict(os.environ, ENV, clear=True):
            settings = Settings()
        self.assertEqual(settings.team_slug, "mon-equipe")
        self.assertEqual(settings.public_port, 19443)
        self.assertEqual(settings.grafana_port, 19300)
        self.assertEqual(settings.grafana_admin_password, "grafana-secret")
        self.assertEqual(settings.generator_public_key_b64, "cHVibGljLWtleQ==")
        self.assertEqual(settings.generator_key_fingerprint, "abcdef0123456789")
        self.assertEqual(settings.jury_token, "jury-secret")
        self.assertEqual(settings.approval_a, "approval-a-secret")
        self.assertEqual(settings.approval_b, "approval-b-secret")
        self.assertEqual(settings.hmac_key, "hmac-secret")
        self.assertEqual(settings.master_key, "master-secret")
        self.assertEqual(settings.db_name, "hk_db")
        self.assertEqual(settings.db_user, "hk_user")
        self.assertEqual(settings.db_password, "db-secret")
        self.assertEqual(settings.db_dsn, "host=hot dbname=hk_db user=hk_user password=db-secret")
        self.assertEqual(settings.minio_user, "minio-user")
        self.assertEqual(settings.minio_password, "minio-secret")
        self.assertEqual(settings.hot_retention_hours, 12)
        self.assertEqual(settings.worm_retention_days, 30)
        self.assertEqual(settings.integrity_interval_s, 5)

    def test_secrets_are_not_in_repr(self) -> None:
        with patch.dict(os.environ, ENV, clear=True):
            text = repr(Settings())
        for secret in (
            "grafana-secret",
            "jury-secret",
            "approval-a-secret",
            "approval-b-secret",
            "hmac-secret",
            "master-secret",
            "db-secret",
            "minio-secret",
        ):
            self.assertNotIn(secret, text)


if __name__ == "__main__":
    unittest.main()
