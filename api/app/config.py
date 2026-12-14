"""Read HK_* environment variables into settings; no hardcoded values."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


def _env_int(name: str, default: int) -> int:
    return int(os.environ.get(name, str(default)))


@dataclass(frozen=True)
class Settings:
    """Official environment variables, exact HK_* names from `.env.example`."""

    team_slug: str = field(default_factory=lambda: _env("HK_TEAM_SLUG", "inconnue"))
    public_port: int = field(default_factory=lambda: _env_int("HK_PUBLIC_PORT", 19443))
    grafana_port: int = field(default_factory=lambda: _env_int("HK_GRAFANA_PORT", 19300))
    grafana_admin_password: str = field(default_factory=lambda: _env("HK_GRAFANA_ADMIN_PASSWORD"), repr=False)

    generator_public_key_b64: str = field(default_factory=lambda: _env("HK_GENERATOR_PUBLIC_KEY_B64"))
    generator_key_fingerprint: str = field(
        default_factory=lambda: _env("HK_GENERATOR_KEY_FINGERPRINT").lower()
    )

    jury_token: str = field(default_factory=lambda: _env("HK_JURY_TOKEN"), repr=False)
    approval_a: str = field(default_factory=lambda: _env("HK_APPROVAL_A"), repr=False)
    approval_b: str = field(default_factory=lambda: _env("HK_APPROVAL_B"), repr=False)
    hmac_key: str = field(default_factory=lambda: _env("HK_HMAC_KEY"), repr=False)
    master_key: str = field(default_factory=lambda: _env("HK_MASTER_KEY"), repr=False)

    db_name: str = field(default_factory=lambda: _env("HK_DB_NAME", "hk2026"))
    db_user: str = field(default_factory=lambda: _env("HK_DB_USER", "hk2026"))
    db_password: str = field(default_factory=lambda: _env("HK_DB_PASSWORD"), repr=False)

    minio_user: str = field(default_factory=lambda: _env("HK_MINIO_ROOT_USER"))
    minio_password: str = field(default_factory=lambda: _env("HK_MINIO_ROOT_PASSWORD"), repr=False)

    hot_retention_hours: int = field(default_factory=lambda: _env_int("HK_HOT_RETENTION_HOURS", 24))
    worm_retention_days: int = field(default_factory=lambda: _env_int("HK_WORM_RETENTION_DAYS", 365))
    integrity_interval_s: int = field(
        default_factory=lambda: _env_int("HK_INTEGRITY_INTERVAL_SECONDS", 10)
    )

    @property
    def db_dsn(self) -> str:
        return f"host=hot dbname={self.db_name} user={self.db_user} password={self.db_password}"

    @classmethod
    def from_env(cls) -> "Settings":
        return cls()
