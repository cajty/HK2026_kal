"""Pseudonymize values with HK_HMAC_KEY (wraps hklib.pseudonym) and provide safe log form."""

from __future__ import annotations

from collections.abc import Mapping
from functools import lru_cache
from typing import Any

from app import hklib


@lru_cache(maxsize=8192)
def _pseudonym_cached(hmac_key: str, value: str, length: int) -> str:
    return hklib.pseudonym(hmac_key, value, length)


def pseudonymize(hmac_key: str, value: str, length: int = 16) -> str:
    return _pseudonym_cached(hmac_key, value, length)


@lru_cache(maxsize=4096)
def _sender_cached(hmac_key: str, source_module: str, client_ip: str) -> str:
    return hklib.pseudonym(hmac_key, f"{source_module}|{client_ip}", 16)


def sender_pseudonym(hmac_key: str, source_module: str, client_ip: str) -> str:
    """HMAC(HK_HMAC_KEY, source_module + '|' + IP), 16 hex chars (rejections row)."""
    return _sender_cached(hmac_key, source_module, client_ip)


def pseudonymize_fields(
    hmac_key: str, fields: Mapping[str, Any], *, length: int = 16
) -> dict[str, str]:
    return {key: hklib.pseudonym(hmac_key, str(value), length) for key, value in fields.items()}


def safe_log_form(hmac_key: str, value: str, *, label: str = "id", length: int = 16) -> str:
    """Correlation form safe for logs: never contains the original value."""
    return f"{label}=pseudo:{hklib.pseudonym(hmac_key, value, length)}"
