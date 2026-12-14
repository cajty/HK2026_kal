"""GET /forensics/search: controlled, masked-by-default proofs with approvals."""

from __future__ import annotations

import asyncio
import base64
import json
import uuid
from typing import Any

from psycopg import AsyncConnection

from app import hklib
from app.core import auth, hashing, pseudonym, timeutil
from app.core.constants import (
    FORENSIC_MAX_RESULTS,
    FORENSIC_PAGE_LIMIT,
    HEADER_APPROVAL_A,
    HEADER_APPROVAL_B,
    HEADER_CASE_ID,
    HEADER_REASON,
    HEADER_ROLE,
    NODES,
)
from app.core.metrics import metrics
from app.core.object_keys import batch_key
from app.services.gateway import audit as audit_service
from app.services.gateway import cleaning
from app.services.gateway.integrity import verify_custody_chain
from app.services.hot_database import custody_repo, events_repo, subject_keys_repo
from app.services.n1_storage import store as n1_store
from app.services.n2_storage import store as n2_store
from app.services.n3_storage import store as n3_store


def _load_archive_logs(clients: dict[str, Any], batch_id: str) -> dict[str, dict[str, Any]]:
    """Read archived cleaned object from N1 (fallback N2/N3) and index logs by log_id."""
    readers = ((clients.get("n1"), n1_store.read_batch), (clients.get("n2"), n2_store.read_batch),
               (clients.get("n3"), n3_store.read_batch))
    for client, reader in readers:
        if client is None:
            continue
        try:
            data = reader(client, batch_id)
            archive = json.loads(data.decode("utf-8"))
            return {str(row["log_id"]): row for row in archive.get("logs", [])}
        except Exception:  # noqa: BLE001 - try next node
            continue
    return {}


async def _deny(
    conn: AsyncConnection,
    *,
    reason: str,
    headers: Any,
) -> tuple[int, dict[str, Any]]:
    metrics.forensic_access.labels(result="denied").inc()
    metrics.forensic_denials.labels(reason=reason).inc()
    role = auth.header_value(headers, HEADER_ROLE, strip=True) or None
    case_id = auth.header_value(headers, HEADER_CASE_ID, strip=True) or None
    justification = auth.header_value(headers, HEADER_REASON, strip=True) or None
    await audit_service.record_audit(
        conn,
        "forensic_denied",
        "denied",
        role=role,
        case_id=case_id,
        reason=justification[:300] if justification else None,
        details={"denial_reason": reason},
    )
    status = 429 if reason == "export" else 403
    return status, {"detail": f"accès forensique refusé ({reason})", "cause": reason}


async def _search_events(conn: AsyncConnection, q: str, *, hmac_key: str, limit: int, offset: int) -> tuple[list[dict[str, Any]], str]:
    text = q.strip()
    try:
        uuid.UUID(text)
        is_uuid = True
    except ValueError:
        is_uuid = False
    if is_uuid:
        event = await events_repo.fetch_by_log_id(conn, text)
        if event is not None:
            return [event], "log_id"
        batch_events = await events_repo.fetch_batch(conn, text)
        if batch_events:
            return batch_events[offset : offset + limit], "batch_id"
        return [], "log_id"
    if len(text) == 64 and all(ch in "0123456789abcdef" for ch in text):
        events = await events_repo.search_by_leaf_hash(conn, text, limit=limit, offset=offset)
        if events:
            return events, "hash"
        link = await custody_repo.find_by_hash(conn, text)
        if link is not None:
            batch_events = await events_repo.fetch_batch(conn, link["batch_id"])
            return batch_events[offset : offset + limit], "hash"
        return [], "hash"
    pseudos = {text, pseudonym.pseudonymize(hmac_key, text)}
    events = await events_repo.search_by_pseudos(conn, list(pseudos), limit=limit, offset=offset)
    return events, "pseudonym"


def _proof_for_event(
    event: dict[str, Any],
    leaves: list[str],
    custody: dict[str, Any],
    *,
    chain_valid: bool,
) -> dict[str, Any]:
    leaf_hash = event["leaf_hash"]
    index = int(event["leaf_index"])
    siblings: list[dict[str, str]] = []
    valid = False
    if leaves and 0 <= index < len(leaves):
        leaf_bytes = [bytes.fromhex(h) for h in leaves]
        siblings = hklib.merkle_proof(leaf_bytes, index)
        root = hklib.merkle_root(leaf_bytes)
        root_matches = hashing.hash_equal(root, custody["merkle_root"])
        valid = hklib.verify_merkle_proof(leaf_hash, siblings, root) and root_matches
        root_out = custody["merkle_root"] if root_matches else root
    else:
        root_out = custody["merkle_root"]
    storage = custody.get("storage") or {}
    storage_nodes = [node for node in NODES if node in storage]
    return {
        "log": {"log_id": str(event["log_id"]), "content": event["content_masked"]},
        "merkle_proof": {
            "leaf_hash": leaf_hash,
            "siblings": siblings,
            "root": root_out,
            "valid": bool(valid),
        },
        "custody": {
            "batch_id": str(custody["batch_id"]),
            "source_module": custody["source_module"],
            "received_at": timeutil.isoformat_utc(custody["received_at"]),
            "storage_nodes": storage_nodes,
            "chain_valid": bool(chain_valid),
            "signature_valid": bool(custody["signature_valid"]),
            "integrity_status": custody["integrity_status"],
        },
    }


def _unwrap_row_key(master_key: str, subject_pseudo: str, row: dict[str, Any] | None) -> bytes | None:
    if row is None or row.get("destroyed_at") is not None or row.get("wrapped_key") is None:
        return None
    try:
        return cleaning.unwrap_subject_key(master_key, subject_pseudo, row["wrapped_key"])
    except Exception:  # noqa: BLE001
        return None


async def _load_subject_key(
    conn: AsyncConnection, app: Any, subject_pseudo: str, key_cache: dict[str, bytes | None]
) -> bytes | None:
    if subject_pseudo in key_cache:
        return key_cache[subject_pseudo]
    row = await subject_keys_repo.get_key(conn, subject_pseudo)
    key = _unwrap_row_key(app.state.settings.master_key, subject_pseudo, row)
    key_cache[subject_pseudo] = key
    return key


def _archived_personal(archive_logs: dict[str, dict[str, Any]], event: dict[str, Any]) -> str | None:
    archived = archive_logs.get(str(event["log_id"]))
    if archived is None or not archived.get("encrypted_personal"):
        return None
    return str(archived["encrypted_personal"])


def _decode_event_content(data_key: bytes, subject_pseudo: str, encrypted_personal: str) -> str | None:
    try:
        blob = base64.b64decode(encrypted_personal)
        personal = cleaning.decrypt_personal(data_key, subject_pseudo, blob)
        return hklib.canonical_json(personal).decode("utf-8")
    except Exception:  # noqa: BLE001 - erased/corrupted content stays masked
        return None


async def _decrypt_event(
    conn: AsyncConnection,
    app: Any,
    event: dict[str, Any],
    archive_logs: dict[str, dict[str, Any]],
    key_cache: dict[str, bytes | None],
) -> str | None:
    subject_pseudo = event.get("subject_pseudo")
    if not subject_pseudo:
        return None
    data_key = await _load_subject_key(conn, app, subject_pseudo, key_cache)
    if data_key is None:
        return None
    encrypted_personal = _archived_personal(archive_logs, event)
    if encrypted_personal is None:
        return None
    return _decode_event_content(data_key, subject_pseudo, encrypted_personal)


def _approvals_present(headers: Any) -> bool:
    return bool(
        auth.header_value(headers, HEADER_APPROVAL_A, strip=True)
        or auth.header_value(headers, HEADER_APPROVAL_B, strip=True)
    )


def _invalid_page(limit: int, offset: int) -> bool:
    if limit > FORENSIC_PAGE_LIMIT or limit <= 0:
        return True
    return offset < 0 or offset + limit > FORENSIC_MAX_RESULTS


def _denial_reason(reason: str | None) -> str:
    return reason if reason is not None else "role"


async def _authorize_search(
    conn: AsyncConnection,
    app: Any,
    headers: Any,
    *,
    limit: int,
    offset: int,
) -> tuple[Any, bool, tuple[int, dict[str, Any]] | None]:
    validated, denied_reason = auth.validate_forensic_headers(headers)
    if validated is None:
        return None, False, await _deny(conn, reason=_denial_reason(denied_reason), headers=headers)
    if _invalid_page(limit, offset):
        return None, False, await _deny(conn, reason="export", headers=headers)
    settings = app.state.settings
    decrypt = auth.has_both_approvals(headers, settings.approval_a, settings.approval_b)
    if _approvals_present(headers) and not decrypt:
        return None, False, await _deny(conn, reason="approval", headers=headers)
    return validated, decrypt, None


async def _get_cached_custody(
    conn: AsyncConnection, batch_id: str, cache: dict[str, dict[str, Any] | None]
) -> dict[str, Any] | None:
    if batch_id not in cache:
        cache[batch_id] = await custody_repo.get_link(conn, batch_id)
    return cache[batch_id]


async def _get_cached_leaves(
    conn: AsyncConnection, batch_id: str, cache: dict[str, list[str]]
) -> list[str]:
    if batch_id not in cache:
        cache[batch_id] = await events_repo.leaf_hashes_for_batch(conn, batch_id)
    return cache[batch_id]


async def _get_cached_archive_logs(
    app: Any, batch_id: str, cache: dict[str, dict[str, dict[str, Any]]]
) -> dict[str, dict[str, Any]]:
    if batch_id not in cache:
        cache[batch_id] = await asyncio.to_thread(_load_archive_logs, app.state.minio, batch_id)
    return cache[batch_id]


async def _event_result(
    conn: AsyncConnection,
    app: Any,
    event: dict[str, Any],
    *,
    chain_valid: bool,
    decrypt: bool,
    custody_cache: dict[str, dict[str, Any] | None],
    leaves_cache: dict[str, list[str]],
    archive_cache: dict[str, dict[str, dict[str, Any]]],
    key_cache: dict[str, bytes | None],
) -> dict[str, Any] | None:
    batch_id = str(event["batch_id"])
    custody = await _get_cached_custody(conn, batch_id, custody_cache)
    if custody is None:
        return None
    leaves = await _get_cached_leaves(conn, batch_id, leaves_cache)
    item = _proof_for_event(event, leaves, custody, chain_valid=chain_valid)
    if decrypt:
        archive_logs = await _get_cached_archive_logs(app, batch_id, archive_cache)
        content = await _decrypt_event(conn, app, event, archive_logs, key_cache)
        if content is not None:
            item["log"]["content"] = content
    return item


async def _collect_search_results(
    conn: AsyncConnection,
    app: Any,
    events: list[dict[str, Any]],
    *,
    chain_valid: bool,
    decrypt: bool,
) -> list[dict[str, Any]]:
    custody_cache: dict[str, dict[str, Any] | None] = {}
    leaves_cache: dict[str, list[str]] = {}
    archive_cache: dict[str, dict[str, dict[str, Any]]] = {}
    key_cache: dict[str, bytes | None] = {}
    results: list[dict[str, Any]] = []
    for event in events:
        item = await _event_result(
            conn,
            app,
            event,
            chain_valid=chain_valid,
            decrypt=decrypt,
            custody_cache=custody_cache,
            leaves_cache=leaves_cache,
            archive_cache=archive_cache,
            key_cache=key_cache,
        )
        if item is not None:
            results.append(item)
    return results


async def _chain_valid_for(conn: AsyncConnection, events: list[dict[str, Any]]) -> bool:
    if not events:
        return True
    return await verify_custody_chain(conn)


async def _record_search_audit(
    conn: AsyncConnection,
    validated: Any,
    base_details: dict[str, Any],
    decrypt: bool,
) -> None:
    await audit_service.record_audit(
        conn,
        "forensic_search",
        "allowed",
        role=validated.role,
        case_id=validated.case_id,
        reason=validated.reason,
        details=base_details,
    )
    if decrypt:
        await audit_service.record_audit(
            conn,
            "forensic_decrypt",
            "allowed",
            role=validated.role,
            case_id=validated.case_id,
            reason=validated.reason,
            details={"result_count": base_details["result_count"]},
        )


async def search(
    conn: AsyncConnection,
    app: Any,
    *,
    headers: Any,
    q: str,
    limit: int = FORENSIC_PAGE_LIMIT,
    offset: int = 0,
) -> tuple[int, dict[str, Any]]:
    """Controlled forensic search; writes audit rows and returns proof object(s)."""
    validated, decrypt, denied = await _authorize_search(
        conn, app, headers, limit=limit, offset=offset
    )
    if denied is not None:
        return denied
    settings = app.state.settings
    events, query_type = await _search_events(
        conn, q, hmac_key=settings.hmac_key, limit=limit, offset=offset
    )
    chain_valid = await _chain_valid_for(conn, events)
    results = await _collect_search_results(
        conn, app, events, chain_valid=chain_valid, decrypt=decrypt
    )
    metrics.forensic_access.labels(result="allowed").inc()
    base_details = {
        "query_type": query_type,
        "result_count": len(results),
        "decrypted": bool(decrypt),
        "limit": limit,
        "offset": offset,
    }
    await _record_search_audit(conn, validated, base_details, decrypt)
    body: dict[str, Any] = {
        "query": q,
        "results": results,
        "count": len(results),
        "limit": limit,
        "offset": offset,
        "masked": not decrypt,
        "decrypted": bool(decrypt),
    }
    if results:
        body.update(results[0])
    return 200, body
