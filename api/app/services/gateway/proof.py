"""Merkle leaves/root/proof and custody chain hash calculations."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from psycopg import AsyncConnection

from app import hklib
from app.services.hot_database import custody_repo


def merkle_tree(logs: Sequence[Mapping[str, Any]]) -> tuple[list[bytes], str]:
    """Return raw leaf hashes and the Merkle root (hklib formulas only)."""
    leaves = hklib.merkle_leaves(list(logs))
    return leaves, hklib.merkle_root(leaves)


def compute_merkle(logs: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    leaves, root = merkle_tree(logs)
    return {"leaves": [leaf.hex() for leaf in leaves], "root": root, "leaf_count": len(leaves)}


def merkle_proof(logs: Sequence[Mapping[str, Any]], index: int) -> dict[str, Any]:
    """Merkle proof for one log index in forensic-proof format, verified via hklib."""
    leaves, root = merkle_tree(logs)
    if not 0 <= index < len(leaves):
        raise IndexError("index hors des feuilles Merkle")
    leaf_hash = leaves[index].hex()
    siblings = hklib.merkle_proof(leaves, index)
    return {
        "leaf_hash": leaf_hash,
        "siblings": siblings,
        "root": root,
        "valid": hklib.verify_merkle_proof(leaf_hash, siblings, root),
    }


def custody_hash_for_batch(
    previous_hash: str,
    batch: Mapping[str, Any],
    merkle_root: str,
    pow_difficulty: int,
) -> str:
    """Custody link hash for a received envelope via hklib.custody_hash."""
    return hklib.custody_hash(
        previous_hash,
        str(batch["batch_id"]),
        batch["payload_hash"],
        merkle_root,
        batch["created_at"],
        batch["source_module"],
        int(batch["pow_nonce"]),
        int(pow_difficulty),
    )


def custody_hash_for_link(link: Mapping[str, Any]) -> str:
    """Recompute the expected current_hash of a custody row mapping."""
    return hklib.custody_hash(
        link["previous_hash"],
        str(link["batch_id"]),
        link["payload_hash"],
        link["merkle_root"],
        link["created_at"],
        link["source_module"],
        int(link["pow_nonce"]),
        int(link["pow_difficulty"]),
    )


async def append_custody_link_with_head(
    conn: AsyncConnection,
    batch: Mapping[str, Any],
    previous_hash: str,
    key_fingerprint: str,
    pow_difficulty: int,
    *,
    storage: dict[str, Any] | None = None,
    merkle_root: str | None = None,
) -> dict[str, Any]:
    """Append one link using a known previous_hash (caller holds the chain lock)."""
    root = merkle_root if merkle_root is not None else compute_merkle(batch["logs"])["root"]
    current_hash = custody_hash_for_batch(previous_hash, batch, root, pow_difficulty)
    seq = await custody_repo.insert_link(
        conn,
        batch_id=str(batch["batch_id"]),
        source_module=batch["source_module"],
        key_fingerprint=key_fingerprint.lower(),
        created_at=batch["created_at"],
        event_count=len(batch["logs"]),
        payload_hash=batch["payload_hash"],
        merkle_root=root,
        previous_hash=previous_hash,
        current_hash=current_hash,
        signature_valid=True,
        pow_nonce=int(batch["pow_nonce"]),
        pow_difficulty=int(pow_difficulty),
        storage=storage or {},
    )
    return {
        "seq": seq,
        "previous_hash": previous_hash,
        "current_hash": current_hash,
        "merkle_root": root,
        "batch_id": str(batch["batch_id"]),
    }


async def append_custody_link(
    conn: AsyncConnection,
    batch: Mapping[str, Any],
    key_fingerprint: str,
    pow_difficulty: int,
    *,
    storage: dict[str, Any] | None = None,
    merkle_root: str | None = None,
) -> dict[str, Any]:
    """Serialize one batch into the custody chain (advisory lock + head + insert)."""
    root = merkle_root if merkle_root is not None else compute_merkle(batch["logs"])["root"]
    await custody_repo.lock_chain(conn)
    previous_hash = await custody_repo.get_head_hash(conn)
    if not previous_hash:
        previous_hash = hklib.GENESIS_HASH
    return await append_custody_link_with_head(
        conn,
        batch,
        previous_hash,
        key_fingerprint,
        pow_difficulty,
        storage=storage,
        merkle_root=root,
    )
