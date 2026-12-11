"""Consistent-hash ring and fixed shard layout.

The key space of package ids is first mapped onto a fixed number of shards
(``SHARD_COUNT``) with a stable SHA-256 derived position.  Shards are then
assigned to ring members through a classic consistent-hash ring built from
per-node virtual tokens.

All functions are pure and deterministic so that every component (gateway,
load generator, verifier) computes the same placement from the same member
list.  Rebalancing changes the member list and only the shards whose
``owner_for_shard`` result changes are migrated.
"""

from __future__ import annotations

import bisect
import hashlib
import json
from typing import Dict, Iterable, List, Sequence, Tuple

SHARD_COUNT = 128
VNODE_PER_NODE = 160

# Domain separation keeps the three hash roles independent.
_KEY_DOMAIN = "edgehash|key-shard|"
_SHARD_TOKEN_DOMAIN = "edgehash|shard-token|"
_VNODE_DOMAIN = "edgehash|vnode|"


def hash_int(text: str) -> int:
    """Return the first 8 bytes of SHA-256(text) as a big-endian uint64."""
    digest = hashlib.sha256(text.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big")


def shard_of_key(package_id: str, shard_count: int = SHARD_COUNT) -> int:
    """Map a package id to its fixed shard id."""
    return hash_int(_KEY_DOMAIN + package_id) % shard_count


def shard_position(shard_id: int) -> int:
    """Ring position (uint64) of a shard token."""
    return hash_int(_SHARD_TOKEN_DOMAIN + str(shard_id))


def vnode_position(node_id: str, vnode: int) -> int:
    return hash_int(f"{_VNODE_DOMAIN}{node_id}|{vnode}")


def build_ring(members: Sequence[str], vnodes: int = VNODE_PER_NODE
               ) -> Tuple[List[int], Dict[int, str]]:
    """Build the sorted token ring.

    Returns ``(positions, owner_at_position)`` where ``positions`` is sorted
    and ``owner_at_position`` maps a position to its node id.
    """
    if not members:
        raise ValueError("ring requires at least one member")
    positions: List[int] = []
    owner_at: Dict[int, str] = {}
    for node_id in members:
        for v in range(vnodes):
            pos = vnode_position(node_id, v)
            # Extremely unlikely collision; keep both tokens deterministically.
            while pos in owner_at:
                pos = (pos + 1) % (1 << 64)
            positions.append(pos)
            owner_at[pos] = node_id
    positions.sort()
    return positions, owner_at


def owner_for_shard(shard_id: int, members: Sequence[str],
                    ring: Tuple[List[int], Dict[int, str]] | None = None) -> str:
    """Return the ring member that owns ``shard_id`` (clockwise successor)."""
    if ring is None:
        ring = build_ring(members)
    positions, owner_at = ring
    pos = shard_position(shard_id)
    idx = bisect.bisect_right(positions, pos)
    if idx >= len(positions):
        idx = 0  # wrap around the ring
    return owner_at[positions[idx]]


def placement_for_members(members: Sequence[str],
                          shard_count: int = SHARD_COUNT
                          ) -> Dict[int, str]:
    """Compute the full ``shard -> owner`` placement for a member list."""
    ring = build_ring(members)
    return {s: owner_for_shard(s, members, ring) for s in range(shard_count)}


def placement_delta(old_members: Sequence[str], new_members: Sequence[str],
                    shard_count: int = SHARD_COUNT
                    ) -> List[Tuple[int, str, str]]:
    """Return ``(shard, old_owner, new_owner)`` for shards that move."""
    old = placement_for_members(old_members, shard_count)
    new = placement_for_members(new_members, shard_count)
    return [(s, old[s], new[s]) for s in range(shard_count)
            if old[s] != new[s]]


def ring_geometry(members: Sequence[str], shard_count: int = SHARD_COUNT
                  ) -> Dict[str, object]:
    """Produce visualization data for the web console.

    Positions are normalized to ``[0, 1)``.  Includes node virtual tokens and
    every shard token with its computed owner.
    """
    positions, owner_at = build_ring(members)
    modulus = float(1 << 64)
    vnodes = [
        {"node": owner_at[p], "pos": p / modulus}
        for p in positions
    ]
    placement = placement_for_members(members, shard_count)
    shards = [
        {"shard": s, "pos": shard_position(s) / modulus,
         "owner": placement[s]}
        for s in range(shard_count)
    ]
    return {
        "members": list(members),
        "shard_count": shard_count,
        "vnode_count_per_node": VNODE_PER_NODE,
        "vnodes": vnodes,
        "shards": shards,
        "placement": {str(s): owner for s, owner in placement.items()},
    }


def canonical_json(obj: object) -> str:
    """Deterministic JSON serialization used for request fingerprints."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False)
