"""
Merkle tree over a batch of claims - RFC 6962 (Certificate Transparency).

Why this exists
---------------
Signing one quote per prediction costs ~3.4 seconds, because creating the
attestation key inside the TPM dominates everything else. Even with the key
reused, a Quote is ~33 ms, which caps you at ~30 receipts/second.

Instead: hash N claims into a Merkle tree and sign only the ROOT. One TPM
operation covers the whole batch. Each receipt then carries a short inclusion
proof - log2(N) hashes - that ties its own claim to that signed root.

    TPM operations per batch:      1        (was N)
    proof size per receipt:        log2(N) hashes
    verifier work per receipt:     log2(N) hashes + one shared signature check

At N = 1024 that is 10 hashes per receipt instead of a 3.4 second key
generation. The TPM stops being the bottleneck; hashing does.

Two details that matter for correctness
---------------------------------------
1. DOMAIN SEPARATION. Leaves are hashed with a 0x00 prefix, internal nodes
   with 0x01. Without it an attacker can present an internal node as if it
   were a leaf, because both are just 32 bytes. That is a real, exploited
   class of bug.

2. ODD NODE HANDLING. The naive fix - duplicate the last node to pad to an
   even count - creates two distinct trees with the same root (the Bitcoin
   CVE-2012-2459 flaw). RFC 6962 instead splits at the largest power of two
   below n, giving an unbalanced but unambiguous tree.
"""
import hashlib
from typing import List, Tuple

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(LEAF_PREFIX + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def _split(n: int) -> int:
    """Largest power of two strictly less than n (RFC 6962 section 2.1).

    Only meaningful for n >= 2. Guarded because a silent return of 1 for
    n <= 1 would make the tree recursion never terminate - it would split
    [x] into [x] and [] forever.
    """
    if n < 2:
        raise ValueError(f"_split needs n >= 2, got {n}")
    k = 1
    while k << 1 < n:
        k <<= 1
    return k


def root(leaves: List[bytes]) -> bytes:
    """Merkle Tree Hash of a list of already-hashed leaves.

    Recurses over indices rather than slices. Slicing copies the list at
    every level, which is O(n log n) memory traffic for no benefit; on large
    batches that is the difference between a copy and a pointer.
    """
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()

    def rec(lo, hi):
        if hi - lo == 1:
            return leaves[lo]
        k = _split(hi - lo)
        return node_hash(rec(lo, lo + k), rec(lo + k, hi))

    return rec(0, n)


def inclusion_proof(leaves: List[bytes], index: int) -> List[Tuple[str, str]]:
    """Audit path for a SINGLE leaf. O(n).

    Fine for verifying or extracting one proof. To get proofs for every leaf
    in a batch, use all_proofs() - calling this in a loop is O(n^2) and the
    difference is not academic: at n=4096 it dropped throughput from ~1100
    receipts/sec to ~70.
    """
    n = len(leaves)
    if not 0 <= index < n:
        raise IndexError(f"index {index} outside batch of {n}")
    if n == 1:
        return []
    k = _split(n)
    if index < k:
        return (inclusion_proof(leaves[:k], index)
                + [("right", root(leaves[k:]).hex())])
    return (inclusion_proof(leaves[k:], index - k)
            + [("left", root(leaves[:k]).hex())])


def all_proofs(leaves: List[bytes]):
    """Root plus the audit path for EVERY leaf, in one pass. O(n log n).

    The naive approach - loop over indices calling inclusion_proof - is
    O(n^2), because each call recomputes the subtree roots that the previous
    call already computed. Here every subtree root is computed exactly once
    on the way back up, and each of the n proofs gains exactly one entry per
    level, so total work is n log n appends.

    Returns (root, [proof_0, proof_1, ...]).
    """
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest(), []

    def rec(lo, hi):
        if hi - lo == 1:
            return leaves[lo], [[]]
        k = _split(hi - lo)
        lroot, lproofs = rec(lo, lo + k)
        rroot, rproofs = rec(lo + k, hi)
        lhex, rhex = lroot.hex(), rroot.hex()
        for p in lproofs:
            p.append(("right", rhex))
        for p in rproofs:
            p.append(("left", lhex))
        return node_hash(lroot, rroot), lproofs + rproofs

    return rec(0, n)


def proof_length(n: int, index: int) -> int:
    """Exact audit-path length for leaf `index` of an n-leaf tree.

    Lets a verifier reject a receipt whose stated batch_size and leaf_index
    contradict the proof it actually carries, instead of treating those
    fields as decorative metadata.
    """
    if not 0 <= index < n:
        raise IndexError(f"index {index} outside batch of {n}")
    if n == 1:
        return 0
    k = _split(n)
    return 1 + (proof_length(k, index) if index < k
                else proof_length(n - k, index - k))


def verify_inclusion(leaf: bytes, proof: List[Tuple[str, str]],
                     expected_root: bytes) -> bool:
    """Recompute the root from one leaf and its audit path."""
    h = leaf
    for side, sibling_hex in proof:
        sib = bytes.fromhex(sibling_hex)
        if side == "right":
            h = node_hash(h, sib)
        elif side == "left":
            h = node_hash(sib, h)
        else:
            return False
    return h == expected_root


def build(claim_bytes: List[bytes]):
    """Convenience: canonical claim bytes -> (root, leaves)."""
    leaves = [leaf_hash(b) for b in claim_bytes]
    return root(leaves), leaves
