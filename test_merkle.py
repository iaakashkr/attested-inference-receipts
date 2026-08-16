"""
Tests for the Merkle tree. No TPM needed.

Crypto code that is subtly wrong still looks like it works, so these cover the
edge cases rather than just the happy path: single leaf, two leaves, odd
counts, every index in every size, and the two classic attacks.

Run:  python test_merkle.py
"""
import hashlib
from merkle import (leaf_hash, node_hash, root, inclusion_proof, all_proofs,
                    verify_inclusion, build, _split, LEAF_PREFIX, NODE_PREFIX)

fails = []


def check(name, cond, detail=""):
    if cond:
        print(f"  [ok] {name}")
    else:
        print(f"  [FAIL] {name}  {detail}")
        fails.append(name)


def main():
    print("split points (largest power of 2 < n):")
    for n, want in [(2, 1), (3, 2), (4, 2), (5, 4), (8, 4), (9, 8), (1000, 512)]:
        check(f"_split({n}) == {want}", _split(n) == want, f"got {_split(n)}")

    print("\nRFC 6962 reference vectors:")
    empty = root([])
    check("empty tree == SHA256('')", empty == hashlib.sha256(b"").digest())
    one = leaf_hash(b"a")
    check("single leaf tree == that leaf", root([one]) == one)
    two = [leaf_hash(b"a"), leaf_hash(b"b")]
    check("two leaves == node(l0,l1)", root(two) == node_hash(two[0], two[1]))

    print("\ninclusion proofs - every index, every size 1..33:")
    bad = []
    for n in range(1, 34):
        leaves = [leaf_hash(f"claim-{i}".encode()) for i in range(n)]
        r = root(leaves)
        for i in range(n):
            p = inclusion_proof(leaves, i)
            if not verify_inclusion(leaves[i], p, r):
                bad.append((n, i))
    check(f"all {sum(range(1,34))} (size,index) pairs verify",
          not bad, f"failed: {bad[:5]}")

    print("\nproof size is logarithmic:")
    for n in [2, 16, 1024, 4096]:
        leaves = [leaf_hash(str(i).encode()) for i in range(n)]
        sz = len(inclusion_proof(leaves, 0))
        want = (n - 1).bit_length()
        check(f"n={n:<5} proof has {sz} hashes (<= {want})", sz <= want)

    print("\nrejection - a proof must not verify for the wrong leaf:")
    leaves = [leaf_hash(f"claim-{i}".encode()) for i in range(8)]
    r = root(leaves)
    p3 = inclusion_proof(leaves, 3)
    check("leaf 3's proof rejects leaf 4",
          not verify_inclusion(leaves[4], p3, r))
    check("leaf 3's proof rejects a forged leaf",
          not verify_inclusion(leaf_hash(b"forged"), p3, r))
    check("tampered sibling is rejected",
          not verify_inclusion(leaves[3],
                               [("right", "00" * 32)] + p3[1:], r))
    check("truncated proof is rejected",
          not verify_inclusion(leaves[3], p3[:-1], r))
    check("reordered proof is rejected",
          not verify_inclusion(leaves[3], list(reversed(p3)), r))
    check("flipped side is rejected",
          not verify_inclusion(
              leaves[3],
              [("left" if s == "right" else "right", h) for s, h in p3], r))

    print("\nsecond-preimage resistance (domain separation):")
    # Without the 0x00/0x01 prefixes an internal node could be replayed as a
    # leaf, because both are 32 bytes and indistinguishable.
    a, b = leaf_hash(b"a"), leaf_hash(b"b")
    internal = node_hash(a, b)
    check("leaf hash != node hash for the same bytes",
          leaf_hash(internal) != internal)
    check("prefixes actually differ", LEAF_PREFIX != NODE_PREFIX)

    print("\nunbalanced trees are unambiguous (CVE-2012-2459 class):")
    # Duplicating the last node to pad would make these two collide.
    three = [leaf_hash(f"x{i}".encode()) for i in range(3)]
    four_dup = three + [three[2]]
    check("root([a,b,c]) != root([a,b,c,c])",
          root(three) != root(four_dup))

    print("\nany change to a claim changes the root:")
    base = [f"claim-{i}".encode() for i in range(16)]
    r0, _ = build(base)
    changed = list(base); changed[7] = b"claim-7-tampered"
    r1, _ = build(changed)
    check("one altered claim -> different root", r0 != r1)
    reordered = list(base); reordered[0], reordered[1] = reordered[1], reordered[0]
    r2, _ = build(reordered)
    check("reordered claims -> different root", r0 != r2)

    print("\nall_proofs() agrees with the single-proof path:")
    mismatched = []
    for n in list(range(1, 20)) + [31, 32, 33, 100]:
        leaves = [leaf_hash(f"c{i}".encode()) for i in range(n)]
        r_slow = root(leaves)
        r_fast, proofs = all_proofs(leaves)
        if r_fast != r_slow:
            mismatched.append(f"root n={n}")
        if len(proofs) != n:
            mismatched.append(f"count n={n}")
        for i in range(n):
            if proofs[i] != inclusion_proof(leaves, i):
                mismatched.append(f"proof n={n} i={i}")
            if not verify_inclusion(leaves[i], proofs[i], r_fast):
                mismatched.append(f"verify n={n} i={i}")
    check("identical roots and proofs across 23 sizes",
          not mismatched, f"{mismatched[:4]}")

    print("\nall_proofs() is not quadratic:")
    import time as _t
    timings = {}
    for n in (256, 1024, 4096):
        leaves = [leaf_hash(str(i).encode()) for i in range(n)]
        s = _t.perf_counter()
        all_proofs(leaves)
        timings[n] = _t.perf_counter() - s
    # n log n growth from 1024 -> 4096 is ~4.8x; quadratic would be ~16x
    growth = timings[4096] / max(timings[1024], 1e-9)
    check(f"4x the leaves costs {growth:.1f}x the time (quadratic would be ~16x)",
          growth < 10)
    for n, t in timings.items():
        print(f"       n={n:<6} {t*1000:7.1f} ms   ({n/t:,.0f} proofs/sec)")

    print("\nbounds:")
    try:
        inclusion_proof([leaf_hash(b"a")], 5)
        check("out-of-range index raises", False, "did not raise")
    except IndexError:
        check("out-of-range index raises", True)

    print()
    if fails:
        print(f"FAILED: {len(fails)} -> {fails}")
        return 1
    print("ALL MERKLE TESTS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
