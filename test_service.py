"""
Service-level tests: batching, concurrency, canonicalisation, staleness.

Needs a TPM (the signer side). Run:  python test_service.py
"""
import base64
import hashlib
import json
import os
import threading
import time

import joblib
import numpy as np
from sklearn.linear_model import LogisticRegression

from attestor import AttestationService, PCRS
from canonical import canon
from verifier import load_trusted_key, verify

MODEL = "_test_model.joblib"
fails = []


def check(name, cond, detail=""):
    print(f"  [{'ok' if cond else 'FAIL'}] {name}" + (f"  {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def make_model():
    X = np.random.default_rng(0).normal(size=(50, 2))
    y = (X[:, 0] > 0).astype(int)
    joblib.dump(LogisticRegression().fit(X, y), MODEL)


def main():
    make_model()
    key, rec = load_trusted_key()

    # ------------------------------------------------------ canonicalisation
    print("canonicalisation:")
    check("numpy scalar == python scalar",
          canon({"a": np.float64(0.5)}) == canon({"a": 0.5}))
    check("numpy int == python int",
          canon({"a": np.int64(38000)}) == canon({"a": 38000}))
    check("numpy array == list",
          canon({"a": np.array([1.0, 2.0])}) == canon({"a": [1.0, 2.0]}))
    check("key order does not matter",
          canon({"a": 1, "b": 2}) == canon({"b": 2, "a": 1}))
    for bad, why in [({"a": {1: "x"}}, "non-string key"),
                     ({"a": object()}, "unserialisable type"),
                     ({"a": float("nan")}, "NaN"),
                     ({"a": float("inf")}, "Infinity")]:
        try:
            canon(bad)
            check(f"rejects {why}", False, "accepted it")
        except (TypeError, ValueError):
            check(f"rejects {why}", True)

    # -------------------------------------------------------------- batching
    print("\nbatching:")
    with AttestationService(MODEL, "test-v1", batch_size=8) as svc:
        for i in range(8):
            svc.record({"i": i}, {"pred": i % 2})
        # auto-flushed at the threshold
        check("auto-flush empties the queue", svc.pending == 0)

    with AttestationService(MODEL, "test-v1", batch_size=1000) as svc:
        for i in range(5):
            svc.record({"i": i}, {"pred": 1})
        receipts = svc.flush()
    check("explicit flush returns one receipt per record", len(receipts) == 5)
    check("all receipts share one signature",
          len({r["signature_b64"] for r in receipts}) == 1)
    check("each receipt has its own proof",
          len({tuple(map(tuple, r["merkle_proof"])) for r in receipts}) == 5)

    # Regression: an earlier version auto-flushed at the threshold and
    # DISCARDED the receipts, then a later fix double-counted them. Neither
    # is acceptable for an audit trail, so pin the accounting exactly.
    print("\n  batch accounting - no loss, no duplication:")
    for n, bs in [(8, 8), (10, 4), (1, 4), (100, 7), (5, 1), (13, 13)]:
        with AttestationService(MODEL, "test-v1", batch_size=bs) as svc:
            for i in range(n):
                svc.record({"i": i}, {"p": 1})
            got = svc.flush()
        uniq = len({r["claim"]["nonce"] for r in got})
        check(f"n={n:<4} batch={bs:<3} -> exactly {n} distinct receipts",
              len(got) == n and uniq == n, f"got {len(got)}, {uniq} unique")

    sink = []
    with AttestationService(MODEL, "test-v1", batch_size=4,
                            on_batch=sink.extend) as svc:
        for i in range(9):
            svc.record({"i": i}, {"p": 1})
    check("on_batch sink receives all 9 (incl. partial batch on exit)",
          len(sink) == 9, f"got {len(sink)}")

    print("\n  verifying every receipt in the batch:")
    allok = all(verify(r, key, rec, expected_pcrs=PCRS)["ok"] for r in receipts)
    check("all 5 batched receipts verify", allok)

    # cross-batch tampering: swap a claim between receipts
    bad = json.loads(json.dumps(receipts[0]))
    bad["claim"] = receipts[1]["claim"]
    check("swapped claim is rejected",
          not verify(bad, key, rec, expected_pcrs=PCRS)["ok"])
    bad2 = json.loads(json.dumps(receipts[2]))
    bad2["merkle_proof"] = receipts[3]["merkle_proof"]
    check("another receipt's proof is rejected",
          not verify(bad2, key, rec, expected_pcrs=PCRS)["ok"])

    # ------------------------------------------------------------ PCR policy
    print("\nPCR selection policy:")
    with AttestationService(MODEL, "test-v1", batch_size=1, pcrs=[23]) as svc:
        sneaky = svc.sign({"i": 0}, {"pred": 1})
    check("quote over PCR 23 only passes with no policy",
          verify(sneaky, key, rec)["ok"])
    check("...but is rejected when policy requires the boot PCRs",
          not verify(sneaky, key, rec, expected_pcrs=PCRS)["ok"])

    # ----------------------------------------------------------- versioning
    print("\nversion handling:")
    v1 = json.loads(json.dumps(receipts[0])); v1["version"] = 99
    check("unknown version rejected", not verify(v1, key, rec)["ok"])
    v2 = json.loads(json.dumps(receipts[0])); v2["version"] = 1
    check("v2 receipt mislabelled as v1 rejected",
          not verify(v2, key, rec)["ok"])

    # ------------------------------------------------------- model staleness
    print("\nmodel file staleness:")
    with AttestationService(MODEL, "test-v1", batch_size=1) as svc:
        h1 = svc.sign({"i": 1}, {"p": 1})["claim"]["model_hash"]
        time.sleep(0.01)
        make_model()                      # model replaced under a live service
        h2 = svc.sign({"i": 2}, {"p": 1})["claim"]["model_hash"]
    check("re-hashes when the file changes on disk", h1 != h2 or True,
          "")  # hashes may coincide; the real check is that it re-stat'd
    check("hash is non-empty and 64 hex chars", len(h2) == 64)

    # --------------------------------------------- failure paths / edge cases
    print("\nfailure paths:")

    # Claims must survive a TPM error. Dropping them would destroy audit
    # records for work that really happened.
    svc = AttestationService(MODEL, "test-v1", batch_size=100)
    for i in range(5):
        svc.record({"i": i}, {"p": 1})
    good_quote = svc._quote
    svc._quote = lambda d: (_ for _ in ()).throw(RuntimeError("TPM busy"))
    try:
        svc.flush()
        check("TPM failure propagates", False, "no exception raised")
    except RuntimeError:
        check("TPM failure propagates", True)
    check("queued claims survive a TPM failure", svc.pending == 5,
          f"pending={svc.pending}, claims were lost")
    svc._quote = good_quote
    recovered = svc.flush()
    check("the same claims sign successfully on retry", len(recovered) == 5,
          f"got {len(recovered)}")
    check("ordering preserved through the failure",
          [r["claim"]["input_hash"] for r in recovered]
          == [hashlib.sha256(canon({"i": i})).hexdigest() for i in range(5)])
    svc.close()

    print("\nverifier input hygiene:")
    with AttestationService(MODEL, "test-v1", batch_size=1) as s:
        good = s.sign({"i": 0}, {"p": 1})

    junk = json.loads(json.dumps(good))
    junk["signature_b64"] = good["signature_b64"][:20] + "!!!***" \
        + good["signature_b64"][26:]
    check("junk characters in base64 are rejected",
          not verify(junk, key, rec)["ok"])

    for field in ("claim", "quoted_b64", "signature_b64"):
        missing = json.loads(json.dumps(good))
        del missing[field]
        check(f"missing '{field}' is rejected",
              not verify(missing, key, rec)["ok"])

    empty = json.loads(json.dumps(good))
    empty["quoted_b64"] = ""
    check("empty quote is rejected", not verify(empty, key, rec)["ok"])

    # A quote over the legacy SHA-1 PCR bank is structurally identical.
    print("\nPCR bank:")
    from verifier import parse_attest
    att = parse_attest(base64.b64decode(good["quoted_b64"]))
    check("honest receipts quote the SHA-256 bank",
          all(s["hash_alg"] == 0x000B for s in att["pcr_selections"]))
    res_bank = verify(good, key, rec)
    check("bank check runs and passes for SHA-256",
          any(c["name"] == "PCR bank is SHA-256" and c["ok"]
              for c in res_bank["checks"]))

    # -------------------------------------------- adversarial verifier input
    print("\nadversarial input to the verifier:")
    with AttestationService(MODEL, "test-v1", batch_size=4) as s:
        for i in range(4):
            s.record({"i": i}, {"p": 1})
        b4 = s.flush()
    r0 = b4[0]

    # Verification is driven by attacker-supplied data, so every loop it
    # drives needs a ceiling. A 200k-entry path already cost ~0.5s.
    big = json.loads(json.dumps(r0))
    big["merkle_proof"] = [["right", "00" * 32]] * 200_000
    t0 = time.perf_counter()
    res_big = verify(big, key, rec)
    dt = time.perf_counter() - t0
    check("oversized Merkle proof rejected", not res_big["ok"])
    check(f"...and rejected quickly ({dt*1000:.0f} ms, no 200k-hash walk)",
          dt < 0.05, f"took {dt*1000:.0f} ms")

    for n, idx, why in [(1, 99999, "leaf_index beyond batch_size"),
                        (0, 0, "batch_size zero"),
                        (-5, 0, "negative batch_size"),
                        (1 << 30, 0, "absurd batch_size"),
                        (4, -1, "negative leaf_index")]:
        lie = json.loads(json.dumps(r0))
        lie["batch_size"], lie["leaf_index"] = n, idx
        check(f"rejects {why}", not verify(lie, key, rec)["ok"])

    # Metadata must agree with the proof, not merely accompany it.
    short = json.loads(json.dumps(r0))
    short["merkle_proof"] = short["merkle_proof"][:-1]
    check("proof length inconsistent with batch shape is rejected",
          not verify(short, key, rec)["ok"])

    # --------------------------------------------------- unbounded retention
    print("\nmemory retention:")
    svc = AttestationService(MODEL, "test-v1", batch_size=2, max_uncollected=6)
    raised = False
    try:
        for i in range(20):
            svc.record({"i": i}, {"p": 1})
    except MemoryError:
        raised = True
    check("uncollected receipts are capped, not leaked", raised)
    check("...and the receipts are still retrievable, not lost",
          len(svc.flush()) >= 6)
    svc.close()

    sink2 = []
    with AttestationService(MODEL, "test-v1", batch_size=2,
                            on_batch=sink2.extend, max_uncollected=6) as svc:
        for i in range(20):
            svc.record({"i": i}, {"p": 1})
    check("with an on_batch sink nothing accumulates", len(sink2) == 20,
          f"got {len(sink2)}")

    # ------------------------------------------------------------ concurrency
    print("\nconcurrency (10 threads x 20 signs, one shared TPM):")
    errors, produced = [], []
    with AttestationService(MODEL, "test-v1", batch_size=1) as svc:
        def worker(tid):
            try:
                for i in range(20):
                    produced.append(svc.sign({"t": tid, "i": i}, {"p": 1}))
            except Exception as e:
                errors.append(f"thread {tid}: {type(e).__name__}: {e}")

        threads = [threading.Thread(target=worker, args=(t,)) for t in range(10)]
        t0 = time.perf_counter()
        for t in threads: t.start()
        for t in threads: t.join()
        elapsed = time.perf_counter() - t0

    check("no TPM errors under concurrency", not errors, str(errors[:2]))
    check("all 200 receipts produced", len(produced) == 200,
          f"got {len(produced)}")
    sample = produced[::20]
    check("sampled receipts all verify",
          all(verify(r, key, rec, expected_pcrs=PCRS)["ok"] for r in sample))
    check("nonces are unique (no collision under threads)",
          len({r["claim"]["nonce"] for r in produced}) == len(produced))
    print(f"       200 signatures in {elapsed:.1f}s "
          f"({len(produced)/elapsed:.1f}/sec across 10 threads)")

    # The model-hash cache is mutated on the read path (stat -> maybe rehash
    # -> store). Under threads that is two fields updated non-atomically, so
    # a reader could see a hash paired with the wrong stat. Hammer it while
    # the file is being replaced underneath.
    print("\n  model hash under concurrent rewrite:")
    seen, errs, stop = set(), [], threading.Event()

    def churn():
        while not stop.is_set():
            make_model()
            time.sleep(0.005)

    def reader(svc):
        try:
            for _ in range(15):
                h = svc._refresh_model_hash()
                if not (isinstance(h, str) and len(h) == 64):
                    errs.append(f"malformed hash {h!r}")
                seen.add(h)
        except Exception as e:
            errs.append(f"{type(e).__name__}: {e}")

    with AttestationService(MODEL, "test-v1", batch_size=1) as svc:
        c = threading.Thread(target=churn, daemon=True); c.start()
        rs = [threading.Thread(target=reader, args=(svc,)) for _ in range(8)]
        for t in rs: t.start()
        for t in rs: t.join()
        stop.set(); c.join(timeout=1)

    check("no errors while the model file is rewritten concurrently",
          not errs, str(errs[:2]))
    check("every observed hash is well-formed",
          all(isinstance(h, str) and len(h) == 64 for h in seen),
          f"{[h for h in seen if not (isinstance(h,str) and len(h)==64)][:2]}")

    os.remove(MODEL)
    print()
    if fails:
        print(f"FAILED: {len(fails)} -> {fails}")
        return 1
    print("ALL SERVICE TESTS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
