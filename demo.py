"""
END-TO-END DEMO - a loan model that cannot lie about its own decisions.

Scenario: a lender runs a model that approves or denies loan applications.
A regulator later asks "which model made this decision, and on what input?"

Today the honest answer is "here is a row in our database" - and the lender
controls that database. This demo replaces it with a receipt the lender cannot
forge, and then tries three different ways to cheat.

    ROUND 1  honest run                          -> PASS
    ROUND 2  edit the decision after the fact    -> FAIL (cryptographic)
    ROUND 3  swap the model file                 -> FAIL (policy)
    ROUND 4  forge with the attacker's own key   -> FAIL (wrong key)

Rounds 2-4 fail for genuinely different reasons, which is the point: the two
questions "is this receipt real?" and "should this model have run?" are
separate, and a real audit needs both.

Run:  python demo.py
"""
import json
import os
import shutil
import base64
import hashlib
import numpy as np
import joblib
from sklearn.linear_model import LogisticRegression

from attestor import Attestor, canon, claim_digest
from verifier import load_trusted_key, verify, check_policy

MODEL = "loan_model.joblib"
REGISTRY = "approved_models.json"


def rule(t):
    print("\n" + "=" * 70)
    print(t)
    print("=" * 70)


def rebuild_attest(original: bytes, new_extra: bytes) -> bytes:
    """Rebuild TPMS_ATTEST bytes with a different extraData.

    Used only by ROUND 4, to show that the format itself protects nothing.
    TPMS_ATTEST is a published structure - anyone can construct one with a
    valid magic value. The signature over it is the only thing that matters.
    """
    import struct as _s
    i = 4 + 2                                  # magic + type
    qs_len = _s.unpack_from(">H", original, i)[0]
    i += 2 + qs_len                            # skip qualifiedSigner
    ed_len = _s.unpack_from(">H", original, i)[0]
    return (original[:i]
            + _s.pack(">H", len(new_extra)) + new_extra
            + original[i + 2 + ed_len:])


def train_model():
    """A deliberately simple model. The point is the receipt, not the ML."""
    rng = np.random.default_rng(0)
    n = 400
    income = rng.normal(60000, 20000, n)
    debt_ratio = rng.uniform(0.05, 0.7, n)
    approved = ((income > 45000) & (debt_ratio < 0.45)).astype(int)
    X = np.column_stack([income / 100000, debt_ratio])
    m = LogisticRegression().fit(X, approved)
    joblib.dump(m, MODEL)
    return m


def decide(model, applicant):
    X = np.array([[applicant["income"] / 100000, applicant["debt_ratio"]]])
    p = float(model.predict_proba(X)[0][1])
    return {"decision": "APPROVE" if p >= 0.5 else "DENY",
            "confidence": round(p, 4)}


def show(res):
    for c in res["checks"]:
        print(f"    [{'PASS' if c['ok'] else 'FAIL'}] {c['name']}")
        if c["detail"] and not c["ok"]:
            print(f"           {c['detail']}")
    print(f"    => {'AUTHENTIC' if res['ok'] else 'REJECTED'}")


def main():
    rule("SETUP")
    model = train_model()
    att = Attestor(MODEL, model_name="loan-approval-v1")
    print(f"  trained and saved {MODEL}")
    print(f"  model hash: {att.model_hash}")

    # The regulator's approved-model list. Held by the auditor, not the lender.
    with open(REGISTRY, "w") as f:
        json.dump({att.model_hash: "loan-approval-v1"}, f, indent=2)
    print(f"  registered as approved -> {REGISTRY}")

    if not os.path.exists("trusted_aik.json"):
        print("\n  no trusted_aik.json - run 'python enroll.py' first")
        return 1
    key, rec = load_trusted_key()
    approved = json.load(open(REGISTRY))
    print(f"  auditor's enrolled key: {rec['fingerprint'][:24]}...")

    applicant = {"applicant_id": "A-10024", "income": 38000, "debt_ratio": 0.52}

    # ---------------------------------------------------------------- ROUND 1
    rule("ROUND 1 - an honest decision")
    outputs = decide(model, applicant)
    print(f"  applicant : {applicant}")
    print(f"  decision  : {outputs['decision']} (confidence {outputs['confidence']})")
    receipt = att.sign(applicant, outputs)
    print(f"  receipt signed by the TPM\n")
    res = verify(receipt, key, rec)
    show(res)
    ok, why = check_policy(receipt, approved)
    print(f"    [{'PASS' if ok else 'FAIL'}] policy: {why}")

    # ---------------------------------------------------------------- ROUND 2
    rule("ROUND 2 - the lender edits the decision afterwards")
    print("  Six months later the lender changes DENY to APPROVE in the record,")
    print("  hoping nobody re-checks the signature.\n")
    forged = json.loads(json.dumps(receipt))
    forged["claim"]["output_hash"] = hashlib.sha256(
        canon({"decision": "APPROVE", "confidence": 0.91})).hexdigest()
    res = verify(forged, key, rec)
    show(res)
    print("\n  The signature still belongs to a real TPM. But it was made over")
    print("  the ORIGINAL claim, so the recomputed digest no longer matches")
    print("  what is sealed inside the quote. Editing is detectable.")

    # ---------------------------------------------------------------- ROUND 3
    rule("ROUND 3 - the lender quietly swaps the model")
    print("  A different model is deployed - one that approves more people.")
    print("  Every receipt it produces is perfectly, genuinely signed.\n")
    shutil.copy(MODEL, MODEL + ".bak")
    with open(MODEL, "r+b") as f:            # flip one byte
        f.seek(len(open(MODEL, 'rb').read()) // 2)
        b = f.read(1)
        f.seek(-1, 1)
        f.write(bytes([b[0] ^ 0x01]))

    att2 = Attestor(MODEL, model_name="loan-approval-v1")
    print(f"  approved hash : {list(approved)[0][:32]}...")
    print(f"  running hash  : {att2.model_hash[:32]}...")
    r3 = att2.sign(applicant, outputs)
    res = verify(r3, key, rec)
    show(res)
    ok, why = check_policy(r3, approved)
    print(f"    [{'PASS' if ok else 'FAIL'}] policy: {why}")
    print("\n  Note the receipt is AUTHENTIC and still FAILS. Cryptography said")
    print("  'this really ran'; policy said 'but not with an approved model'.")
    print("  Two separate questions - you need both.")
    shutil.move(MODEL + ".bak", MODEL)

    # ---------------------------------------------------------------- ROUND 4
    rule("ROUND 4 - a complete forgery, built from scratch")
    print("  A competent attacker does not edit a receipt and hope. They build")
    print("  a whole new one: correct TPM_GENERATED magic, correct QUOTE type,")
    print("  their own claim digest sealed inside, signed with a keypair they")
    print("  generated. Everything is internally consistent.\n")
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    from cryptography.hazmat.primitives import hashes

    evil = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    fake_claim = dict(receipt["claim"])
    fake_claim["output_hash"] = hashlib.sha256(
        canon({"decision": "APPROVE", "confidence": 0.99})).hexdigest()

    # Rebuild the attestation bytes with the attacker's own digest inside.
    # Nothing stops them: it is a documented public format.
    fake_quoted = rebuild_attest(base64.b64decode(receipt["quoted_b64"]),
                                 claim_digest(fake_claim))
    forged4 = {
        "version": 1,
        "claim": fake_claim,
        "quoted_b64": base64.b64encode(fake_quoted).decode(),
        "signature_b64": base64.b64encode(
            evil.sign(fake_quoted, padding.PKCS1v15(), hashes.SHA256())).decode(),
        "pcrs_quoted": receipt["pcrs_quoted"],
    }
    res = verify(forged4, key, rec)
    show(res)
    print("\n  Look at which checks passed. The magic is right. The type is")
    print("  right. The claim digest IS correctly bound inside. A verifier")
    print("  that stopped there would accept this forgery completely.")
    print("\n  Exactly one check catches it: the signature is not from the")
    print("  enrolled key. That is why the verifier must take the public key")
    print("  from trusted_aik.json and never from the receipt it is checking.")
    print("  Read the key out of the receipt and this forgery passes.")

    # ---------------------------------------------------------------- ROUND 5
    rule("ROUND 5 - doing this at production volume")
    print("""  Signing every prediction separately does not scale. On this machine
  creating the attestation key costs ~3.4 s and a signature ~33 ms, so a
  naive design manages 0.3 receipts/second.

  Two fixes: keep one key for the service lifetime, and hash a batch of
  claims into a Merkle tree so the TPM signs only the ROOT. Each receipt
  then carries a log2(N)-hash inclusion proof instead of its own signature.
""")
    import time
    from attestor import AttestationService

    N = 512
    rows = [{"applicant_id": f"A-{i:05d}",
             "income": 30000 + i * 37,
             "debt_ratio": 0.2 + (i % 40) / 100} for i in range(N)]

    with AttestationService(MODEL, "loan-approval-v1", batch_size=N) as svc:
        t0 = time.perf_counter()
        for r in rows:
            svc.record(r, decide(model, r))
        batch = svc.flush()
        elapsed = time.perf_counter() - t0

    print(f"  {N} decisions signed in {elapsed:.2f}s "
          f"({N/elapsed:,.0f} receipts/second)")
    print(f"  TPM signatures used: 1  (not {N})")
    print(f"  proof size per receipt: {len(batch[0]['merkle_proof'])} hashes")
    print()

    ok = sum(1 for r in batch if verify(r, key, rec, expected_pcrs=r["pcrs_quoted"])["ok"])
    print(f"  verified {ok}/{N} receipts")

    tampered = json.loads(json.dumps(batch[100]))
    tampered["claim"]["output_hash"] = hashlib.sha256(b"different").hexdigest()
    bad = verify(tampered, key, rec)
    print(f"  altering ONE receipt out of {N}: "
          f"{'still passes (BUG)' if bad['ok'] else 'rejected'}")
    print("""
  One signature covers the whole batch, yet a single altered claim still
  fails - its leaf no longer reconstructs the signed root. That is the
  property a Merkle tree buys.

  The trade: receipts do not exist until the batch flushes, and a crash
  before flush loses them. Throughput against latency, chosen per workload
  via batch_size.""")

    # ----------------------------------------------------------------
    rule("WHAT THIS DEMONSTRATES")
    print("""
  A database row saying "model v1 denied applicant A-10024" is only as
  trustworthy as the party holding the database.

  A receipt is different. To fake one you would need the signing key, and
  that key was generated inside the TPM and cannot be exported - there is no
  command for it. Not for the engineer, not for the DBA, not for the CTO.

  The auditor verifies with two files and no special hardware.

  Rounds 2, 3 and 4 failed three different ways:
      edited claim   -> digest no longer matches the signed quote
      swapped model  -> authentic receipt, unapproved model hash
      forged key     -> not the enrolled machine
""")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
