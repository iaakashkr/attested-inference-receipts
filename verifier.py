"""
THE VERIFIER - check a receipt without trusting whoever produced it.

This module imports NO TPM library and needs NO TPM. An auditor runs it on
their own laptop. That independence is the entire point: if verification
required the signer's hardware or the signer's software, it would prove nothing.

Only two inputs:
    receipt.json       from the party being audited (untrusted)
    trusted_aik.json   established at enrollment (trusted)

Five checks, in order. Any failure means the receipt is worthless.

    1. Recompute the claim digest from the receipt's own claim fields.
    2. Parse the signed structure and require the TPM_GENERATED magic value
       and the QUOTE attestation type.
    3. Confirm extraData inside the signed structure equals that digest.
    4. Verify the RSA signature over the raw signed bytes, using the
       ENROLLED key - never a key taken from the receipt.
    5. Report the PCR state that was bound in, so policy can be applied.

Check 2 is the one people leave out. The AIK is a restricted key, so the TPM
will only sign structures it generated itself, and it stamps each one with the
magic value. Skip that check and you would accept anything RSA-shaped.

Run:  python verifier.py receipt.json
"""
import json
import struct
import base64
import hashlib
import sys

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature

import merkle
from canonical import canon

TPM_GENERATED_VALUE = 0xFF544347       # "\xffTCG"
TPM_ST_ATTEST_QUOTE = 0x8018

SUPPORTED_VERSIONS = (1, 2)            # 1 = single receipt, 2 = Merkle batch

# Sanity bound on a batch. Verification runs on attacker-supplied data, so
# every loop it drives needs a ceiling. 2^24 leaves is far beyond any real
# batch and caps the audit path at 24 hashes.
MAX_BATCH_SIZE = 1 << 24

# TPM_ALG_ID values. A TPM keeps PCRs in several parallel "banks", one per
# hash algorithm, and a quote names which bank it covers. Most TPMs still
# carry a SHA-1 bank for legacy reasons. A quote over SHA-1 PCRs looks
# structurally identical to one over SHA-256, so the bank must be checked -
# otherwise an attacker picks the weaker one and nothing complains.
TPM_ALG_SHA1 = 0x0004
TPM_ALG_SHA256 = 0x000B
ACCEPTED_PCR_BANKS = (TPM_ALG_SHA256,)


def b64(s: str, what: str) -> bytes:
    """Strict base64. The default ignores characters outside the alphabet,
    so a corrupted field would decode to plausible-looking bytes instead of
    failing. For signed material, silently repairing input is wrong."""
    try:
        return base64.b64decode(s, validate=True)
    except Exception as e:
        raise BadReceipt(f"{what}: not valid base64 ({e})")


class BadReceipt(Exception):
    pass


# --------------------------------------------------------------------------
# TPMS_ATTEST parsing, by hand, straight from the TPM 2.0 structures spec.
# Hand-rolled on purpose: a verifier that depends on the signer's library is
# not much of an independent verifier.
# --------------------------------------------------------------------------

class Reader:
    def __init__(self, buf: bytes):
        self.b, self.i = buf, 0

    def take(self, n: int) -> bytes:
        if self.i + n > len(self.b):
            raise BadReceipt(f"truncated: wanted {n} bytes at offset {self.i}")
        out = self.b[self.i:self.i + n]
        self.i += n
        return out

    def u8(self):  return self.take(1)[0]
    def u16(self): return struct.unpack(">H", self.take(2))[0]
    def u32(self): return struct.unpack(">I", self.take(4))[0]
    def u64(self): return struct.unpack(">Q", self.take(8))[0]

    def sized(self):
        """TPM2B_* - a UINT16 length followed by that many bytes."""
        return self.take(self.u16())


def parse_attest(buf: bytes) -> dict:
    """Parse TPMS_ATTEST. Raises BadReceipt on anything unexpected."""
    r = Reader(buf)

    magic = r.u32()
    if magic != TPM_GENERATED_VALUE:
        raise BadReceipt(
            f"magic is {magic:#010x}, expected {TPM_GENERATED_VALUE:#010x} "
            "- these bytes were not produced by a TPM")

    att_type = r.u16()
    if att_type != TPM_ST_ATTEST_QUOTE:
        raise BadReceipt(
            f"attestation type is {att_type:#06x}, expected "
            f"{TPM_ST_ATTEST_QUOTE:#06x} (QUOTE)")

    out = {
        "magic": magic,
        "type": att_type,
        "qualified_signer": r.sized().hex(),
        "extra_data": r.sized(),
    }

    out["clock"] = r.u64()
    out["reset_count"] = r.u32()
    out["restart_count"] = r.u32()
    out["safe"] = bool(r.u8())
    out["firmware_version"] = r.u64()

    # TPMS_QUOTE_INFO -> TPML_PCR_SELECTION
    sels = []
    for _ in range(r.u32()):
        alg = r.u16()
        bitmap = r.take(r.u8())
        pcrs = [i * 8 + bit
                for i, byte in enumerate(bitmap)
                for bit in range(8)
                if byte & (1 << bit)]
        sels.append({"hash_alg": alg, "pcrs": pcrs})
    out["pcr_selections"] = sels
    out["pcr_digest"] = r.sized()

    if r.i != len(buf):
        raise BadReceipt(f"{len(buf) - r.i} trailing bytes after the structure")
    return out


# --------------------------------------------------------------------------
# Verification
# --------------------------------------------------------------------------

def load_trusted_key(path="trusted_aik.json"):
    with open(path) as f:
        rec = json.load(f)
    modulus = int(rec["modulus_hex"], 16)
    key = rsa.RSAPublicNumbers(rec["exponent"], modulus).public_key()
    return key, rec


def verify(receipt: dict, trusted_key, trusted_rec, expected_pcrs=None) -> dict:
    """Check a receipt. Returns a result dict; never raises for a bad receipt,
    because 'this receipt is invalid' is a normal answer, not an exception.

    expected_pcrs: if given, the quote must cover exactly these registers.
    Without it a signer could quote only PCR 23 - application scratch space
    that says nothing about the boot state - and the receipt would still look
    perfectly valid. Supply the set your policy cares about.
    """
    result = {"checks": [], "ok": False}

    def record(name, ok, detail=""):
        result["checks"].append({"name": name, "ok": ok, "detail": detail})
        return ok

    # 0 - version dispatch. Unknown versions are rejected rather than guessed.
    version = receipt.get("version")
    if version not in SUPPORTED_VERSIONS:
        record("receipt version supported", False,
               f"version {version!r}, this verifier understands "
               f"{SUPPORTED_VERSIONS}")
        return result
    batched = version == 2
    record("receipt version supported", True,
           f"v{version} ({'Merkle batch' if batched else 'single'})")

    # 1 - recompute the claim digest from the receipt's own fields
    try:
        claim = receipt["claim"]
        claim_bytes = canon(claim)
        digest = hashlib.sha256(claim_bytes).digest()
        record("claim digest recomputed", True, digest.hex()[:32] + "...")
    except Exception as e:
        record("claim digest recomputed", False, str(e))
        return result

    # 1b - for a batch, tie this claim to the batch root via its audit path
    if batched:
        try:
            n = receipt["batch_size"]
            idx = receipt["leaf_index"]
            raw_proof = receipt["merkle_proof"]

            # Bound the work BEFORE touching the data. Verification is driven
            # by attacker-supplied input, so an unbounded proof is a cheap
            # denial of service. Note the ordering matters as much as the
            # check: materialising the path first and validating afterwards
            # still burned ~100 ms on a 200k-entry proof, because the cost
            # was in building the list, not walking it.
            if not isinstance(raw_proof, list):
                raise BadReceipt("merkle_proof must be a list")
            if not (isinstance(n, int) and not isinstance(n, bool)
                    and 1 <= n <= MAX_BATCH_SIZE):
                raise BadReceipt(f"batch_size {n!r} outside 1..{MAX_BATCH_SIZE}")
            if not (isinstance(idx, int) and not isinstance(idx, bool)
                    and 0 <= idx < n):
                raise BadReceipt(f"leaf_index {idx!r} outside 0..{n - 1}")

            # The stated batch shape fixes exactly how long the path must be.
            # Without this, leaf_index and batch_size are decorative and a
            # receipt can claim to be leaf 99999 of a 1-leaf batch.
            want = merkle.proof_length(n, idx)
            if len(raw_proof) != want:
                raise BadReceipt(
                    f"proof has {len(raw_proof)} hashes; leaf {idx} of {n} "
                    f"requires exactly {want}")

            proof = [(s, h) for s, h in raw_proof]
            leaf = merkle.leaf_hash(claim_bytes)
            claimed_root = bytes.fromhex(receipt["merkle_root"])
            inc_ok = merkle.verify_inclusion(leaf, proof, claimed_root)
            record("claim included in the batch (Merkle proof)", inc_ok,
                   f"leaf {idx} of {n}, {len(proof)} hashes" if inc_ok else
                   "audit path does not reconstruct the stated root")
            if not inc_ok:
                return result
            # From here the ROOT is what must appear inside the quote.
            digest = claimed_root
        except Exception as e:
            record("claim included in the batch (Merkle proof)", False, str(e))
            return result

    # 2 - the signed bytes really are a TPM-generated quote
    try:
        quoted = b64(receipt["quoted_b64"], "quoted_b64")
        att = parse_attest(quoted)
        record("TPM_GENERATED magic + QUOTE type", True,
               f"magic={att['magic']:#010x} type={att['type']:#06x}")
    except BadReceipt as e:
        record("TPM_GENERATED magic + QUOTE type", False, str(e))
        return result
    except Exception as e:
        record("TPM_GENERATED magic + QUOTE type", False, f"unparseable: {e}")
        return result

    # 3 - the claim (or the batch root) is what was bound into the quote
    label = ("batch root bound inside the quote" if batched
             else "claim digest bound inside the quote")
    bound_ok = att["extra_data"] == digest
    record(label, bound_ok,
           "" if bound_ok else
           f"quote carries {att['extra_data'].hex()[:32]}..., "
           f"expected {digest.hex()[:32]}... - "
           "altered after signing")

    # 3b - the quote must be over an accepted PCR BANK.
    # A TPM keeps parallel PCR banks per hash algorithm. Quoting the legacy
    # SHA-1 bank produces a structurally identical quote, so without this
    # check an attacker simply picks the weaker one.
    sels = att["pcr_selections"]
    banks = [s["hash_alg"] for s in sels]
    bank_ok = bool(sels) and all(b in ACCEPTED_PCR_BANKS for b in banks)
    names = {TPM_ALG_SHA1: "SHA-1", TPM_ALG_SHA256: "SHA-256"}
    record("PCR bank is SHA-256", bank_ok,
           "SHA-256" if bank_ok else
           f"quote covers bank(s) {[names.get(b, hex(b)) for b in banks]}, "
           f"only SHA-256 accepted")

    # 3c - and over the registers policy cares about.
    # Without this, quoting only PCR 23 (application scratch) would pass.
    if expected_pcrs is not None:
        got = sorted({p for s in sels
                      if s["hash_alg"] in ACCEPTED_PCR_BANKS
                      for p in s["pcrs"]})
        pcr_ok = got == sorted(expected_pcrs)
        record("quote covers the expected PCRs", pcr_ok,
               f"{got}" if pcr_ok else
               f"quote covers {got}, policy requires {sorted(expected_pcrs)}")
    else:
        pcr_ok = True

    # 4 - signature, against the ENROLLED key
    try:
        sig = b64(receipt["signature_b64"], "signature_b64")
        trusted_key.verify(sig, quoted, padding.PKCS1v15(), hashes.SHA256())
        sig_ok = record("signature valid for the enrolled key", True,
                        "fingerprint " + trusted_rec["fingerprint"][:16] + "...")
    except InvalidSignature:
        sig_ok = record("signature valid for the enrolled key", False,
                        "signed by a different key, or the bytes were changed")
    except Exception as e:
        sig_ok = record("signature valid for the enrolled key", False, str(e))

    result["attest"] = att
    result["ok"] = bound_ok and sig_ok and pcr_ok and bank_ok
    return result


def check_policy(receipt, approved_models: dict):
    """Separate from cryptographic verification, and deliberately so.

    A receipt can be perfectly authentic and still describe a model nobody
    approved. Cryptography answers "is this real?". Policy answers "should
    this have run?". Conflating them is how audits go wrong.
    """
    h = receipt["claim"]["model_hash"]
    name = receipt["claim"]["model_name"]
    if h in approved_models:
        return True, f"model matches approved '{approved_models[h]}'"
    if name in approved_models.values():
        return False, (f"model NAME '{name}' is approved but its HASH is not - "
                       "the file was modified after approval")
    return False, f"model hash {h[:16]}... is not on the approved list"


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "receipt.json"
    with open(path) as f:
        receipt = json.load(f)
    key, rec = load_trusted_key()

    print(f"verifying {path}")
    print(f"against enrolled key {rec['fingerprint'][:24]}...\n")

    res = verify(receipt, key, rec)
    for c in res["checks"]:
        mark = "PASS" if c["ok"] else "FAIL"
        print(f"  [{mark}] {c['name']}")
        if c["detail"]:
            print(f"         {c['detail']}")

    print()
    if res["ok"]:
        a = res["attest"]
        sels = a["pcr_selections"]
        pcrs = sorted({p for s in sels for p in s["pcrs"]}) if sels else []
        print("  RECEIPT IS AUTHENTIC")
        print(f"  PCRs bound  : {pcrs}")
        # TPM-internal counters. Reported for completeness, not relied on:
        # some firmware TPMs (Intel PTT among them) return a large or
        # randomised resetCount rather than a true power-cycle count.
        print(f"  TPM clock   : {a['clock']} ms  resetCount: {a['reset_count']}")
        c = receipt["claim"]
        print(f"  model       : {c['model_name']}  ({c['model_hash'][:16]}...)")
        print(f"  claimed at  : {c['timestamp']}")
    else:
        print("  RECEIPT REJECTED")
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
