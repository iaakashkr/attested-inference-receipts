"""
THE SIGNER - produce a hardware-signed receipt for a model prediction.

What a receipt binds together
-----------------------------
    model_hash   SHA-256 of the model file on disk
    input_hash   SHA-256 of the canonical JSON of the input
    output_hash  SHA-256 of the canonical JSON of the output
    timestamp    when the signer says it happened
    nonce        random, makes each receipt unique

Those five are hashed into one claim digest, and the claim digest is handed to
the TPM as the qualifyingData of a Quote.

Why a Quote rather than a plain signature
-----------------------------------------
The AIK is a *restricted* key, so the TPM refuses to sign arbitrary bytes with
it. It will only sign structures the TPM built, and it stamps every one of them
with the TPM_GENERATED magic value. Quote is the operation that lets you attach
your own data (as qualifyingData) to such a structure.

That buys two things at once:

  1. The claim digest is inside something only a real TPM can produce.
  2. The same signed structure also carries the machine's PCR state, so the
     receipt says "on a machine that booted like this" for free.

Use:
    from attestor import Attestor
    att = Attestor("model.joblib")
    receipt = att.sign(inputs, outputs)
"""
import json
import base64
import hashlib
import os
from datetime import datetime, timezone

from tpmlib import connect, make_aik, pcr_select

PCRS = [0, 1, 4, 7]      # firmware, settings, boot loader, Secure Boot policy


def canon(obj) -> bytes:
    """Canonical JSON so the same value always hashes the same way.

    Sorted keys, no incidental whitespace. Without this, {"a":1,"b":2} and
    {"b":2,"a":1} would produce different hashes and verification would fail
    for no good reason.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      default=str).encode()


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def hash_file(path: str) -> str:
    """Hash a file on disk, streaming so large model files are fine.

    Deliberately hashes the FILE, not a re-serialisation of the loaded object.
    Pickle output is not byte-stable across dumps, so re-serialising would give
    a different hash every run and nothing would ever verify.
    """
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def claim_digest(claim: dict) -> bytes:
    """The 32 bytes the TPM actually signs over."""
    return hashlib.sha256(canon(claim)).digest()


class Attestor:
    def __init__(self, model_path: str, model_name: str = None):
        self.model_path = model_path
        self.model_hash = hash_file(model_path)
        self.model_name = model_name or os.path.basename(model_path)

    def sign(self, inputs, outputs) -> dict:
        """Produce a signed receipt for one prediction."""
        claim = {
            "model_name": self.model_name,
            "model_hash": self.model_hash,
            "input_hash": sha256(canon(inputs)),
            "output_hash": sha256(canon(outputs)),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "nonce": os.urandom(16).hex(),
        }

        tpm = connect()
        try:
            aik = make_aik(tpm)
            from src.TpmTypes import TPMS_SIG_SCHEME_RSASSA, TPM_ALG_ID
            quote = tpm.Quote(aik.handle, claim_digest(claim),
                              TPMS_SIG_SCHEME_RSASSA(TPM_ALG_ID.SHA256),
                              pcr_select(PCRS))
            receipt = {
                "version": 1,
                "claim": claim,
                # Raw bytes exactly as the TPM produced them. The verifier
                # checks the signature over these, never over a re-encoding.
                "quoted_b64": base64.b64encode(quote.quoted.toBytes()).decode(),
                "signature_b64": base64.b64encode(
                    bytes(quote.signature.sig)).decode(),
                "pcrs_quoted": PCRS,
            }
            tpm.FlushContext(aik.handle)
            return receipt
        finally:
            tpm.close()


def save(receipt: dict, path: str):
    with open(path, "w") as f:
        json.dump(receipt, f, indent=2)
