"""
ENROLLMENT - run once, before any receipts are trusted.

Writes this machine's attestation public key to trusted_aik.json.

Why this step exists
--------------------
If the verifier simply read the public key out of the receipt it was checking,
the whole scheme would be circular: an attacker generates their own keypair,
signs whatever they like, ships the matching public key alongside it, and every
signature verifies perfectly. You would have proved only that the forger can do
arithmetic.

So the verifier must get the key from somewhere the signer does not control.
Here that is a local file, established once, out of band. The auditor holds it.

This works because the AIK is deterministic: it is a primary key derived from
the seed fused into the chip, so the same machine always produces the same key.
Enroll today, verify receipts from that machine forever.

In production this file is replaced by a certificate chain: the manufacturer's
EK certificate vouches for the chip, and a CA certifies that the AIK lives in
the same TPM as that certified EK. Same trust, one more link.

Run:  python enroll.py
"""
import json
import hashlib
from tpmlib import connect, make_aik

OUT = "trusted_aik.json"


def main():
    tpm = connect()
    aik = make_aik(tpm)
    pub = aik.outPublic

    modulus = bytes(pub.unique.buffer)
    exponent = pub.parameters.exponent or 65537

    record = {
        "algorithm": "RSA",
        "bits": len(modulus) * 8,
        "exponent": exponent,
        "modulus_hex": modulus.hex(),
        "tpm_name_hex": bytes(pub.getName()).hex(),
        "fingerprint": hashlib.sha256(modulus).hexdigest(),
    }

    with open(OUT, "w") as f:
        json.dump(record, f, indent=2)

    print(f"enrolled this machine's attestation key -> {OUT}")
    print(f"  RSA-{record['bits']}")
    print(f"  fingerprint: {record['fingerprint'][:32]}...")
    print()
    print("Give this file to whoever will verify your receipts.")
    print("They need nothing else - no TPM, no vendor library, no trust in you.")
    print()
    print("Re-running this on the same machine produces an identical file.")
    print("Running it on a different machine produces a different key, which is")
    print("exactly why a receipt from another machine will fail verification.")

    tpm.FlushContext(aik.handle)
    tpm.close()


if __name__ == "__main__":
    main()
