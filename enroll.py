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

Run:  python enroll.py            (refuses to overwrite an existing file)
      python enroll.py --force    (deliberate re-enrollment)
"""
import json
import hashlib
import os
import sys
from tpmlib import connect, make_aik

OUT = "trusted_aik.json"


def main():
    force = "--force" in sys.argv

    # Overwriting this file silently replaces the root of trust. Anyone who
    # can run this script would otherwise make their own machine the trusted
    # signer, and every previously issued receipt would start failing with no
    # explanation. Enrollment is a deliberate act, so make it one.
    if os.path.exists(OUT) and not force:
        with open(OUT) as f:
            existing = json.load(f)
        print(f"{OUT} already exists.")
        print(f"  enrolled fingerprint: {existing.get('fingerprint','?')[:32]}...")
        print()
        print("Refusing to overwrite. This file is the root of trust: replacing")
        print("it invalidates every receipt issued under the current key.")
        print()
        print("If you really mean to re-enroll:  python enroll.py --force")
        return 1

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

    if force and os.path.exists(OUT):
        with open(OUT) as f:
            old = json.load(f).get("fingerprint", "")
        if old and old != record["fingerprint"]:
            print("WARNING: replacing a DIFFERENT key.")
            print(f"  was: {old[:32]}...")
            print(f"  now: {record['fingerprint'][:32]}...")
            print("  Receipts signed under the previous key will no longer "
                  "verify against this file.\n")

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
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
