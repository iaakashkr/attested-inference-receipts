"""TPM plumbing for the signer side.

TSS.Py is Microsoft's TPM Software Stack. It is not on PyPI, so it lives in
vendor/ as a git checkout. On Windows it reaches the TPM through TBS
(TPM Base Services); on Linux the same library talks to /dev/tpm0.

Note: verifier.py deliberately does NOT import this module. Verification must
work on a machine with no TPM and no vendor library - that is the whole point
of an auditor being able to check your work independently.
"""
import sys, os

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_HERE, "vendor", "TSS.MSR", "TSS.Py"))

from src.Tpm import Tpm                                    # noqa: E402
from src.TpmTypes import (                                 # noqa: E402
    TPM_CAP, TPM_PT, TPM_ALG_ID, TPM_HANDLE, TPM_RH,
    TPMS_PCR_SELECTION, TPMT_PUBLIC, TPMA_OBJECT,
    TPMS_SENSITIVE_CREATE, TPMT_SYM_DEF_OBJECT,
    TPMS_RSA_PARMS, TPM2B_PUBLIC_KEY_RSA, TPMS_NULL_ASYM_SCHEME,
    TPMS_SIG_SCHEME_RSASSA, TPMS_KEYEDHASH_PARMS, TPMS_NULL_SCHEME_KEYEDHASH,
    TPM2B_DIGEST_KEYEDHASH, TPMS_PCR_SELECT,
)


def connect():
    """Open a session to the real TPM chip in this machine."""
    tpm = Tpm()
    tpm.connect()
    return tpm


def make_aik(tpm):
    """Create the Attestation Identity Key that signs receipts.

    This is a *restricted* signing key. The TPM will only use it on structures
    the TPM itself produced, and every such structure starts with the
    TPM_GENERATED magic value. That restriction is what stops anyone feeding
    arbitrary bytes to this key and getting back something shaped like a quote.

    It is a primary key in the endorsement hierarchy built from a fixed
    template, so the chip re-derives the identical key from its fused seed
    every time. Same chip, same key, forever - which is what makes one-time
    enrollment possible.
    """
    tmpl = TPMT_PUBLIC(
        TPM_ALG_ID.SHA256,
        TPMA_OBJECT.sign | TPMA_OBJECT.restricted
        | TPMA_OBJECT.fixedTPM | TPMA_OBJECT.fixedParent
        | TPMA_OBJECT.sensitiveDataOrigin | TPMA_OBJECT.userWithAuth,
        None,
        TPMS_RSA_PARMS(TPMT_SYM_DEF_OBJECT(),
                       TPMS_SIG_SCHEME_RSASSA(TPM_ALG_ID.SHA256), 2048, 0),
        TPM2B_PUBLIC_KEY_RSA())
    return tpm.CreatePrimary(TPM_HANDLE(TPM_RH.ENDORSEMENT),
                             TPMS_SENSITIVE_CREATE(), tmpl, None, [])


def pcr_select(indexes, alg=TPM_ALG_ID.SHA256):
    """Build a TPMS_PCR_SELECTION.

    The TPM does not take a list of PCR numbers. It takes a BITMAP:
    PCR n is bit (n % 8) of byte (n // 8). Three bytes cover PCRs 0-23.
    """
    bitmap = bytearray(3)
    for i in indexes:
        bitmap[i // 8] |= 1 << (i % 8)
    return [TPMS_PCR_SELECTION(alg, bytes(bitmap))]


def read_pcrs(tpm, indexes, alg=TPM_ALG_ID.SHA256):
    """Read PCRs, in batches of 8.

    A TPM answers at most 8 PCRs per PCR_Read call because the response
    buffer is small. Asking for more silently returns fewer, so batch it.
    """
    out = {}
    todo = list(indexes)
    for start in range(0, len(todo), 8):
        chunk = todo[start:start + 8]
        resp = tpm.PCR_Read(pcr_select(chunk, alg))
        for idx, val in zip(chunk, resp.pcrValues):
            out[idx] = bytes(val.buffer)
    return out


# Set TEE101_REDACT=1 to mask values derived from this specific machine.
# Used when capturing sample output for a public repo. Off by default, so
# running the lessons yourself always shows your real values.
REDACT = os.environ.get("TEE101_REDACT", "") not in ("", "0", "false")


def hexs(b, width=None, sensitive=False):
    """Bytes -> lowercase hex string.

    sensitive=True marks a value that is derived from THIS machine and could
    fingerprint it: PCR contents, the Endorsement Key, an AIK name, or any
    digest computed over them. Those are masked when TEE101_REDACT is set.

    Nonces, signatures and sealed blobs are NOT sensitive - they are random
    per run, or public by design, and carry no information about the host.
    """
    if b is None:
        return "(none)"
    s = bytes(b).hex()
    if sensitive and REDACT:
        # All-zero values are kept: they mean "never used" and identify nothing.
        if set(s) != {"0"}:
            return "<redacted - derived from this machine>"
    return s if width is None else s[:width]


def rule(title=""):
    print("\n" + "=" * 68)
    if title:
        print(title)
        print("=" * 68)


# What each PCR measures, per the TCG PC Client spec.
# These are the same idea as a TDX RTMR or an SEV-SNP launch measurement.
PCR_MEANING = {
    0:  "BIOS/UEFI firmware code",
    1:  "BIOS/UEFI settings and configuration",
    2:  "Option ROM code (e.g. GPU, network card firmware)",
    3:  "Option ROM configuration",
    4:  "Boot loader code (Windows Boot Manager)",
    5:  "Boot loader configuration, GPT partition table",
    6:  "Platform state changes (resume from sleep, etc.)",
    7:  "Secure Boot policy and keys",
    8:  "Boot loader / OS-specific measurements",
    9:  "Boot loader / OS-specific measurements",
    10: "OS integrity measurements (Windows: boot log)",
    11: "BitLocker access control",
    12: "Boot configuration data and parameters",
    13: "Boot module details",
    14: "Boot authority (MokList on Linux)",
    15: "OS-defined, free for application use",
    16: "Debug PCR - resettable, never trust for security",
    23: "Application support - resettable scratch space",
}
