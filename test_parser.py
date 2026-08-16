"""
Cross-check the hand-written parser against Microsoft's TSS.Py.

verifier.py parses TPMS_ATTEST from raw bytes with struct, so that an auditor
needs no TPM library. That parser is only trustworthy if it agrees with a
reference implementation - a subtly wrong offset would silently read the wrong
field and still "verify" things.

So: take one real quote, parse it both ways, compare field by field.

Run:  python test_parser.py
"""
import base64
import os

from tpmlib import connect, make_aik, pcr_select
from verifier import parse_attest, TPM_GENERATED_VALUE, TPM_ST_ATTEST_QUOTE
from src.TpmTypes import TPMS_SIG_SCHEME_RSASSA, TPM_ALG_ID

PCRS = [0, 1, 4, 7]
failures = []


def check(name, mine, theirs):
    ok = mine == theirs
    print(f"  [{'ok' if ok else 'MISMATCH'}] {name}")
    if not ok:
        print(f"      mine   : {mine!r}")
        print(f"      TSS.Py : {theirs!r}")
        failures.append(name)


def main():
    print("producing one real quote from the TPM...\n")
    tpm = connect()
    aik = make_aik(tpm)
    extra = os.urandom(32)
    quote = tpm.Quote(aik.handle, extra,
                      TPMS_SIG_SCHEME_RSASSA(TPM_ALG_ID.SHA256),
                      pcr_select(PCRS))
    raw = quote.quoted.toBytes()
    tpm.FlushContext(aik.handle)
    tpm.close()

    ref = quote.quoted                 # TSS.Py's parsed object
    mine = parse_attest(raw)           # ours, from raw bytes

    print(f"quote is {len(raw)} bytes\n")
    print("comparing fields:")

    check("magic", mine["magic"], TPM_GENERATED_VALUE)
    check("type", mine["type"], TPM_ST_ATTEST_QUOTE)
    check("extraData", mine["extra_data"], extra)
    check("extraData == what we asked to bind", mine["extra_data"], extra)
    check("qualifiedSigner", mine["qualified_signer"],
          bytes(ref.qualifiedSigner).hex())
    check("firmwareVersion", mine["firmware_version"], ref.firmwareVersion)
    check("clock", mine["clock"], ref.clockInfo.clock)
    check("resetCount", mine["reset_count"], ref.clockInfo.resetCount)
    check("restartCount", mine["restart_count"], ref.clockInfo.restartCount)
    check("safe", mine["safe"], bool(ref.clockInfo.safe))
    check("pcrDigest", mine["pcr_digest"], bytes(ref.attested.pcrDigest))
    check("PCR selection", mine["pcr_selections"][0]["pcrs"], PCRS)

    print("\nrejection tests (the parser must refuse bad input):")
    for label, bad in [
        ("corrupted magic", b"\x00\x00\x00\x00" + raw[4:]),
        ("wrong attest type", raw[:4] + b"\x80\x17" + raw[6:]),
        ("truncated", raw[:20]),
        ("trailing junk", raw + b"\x00\x01\x02"),
    ]:
        try:
            parse_attest(bad)
            print(f"  [MISMATCH] {label}: accepted, should have been rejected")
            failures.append(label)
        except Exception as e:
            print(f"  [ok] {label}: rejected - {str(e)[:58]}")

    print()
    if failures:
        print(f"FAILED: {len(failures)} problem(s): {failures}")
        return 1
    print("ALL CHECKS PASSED - the hand-written parser agrees with TSS.Py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
