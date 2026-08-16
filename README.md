# Attested Inference Receipts

Every model prediction returns a receipt signed by hardware, so an auditor can verify **which model made a decision** without trusting the company that ran it.

Model audit logs today are rows in a database. Whoever owns the database can edit them. A regulator asking *"which model denied this loan?"* has no choice but to take the answer on faith.

This replaces that with a signature made by a key that cannot leave the chip.

## The demo

```bash
python enroll.py    # once
python demo.py
```

A loan model denies an application. Then three attempts to cheat:

```
ROUND 1  honest run                        -> AUTHENTIC, policy PASS
ROUND 2  edit the decision afterwards      -> REJECTED  (digest mismatch)
ROUND 3  swap the model file               -> AUTHENTIC, policy FAIL
ROUND 4  full forgery with attacker's key  -> REJECTED  (wrong key)
```

They fail for three genuinely different reasons, which is the interesting part.

### Round 3 is the one worth staring at

The receipt is **cryptographically perfect** and still fails:

```
[PASS] claim digest bound inside the quote
[PASS] signature valid for the enrolled key
=> AUTHENTIC
[FAIL] policy: model NAME 'loan-approval-v1' is approved but its HASH is not
```

Cryptography answers *"did this really run?"*. Policy answers *"should it have?"*. Conflating them is how audits go wrong — a signed receipt from an unapproved model is exactly the fraud you are looking for.

### Round 4 is why enrollment exists

The attacker builds a complete forgery: correct `TPM_GENERATED` magic, correct QUOTE type, their own digest properly sealed inside, signed with a keypair they generated. Internally consistent in every way.

```
[PASS] claim digest recomputed
[PASS] TPM_GENERATED magic + QUOTE type
[PASS] claim digest bound inside the quote
[FAIL] signature valid for the enrolled key
```

Three checks pass. **A verifier that read the public key out of the receipt would accept this completely.** The only thing that catches it is comparing against a key established out of band, at enrollment.

## How a receipt is built

Five fields are hashed into one claim digest:

```
model_hash ‖ input_hash ‖ output_hash ‖ timestamp ‖ nonce
                        ↓
                 SHA-256 claim digest
                        ↓
        TPM2_Quote(AIK, qualifyingData = digest)
```

**Why a Quote and not a plain signature.** The AIK is a *restricted* key — the TPM refuses to sign arbitrary bytes with it, and will only sign structures it generated itself, each stamped with the `TPM_GENERATED` magic value. `Quote` is the operation that lets you attach your own data to such a structure.

Two things come free from that choice: the claim lives inside something only a real TPM can produce, and the same signed blob also carries the machine's PCR state.

## The verifier needs no TPM

`verifier.py` imports no TPM library. An auditor runs it on any laptop with two files:

| File | From | Trusted? |
|---|---|---|
| `receipt.json` | the party being audited | no |
| `trusted_aik.json` | enrollment, out of band | yes |

Five checks, in order:

1. Recompute the claim digest from the receipt's own fields
2. Parse the signed structure; require `TPM_GENERATED` magic and QUOTE type
3. Confirm `extraData` inside the quote equals that digest
4. Verify the RSA signature over the **raw** signed bytes with the **enrolled** key
5. Report the bound PCR state so policy can be applied

Check 2 is the one people skip. Check 4 using a key from the receipt is the mistake Round 4 punishes.

The `TPMS_ATTEST` parser is hand-written with `struct` — a verifier that depends on the signer's library is not independent. `test_parser.py` cross-checks it field-by-field against Microsoft's TSS.Py on a real quote, and confirms it rejects corrupted magic, wrong type, truncation, and trailing bytes.

```
python test_parser.py
```

## What this does NOT prove

The interesting engineering is in the limits, so they go here rather than in a footnote.

**1. The signer can lie about its inputs.** Nothing binds `input_hash` to the data the model actually saw. A dishonest signer can hash one thing and predict on another. This detects *tampering after the fact*, not a signer that was lying from the start.

**2. The code is not measured.** This is the big one. Windows blocks `PCR_Extend` from unprivileged processes, so the inference code cannot be hashed into a PCR. The receipt binds the *model file* and the *boot state*, not the program doing the work.

**3. The nonce is not freshness.** In a challenge-response protocol the verifier supplies the nonce and a stale quote is caught. Here the signer generates it, so it gives uniqueness only, and the `timestamp` is self-asserted.

The quote does carry TPM-internal counters (`clock`, `resetCount`) which the signer cannot set freely. But do not lean on them: on the Intel firmware TPM this was developed against, `resetCount` comes back as ~2.7 billion rather than a plausible power-cycle count, so it is reported and not interpreted. Real freshness needs a verifier-supplied nonce, which means an interactive protocol rather than a standalone receipt.

**4. Physical access breaks the hardware guarantee.** TEE.fail (Oct 2025) showed a sub-$1,000 DDR5 memory-bus interposer extracting attestation keys from Intel TDX and AMD SEV-SNP, because AES-XTS memory encryption is deterministic. Requires physical access plus root — so this holds against remote attackers and dishonest operators, not against someone with the machine in their hands.

### How the cloud version closes gap 2

Under Intel TDX or AMD SEV-SNP the **whole VM** is measured, so the inference code becomes part of the attestation. The receipt then says *"this code, this model, this output"* rather than *"this model, this output, on a machine that booted this way"*.

Same five checks, wider measurement. That progression — build it on hardware you own, name the gap, show which hardware closes it — is the point of doing it this way round.

## Files

```
enroll.py        once - writes trusted_aik.json
attestor.py      signer: wraps a prediction, returns a signed receipt
verifier.py      checker: no TPM, no vendor library, five checks
test_parser.py   cross-checks the parser against TSS.Py
demo.py          the four rounds
tpmlib.py        TPM plumbing (signer side only)
```

## Requirements

- A TPM 2.0 — check with `tpmtool getdeviceinformation` → `Ready For Attestation: True`
  (only the *signer* needs one; verification runs anywhere)
- Python 3.8+
- `pip install cryptography scikit-learn numpy joblib`
- Microsoft's TSS.MSR, which is not on PyPI:

```bash
git clone --depth 1 --filter=blob:none --sparse \
    https://github.com/microsoft/TSS.MSR.git vendor/TSS.MSR
cd vendor/TSS.MSR && git sparse-checkout set TSS.Py
```

Or just run `.\setup.ps1`.

## Safety

All TPM operations are read-only or use transient objects flushed on exit. Nothing takes ownership, clears the TPM, or modifies a PCR.

> Never run `Clear-Tpm`. Your TPM may hold BitLocker keys and Windows Hello credentials.

`trusted_aik.json` and any generated receipts are gitignored: the AIK public key and the `pcrDigest` inside a receipt are permanent identifiers for one physical machine.

## Background

Built on the four primitives from [tee-attestation-101](https://github.com/iaakashkr/tee-attestation-101) — measurement, root of trust, attestation, and sealed key release, each demonstrated on real TPM hardware.

---

*Built by [Akash Kumar](https://github.com/iaakashkr) — Data Scientist, Bengaluru*
