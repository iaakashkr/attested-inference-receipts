# Attested Inference Receipts

Every model prediction returns a receipt signed by hardware, so an auditor can verify **which model made a decision** without trusting the company that ran it.

Model audit logs today are rows in a database. Whoever owns the database can edit them. A regulator asking *"which model denied this loan?"* has no choice but to take the answer on faith.

This replaces that with a signature made by a key that cannot leave the chip.

## The demo

```bash
python enroll.py    # once
python demo.py
```

A loan model denies an application. Then three attempts to cheat, and a throughput run:

```
ROUND 1  honest run                        -> AUTHENTIC, policy PASS
ROUND 2  edit the decision afterwards      -> REJECTED  (digest mismatch)
ROUND 3  swap the model file               -> AUTHENTIC, policy FAIL
ROUND 4  full forgery with attacker's key  -> REJECTED  (wrong key)
ROUND 5  512 decisions, 1 TPM signature    -> all verify, tampering still caught
```

Rounds 2-4 fail for three genuinely different reasons, which is the interesting part.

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

## Throughput

The obvious implementation is unusably slow, and the reason is worth knowing. Measured on an Intel firmware TPM:

```
CreatePrimary (make the attestation key)   3,433 ms
Quote (one signature)                         28 ms
SHA-256 of a claim                         0.002 ms
```

Creating the key costs **120× more than signing with it**. A design that makes a fresh key per prediction spends 99% of its time on setup.

Two changes:

| Design | receipts/sec | 1M predictions |
|---|---:|---:|
| Naive — new key per receipt | 0.3 | 957 hours |
| Reuse the key for the service lifetime | 29 | 9.5 hours |
| + Merkle batch of 64 | 1,350 | 12 min |
| + Merkle batch of 512 | 4,315 | 4 min |
| + Merkle batch of 4096 | 8,174 | 2 min |

**Reusing the key alone is 100×.** Batching takes it a further 280×.

### How batching works

Instead of one signature per prediction, hash N claims into a Merkle tree and sign only the **root**. Each receipt carries a log₂(N)-hash inclusion proof tying its claim to that root.

```
TPM operations per batch     1          (was N)
proof size per receipt       log2(N) hashes
verifier cost per receipt    log2(N) hashes + one shared signature check
```

At N=1024 that is 10 hashes per receipt instead of a 3.4-second key generation. The TPM stops being the bottleneck.

Two implementation details that are easy to get wrong, both covered by `test_merkle.py`:

- **Domain separation.** Leaves hash with a `0x00` prefix, internal nodes with `0x01`. Without it an internal node can be replayed as a leaf, since both are just 32 bytes.
- **Odd node counts.** Padding by duplicating the last node makes two distinct trees share a root — the Bitcoin CVE-2012-2459 flaw. RFC 6962 splits at the largest power of two below n instead.

A third one bit me during development: generating proofs by calling `inclusion_proof` per leaf is **O(n²)**, because each call recomputes subtree roots the previous call already did. Throughput *fell* from 1,144/sec at n=64 to 71/sec at n=4096. `all_proofs()` computes the root and every audit path in one O(n log n) pass; the test asserts that 4× the leaves costs under 10× the time.

### Startup cost is an operational constraint

The 3.4-second key creation happens once per `AttestationService`, in the
constructor. That has a deployment consequence worth stating plainly:

- ✅ **Long-lived service** — create one at startup, keep it for the process lifetime
- ❌ **Per-request instantiation** — 3.4 s added to every request
- ❌ **Serverless / short-lived workers** — the cold start dominates entirely

This project's own test suite demonstrates it: ~18 service instances take
roughly a minute in key creation alone, which is most of the suite's runtime.

If you need attestation in a short-lived process, the key must be made
persistent in the TPM (`TPM2_EvictControl`) rather than derived per process.
That is out of scope here and deliberately so — it writes to TPM NV storage,
which is a different safety conversation.

### What batching costs you

- **Receipts do not exist until the batch flushes.** Latency against throughput, chosen per workload via `batch_size`. `batch_size=1` signs immediately.
- **A crash before flush loses that batch.** Accepted at this scope; a production system would write claims to a durable queue first.
- **One signature now vouches for N claims.** A dishonest signer amortises too — this raises throughput, not trustworthiness.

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

Seven checks, in order:

1. **Version** — v1 (single) or v2 (batched). Unknown versions are rejected, not guessed
2. **Claim digest** recomputed from the receipt's own fields
3. **Merkle inclusion** (v2 only) — the claim's leaf must reconstruct the stated root
4. **`TPM_GENERATED` magic and QUOTE type** on the signed structure
5. **Binding** — `extraData` inside the quote equals the claim digest, or the batch root
6. **PCR bank** is SHA-256
7. **PCR selection** matches what policy requires
8. **Signature** over the **raw** signed bytes, using the **enrolled** key

Check 4 is the one people skip. Check 8 using a key taken from the receipt is the mistake Round 4 punishes.

Two holes worth naming, both found by reviewing rather than by a failing test:

**PCR selection.** Without check 7, a signer could quote only **PCR 23** — application scratch space that says nothing about the boot state — and the receipt would verify perfectly. Pass `expected_pcrs` and it fails.

**PCR bank.** A TPM keeps parallel PCR banks, one per hash algorithm, and most still carry a legacy **SHA-1** bank. A quote over SHA-1 PCRs is structurally identical to one over SHA-256, so without check 6 an attacker simply picks the weaker one and nothing complains.

Base64 fields are decoded with `validate=True`. The default silently ignores characters outside the alphabet, so a corrupted signature would decode to plausible-looking bytes rather than failing — for signed material, silently repairing input is wrong.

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

**4. Replays are not detected.** The same receipt verifies as many times as you present it. Each claim carries a nonce, but nothing here tracks which nonces have been seen, so a party could submit one genuine receipt repeatedly. An auditor ingesting receipts must deduplicate on `(nonce, timestamp)` themselves. Adding that means state, which means a database, which is a different project — but the gap is real and belongs here rather than left to be discovered.

**5. Physical access breaks the hardware guarantee.** TEE.fail (Oct 2025) showed a sub-$1,000 DDR5 memory-bus interposer extracting attestation keys from Intel TDX and AMD SEV-SNP, because AES-XTS memory encryption is deterministic. Requires physical access plus root — so this holds against remote attackers and dishonest operators, not against someone with the machine in their hands.

### How the cloud version closes gap 2

Under Intel TDX or AMD SEV-SNP the **whole VM** is measured, so the inference code becomes part of the attestation. The receipt then says *"this code, this model, this output"* rather than *"this model, this output, on a machine that booted this way"*.

Same five checks, wider measurement. That progression — build it on hardware you own, name the gap, show which hardware closes it — is the point of doing it this way round.

## Determinism

Everything here is hashed and signed, so serialisation is a correctness concern.

The first version used `json.dumps(..., default=str)`. That is a catch-all which silently stringifies whatever json cannot handle:

```
np.int64(38000)      ->  "38000"     (a string, not the number)
np.array([1.0, 2.0]) ->  "[1. 2.]"   (numpy's repr - which changes
                                       with np.set_printoptions)
```

So the same prediction hashed differently depending on whether a value was a Python int or a numpy int, and array hashing depended on a global display setting. Silent corruption of an audit trail.

`canonical.py` converts numpy properly (`.item()` / `.tolist()`) and **rejects** anything else with a `TypeError` naming the offending key. `NaN` and `Infinity` are rejected too — Python's json emits them happily, but they are not legal JSON, so a verifier in another language could not parse the bytes we signed.

This is JCS-adjacent, not RFC 8785 conformant: float formatting is Python's, so producer and verifier should agree on it.

## Files

```
enroll.py        once - writes trusted_aik.json
attestor.py      AttestationService: persistent key, batching, thread-safe
verifier.py      checker: no TPM, no vendor library, six checks
canonical.py     deterministic serialisation (shared by both sides)
merkle.py        RFC 6962 tree, inclusion proofs, O(n log n) batch proofs
tpmlib.py        TPM plumbing (signer side only)
demo.py          five rounds
test_merkle.py   tree correctness and attacks (no TPM needed)
test_parser.py   cross-checks the TPMS_ATTEST parser against TSS.Py
test_service.py  batching, concurrency, canonicalisation, PCR policy
```

## Tests

```
python test_merkle.py     29 assertions - no TPM required
python test_parser.py     16 assertions
python test_service.py    45 assertions
```

Concurrency is exercised, not asserted in prose: 10 threads × 20 signatures on one shared TPM, plus 8 threads hammering the model-hash cache while the file is rewritten underneath them. A lock that was never run is a claim, not a property.

### Bugs these tests exist to prevent

Every one of these was real, and none was caught by the happy path:

| Bug | Why it mattered |
|---|---|
| `record()` auto-flushed and **discarded** the receipts | Silent loss of audit records |
| The first fix then **double-counted** them | 10 records produced 12 receipts |
| Queued claims were **dropped when the TPM call failed** | A transient error destroyed evidence for work that really happened |
| `json.dumps(default=str)` stringified numpy types | The same prediction hashed differently by value type |
| Proof generation was **O(n²)** | Throughput *fell* from 1,144/sec to 71/sec as batches grew |
| Model-hash cache mutated without a lock | Two threads could interleave hash and stat |
| Verifier ignored the **PCR bank** | A SHA-1 quote passed as readily as SHA-256 |
| Verifier ignored the **PCR selection** | A quote over scratch space verified fine |
| `b64decode` without `validate=True` | Corrupted signatures decoded to plausible bytes |
| **Unbounded Merkle proof** accepted | 200k-entry path cost 0.5 s of verifier CPU; a 20M one would cost ~54 s |
| `leaf_index` / `batch_size` **never validated** | A receipt could claim to be leaf 99999 of a 1-leaf batch |
| `_done` **grew without bound** | A long-running service with no sink leaked memory |
| `enroll.py` **silently overwrote the trust root** | Anyone who could run it made their own machine the trusted signer |

The pattern is worth noting: in an audit system the dangerous failures are the *silent* ones. A crash is recoverable. A receipt that verifies but means nothing is not.

Two of these are worth expanding, because the fix was not the obvious one:

**Ordering matters as much as the check.** Bounding the proof length was not enough on its own. The first fix still cost ~100 ms on a 200k-entry proof, because the expense was in *materialising* the list before validating it. Validating `len()` on the raw input first brought it to 0 ms.

**Never leaking is not the same as never losing.** `_done` exists so that auto-flushed receipts are never dropped. But holding them forever is its own bug. The cap raises a `MemoryError` naming the fix, and the receipts stay retrievable — the failure is loud, and nothing is lost either way.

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
