"""
THE SIGNER - hardware-signed receipts for model predictions.

What a receipt binds together
-----------------------------
    model_hash   SHA-256 of the model file on disk
    input_hash   SHA-256 of the canonical JSON of the input
    output_hash  SHA-256 of the canonical JSON of the output
    timestamp    when the signer says it happened
    nonce        random, makes each receipt unique

Why a Quote rather than a plain signature
-----------------------------------------
The AIK is a *restricted* key, so the TPM refuses to sign arbitrary bytes with
it. It will only sign structures it built, each stamped with the TPM_GENERATED
magic value. Quote is the operation that lets you attach your own data (as
qualifyingData) to such a structure.

Two things come free: the claim lives inside something only a real TPM can
produce, and the same signed blob carries the machine's PCR state.

Throughput
----------
Measured on an Intel firmware TPM:

    CreatePrimary (make the AIK)   ~3400 ms     <- dominates everything
    Quote (one signature)            ~33 ms
    SHA-256 of a claim               ~0.002 ms

So the naive design - a fresh key and a fresh quote per prediction - runs at
0.29 receipts/second. Two changes fix it:

    1. Create the AIK ONCE and hold the handle       -> ~30 receipts/sec
    2. Batch N claims into a Merkle tree, sign only
       the root                                      -> TPM cost amortised

With batching the TPM does one operation per batch regardless of size, and
each receipt carries a log2(N)-hash inclusion proof instead of its own
signature. See merkle.py.

Usage
-----
    with AttestationService("model.joblib", "loan-v1", batch_size=256) as svc:
        for row in rows:
            svc.record(row, predict(row))       # returns a ticket
        receipts = svc.flush()                  # one TPM signature

    # or, latency over throughput:
    with AttestationService("model.joblib", "loan-v1", batch_size=1) as svc:
        receipt = svc.sign(inputs, outputs)     # signed immediately
"""
import base64
import hashlib
import os
import threading
from datetime import datetime, timezone

import merkle
from canonical import canon
from tpmlib import connect, make_aik, pcr_select

PCRS = [0, 1, 4, 7]      # firmware, settings, boot loader, Secure Boot policy


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def hash_file(path: str) -> str:
    """Hash a file on disk, streamed so large model files are fine.

    Hashes the FILE, not a re-serialisation of the loaded object: pickle
    output is not byte-stable across dumps, so re-serialising would give a
    different hash every run and nothing would ever verify.
    """
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def claim_digest(claim: dict) -> bytes:
    return hashlib.sha256(canon(claim)).digest()


class AttestationService:
    """Holds one TPM connection and one attestation key for its lifetime.

    Thread safety: every TPM call is inside a lock. TBS serialises access
    anyway, but the lock keeps failure modes comprehensible instead of
    surfacing as sporadic TPM errors under concurrency.
    """

    def __init__(self, model_path: str, model_name: str = None,
                 batch_size: int = 1, pcrs=None, on_batch=None,
                 max_uncollected: int = 100_000):
        """
        batch_size       sign after this many record() calls. 1 = immediate.
        on_batch         optional callback(list_of_receipts), invoked on every
                         flush. Use it to stream receipts to storage.
        max_uncollected  cap on receipts held in memory when no on_batch sink
                         is configured. Exceeding it raises.

        If on_batch is not supplied, auto-flushed receipts are held internally
        and returned by the next flush() rather than thrown away. Receipts are
        never silently dropped - losing an audit record because a queue hit a
        threshold would be the worst possible failure here.

        But holding them forever is its own bug: a long-running service that
        never flushes grows without bound. So the buffer is capped, and going
        over it raises instead of quietly consuming memory. Supply on_batch
        for anything long-lived - then nothing accumulates at all.
        """
        if batch_size < 1:
            raise ValueError("batch_size must be >= 1")
        if max_uncollected < 1:
            raise ValueError("max_uncollected must be >= 1")
        self.model_path = model_path
        self.model_name = model_name or os.path.basename(model_path)
        self.batch_size = batch_size
        self.pcrs = list(pcrs) if pcrs else list(PCRS)
        self._on_batch = on_batch
        self.max_uncollected = max_uncollected

        self._lock = threading.Lock()        # guards TPM + queues
        self._model_lock = threading.Lock()  # guards model_hash / _stat
        self._pending = []            # list of (claim, canonical_bytes)
        self._done = []               # auto-flushed, awaiting collection
        self._stat = None             # (mtime, size) when we last hashed
        self.model_hash = None
        self._refresh_model_hash()

        self._tpm = connect()
        try:
            self._aik = make_aik(self._tpm)
        except Exception:
            self._tpm.close()
            raise

    # ---------------------------------------------------------------- model

    def _refresh_model_hash(self) -> str:
        """Re-hash the model file if it changed on disk. Returns the hash.

        A long-lived service must not keep signing a hash it computed at
        startup - the file can be replaced underneath it. mtime+size is the
        cheap check; a full re-hash only happens when that changes.

        Held under its OWN lock, not the TPM lock. Two reasons: hashing a
        large model file should not block signing, and this mutates
        self.model_hash and self._stat, which two threads could otherwise
        interleave into an inconsistent pair. Returns the value rather than
        letting callers read the attribute afterwards, so a concurrent
        refresh cannot change it between the check and the use.
        """
        with self._model_lock:
            st = os.stat(self.model_path)
            sig = (st.st_mtime_ns, st.st_size)
            if sig != self._stat:
                self.model_hash = hash_file(self.model_path)
                self._stat = sig
            return self.model_hash

    # ---------------------------------------------------------------- claims

    def _make_claim(self, inputs, outputs) -> dict:
        model_hash = self._refresh_model_hash()
        return {
            "model_name": self.model_name,
            "model_hash": model_hash,
            "input_hash": sha256(canon(inputs)),
            "output_hash": sha256(canon(outputs)),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "nonce": os.urandom(16).hex(),
        }

    # ------------------------------------------------------------------ TPM

    def _quote(self, qualifying: bytes):
        """One TPM signature over 32 bytes of our choosing."""
        from src.TpmTypes import TPMS_SIG_SCHEME_RSASSA, TPM_ALG_ID
        with self._lock:
            q = self._tpm.Quote(self._aik.handle, qualifying,
                                TPMS_SIG_SCHEME_RSASSA(TPM_ALG_ID.SHA256),
                                pcr_select(self.pcrs))
        return (base64.b64encode(q.quoted.toBytes()).decode(),
                base64.b64encode(bytes(q.signature.sig)).decode())

    # -------------------------------------------------------------- signing

    def sign(self, inputs, outputs) -> dict:
        """Sign one prediction immediately. One TPM operation, ~33 ms."""
        claim = self._make_claim(inputs, outputs)
        quoted, sig = self._quote(claim_digest(claim))
        return {"version": 1, "claim": claim, "quoted_b64": quoted,
                "signature_b64": sig, "pcrs_quoted": list(self.pcrs)}

    def record(self, inputs, outputs):
        """Queue a prediction for the next batch.

        Nothing is signed yet, so nothing is verifiable yet - the receipt
        exists only after a flush. That is the throughput/latency trade.

        Returns the batch's receipts if this call triggered an auto-flush,
        otherwise None. Ignoring the return value is safe: without an
        on_batch callback the receipts are retained and handed back by the
        next flush().
        """
        claim = self._make_claim(inputs, outputs)
        with self._lock:
            self._pending.append((claim, canon(claim)))
            full = len(self._pending) >= self.batch_size
        if not full:
            return None
        out = self._sign_pending()
        self._dispatch(out)
        return out

    def flush(self) -> list:
        """Sign anything pending and return every receipt not yet collected."""
        fresh = self._sign_pending()
        if fresh and self._on_batch is not None:
            self._on_batch(fresh)
        with self._lock:
            done, self._done = self._done, []
        return done + fresh

    def _dispatch(self, receipts):
        """Hand off an auto-flushed batch: to the sink, or hold it.

        Exactly one place decides this. An earlier version stashed receipts
        inside the signing path AND appended them again in flush(), which
        duplicated every auto-flushed batch.
        """
        if not receipts:
            return
        if self._on_batch is not None:
            self._on_batch(receipts)
            return
        with self._lock:
            self._done.extend(receipts)
            held = len(self._done)
        if held > self.max_uncollected:
            raise MemoryError(
                f"{held} signed receipts are held in memory and uncollected "
                f"(cap {self.max_uncollected}). Call flush() to drain them, "
                "or pass on_batch= to stream them somewhere durable. They "
                "are still in this object - nothing has been lost.")

    def _sign_pending(self) -> list:
        """Sign the queued claims with one TPM operation.

        If the TPM call fails the claims go BACK on the queue. An earlier
        version detached them first and dropped them on any error, so a
        transient TPM failure silently destroyed audit records for work that
        really happened - the worst failure this system can have. Losing
        throughput is recoverable; losing evidence is not.
        """
        with self._lock:
            pending, self._pending = self._pending, []
        if not pending:
            return []

        try:
            claims = [c for c, _ in pending]
            leaves = [merkle.leaf_hash(b) for _, b in pending]
            # One pass for the root and every audit path. Calling
            # inclusion_proof per leaf would be O(n^2) and collapses at a
            # few thousand.
            root, proofs = merkle.all_proofs(leaves)
            quoted, sig = self._quote(root)
        except BaseException:
            with self._lock:
                # Restored ahead of anything queued since, preserving order.
                self._pending = pending + self._pending
            raise

        out = []
        for i, claim in enumerate(claims):
            out.append({
                "version": 2,
                "claim": claim,
                "batch_size": len(claims),
                "leaf_index": i,
                "merkle_proof": proofs[i],
                "merkle_root": root.hex(),
                # shared across the whole batch - one signature, N receipts
                "quoted_b64": quoted,
                "signature_b64": sig,
                "pcrs_quoted": list(self.pcrs),
            })
        return out

    @property
    def pending(self) -> int:
        """Claims queued but not yet signed."""
        with self._lock:
            return len(self._pending)

    @property
    def uncollected(self) -> int:
        """Signed receipts waiting to be returned by flush()."""
        with self._lock:
            return len(self._done)

    # ------------------------------------------------------------- lifecycle

    def close(self):
        """Flush anything pending, then release the TPM handle."""
        leftover = self.flush()
        try:
            if self._aik is not None:
                self._tpm.FlushContext(self._aik.handle)
                self._aik = None
        finally:
            self._tpm.close()
        return leftover

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        # Flushing on the way out matters: without it, a crash or an early
        # return silently discards receipts for work that really happened.
        self._exit_receipts = self.close()
        return False


# Backwards-compatible single-shot wrapper, used by demo.py rounds 1-4.
class Attestor:
    """One receipt, one call. Opens and closes the TPM each time.

    Kept because it is the clearest thing to read, but note it pays the full
    ~3.4 s key-creation cost per call. Use AttestationService for anything
    that signs more than a handful of receipts.
    """

    def __init__(self, model_path: str, model_name: str = None):
        self.model_path = model_path
        self.model_name = model_name or os.path.basename(model_path)
        self.model_hash = hash_file(model_path)

    def sign(self, inputs, outputs) -> dict:
        with AttestationService(self.model_path, self.model_name,
                                batch_size=1) as svc:
            return svc.sign(inputs, outputs)


def save(receipt: dict, path: str):
    import json
    with open(path, "w") as f:
        json.dump(receipt, f, indent=2)
