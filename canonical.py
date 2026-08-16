"""
Canonical serialisation - the same value must always produce the same bytes.

Everything here is hashed and signed, so serialisation is a correctness
concern, not a formatting one. If {"a":1,"b":2} and {"b":2,"a":1} hash
differently, honest receipts fail verification for no reason.

Imported by both the signer and the verifier. No TPM dependency.

Why this is not just json.dumps(..., default=str)
-------------------------------------------------
That was the first version, and it was wrong. `default=str` is a catch-all
that silently stringifies anything json cannot handle:

    np.int64(38000)      ->  "38000"     (a string, not the number 38000)
    np.array([1.0, 2.0]) ->  "[1. 2.]"   (numpy's repr - and that repr
                                          changes with np.set_printoptions)

So the same logical prediction hashed differently depending on whether a
value happened to be a Python int or a numpy int, and array hashing depended
on a global display setting. In an audit trail that is silent corruption.

The fix: convert numpy properly, then REJECT anything else loudly. A signer
that cannot serialise its input should fail at signing time, not produce a
receipt nobody can reproduce.
"""
import json


def _plain(obj, path="input"):
    """Recursively convert to JSON-native types, or raise."""
    if obj is None or isinstance(obj, (bool, int, float, str)):
        return obj

    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if not isinstance(k, str):
                raise TypeError(
                    f"{path}: dict keys must be strings, got "
                    f"{type(k).__name__} ({k!r})")
            out[k] = _plain(v, f"{path}.{k}")
        return out

    if isinstance(obj, (list, tuple)):
        return [_plain(v, f"{path}[{i}]") for i, v in enumerate(obj)]

    # numpy, without importing it unless it is actually present
    mod = type(obj).__module__.split(".")[0]
    if mod == "numpy":
        if hasattr(obj, "item") and getattr(obj, "ndim", None) == 0:
            return _plain(obj.item(), path)          # scalar -> python scalar
        if hasattr(obj, "tolist"):
            return _plain(obj.tolist(), path)        # array -> nested lists

    raise TypeError(
        f"{path}: cannot canonically serialise {type(obj).__name__}. "
        "Convert it to a JSON-native type before signing - guessing here "
        "would make the hash depend on how the value was represented.")


def canon(obj) -> bytes:
    """Deterministic JSON bytes for hashing.

    - keys sorted
    - no incidental whitespace
    - non-ASCII preserved as UTF-8 rather than escaped
    - NaN and Infinity rejected: Python's json emits them happily, but they
      are not legal JSON, so a verifier written in another language could not
      parse the very bytes we signed.

    Close to RFC 8785 (JCS) in spirit; not a claim of conformance. Notably
    this does not implement JCS number canonicalisation, so producer and
    verifier should both be Python or agree on float formatting.
    """
    return json.dumps(_plain(obj), sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")
