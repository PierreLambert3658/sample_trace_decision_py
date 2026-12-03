"""Core deterministic trace sampler.

The sampler maps a trace_id to a stable bucket in [0, 1) by hashing the trace_id
and dividing by 2**64. A trace is kept when its bucket is strictly less than the
configured rate. This gives every trace a consistent decision across processes,
hosts, and restarts without coordination.

We use SHA-256 rather than a non-cryptographic hash because trace ids are often
supplied by untrusted callers. A fast, seedable hash (e.g. Python's built-in
``hash``) would let a caller craft trace ids that cluster into a favourable
bucket, biasing the sample. SHA-256 costs a little more CPU but removes that
class of attack and keeps the decision reproducible across languages.
"""

from __future__ import annotations

import hashlib
from typing import Union

# 2**64 as a float. The hash is truncated to 64 bits, so the largest possible
# integer value is 2**64 - 1, which maps to a bucket strictly below 1.0.
_DENOMINATOR = float(1 << 64)


class TraceSampler:
    """Deterministic keep/drop decisions for trace ids.

    Args:
        rate: Fraction of traces to keep, in the closed interval [0.0, 1.0].
            A rate of 0.0 drops everything and 1.0 keeps everything. Values
            outside the interval raise ``ValueError`` rather than being
            silently clamped, because a misconfigured rate is usually a bug
            worth surfacing.
        salt: Optional bytes mixed into the hash. Two samplers with different
            salts make independent decisions on the same trace ids, which is
            useful when you want to sample a fraction of traffic for one
            experiment without affecting another.
    """

    __slots__ = ("_rate", "_salt")

    def __init__(self, rate: float, salt: bytes = b"") -> None:
        if isinstance(rate, bool) or not isinstance(rate, (int, float)):
            raise TypeError("rate must be a real number")
        rate = float(rate)
        if rate != rate:  # NaN
            raise ValueError("rate must not be NaN")
        if rate < 0.0 or rate > 1.0:
            raise ValueError("rate must be between 0.0 and 1.0 inclusive")
        if not isinstance(salt, (bytes, bytearray)):
            raise TypeError("salt must be bytes")
        self._rate = rate
        self._salt = bytes(salt)

    @property
    def rate(self) -> float:
        """The configured keep rate."""
        return self._rate

    @property
    def salt(self) -> bytes:
        """The configured salt."""
        return self._salt

    def keep(self, trace_id: bytes) -> bool:
        """Return True if ``trace_id`` should be kept.

        ``trace_id`` must be a bytes-like object. The decision depends only on
        the bytes, the rate, and the salt, so it is stable across runs.
        """
        if not isinstance(trace_id, (bytes, bytearray, memoryview)):
            raise TypeError("trace_id must be bytes-like")
        digest = hashlib.sha256(self._salt + bytes(trace_id)).digest()
        # First 8 bytes as a big-endian unsigned integer. Big-endian is the
        # convention used by trace-id tooling, and it makes the mapping from
        # bytes to bucket easy to reproduce in another language.
        bucket = int.from_bytes(digest[:8], "big") / _DENOMINATOR
        return bucket < self._rate

    def keep_hex(self, trace_id_hex: str) -> bool:
        """Convenience wrapper for hex-encoded trace ids.

        Accepts an even-length hex string with optional surrounding
        whitespace. Odd-length strings and non-hex characters raise
        ``ValueError`` so a malformed id is never silently treated as a
        different id.
        """
        if not isinstance(trace_id_hex, str):
            raise TypeError("trace_id_hex must be a string")
        stripped = trace_id_hex.strip()
        if len(stripped) % 2 != 0:
            raise ValueError("hex trace id must have an even number of digits")
        try:
            raw = bytes.fromhex(stripped)
        except ValueError as exc:
            raise ValueError("hex trace id contains non-hex characters") from exc
        return self.keep(raw)
