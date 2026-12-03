"""Deterministic trace sampling decisions.

Public API:
    TraceSampler(rate: float, salt: bytes = b"")
        .keep(trace_id: bytes) -> bool
        .keep_hex(trace_id_hex: str) -> bool
"""

from .core import TraceSampler

__all__ = ["TraceSampler"]
