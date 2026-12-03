# sample_trace_decision_py

A deterministic trace sampler: it hashes a trace id and returns a keep-or-drop
boolean based on a configurable rate, so every process that sees the same trace
id makes the same decision.

```python
from sample_trace_decision_py import TraceSampler

sampler = TraceSampler(rate=0.1)
if sampler.keep(b"\x4d\x79\x54\x72\x61\x63\x65\x49\x64"):
    start_recording()

# Hex-encoded ids are common in tracing headers.
assert sampler.keep_hex("4d7954726163654964") == sampler.keep(b"MyTraceId")
```

## Why this exists

Sampling decisions have to agree across every service that touches a trace.
If each service samples independently, a trace is kept in some places and
dropped in others, and the resulting trace is full of holes. The usual fix is
to hash the trace id and compare the hash against the rate, which is what this
library does.

The trade-off is that the decision is not perfectly proportional for small
numbers of traces. Hashing gives you a uniform bucket, but any finite sample
will drift from the exact rate. If you need an exact fraction of a known set of
trace ids, this is the wrong tool; if you need a stable, independent decision
per trace, it is the right one.

The hash is SHA-256 rather than a cheaper non-cryptographic hash. Trace ids
frequently arrive from outside your trust boundary, and a seedable hash would
let a caller choose trace ids that land in a favourable bucket. SHA-256 costs
more CPU but removes that bias and is reproducible in other languages.

## API

`TraceSampler(rate, salt=b"")`

- `rate` is a float in `[0.0, 1.0]`. `0.0` drops everything and `1.0` keeps
everything. Values outside that range, `NaN`, and booleans raise an error
rather than being clamped, because a bad rate is usually a configuration bug.
- `salt` is optional `bytes` mixed into the hash. Two samplers with different
salts make independent decisions on the same trace ids, which is handy when
you want to sample a fraction of traffic for one experiment without affecting
another.

`sampler.keep(trace_id)` takes a bytes-like object and returns `bool`.

`sampler.keep_hex(trace_id_hex)` takes a hex string (even number of digits,
surrounding whitespace allowed) and returns `bool`. Odd-length strings and
non-hex characters raise `ValueError`.

`sampler.rate` and `sampler.salt` expose the configured values.

## The awkward edge

A rate of `1.0` keeps everything, but a rate of `0.999999` does not. The
bucket is a 64-bit integer divided by `2**64`, so the largest bucket is
strictly less than `1.0` and every trace is kept at `1.0`. This is deliberate:
the alternative is to special-case `1.0`, and then the boundary behaviour
depends on the rate rather than on the hash. If you want a guarantee, use
`1.0`.

## Tests

```
PYTHONPATH=src python -m unittest discover -s tests
```
