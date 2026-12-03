import unittest

from sample_trace_decision_py import TraceSampler


class TestTraceSampler(unittest.TestCase):
    def test_rate_zero_drops_everything(self):
        sampler = TraceSampler(0.0)
        for i in range(100):
            self.assertFalse(sampler.keep(b"trace-%d" % i))

    def test_rate_one_keeps_everything(self):
        sampler = TraceSampler(1.0)
        for i in range(100):
            self.assertTrue(sampler.keep(b"trace-%d" % i))

    def test_decision_is_deterministic(self):
        sampler = TraceSampler(0.5)
        trace_id = b"\x01\x02\x03\x04"
        first = sampler.keep(trace_id)
        for _ in range(20):
            self.assertEqual(sampler.keep(trace_id), first)

    def test_salt_changes_decision_space(self):
        # With a fixed trace id and a rate of 0.5, different salts should not
        # always agree. We assert that at least one of a handful of trace ids
        # flips, which proves the salt is actually mixed into the hash.
        a = TraceSampler(0.5, salt=b"alpha")
        b = TraceSampler(0.5, salt=b"beta")
        trace_ids = [b"trace-%d" % i for i in range(64)]
        self.assertTrue(any(a.keep(t) != b.keep(t) for t in trace_ids))

    def test_keep_hex_matches_keep(self):
        sampler = TraceSampler(0.5)
        raw = b"\xde\xad\xbe\xef"
        self.assertEqual(sampler.keep_hex("deadbeef"), sampler.keep(raw))
        self.assertEqual(sampler.keep_hex("  deadbeef  "), sampler.keep(raw))

    def test_keep_hex_rejects_odd_length(self):
        sampler = TraceSampler(0.5)
        with self.assertRaises(ValueError):
            sampler.keep_hex("abc")

    def test_keep_hex_rejects_non_hex(self):
        sampler = TraceSampler(0.5)
        with self.assertRaises(ValueError):
            sampler.keep_hex("zz")

    def test_keep_rejects_non_bytes(self):
        sampler = TraceSampler(0.5)
        with self.assertRaises(TypeError):
            sampler.keep("not-bytes")  # type: ignore[arg-type]

    def test_rate_out_of_range(self):
        with self.assertRaises(ValueError):
            TraceSampler(-0.1)
        with self.assertRaises(ValueError):
            TraceSampler(1.1)

    def test_rate_nan_rejected(self):
        with self.assertRaises(ValueError):
            TraceSampler(float("nan"))

    def test_rate_bool_rejected(self):
        with self.assertRaises(TypeError):
            TraceSampler(True)  # type: ignore[arg-type]

    def test_salt_type_rejected(self):
        with self.assertRaises(TypeError):
            TraceSampler(0.5, salt="string")  # type: ignore[arg-type]

    def test_rate_and_salt_properties(self):
        sampler = TraceSampler(0.25, salt=b"xyz")
        self.assertEqual(sampler.rate, 0.25)
        self.assertEqual(sampler.salt, b"xyz")

    def test_distribution_is_sane(self):
        # A rate of 0.5 over many distinct trace ids should keep roughly half.
        # We allow a generous tolerance so the test cannot flake; SHA-256 is
        # deterministic, so the actual count is fixed and this is really a
        # regression guard on the bucketing logic.
        sampler = TraceSampler(0.5)
        kept = sum(1 for i in range(1000) if sampler.keep(b"trace-%d" % i))
        self.assertGreaterEqual(kept, 400)
        self.assertLessEqual(kept, 600)


if __name__ == "__main__":
    unittest.main()
