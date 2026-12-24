"""P2-F timing decisions must use raw observations and integer deadlines."""
from contextlib import nullcontext, redirect_stdout
from io import StringIO
import json
import unittest
from unittest.mock import patch

from benchmarks import pg_native_compare as gate


def sample(elapsed, slow=0):
    return elapsed, [5_000_000] * (100-slow) + [5_000_001] * slow


class NativeGateTests(unittest.TestCase):
    def test_exact_throughput_boundary_without_rounding(self):
        elapsed = 10**15
        for delta in (-1, 0, 1):
            result = gate.comparison(dict(scalar=sample(elapsed*100 + delta),
                                          native=sample(elapsed)))
            self.assertEqual(result["throughput_speedup"], 100.0)
            self.assertEqual(result["passed"], delta >= 0)

    def test_nearest_rank_is_inclusive_to_the_nanosecond(self):
        for slow in (5, 6):
            result = gate.comparison(dict(scalar=sample(700_000_000),
                                          native=sample(7_000_000, slow)))
            self.assertTrue(result["throughput_100x"])
            self.assertEqual(result["native"]["p95_ns"], 5_000_000 + (slow == 6))
            self.assertEqual(result["passed"], slow == 5)

    def test_aggregate_cannot_mask_either_kind_of_failed_round(self):
        for first in (sample(7_000_001), sample(7_000_000, 6)):
            # Round two runs in reverse order. The aggregate passes both metrics.
            trials = [sample(700_000_000), first, sample(7_000_000), sample(710_000_000)]
            output = StringIO()
            with (patch.object(gate, "baseline_engine", return_value=nullcontext(object())),
                  patch.object(gate, "timed_trial", side_effect=trials) as timed,
                  redirect_stdout(output), self.assertRaisesRegex(SystemExit, "threshold missed")):
                gate.run(None, None, "unused", waves=1, rounds=2)
            self.assertEqual([call.args[-1] is None for call in timed.call_args_list],
                             [False, True, True, False])
            result = json.loads(output.getvalue().split("native pooled ")[-1])
            self.assertTrue(result["throughput_100x"] and result["p95_5ms"])
            self.assertFalse(result["all_rounds_passed"] or result["passed"])

    def test_missing_reference_or_incomplete_wave_never_counts(self):
        self.assertRaisesRegex(ValueError, "--baseline", gate.run, None, None, None)
        with (patch.object(gate, "baseline_engine", return_value=nullcontext(object())),
              patch.object(gate, "timed_trial", return_value=(10, [1]*99))):
            self.assertRaisesRegex(AssertionError, "incomplete wave",
                                   gate.run, None, None, "unused", waves=1)

    def test_p2h_exact_tails_and_per_round_gate(self):
        def candidate(p95, p99):
            return 7_000_000, [p95]*95 + [p99]*5

        ref = sample(700_000_000)
        good = candidate(3_000_000, 5_000_000)
        self.assertTrue(gate.comparison(dict(scalar=ref, native=good))["passed_h"])
        for bad in (candidate(3_000_001, 5_000_000), (7_000_000, [2_000_000]*98+[5_000_001]*2)):
            result = gate.comparison(dict(scalar=ref, native=bad))
            self.assertTrue(result["passed"])
            self.assertFalse(result["passed_h"])
        output = StringIO()
        with (patch.object(gate, "baseline_engine", return_value=nullcontext(object())),
              patch.object(gate, "timed_trial", side_effect=[ref, bad, good, ref]),
              redirect_stdout(output), self.assertRaisesRegex(SystemExit, "P2-H threshold missed")):
            gate.run(None, None, "unused", waves=1, rounds=2, strict_h=True)
        pooled = json.loads(output.getvalue().split("native pooled ")[-1])
        self.assertTrue(pooled["passed"] and pooled["p95_3ms"] and pooled["p99_5ms"])
        self.assertFalse(pooled["passed_h"] or pooled["all_rounds_passed_h"])
