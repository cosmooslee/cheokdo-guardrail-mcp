"""P2-H evidence aggregation tests. Real crashes run via the endurance CLI."""
from collections import Counter
from dataclasses import replace
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from benchmarks import pg_endurance as testbed


def measured(samples, duration=1_000_000_000):
    ordered = sorted(samples)
    size = len(samples)
    return testbed.Evidence(
        histogram=Counter(map(testbed.bucket, samples)), orders=size, committed=10*size,
        promotions=1, dispatch_ns=duration, worker_ns=10*duration, max_ns=max(samples),
        worst_p95_ns=ordered[(size*95+99)//100 - 1],
        worst_p99_ns=ordered[(size*99+99)//100 - 1], max_failover_us=111_000,
    )


class EnduranceTests(unittest.TestCase):
    def test_inclusive_nanosecond_thresholds_and_slow_tail(self):
        orders = [testbed.P95_NS]*95 + [testbed.P99_NS]*4 + [777_777_777]
        exact = measured(orders).summary()
        self.assertTrue(exact["p95_pass"] and exact["p99_pass"])
        orders[0] += 1
        over = measured(orders).summary()
        self.assertFalse(over["p95_pass"])
        self.assertTrue(over["p99_pass"])
        orders[-2] += 1
        self.assertFalse(measured(orders).summary()["p99_pass"])
        for latency in (1, 9_999_999, 10_000_001, 88_000_000_000, 2**63-1):
            self.assertGreaterEqual(testbed.bucket(latency), latency)
            self.assertEqual(testbed.bucket(testbed.bucket(latency)), testbed.bucket(latency))

    def test_pooled_quantile_does_not_hide_slow_window(self):
        total = measured([1_000_000]*10_000)
        total.add(measured([6_000_000]*100))
        result = total.summary()
        self.assertEqual((result["p95_upper_ms"], result["p99_upper_ms"]), (1, 1))
        self.assertFalse(result["p95_pass"] or result["p99_pass"])
        self.assertEqual((result["verified_orders"], result["promotions"]), (10_300, 2))
        self.assertEqual(result["dispatch_rps"], 5050)

    def test_exact_count_and_active_dispatch_floor_excludes_setup(self):
        plan = testbed.Plan(500, 300, 0, 1, "")
        for seconds, expected in ((0, [300, 200]), (3, [300, 200, 300])):
            with patch.object(testbed, "window", side_effect=lambda n: measured([1]*n)) as run:
                result = testbed.exercise(replace(plan, min_dispatch_seconds=seconds), 1, lambda t: None)
                self.assertEqual([call.args[0] for call in run.call_args_list], expected)
                self.assertEqual(result.orders, sum(expected))
        with patch.object(testbed, "window", return_value=measured([1]*100)):
            self.assertRaises(AssertionError, testbed.exercise, plan, 1, lambda t: None)

    def test_invalid_workloads_rejected_before_start(self):
        plan = testbed.Plan(100_000_000, 200_000, 0, 100, "deployment")
        self.assertEqual(sum(plan.target(i) for i in range(1, 101)), plan.orders)
        for args in (dict(min_dispatch_seconds=86400), dict(orders=99), dict(shards=0),
                     dict(window_orders=1_000_100), dict(window_orders=0), dict(campaign="")):
            self.assertRaises(AssertionError, replace, plan, **args)
        for index in (False, 0, 101):
            self.assertRaises(AssertionError, plan.target, index)

    def test_reports_reject_partial_repeated_or_mismatched_shards(self):
        plan = testbed.Plan(500, 300, 0, 2, "campaign")
        with TemporaryDirectory() as folder:
            a, b = (Path(folder) / name for name in ("a", "b"))
            first = testbed.report(plan, 1, measured([1]*300))
            second = testbed.report(plan, 2, measured([2]*200))
            a.write_text(json.dumps(first))
            b.write_text(json.dumps(second))
            self.assertEqual(testbed.combine(plan, [b, a]).orders, 500)
            self.assertRaises(AssertionError, testbed.combine, plan, [a])
            self.assertRaises(AssertionError, testbed.combine, plan, [a, a])
            self.assertRaises(AssertionError, testbed.combine, replace(plan, campaign="other"), [a, b])
            second["summary"]["held"] = 1
            b.write_text(json.dumps(second))
            self.assertRaises(AssertionError, testbed.combine, plan, [a, b])
            second["summary"]["held"] = 0
            second["metrics"]["histogram"][0][1] -= 1
            b.write_text(json.dumps(second))
            self.assertRaises(AssertionError, testbed.combine, plan, [a, b])
