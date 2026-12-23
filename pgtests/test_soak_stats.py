import unittest

from benchmarks.pg_soak import LIMIT_NS, NODES, WIDTH, summary


class SoakStatsTests(unittest.TestCase):
    def test_nearest_rank_strict_boundary(self):
        shards = [([LIMIT_NS] * WIDTH, b"") for _ in range(NODES)]
        for i in range(5):
            shards[0][0][i] += 1
        result = summary(shards, 100)
        self.assertTrue(result["within_10ms"])
        self.assertEqual(result["p95_ms"], 10)
        self.assertEqual(result["over_10ms"], 5)
        self.assertFalse(result["strict_pass"])  # Node 0 fails.
        shards[0][0][5] += 1
        result = summary(shards, 100)
        self.assertFalse(result["within_10ms"])
        self.assertEqual(result["bursts_p95_over_10ms"], 1)

    def test_partial_last_minute_and_backlog(self):
        shards = [([1_000_000] * (60*WIDTH) + [2_000_000_000] * WIDTH, b"")
                  for _ in range(NODES)]
        stats = summary(shards, 1000)
        self.assertEqual(stats["samples"], 6100)
        self.assertTrue(stats["within_10ms"])
        self.assertEqual(stats["minute_p95_ms"], [1.0, 2000.0])
        self.assertEqual(stats["worst_minute_p95_ms"], 2000.0)
        self.assertFalse(stats["strict_pass"])
        self.assertEqual(stats["elapsed_s"], 62)
        self.assertEqual(stats["rps"], round(6100/62, 2))

    def test_missing_samples_are_errors(self):
        shards = [([1]*WIDTH, b"") for _ in range(NODES)]
        self.assertTrue(summary(shards, 50)["strict_pass"])
        shards[-1][0].pop()
        with self.assertRaises(AssertionError):
            summary(shards, 50)


class EscrowStatsTests(unittest.TestCase):
    def test_escrow_checks_individual_nodes_and_exact_deadline(self):
        from benchmarks.pg_escrow import LIMIT_NS, summary
        shards = [([LIMIT_NS] * WIDTH, b"") for _ in range(NODES)]
        self.assertTrue(summary(shards, 50)["strict_pass"])
        for i in range(5):
            shards[0][0][i] += 1
        result = summary(shards, 50)
        self.assertTrue(result["target_pass"])
        self.assertFalse(result["strict_pass"])
        self.assertEqual(result["p95_ms"], 5)
        shards[0][0][5] += 1
        self.assertFalse(summary(shards, 50)["target_pass"])

    def test_escrow_one_late_completion_can_drop_rate_below_target(self):
        from benchmarks.pg_escrow import summary
        shards = [([1_000_000]*WIDTH, b"") for _ in range(NODES)]
        shards[0][0][-1] = 50_000_001
        result = summary(shards, 50)
        self.assertTrue(result["within_5ms"])
        self.assertLess(result["rps"], 2000)
        self.assertFalse(result["target_pass"])
        self.assertFalse(result["strict_pass"])
