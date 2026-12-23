"""Exercise the settlement throughput gate without starting a database."""
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from benchmarks import pg_execution_compare as gate


def sample(elapsed_ns):
    return elapsed_ns, [elapsed_ns] * 100, 3, [1]


class ExecutionGateTests(unittest.TestCase):
    def test_threshold_is_exact_even_when_display_rounds_up(self):
        candidate = 10**15
        for gap, expected in ((-1, False), (0, True), (1, True)):
            with self.subTest(gap=gap):
                result = gate.comparison({"scalar": sample(100 * candidate + gap),
                                          "grouped": sample(candidate)})
                self.assertEqual(result["throughput_speedup"], 100.0)
                self.assertIs(result["throughput_100x"], expected)

    def test_pooled_pass_cannot_hide_a_failed_round(self):
        # Alternating scalar/grouped then grouped/scalar gives 99x and 103x.
        trials = [sample(n) for n in (9900, 100, 100, 10300)]
        output = StringIO()
        with (patch.object(gate.Escrow, "initialize", return_value="site"),
              patch.object(gate, "trial", side_effect=trials),
              redirect_stdout(output), self.assertRaisesRegex(SystemExit, "below 100x")):
            gate.compare(SimpleNamespace(dsn="unused"), None, waves=1, rounds=2,
                         nodes=4, require_100x=True, scalar=gate.CURRENT)
        pooled = json.loads(output.getvalue().split("execution pooled ")[-1])
        self.assertEqual(pooled["throughput_speedup"], 101.0)
        self.assertTrue(pooled["throughput_100x"])
        self.assertFalse(pooled["all_rounds_throughput_100x"])

    def test_gate_requires_pinned_baseline(self):
        with self.assertRaisesRegex(ValueError, "--baseline"):
            gate.run(None, None, waves=20, rounds=2, nodes=4, require_100x=True)

    def test_changed_source_is_rejected_before_import(self):
        with TemporaryDirectory() as tmp:
            package = Path(tmp) / "nomos_v2"
            package.mkdir()
            (package / "__init__.py").write_text("raise RuntimeError('unexpected import')")
            with self.assertRaisesRegex(AssertionError, "unchanged nomos_v2"):
                with gate.baseline_engine(tmp):
                    self.fail("loaded an altered baseline")
