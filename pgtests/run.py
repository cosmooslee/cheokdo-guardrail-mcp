"""CI entry point. Keep a real module path for multiprocessing.spawn."""
import unittest

if __name__ == "__main__":
    suite = unittest.defaultTestLoader.discover("pgtests")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful() or result.skipped or not result.testsRun:
        raise SystemExit(1)
