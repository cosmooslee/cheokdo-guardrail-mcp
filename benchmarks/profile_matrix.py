"""Offline boundary matrix for the sample operator profile. No downstream tools."""
from collections import Counter
from itertools import product
import json
from pathlib import Path

from nomos_v2.action_profile import compile_profile
from nomos_v2.profile_stdio import assess

# Independent expected limits, never inferred from the document under test.
CASES = (
    ("freight.quote", "region", "busan", "ulsan", "pallets", 18, "allow"),
    ("freight.book", "fleet", "alpha", "beta", "quote_krw", 300000, "review"),
    ("docs.preview", "collection", "public", "training", "pages", 25, "allow"),
    ("docs.release", "audience", "team", "auditor", "copies", 10, "review"),
    ("compute.estimate", "queue", "short", "normal", "minutes", 240, "allow"),
    ("compute.allocate", "pool", "demo", "batch", "cores", 8, "review"),
)


def run():
    src = Path(__file__).resolve().parents[1] / "examples/operator-profile.json"
    profile = compile_profile(src.read_text(encoding="utf8"))
    counts = Counter()
    for name, key, a, b, unit, high, verdict in CASES:
        names = (a, b, a.upper(), a+" ", None, 1, {}, "other")
        values = (1, 2, high-1, high, 0, high+1, -1, True, False, 1.0, "1", None, [], {})
        for label, value, mode in product(names, values, ("exact", "missing", "extra", "unknown")):
            args = {key: label, unit: value}
            if mode == "missing":
                args.pop(unit)
            elif mode == "extra":
                args["approved"] = True
            tool = "unknown." + name if mode == "unknown" else name
            result = assess(profile, tool, args)
            good = mode == "exact" and label in (a, b) and type(value) is int and 1 <= value <= high
            if result.verdict != (verdict if good else "deny"):
                raise AssertionError((name, mode, label, value, result.verdict))
            counts[result.verdict] += 1
    return dict(cases=sum(counts.values()), tools=len(CASES), **counts)


if __name__ == "__main__":
    print(json.dumps(run(), sort_keys=True))
