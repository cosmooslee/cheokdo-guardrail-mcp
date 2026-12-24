"""Operator tools for a local, synthetic dispatch trial."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from .keys import generate, load_public
from .ledger import Ledger, transaction
from .worker import LocalDispatch


def init_demo(directory: Path):
    directory.mkdir(mode=0o700, exist_ok=True)
    if any(directory.iterdir()) or (os.name == "posix" and directory.stat().st_mode & 0o077):
        raise ValueError("use an empty private directory")
    for name in ("issuer", "provider"):
        generate(directory / (name + ".key"), directory / (name + ".pub"))
    issuer = load_public(directory / "issuer.pub")
    provider = load_public(directory / "provider.pub")
    orders = {"job-" + name: dict(principal="agent-a", carrier="fleet-" + name, amount=cost)
              for name, cost in (("a", 550000), ("b", 350000), ("c", 450000))}
    ledger = Ledger.create(directory / "ledger.db", issuer, provider,
                           budget=900000, ttl=300, orders=orders)
    with transaction(ledger.path, False) as db:
        identity = db.execute("SELECT ledger_id FROM policy").fetchone()[0]
    LocalDispatch.create(directory / "dispatch.db", identity, provider)
    return ledger


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("command", choices=("init-demo", "inspect"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    if args.command == "init-demo":
        ledger = init_demo(args.directory)
    else:
        ledger = Ledger(args.directory / "ledger.db")
    print(json.dumps(ledger.snapshot(), indent=2))


if __name__ == "__main__":
    main()
