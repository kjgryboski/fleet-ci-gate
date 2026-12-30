#!/usr/bin/env python3
"""Run one deterministic, disjoint part of CI's unittest discovery on a short-run worker."""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import unittest


def cases(suite):
    for case in suite:
        if isinstance(case, unittest.TestSuite):
            yield from cases(case)
        else:
            yield case


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("index", type=int, help="one-based shard number")
    parser.add_argument("count", type=int, help="total number of shards")
    args = parser.parse_args()
    if not 1 <= args.index <= args.count:
        parser.error("expected 1 <= index <= count")

    directory = Path(__file__).resolve().parents[1] / "tests"
    loader = unittest.TestLoader()
    discovered = loader.discover(str(directory))
    if loader.errors:
        parser.error("\n".join(loader.errors))
    ordered = sorted(cases(discovered), key=lambda test: test.id())
    ids = [test.id() for test in ordered]
    if len(ids) != len(set(ids)) or len(ids) < args.count:
        parser.error("duplicate test IDs or an empty shard")
    selected = ordered[args.index - 1::args.count]
    digest = hashlib.sha256("\n".join(ids).encode("utf-8")).hexdigest()
    print(f"Shard {args.index}/{args.count} runs {len(selected)} of {len(ids)} tests. Suite SHA-256 {digest}",
          flush=True)
    result = unittest.TextTestRunner().run(unittest.TestSuite(selected))
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
