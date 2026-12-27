#!/usr/bin/env python3
"""Compare two canonical R1 traces, one observation per line."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys


def first_difference(expected: list[str], actual: list[str]) -> tuple[int, str, str] | None:
    limit = max(len(expected), len(actual))
    for index in range(limit):
        left = expected[index] if index < len(expected) else "<end of trace>"
        right = actual[index] if index < len(actual) else "<end of trace>"
        if left != right:
            return index, left, right
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("expected", type=Path)
    parser.add_argument("actual", type=Path)
    parser.add_argument("--label", default="trace")
    args = parser.parse_args()

    expected = args.expected.read_text(encoding="utf-8").splitlines()
    actual = args.actual.read_text(encoding="utf-8").splitlines()
    difference = first_difference(expected, actual)
    if difference is None:
        print(f"MATCH {args.label}: {len(expected)} steps")
        return 0

    index, left, right = difference
    print(f"MISMATCH {args.label}: first difference at step {index + 1} (line {index + 1})")
    print(f"  expected: {left}")
    print(f"  actual:   {right}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
