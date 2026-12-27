#!/usr/bin/env python3
"""R4.10 E: six inventory negatives must fail before building anything.

Each case runs in a disposable copy of this repository under
a temporary directory. The source tree is never modified.  The runner is
invoked with a deliberately unused delivery; inventory validation must reject
each broken copy before consulting the delivery or creating a consumer build
directory.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parent
IGNORE = shutil.ignore_patterns(".git", ".agent", ".tmp", ".to_delete", "__pycache__", "*.pyc")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    args = parser.parse_args()
    if sys.platform != "win32":
        print("R4 inventory negatives target Windows path/scenario layouts", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="kernway-inventory-") as path:
        return check_cases(Path(path))


def check_cases(base: Path) -> int:
    cases = [
        ("r2-missing-expected", "expected/01-delayed.out", "delete",
         "expected traces missing: 01-delayed"),
        ("r2-orphan-expected", "expected/extra.out", "orphan",
         "expected traces without scenarios: extra"),
        ("r2-missing-scenario-dir", "scenarios", "directory",
         "scenario directory is missing:"),
        ("r3-missing-expected", "r3/expected/T01-cross-runtime.out", "delete",
         "expected traces missing: T01-cross-runtime"),
        ("r3-orphan-expected", "r3/expected/extra.out", "orphan",
         "expected traces without scenarios: extra"),
        ("r3-missing-scenario-dir", "r3/scenarios", "directory",
         "scenario directory is missing:"),
    ]
    failures = 0
    print(f"R4.10 inventory negatives under {base}")
    for name, relative, operation, expected in cases:
        workspace = base / name
        shutil.copytree(ROOT, workspace, ignore=IGNORE)
        target = workspace / relative
        if operation == "delete":
            target.unlink()
        elif operation == "orphan":
            target.write_text("orphan expected trace must fail inventory\n", encoding="utf-8")
        else:
            shutil.rmtree(target)
        result = subprocess.run(
            [sys.executable, "-B", "run.py", "--delivery", "unused-delivery",
             "--cc", "gcc", "--cxx", "g++"],
            cwd=workspace, text=True, encoding="utf-8", errors="replace",
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
        )
        no_build = not (workspace / ".tmp" / "run").exists()
        ok = result.returncode == 1 and expected in result.stderr and no_build
        detail = result.stderr.strip().splitlines()
        message = detail[-1] if detail else "(no stderr)"
        if ok:
            print(f"PASS {name}: exit=1 build-dir-absent error={message}")
        else:
            failures += 1
            print(f"FAIL {name}: exit={result.returncode} build-dir-absent={no_build} stderr={message}")
    print(f"SUMMARY checks={len(cases)} failures={failures}")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
