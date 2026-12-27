#!/usr/bin/env python3
"""Validate the conformance inventory, frozen hashes and local Markdown links."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import posixpath
import re
import subprocess
import sys
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parent
LOCAL = {".git", ".agent", ".tmp", ".to_delete", "__pycache__"}
LINK = re.compile(r"\[[^\]\n]*\]\(([^)\n]+)\)")
PIN = re.compile(r"^([0-9a-fA-F]{64})  (.+)$")
FROZEN_COUNT = 44


def inventory(root: Path) -> set[str]:
    """List tracked and non-ignored files, or extracted archive files without Git."""
    if (root / ".git").exists():
        data = subprocess.check_output(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"], cwd=root
        )
        return {name.decode("utf-8") for name in data.split(b"\0") if name}
    files = set()
    for base, dirs, names in os.walk(root):
        dirs[:] = [name for name in dirs if name not in LOCAL]
        files.update((Path(base) / name).relative_to(root).as_posix() for name in names)
    return files


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def check_sources(root: Path) -> bool:
    files = inventory(root)
    errors: list[str] = []
    if not files:
        errors.append("empty source inventory")
    for name in sorted(files):
        path = Path(name)
        if not (root / path).is_file():
            errors.append(f"missing source entry: {name}")
            continue
        if path.parts[0] in LOCAL or path.suffix.lower() in {".rs", ".zig", ".zon", ".o", ".a", ".exe"}:
            errors.append(f"unexpected source entry: {name}")
        if path.name.lower() in {"cargo.toml", "cargo.lock"}:
            errors.append(f"unexpected source entry: {name}")

    pins: dict[str, str] = {}
    frozen_path = root / "frozen.sha256"
    if not frozen_path.is_file():
        errors.append("missing frozen.sha256")
    else:
        for number, line in enumerate(frozen_path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            match = PIN.fullmatch(line)
            if match is None:
                errors.append(f"frozen.sha256:{number}: malformed pin")
                continue
            digest, relative = match.group(1).lower(), match.group(2)
            pure = Path(relative)
            if pure.is_absolute() or ".." in pure.parts or relative in pins:
                errors.append(f"frozen.sha256:{number}: unsafe or duplicate path {relative}")
                continue
            pins[relative] = digest
    if len(pins) != FROZEN_COUNT:
        errors.append(f"frozen pin count is {len(pins)}, expected {FROZEN_COUNT}")

    expected_sets = {
        "scenarios": 12,
        "expected": 12,
        "r3/scenarios": 10,
        "r3/expected": 10,
    }
    actual_frozen: set[str] = set()
    for directory, count in expected_sets.items():
        base = root / directory
        suffix = ".txt" if directory.endswith("scenarios") else ".out"
        entries = sorted(p for p in base.glob("*" + suffix) if p.is_file()) if base.is_dir() else []
        if len(entries) != count:
            errors.append(f"{directory}: found {len(entries)} {suffix} files, expected {count}")
        actual_frozen.update(p.relative_to(root).as_posix() for p in entries)
    if set(pins) != actual_frozen:
        only_pinned = sorted(set(pins) - actual_frozen)
        only_present = sorted(actual_frozen - set(pins))
        if only_pinned:
            errors.append("pinned files not present in expected locations: " + ", ".join(only_pinned))
        if only_present:
            errors.append("frozen files missing from frozen.sha256: " + ", ".join(only_present))
    for relative, digest in sorted(pins.items()):
        target = root / relative
        if not target.is_file():
            errors.append(f"missing frozen file: {relative}")
        elif sha256_file(target) != digest:
            errors.append(f"frozen file hash mismatch: {relative}")

    for name in sorted(files):
        path = Path(name)
        if path.suffix != ".md":
            continue
        for number, line in enumerate((root / path).read_text(encoding="utf-8").splitlines(), 1):
            for match in LINK.finditer(line):
                url = urlsplit(match.group(1).strip("<>"))
                if url.scheme or url.netloc or not url.path:
                    continue
                target = posixpath.normpath(posixpath.join(posixpath.dirname(name), unquote(url.path)))
                if target not in files or not (root / target).is_file():
                    errors.append(f"{name}:{number}: missing file: {target}")
    for error in errors:
        print(f"FAIL delivery: {error}", file=sys.stderr)
    print(f"Delivery inventory: {len(files)} files, {len(pins)} frozen files, {len(errors)} errors")
    return not errors


if __name__ == "__main__":
    sys.exit(0 if check_sources(ROOT) else 1)
