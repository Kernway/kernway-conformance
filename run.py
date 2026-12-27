#!/usr/bin/env python3
"""Run the frozen R2/R3 public-contract suites against an explicit delivery.

This repository owns only the public-interface consumers, frozen expectations
and their runners.  ``--delivery`` is mandatory and names the production
directory built by the framework repository.  The runner never builds the
kernel or examples, never adds framework source include paths and writes its
own consumer outputs only under ``--build-dir``.  Inventory validation always
runs before delivery validation or compilation.

No Rust, Cargo, Zig, or network is used.  The 22 handwritten expected traces
remain byte-for-byte unchanged inputs.  R4 isolation acceptance tests live in
the framework repository, not here.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True

from compare import first_difference
from check_delivery import check_sources


ROOT = Path(__file__).resolve().parent
BUILD = ROOT / ".tmp" / "run"
HOST_LIBS = ["-lbcrypt", "-luserenv", "-ladvapi32", "-lole32", "-lshell32"]
EXPECTED_STEPS = 575
REQUIRED_SCENARIOS = frozenset({
    "01-delayed", "02-remove-recover", "03-rollback", "04-conflict-isolation",
    "05-close", "06-callback-errors", "07-empty", "08-remove-interleaved",
    "09-diagnose-cycle", "10-diagnose-candidates", "11-shortest-cycle",
    "12-promised-output-rollback",
})
REQUIRED_R3_SCENARIOS = frozenset({
    "T01-cross-runtime", "T02-reinstall", "T03-dependency-reactivation",
    "T04-clear-destroy-rebuild", "T05-binding-call", "T06-authorization",
    "T07-caller-policy", "T08-rollback-pending-release", "T09-identity-exhaustion",
    "T10-bounded-output",
})


def validate_inventory(scenario_dir: Path, expected_dir: Path,
                       required: frozenset[str], label: str) -> dict[str, Path] | None:
    errors: list[str] = []
    if not scenario_dir.is_dir():
        errors.append(f"scenario directory is missing: {scenario_dir.relative_to(ROOT)}")
    if not expected_dir.is_dir():
        errors.append(f"expected directory is missing: {expected_dir.relative_to(ROOT)}")
    if errors:
        for message in errors:
            print(f"FAIL inventory: {message}", file=sys.stderr)
        return None
    scenarios = {p.stem: p for p in scenario_dir.glob("*.txt") if p.is_file()}
    expected = {p.stem for p in expected_dir.glob("*.out") if p.is_file()}
    if not scenarios:
        errors.append(f"no scenario files found in {scenario_dir.relative_to(ROOT)}")
    missing_required = sorted(required - scenarios.keys())
    if missing_required:
        errors.append("required scenarios missing: " + ", ".join(missing_required))
    missing_expected = sorted(scenarios.keys() - expected)
    if missing_expected:
        errors.append("expected traces missing: " + ", ".join(missing_expected))
    orphan_expected = sorted(expected - scenarios.keys())
    if orphan_expected:
        errors.append("expected traces without scenarios: " + ", ".join(orphan_expected))
    if errors:
        for message in errors:
            print(f"FAIL inventory: {message}", file=sys.stderr)
        return None
    print(f"== {label} inventory: {len(scenarios)} scenarios, {len(expected)} expected traces ==")
    return scenarios


def find_tool(explicit: str | None, environment: str, default: str, fallbacks: list[Path]) -> Path:
    candidate = explicit or os.environ.get(environment)
    if candidate:
        found = shutil.which(candidate) or candidate
        path = Path(found)
        if not path.exists():
            raise SystemExit(f"tool {environment}={candidate} was not found")
        return path.resolve()
    found = shutil.which(default)
    if found:
        return Path(found).resolve()
    for path in fallbacks:
        if path.exists():
            return path.resolve()
    raise SystemExit(f"{default} was not found; pass an explicit path or set {environment}")


def run_checked(command: list[str], *, cwd: Path = ROOT, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    result = subprocess.run([str(part) for part in command], cwd=cwd, env=env, text=True, encoding="utf-8",
                            errors="replace", capture_output=True, check=False)
    if result.returncode != 0:
        print("$ " + " ".join(map(str, command)), file=sys.stderr)
        print(result.stdout, file=sys.stderr)
        print(result.stderr, file=sys.stderr)
        raise SystemExit(f"command failed with exit code {result.returncode}: {command[0]}")
    return result


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def resolve_delivery(value: str | Path) -> Path:
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = Path.cwd() / path
    return path.resolve()


def validate_delivery(delivery: Path, expected_variant: str) -> dict:
    """Validate layout, variant, build identity and every delivered artefact hash."""
    manifest_path = delivery / "manifest.json"
    if not manifest_path.is_file():
        raise SystemExit(f"delivery manifest is missing: {manifest_path}")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise SystemExit(f"cannot read delivery manifest {manifest_path}: {error}")
    if manifest.get("schema") != 1 or manifest.get("platform") != "windows-x86_64":
        raise SystemExit(f"unsupported delivery manifest: {manifest_path}")
    if manifest.get("variant") != expected_variant:
        raise SystemExit(f"delivery variant is {manifest.get('variant')!r}; {expected_variant!r} is required")
    expected_fault = expected_variant == "fault-injection"
    if manifest.get("test_only") is not expected_fault:
        raise SystemExit("test_only marker is inconsistent with delivery variant")
    if manifest.get("fault_injection") is not expected_fault:
        raise SystemExit("delivery fault-injection marker is inconsistent with its variant")
    if not expected_fault and manifest.get("fault_hooks_defined") != []:
        raise SystemExit("production delivery must have no test hooks")
    build_id = manifest.get("build_id")
    if not isinstance(build_id, str) or len(build_id) != 64:
        raise SystemExit("delivery manifest has no valid build_id")
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        raise SystemExit("delivery manifest has no artifact inventory")
    seen: set[str] = set()
    for entry in artifacts:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            raise SystemExit("delivery manifest contains an invalid artifact entry")
        relative = entry["path"]
        pure = Path(relative)
        if pure.is_absolute() or ".." in pure.parts or relative in seen or "\\" in relative:
            raise SystemExit(f"delivery manifest contains an unsafe or duplicate artifact path: {relative}")
        seen.add(relative)
        target = (delivery / pure).resolve()
        try:
            target.relative_to(delivery)
        except ValueError:
            raise SystemExit(f"delivery artifact escapes its root: {relative}")
        if not target.is_file():
            raise SystemExit(f"delivered artifact is missing: {relative}")
        if target.stat().st_size != entry.get("size") or sha256_file(target) != entry.get("sha256"):
            raise SystemExit(f"delivered artifact does not match its manifest: {relative}")
    # Verify the full delivery, including files used by downstream compilers.
    required = {
        "host/include/kernway.h", "host/include/kernway_isolated.h", "host/lib/libkernway.a",
        "host/examples/diagnose.exe", "host/examples/replace.exe",
        "plugin/include/kernway.h", "plugin/include/kernway_worker.h", "plugin/lib/kernway_worker_agent.o",
        "host/delivery.json", "plugin/delivery.json", "host/LICENSE", "plugin/LICENSE",
        "host/LINKING.md", "plugin/LINKING.md",
    }
    present = {p.relative_to(delivery).as_posix() for p in delivery.rglob("*") if p.is_file()}
    if not required <= seen or present != seen | {"manifest.json"}:
        raise SystemExit("incomplete or unexpected delivery inventory: " +
                    str(sorted((required - seen) | (present ^ (seen | {"manifest.json"})))))
    if manifest.get("deliveries") != {"host": "host/delivery.json", "plugin": "plugin/delivery.json"}:
        raise SystemExit("incorrect host/plugin metadata paths")
    entries = sorted((entry for entry in artifacts if entry["path"] not in manifest["deliveries"].values()),
                     key=lambda entry: Path(entry["path"]))
    identity = {key: manifest.get(key) for key in ("schema", "variant", "platform", "api_versions")}
    identity["artifacts"] = entries
    digest = hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    if digest != manifest.get("build_id"):
        raise SystemExit("delivery build_id does not match the delivered files")
    for kind in ("host", "plugin"):
        relative = manifest.get("deliveries", {}).get(kind)
        if not isinstance(relative, str) or relative not in seen:
            raise SystemExit(f"delivery manifest does not include the {kind} delivery metadata")
        meta = json.loads((delivery / relative).read_text(encoding="utf-8"))
        if (meta.get("schema") != 1 or meta.get("kind") != kind or meta.get("variant") != expected_variant
                or meta.get("build_id") != build_id or meta.get("fault_injection") is not expected_fault):
            raise SystemExit(f"{kind} delivery metadata is inconsistent with the build manifest")
        if expected_variant == "production" and meta.get("test_only"):
            raise SystemExit(f"{kind} production delivery is marked test-only")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cc", help="C11 compiler executable (default: CC or gcc)")
    parser.add_argument("--cxx", help="C++20 compiler executable (default: CXX or g++)")
    parser.add_argument("--delivery", required=True, help="explicit production delivery root produced by the framework build entry")
    parser.add_argument("--build-dir", type=Path, help="consumer build output directory (default: .tmp/run)")
    args = parser.parse_args()
    if sys.platform != "win32":
        print("R4's verified target is Windows x86_64.", file=sys.stderr)
        return 2

    # Inventory validation always precedes delivery validation and any build.
    suites = [
        ("R2", ROOT / "scenarios", ROOT / "expected", REQUIRED_SCENARIOS),
        ("R3", ROOT / "r3/scenarios", ROOT / "r3/expected", REQUIRED_R3_SCENARIOS),
    ]
    inventories = []
    for label, sdir, edir, required in suites:
        scenarios = validate_inventory(sdir, edir, required, label + " scenario")
        if scenarios is None:
            return 1
        inventories.append(scenarios)
    if not check_sources(ROOT):
        return 1

    cc = find_tool(args.cc, "CC", "gcc", [Path("C:/msys64/mingw64/bin/gcc.exe")])
    cxx = find_tool(args.cxx, "CXX", "g++", [Path("C:/msys64/mingw64/bin/g++.exe")])

    delivery = resolve_delivery(args.delivery)
    manifest = validate_delivery(delivery, "production")

    build_dir = (Path.cwd() / args.build_dir).resolve() if args.build_dir and not args.build_dir.is_absolute() else args.build_dir
    build_dir = (build_dir or BUILD).resolve()
    build_dir.mkdir(parents=True, exist_ok=True)
    actual_dir = build_dir / "actual"
    actual_dir.mkdir(exist_ok=True)
    host_include = delivery / "host/include"
    plugin_include = delivery / "plugin/include"
    library = delivery / "host/lib/libkernway.a"
    cflags = ["-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic", "-I" + str(host_include)]
    cxxflags = ["-std=c++20", "-Wall", "-Wextra", "-Werror", "-pedantic",
                "-I" + str(host_include), "-I" + str(plugin_include)]

    print(f"== Contract delivery: {delivery} build_id={manifest['build_id']} ==")
    print(f"== Consumer build output: {build_dir} ==")

    def build_c(name: str, source: Path) -> Path:
        exe = build_dir / (name + ".exe")
        run_checked([str(cc), *cflags, str(source), str(library), "-o", str(exe)])
        return exe

    api_tests = build_c("r1_api_tests", ROOT / "c/r1_api_tests.c")
    r3_api_tests = build_c("r3_api_tests", ROOT / "c/r3_api_tests.c")
    host = build_c("r1_host", ROOT / "c/r1_host.c")

    header_exe = build_dir / "header_check.exe"
    run_checked([str(cxx), *cxxflags, str(ROOT / "cpp/header_check.cpp"),
                 str(library), *HOST_LIBS, "-o", str(header_exe)])

    print("== C11-only allocation and ownership checks ==")
    result = run_checked([str(api_tests)])
    print(result.stdout, end="")
    print(result.stderr, end="", file=sys.stderr)
    print("== C11-only R3 identity, managed reference and ownership checks ==")
    result = run_checked([str(r3_api_tests)])
    print(result.stdout, end="")
    print(result.stderr, end="", file=sys.stderr)
    print("== C++20 public-header consumer link check ==")
    result = run_checked([str(header_exe)])
    print(result.stdout, end="")
    print(result.stderr, end="", file=sys.stderr)

    example_env = {**os.environ, "PATH": str(cc.parent) + os.pathsep + os.environ.get("PATH", "")}
    for label in ("replace", "diagnose"):
        exe = delivery / "host/examples" / (label + ".exe")
        if not exe.is_file():
            raise SystemExit(f"delivered example is missing: {exe}")
        result = run_checked([str(exe)], env=example_env)
        (build_dir / f"example-{label}.out").write_text(result.stdout, encoding="utf-8", newline="\n")
        print(f"== Delivered C11 example {label}: exit 0 ==")
        print(result.stdout, end="")

    total_matched = 0
    total_failed = 0
    total_steps = 0
    for (label, _, expected_dir, _), scenarios in zip(suites, inventories):
        matched = 0
        steps = 0
        print(f"== Frozen {label} handwritten expectations ==")
        for stem in sorted(scenarios):
            expected = (expected_dir / f"{stem}.out").read_text(encoding="utf-8").splitlines()
            result = run_checked([str(host), str(scenarios[stem])])
            actual = result.stdout.splitlines()
            for stream, suffix in ((result.stdout, "out"), (result.stderr, "err")):
                (actual_dir / f"{stem}.c.{suffix}").write_text(stream, encoding="utf-8", newline="\n")
            diff = first_difference(expected, actual)
            if diff is None:
                matched += 1
                steps += len(expected)
                print(f"MATCH {stem} ({len(expected)} steps)")
            else:
                index, left, right = diff
                total_failed += 1
                print(f"MISMATCH {stem} step {index + 1}\n  expected: {left}\n  actual:   {right}", file=sys.stderr)
        print(f"== {label} summary: {matched}/{len(scenarios)} matched, {steps} steps ==")
        total_matched += matched
        total_steps += steps
    print(f"== Migration summary: {total_matched}/22 scenarios, {total_steps} steps fully matched, {total_failed} failures ==")
    return 0 if total_failed == 0 and total_matched == 22 and total_steps == EXPECTED_STEPS else 1


if __name__ == "__main__":
    sys.exit(main())
