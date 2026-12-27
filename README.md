# Kernway conformance

This repository is the independent public-contract suite for Kernway. It owns
the frozen scenario inputs and handwritten expectations, the C11 and C++20
public-interface consumers, the first-difference comparator, the contract
runner and the six inventory negatives. It never contains, builds or includes
framework source. Its only framework input is an explicit production delivery
directory built by the [Kernway framework](https://github.com/Kernway/kernway).

The verified target is Windows x86_64 with Python 3.10 or newer, MinGW-w64
GCC/G++ and GNU `ar`. Tests are C11; the cross-language header consumer uses
C++20. Extracted archives need no Git installation.

## Commands

Build the production delivery from the framework repository first, then run
this repository with its path:

```powershell
$env:PATH = "C:\msys64\mingw64\bin;$env:PATH"

python check_delivery.py
python run.py --delivery <production-delivery> --build-dir <consumer-build> --cc gcc --cxx g++
python run_inventory_negatives.py
```

`--delivery` is required. `--build-dir` is optional and defaults to
`.tmp/run` inside this repository; point it elsewhere to keep consumer outputs
separate. `check_delivery.py` validates the source inventory, local Markdown
links and the pinned hashes of all frozen scenario/expected files. The runner
also validates the delivery manifest, variant, build id and every delivered
artifact hash before compiling.

## Frozen inputs

The 22 scenario files and 22 expected traces are listed with their SHA-256
hashes in `frozen.sha256`. `run.py` also enforces the scenario counts, required
names, orphan checks and the exact total of 575 expected steps. Their content
is not regenerated or rewritten here. `compare.py` remains the first-difference
comparator; `fixtures/mismatch.*` demonstrates a deliberate step-5 difference.

```text
scenarios/                 12 R2 trace inputs
expected/                  12 R2 handwritten expected traces
r3/scenarios/              10 R3 trace inputs
r3/expected/               10 R3 handwritten expected traces
c/r1_api_tests.c           C11 allocation, ownership, reentry, buffer guards and 4,096-cycle churn
c/r3_api_tests.c           C11 identity, managed reference, revocation, staging and rollback
c/r1_host.c                scenario host linked against the delivered library
cpp/header_check.cpp       C++20 public header and link consumer
fixtures/mismatch.*        comparator demonstration fixture
compare.py                 first-difference comparator
run.py                     contract runner
run_inventory_negatives.py six pre-build inventory rejection cases
check_delivery.py          inventory, frozen-hash and local-link check
frozen.sha256              content pins for the 44 scenario/expected files
PROVENANCE.json            source commit and path mapping
```

The runner compiles only its own consumers. It adds `<delivery>/host/include`
for the C11 consumers, both host and matching plugin public include directories
for the C++20 header check, and links the delivered `host/lib/libkernway.a`.
It runs the delivered `host/examples/replace.exe` and `diagnose.exe` instead of
rebuilding examples. No framework `include/`, `src/`, `core/`, private protocol
header or test hook is in any consumer compile path.

## Runner checks

`run.py` builds and runs:

- `c/r1_api_tests.c`: C-only allocation failure, diagnostics, ownership,
  reentry, buffer guard and churn checks.
- `c/r3_api_tests.c`: identity exhaustion, managed reference, revocation,
  output staging, allocation rollback and handle checks.
- `c/r1_host.c` against all twelve R2 and ten R3 scenarios with their expected
  traces (198 + 377 = 575 steps).
- `cpp/header_check.cpp`: C++20 public header and link compatibility.
- The two examples already present in the production delivery.

Inventory validation runs before delivery validation or compilation. Expected
output files and scenario inputs are read-only test inputs.

The runner checks all 44 frozen hashes before looking up the delivery or compiling.
It verifies the complete artifact list and recomputes the build identity.

## Inventory negatives

`run_inventory_negatives.py` copies this repository to disposable directories
in a fresh system temporary directory and changes only the copy: it omits one
expected trace, adds an orphan expected trace, or removes a scenario directory
for both the R2 and R3 layouts. Every case invokes `run.py` with an explicit but
deliberately unused `--delivery`. Each must exit 1 with the inventory category
and leave no `.tmp/run` consumer build directory. Source files in the working
tree are never modified.

## Provenance

`PROVENANCE.json` records the source commit and the original-to-current path
mapping used when this repository was split from the framework checkout. The
full old single-repository history remains in the `kernway` repository; this is
a newly initialized independent repository and does not rewrite that history.
The historical R1/R2/R3 API documents live with the framework repository; this
README is self-contained for building and running the contract suite.

## License

[Apache-2.0](LICENSE)
