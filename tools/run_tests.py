"""Run one group of tests: check, unit.

    python tools/run_tests.py check   type-check every program and the package entry
    python tools/run_tests.py unit    the simulation tests, interpreted in debug mode and, unless AUKIO_NATIVE=0, as a native build

The interop groups are tools/interop.py. Needs the platform files (`mise run setup`).
"""

from pathlib import Path
import os
import subprocess
import sys
import tempfile

from common import ARTIFACTS, EXE, ROOT, goose_binary, goose_env, run

PROGRAMS = ("examples/get/main.goose", "tests/unit/main.goose", "tests/interop/main.goose", "benchmarks/main.goose")
TIMEOUT = 300


def check():
    goose = goose_binary()
    for program in PROGRAMS:
        run([goose, "check", program])
    print(f"Type-checked {len(PROGRAMS)} programs")


def expected(name):
    return (ROOT / "tests" / "expected" / f"{name}.out").read_text(encoding="utf-8")


def unit():
    goose = goose_binary()
    want = expected("unit")
    done = run([goose, "run", "--debug", "tests/unit/main.goose"], capture_output=True, text=True, timeout=TIMEOUT)
    if done.stdout != want:
        raise SystemExit("tests/unit printed unexpected output:\n" + done.stdout + "\nexpected:\n" + want)
    print("ok interpreted debug run of tests/unit")
    if os.environ.get("AUKIO_NATIVE") == "0":
        return
    ARTIFACTS.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="unit-", dir=ARTIFACTS) as scratch:
        for mode, flags in (("release", []), ("debug", ["--debug"])):
            binary = Path(scratch) / f"unit-{mode}{EXE}"
            run([goose, "build", *flags, "tests/unit/main.goose", "-o", binary])
            done = run([binary], capture_output=True, text=True, timeout=TIMEOUT)
            if done.stdout != want:
                raise SystemExit(f"the native {mode} build of tests/unit printed unexpected output:\n" + done.stdout)
            print(f"ok native {mode} build of tests/unit")


GROUPS = {"check": check, "unit": unit}


def main(argv):
    if len(argv) != 2 or argv[1] not in GROUPS:
        raise SystemExit(__doc__)
    GROUPS[argv[1]]()


if __name__ == "__main__":
    main(sys.argv)
