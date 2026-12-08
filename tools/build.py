"""Build the interop client and the example as native executables, in release and debug, so the whole path through
the C compiler is exercised on every system. Executables land in .artifacts/build/<mode>/. Needs the platform files
(`mise run setup`) and a C compiler.
"""

import shutil
import sys

from common import ARTIFACTS, EXE, goose_binary, run

PROGRAMS = {"get": "examples/get/main.goose", "interop": "tests/interop/main.goose", "unit": "tests/unit/main.goose"}
OUTPUT = ARTIFACTS / "build"


def main():
    goose = goose_binary()
    shutil.rmtree(OUTPUT, ignore_errors=True)
    for mode, flags in (("release", []), ("debug", ["--debug"])):
        (OUTPUT / mode).mkdir(parents=True)
        for name, source in PROGRAMS.items():
            run([goose, "build", *flags, source, "-o", OUTPUT / mode / f"aukio-tls-{name}{EXE}"])
    print(f"Built {len(PROGRAMS)} programs in release and debug in {OUTPUT}")


if __name__ == "__main__":
    sys.exit(main())
