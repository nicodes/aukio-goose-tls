"""The repository checks that Goose's own formatter and checker do not cover.

1. Every coroutine of the package is an `aukio_tls::*` function, generic over a connection marker (draft 47). The
   deprecated `aukio_tls_*` wrappers of src/deprecated.goose are the only top-level coroutines.
2. The product is pure Goose: no tracked file is C, C++, Objective-C or another compiled source, except the Rust
   reference program under benchmarks/reference/ (development-only, never part of the product).
3. The only tracked Markdown file is the root README.md.
4. The public site in docs/ ships the repository's own example and platform generator byte for byte, and the README
   carries the digest of the reviewed source it was generated from.
"""

from pathlib import Path
import hashlib
import re
import subprocess
import sys

from common import ROOT

PACKAGE = ("aukio_tls.goose", "src")
COROUTINE = re.compile(r"^coro\s+fn\s+(\w+(?:::\w+)?)\s*(<[^>]*>)?\s*\(", re.MULTILINE)
FOREIGN_SOURCE = {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".m", ".mm", ".rs", ".zig", ".s", ".asm"}
README_HEADER = re.compile(
    r"\A<!-- Generated from private documentation source\. Do not edit directly\. Source SHA256: ([0-9a-f]{64}) -->\n\n"
)
EXAMPLES = ("get",)


def package_files():
    for entry in PACKAGE:
        path = ROOT / entry
        yield from [path] if path.is_file() else sorted(path.rglob("*.goose"))


def check_coroutines():
    problems = []
    for path in package_files():
        for match in COROUTINE.finditer(path.read_text(encoding="utf-8")):
            name = match.group(1)
            if not name.startswith("aukio_tls::"):
                problems.append(f"{path.relative_to(ROOT)}: coroutine {name} is not named aukio_tls::*")
            if not match.group(2):
                problems.append(f"{path.relative_to(ROOT)}: coroutine {name} is not generic over a connection marker (draft 47)")
    return problems


def tracked_files():
    done = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True)
    return [Path(line) for line in done.stdout.splitlines() if line and (ROOT / line).exists()]


def check_tree():
    problems = []
    for path in tracked_files():
        if path.suffix.lower() in FOREIGN_SOURCE and path.parts[:2] != ("benchmarks", "reference"):
            problems.append(f"{path}: the product is pure Goose, with no {path.suffix} source")
        if path.suffix.lower() in {".md", ".markdown"} and path != Path("README.md"):
            problems.append(f"{path}: the root README.md is the only tracked Markdown file")
    return problems


def check_docs():
    problems = []
    assets = ROOT / "docs" / "assets"
    for example in EXAMPLES:
        for name in ("main", "tasks"):
            published = assets / f"{example}-{name}.goose"
            if not published.is_file() or published.read_bytes() != (ROOT / "examples" / example / f"{name}.goose").read_bytes():
                problems.append(f"docs/assets/{published.name} differs from examples/{example}/{name}.goose: refresh the site")
    generator = assets / "gen_platform.goose"
    if not generator.is_file() or generator.read_bytes() != (ROOT / "tools" / "gen_platform.goose").read_bytes():
        problems.append("docs/assets/gen_platform.goose differs from tools/gen_platform.goose: refresh the site")
    if not (ROOT / "docs" / ".nojekyll").is_file():
        problems.append("docs/.nojekyll is missing")
    readme = (ROOT / "README.md").read_bytes()
    header = README_HEADER.match(readme.decode("utf-8"))
    if not header:
        problems.append("README.md lacks the generated-source header")
    elif hashlib.sha256(readme[header.end():]).hexdigest() != header.group(1):
        problems.append("README.md does not match the source digest in its header")
    return problems


def main():
    problems = check_coroutines() + check_tree() + check_docs()
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        return 1
    print("Coroutine naming, tree and documentation checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
