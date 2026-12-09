"""Runs aukio-goose-tls's connection-level benchmarks against a local `openssl s_server`, with tokio-rustls and OpenSSL as
references, interleaved, and writes results/<date>-v<version>.json.

    python benchmarks/run.py [--cpu N] [--server-cpu N] [--rounds R] [--no-reference] [--label TEXT]

The server runs pinned to --server-cpu and every client to --cpu, so they never share a core. Per round every variant runs
once, in turn; the JSON keeps all raw runs and the table shows the median and the min..max spread. The tokio-rustls client
(a current_thread runtime, with the aws-lc-rs and RustCrypto providers of rustls) builds with `cargo --locked` from
benchmarks/reference/tlsclient into the git-ignored .artifacts/bench. Development-only: not part of the product build.
"""

import argparse
import datetime
import json
import os
import platform
import re
import shlex
import shutil
import socket
import statistics
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
ART = ROOT / ".artifacts" / "bench"
# CPUID bits cleared for OpenSSL and aws-lc so they run their generic code, like the plain x86-64 baseline: PCLMULQDQ, SSSE3,
# SSE4.1, SSE4.2, MOVBE, POPCNT, AES-NI, OSXSAVE, AVX, F16C, RDRAND (word 1) and BMI1, AVX2, BMI2, AVX-512, RDSEED, ADX, SHA (word 2).
IA32CAP = "~0x7ad8020200000000:~0xe00f0128"
PORT = 24843


def sh(cmd, **kw):
    return subprocess.run([str(c) for c in cmd], check=True, capture_output=True, text=True, **kw)


def version_of(cmd):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        return (out.stdout or out.stderr).strip().splitlines()[0]
    except (OSError, IndexError, subprocess.TimeoutExpired):
        return "unavailable"


def pin(cmd, cpu):
    return (["taskset", "-c", str(cpu)] if shutil.which("taskset") else []) + [str(c) for c in cmd]


def cc_wrapper(mode):
    """A `cc` that adds the CPU flags of the build mode, put first on PATH for goose build and cargo, so both sides of every
    comparison are compiled for the same CPU. `baseline` is the architecture's default instruction set (x86-64 with SSE2,
    what a user's plain `goose build` or `cargo build` produces); `native` is -march=native on both sides. Returns the
    environment to build with and the flags, for the results file."""
    real = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if real is None:
        sys.exit("no C compiler on PATH")
    machine = platform.machine().lower()
    if mode == "native":
        flags = ["-march=native"] if machine in ("x86_64", "amd64") else ["-mcpu=native"]
    elif machine in ("x86_64", "amd64"):
        # GCC and Clang spell the baseline CPU x86-64 and have a generic tuning; Zig's clang spells it x86_64 and tunes for it.
        for candidate in (["-march=x86-64", "-mtune=generic"], ["-march=x86_64"]):
            probe = subprocess.run([real, *candidate, "-c", "-x", "c", "-", "-o", os.devnull], input="int x;", capture_output=True, text=True)
            if probe.returncode == 0:
                flags = candidate
                break
        else:
            sys.exit("the C compiler accepts neither -march=x86-64 nor -march=x86_64")
    else:
        flags = []  # arm64 compilers default to the architecture baseline
    bin_dir = ART / "cc" / mode
    bin_dir.mkdir(parents=True, exist_ok=True)
    script = bin_dir / "cc"
    script.write_text("#!/bin/sh\nexec %s %s \"$@\"\n" % (shlex.quote(real), " ".join(flags)))
    script.chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "CC": str(script)}
    # Baseline: the default Rust target (no target-cpu) and every RustCrypto crate that detects CPU features at run time is
    # forced to its portable software path. The sha2 crate's `force-soft` is a Cargo feature (benchmarks/reference Cargo.toml).
    soft = ["--cfg", "aes_force_soft", "--cfg", "polyval_force_soft", "--cfg", "chacha20_force_soft", "--cfg", "poly1305_force_soft",
            "--cfg", 'curve25519_dalek_backend="serial"']
    rustflags = ["-C", "target-cpu=native"] if mode == "native" else soft
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(rustflags)
    env.pop("RUSTFLAGS", None)
    info = {"mode": mode, "goose_c_compiler": real, "goose_c_flags": flags + ["-O2"],
            "rust_target_cpu": "native" if mode == "native" else "default (x86-64 baseline)" if machine in ("x86_64", "amd64") else "default",
            "rustflags": " ".join(rustflags), "sha2": "Cargo feature force-soft",
            "openssl_ia32cap": None if mode == "native" else IA32CAP,
            "reference_c_flags": "aws-lc-sys is built by the cc crate with the same wrapper (" + " ".join(flags or ["no extra flags"]) + ")",
            "runtime_dispatch": "OpenSSL and aws-lc choose AES-NI, SHA, PCLMULQDQ and AVX2/AVX-512 code at run time whatever the build flags; "
                                "the runs mask those CPU features with OPENSSL_ia32cap, and a row that the mask does not change is marked as hardware-assisted"}
    return env, info


def lock_versions():
    versions = {}
    lock = HERE / "reference" / "tlsclient" / "Cargo.lock"
    if lock.exists():
        text = lock.read_text()
        for name in ("tokio", "tokio-rustls", "rustls", "rustls-rustcrypto", "aws-lc-rs", "aws-lc-sys"):
            m = re.search(r'name = "%s"\nversion = "([^"]+)"' % re.escape(name), text)
            if m:
                versions[name] = m.group(1)
    return versions


def make_pki():
    d = ART / "pki"
    d.mkdir(parents=True, exist_ok=True)
    if (d / "leaf.pem").exists():
        return d
    (d / "ext.cnf").write_text("subjectAltName=DNS:test.example\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n")
    for part in ("root", "leaf"):
        sh(["openssl", "genpkey", "-algorithm", "ed25519", "-out", d / f"{part}.key"])
    sh(["openssl", "req", "-x509", "-new", "-key", d / "root.key", "-subj", "/CN=Bench Root", "-days", "3650", "-out", d / "root.pem"])
    sh(["openssl", "req", "-new", "-key", d / "leaf.key", "-subj", "/CN=test.example", "-out", d / "leaf.csr"])
    sh(["openssl", "x509", "-req", "-in", d / "leaf.csr", "-CA", d / "root.pem", "-CAkey", d / "root.key", "-CAcreateserial",
        "-days", "3650", "-extfile", d / "ext.cnf", "-out", d / "leaf.pem"])
    sh(["openssl", "x509", "-in", d / "root.pem", "-outform", "DER", "-out", d / "root.der"])
    return d


def parse(out):
    return {p[0]: (float(p[1]), p[2]) for p in (l.split() for l in out.splitlines()) if len(p) >= 3 and re.match(r"^[0-9.eE+]+$", p[1])}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cpu", default="5")
    ap.add_argument("--server-cpu", default="6")
    ap.add_argument("--rounds", type=int, default=7)
    ap.add_argument("--connections", type=int, default=300)
    ap.add_argument("--no-reference", action="store_true")
    ap.add_argument("--label", default="")
    ap.add_argument("--build", choices=("baseline", "native"), default="baseline", help="CPU flags: generic x86-64 (published) or native (side note only)")
    ap.add_argument("--release", default="", help="the release being measured, as X.Y.Z (default: the latest tag)")
    args = ap.parse_args()
    ART.mkdir(parents=True, exist_ok=True)
    env, build_info = cc_wrapper(args.build)
    env_run = {**os.environ, **({"OPENSSL_ia32cap": IA32CAP} if args.build == "baseline" else {})}
    sh(["goose", "build", HERE / "main.goose", "-o", ART / "client"], env=env)
    ref = None
    if not args.no_reference and shutil.which("cargo"):
        sh(["cargo", "build", "--release", "--locked", "--manifest-path", HERE / "reference" / "tlsclient" / "Cargo.toml", "--target-dir", ART / "reference" / args.build], env=env)
        ref = ART / "reference" / args.build / "release" / "tlsclient"
    pki = make_pki()
    www = ART / "www"
    www.mkdir(exist_ok=True)
    if not (www / "big.bin").exists():
        (www / "big.bin").write_bytes(os.urandom(48 * 1024 * 1024))
    server = subprocess.Popen(pin(["openssl", "s_server", "-accept", PORT, "-cert", pki / "leaf.pem", "-key", pki / "leaf.key", "-tls1_3",
                                   "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256", "-WWW", "-num_tickets", "0"], args.server_cpu),
                              cwd=www, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    samples, units = {}, {}
    try:
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", PORT), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        root = pki / "root.der"
        for rnd in range(args.rounds):
            print(f"round {rnd + 1}/{args.rounds}", file=sys.stderr)
            for mode, arg in (("connect", str(args.connections)), ("download", "/big.bin")):
                runs = [("aukio_goose_tls", [ART / "client", mode, "127.0.0.1", PORT, "test.example", root, arg])]
                if ref:
                    for provider in ("awslc", "rustcrypto"):
                        runs.append((f"tokio_rustls_{provider}", [ref, mode, provider, f"127.0.0.1:{PORT}", "test.example", root, arg]))
                for label, cmd in runs:
                    out = sh(pin(cmd, args.cpu), env=env_run).stdout
                    for k, (v, u) in parse(out).items():
                        key = k if k.startswith("tokio_rustls") else f"{label}_{k}"
                        samples.setdefault(key, []).append(v)
                        units[key] = u
            if shutil.which("openssl"):
                out = subprocess.run(pin(["openssl", "s_time", "-connect", f"127.0.0.1:{PORT}", "-new", "-time", "3", "-tls1_3", "-CAfile", pki / "root.pem",
                                          "-verify", "3", "-verify_hostname", "test.example"], args.cpu), capture_output=True, text=True).stdout
                m = re.search(r"([0-9.]+) connections/user sec", out)
                if m:
                    samples.setdefault("openssl_s_time_connect_per_s", []).append(float(m.group(1)))
                    units["openssl_s_time_connect_per_s"] = "conn/s"
    finally:
        server.kill()
    version = args.release or version_of(["git", "-C", str(ROOT), "describe", "--tags", "--abbrev=0"]).lstrip("v")
    today = datetime.date.today().isoformat()
    metrics = {k: {"median": statistics.median(v), "min": min(v), "max": max(v), "runs": v, "unit": units.get(k, "")} for k, v in samples.items()}
    result = {
        "project": "aukio-goose-tls", "version": version, "date": today, "label": args.label,
        "commit": version_of(["git", "-C", str(ROOT), "rev-parse", "HEAD"]),
        "machine": {"cpu": next((l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name")), platform.processor()),
                    "os": platform.platform(), "kernel": platform.release(), "python": platform.python_version()},
        "pinning": {"tool": "taskset", "cpu": args.cpu, "server_cpu": args.server_cpu, "rounds": args.rounds, "interleaved": True,
                    "connections_per_run": args.connections},
        "compilers": {"goose": version_of(["goose", "--version"]), "c": version_of(["cc", "--version"]), "rustc": version_of(["rustc", "--version"]),
                      "openssl": version_of(["openssl", "version"])},
        "build": build_info,
        "references": lock_versions(),
        "metrics": metrics,
    }
    out = HERE / "results" / f"{today}-v{version}{'' if args.build == 'baseline' else '-native'}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n")
    for k in sorted(metrics):
        m = metrics[k]
        print(f"{k:<44} {m['median']:>12.1f} {m['unit']:<8} [{m['min']:.1f}..{m['max']:.1f}]")
    print(f"wrote {out.relative_to(ROOT)}", file=sys.stderr)


if __name__ == "__main__":
    main()
