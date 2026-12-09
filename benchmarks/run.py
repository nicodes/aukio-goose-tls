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
    ap.add_argument("--release", default="", help="the release being measured, as X.Y.Z (default: the latest tag)")
    args = ap.parse_args()
    ART.mkdir(parents=True, exist_ok=True)
    sh(["goose", "build", HERE / "main.goose", "-o", ART / "client"])
    ref = None
    if not args.no_reference and shutil.which("cargo"):
        sh(["cargo", "build", "--release", "--locked", "--manifest-path", HERE / "reference" / "tlsclient" / "Cargo.toml", "--target-dir", ART / "reference"])
        ref = ART / "reference" / "release" / "tlsclient"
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
                    out = sh(pin(cmd, args.cpu)).stdout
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
        "references": lock_versions(),
        "metrics": metrics,
    }
    out = HERE / "results" / f"{today}-v{version}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n")
    for k in sorted(metrics):
        m = metrics[k]
        print(f"{k:<44} {m['median']:>12.1f} {m['unit']:<8} [{m['min']:.1f}..{m['max']:.1f}]")
    print(f"wrote {out.relative_to(ROOT)}", file=sys.stderr)


if __name__ == "__main__":
    main()
