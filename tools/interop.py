"""Interop tests: the adapter's client against real TLS servers.

    python tools/interop.py openssl    openssl s_server: ChaCha20-Poly1305 and AES-128-GCM with ECDSA P-256, ECDSA P-384,
                                       RSA and Ed25519 certificates, and a large download (Linux and macOS)
    python tools/interop.py security   the same server with a wrong name, an unknown issuer, an expired and a
                                       not-yet-valid certificate: every handshake must be refused
    python tools/interop.py postgres   PostgreSQL with TLS in the official image, pinned by digest (needs Docker or Podman)
    python tools/interop.py public     a few public HTTPS sites (needs the network; opt in, it is not part of `mise run test`)

Windows has no Aukio sockets yet (Aukio's Windows milestone M4), so every mode there reports itself as pending and
passes. The client is tests/interop/main.goose; it prints one `key=value` line per fact.
"""

from contextlib import contextmanager
from pathlib import Path
import hashlib
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

from common import ARTIFACTS, ROOT, goose_binary, goose_env, os_name

CHACHA = ("TLS_CHACHA20_POLY1305_SHA256", 0x1303)
AES = ("TLS_AES_128_GCM_SHA256", 0x1301)
# Name, openssl key spec. Each kind signs its own certificate, so the chain check uses that signature algorithm too.
KINDS = (
    ("ecdsa-p256", ["ec", "-pkeyopt", "ec_paramgen_curve:P-256"]),
    ("ecdsa-p384", ["ec", "-pkeyopt", "ec_paramgen_curve:P-384"]),
    ("rsa-2048", ["rsa:2048"]),
    ("ed25519", ["ed25519"]),
)
# The official image, pinned by the digest of its multi-platform index (the `18` tag on 2026-12-08).
POSTGRES_IMAGE = "docker.io/library/postgres@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328"
PUBLIC_SITES = (
    "example.com", "www.google.com", "github.com", "www.cloudflare.com", "en.wikipedia.org", "www.mozilla.org",
    "letsencrypt.org", "www.amazon.com", "www.apple.com", "www.microsoft.com",
)
POSTGRES_INIT = """#!/bin/sh
set -e
cp /certs/leaf.pem "$PGDATA/server.crt"
cp /certs/leaf.key "$PGDATA/server.key"
chmod 600 "$PGDATA/server.key"
cat >> "$PGDATA/postgresql.conf" <<PGCONF
ssl = on
ssl_cert_file = 'server.crt'
ssl_key_file = 'server.key'
ssl_min_protocol_version = 'TLSv1.3'
PGCONF
"""
failures = []
passed = []


def check(label, good, detail=""):
    if good:
        passed.append(label)
        print(f"ok   {label}", flush=True)
    else:
        failures.append(label)
        print(f"FAIL {label} {detail}", flush=True)


def openssl_binary():
    """An OpenSSL 3 command line. macOS ships LibreSSL as /usr/bin/openssl, so Homebrew's is preferred there."""
    candidates = [os.environ.get("OPENSSL", ""), "/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl",
                  shutil.which("openssl") or ""]
    for candidate in candidates:
        if candidate and Path(candidate).exists():
            version = subprocess.run([candidate, "version"], capture_output=True, text=True).stdout
            if version.startswith("OpenSSL 3"):
                return candidate
    raise SystemExit("no OpenSSL 3 command line found: set OPENSSL to one (macOS needs Homebrew's openssl@3)")


def run(command, **kwargs):
    kwargs.setdefault("check", True)
    kwargs.setdefault("capture_output", True)
    kwargs.setdefault("text", True)
    return subprocess.run([str(part) for part in command], **kwargs)


def make_pki(openssl, directory, kind, spec):
    """A CA and a server certificate for `localhost`, both of key type `kind`. Returns the paths."""
    d = Path(directory)
    ca_key, ca_pem, ca_der = d / "ca.key", d / "ca.pem", d / "ca.der"
    key, csr, pem = d / "leaf.key", d / "leaf.csr", d / "leaf.pem"
    newkey = ["-newkey", spec[0], *spec[1:]]
    run([openssl, "req", "-x509", *newkey, "-nodes", "-keyout", ca_key, "-out", ca_pem, "-subj", f"/CN=Interop {kind} CA",
         "-days", "30", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"])
    run([openssl, "req", *newkey, "-nodes", "-keyout", key, "-out", csr, "-subj", "/CN=localhost"])
    extensions = d / "leaf.ext"
    extensions.write_text("subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n")
    run([openssl, "x509", "-req", "-in", csr, "-CA", ca_pem, "-CAkey", ca_key, "-CAcreateserial", "-out", pem, "-days", "30",
         "-extfile", extensions])
    run([openssl, "x509", "-in", ca_pem, "-outform", "DER", "-out", ca_der])
    return {"key": key, "pem": pem, "anchor": ca_der}


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for_port(port, timeout=30, probe=None):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                if probe is None or probe(s):
                    return True
        except OSError:
            pass
        time.sleep(0.3)
    return False


@contextmanager
def s_server(openssl, pki, suite, directory, files=False):
    """Run `openssl s_server` for one cipher suite. `-www` serves a status page, `-WWW` the files of `directory`."""
    port = free_port()
    log = open(Path(directory) / f"server-{port}.log", "w")
    command = [openssl, "s_server", "-accept", str(port), "-cert", pki["pem"], "-key", pki["key"], "-tls1_3",
               "-ciphersuites", suite, "-WWW" if files else "-www", "-no_ticket"]
    process = subprocess.Popen([str(c) for c in command], stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT, cwd=directory)
    try:
        if not wait_for_port(port):
            raise SystemExit(f"openssl s_server did not start:\n{Path(log.name).read_text()}")
        yield port
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
        log.close()


def client(mode, ip, port, name, anchor, offset=0, timeout=120):
    """Run the interop client; returns its exit code, the key=value lines it printed and its whole output."""
    command = [goose_binary(), "run", "tests/interop/main.goose", "--", mode, ip, str(port), name, str(anchor) if anchor else "-", str(offset)]
    done = subprocess.run(command, cwd=ROOT, env=goose_env(), capture_output=True, text=True, timeout=timeout)
    facts = {}
    for line in done.stdout.splitlines():
        if "=" in line and not line.startswith(" "):
            key, _, value = line.partition("=")
            facts[key.strip()] = value.strip()
    return done.returncode, facts, done.stdout + done.stderr


def pending_on_windows(what):
    if os_name() == "windows":
        print(f"pending: {what} needs Aukio TCP on Windows (Aukio milestone M4)")
        return True
    return False


def openssl_mode():
    if pending_on_windows("the openssl interop tests"):
        return
    openssl = openssl_binary()
    print(run([openssl, "version"]).stdout.strip(), flush=True)
    ARTIFACTS.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="interop-", dir=ARTIFACTS) as scratch:
        scratch = os.path.realpath(scratch)
        blob = secrets.token_bytes(1572864 + 123)
        for kind, spec in KINDS:
            directory = Path(scratch) / kind
            directory.mkdir()
            pki = make_pki(openssl, directory, kind, spec)
            (directory / "blob.bin").write_bytes(blob)
            for suite, number in (CHACHA, AES):
                with s_server(openssl, pki, suite, directory) as port:
                    code, facts, text = client("get:/", "127.0.0.1", port, "localhost", pki["anchor"])
                    check(f"{kind} {suite} status page",
                          code == 0 and facts.get("handshake") == "ok" and facts.get("suite") == str(number)
                          and facts.get("status", "").startswith("HTTP/1.0 200") and facts.get("end") == "close_notify", text)
                if kind == "ecdsa-p256":
                    with s_server(openssl, pki, suite, directory, files=True) as port:
                        code, facts, text = client("get:/blob.bin", "127.0.0.1", port, "localhost", pki["anchor"])
                        check(f"{kind} {suite} 1.5 MiB download",
                              code == 0 and facts.get("body_bytes") == str(len(blob))
                              and facts.get("body_sha256") == hashlib.sha256(blob).hexdigest(), text)


def security_mode():
    if pending_on_windows("the certificate refusal tests"):
        return
    openssl = openssl_binary()
    ARTIFACTS.mkdir(exist_ok=True)
    year = 365 * 24 * 3600
    with tempfile.TemporaryDirectory(prefix="interop-", dir=ARTIFACTS) as scratch:
        scratch = os.path.realpath(scratch)
        for kind, spec in KINDS[:1] + KINDS[3:]:
            directory = Path(scratch) / kind
            directory.mkdir()
            pki = make_pki(openssl, directory, kind, spec)
            with s_server(openssl, pki, CHACHA[0], directory) as port:
                cases = (
                    ("a wrong server name", "wrong.example", pki["anchor"], 0, "not valid for this server name"),
                    ("an unknown issuer", "localhost", None, 0, "not trusted"),
                    ("an expired certificate", "localhost", pki["anchor"], 10 * year, "expired"),
                    ("a certificate that is not valid yet", "localhost", pki["anchor"], -year, "not yet valid"),
                )
                for what, name, anchor, offset, reason in cases:
                    code, facts, text = client("refuse", "127.0.0.1", port, name, anchor, offset)
                    handshake = facts.get("handshake", "")
                    check(f"{kind}: {what} is refused", code == 0 and handshake.startswith("tls:"), text)
                    check(f"{kind}: {what} is refused for the right reason ({reason})", reason in handshake, handshake)
    # A server that is not TLS at all.
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]

        def answer():
            connection, _ = listener.accept()
            connection.recv(1024)
            connection.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            connection.close()

        thread = threading.Thread(target=answer, daemon=True)
        thread.start()
        code, facts, text = client("refuse", "127.0.0.1", port, "localhost", None)
        check("a server that does not speak TLS is refused", code == 0 and facts.get("handshake", "").startswith("tls:"), text)
        thread.join(5)


def container_engine():
    for name in ("docker", "podman"):
        if shutil.which(name):
            return name
    raise SystemExit("PostgreSQL interop needs Docker or Podman")


def postgres_mode():
    if pending_on_windows("the PostgreSQL interop test"):
        return
    openssl = openssl_binary()
    engine = container_engine()
    ARTIFACTS.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="interop-pg-", dir=ARTIFACTS) as scratch:
        scratch = os.path.realpath(scratch)
        certs = Path(scratch) / "certs"
        certs.mkdir()
        pki = make_pki(openssl, certs, "ecdsa-p256", KINDS[0][1])
        for path in certs.iterdir():
            path.chmod(0o644)                 # the container's postgres user copies them in and fixes the owner
        certs.chmod(0o755)
        init = Path(scratch) / "10-ssl.sh"
        init.write_text(POSTGRES_INIT)
        init.chmod(0o755)
        port = free_port()
        name = f"aukio-goose-tls-pg-{os.getpid()}"
        mount = ":ro,z" if engine == "podman" else ":ro"
        run([engine, "run", "-d", "--rm", "--name", name, "-p", f"127.0.0.1:{port}:5432", "-e", "POSTGRES_HOST_AUTH_METHOD=trust",
             "-v", f"{certs}:/certs{mount}", "-v", f"{init}:/docker-entrypoint-initdb.d/10-ssl.sh{mount}", POSTGRES_IMAGE])
        try:
            def probe(s):
                s.sendall(bytes([0, 0, 0, 8, 4, 210, 22, 47]))
                return s.recv(1) == b"S"

            if not wait_for_port(port, timeout=120, probe=probe):
                logs = subprocess.run([engine, "logs", name], capture_output=True, text=True)
                raise SystemExit("PostgreSQL did not accept SSL requests:\n" + logs.stdout + logs.stderr)
            code, facts, text = client("postgres", "127.0.0.1", port, "localhost", pki["anchor"])
            check("PostgreSQL: SSLRequest accepted", facts.get("sslrequest") == "accepted", text)
            check("PostgreSQL: TLS 1.3 handshake and certificate check", facts.get("handshake") == "ok", text)
            check("PostgreSQL: StartupMessage answered over TLS up to ReadyForQuery", code == 0 and facts.get("startup") == "ready-for-query", text)
            print(f"     suite={facts.get('suite')}", flush=True)
        finally:
            subprocess.run([engine, "rm", "-f", name], capture_output=True)


def public_mode():
    if pending_on_windows("the public site checks"):
        return
    for host in PUBLIC_SITES:
        try:
            ip = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
        except OSError as error:
            check(f"{host}: resolves", False, str(error))
            continue
        code, facts, text = client("get:/", ip, 443, host, None, 0, timeout=90)
        status = facts.get("status", "")
        check(f"{host} ({ip}): handshake, certificate chain and a response",
              facts.get("handshake") == "ok" and status.startswith("HTTP/1."), text[-600:])
        print(f"     suite={facts.get('suite')} status={status!r} end={facts.get('end')}", flush=True)


MODES = {"openssl": openssl_mode, "security": security_mode, "postgres": postgres_mode, "public": public_mode}


def main(argv):
    if len(argv) != 2 or argv[1] not in MODES:
        raise SystemExit(__doc__)
    MODES[argv[1]]()
    if failures:
        print(f"{len(failures)} interop check(s) failed: " + "; ".join(failures))
        return 1
    # The documentation embeds these lists, so what ran must be what the site says (Windows runs nothing yet).
    recorded = ROOT / "tests" / "expected" / f"interop-{argv[1]}.out"
    if recorded.exists() and os_name() != "windows" and recorded.read_text(encoding="utf-8").splitlines() != passed:
        print(f"the checks that ran differ from {recorded.relative_to(ROOT)}; update it and the documentation")
        return 1
    print(f"interop {argv[1]}: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
