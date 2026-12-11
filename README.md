<!-- Generated from private documentation source. Do not edit directly. Source SHA256: fb30f5e312a215634b431bb6cb86cac70c67e8c41e238539190f5656ce154007 -->

# aukio-goose-tls

aukio-goose-tls turns an [Aukio](https://github.com/nicodes/aukio) TCP stream into a TLS 1.3 client stream. It is the adapter between Aukio and [goose-tls](https://github.com/nicodes/goose-tls), in the shape of Rust's `tokio-rustls`: neither library depends on the other, and this small package depends on both. It is written entirely in Goose, with no C source.

aukio-goose-tls is pre-release (v0) and so is the library under it: goose-tls has not been externally audited. Do not rely on them to protect data you cannot afford to lose.

[Documentation](https://nicodes.github.io/aukio-goose-tls/)

## What it does

A task connects an Aukio stream, runs the handshake, then reads and writes plaintext while goose-tls encrypts, decrypts and checks the server's certificate chain against Mozilla's roots and the server name. It speaks TLS 1.3 with ChaCha20-Poly1305 or AES-128-GCM and X25519, handles key updates and close_notify, and reports a stream that ends without one as `Truncated`.

Tested against `openssl s_server` with both cipher suites and ECDSA P-256, ECDSA P-384, RSA and Ed25519 certificates, against PostgreSQL with TLS (the official image, pinned by digest) and against public HTTPS sites. Bad certificates are refused: a wrong name, an unknown issuer, an expired or not-yet-valid certificate.

It is a client only, and it works where Aukio has TCP: Linux and macOS. On Windows it compiles and the simulation tests run, but there are no sockets until Aukio's Windows milestone. Aukio has no name resolver, so you pass an IP address and the name to check separately.

## Requirements

Coroutines exist only on Goose `main`, so the Goose commit named in `goose.pin` (the one Aukio pins) is built from source.

- [Mise](https://mise.jdx.dev/), Git and Python 3.
- A system C compiler for native builds: clang or gcc on Linux and macOS.
- On Linux, the SDL development packages (X11 or Wayland headers) that the Goose build needs.
- For the interop tests: OpenSSL 3 on the path (Homebrew's `openssl@3` on macOS), and Docker or Podman for PostgreSQL.

## Try it

```sh
git clone https://github.com/nicodes/aukio-goose-tls.git
cd aukio-goose-tls
mise run setup
mise exec -- goose run examples/get/main.goose -- 93.184.216.34 example.com
```

`mise run setup` installs CMake, Ninja and Python from the lockfile, builds the pinned Goose compiler into `.artifacts/goose-build`, and writes the git-ignored `platform/aukio.goose` next to each program. The example prints the first line of the answer and the cipher suite:

```text
HTTP/1.1 200 OK
received 888 bytes over TLS, cipher suite 4867
```

## Use it in a program

Import the three packages by tag from your main file, and the generated platform file that selects Aukio's operating-system backend (Aukio's `tools/gen_platform.goose` writes it).

```goose
import aukio from "github.com/nicodes/aukio@v0.5.0";
import aukio_tls from "github.com/nicodes/aukio-goose-tls@v0.2.0";
import tls from "github.com/nicodes/goose-tls@v0.2.2";
import platform.aukio;
import tasks;
```

The connection state is a goose-tls `ClientConnection` in a global. A coroutine of a task table cannot take it by reference, so you name it for the adapter with a marker type and one overload, and the adapter's coroutines are generic over the marker:

```goose
var conn: tls::ClientConnection = tls::ClientConnection { .. };
struct Site {}
fn aukio_tls_conn(m: Site) -> tls::ClientConnection& { return conn; }

coro fn fetch(stream: aukio::TcpStream) -> i64 yield aukio::Waits resume aukio::Event {
    // `stream` was made by aukio::tcp_socket() and connected with aukio::connect.
    let started = aukio_tls::client_init(conn, tls::config_default(), "example.com");
    let h = aukio_tls::handshake(Site {}, stream);          // the certificate is checked here
    if !aukio_tls::ok(h) { return 1; }
    let w = aukio_tls::write_all(Site {}, stream, request[..n]);
    let r = aukio_tls::read(Site {}, stream, buffer[..]);   // r.n is 0 after the peer's close_notify
    let s = aukio_tls::shutdown(Site {}, stream);
    aukio::close(stream);
    return 0;
}
```

`aukio_tls::client_init` starts the connection: it reads random bytes and the time from the operating system and sends the server name as SNI. Add extra trust anchors with `tls::client_add_trust_anchor(conn, der)` before the handshake, and `tls::client_reset(conn)` to reuse the variable for the next connection. Calls return an `aukio_tls::Error` or `aukio_tls::Io` with the kind of failure: transport, TLS, truncated stream or cancellation.

One task owns a connection. To put a deadline on a call, run it in a task of its own and cancel the task with `aukio::cancel`: a combinator such as `aukio::timeout` does not accept these frames yet. Compile with the Goose commit in `goose.pin`.

## Develop

```sh
mise run help              # list the tasks, works offline
mise run setup             # toolchain, pinned Goose, packages, platform files
mise run build             # build the example, the unit tests and the interop client
mise run test              # lint, simulation tests, openssl interop, certificate refusals
mise run test:postgres     # PostgreSQL with TLS in a container
mise run test:public       # a few public HTTPS sites (needs the network)
```
