# aukio-goose-tls benchmarks

Connection-level numbers: what the adapter adds on top of goose-tls (the primitive and handshake benchmarks live in goose-tls). Development-only; `mise run test` never runs this.

- `main.goose`, `tasks.goose`: the client. `connect` makes sequential whole connections (TCP connect, TLS 1.3 handshake, close_notify) and reports conn/s; `download` fetches a 48 MiB file and reports MB/s.
- `reference/tlsclient/`: the same two modes with tokio-rustls on a current_thread runtime, with the aws-lc-rs and RustCrypto providers of rustls. Exact versions in `Cargo.lock`, built with `cargo --locked` into the git-ignored `.artifacts/bench`.
- `run.py`: starts `openssl s_server` (TLS 1.3, ChaCha20-Poly1305, Ed25519 chain) pinned to one CPU, runs every client pinned to another, interleaved round by round, and writes `results/<date>-v<release>.json` (machine, kernel, compilers, reference versions, commit, pinning, raw runs, medians, spread).

```
mise run bench
python benchmarks/run.py --cpu 5 --server-cpu 6 --rounds 7 --release 0.2.0
```

Needs `goose`, `openssl`, `taskset` (Linux) and, for the references, `cargo`. `--no-reference` skips the Rust client.
