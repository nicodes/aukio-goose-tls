// The adapter's benchmark client. Connects to a TLS 1.3 server (run.py starts `openssl s_server`) and measures what
// aukio-goose-tls adds to goose-tls: whole connections per second (TCP connect, TLS handshake, close) and the speed of
// a bulk download through the Aukio streams.
//
//     goose build benchmarks/main.goose -o client
//     client connect IP PORT SERVER_NAME TRUST_ANCHOR_DER ROUNDS
//     client download IP PORT SERVER_NAME TRUST_ANCHOR_DER /big.bin
//
// Each mode prints "name value unit" lines for benchmarks/run.py.
import aukio from "github.com/nicodes/aukio@v0.2.0";
import aukio_tls from "..";
import tls from "github.com/nicodes/goose-tls@v0.2.1";
import platform.aukio;
import tasks;
import os;

fn usage() {
    write_stderr("usage: main.goose connect|download IP PORT SERVER_NAME TRUST_ANCHOR_DER ROUNDS|PATH\n");
    exit(2);
}

fn main() {
    let a = args();
    if a.len != 7 { usage(); }
    mode = str(a[1]);
    let parsed = aukio::parse_addr(str(a[2], ":", a[3]));
    if parsed.err != aukio::Err.Ok { usage(); }
    addr = parsed.addr;
    server_name = str(a[4]);
    if !read_file(a[5], anchor) { write_stderr("cannot read the trust anchor\n"); exit(2); }
    if mode == "connect" { rounds = parse_int(a[6]); } else { path = str(a[6]); }
    let f = aukio::spawn(tasks, session {});
    aukio::run(tasks);
    exit(aukio::take_result(tasks.sessions, f));
}
