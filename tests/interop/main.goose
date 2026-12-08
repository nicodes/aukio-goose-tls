// The interop client: connects to a real TLS server, checks what comes back and prints one `key=value` line per fact
// for tools/interop.py to check. It is a test tool, so every outcome is a printed line and the exit code says whether
// the connection did what the mode expected.
//
//   goose run tests/interop/main.goose -- MODE IP PORT SERVER_NAME TRUST_ANCHOR NOW_OFFSET_SECONDS
//
// MODE is `get` or `get:/path` (an HTTP/1.0 request, the status line and a SHA-256 of the body are printed), `postgres` (an
// SSLRequest, the handshake, a StartupMessage and the server's reply) or `refuse` (the handshake must fail; the
// failure kind is printed). TRUST_ANCHOR is a DER file, or `-` for the bundled roots only. NOW_OFFSET_SECONDS moves the
// client's clock, to test expired and not-yet-valid certificates.
import aukio from "github.com/nicodes/aukio@v0.2.0";
import aukio_tls from "../..";
import tls from "github.com/nicodes/goose-tls@7cf2e6d9a66449569debb75e0de0586853901978";
import platform.aukio;
import tasks;
import os;

fn usage() {
    write_stderr("usage: main.goose -- MODE IP PORT SERVER_NAME TRUST_ANCHOR NOW_OFFSET_SECONDS\n");
    exit(2);
}

fn main() {
    let a = args();
    if a.len != 7 { usage(); }
    mode = str(a[1]);
    path = str("/");
    for i in mode.len {
        if mode[i] == ':' {
            path = str(mode[i + 1..mode.len]);
            mode = str(a[1][0..i]);
            break;
        }
    }
    let parsed = aukio::parse_addr(str(a[2], ":", a[3]));
    if parsed.err != aukio::Err.Ok { usage(); }
    addr = parsed.addr;
    server_name = str(a[4]);
    if a[5] != "-" {
        if !read_file(a[5], anchor) { write_stderr("cannot read the trust anchor\n"); exit(2); }
    }
    now_offset = parse_int(a[6]);
    let f = aukio::spawn(tasks, session {});
    aukio::run(tasks);
    exit(aukio::take_result(tasks.sessions, f));
}
