// The interop client's task. See main.goose for the command line and the printed lines.
import os;

var mode:        u8[>..]     = [];
var path:        u8[>..]     = [];
var addr:        aukio::Addr = aukio::Addr {};
var server_name: u8[>..]     = [];
var anchor:      u8[>..]     = [];
var now_offset:  i64         = 0;

var conn: tls::ClientConnection = tls::ClientConnection { .. };
struct Conn {}
fn aukio_tls_conn(m: Conn) -> tls::ClientConnection& { return conn; }
var io:          u8[16384]     = [0; 16384];
var body:        sha256::State = sha256::init();
var status_line: u8[96]        = [0; 96];
var status_len:  i64           = 0;

fn say(key: const u8[:], value: const u8[:]) { print(key, "=", value); }

fn say_failure(prefix: const u8[:], e: aukio_tls::Error) {
    if e.kind == aukio_tls::Kind.Tls { print(prefix, "=tls:", e.tls.detail[..]); }
    else if e.kind == aukio_tls::Kind.Io { print(prefix, "=io:", e.io); }
    else if e.kind == aukio_tls::Kind.Truncated { print(prefix, "=truncated"); }
    else if e.kind == aukio_tls::Kind.Cancelled { print(prefix, "=cancelled"); }
    else { print(prefix, "=misuse"); }
}

fn hex(h: u8[32]) -> u8[>..] {
    var out: u8[>..] = [];
    for b in h {
        out.push("0123456789abcdef"[b >> 4]);
        out.push("0123456789abcdef"[b & 15]);
    }
    return out;
}

// Copies a message into the shared buffer and returns its length, because a coroutine cannot hold a slice of its own text.
fn load(text: const u8[:]) -> i64 {
    for i in text.len { io[i] = text[i]; }
    return text.len;
}

// Tracks the end of the HTTP headers and hashes the body, one received chunk at a time. `seen` counts how many bytes of
// the blank line "\r\n\r\n" matched so far, and `in_status` is true until the first line ends.
var seen:       i64  = 0;
var in_status:  bool = true;
var body_bytes: i64  = 0;

fn consume(n: i64) {
    var start = 0;
    var i = 0;
    while i < n {
        if seen < 4 {
            let c = io[i];
            if in_status {
                if c == '\r' { in_status = false; } else if status_len < 96 { status_line[status_len] = c; status_len++; }
            }
            let want = if seen % 2 == 0 { '\r' } else { '\n' };
            if c == want { seen++; } else { seen = if c == '\r' { 1 } else { 0 }; }
            if seen == 4 { start = i + 1; }
            i++;
        } else {
            break;
        }
    }
    if seen == 4 && start < n {
        sha256::update(body, io[start..n]);
        body_bytes += n - start;
    }
}

// Starts TLS on a connected stream: the common part of every mode.
coro fn open(stream: aukio::TcpStream) -> aukio_tls::Error yield aukio::Waits resume aukio::Event {
    var config = tls::config_default();
    config.now = time_ns() / 1000000000 + now_offset;
    let started = aukio_tls::client_init(conn, config, server_name[..]);
    if !aukio_tls::ok(started) { return started; }
    if anchor.len > 0 { tls::client_add_trust_anchor(conn, anchor); }
    return aukio_tls::handshake(Conn {}, stream);
}

coro fn get(stream: aukio::TcpStream) -> i64 yield aukio::Waits resume aukio::Event {
    let h = open(stream);
    if !aukio_tls::ok(h) { say_failure("handshake", h); return 1; }
    say("handshake", "ok");
    print("suite=", tls::cipher_suite(conn));
    var ended = false;
    let n = load(str("GET ", path, " HTTP/1.0\r\nHost: ", server_name, "\r\nConnection: close\r\n\r\n"));
    let w = aukio_tls::write_all(Conn {}, stream, io[..n]);
    if !aukio_tls::ok(w.error) { say_failure("write", w.error); return 1; }
    loop {
        let r = aukio_tls::read(Conn {}, stream, io[..]);
        if r.error.kind == aukio_tls::Kind.Truncated {
            // Some servers (Google's among them) close without a close_notify: the data is complete by HTTP/1.0 framing, but report it.
            say("end", "truncated");
            ended = true;
            break;
        }
        if !aukio_tls::ok(r.error) { say_failure("read", r.error); return 1; }
        if r.n == 0 { break; }
        consume(r.n);
    }
    if !ended { say("end", "close_notify"); }
    say("status", status_line[..status_len]);
    print("body_bytes=", body_bytes);
    say("body_sha256", hex(sha256::finish(body))[..]);
    let c = aukio_tls::shutdown(Conn {}, stream);
    if !aukio_tls::ok(c) { say_failure("shutdown", c); }
    return 0;
}

// The Postgres frontend/backend protocol, just enough to see that the server answers over TLS: the SSLRequest, then a
// version 3 StartupMessage for user "postgres", then the server's messages up to ReadyForQuery.
coro fn postgres(stream: aukio::TcpStream) -> i64 yield aukio::Waits resume aukio::Event {
    let ssl_request: u8[8] = [0, 0, 0, 8, 4, 210, 22, 47];
    for i in 8 { io[i] = ssl_request[i]; }
    let w = aukio::write_all(stream, io[..8]);
    if w.err != aukio::Err.Ok { print("sslrequest=io:", w.err); return 1; }
    let r = aukio::read(stream, io[..1]);
    if r.err != aukio::Err.Ok || r.n != 1 { print("sslrequest=no-answer"); return 1; }
    if io[0] != 'S' { print("sslrequest=refused:", io[0]); return 1; }
    say("sslrequest", "accepted");
    let h = open(stream);
    if !aukio_tls::ok(h) { say_failure("handshake", h); return 1; }
    say("handshake", "ok");
    print("suite=", tls::cipher_suite(conn));
    // StartupMessage: length, protocol 3.0, "user\0postgres\0database\0postgres\0\0".
    let params = "user\0postgres\0database\0postgres\0\0";
    let length = 8 + params.len;
    io[0] = 0; io[1] = 0; io[2] = (length >> 8) as! u8; io[3] = (length & 255) as! u8;
    io[4] = 0; io[5] = 3; io[6] = 0; io[7] = 0;
    for i in params.len { io[8 + i] = params[i]; }
    let s = aukio_tls::write_all(Conn {}, stream, io[..length]);
    if !aukio_tls::ok(s.error) { say_failure("startup", s.error); return 1; }
    // Read backend messages until ReadyForQuery ('Z') or an error ('E'); `want` counts bytes of the current message.
    var kinds: i64 = 0;
    var got = 0;
    var ready = false;
    var errored = false;
    while !ready && !errored && got < 8192 {
        let m = aukio_tls::read(Conn {}, stream, io[got..8192]);
        if !aukio_tls::ok(m.error) { say_failure("reply", m.error); return 1; }
        if m.n == 0 { break; }
        got += m.n;
        // Walk the complete messages in the buffer.
        var pos = 0;
        while pos + 5 <= got {
            let len = (io[pos + 1] as i64) * 16777216 + (io[pos + 2] as i64) * 65536 + (io[pos + 3] as i64) * 256 + io[pos + 4];
            if pos + 1 + len > got { break; }
            if io[pos] == 'Z' { ready = true; }
            if io[pos] == 'E' { errored = true; }
            kinds++;
            pos += 1 + len;
        }
    }
    if errored { say("startup", "error-response"); return 1; }
    if !ready { say("startup", "no-ready-for-query"); return 1; }
    say("startup", "ready-for-query");
    io[0] = 'X'; io[1] = 0; io[2] = 0; io[3] = 0; io[4] = 4;
    let t = aukio_tls::write_all(Conn {}, stream, io[..5]);
    let c = aukio_tls::shutdown(Conn {}, stream);
    return 0;
}

coro fn session() -> i64 yield aukio::Waits resume aukio::Event {
    let o = aukio::tcp_socket(addr.v6);
    if o.err != aukio::Err.Ok { print("connect=io:", o.err); return 1; }
    var stream = o.stream;
    let e = aukio::timeout(10000, aukio::connect { stream, addr });
    let ce = if e.finished { result(e.child) } else { aukio::Err.TimedOut };
    if ce != aukio::Err.Ok { print("connect=io:", ce); aukio::close(stream); return 1; }
    var code = 0;
    if mode == "get" {
        code = get(stream);
    } else if mode == "postgres" {
        code = postgres(stream);
    } else if mode == "refuse" {
        let h = open(stream);
        if aukio_tls::ok(h) { say("handshake", "ok"); code = 1; } else { say_failure("handshake", h); }
    } else {
        print("mode=unknown");
        code = 2;
    }
    aukio::close(stream);
    return code;
}

root struct Tasks { sessions: aukio::Cell<session>[>..] = [] }
var tasks: Tasks = Tasks { .. };
