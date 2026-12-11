// The benchmark client's task. See main.goose for the command line.
import os;

var mode:        u8[>..]     = [];
var path:        u8[>..]     = [];
var addr:        aukio::Addr = aukio::Addr {};
var server_name: u8[>..]     = [];
var anchor:      u8[>..]     = [];
var rounds:      i64         = 0;

var conn: tls::ClientConnection = tls::ClientConnection { .. };
struct Conn {}
fn aukio_tls_conn(m: Conn) -> tls::ClientConnection& { return conn; }
var io: u8[16384] = [0; 16384];

fn load(text: const u8[:]) -> i64 {
    for i in text.len { io[i] = text[i]; }
    return text.len;
}

// Resets the shared connection for the next TLS session and runs the handshake.
coro fn open(stream: aukio::TcpStream) -> aukio_tls::Error yield aukio::Waits resume aukio::Event {
    tls::client_reset(conn);
    var config = tls::config_default();
    config.now = time_ns() / 1000000000;
    let started = aukio_tls::client_init(conn, config, server_name[..]);
    if !aukio_tls::ok(started) { return started; }
    tls::client_add_trust_anchor(conn, anchor);
    return aukio_tls::handshake(Conn {}, stream);
}

coro fn session() -> i64 yield aukio::Waits resume aukio::Event {
    if mode == "connect" {
        // Whole connections: TCP connect, handshake, close_notify, close. Sequential, so the rate is the latency.
        let t0 = time_ns();
        for _ in rounds {
            let o = aukio::tcp_socket(addr.v6);
            if o.err != aukio::Err.Ok { print("error=socket"); return 1; }
            var stream = o.stream;
            let e = aukio::timeout(10000, aukio::connect { stream, addr });
            let ce = if e.finished { result(e.child) } else { aukio::Err.TimedOut };
            if ce != aukio::Err.Ok { print("error=connect"); aukio::close(stream); return 1; }
            let h = open(stream);
            if !aukio_tls::ok(h) { print("error=handshake:", aukio_tls::describe(h)); aukio::close(stream); return 1; }
            let c = aukio_tls::shutdown(Conn {}, stream);
            aukio::close(stream);
        }
        let ns = time_ns() - t0;
        print("connect_per_s ", rounds * 1.0e9 / ns, " conn/s\n");
        return 0;
    }
    let o = aukio::tcp_socket(addr.v6);
    if o.err != aukio::Err.Ok { return 1; }
    var stream = o.stream;
    let e = aukio::timeout(10000, aukio::connect { stream, addr });
    let ce = if e.finished { result(e.child) } else { aukio::Err.TimedOut };
    if ce != aukio::Err.Ok { print("error=connect"); aukio::close(stream); return 1; }
    let h = open(stream);
    if !aukio_tls::ok(h) { print("error=handshake:", aukio_tls::describe(h)); aukio::close(stream); return 1; }
    let n = load(str("GET ", path, " HTTP/1.0\r\nHost: ", server_name, "\r\nConnection: close\r\n\r\n"));
    let w = aukio_tls::write_all(Conn {}, stream, io[..n]);
    if !aukio_tls::ok(w.error) { print("error=write"); return 1; }
    var bytes = 0;
    let t0 = time_ns();
    loop {
        let r = aukio_tls::read(Conn {}, stream, io[..]);
        if r.error.kind == aukio_tls::Kind.Truncated { break; }
        if !aukio_tls::ok(r.error) { print("error=read:", aukio_tls::describe(r.error)); return 1; }
        if r.n == 0 { break; }
        bytes += r.n;
    }
    let ns = time_ns() - t0;
    print("download_mb_per_s ", bytes * 1000.0 / ns, " MB/s\n");
    aukio::close(stream);
    return 0;
}

root struct Tasks { sessions: aukio::Cell<session>[>..] = [] }
var tasks: Tasks = Tasks { .. };
