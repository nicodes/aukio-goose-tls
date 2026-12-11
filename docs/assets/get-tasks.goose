// tasks.goose
// Fetches / from an HTTPS server: connects, runs the TLS handshake (the certificate chain is checked against Mozilla's
// roots and the server name), sends a request, prints the first line of the answer and closes cleanly.
var addr:        aukio::Addr = aukio::Addr {};
var server_name: u8[>..]     = [];

// The connection lives in a global. The marker `Site` names it for the adapter's coroutines: they are generic over a
// marker, and the overload `aukio_tls_conn` hands them the connection.
var conn: tls::ClientConnection = tls::ClientConnection { .. };
struct Site {}
fn aukio_tls_conn(m: Site) -> tls::ClientConnection& { return conn; }

// One buffer for the request and for what comes back.
var io: u8[4096] = [0; 4096];

// Writes the request into `io` and returns its length. A coroutine cannot hold a resizable string across a wait, so the
// text is built in an ordinary function.
fn load_request() -> i64 {
    let request = str("GET / HTTP/1.0\r\nHost: ", server_name, "\r\nConnection: close\r\n\r\n");
    for i in request.len { io[i] = request[i]; }
    return request.len;
}

// Prints the status line, the first line of `io[..n]`.
fn show_status(n: i64) {
    var end = 0;
    while end < n && io[end] != '\r' { end++; }
    print(io[..end]);
}

coro fn get() -> i64 yield aukio::Waits resume aukio::Event {
    let o = aukio::tcp_socket(addr.v6);
    guard o.err == aukio::Err.Ok else { print("socket: ", o.err); return 1; }
    var stream = o.stream;
    let c = aukio::connect(stream, addr);
    guard c == aukio::Err.Ok else { print("connect: ", c); aukio::close(stream); return 1; }

    // The default configuration offers ChaCha20-Poly1305 and AES-128-GCM and trusts Mozilla's roots.
    let started = aukio_tls::client_init(conn, tls::config_default(), server_name[..]);
    guard aukio_tls::ok(started) else { print("client_init: ", started.tls.detail[..]); aukio::close(stream); return 1; }
    let h = aukio_tls::handshake(Site {}, stream);
    guard aukio_tls::ok(h) else {
        print("handshake: ", aukio_tls::describe(h), " ", h.tls.detail[..]);
        aukio::close(stream);
        return 1;
    }

    let length = load_request();
    let w = aukio_tls::write_all(Site {}, stream, io[..length]);
    guard aukio_tls::ok(w.error) else { print("write: ", aukio_tls::describe(w.error)); aukio::close(stream); return 1; }

    var total = 0;
    var first = true;
    loop {
        let r = aukio_tls::read(Site {}, stream, io[..]);
        // A server may close without a close_notify; the data is complete for HTTP/1.0 framing, so stop quietly.
        if r.error.kind == aukio_tls::Kind.Truncated { break; }
        guard aukio_tls::ok(r.error) else { print("read: ", aukio_tls::describe(r.error)); aukio::close(stream); return 1; }
        if r.n == 0 { break; }
        if first { show_status(r.n); first = false; }
        total += r.n;
    }
    print("received ", total, " bytes over TLS, cipher suite ", tls::cipher_suite(conn));
    let s = aukio_tls::shutdown(Site {}, stream);
    aukio::close(stream);
    return 0;
}

root struct Tasks { gets: aukio::Cell<get>[>..] = [] }
var tasks: Tasks = Tasks { .. };
