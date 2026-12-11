var conn: tls::ClientConnection = tls::ClientConnection { .. };
var io:   u8[64]                = [0; 64];

// The marker that names `conn` for the adapter.
struct Conn {}
fn aukio_tls_conn(m: Conn) -> tls::ClientConnection& { return conn; }

fn fresh(name: const u8[:]) {
    tls::client_reset(conn);
    var config = tls::config_default();
    config.now = 1796688000;
    let e = aukio_tls::client_init(conn, config, "example.test");
    print(name, ": client_init ", aukio_tls::ok(e));
}

fn show(what: const u8[:], e: aukio_tls::Error) {
    if e.kind == aukio_tls::Kind.Ok { print(what, ": ok"); }
    else if e.kind == aukio_tls::Kind.Io { print(what, ": io ", e.io); }
    else if e.kind == aukio_tls::Kind.Tls { print(what, ": tls ", e.tls.kind, " (", e.tls.detail[..], ")"); }
    else if e.kind == aukio_tls::Kind.Truncated { print(what, ": truncated"); }
    else if e.kind == aukio_tls::Kind.Cancelled { print(what, ": cancelled"); }
    else { print(what, ": misuse"); }
}

// Puts `n` bytes of the shared buffer onto the stream.
coro fn send(s: aukio::TcpStream, n: i64) -> aukio::Err yield aukio::Waits resume aukio::Event {
    let w = aukio::write_all(s, io[..n]);
    return w.err;
}

// The handshake as a task of its own, so that another task can cancel it (a combinator cannot hold a frame with a
// connection reference: draft 47).
coro fn shake(s: aukio::TcpStream) -> aukio_tls::Error yield aukio::Waits resume aukio::Event {
    let e = aukio_tls::handshake(Conn {}, s);
    return e;
}

coro fn scenarios() -> i64 yield aukio::Waits resume aukio::Event {
    // 1. The peer reads the ClientHello and then ends the stream.
    {
        fresh("peer closes");
        let p = aukio_testing::pipe(16384);
        var peer = p.b;
        aukio::shutdown_write(peer);
        let e = aukio_tls::handshake(Conn {}, p.a);
        show("handshake", e);
        var client = p.a;
        aukio::close(client);
        aukio::close(peer);
    }
    // 2. The peer answers with bytes that are not TLS.
    {
        fresh("not TLS");
        let p = aukio_testing::pipe(16384);
        let text = "HTTP/1.1 400 Bad Request\r\n\r\n";
        for i in text.len { io[i] = text[i]; }
        let s = send(p.b, text.len);
        let e = aukio_tls::handshake(Conn {}, p.a);
        show("handshake", e);
        var client = p.a;
        var peer = p.b;
        aukio::close(client);
        aukio::close(peer);
    }
    // 3. The peer answers with a fatal handshake_failure alert.
    {
        fresh("alert");
        let p = aukio_testing::pipe(16384);
        let alert: u8[7] = [21, 3, 3, 0, 2, 2, 40];
        for i in 7 { io[i] = alert[i]; }
        let s = send(p.b, 7);
        let e = aukio_tls::handshake(Conn {}, p.a);
        show("handshake", e);
        var client = p.a;
        var peer = p.b;
        aukio::close(client);
        aukio::close(peer);
    }
    // 4. Reading and writing before the handshake finished.
    {
        fresh("early use");
        let p = aukio_testing::pipe(16384);
        let w = aukio_tls::write_all(Conn {}, p.a, io[..4]);
        show("write", w.error);
        print("write bytes: ", w.n);
        var client = p.a;
        var peer = p.b;
        aukio::close(client);
        aukio::close(peer);
    }
    // 5. A silent peer: the handshake runs as a task and is cancelled after 250 ms.
    {
        fresh("silent peer");
        let p = aukio_testing::pipe(16384);
        let h = aukio::spawn(tasks, shake { p.a });
        aukio::sleep(250);
        print("handshake done before the cancel: ", aukio::is_done(h));
        aukio::cancel(tasks, h, 0);
        while !aukio::is_done(h) { aukio::yield_now(); }
        show("handshake", aukio::take_result(tasks.shakes, h));
        print("virtual clock: ", aukio::now() / 1000000, " ms");
        var client = p.a;
        var peer = p.b;
        aukio::close(client);
        aukio::close(peer);
    }
    // 6. Reading with an empty buffer returns at once.
    {
        fresh("empty read");
        let p = aukio_testing::pipe(16384);
        let r = aukio_tls::read(Conn {}, p.a, io[..0]);
        show("read", r.error);
        print("read bytes: ", r.n);
        var client = p.a;
        var peer = p.b;
        aukio::close(client);
        aukio::close(peer);
    }
    // 7. The pre-namespace names still work for one release (their calls print deprecation warnings).
    {
        fresh("deprecated names");
        let p = aukio_testing::pipe(16384);
        var peer = p.b;
        aukio::shutdown_write(peer);
        let e = aukio_tls_handshake(Conn {}, p.a);
        show("deprecated handshake", e);
        let r = aukio_tls_read(Conn {}, p.a, io[..0]);
        show("deprecated read", r.error);
        var client = p.a;
        aukio::close(client);
        aukio::close(peer);
    }
    return 7;
}

root struct Tasks { scenarios: aukio::Cell<scenarios>[>..] = [], shakes: aukio::Cell<shake>[>..] = [] }
var tasks: Tasks = Tasks { .. };
