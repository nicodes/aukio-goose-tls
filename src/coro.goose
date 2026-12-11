// The coroutines of the adapter. Each one drives a goose-tls `ClientConnection` over an Aukio `TcpStream`: it keeps
// the connection's own buffers filled and drained, and waits for the stream with Aukio's reads and writes.
//
// Naming the connection. A coroutine of a task table cannot take a connection by reference: two task kinds that call
// such a coroutine fail to compile when it shrinks a buffer of the connection (draft 47). So each coroutine is generic
// over a marker type `K` and reaches the connection through an overload that your program declares, which names its
// global:
//
//     var conn: tls::ClientConnection = tls::ClientConnection { .. };
//     struct Server {}                                   // the marker: one per connection
//     fn aukio_tls_conn(m: Server) -> tls::ClientConnection& { return conn; }
//     ... aukio_tls::read(Server {}, stream, buffer) ...
//
// One task owns a connection. Do not read and write the same connection from two tasks at once: a read can queue
// a key update or an alert that the writing side would send. Putting these calls under a combinator (`aukio::timeout`,
// `aukio::select2`) does not compile (draft 47): run the call in a task of its own and `aukio::cancel` that task to stop
// it. A cancelled call can leave a record half sent or half received: close the stream afterwards.
//
// No coroutine here calls another of this package, only Aukio's, so each one has the sending and receiving steps written
// out in full.
import .types;

// Sends everything the connection has queued: handshake messages, alerts, key updates and encrypted data. The other
// coroutines do this themselves; call it after queueing something yourself with `tls::send_close_notify`.
coro fn aukio_tls::flush<K>(which: K, stream: aukio::TcpStream) -> aukio_tls::Error yield aukio::Waits resume aukio::Event {
    var n = tls::send_prepare(aukio_tls_conn(which));
    while n > 0 {
        let w = aukio::write_all(stream, tls::send_buffer(aukio_tls_conn(which))[..n]);
        if w.err != aukio::Err.Ok { return aukio_tls::detail_io_error(w.err); }
        n = tls::send_prepare(aukio_tls_conn(which));
    }
    return aukio_tls::Error {};
}

// Runs the handshake started by `aukio_tls::client_init` until it finishes or fails. The server's certificate chain
// is checked before this returns `Ok`. On a TLS failure the fatal alert is sent on a best-effort basis; close the
// stream either way.
coro fn aukio_tls::handshake<K>(which: K, stream: aukio::TcpStream) -> aukio_tls::Error yield aukio::Waits resume aukio::Event {
    loop {
        var n = tls::send_prepare(aukio_tls_conn(which));
        while n > 0 {
            let w = aukio::write_all(stream, tls::send_buffer(aukio_tls_conn(which))[..n]);
            if w.err != aukio::Err.Ok { return aukio_tls::detail_io_error(w.err); }
            n = tls::send_prepare(aukio_tls_conn(which));
        }
        if tls::is_failed(aukio_tls_conn(which)) { return aukio_tls::detail_tls_error(aukio_tls_conn(which).error); }
        if !tls::is_handshaking(aukio_tls_conn(which)) { return aukio_tls::Error {}; }
        let r = aukio::read(stream, tls::recv_buffer(aukio_tls_conn(which)));
        if r.err != aukio::Err.Ok { return aukio_tls::detail_io_error(r.err); }
        if r.n == 0 { return aukio_tls::Error { aukio_tls::Kind.Truncated, aukio::Err.Ok, tls::Error {} }; }
        let e = tls::recv_done(aukio_tls_conn(which), r.n);
        if !tls::ok(e) {
            // The connection queued a fatal alert: tell the peer, ignoring a failure to do so.
            n = tls::send_prepare(aukio_tls_conn(which));
            if n > 0 {
                let w = aukio::write_all(stream, tls::send_buffer(aukio_tls_conn(which))[..n]);
            }
            return aukio_tls::detail_tls_error(e);
        }
    }
}

// Reads decrypted application data into `out`, waiting until at least one byte is there. `n` is 0 with `Ok` when the
// peer closed the connection cleanly (it sent close_notify); a stream that ends without one is `Kind.Truncated`.
coro fn aukio_tls::read<K>(which: K, stream: aukio::TcpStream, out: u8[:]) -> aukio_tls::Io yield aukio::Waits resume aukio::Event {
    if out.len == 0 { return aukio_tls::Io { 0, aukio_tls::Error {} }; }
    loop {
        if tls::plaintext_available(aukio_tls_conn(which)) > 0 {
            return aukio_tls::Io { tls::read_plaintext_into(aukio_tls_conn(which), out), aukio_tls::Error {} };
        }
        if tls::is_failed(aukio_tls_conn(which)) { return aukio_tls::Io { 0, aukio_tls::detail_tls_error(aukio_tls_conn(which).error) }; }
        if tls::peer_closed(aukio_tls_conn(which)) { return aukio_tls::Io { 0, aukio_tls::Error {} }; }
        let r = aukio::read(stream, tls::recv_buffer(aukio_tls_conn(which)));
        if r.err != aukio::Err.Ok { return aukio_tls::Io { 0, aukio_tls::detail_io_error(r.err) }; }
        if r.n == 0 {
            if tls::peer_closed(aukio_tls_conn(which)) { return aukio_tls::Io { 0, aukio_tls::Error {} }; }
            return aukio_tls::Io { 0, aukio_tls::Error { aukio_tls::Kind.Truncated, aukio::Err.Ok, tls::Error {} } };
        }
        let e = tls::recv_done(aukio_tls_conn(which), r.n);
        // Whatever the record layer queued (a key update's reply, or a fatal alert) goes out before the next wait.
        var n = tls::send_prepare(aukio_tls_conn(which));
        while n > 0 {
            let w = aukio::write_all(stream, tls::send_buffer(aukio_tls_conn(which))[..n]);
            if w.err != aukio::Err.Ok { return aukio_tls::Io { 0, aukio_tls::detail_io_error(w.err) }; }
            n = tls::send_prepare(aukio_tls_conn(which));
        }
        if !tls::ok(e) { return aukio_tls::Io { 0, aukio_tls::detail_tls_error(e) }; }
    }
}

// Encrypts and sends all of `data`, waiting as needed. On an error `n` is the number of bytes handed to the connection
// before it, which can be more than the peer received.
coro fn aukio_tls::write_all<K>(which: K, stream: aukio::TcpStream, data: const u8[:]) -> aukio_tls::Io yield aukio::Waits resume aukio::Event {
    if tls::is_handshaking(aukio_tls_conn(which)) || tls::is_failed(aukio_tls_conn(which)) { return aukio_tls::Io { 0, aukio_tls::Error { aukio_tls::Kind.Misuse, aukio::Err.Ok, tls::Error {} } }; }
    var done = 0;
    while done < data.len {
        let piece = min(16384, data.len - done);
        let e = tls::write_plaintext(aukio_tls_conn(which), data[done..done + piece]);
        if !tls::ok(e) { return aukio_tls::Io { done, aukio_tls::detail_tls_error(e) }; }
        var n = tls::send_prepare(aukio_tls_conn(which));
        while n > 0 {
            let w = aukio::write_all(stream, tls::send_buffer(aukio_tls_conn(which))[..n]);
            if w.err != aukio::Err.Ok { return aukio_tls::Io { done, aukio_tls::detail_io_error(w.err) }; }
            n = tls::send_prepare(aukio_tls_conn(which));
        }
        done += piece;
    }
    return aukio_tls::Io { done, aukio_tls::Error {} };
}

// Sends close_notify and flushes it, then closes the writing half of the stream, so the peer sees a clean end. Keep
// reading with `aukio_tls::read` until it returns 0 to receive what the peer still sends, then `aukio::close` the stream.
coro fn aukio_tls::shutdown<K>(which: K, stream: aukio::TcpStream) -> aukio_tls::Error yield aukio::Waits resume aukio::Event {
    tls::send_close_notify(aukio_tls_conn(which));
    var result = aukio_tls::Error {};
    var n = tls::send_prepare(aukio_tls_conn(which));
    while n > 0 {
        let w = aukio::write_all(stream, tls::send_buffer(aukio_tls_conn(which))[..n]);
        if w.err != aukio::Err.Ok { result = aukio_tls::detail_io_error(w.err); break; }
        n = tls::send_prepare(aukio_tls_conn(which));
    }
    var s = stream;
    aukio::shutdown_write(s);
    return result;
}
