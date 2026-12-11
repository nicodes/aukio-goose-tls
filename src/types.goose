// The types of the adapter. Everything here lives in the `aukio_tls` namespace.
namespace aukio_tls;
import os;

// What kind of failure an `Error` reports.
enum Kind {
    // No failure.
    Ok,
    // The transport failed: `Error.io` says how.
    Io,
    // The TLS connection failed or the peer broke the protocol: `Error.tls` says how. A fatal alert was queued and, when the transport still worked, sent.
    Tls,
    // The transport reached end of file without a close_notify, so the data may have been cut short.
    Truncated,
    // The task was asked to stop.
    Cancelled,
    // The call does not fit the connection's state, for example reading before the handshake finished.
    Misuse,
}

// An error from the transport or from TLS.
struct Error {
    kind: Kind       = Kind.Ok,
    io:   aukio::Err = aukio::Err.Ok,
    tls:  tls::Error = tls::Error {},
}

// The result of a read or a write: how many bytes were moved, and the error that ended the call, if any.
struct Io { n: i64, error: Error }

// True when no error occurred.
fn ok(error: Error) -> bool { return error.kind == Kind.Ok; }

// Describes an error in a few words, for logs.
fn describe(error: Error) -> const u8[:] {
    if error.kind == Kind.Ok { return "ok"; }
    if error.kind == Kind.Io { return "the connection failed"; }
    if error.kind == Kind.Tls { return "the TLS connection failed (the reason is in tls.detail)"; }
    if error.kind == Kind.Truncated { return "the connection ended without a close_notify"; }
    if error.kind == Kind.Cancelled { return "cancelled"; }
    return "the call does not fit the connection's state";
}

fn detail_io_error(e: aukio::Err) -> Error {
    if e == aukio::Err.Cancelled { return Error { Kind.Cancelled, e, tls::Error {} }; }
    return Error { Kind.Io, e, tls::Error {} };
}

fn detail_tls_error(e: tls::Error) -> Error {
    return Error { Kind.Tls, aukio::Err.Ok, e };
}

// Starts a client connection to `server_name`, which is sent as SNI and checked against the certificate. `config`
// says what the client offers (start from `tls::config_default()`). The key-exchange randomness comes from the
// operating system, and `config.now` is filled from the clock when it is 0. Declare `conn` as a global
// `var conn = tls::ClientConnection { .. };`, add any extra trust anchors with `tls::client_add_trust_anchor`, then
// wait for `aukio_tls::handshake`. Returns `Kind.Misuse` when the system's random source fails.
fn client_init(conn: tls::ClientConnection&, config: tls::Config, server_name: const u8[:]) -> Error {
    var c = config;
    if c.now == 0 { c.now = time_ns() / 1000000000; }
    var random: u8[64] = [0; 64];
    if !random_bytes(random) { return Error { Kind.Misuse, aukio::Err.Ok, tls::Error {} }; }
    let e = tls::client_init(conn, c, server_name, random);
    if !tls::ok(e) { return detail_tls_error(e); }
    return Error {};
}
