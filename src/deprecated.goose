// The pre-namespace coroutine names, kept for one release as thin wrappers (a coroutine inside a namespace used to
// generate invalid C, draft 1; Goose 53f6ea2a fixed that). Each forwards to its `aukio_tls::` coroutine, and a call from
// another coroutine warns with the new name. They are removed in the next minor release. `aukio_tls_conn`, the overload
// an application declares to name its connection, is not renamed (draft 47).
import .types;

// Deprecated: use `aukio_tls::flush`, which takes the same arguments and returns the same result.
deprecated "use aukio_tls::flush" coro fn aukio_tls_flush<K>(which: K, stream: aukio::TcpStream) -> aukio_tls::Error yield aukio::Waits resume aukio::Event {
    return aukio_tls::flush(which, stream);
}

// Deprecated: use `aukio_tls::handshake`, which takes the same arguments and returns the same result.
deprecated "use aukio_tls::handshake" coro fn aukio_tls_handshake<K>(which: K, stream: aukio::TcpStream) -> aukio_tls::Error yield aukio::Waits resume aukio::Event {
    return aukio_tls::handshake(which, stream);
}

// Deprecated: use `aukio_tls::read`, which takes the same arguments and returns the same result.
deprecated "use aukio_tls::read" coro fn aukio_tls_read<K>(which: K, stream: aukio::TcpStream, out: u8[:]) -> aukio_tls::Io yield aukio::Waits resume aukio::Event {
    return aukio_tls::read(which, stream, out);
}

// Deprecated: use `aukio_tls::write_all`, which takes the same arguments and returns the same result.
deprecated "use aukio_tls::write_all" coro fn aukio_tls_write_all<K>(which: K, stream: aukio::TcpStream, data: const u8[:]) -> aukio_tls::Io yield aukio::Waits resume aukio::Event {
    return aukio_tls::write_all(which, stream, data);
}

// Deprecated: use `aukio_tls::shutdown`, which takes the same arguments and returns the same result.
deprecated "use aukio_tls::shutdown" coro fn aukio_tls_shutdown<K>(which: K, stream: aukio::TcpStream) -> aukio_tls::Error yield aukio::Waits resume aukio::Event {
    return aukio_tls::shutdown(which, stream);
}
