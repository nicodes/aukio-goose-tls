// aukio-goose-tls: TLS client streams for Aukio, built on goose-tls. This is the package entry; it declares the two
// packages it builds on and imports the layers.
//
// The coroutines are `aukio_tls::*` (`aukio_tls::handshake`, `aukio_tls::read`). The old top-level `aukio_tls_*` names
// remain for one release as deprecated wrappers (src/deprecated.goose).
import aukio from "github.com/nicodes/aukio@v0.5.0";
import tls from "github.com/nicodes/goose-tls@v0.2.2";
import .src.types;
import .src.coro;
import .src.deprecated;
