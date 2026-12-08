// aukio-goose-tls: TLS client streams for Aukio, built on goose-tls. This is the package entry; it declares the two
// packages it builds on and imports the layers.
//
// Like Aukio, the coroutines are top-level `aukio_tls_*` functions, because a coroutine inside a namespace generates
// invalid C (draft 1).
import aukio from "github.com/nicodes/aukio@v0.2.0";
import tls from "github.com/nicodes/goose-tls@7cf2e6d9a66449569debb75e0de0586853901978";
import .src.types;
import .src.coro;
