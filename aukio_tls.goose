// aukio-goose-tls: TLS client streams for Aukio, built on goose-tls. This is the package entry; it declares the two
// packages it builds on and imports the layers.
//
// Like Aukio, the coroutines are top-level `aukio_tls_*` functions, because a coroutine inside a namespace generates
// invalid C (draft 1).
import aukio from "github.com/nicodes/aukio@v0.4.1";
import tls from "github.com/nicodes/goose-tls@v0.2.2";
import .src.types;
import .src.coro;
