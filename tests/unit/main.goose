// The adapter on Aukio's simulation backend, with a peer that is not a TLS server: a peer that goes quiet or closes,
// bytes that are not TLS, a fatal alert, calls out of order, and a handshake that is cancelled by a timeout. The
// handshake against real servers is in tools/interop.py. Every line printed is compared with tests/expected/unit.out.
import aukio from "github.com/nicodes/aukio@v0.2.0";
import aukio_tls from "../..";
import tls from "github.com/nicodes/goose-tls@7cf2e6d9a66449569debb75e0de0586853901978";
import platform.aukio;
import tasks;

fn main() {
    aukio_testing::use_sim(1);
    let f = aukio::spawn(tasks, scenarios {});
    aukio::run(tasks);
    print("scenarios finished: ", aukio::take_result(tasks.scenarios, f));
    print("runtime holds: ", aukio_testing::held());
}
