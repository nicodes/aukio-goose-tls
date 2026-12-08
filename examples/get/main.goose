// main.goose
import aukio from "github.com/nicodes/aukio@v0.2.0";
import aukio_tls from "../..";
import tls from "github.com/nicodes/goose-tls@7cf2e6d9a66449569debb75e0de0586853901978";
import platform.aukio;
import tasks;
import os;

fn main() {
    let a = args();
    if a.len < 3 {
        write_stderr("usage: goose run examples/get/main.goose -- IP SERVER_NAME [PORT]\n");
        exit(2);
    }
    let parsed = aukio::parse_addr(str(a[1], ":", if a.len > 3 { a[3] } else { "443" }));
    if parsed.err != aukio::Err.Ok {
        write_stderr("the first argument must be an IP address, such as 93.184.216.34 (Aukio has no name resolver yet)\n");
        exit(2);
    }
    addr = parsed.addr;
    server_name = str(a[2]);
    let f = aukio::spawn(tasks, get {});
    aukio::run(tasks);
    exit(aukio::take_result(tasks.gets, f));
}
