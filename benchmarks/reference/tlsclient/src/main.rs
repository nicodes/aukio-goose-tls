// client connect|download PROVIDER IP:PORT SERVER_NAME TRUST_ANCHOR_DER ROUNDS|PATH
use std::sync::Arc;
use std::time::Instant;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

fn config(provider: &str, root: Vec<u8>) -> Arc<ClientConfig> {
    let p = match provider {
        "awslc" => Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        _ => Arc::new(rustls_rustcrypto::provider()),
    };
    let mut store = RootCertStore::empty();
    store.add(CertificateDer::from(root)).unwrap();
    let mut c = ClientConfig::builder_with_provider(p).with_safe_default_protocol_versions().unwrap()
        .with_root_certificates(store).with_no_client_auth();
    c.resumption = rustls::client::Resumption::disabled();
    Arc::new(c)
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (mode, provider, addr, name, root, arg) = (&a[1], &a[2], a[3].clone(), a[4].clone(), std::fs::read(&a[5]).unwrap(), &a[6]);
    let cfg = config(provider, root);
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async move {
        let connector = TlsConnector::from(cfg);
        let server: ServerName<'static> = name.try_into().unwrap();
        if mode == "connect" {
            let n: u64 = arg.parse().unwrap();
            let t = Instant::now();
            for _ in 0..n {
                let tcp = TcpStream::connect(&addr).await.unwrap();
                let mut tls = connector.connect(server.clone(), tcp).await.unwrap();
                let _ = tls.shutdown().await;
            }
            println!("tokio_rustls_{provider}_connect_per_s {} conn/s", n as f64 / t.elapsed().as_secs_f64());
        } else {
            let tcp = TcpStream::connect(&addr).await.unwrap();
            let mut tls = connector.connect(server, tcp).await.unwrap();
            tls.write_all(format!("GET {arg} HTTP/1.0\r\nHost: test.example\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
            let mut buf = vec![0u8; 16384];
            let (mut bytes, t) = (0usize, Instant::now());
            loop {
                match tls.read(&mut buf).await { Ok(0) | Err(_) => break, Ok(n) => bytes += n }
            }
            println!("tokio_rustls_{provider}_download_mb_per_s {} MB/s", bytes as f64 / 1e6 / t.elapsed().as_secs_f64());
        }
    });
}
