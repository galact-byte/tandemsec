//! Manual check: run the proxy for a fixed time and print what was recorded.
//!
//! cargo run -p tandem-proxy --example record -- <data-dir> [port] [seconds]
//! curl --proxy http://127.0.0.1:<port> --cacert <data-dir>/ca/tandemsec-ca.cer https://example.com/

use std::{net::TcpListener, path::PathBuf, time::Duration};

use tandem_proxy::{LocalCa, ProxyConfig, UpstreamTls, read_records};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let data_dir = PathBuf::from(
        args.next()
            .ok_or("usage: record <data-dir> [port] [seconds]")?,
    );
    let port: u16 = args.next().map_or(Ok(8899), |s| s.parse())?;
    let seconds: u64 = args.next().map_or(Ok(60), |s| s.parse())?;

    let ca = LocalCa::load_or_create(&data_dir.join("ca"))?;
    println!("CA certificate: {}", ca.cert_path().display());
    let traffic = data_dir.join("traffic");
    let proxy = tandem_proxy::start(ProxyConfig {
        listener: TcpListener::bind(("127.0.0.1", port))?,
        data_dir: traffic.clone(),
        ca,
        upstream_tls: UpstreamTls::Verify,
        max_body_bytes: 1 << 20,
    })
    .await?;
    println!("listening on {} for {seconds}s", proxy.addr());

    tokio::time::sleep(Duration::from_secs(seconds)).await;
    proxy.shutdown().await;

    for r in read_records(&traffic)? {
        let res = r.response_body.as_ref().map_or(0, |b| b.size);
        println!(
            "#{} {} {} {} -> {:?} {res}B {}",
            r.id,
            r.http_version,
            r.method,
            r.url,
            r.status,
            r.error.as_deref().unwrap_or("")
        );
    }
    Ok(())
}
