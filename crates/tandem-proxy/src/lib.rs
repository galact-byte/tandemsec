//! Intercepting HTTP(S) proxy prototype (M0): local CA, HTTP/1.1 + HTTP/2
//! interception, and on-disk exchange records.

mod ca;
mod record;
mod recorder;
mod upstream;

use std::{net::SocketAddr, path::PathBuf, time::Duration};

use hudsucker::{Proxy, certificate_authority::RcgenAuthority, rustls::crypto::aws_lc_rs};
use tokio::{net::TcpListener, sync::oneshot, task::JoinHandle};

pub use ca::LocalCa;
pub use record::{BodyRecord, ExchangeRecord, read_records};
pub use upstream::UpstreamTls;

const LEAF_CACHE_SIZE: u64 = 1_000;
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("certificate error: {0}")]
    Certificate(String),
    #[error("CA directory {0} has only one of certificate/key; refusing to regenerate")]
    CaIncomplete(PathBuf),
    #[error("tls error: {0}")]
    Tls(#[from] hudsucker::rustls::Error),
    #[error("proxy error: {0}")]
    Proxy(#[from] hudsucker::Error),
    #[error("record line {line}: {source}")]
    Record {
        line: usize,
        source: serde_json::Error,
    },
}

pub struct ProxyConfig {
    /// Already-bound listener, so callers control the address (127.0.0.1 only).
    pub listener: std::net::TcpListener,
    pub data_dir: PathBuf,
    pub ca: LocalCa,
    pub upstream_tls: UpstreamTls,
    /// Per-body storage cap; traffic beyond it still flows to the client.
    pub max_body_bytes: usize,
}

pub struct ProxyHandle {
    addr: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    proxy: JoinHandle<Result<(), hudsucker::Error>>,
    writer: JoinHandle<()>,
}

pub async fn start(config: ProxyConfig) -> Result<ProxyHandle, ProxyError> {
    std::fs::create_dir_all(&config.data_dir)?;
    let first_id = read_records(&config.data_dir)?
        .iter()
        .map(|r| r.id + 1)
        .max()
        .unwrap_or(1);

    config.listener.set_nonblocking(true)?;
    let listener = TcpListener::from_std(config.listener)?;
    let addr = listener.local_addr()?;

    let provider = aws_lc_rs::default_provider();
    let authority = RcgenAuthority::new(config.ca.issuer()?, LEAF_CACHE_SIZE, provider.clone());
    let connector = upstream::connector(config.upstream_tls, provider)?;

    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let data_dir = config.data_dir.clone();
    let writer = tokio::task::spawn_blocking(move || record::write_loop(rx, data_dir));

    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let proxy = Proxy::builder()
        .with_listener(listener)
        .with_ca(authority)
        .with_http_connector(connector)
        .with_http_handler(recorder::Recorder::new(first_id, config.max_body_bytes, tx))
        .with_graceful_shutdown(async move {
            let _ = stop_rx.await;
        })
        .build()?;

    Ok(ProxyHandle {
        addr,
        stop: Some(stop_tx),
        proxy: tokio::spawn(proxy.start()),
        writer,
    })
}

impl ProxyHandle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Stops accepting, lets open connections finish (bounded), then waits
    /// until every finished exchange has been written to disk.
    pub async fn shutdown(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if tokio::time::timeout(SHUTDOWN_GRACE, &mut self.proxy)
            .await
            .is_err()
        {
            self.proxy.abort();
            let _ = (&mut self.proxy).await;
        }
        // The writer ends once the last handler/exchange sender is dropped.
        let _ = tokio::time::timeout(SHUTDOWN_GRACE, &mut self.writer).await;
    }
}
