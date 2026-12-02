//! Intercepting HTTP(S) proxy: local CA, HTTP/1.1 + HTTP/2 interception,
//! exchange history stored in the project database with its scope mark, and
//! replay of recorded requests.

mod ca;
mod oob_gate;
mod outbound_http;
mod raw_probe;
mod record;
mod recorder;
mod replay;
mod scan_gate;
mod upstream;

use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, PoisonError, RwLock},
    time::Duration,
};

use hudsucker::{Proxy, certificate_authority::RcgenAuthority, rustls::crypto::aws_lc_rs};
use tandem_project::{ExchangeSource, Operation, Project, ScopeSnapshot};
use tokio::{net::TcpListener, sync::oneshot, task::JoinHandle};

pub use ca::{LocalCa, android_cert_name};
pub use oob_gate::{OobGateConfig, OobGateHandle, start_oob_gate};
pub use outbound_http::{
    HttpResponse, HttpSendOptions, send_http_outbound, send_http_outbound_with_credential,
};
pub use replay::{ReplayOptions, ReplayRequest, Replayed, replay};
pub use scan_gate::{ScanGateConfig, ScanGateHandle, start_scan_gate};
pub use upstream::UpstreamTls;

/// Prefix of the error stored for (and the body returned to) blocked requests.
pub const BLOCKED_PREFIX: &str = recorder::BLOCKED_PREFIX;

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
    #[error("project error: {0}")]
    Project(#[from] tandem_project::Error),
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    /// The request was not sent; the attempt is recorded as `exchange_id`.
    #[error("not sent, outside authorized scope ({reason}); recorded as {exchange_id}")]
    Denied { exchange_id: String, reason: String },
}

/// Who sends traffic through the proxy. It decides which grant blocking checks
/// and how exchanges are labelled, so a scanner cannot ride on a grant meant
/// for a person browsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Client {
    /// A person's browser or app: passive scope, recorded as proxy traffic.
    Browser,
    /// A scanner started by tandemsec, named here: active-scan scope,
    /// recorded as tool traffic.
    Tool(String),
    /// A POC/brute profile: require exploit scope for every proxied request.
    ToolExploit(String),
}

impl Client {
    fn source(&self) -> ExchangeSource {
        match self {
            Self::Browser => ExchangeSource::Proxy,
            Self::Tool(_) | Self::ToolExploit(_) => ExchangeSource::Tool,
        }
    }

    fn operation(&self) -> Operation {
        if matches!(self, Self::ToolExploit(_)) {
            Operation::Exploit
        } else {
            self.source().scope_operation()
        }
    }

    fn origin_detail(&self) -> String {
        match self {
            Self::Browser => record::ORIGIN_DETAIL.to_owned(),
            Self::Tool(name) | Self::ToolExploit(name) => name.clone(),
        }
    }
}

/// What happens to requests outside the scope of the client's operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutOfScope {
    /// Forward and record; the history marks the exchange as out of scope.
    Mark,
    /// Answer 403 without contacting the target; the attempt is still recorded.
    Block,
}

pub struct ProxyConfig {
    /// Already-bound listener, so callers control the address (127.0.0.1 only).
    pub listener: std::net::TcpListener,
    /// Receives every exchange; must not be archived.
    pub project: Project,
    pub ca: LocalCa,
    pub client: Client,
    pub out_of_scope: OutOfScope,
    pub upstream_tls: UpstreamTls,
    /// Per-body storage cap; traffic beyond it still flows to the client.
    pub max_body_bytes: usize,
}

pub struct ProxyHandle {
    addr: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    proxy: JoinHandle<Result<(), hudsucker::Error>>,
    writer: JoinHandle<()>,
    scope: Arc<RwLock<ScopeSnapshot>>,
}

pub async fn start(config: ProxyConfig) -> Result<ProxyHandle, ProxyError> {
    // Fails for archived projects, so nothing starts that could not be stored.
    config.project.ensure_active()?;
    let scope = Arc::new(RwLock::new(config.project.scope_snapshot()?));

    config.listener.set_nonblocking(true)?;
    let listener = TcpListener::from_std(config.listener)?;
    let addr = listener.local_addr()?;

    let provider = aws_lc_rs::default_provider();
    let authority = RcgenAuthority::new(config.ca.issuer()?, LEAF_CACHE_SIZE, provider.clone());
    let connector = upstream::connector(config.upstream_tls, provider)?;

    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let project = config.project;
    let (source, origin_detail) = (config.client.source(), config.client.origin_detail());
    let operation = config.client.operation();
    let writer = tokio::task::spawn_blocking(move || {
        record::write_loop(rx, project, source, origin_detail, operation)
    });

    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let proxy = Proxy::builder()
        .with_listener(listener)
        .with_ca(authority)
        .with_http_connector(connector)
        .with_http_handler(recorder::Recorder::new(
            config.max_body_bytes,
            Arc::clone(&scope),
            config.client.operation(),
            config.out_of_scope,
            tx,
        ))
        .with_graceful_shutdown(async move {
            let _ = stop_rx.await;
        })
        .build()?;

    Ok(ProxyHandle {
        addr,
        stop: Some(stop_tx),
        proxy: tokio::spawn(proxy.start()),
        writer,
        scope,
    })
}

impl ProxyHandle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Applies changed rules to blocking. Take the snapshot from the same
    /// project after the change; the stored scope mark is always judged by
    /// the database at write time and needs no refresh.
    pub fn set_scope(&self, snapshot: ScopeSnapshot) {
        *self.scope.write().unwrap_or_else(PoisonError::into_inner) = snapshot;
    }

    /// Stops accepting, lets open connections finish (bounded), then waits
    /// until every finished exchange has been written to the project.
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
