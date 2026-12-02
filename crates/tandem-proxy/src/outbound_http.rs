//! One released gateway capability permits one request, never redirects or retries.

use std::{sync::Arc, time::Duration};

use bytes::Bytes;
use http_body::Body;
use http_body_util::{BodyExt, Full};
use hudsucker::{
    hyper::{Request, Uri, client::conn::http1, header},
    hyper_util::rt::TokioIo,
    rustls::{ClientConfig, RootCertStore, crypto::aws_lc_rs, pki_types::ServerName},
};
use tandem_project::{HttpCredential, Project, ScanCancellation, SendableHttp};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    task::JoinHandle,
};
use tokio_rustls::TlsConnector;

use crate::ProxyError;

pub struct HttpSendOptions {
    /// Covers DNS, connection, TLS, sending and the entire response.
    pub timeout: Duration,
    /// Exceeding the cap fails the request instead of returning partial data.
    pub max_body_bytes: usize,
}
impl Default for HttpSendOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            max_body_bytes: 1024 * 1024,
        }
    }
}

#[derive(Debug)]
pub struct HttpResponse {
    pub record_id: String,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

trait Transport: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Transport for T {}

// A cancelled future must close its socket, not leave a pooled HTTP driver
// sending a previously queued request or draining an unbounded response.
struct Connection(JoinHandle<()>);
impl Drop for Connection {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn failure(message: impl Into<String>) -> ProxyError {
    ProxyError::InvalidRequest(message.into())
}

/// Consumes a non-cloneable capability; no caller-supplied destination or body.
/// Policy is checked before connection, immediately before sending and while
/// waiting. The approval record reserves bytes even if delivery fails.
pub async fn send_http_outbound(
    project: &Project,
    sendable: SendableHttp,
    options: &HttpSendOptions,
    cancellation: &ScanCancellation,
) -> Result<HttpResponse, ProxyError> {
    send_http_outbound_with_credential(project, sendable, None, options, cancellation).await
}

/// Resolves no account itself: the caller must use this capability's service.
/// Credential text never enters the payload hash, preview or persistence.
pub async fn send_http_outbound_with_credential(
    project: &Project,
    sendable: SendableHttp,
    credential: Option<&str>,
    options: &HttpSendOptions,
    cancellation: &ScanCancellation,
) -> Result<HttpResponse, ProxyError> {
    if sendable
        .request()
        .credential
        .as_ref()
        .is_some_and(HttpCredential::requires_service_key)
        != credential.is_some()
        || credential.is_some_and(|key| {
            key.is_empty() || key.len() > 8192 || key.bytes().any(|b| b < 32 || b == 127)
        })
    {
        return Err(failure("missing, unexpected or invalid service credential"));
    }
    if options.timeout.is_zero()
        || options.timeout > Duration::from_secs(300)
        || options.max_body_bytes == 0
        || options.max_body_bytes > 32 * 1024 * 1024
    {
        return Err(failure("invalid HTTP sender limits"));
    }
    if cancellation.is_cancelled() {
        return Err(failure("HTTP request cancelled"));
    }
    project.validate_http_outbound(&sendable)?;
    let operation = send_one(project, &sendable, credential, options, cancellation);
    tokio::pin!(operation);
    let deadline = tokio::time::sleep(options.timeout);
    tokio::pin!(deadline);
    let mut check = tokio::time::interval(Duration::from_millis(25));
    loop {
        tokio::select! {
            biased;
            _ = check.tick() => {
                if cancellation.is_cancelled() {
                    return Err(failure("HTTP request cancelled"));
                }
                project.validate_http_outbound(&sendable)?;
            }
            _ = &mut deadline => return Err(failure("HTTP request timeout")),
            result = &mut operation => return result,
        }
    }
}

async fn send_one(
    project: &Project,
    sendable: &SendableHttp,
    credential: Option<&str>,
    options: &HttpSendOptions,
    cancellation: &ScanCancellation,
) -> Result<HttpResponse, ProxyError> {
    let payload = sendable.request();
    let mut url = url::Url::parse(&payload.url).map_err(|_| failure("invalid approved URL"))?;
    let mut body = payload.body.clone();
    if let Some(HttpCredential::InteractshSession { secret, .. }) = &payload.credential {
        if payload.method == "GET" {
            url.query_pairs_mut().append_pair("secret", secret);
        } else {
            let mut value: serde_json::Value = serde_json::from_str(&body)
                .map_err(|_| failure("invalid approved Interactsh body"))?;
            value
                .as_object_mut()
                .ok_or_else(|| failure("invalid approved Interactsh body"))?
                .insert(
                    "secret-key".into(),
                    serde_json::Value::String(secret.clone()),
                );
            body = value.to_string();
        }
    }
    if let (Some(HttpCredential::Query(name)), Some(key)) = (&payload.credential, credential) {
        url.query_pairs_mut().append_pair(name, key);
    }
    let uri: Uri = url
        .as_str()
        .parse()
        .map_err(|_| failure("invalid approved URL"))?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| failure("missing URL scheme"))?;
    if !matches!(scheme, "http" | "https") {
        return Err(failure("unsupported approved URL scheme"));
    }
    let authority = uri
        .authority()
        .ok_or_else(|| failure("missing URL authority"))?;
    let host = uri
        .host()
        .ok_or_else(|| failure("missing URL host"))?
        .trim_matches(['[', ']']);
    let port = uri
        .port_u16()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    let stream = TcpStream::connect((host, port)).await?;
    // HTTP is only valid for local services. Recheck the actual resolved peer,
    // not merely a hostname such as localhost that the OS resolver can remap.
    if scheme == "http" && !stream.peer_addr()?.ip().is_loopback() {
        return Err(failure("local HTTP service resolved outside loopback"));
    }
    let transport: Box<dyn Transport> = if scheme == "https" {
        let config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            })
            .with_no_client_auth();
        let name = ServerName::try_from(host.to_owned())
            .map_err(|_| failure("invalid TLS server name"))?;
        Box::new(
            TlsConnector::from(Arc::new(config))
                .connect(name, stream)
                .await?,
        )
    } else {
        Box::new(stream)
    };
    let (mut sender, connection) = http1::Builder::new()
        .max_buf_size(64 * 1024)
        .handshake(TokioIo::new(transport))
        .await
        .map_err(|_| failure("HTTP handshake failed"))?;
    let _connection = Connection(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let mut request = Request::builder()
        .method(payload.method.as_str())
        .uri(uri.path_and_query().map_or("/", |path| path.as_str()))
        .header(header::HOST, authority.as_str())
        .header(header::CONNECTION, "close");
    for (name, value) in &payload.headers {
        request = request.header(name.as_str(), value.as_str());
    }
    if let Some(key) = credential {
        match &payload.credential {
            Some(HttpCredential::Bearer) => {
                request = request.header(header::AUTHORIZATION, format!("Bearer {key}"))
            }
            Some(HttpCredential::Header(name)) => request = request.header(name.as_str(), key),
            Some(HttpCredential::InteractshSession {
                authenticated: true,
                ..
            }) => request = request.header(header::AUTHORIZATION, key),
            _ => {}
        }
    }
    let request = request
        .body(Full::new(Bytes::copy_from_slice(body.as_bytes())))
        .map_err(|_| failure("invalid approved request"))?;
    if cancellation.is_cancelled() {
        return Err(failure("HTTP request cancelled"));
    }
    project.validate_http_outbound(sendable)?;
    let response = sender
        .send_request(request)
        .await
        .map_err(|_| failure("HTTP request failed"))?;
    let (parts, mut body) = response.into_parts();
    if body.size_hint().lower() > options.max_body_bytes as u64 {
        return Err(failure("HTTP response body limit exceeded"));
    }
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| failure("HTTP response body failed"))?;
        if let Some(data) = frame.data_ref() {
            if data.len() > options.max_body_bytes.saturating_sub(bytes.len()) {
                return Err(failure("HTTP response body limit exceeded"));
            }
            bytes.extend_from_slice(data);
        }
    }
    Ok(HttpResponse {
        record_id: sendable.record_id().to_owned(),
        status: parts.status.as_u16(),
        headers: crate::recorder::headers(&parts.headers),
        body: bytes,
    })
}
