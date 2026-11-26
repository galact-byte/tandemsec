//! Sends a recorded (optionally edited) request again and stores the result
//! as a `replay` exchange. Replays are program-sent traffic: they need the
//! `active_scan` grant, and denied ones never reach the target (ADR 0002).

use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hudsucker::{
    hyper::{
        Request,
        header::{self, HeaderName, HeaderValue},
    },
    hyper_util::{client::legacy::Client, rt::TokioExecutor},
    rustls::crypto::aws_lc_rs,
};
use tandem_project::{
    Actor, Decision, ExchangeSource, NewBody, NewExchange, Operation, Project, Target,
};

use crate::{
    BLOCKED_PREFIX, ProxyError, UpstreamTls,
    recorder::{error_chain, headers, unix_ms},
    upstream,
};

const ORIGIN_DETAIL: &str = "tandem-proxy replay";

/// Hop-by-hop or recomputed headers; sending recorded values again would
/// describe the original connection, not this one. `host` follows the URL,
/// which is also what the scope is judged on.
const DROPPED_HEADERS: [&str; 10] = [
    "host",
    "connection",
    "proxy-connection",
    "keep-alive",
    "transfer-encoding",
    "te",
    "trailer",
    "upgrade",
    "proxy-authorization",
    "content-length",
];

/// The request to send. Start from [`ReplayRequest::from_history`] and edit
/// any field; the scope is judged on `url`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl ReplayRequest {
    /// Loads a recorded request. Fails when its body was stored only in part,
    /// because sending the beginning alone would not be the same request.
    pub fn from_history(project: &Project, exchange_id: &str) -> Result<Self, ProxyError> {
        let exchange = project.exchange(exchange_id)?;
        let body = match &exchange.request_body {
            None => Vec::new(),
            Some(stored) => match (&stored.sha256, stored.stored) {
                (Some(sha), Some(kept)) if kept == stored.size => project.read_blob(sha)?,
                (None, _) if stored.size == 0 => Vec::new(),
                (_, kept) => {
                    return Err(ProxyError::InvalidRequest(format!(
                        "request body of exchange {exchange_id} was stored only in part \
                         ({} of {} bytes); supply the full body to replay it",
                        kept.unwrap_or(0),
                        stored.size
                    )));
                }
            },
        };
        Ok(Self {
            method: exchange.method,
            url: exchange.url,
            headers: exchange.request_headers,
            body,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ReplayOptions {
    pub upstream_tls: UpstreamTls,
    /// Storage cap for the response body; the whole body is still read.
    pub max_body_bytes: usize,
    /// Covers connecting, sending and reading the whole response.
    pub timeout: Duration,
    /// Who asked for the replay (a person in the UI, or the AI).
    pub origin: Actor,
}

/// Outcome of a replay that was allowed to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replayed {
    pub exchange_id: String,
    /// `None` when no response arrived; `error` says why.
    pub status: Option<u16>,
    pub error: Option<String>,
}

/// Sends `request` if the project grants `active_scan` for its URL now, and
/// records the exchange either way. A denied replay is recorded with a
/// blocked error and returned as [`ProxyError::Denied`].
pub async fn replay(
    project: &mut Project,
    request: ReplayRequest,
    options: &ReplayOptions,
) -> Result<Replayed, ProxyError> {
    let target = Target::url(&request.url)?;
    let headers: Vec<(String, String)> = request
        .headers
        .into_iter()
        .filter(|(name, _)| !DROPPED_HEADERS.contains(&name.to_ascii_lowercase().as_str()))
        .collect();
    let started_at = unix_ms();
    let mut record = NewExchange {
        source: ExchangeSource::Replay,
        started_at,
        duration_ms: None,
        client_addr: None,
        method: request.method,
        url: request.url,
        http_version: String::new(),
        request_headers: headers,
        request_body: Some(NewBody {
            original_size: request.body.len() as u64,
            bytes: request.body,
        }),
        status: None,
        response_headers: None,
        response_body: None,
        error: None,
        origin: options.origin,
        origin_detail: Some(ORIGIN_DETAIL.to_owned()),
    };

    if let Decision::Deny(reason) =
        project.check_scope(&target, Operation::ActiveScan, started_at)?
    {
        let reason = format!("{reason:?}");
        record.error = Some(format!(
            "{BLOCKED_PREFIX}: outside authorized scope ({reason})"
        ));
        let recorded = project.record_exchange(record)?;
        return Err(ProxyError::Denied {
            exchange_id: recorded.id,
            reason,
        });
    }

    let http_request = build_request(&record)?;
    let client = Client::builder(TokioExecutor::new()).build(upstream::connector(
        options.upstream_tls,
        aws_lc_rs::default_provider(),
    )?);
    let started = Instant::now();
    let sent = tokio::time::timeout(options.timeout, async {
        let response = client
            .request(http_request)
            .await
            .map_err(|e| error_chain(&e))?;
        let (parts, mut body) = response.into_parts();
        let mut captured = Vec::new();
        let mut size = 0u64;
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|e| error_chain(&e))?;
            if let Some(data) = frame.data_ref() {
                size += data.len() as u64;
                let room = options.max_body_bytes.saturating_sub(captured.len());
                captured.extend_from_slice(&data[..data.len().min(room)]);
            }
        }
        Ok::<_, String>((parts, captured, size))
    })
    .await
    .unwrap_or_else(|_| Err(format!("no complete response within {:?}", options.timeout)));
    record.duration_ms = Some(i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX));

    match sent {
        Ok((parts, captured, size)) => {
            record.http_version = format!("{:?}", parts.version);
            record.status = Some(parts.status.as_u16());
            record.response_headers = Some(headers(&parts.headers));
            record.response_body = Some(NewBody {
                bytes: captured,
                original_size: size,
            });
        }
        Err(error) => record.error = Some(error),
    }
    let status = record.status;
    let error = record.error.clone();
    let recorded = project.record_exchange(record)?;
    Ok(Replayed {
        exchange_id: recorded.id,
        status,
        error,
    })
}

fn build_request(record: &NewExchange) -> Result<Request<Full<Bytes>>, ProxyError> {
    let invalid =
        |what: &str, value: &str| ProxyError::InvalidRequest(format!("invalid {what}: {value:?}"));
    let mut builder = Request::builder()
        .method(record.method.as_str())
        .uri(record.url.as_str());
    for (name, value) in &record.request_headers {
        let name =
            HeaderName::from_bytes(name.as_bytes()).map_err(|_| invalid("header name", name))?;
        let value = HeaderValue::from_str(value).map_err(|_| invalid("header value", value))?;
        builder = builder.header(name, value);
    }
    let body = record
        .request_body
        .as_ref()
        .map_or_else(Bytes::new, |b| Bytes::from(b.bytes.clone()));
    if !body.is_empty() {
        builder = builder.header(header::CONTENT_LENGTH, body.len());
    }
    builder
        .body(Full::new(body))
        .map_err(|e| ProxyError::InvalidRequest(format!("{} {}: {e}", record.method, record.url)))
}
