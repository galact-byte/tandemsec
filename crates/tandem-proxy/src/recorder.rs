//! hudsucker handler that copies each exchange into a record while the
//! bodies stream through unchanged.

use std::{
    pin::Pin,
    sync::{Arc, Mutex, PoisonError, RwLock},
    task::{Context, Poll},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::BodyExt;
use hudsucker::{
    Body, HttpContext, HttpHandler, RequestOrResponse,
    hyper::{HeaderMap, Method, Request, Response, StatusCode, header},
    hyper_util::client::legacy::Error as ClientError,
};
use tandem_project::{Decision, Operation, ScopeSnapshot, Target};
use tokio::sync::mpsc::UnboundedSender;

use crate::{
    OutOfScope,
    record::{CapturedBody, Finished},
};

pub(crate) const BLOCKED_PREFIX: &str = "blocked by tandem-proxy";

#[derive(Clone)]
pub(crate) struct Recorder {
    shared: Arc<Shared>,
    current: Option<Arc<Exchange>>,
}

struct Shared {
    max_body_bytes: usize,
    scope: Arc<RwLock<ScopeSnapshot>>,
    operation: Operation,
    out_of_scope: OutOfScope,
    tx: UnboundedSender<Finished>,
}

impl Recorder {
    pub(crate) fn new(
        max_body_bytes: usize,
        scope: Arc<RwLock<ScopeSnapshot>>,
        operation: Operation,
        out_of_scope: OutOfScope,
        tx: UnboundedSender<Finished>,
    ) -> Self {
        Self {
            shared: Arc::new(Shared {
                max_body_bytes,
                scope,
                operation,
                out_of_scope,
                tx,
            }),
            current: None,
        }
    }

    /// Scope decision for a request URL under the client's operation; `None`
    /// means allowed.
    /// Unparseable URLs and failed checks count as denied (ADR 0002).
    fn denial(&self, url: &str, now_ms: i64) -> Option<String> {
        let target = match Target::url(url) {
            Ok(t) => t,
            Err(e) => return Some(format!("target not checkable: {e}")),
        };
        let scope = self
            .shared
            .scope
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        match scope.check(&target, self.shared.operation, now_ms) {
            Ok(Decision::Allow { .. }) => None,
            Ok(Decision::Deny(reason)) => Some(format!("{reason:?}")),
            Err(e) => Some(format!("scope check failed: {e}")),
        }
    }
}

impl HttpHandler for Recorder {
    async fn handle_request(&mut self, ctx: &HttpContext, req: Request<Body>) -> RequestOrResponse {
        self.current = None;
        // CONNECT only opens the tunnel; the requests inside are recorded.
        if req.method() == Method::CONNECT {
            return req.into();
        }
        let record = Finished {
            started_at_ms: unix_ms(),
            client_addr: ctx.client_addr.to_string(),
            method: req.method().to_string(),
            url: req.uri().to_string(),
            http_version: format!("{:?}", req.version()),
            request_headers: headers(req.headers()),
            ..Finished::default()
        };
        if self.shared.out_of_scope == OutOfScope::Block
            && let Some(reason) = self.denial(&record.url, record.started_at_ms)
        {
            // Not forwarded: the request body is never read, so only headers are kept.
            let _ = self.shared.tx.send(Finished {
                error: Some(format!(
                    "{BLOCKED_PREFIX}: outside authorized scope ({reason})"
                )),
                ..record
            });
            return blocked_response().into();
        }
        let exchange = Arc::new(Exchange {
            started: Instant::now(),
            state: Mutex::new(State { record }),
            tx: self.shared.tx.clone(),
        });
        self.current = Some(Arc::clone(&exchange));
        let limit = self.shared.max_body_bytes;
        req.map(|body| Tee::new(body, Side::Request, exchange, limit).into_body())
            .into()
    }

    async fn handle_response(&mut self, _ctx: &HttpContext, res: Response<Body>) -> Response<Body> {
        let Some(exchange) = self.current.take() else {
            return res;
        };
        {
            let mut state = exchange.lock();
            state.record.status = Some(res.status().as_u16());
            state.record.response_headers = Some(headers(res.headers()));
        }
        let limit = self.shared.max_body_bytes;
        res.map(|body| Tee::new(body, Side::Response, exchange, limit).into_body())
    }

    async fn handle_error(&mut self, _ctx: &HttpContext, err: ClientError) -> Response<Body> {
        if let Some(exchange) = self.current.take() {
            exchange.lock().record.error = Some(error_chain(&err));
        }
        Response::builder()
            .status(StatusCode::BAD_GATEWAY)
            .body(Body::empty())
            .unwrap_or_else(|_| Response::new(Body::empty()))
    }
}

/// Shared by the handler and both body tees; the record is emitted when the
/// last of them is dropped, i.e. after both bodies finished streaming.
struct Exchange {
    started: Instant,
    state: Mutex<State>,
    tx: UnboundedSender<Finished>,
}

#[derive(Default)]
struct State {
    record: Finished,
}

impl Exchange {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Exchange {
    fn drop(&mut self) {
        let state = std::mem::take(self.state.get_mut().unwrap_or_else(PoisonError::into_inner));
        let mut record = state.record;
        record.duration_ms = i64::try_from(self.started.elapsed().as_millis()).unwrap_or(i64::MAX);
        // Send fails only after shutdown dropped the writer; nothing to store then.
        let _ = self.tx.send(record);
    }
}

#[derive(Clone, Copy)]
enum Side {
    Request,
    Response,
}

struct Tee {
    inner: Body,
    side: Side,
    exchange: Arc<Exchange>,
    limit: usize,
    captured: Vec<u8>,
    size: u64,
    finished: bool,
}

impl Tee {
    fn new(inner: Body, side: Side, exchange: Arc<Exchange>, limit: usize) -> Self {
        Self {
            inner,
            side,
            exchange,
            limit,
            captured: Vec::new(),
            size: 0,
            finished: false,
        }
    }

    fn into_body(self) -> Body {
        Body::from(self.boxed())
    }

    fn finish(&mut self, complete: bool) {
        if std::mem::replace(&mut self.finished, true) {
            return;
        }
        let body = Some(CapturedBody {
            bytes: std::mem::take(&mut self.captured),
            size: self.size,
            complete,
        });
        let mut state = self.exchange.lock();
        match self.side {
            Side::Request => state.record.request_body = body,
            Side::Response => state.record.response_body = body,
        }
    }
}

impl HttpBody for Tee {
    type Data = Bytes;
    type Error = hudsucker::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = &mut *self;
        let polled = Pin::new(&mut this.inner).poll_frame(cx);
        match &polled {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    this.size += data.len() as u64;
                    let room = this.limit.saturating_sub(this.captured.len());
                    this.captured
                        .extend_from_slice(&data[..data.len().min(room)]);
                }
                if this.inner.is_end_stream() {
                    this.finish(true);
                }
            }
            Poll::Ready(Some(Err(_))) => this.finish(false),
            Poll::Ready(None) => this.finish(true),
            Poll::Pending => {}
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for Tee {
    fn drop(&mut self) {
        // Empty bodies may never be polled; they are complete by definition.
        let complete = self.inner.is_end_stream();
        self.finish(complete);
    }
}

pub(crate) fn headers(map: &HeaderMap) -> Vec<(String, String)> {
    map.iter()
        .map(|(k, v)| {
            (
                k.as_str().to_owned(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect()
}

fn blocked_response() -> Response<Body> {
    Response::builder()
        .status(StatusCode::FORBIDDEN)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from(format!(
            "{BLOCKED_PREFIX}: target is outside the project's authorized scope
"
        )))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

pub(crate) fn error_chain(err: &dyn std::error::Error) -> String {
    let mut text = err.to_string();
    let mut source = err.source();
    while let Some(e) = source {
        text.push_str(": ");
        text.push_str(&e.to_string());
        source = e.source();
    }
    text
}

pub(crate) fn unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}
