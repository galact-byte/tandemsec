//! Hands finished exchanges to the project database (history, bodies, scope mark).

use tandem_project::{Actor, ExchangeSource, NewBody, NewExchange, Project};
use tokio::sync::mpsc::UnboundedReceiver;

pub(crate) const ORIGIN_DETAIL: &str = "tandem-proxy";

/// A body as seen by the proxy: `bytes` holds at most the storage cap.
pub(crate) struct CapturedBody {
    pub bytes: Vec<u8>,
    pub size: u64,
    /// False when the stream was cut off or failed before its end.
    pub complete: bool,
}

#[derive(Default)]
pub(crate) struct Finished {
    pub started_at_ms: i64,
    pub duration_ms: i64,
    pub client_addr: String,
    pub method: String,
    pub url: String,
    pub http_version: String,
    pub request_headers: Vec<(String, String)>,
    pub request_body: Option<CapturedBody>,
    pub status: Option<u16>,
    pub response_headers: Option<Vec<(String, String)>>,
    pub response_body: Option<CapturedBody>,
    pub error: Option<String>,
}

impl Finished {
    fn into_new_exchange(self, source: ExchangeSource, origin_detail: &str) -> NewExchange {
        let mut error = self.error;
        for (side, body) in [
            ("request", &self.request_body),
            ("response", &self.response_body),
        ] {
            if body.as_ref().is_some_and(|b| !b.complete) && error.is_none() {
                error = Some(format!("{side} body ended before completion"));
            }
        }
        let body = |b: CapturedBody| NewBody {
            bytes: b.bytes,
            original_size: b.size,
        };
        NewExchange {
            source,
            started_at: self.started_at_ms,
            duration_ms: Some(self.duration_ms),
            client_addr: Some(self.client_addr),
            method: self.method,
            url: self.url,
            http_version: self.http_version,
            request_headers: self.request_headers,
            request_body: self.request_body.map(body),
            status: self.status,
            response_headers: self.response_headers,
            response_body: self.response_body.map(body),
            error,
            origin: Actor::Tool,
            origin_detail: Some(origin_detail.to_owned()),
        }
    }
}

/// Blocking writer loop; ends when every sender (handlers, exchanges) is gone.
pub(crate) fn write_loop(
    mut rx: UnboundedReceiver<Finished>,
    mut project: Project,
    source: ExchangeSource,
    origin_detail: String,
    operation: tandem_project::Operation,
) {
    while let Some(finished) = rx.blocking_recv() {
        // A failed write must not take the proxy down; the traffic itself is
        // unaffected. The audit log (M1) will surface this instead of stderr.
        if let Err(e) = project.record_exchange_for_operation(
            finished.into_new_exchange(source, &origin_detail),
            operation,
        ) {
            eprintln!("tandem-proxy: failed to store exchange: {e}");
        }
    }
}
