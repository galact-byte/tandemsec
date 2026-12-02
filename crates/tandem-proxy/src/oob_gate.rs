//! Run-bound SDK bridge. It cannot choose an endpoint, purpose, or approval.
use crate::{HttpSendOptions, ProxyError, send_http_outbound_with_credential};
use serde_json::{Value, json};
use std::{
    net::{SocketAddr, TcpListener as StdListener},
    time::Duration,
};
use tandem_project::{
    HttpRelease, InteractshOperation, InteractshRequest, OutboundPurpose, Project, ScanCancellation,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::{sleep, timeout},
};

pub struct OobGateConfig {
    pub project: Project,
    pub service: String,
    pub run: String,
    pub token: String,
    pub credential: Option<String>,
    pub cancellation: ScanCancellation,
}

pub struct OobGateHandle {
    addr: SocketAddr,
    stop: ScanCancellation,
    worker: Option<JoinHandle<()>>,
}
impl OobGateHandle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
    pub async fn shutdown(mut self) {
        self.stop.cancel();
        if let Some(worker) = self.worker.take() {
            let _ = worker.await;
        }
    }
}
impl Drop for OobGateHandle {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}
fn denied() -> ProxyError {
    ProxyError::InvalidRequest("OOB request denied or unavailable".into())
}

pub fn start_oob_gate(config: OobGateConfig) -> Result<OobGateHandle, ProxyError> {
    config.project.ensure_active()?;
    if config.token.len() < 32
        || config.token.len() > 256
        || !config.token.bytes().all(|b| b.is_ascii_graphic())
        || config.run.is_empty()
        || config.run.len() > 128
        || !config.project.http_services()?.iter().any(|s| {
            s.name == config.service
                && s.purpose == OutboundPurpose::Oob
                && s.status == tandem_project::ServiceStatus::Active
        })
    {
        return Err(denied());
    }
    let listener = StdListener::bind(("127.0.0.1", 0))?;
    let addr = listener.local_addr()?;
    listener.set_nonblocking(true)?;
    let stop = ScanCancellation::default();
    let stopped = stop.clone();
    // Project owns a non-Sync SQLite connection. A dedicated current-thread
    // runtime serializes this SDK's requests without holding a global DB lock.
    let worker = tokio::task::spawn_blocking(move || {
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        runtime.block_on(async move {
            let Ok(listener) = TcpListener::from_std(listener) else { return };
            let mut project = config.project;
            let credential = config.credential;
            loop {
                if stopped.is_cancelled() || config.cancellation.is_cancelled() { break }
                tokio::select! {
                    _ = sleep(Duration::from_millis(25)) => {},
                    accepted = listener.accept() => {
                        let Ok((stream, peer)) = accepted else { break };
                        if !peer.ip().is_loopback() { continue }
                        let work = serve(stream, &mut project, &config.service, &config.run, &config.token,
                            credential.as_deref(), &config.cancellation);
                        tokio::pin!(work);
                        loop {
                            tokio::select! {
                                _ = &mut work => break,
                                _ = sleep(Duration::from_millis(25)) => {
                                    if stopped.is_cancelled() || config.cancellation.is_cancelled() { break }
                                }
                            }
                        }
                        // Leaving this scope drops the request future before
                        // invalidating any remaining approval below.
                    }
                }
                let _ = project.cancel_http_outbound_run(&config.run);
            }
            let _ = project.cancel_http_outbound_run(&config.run);
        });
    });
    Ok(OobGateHandle {
        addr,
        stop,
        worker: Some(worker),
    })
}

fn input(
    value: &Value,
    service: &str,
    authenticated: bool,
    token: &str,
) -> Result<tandem_project::HttpOutboundRequest, ProxyError> {
    let object = value.as_object().ok_or_else(denied)?;
    if object.keys().any(|k| {
        !matches!(
            k.as_str(),
            "token" | "operation" | "correlation_id" | "secret" | "public_key"
        )
    }) {
        return Err(denied());
    }
    let actual = value["token"].as_str().ok_or_else(denied)?;
    if !crate::scan_gate::authenticates(actual, token) {
        return Err(denied());
    }
    let operation = match value["operation"].as_str() {
        Some("register") => InteractshOperation::Register,
        Some("poll") => InteractshOperation::Poll,
        Some("deregister") => InteractshOperation::Deregister,
        _ => return Err(denied()),
    };
    let text = |key: &str| value[key].as_str().map(str::to_owned).ok_or_else(denied);
    Ok(InteractshRequest {
        service: service.into(),
        operation,
        correlation_id: text("correlation_id")?,
        secret: text("secret")?,
        public_key: match value.get("public_key") {
            None | Some(Value::Null) => None,
            Some(Value::String(key)) => Some(key.clone()),
            _ => return Err(denied()),
        },
        authenticated,
    }
    .into_http()?)
}

async fn serve(
    stream: TcpStream,
    project: &mut Project,
    service: &str,
    run: &str,
    token: &str,
    credential: Option<&str>,
    cancellation: &ScanCancellation,
) -> Result<(), ProxyError> {
    let mut reader = BufReader::new(stream);
    let mut bytes = Vec::new();
    let result = timeout(
        Duration::from_secs(5),
        (&mut reader)
            .take(1024 * 1024 + 1)
            .read_until(b'\n', &mut bytes),
    )
    .await;
    let request = match result {
        Ok(Ok(_)) if bytes.len() <= 1024 * 1024 && bytes.last() == Some(&b'\n') => {
            serde_json::from_slice::<Value>(&bytes)
                .map_err(|_| denied())
                .and_then(|value| input(&value, service, credential.is_some(), token))
        }
        _ => Err(denied()),
    };
    let mut stream = reader.into_inner();
    let result = if let Ok(request) = request {
        let id = project.queue_http_outbound(run, request.clone())?;
        let pending = async {
            loop {
                if cancellation.is_cancelled() {
                    return Err(denied());
                }
                if let Some(approval) = project.http_approval_decision(&id)? {
                    let sendable =
                        match project.release_prepared_http_outbound(&id, request, approval)? {
                            HttpRelease::Sent(sendable) => sendable,
                            HttpRelease::Denied { .. } => return Err(denied()),
                        };
                    let response = send_http_outbound_with_credential(
                        project,
                        sendable,
                        credential,
                        &HttpSendOptions::default(),
                        cancellation,
                    )
                    .await?;
                    let body = String::from_utf8(response.body).map_err(|_| denied())?;
                    return Ok(json!({"status":response.status,"body":body}));
                }
                sleep(Duration::from_millis(50)).await;
            }
        };
        tokio::pin!(pending);
        let mut extra = [0];
        tokio::select! { result = &mut pending => result, _ = stream.read(&mut extra) => Err(denied()) }
    } else {
        Err(denied())
    };
    let response = result.unwrap_or_else(|_| json!({"error":"OOB request denied or unavailable"}));
    timeout(
        Duration::from_secs(5),
        stream.write_all(format!("{response}\n").as_bytes()),
    )
    .await
    .map_err(|_| denied())??;
    Ok(())
}
