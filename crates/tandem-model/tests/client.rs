use std::{
    convert::Infallible,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tandem_model::{ApiKey, ClientOptions, ModelClient, ModelError, Protocol, prepare};
use tandem_project::{
    Approval, AutonomyLevel, MessageRole, NewProject, NewRule, NewService, OutboundMessage,
    OutboundRequest, Project, Release, RuleEffect, Scenario, Sendable, ServiceLocality, TargetKind,
    Workspace,
};
use tokio::net::TcpListener;

const SYSTEM: &str = "You review HTTP traffic.";
const SECRET: &str = "s3cr3t-Pa55";

/// Temp workspace removed on drop; declare before any `Project`.
struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "tandem-model-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn project(&self) -> Project {
        let mut p = Workspace::open(&self.0)
            .unwrap()
            .create_project(&NewProject {
                name: "model".into(),
                scenario: Scenario::Pentest,
                outbound_level: None,
            })
            .unwrap();
        p.set_autonomy_level(AutonomyLevel::Copilot, None).unwrap();
        p.add_rule(NewRule::new(
            RuleEffect::Allow,
            TargetKind::Domain,
            "example.com",
        ))
        .unwrap();
        p
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn request(service: &str, text: &str) -> OutboundRequest {
    OutboundRequest {
        service: service.into(),
        model: "m-1".into(),
        messages: vec![
            OutboundMessage {
                role: MessageRole::System,
                text: SYSTEM.into(),
            },
            OutboundMessage {
                role: MessageRole::User,
                text: text.into(),
            },
        ],
    }
}

/// Registers a local service at `endpoint` and releases `text` to it.
fn local_sendable(p: &mut Project, endpoint: &str, text: &str) -> Sendable {
    p.add_outbound_service(NewService {
        name: "local".into(),
        endpoint: endpoint.into(),
        locality: ServiceLocality::Local,
    })
    .unwrap();
    let preview = p.preview_outbound(request("local", text)).unwrap();
    match p.release_outbound(preview, Approval::Policy).unwrap() {
        Release::Sent(s) => s,
        Release::Denied { reason, .. } => panic!("local release denied: {reason}"),
    }
}

fn expected_messages(text: &str) -> Value {
    json!([
        {"role": "system", "content": SYSTEM},
        {"role": "user", "content": text},
    ])
}

#[derive(Debug, Clone)]
struct Seen {
    method: String,
    path: String,
    content_type: Option<String>,
    authorization: Option<String>,
    body: Vec<u8>,
}

impl Seen {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }
}

#[derive(Clone)]
struct Reply {
    status: u16,
    body: String,
    headers: Vec<(&'static str, String)>,
    delay: Duration,
}

fn reply(status: u16, body: Value) -> Reply {
    Reply {
        status,
        body: body.to_string(),
        headers: Vec::new(),
        delay: Duration::ZERO,
    }
}

/// A loopback HTTP/1.1 server that records every request and answers with `reply`.
async fn serve(reply: Reply) -> (SocketAddr, Arc<Mutex<Vec<Seen>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let reply = reply.clone();
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| {
                    let reply = reply.clone();
                    let log = Arc::clone(&log);
                    async move {
                        let header = |name: &str| {
                            req.headers()
                                .get(name)
                                .map(|v| v.to_str().unwrap().to_owned())
                        };
                        let mut seen = Seen {
                            method: req.method().to_string(),
                            path: req.uri().to_string(),
                            content_type: header("content-type"),
                            authorization: header("authorization"),
                            body: Vec::new(),
                        };
                        seen.body = req.into_body().collect().await.unwrap().to_bytes().to_vec();
                        log.lock().unwrap().push(seen);
                        tokio::time::sleep(reply.delay).await;
                        let mut response = Response::builder().status(reply.status);
                        for (name, value) in &reply.headers {
                            response = response.header(*name, value);
                        }
                        Ok::<_, Infallible>(
                            response.body(Full::new(Bytes::from(reply.body))).unwrap(),
                        )
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    (addr, seen)
}

fn client() -> ModelClient {
    ModelClient::new(ClientOptions::default()).unwrap()
}

fn only(seen: &Arc<Mutex<Vec<Seen>>>) -> Seen {
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1, "expected exactly one request: {seen:?}");
    seen[0].clone()
}

#[tokio::test]
async fn ollama_chat_round_trip() {
    let (addr, seen) = serve(reply(
        200,
        json!({
            "model": "m-1",
            "message": {"role": "assistant", "content": "looks fine"},
            "done": true,
            "done_reason": "stop",
            "prompt_eval_count": 12,
            "eval_count": 3
        }),
    ))
    .await;
    let root = TempRoot::new();
    let mut p = root.project();
    let sendable = local_sendable(&mut p, &format!("http://{addr}"), "hi");
    let record_id = sendable.record_id().to_owned();

    let completion = client()
        .complete(Protocol::Ollama, sendable, None)
        .await
        .unwrap();
    assert_eq!(completion.record_id, record_id);
    assert_eq!(completion.text, "looks fine");
    assert_eq!(completion.finish.as_deref(), Some("stop"));
    assert_eq!(completion.input_tokens, Some(12));
    assert_eq!(completion.output_tokens, Some(3));

    let seen = only(&seen);
    assert_eq!(seen.method, "POST");
    assert_eq!(seen.path, "/api/chat");
    assert_eq!(seen.content_type.as_deref(), Some("application/json"));
    assert_eq!(seen.authorization, None);
    assert_eq!(
        seen.json(),
        json!({"model": "m-1", "messages": expected_messages("hi"), "stream": false})
    );
}

#[tokio::test]
async fn openai_compatible_chat_round_trip() {
    let (addr, seen) = serve(reply(
        200,
        json!({
            "id": "chatcmpl-1",
            "object": "chat.completion",
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": "ok"},
                "finish_reason": "length"
            }],
            "usage": {"prompt_tokens": 20, "completion_tokens": 2, "total_tokens": 22}
        }),
    ))
    .await;
    let root = TempRoot::new();
    let mut p = root.project();
    let sendable = local_sendable(&mut p, &format!("http://{addr}/v1"), "hi");
    let key = ApiKey::new("sk-test-123").unwrap();

    let completion = client()
        .complete(Protocol::OpenAiCompatible, sendable, Some(&key))
        .await
        .unwrap();
    assert_eq!(completion.text, "ok");
    assert_eq!(completion.finish.as_deref(), Some("length"));
    assert_eq!(completion.input_tokens, Some(20));
    assert_eq!(completion.output_tokens, Some(2));

    let seen = only(&seen);
    assert_eq!(seen.method, "POST");
    assert_eq!(seen.path, "/v1/chat/completions");
    assert_eq!(seen.content_type.as_deref(), Some("application/json"));
    assert_eq!(seen.authorization.as_deref(), Some("Bearer sk-test-123"));
    assert_eq!(
        seen.json(),
        json!({"model": "m-1", "messages": expected_messages("hi"), "stream": false})
    );
}

#[test]
fn endpoint_paths_are_joined_per_protocol() {
    let root = TempRoot::new();
    let mut p = root.project();
    let s = local_sendable(&mut p, "http://127.0.0.1:8000/v1/", "hi");
    assert_eq!(
        prepare(Protocol::OpenAiCompatible, &s).unwrap().url,
        "http://127.0.0.1:8000/v1/chat/completions"
    );
    assert_eq!(
        prepare(Protocol::Ollama, &s).unwrap().url,
        "http://127.0.0.1:8000/v1/api/chat"
    );
}

#[test]
fn endpoints_with_a_query_are_refused() {
    let root = TempRoot::new();
    let mut p = root.project();
    let s = local_sendable(&mut p, "http://127.0.0.1:8000/v1?api-version=1", "hi");
    assert!(matches!(
        prepare(Protocol::OpenAiCompatible, &s),
        Err(ModelError::InvalidEndpoint(_))
    ));
}

#[test]
fn external_request_carries_only_the_released_redacted_text() {
    let root = TempRoot::new();
    let mut p = root.project();
    p.add_outbound_service(NewService {
        name: "cloud".into(),
        endpoint: "https://api.model.test/v1".into(),
        locality: ServiceLocality::External,
    })
    .unwrap();
    let text = format!("GET https://shop.example.com/login?password={SECRET} HTTP/1.1");
    let preview = p.preview_outbound(request("cloud", &text)).unwrap();
    let Release::Sent(sendable) = p
        .release_outbound(preview, Approval::Approve("reviewed".into()))
        .unwrap()
    else {
        panic!("approved release should be sent");
    };

    let wire = prepare(Protocol::OpenAiCompatible, &sendable).unwrap();
    assert_eq!(wire.url, "https://api.model.test/v1/chat/completions");
    let body = String::from_utf8(wire.body.clone()).unwrap();
    assert!(!body.contains(SECRET), "{body}");
    assert!(!body.contains("shop.example.com"), "{body}");
    let sent: Value = serde_json::from_slice(&wire.body).unwrap();
    let released: Vec<Value> = sendable
        .messages()
        .iter()
        .map(|m| json!({"role": m.role.as_str(), "content": m.text}))
        .collect();
    assert_eq!(sent["messages"], Value::Array(released));
}

async fn complete_against(
    protocol: Protocol,
    reply: Reply,
    options: ClientOptions,
) -> (
    Result<tandem_model::Completion, ModelError>,
    Arc<Mutex<Vec<Seen>>>,
) {
    let (addr, seen) = serve(reply).await;
    let root = TempRoot::new();
    let mut p = root.project();
    let sendable = local_sendable(&mut p, &format!("http://{addr}"), "hi");
    let result = ModelClient::new(options)
        .unwrap()
        .complete(protocol, sendable, None)
        .await;
    (result, seen)
}

#[tokio::test]
async fn error_status_reports_the_provider_message() {
    let (result, _) = complete_against(
        Protocol::OpenAiCompatible,
        reply(
            401,
            json!({"error": {"message": "Incorrect API key provided", "type": "invalid_request_error"}}),
        ),
        ClientOptions::default(),
    )
    .await;
    match result {
        Err(ModelError::Status { status, message }) => {
            assert_eq!(status, 401);
            assert_eq!(message, "Incorrect API key provided");
        }
        other => panic!("expected status error, got {other:?}"),
    }

    let (result, _) = complete_against(
        Protocol::Ollama,
        reply(404, json!({"error": "model \"m-1\" not found"})),
        ClientOptions::default(),
    )
    .await;
    match result {
        Err(ModelError::Status { status, message }) => {
            assert_eq!(status, 404);
            assert_eq!(message, "model \"m-1\" not found");
        }
        other => panic!("expected status error, got {other:?}"),
    }
}

#[tokio::test]
async fn provider_error_text_is_truncated() {
    let long = "x".repeat(10_000);
    let (result, _) = complete_against(
        Protocol::Ollama,
        reply(500, json!({"error": long})),
        ClientOptions::default(),
    )
    .await;
    match result {
        Err(ModelError::Status { message, .. }) => {
            assert!(message.chars().count() <= 512, "{}", message.len());
        }
        other => panic!("expected status error, got {other:?}"),
    }
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let mut r = reply(302, json!({}));
    r.headers
        .push(("location", "https://elsewhere.test/api/chat".into()));
    let (result, seen) = complete_against(Protocol::Ollama, r, ClientOptions::default()).await;
    assert!(
        matches!(result, Err(ModelError::Status { status: 302, .. })),
        "{result:?}"
    );
    only(&seen);
}

#[tokio::test]
async fn oversized_response_is_rejected() {
    let big = json!({"message": {"role": "assistant", "content": "y".repeat(4096)}});
    let options = ClientOptions {
        max_response_bytes: 1024,
        ..ClientOptions::default()
    };
    let (result, _) = complete_against(Protocol::Ollama, reply(200, big), options).await;
    assert!(
        matches!(result, Err(ModelError::ResponseTooLarge { limit: 1024 })),
        "{result:?}"
    );
}

#[tokio::test]
async fn slow_service_times_out() {
    let mut r = reply(
        200,
        json!({"message": {"role": "assistant", "content": "late"}}),
    );
    r.delay = Duration::from_secs(5);
    let options = ClientOptions {
        timeout: Duration::from_millis(200),
        ..ClientOptions::default()
    };
    let (result, _) = complete_against(Protocol::Ollama, r, options).await;
    assert!(matches!(result, Err(ModelError::Timeout(_))), "{result:?}");
}

#[tokio::test]
async fn malformed_responses_are_rejected() {
    let cases = [
        (
            Protocol::Ollama,
            Reply {
                body: "not json".into(),
                ..reply(200, json!({}))
            },
        ),
        (Protocol::Ollama, reply(200, json!({"done": true}))),
        (
            Protocol::OpenAiCompatible,
            reply(200, json!({"choices": []})),
        ),
        (
            Protocol::OpenAiCompatible,
            reply(
                200,
                json!({"choices": [{"message": {"role": "assistant", "content": null}}]}),
            ),
        ),
    ];
    for (protocol, r) in cases {
        let body = r.body.clone();
        let (result, _) = complete_against(protocol, r, ClientOptions::default()).await;
        assert!(
            matches!(result, Err(ModelError::InvalidResponse(_))),
            "{protocol:?} {body}: {result:?}"
        );
    }
}

#[tokio::test]
async fn unreachable_service_is_a_transport_error() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let root = TempRoot::new();
    let mut p = root.project();
    let sendable = local_sendable(&mut p, &format!("http://{addr}"), "hi");
    let result = client().complete(Protocol::Ollama, sendable, None).await;
    assert!(
        matches!(result, Err(ModelError::Transport(_))),
        "{result:?}"
    );
}

#[test]
fn api_keys_are_validated_and_never_printed() {
    let key = ApiKey::new("sk-very-secret").unwrap();
    assert!(!format!("{key:?}").contains("very-secret"));
    for bad in ["", "   ", "sk-a\r\nX-Injected: 1", "sk\u{7f}"] {
        assert!(
            matches!(ApiKey::new(bad), Err(ModelError::InvalidKey(_))),
            "{bad:?}"
        );
    }
}

#[test]
fn protocols_parse_from_their_names() {
    for (name, protocol) in [
        ("ollama", Protocol::Ollama),
        ("openai", Protocol::OpenAiCompatible),
    ] {
        assert_eq!(name.parse::<Protocol>().unwrap(), protocol);
        assert_eq!(protocol.as_str(), name);
    }
    assert!("gemini".parse::<Protocol>().is_err());
}
