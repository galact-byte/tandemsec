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
    Approval, AutonomyLevel, MessageRole, ModelProtocol, NewProject, NewRule, NewService,
    OutboundMessage, OutboundRequest, Project, RedactionKey, Release, RuleEffect, Scenario,
    Sendable, ServiceLocality, TargetKind, Workspace,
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
        protocol: ModelProtocol::Ollama,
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
    api_key: Option<String>,
    anthropic_version: Option<String>,
    accept: Option<String>,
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
                            api_key: header("x-api-key"),
                            anthropic_version: header("anthropic-version"),
                            accept: header("accept"),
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
    p.unlock_redaction(RedactionKey::generate().unwrap())
        .unwrap();
    p.add_outbound_service(NewService {
        name: "cloud".into(),
        endpoint: "https://api.model.test/v1".into(),
        locality: ServiceLocality::External,
        protocol: ModelProtocol::OpenAi,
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
        ("anthropic", Protocol::Anthropic),
    ] {
        assert_eq!(name.parse::<Protocol>().unwrap(), protocol);
        assert_eq!(protocol.as_str(), name);
    }
    assert!("gemini".parse::<Protocol>().is_err());
}

#[tokio::test]
async fn anthropic_messages_round_trip() {
    let (addr, seen) = serve(reply(
        200,
        json!({
            "id": "msg_1",
            "type": "message",
            "role": "assistant",
            "content": [
                {"type": "text", "text": "looks"},
                {"type": "text", "text": " fine"}
            ],
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 25, "output_tokens": 4}
        }),
    ))
    .await;
    let root = TempRoot::new();
    let mut p = root.project();
    let sendable = local_sendable(&mut p, &format!("http://{addr}"), "hi");
    let key = ApiKey::new("sk-ant-test").unwrap();

    let completion = client()
        .complete(Protocol::Anthropic, sendable, Some(&key))
        .await
        .unwrap();
    assert_eq!(completion.text, "looks fine");
    assert_eq!(completion.finish.as_deref(), Some("end_turn"));
    assert_eq!(completion.input_tokens, Some(25));
    assert_eq!(completion.output_tokens, Some(4));

    let seen = only(&seen);
    assert_eq!(seen.method, "POST");
    assert_eq!(seen.path, "/v1/messages");
    assert_eq!(seen.content_type.as_deref(), Some("application/json"));
    assert_eq!(seen.authorization, None);
    assert_eq!(seen.api_key.as_deref(), Some("sk-ant-test"));
    assert_eq!(seen.anthropic_version.as_deref(), Some("2023-06-01"));
    assert_eq!(
        seen.json(),
        json!({
            "model": "m-1",
            "max_tokens": 4096,
            "system": SYSTEM,
            "messages": [{"role": "user", "content": "hi"}],
            "stream": false
        })
    );
}

#[tokio::test]
async fn anthropic_errors_and_malformed_replies() {
    let (result, _) = complete_against(
        Protocol::Anthropic,
        reply(
            400,
            json!({"type": "error", "error": {"type": "invalid_request_error", "message": "max_tokens: required"}}),
        ),
        ClientOptions::default(),
    )
    .await;
    match result {
        Err(ModelError::Status { status, message }) => {
            assert_eq!(status, 400);
            assert_eq!(message, "max_tokens: required");
        }
        other => panic!("expected status error, got {other:?}"),
    }
    for body in [
        json!({"content": []}),
        json!({"content": [{"type": "tool_use", "id": "t", "name": "x", "input": {}}]}),
        json!({"stop_reason": "end_turn"}),
    ] {
        let (result, _) = complete_against(
            Protocol::Anthropic,
            reply(200, body.clone()),
            ClientOptions::default(),
        )
        .await;
        assert!(
            matches!(result, Err(ModelError::InvalidResponse(_))),
            "{body}: {result:?}"
        );
    }
}

#[test]
fn anthropic_request_moves_system_text_out_of_messages() {
    let root = TempRoot::new();
    let mut p = root.project();
    let s = local_sendable(&mut p, "http://127.0.0.1:9/", "hi");
    let wire = prepare(Protocol::Anthropic, &s).unwrap();
    assert_eq!(wire.url, "http://127.0.0.1:9/v1/messages");
    let body: Value = serde_json::from_slice(&wire.body).unwrap();
    assert_eq!(body["system"], SYSTEM);
    assert_eq!(body["messages"], json!([{"role": "user", "content": "hi"}]));
}

fn stream_reply(body: &str) -> Reply {
    Reply {
        body: body.to_owned(),
        headers: vec![("content-type", "text/event-stream".into())],
        ..reply(200, json!({}))
    }
}

type Streamed = (
    Result<tandem_model::Completion, ModelError>,
    Vec<String>,
    Arc<Mutex<Vec<Seen>>>,
);

/// Streams `reply` back; returns the result, every text delta in order, and the requests.
async fn stream_against(protocol: Protocol, reply: Reply, options: ClientOptions) -> Streamed {
    let (addr, seen) = serve(reply).await;
    let root = TempRoot::new();
    let mut p = root.project();
    let sendable = local_sendable(&mut p, &format!("http://{addr}"), "hi");
    let mut deltas = Vec::new();
    let result = ModelClient::new(options)
        .unwrap()
        .complete_streaming(protocol, sendable, None, |t: &str| {
            deltas.push(t.to_owned())
        })
        .await;
    (result, deltas, seen)
}

#[tokio::test]
async fn openai_compatible_stream_round_trip() {
    let body = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"\"}}]}\n\n",
        ": keep-alive\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hel\"}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"lo\"},\"finish_reason\":null}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
        "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":9,\"completion_tokens\":2}}\n\n",
        "data: [DONE]\n\n",
    );
    let (result, deltas, seen) = stream_against(
        Protocol::OpenAiCompatible,
        stream_reply(body),
        ClientOptions::default(),
    )
    .await;
    let completion = result.unwrap();
    assert_eq!(deltas, ["Hel", "lo"]);
    assert_eq!(completion.text, "Hello");
    assert_eq!(completion.finish.as_deref(), Some("stop"));
    assert_eq!(completion.input_tokens, Some(9));
    assert_eq!(completion.output_tokens, Some(2));

    let seen = only(&seen);
    assert_eq!(seen.path, "/chat/completions");
    assert_eq!(seen.accept.as_deref(), Some("text/event-stream"));
    assert_eq!(
        seen.json(),
        json!({
            "model": "m-1",
            "messages": expected_messages("hi"),
            "stream": true,
            "stream_options": {"include_usage": true}
        })
    );
}

#[tokio::test]
async fn anthropic_stream_round_trip() {
    let body = concat!(
        "event: message_start\r\n",
        "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"content\":[],\"usage\":{\"input_tokens\":25,\"output_tokens\":1}}}\r\n\r\n",
        "event: content_block_start\r\n",
        "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\r\n\r\n",
        "event: ping\r\n",
        "data: {\"type\":\"ping\"}\r\n\r\n",
        "event: content_block_delta\r\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hello\"}}\r\n\r\n",
        "event: content_block_delta\r\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"!\"}}\r\n\r\n",
        "event: content_block_stop\r\n",
        "data: {\"type\":\"content_block_stop\",\"index\":0}\r\n\r\n",
        "event: message_delta\r\n",
        "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":15}}\r\n\r\n",
        "event: message_stop\r\n",
        "data: {\"type\":\"message_stop\"}\r\n\r\n",
    );
    let (result, deltas, seen) = stream_against(
        Protocol::Anthropic,
        stream_reply(body),
        ClientOptions::default(),
    )
    .await;
    let completion = result.unwrap();
    assert_eq!(deltas, ["Hello", "!"]);
    assert_eq!(completion.text, "Hello!");
    assert_eq!(completion.finish.as_deref(), Some("end_turn"));
    assert_eq!(completion.input_tokens, Some(25));
    assert_eq!(completion.output_tokens, Some(15));

    let seen = only(&seen);
    assert_eq!(seen.path, "/v1/messages");
    assert_eq!(seen.accept.as_deref(), Some("text/event-stream"));
    assert_eq!(seen.json()["stream"], true);
}

#[tokio::test]
async fn ollama_stream_round_trip() {
    let body = concat!(
        "{\"model\":\"m-1\",\"message\":{\"role\":\"assistant\",\"content\":\"Hi\"},\"done\":false}\n",
        "{\"model\":\"m-1\",\"message\":{\"role\":\"assistant\",\"content\":\" there\"},\"done\":false}\n",
        "{\"model\":\"m-1\",\"message\":{\"role\":\"assistant\",\"content\":\"\"},\"done\":true,\"done_reason\":\"stop\",\"prompt_eval_count\":7,\"eval_count\":2}\n",
    );
    let (result, deltas, seen) = stream_against(
        Protocol::Ollama,
        stream_reply(body),
        ClientOptions::default(),
    )
    .await;
    let completion = result.unwrap();
    assert_eq!(deltas, ["Hi", " there"]);
    assert_eq!(completion.text, "Hi there");
    assert_eq!(completion.finish.as_deref(), Some("stop"));
    assert_eq!(completion.input_tokens, Some(7));
    assert_eq!(completion.output_tokens, Some(2));

    let seen = only(&seen);
    assert_eq!(seen.path, "/api/chat");
    assert_eq!(seen.accept.as_deref(), Some("application/x-ndjson"));
    assert_eq!(
        seen.json(),
        json!({"model": "m-1", "messages": expected_messages("hi"), "stream": true})
    );
}

#[tokio::test]
async fn truncated_streams_are_rejected() {
    let cases = [
        (
            Protocol::OpenAiCompatible,
            "data: {\"choices\":[{\"delta\":{\"content\":\"Hel\"}}]}\n\n",
        ),
        (
            Protocol::Anthropic,
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hel\"}}\n\n",
        ),
        (
            Protocol::Ollama,
            "{\"message\":{\"role\":\"assistant\",\"content\":\"Hel\"},\"done\":false}\n",
        ),
    ];
    for (protocol, body) in cases {
        let (result, _, _) =
            stream_against(protocol, stream_reply(body), ClientOptions::default()).await;
        assert!(
            matches!(result, Err(ModelError::InvalidResponse(_))),
            "{protocol:?}: {result:?}"
        );
    }
}

#[tokio::test]
async fn errors_inside_a_stream_are_reported() {
    let cases = [
        (
            Protocol::Anthropic,
            "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}\n\n",
            "Overloaded",
        ),
        (
            Protocol::OpenAiCompatible,
            "data: {\"error\":{\"message\":\"context too long\"}}\n\n",
            "context too long",
        ),
        (
            Protocol::Ollama,
            "{\"error\":\"model crashed\"}\n",
            "model crashed",
        ),
    ];
    for (protocol, body, expected) in cases {
        let (result, _, _) =
            stream_against(protocol, stream_reply(body), ClientOptions::default()).await;
        match result {
            Err(ModelError::Provider(message)) => assert_eq!(message, expected),
            other => panic!("{protocol:?}: expected provider error, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn stream_with_an_error_status_reports_the_provider_message() {
    let (result, deltas, _) = stream_against(
        Protocol::Anthropic,
        reply(
            401,
            json!({"type": "error", "error": {"type": "authentication_error", "message": "invalid x-api-key"}}),
        ),
        ClientOptions::default(),
    )
    .await;
    assert!(deltas.is_empty());
    match result {
        Err(ModelError::Status { status, message }) => {
            assert_eq!(status, 401);
            assert_eq!(message, "invalid x-api-key");
        }
        other => panic!("expected status error, got {other:?}"),
    }
}

#[tokio::test]
async fn oversized_stream_is_rejected() {
    let chunk = "data: {\"choices\":[{\"delta\":{\"content\":\"yyyyyyyyyyyyyyyyyyyy\"}}]}\n\n";
    let options = ClientOptions {
        max_response_bytes: 1024,
        ..ClientOptions::default()
    };
    let (result, _, _) = stream_against(
        Protocol::OpenAiCompatible,
        stream_reply(&chunk.repeat(100)),
        options,
    )
    .await;
    assert!(
        matches!(result, Err(ModelError::ResponseTooLarge { limit: 1024 })),
        "{result:?}"
    );
}

#[tokio::test]
async fn malformed_stream_events_are_rejected() {
    for (protocol, body) in [
        (Protocol::OpenAiCompatible, "data: {not json\n\n"),
        (Protocol::Anthropic, "data: [1, 2\n\n"),
        (Protocol::Ollama, "{\"message\":\n"),
    ] {
        let (result, _, _) =
            stream_against(protocol, stream_reply(body), ClientOptions::default()).await;
        assert!(
            matches!(result, Err(ModelError::InvalidResponse(_))),
            "{protocol:?}: {result:?}"
        );
    }
}

#[tokio::test]
async fn either_end_marker_completes_a_stream() {
    let cases = [
        (
            Protocol::OpenAiCompatible,
            "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\n",
        ),
        (
            Protocol::OpenAiCompatible,
            "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\ndata: [DONE]\n\n",
        ),
        (
            Protocol::Ollama,
            "{\"message\":{\"role\":\"assistant\",\"content\":\"ok\"},\"done\":true}",
        ),
    ];
    for (protocol, body) in cases {
        let (result, deltas, _) =
            stream_against(protocol, stream_reply(body), ClientOptions::default()).await;
        assert_eq!(result.unwrap().text, "ok", "{protocol:?}: {body}");
        assert_eq!(deltas, ["ok"]);
    }
}

#[test]
fn service_protocols_map_to_wire_formats() {
    assert_eq!(Protocol::from(ModelProtocol::Ollama), Protocol::Ollama);
    assert_eq!(
        Protocol::from(ModelProtocol::OpenAi),
        Protocol::OpenAiCompatible
    );
    assert_eq!(
        Protocol::from(ModelProtocol::Anthropic),
        Protocol::Anthropic
    );
}
