//! Model clients for the Copilot.
//!
//! The only thing a client can send is a [`Sendable`], which only the
//! outbound gateway (`Project::release_outbound`) can produce. The request
//! body is built from exactly the released messages, so what goes on the wire
//! is what the human previewed and the gateway recorded. Each `Sendable` is
//! consumed by one send. See ADR 0007.

use std::{fmt, str::FromStr, sync::Arc, time::Duration};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, header};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use rustls::{ClientConfig, RootCertStore, crypto::aws_lc_rs};
use serde_json::{Value, json};
use tandem_project::Sendable;
use url::Url;

/// Upper bound on the provider error text kept in [`ModelError::Status`].
const MAX_ERROR_CHARS: usize = 500;

/// Wire format spoken by a model service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// Ollama's native `POST /api/chat`.
    Ollama,
    /// `POST /chat/completions` as served by OpenAI and compatible servers
    /// (vLLM, LM Studio, llama.cpp, most hosted gateways).
    OpenAiCompatible,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ollama => "ollama",
            Self::OpenAiCompatible => "openai",
        }
    }

    fn path(self) -> &'static str {
        match self {
            Self::Ollama => "api/chat",
            Self::OpenAiCompatible => "chat/completions",
        }
    }
}

impl FromStr for Protocol {
    type Err = ModelError;

    fn from_str(s: &str) -> Result<Self, ModelError> {
        match s {
            "ollama" => Ok(Self::Ollama),
            "openai" => Ok(Self::OpenAiCompatible),
            other => Err(ModelError::UnknownProtocol(other.to_owned())),
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An API key that is safe to put in a header and never shows up in logs.
#[derive(Clone)]
pub struct ApiKey(String);

impl ApiKey {
    pub fn new(key: &str) -> Result<Self, ModelError> {
        let key = key.trim();
        if key.is_empty() {
            return Err(ModelError::InvalidKey("empty"));
        }
        // Visible ASCII only: anything else could split or corrupt the header.
        if !key.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(ModelError::InvalidKey(
                "only visible ASCII characters are allowed",
            ));
        }
        Ok(Self(key.to_owned()))
    }
}

impl fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKey(<redacted>)")
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ClientOptions {
    /// Covers connecting, sending and reading the whole response.
    pub timeout: Duration,
    /// Responses larger than this are rejected rather than truncated.
    pub max_response_bytes: usize,
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(120),
            max_response_bytes: 4 * 1024 * 1024,
        }
    }
}

/// The exact HTTP request a [`Sendable`] turns into.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireRequest {
    pub url: String,
    pub body: Vec<u8>,
}

/// Builds the request without sending it.
pub fn prepare(protocol: Protocol, sendable: &Sendable) -> Result<WireRequest, ModelError> {
    let endpoint = sendable.endpoint();
    let mut url =
        Url::parse(endpoint).map_err(|_| ModelError::InvalidEndpoint(endpoint.to_owned()))?;
    if url.query().is_some() || url.fragment().is_some() || url.cannot_be_a_base() {
        return Err(ModelError::InvalidEndpoint(endpoint.to_owned()));
    }
    let path = format!("{}/{}", url.path().trim_end_matches('/'), protocol.path());
    url.set_path(&path);

    let messages: Vec<Value> = sendable
        .messages()
        .iter()
        .map(|m| json!({"role": m.role.as_str(), "content": m.text}))
        .collect();
    let body = json!({
        "model": sendable.model(),
        "messages": messages,
        "stream": false,
    });
    Ok(WireRequest {
        url: url.to_string(),
        body: serde_json::to_vec(&body).expect("JSON values always serialize"),
    })
}

/// A model reply. Placeholders in `text` are still redacted; restore them
/// with `Project::restore_placeholders` before showing the text to a human.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Completion {
    /// The outbound record this reply answers.
    pub record_id: String,
    pub text: String,
    pub finish: Option<String>,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
}

#[derive(Debug, thiserror::Error)]
pub enum ModelError {
    #[error("unknown protocol {0:?} (expected ollama or openai)")]
    UnknownProtocol(String),
    #[error("invalid API key: {0}")]
    InvalidKey(&'static str),
    #[error("invalid service endpoint {0:?}")]
    InvalidEndpoint(String),
    #[error("TLS setup failed: {0}")]
    Tls(String),
    #[error("request failed: {0}")]
    Transport(String),
    #[error("no complete response within {0:?}")]
    Timeout(Duration),
    #[error("model service answered HTTP {status}: {message}")]
    Status { status: u16, message: String },
    #[error("response larger than {limit} bytes")]
    ResponseTooLarge { limit: usize },
    #[error("unexpected response: {0}")]
    InvalidResponse(String),
}

pub struct ModelClient {
    client: Client<HttpsConnector<HttpConnector>, Full<Bytes>>,
    options: ClientOptions,
}

impl ModelClient {
    pub fn new(options: ClientOptions) -> Result<Self, ModelError> {
        let config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| ModelError::Tls(e.to_string()))?
            .with_root_certificates(RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            })
            .with_no_client_auth();
        // Plain http is only reachable for local services: the gateway
        // requires https for every external endpoint.
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(config)
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .build();
        Ok(Self {
            client: Client::builder(TokioExecutor::new()).build(connector),
            options,
        })
    }

    /// Sends one released request and parses the reply. Redirects are not
    /// followed: the gateway approved one endpoint, not wherever it points.
    pub async fn complete(
        &self,
        protocol: Protocol,
        sendable: Sendable,
        key: Option<&ApiKey>,
    ) -> Result<Completion, ModelError> {
        let wire = prepare(protocol, &sendable)?;
        let mut builder = Request::post(wire.url.as_str())
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json")
            .header(
                header::USER_AGENT,
                concat!("tandemsec/", env!("CARGO_PKG_VERSION")),
            );
        if let Some(key) = key {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {}", key.0));
        }
        let request = builder
            .body(Full::new(Bytes::from(wire.body)))
            .map_err(|_| ModelError::InvalidEndpoint(wire.url.clone()))?;

        let limit = self.options.max_response_bytes;
        let (status, body) = tokio::time::timeout(self.options.timeout, async {
            let response = self
                .client
                .request(request)
                .await
                .map_err(|e| ModelError::Transport(error_chain(&e)))?;
            let (parts, mut body) = response.into_parts();
            let mut bytes = Vec::new();
            while let Some(frame) = body.frame().await {
                let frame = frame.map_err(|e| ModelError::Transport(error_chain(&e)))?;
                if let Some(data) = frame.data_ref() {
                    if bytes.len() + data.len() > limit {
                        return Err(ModelError::ResponseTooLarge { limit });
                    }
                    bytes.extend_from_slice(data);
                }
            }
            Ok((parts.status, bytes))
        })
        .await
        .map_err(|_| ModelError::Timeout(self.options.timeout))??;

        if !status.is_success() {
            return Err(ModelError::Status {
                status: status.as_u16(),
                message: provider_message(&body),
            });
        }
        let value: Value = serde_json::from_slice(&body)
            .map_err(|e| ModelError::InvalidResponse(format!("not JSON: {e}")))?;
        let mut completion = match protocol {
            Protocol::Ollama => parse_ollama(&value)?,
            Protocol::OpenAiCompatible => parse_openai(&value)?,
        };
        completion.record_id = sendable.record_id().to_owned();
        Ok(completion)
    }
}

fn parse_ollama(v: &Value) -> Result<Completion, ModelError> {
    let text = v
        .pointer("/message/content")
        .and_then(Value::as_str)
        .ok_or_else(|| ModelError::InvalidResponse("no message.content".into()))?;
    Ok(Completion {
        record_id: String::new(),
        text: text.to_owned(),
        finish: v["done_reason"].as_str().map(str::to_owned),
        input_tokens: v["prompt_eval_count"].as_u64(),
        output_tokens: v["eval_count"].as_u64(),
    })
}

fn parse_openai(v: &Value) -> Result<Completion, ModelError> {
    let choice = v
        .pointer("/choices/0")
        .ok_or_else(|| ModelError::InvalidResponse("no choices".into()))?;
    let text = choice
        .pointer("/message/content")
        .and_then(Value::as_str)
        .ok_or_else(|| ModelError::InvalidResponse("no choices[0].message.content".into()))?;
    Ok(Completion {
        record_id: String::new(),
        text: text.to_owned(),
        finish: choice["finish_reason"].as_str().map(str::to_owned),
        input_tokens: v.pointer("/usage/prompt_tokens").and_then(Value::as_u64),
        output_tokens: v
            .pointer("/usage/completion_tokens")
            .and_then(Value::as_u64),
    })
}

/// Picks the human-readable part of an error body (`{"error": "..."}` from
/// Ollama, `{"error": {"message": "..."}}` from OpenAI-style servers),
/// falling back to the raw text, and caps its length.
fn provider_message(body: &[u8]) -> String {
    let parsed: Option<Value> = serde_json::from_slice(body).ok();
    let text = parsed
        .as_ref()
        .and_then(|v| {
            v["error"]
                .as_str()
                .or_else(|| v.pointer("/error/message").and_then(Value::as_str))
                .map(str::to_owned)
        })
        .unwrap_or_else(|| String::from_utf8_lossy(body).into_owned());
    let text = text.trim();
    if text.chars().count() <= MAX_ERROR_CHARS {
        return text.to_owned();
    }
    let mut cut: String = text.chars().take(MAX_ERROR_CHARS).collect();
    cut.push('…');
    cut
}

fn error_chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}
