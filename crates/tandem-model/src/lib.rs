//! Model clients for the Copilot.
//!
//! The only thing a client can send is a [`Sendable`], which only the
//! outbound gateway (`Project::release_outbound`) can produce. The request
//! body is built from exactly the released messages, so what goes on the wire
//! is what the human previewed and the gateway recorded. Each `Sendable` is
//! consumed by one send, streamed or not. See ADR 0007.

use std::{fmt, str::FromStr, sync::Arc, time::Duration};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, body::Incoming, header};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use rustls::{ClientConfig, RootCertStore, crypto::aws_lc_rs};
use serde_json::{Value, json};
use tandem_project::{MessageRole, Sendable};
use url::Url;

/// Upper bound on the provider error text kept in [`ModelError::Status`].
const MAX_ERROR_CHARS: usize = 500;

/// Anthropic API version this client speaks; sent with every request.
const ANTHROPIC_VERSION: &str = "2023-06-01";

/// Anthropic requires an output cap; generous enough for review answers.
const ANTHROPIC_MAX_TOKENS: u32 = 4096;

/// Wire format spoken by a model service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// Ollama's native `POST /api/chat`.
    Ollama,
    /// `POST /chat/completions` as served by OpenAI and compatible servers
    /// (vLLM, LM Studio, llama.cpp, most hosted gateways).
    OpenAiCompatible,
    /// Anthropic's `POST /v1/messages`.
    Anthropic,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ollama => "ollama",
            Self::OpenAiCompatible => "openai",
            Self::Anthropic => "anthropic",
        }
    }

    fn path(self) -> &'static str {
        match self {
            Self::Ollama => "api/chat",
            Self::OpenAiCompatible => "chat/completions",
            Self::Anthropic => "v1/messages",
        }
    }

    fn stream_media_type(self) -> &'static str {
        match self {
            Self::Ollama => "application/x-ndjson",
            Self::OpenAiCompatible | Self::Anthropic => "text/event-stream",
        }
    }
}

impl FromStr for Protocol {
    type Err = ModelError;

    fn from_str(s: &str) -> Result<Self, ModelError> {
        match s {
            "ollama" => Ok(Self::Ollama),
            "openai" => Ok(Self::OpenAiCompatible),
            "anthropic" => Ok(Self::Anthropic),
            other => Err(ModelError::UnknownProtocol(other.to_owned())),
        }
    }
}

impl From<tandem_project::ModelProtocol> for Protocol {
    fn from(protocol: tandem_project::ModelProtocol) -> Self {
        use tandem_project::ModelProtocol as P;
        match protocol {
            P::Ollama => Self::Ollama,
            P::OpenAi => Self::OpenAiCompatible,
            P::Anthropic => Self::Anthropic,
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

/// Builds the (non-streaming) request without sending it.
pub fn prepare(protocol: Protocol, sendable: &Sendable) -> Result<WireRequest, ModelError> {
    build(protocol, sendable, false)
}

fn build(protocol: Protocol, sendable: &Sendable, stream: bool) -> Result<WireRequest, ModelError> {
    let endpoint = sendable.endpoint();
    let mut url =
        Url::parse(endpoint).map_err(|_| ModelError::InvalidEndpoint(endpoint.to_owned()))?;
    if url.query().is_some() || url.fragment().is_some() || url.cannot_be_a_base() {
        return Err(ModelError::InvalidEndpoint(endpoint.to_owned()));
    }
    let path = format!("{}/{}", url.path().trim_end_matches('/'), protocol.path());
    url.set_path(&path);

    let messages = sendable.messages();
    let as_json =
        |m: &tandem_project::OutboundMessage| json!({"role": m.role.as_str(), "content": m.text});
    let body = match protocol {
        Protocol::Ollama => json!({
            "model": sendable.model(),
            "messages": messages.iter().map(as_json).collect::<Vec<_>>(),
            "stream": stream,
        }),
        Protocol::OpenAiCompatible => {
            let mut body = json!({
                "model": sendable.model(),
                "messages": messages.iter().map(as_json).collect::<Vec<_>>(),
                "stream": stream,
            });
            if stream {
                // Without this, OpenAI-style servers omit token usage from streams.
                body["stream_options"] = json!({"include_usage": true});
            }
            body
        }
        Protocol::Anthropic => {
            // Anthropic takes system text as a top-level field, not a message.
            let (system, rest): (Vec<_>, Vec<_>) =
                messages.iter().partition(|m| m.role == MessageRole::System);
            let mut body = json!({
                "model": sendable.model(),
                "max_tokens": ANTHROPIC_MAX_TOKENS,
                "messages": rest.into_iter().map(as_json).collect::<Vec<_>>(),
                "stream": stream,
            });
            if !system.is_empty() {
                let text: Vec<&str> = system.iter().map(|m| m.text.as_str()).collect();
                body["system"] = Value::from(text.join("\n\n"));
            }
            body
        }
    };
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
    #[error("unknown protocol {0:?} (expected ollama, openai or anthropic)")]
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
    /// An error the service reported inside an otherwise successful stream.
    #[error("model service reported: {0}")]
    Provider(String),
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
        let wire = build(protocol, &sendable, false)?;
        let request = http_request(protocol, wire, key, "application/json")?;
        let limit = self.options.max_response_bytes;
        let (status, body) = self
            .within_timeout(async {
                let response = self.send(request).await?;
                let (parts, body) = response.into_parts();
                Ok((parts.status, read_all(body, limit).await?))
            })
            .await?;

        if !status.is_success() {
            return Err(status_error(status, &body));
        }
        let value: Value = serde_json::from_slice(&body)
            .map_err(|e| ModelError::InvalidResponse(format!("not JSON: {e}")))?;
        let mut completion = match protocol {
            Protocol::Ollama => parse_ollama(&value)?,
            Protocol::OpenAiCompatible => parse_openai(&value)?,
            Protocol::Anthropic => parse_anthropic(&value)?,
        };
        completion.record_id = sendable.record_id().to_owned();
        Ok(completion)
    }

    /// Like [`complete`](Self::complete), but asks for a streamed reply and
    /// hands each piece of text to `on_text` as it arrives. The returned
    /// [`Completion`] holds the whole text. A stream that stops before the
    /// service marks the reply finished is an error, not a short answer.
    pub async fn complete_streaming(
        &self,
        protocol: Protocol,
        sendable: Sendable,
        key: Option<&ApiKey>,
        mut on_text: impl FnMut(&str),
    ) -> Result<Completion, ModelError> {
        let wire = build(protocol, &sendable, true)?;
        let request = http_request(protocol, wire, key, protocol.stream_media_type())?;
        let limit = self.options.max_response_bytes;
        let mut completion = self
            .within_timeout(async {
                let response = self.send(request).await?;
                let (parts, mut body) = response.into_parts();
                if !parts.status.is_success() {
                    let bytes = read_all(body, limit).await?;
                    return Err(status_error(parts.status, &bytes));
                }
                let mut decoder = StreamDecoder::new(protocol);
                let mut received = 0usize;
                while let Some(frame) = body.frame().await {
                    let frame = frame.map_err(|e| ModelError::Transport(error_chain(&e)))?;
                    if let Some(data) = frame.data_ref() {
                        received += data.len();
                        if received > limit {
                            return Err(ModelError::ResponseTooLarge { limit });
                        }
                        decoder.feed(data, &mut on_text)?;
                    }
                }
                decoder.finish(&mut on_text)
            })
            .await?;
        completion.record_id = sendable.record_id().to_owned();
        Ok(completion)
    }

    async fn send(
        &self,
        request: Request<Full<Bytes>>,
    ) -> Result<hyper::Response<Incoming>, ModelError> {
        self.client
            .request(request)
            .await
            .map_err(|e| ModelError::Transport(error_chain(&e)))
    }

    /// One deadline for connecting, sending and reading the whole reply.
    async fn within_timeout<T>(
        &self,
        work: impl Future<Output = Result<T, ModelError>>,
    ) -> Result<T, ModelError> {
        tokio::time::timeout(self.options.timeout, work)
            .await
            .map_err(|_| ModelError::Timeout(self.options.timeout))?
    }
}

fn http_request(
    protocol: Protocol,
    wire: WireRequest,
    key: Option<&ApiKey>,
    accept: &str,
) -> Result<Request<Full<Bytes>>, ModelError> {
    let mut builder = Request::post(wire.url.as_str())
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, accept)
        .header(
            header::USER_AGENT,
            concat!("tandemsec/", env!("CARGO_PKG_VERSION")),
        );
    match protocol {
        Protocol::Anthropic => {
            builder = builder.header("anthropic-version", ANTHROPIC_VERSION);
            if let Some(key) = key {
                builder = builder.header("x-api-key", key.0.as_str());
            }
        }
        Protocol::Ollama | Protocol::OpenAiCompatible => {
            if let Some(key) = key {
                builder = builder.header(header::AUTHORIZATION, format!("Bearer {}", key.0));
            }
        }
    }
    builder
        .body(Full::new(Bytes::from(wire.body)))
        .map_err(|_| ModelError::InvalidEndpoint(wire.url.clone()))
}

/// Reads the whole body, rejecting (not truncating) one over `limit` bytes.
async fn read_all(mut body: Incoming, limit: usize) -> Result<Vec<u8>, ModelError> {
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
    Ok(bytes)
}

fn status_error(status: hyper::StatusCode, body: &[u8]) -> ModelError {
    ModelError::Status {
        status: status.as_u16(),
        message: provider_message(body),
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

/// Joins the text blocks. Other block kinds (tool use, thinking) carry no
/// `text` and are not requested by this client, so a reply without any
/// text is malformed.
fn parse_anthropic(v: &Value) -> Result<Completion, ModelError> {
    let blocks = v["content"]
        .as_array()
        .ok_or_else(|| ModelError::InvalidResponse("no content".into()))?;
    let texts: Vec<&str> = blocks.iter().filter_map(|b| b["text"].as_str()).collect();
    if texts.is_empty() {
        return Err(ModelError::InvalidResponse("no text content".into()));
    }
    Ok(Completion {
        record_id: String::new(),
        text: texts.concat(),
        finish: v["stop_reason"].as_str().map(str::to_owned),
        input_tokens: v.pointer("/usage/input_tokens").and_then(Value::as_u64),
        output_tokens: v.pointer("/usage/output_tokens").and_then(Value::as_u64),
    })
}

/// Incremental decoder for streamed replies: Server-Sent Events for OpenAI
/// and Anthropic, newline-delimited JSON for Ollama. Bytes are buffered until
/// a full line arrives, so UTF-8 sequences split across frames stay intact.
struct StreamDecoder {
    protocol: Protocol,
    line: Vec<u8>,
    /// `data:` lines of the SSE event being assembled.
    event: Option<String>,
    completion: Completion,
    finished: bool,
}

impl StreamDecoder {
    fn new(protocol: Protocol) -> Self {
        Self {
            protocol,
            line: Vec::new(),
            event: None,
            completion: Completion {
                record_id: String::new(),
                text: String::new(),
                finish: None,
                input_tokens: None,
                output_tokens: None,
            },
            finished: false,
        }
    }

    fn feed(&mut self, chunk: &[u8], on_text: &mut impl FnMut(&str)) -> Result<(), ModelError> {
        for &byte in chunk {
            if byte == b'\n' {
                let line = std::mem::take(&mut self.line);
                self.on_line(&line, on_text)?;
            } else {
                self.line.push(byte);
            }
        }
        Ok(())
    }

    fn finish(mut self, on_text: &mut impl FnMut(&str)) -> Result<Completion, ModelError> {
        // NDJSON may omit the final newline; an SSE event that never got its
        // terminating blank line is incomplete and is dropped.
        if self.protocol == Protocol::Ollama && !self.line.is_empty() {
            let line = std::mem::take(&mut self.line);
            self.on_line(&line, on_text)?;
        }
        if !self.finished {
            return Err(ModelError::InvalidResponse(
                "stream ended before the reply was complete".into(),
            ));
        }
        Ok(self.completion)
    }

    fn on_line(&mut self, raw: &[u8], on_text: &mut impl FnMut(&str)) -> Result<(), ModelError> {
        let line = std::str::from_utf8(raw)
            .map_err(|_| ModelError::InvalidResponse("stream is not UTF-8".into()))?;
        let line = line.strip_suffix('\r').unwrap_or(line);
        if self.protocol == Protocol::Ollama {
            if line.trim().is_empty() {
                return Ok(());
            }
            return self.on_event(line, on_text);
        }
        if line.is_empty() {
            return match self.event.take() {
                Some(data) => self.on_event(&data, on_text),
                None => Ok(()),
            };
        }
        // Comment lines start with ':' and so have an empty field name.
        let (field, value) = line.split_once(':').unwrap_or((line, ""));
        if field == "data" {
            let value = value.strip_prefix(' ').unwrap_or(value);
            match &mut self.event {
                Some(data) => {
                    data.push('\n');
                    data.push_str(value);
                }
                None => self.event = Some(value.to_owned()),
            }
        }
        Ok(())
    }

    fn on_event(&mut self, data: &str, on_text: &mut impl FnMut(&str)) -> Result<(), ModelError> {
        if self.protocol == Protocol::OpenAiCompatible && data == "[DONE]" {
            self.finished = true;
            return Ok(());
        }
        let v: Value = serde_json::from_str(data)
            .map_err(|e| ModelError::InvalidResponse(format!("stream event is not JSON: {e}")))?;
        let text = match self.protocol {
            Protocol::Ollama => self.ollama_event(&v)?,
            Protocol::OpenAiCompatible => self.openai_event(&v)?,
            Protocol::Anthropic => self.anthropic_event(&v)?,
        };
        if let Some(text) = text.filter(|t| !t.is_empty()) {
            self.completion.text.push_str(text);
            on_text(text);
        }
        Ok(())
    }

    fn ollama_event<'v>(&mut self, v: &'v Value) -> Result<Option<&'v str>, ModelError> {
        if let Some(error) = v.get("error") {
            return Err(ModelError::Provider(error_text(error)));
        }
        if v["done"] == true {
            self.finished = true;
            self.completion.finish = v["done_reason"].as_str().map(str::to_owned);
            self.completion.input_tokens = v["prompt_eval_count"].as_u64();
            self.completion.output_tokens = v["eval_count"].as_u64();
        }
        Ok(v.pointer("/message/content").and_then(Value::as_str))
    }

    /// `[DONE]` normally ends the stream; a finish reason also counts, since
    /// some compatible servers stop without sending `[DONE]`.
    fn openai_event<'v>(&mut self, v: &'v Value) -> Result<Option<&'v str>, ModelError> {
        if let Some(error) = v.get("error") {
            return Err(ModelError::Provider(error_text(error)));
        }
        if let Some(usage) = v.get("usage").filter(|u| u.is_object()) {
            self.completion.input_tokens = usage["prompt_tokens"].as_u64();
            self.completion.output_tokens = usage["completion_tokens"].as_u64();
        }
        let Some(choice) = v.pointer("/choices/0") else {
            return Ok(None);
        };
        if let Some(reason) = choice["finish_reason"].as_str() {
            self.finished = true;
            self.completion.finish = Some(reason.to_owned());
        }
        Ok(choice.pointer("/delta/content").and_then(Value::as_str))
    }

    fn anthropic_event<'v>(&mut self, v: &'v Value) -> Result<Option<&'v str>, ModelError> {
        match v["type"].as_str() {
            Some("error") => Err(ModelError::Provider(error_text(&v["error"]))),
            Some("message_start") => {
                let usage = &v["message"]["usage"];
                self.completion.input_tokens = usage["input_tokens"].as_u64();
                self.completion.output_tokens = usage["output_tokens"].as_u64();
                Ok(None)
            }
            // Only text deltas carry `text`; thinking or JSON deltas are skipped.
            Some("content_block_delta") => Ok(v["delta"]["text"].as_str()),
            Some("message_delta") => {
                if let Some(reason) = v["delta"]["stop_reason"].as_str() {
                    self.completion.finish = Some(reason.to_owned());
                }
                // Counts in message_delta are cumulative and replace earlier ones.
                if let Some(n) = v["usage"]["output_tokens"].as_u64() {
                    self.completion.output_tokens = Some(n);
                }
                Ok(None)
            }
            Some("message_stop") => {
                self.finished = true;
                Ok(None)
            }
            _ => Ok(None),
        }
    }
}

/// The message of an error object (`"..."` or `{"message": "..."}`), capped.
fn error_text(error: &Value) -> String {
    let text = match error.as_str().or_else(|| error["message"].as_str()) {
        Some(text) => text.to_owned(),
        None => error.to_string(),
    };
    cap(text.trim())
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
    cap(text.trim())
}

fn cap(text: &str) -> String {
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
