//! HAR 1.2 import: browser and tool exports become `har_import` history.
//!
//! The whole document is checked before anything is written, and the rows are
//! stored in one transaction, so a bad entry never leaves a partial import.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::audit::Event;
use crate::error::{Error, Result};
use crate::model::{Actor, ExchangeSource, NewBody, NewExchange, Recorded};
use crate::project::Project;
use crate::traffic::sha256_hex;

impl Project {
    /// Imports every entry of a HAR document as [`ExchangeSource::HarImport`]
    /// traffic, judged against the passive grant like proxied traffic.
    /// Bodies are cut to `max_body_bytes`; the declared size is kept.
    pub fn import_har(&mut self, har: &[u8], max_body_bytes: usize) -> Result<Vec<Recorded>> {
        self.ensure_active()?;
        let doc: Value = serde_json::from_slice(har).map_err(|e| bad(format!("not JSON ({e})")))?;
        let log = doc.get("log").ok_or_else(|| bad("missing log".into()))?;
        let entries = log
            .get("entries")
            .and_then(Value::as_array)
            .ok_or_else(|| bad("log.entries is not an array".into()))?;
        let detail = creator(log);

        let exchanges = entries
            .iter()
            .enumerate()
            .map(|(i, entry)| {
                parse_entry(entry, &detail, max_body_bytes)
                    .map_err(|reason| bad(format!("entry {i}: {reason}")))
            })
            .collect::<Result<Vec<_>>>()?;
        let event = Event {
            name: "har.imported",
            actor: None,
            data: json!({
                "entries": exchanges.len(),
                "bytes": har.len(),
                "sha256": sha256_hex(har),
                "creator": detail,
            }),
        };
        self.record_exchanges(&exchanges, Some(event))
    }
}

fn bad(reason: String) -> Error {
    Error::InvalidHar(reason)
}

fn creator(log: &Value) -> String {
    let field = |key| {
        log.pointer(&format!("/creator/{key}"))
            .and_then(Value::as_str)
            .unwrap_or_default()
    };
    let name = [field("name"), field("version")].join(" ");
    match name.trim() {
        "" => "HAR import".into(),
        name => format!("HAR import: {name}"),
    }
}

type Entry<T> = std::result::Result<T, String>;

fn parse_entry(entry: &Value, detail: &str, limit: usize) -> Entry<NewExchange> {
    let request = entry.get("request").ok_or("missing request")?;
    let started = text(entry, "startedDateTime")?;
    let started_at = OffsetDateTime::parse(started, &Rfc3339)
        .map_err(|e| format!("startedDateTime {started:?}: {e}"))?;
    let started_at = i64::try_from(started_at.unix_timestamp_nanos().div_euclid(1_000_000))
        .map_err(|_| format!("startedDateTime {started:?} out of range"))?;

    let request_headers = headers(request)?;
    let request_body = match request.pointer("/postData/text").and_then(Value::as_str) {
        Some(body) if !body.is_empty() => Some(cut(body.as_bytes().to_vec(), None, limit)),
        _ => None,
    };

    // Browsers export blocked or aborted requests with status 0 and no
    // usable response; keep the request and say why.
    let response = entry
        .get("response")
        .filter(|r| r.get("status").and_then(Value::as_u64).unwrap_or(0) != 0);
    let (status, response_headers, response_body) = match response {
        Some(response) => {
            let status = response
                .get("status")
                .and_then(Value::as_u64)
                .and_then(|s| u16::try_from(s).ok())
                .ok_or("response.status is not a status code")?;
            (
                Some(status),
                Some(headers(response)?),
                response_content(response, limit)?,
            )
        }
        None => (None, None, None),
    };
    let error = match status {
        Some(_) => None,
        None => Some(
            entry
                .pointer("/response/_error")
                .and_then(Value::as_str)
                .filter(|e| !e.is_empty())
                .unwrap_or("no response in HAR")
                .to_owned(),
        ),
    };

    Ok(NewExchange {
        source: ExchangeSource::HarImport,
        started_at,
        // HAR uses -1 for unknown timings.
        duration_ms: entry
            .get("time")
            .and_then(Value::as_f64)
            .filter(|t| t.is_finite() && *t >= 0.0)
            .map(|t| t.round() as i64),
        client_addr: None,
        method: text(request, "method")?.to_owned(),
        url: text(request, "url")?.to_owned(),
        http_version: http_version(
            request
                .get("httpVersion")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        ),
        request_headers,
        request_body,
        status,
        response_headers,
        response_body,
        error,
        origin: Actor::Human,
        origin_detail: Some(detail.to_owned()),
    })
}

fn text<'a>(value: &'a Value, key: &str) -> Entry<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing {key}"))
}

/// HTTP/2 pseudo-headers (`:authority`, `:status`, ...) describe the frame,
/// not header fields; replay could not send them back as headers.
fn headers(message: &Value) -> Entry<Vec<(String, String)>> {
    let Some(list) = message.get("headers") else {
        return Ok(Vec::new());
    };
    let list = list.as_array().ok_or("headers is not an array")?;
    let mut out = Vec::with_capacity(list.len());
    for header in list {
        let name = text(header, "name")?;
        if name.starts_with(':') {
            continue;
        }
        out.push((name.to_owned(), text(header, "value")?.to_owned()));
    }
    Ok(out)
}

fn response_content(response: &Value, limit: usize) -> Entry<Option<NewBody>> {
    let Some(content) = response.get("content") else {
        return Ok(None);
    };
    let declared = content
        .get("size")
        .and_then(Value::as_u64)
        .filter(|size| *size > 0);
    let bytes = match content.get("text").and_then(Value::as_str) {
        None => Vec::new(),
        Some(text) if content.get("encoding").and_then(Value::as_str) == Some("base64") => BASE64
            .decode(text)
            .map_err(|e| format!("response content is not base64 ({e})"))?,
        Some(text) => text.as_bytes().to_vec(),
    };
    if bytes.is_empty() && declared.is_none() {
        return Ok(None);
    }
    Ok(Some(cut(bytes, declared, limit)))
}

fn cut(mut bytes: Vec<u8>, declared: Option<u64>, limit: usize) -> NewBody {
    let original_size = declared.unwrap_or(0).max(bytes.len() as u64);
    bytes.truncate(limit);
    NewBody {
        bytes,
        original_size,
    }
}

/// Matches the proxy's spelling (`format!("{:?}", http::Version)`), so history
/// filters treat captured and imported traffic alike.
fn http_version(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "unknown" => String::new(),
        "http/0.9" => "HTTP/0.9".into(),
        "http/1.0" => "HTTP/1.0".into(),
        "http/1.1" => "HTTP/1.1".into(),
        "h2" | "h2c" | "http/2" | "http/2.0" => "HTTP/2.0".into(),
        "h3" | "http/3" | "http/3.0" => "HTTP/3.0".into(),
        _ => raw.trim().to_owned(),
    }
}
