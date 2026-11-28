//! Reads the JSON block at the end of a model reply.

use serde_json::{Map, Value};
use tandem_project::{
    Actor, CodeLocation, Confidence, HttpLocation, MAX_OBSERVATIONS, MAX_PROPOSALS, NewObservation,
    NewProposal, ProposedRequest, Severity,
};

/// Code requests read from one reply; the person sees them as suggestions.
pub const MAX_CODE_REQUESTS: usize = 5;

/// What a reply proposes, plus a note for every entry that was left out.
#[derive(Debug, Default)]
pub struct ParsedReply {
    pub requests: Vec<NewProposal>,
    pub observations: Vec<NewObservation>,
    pub code: Vec<CodeRequest>,
    pub dropped: Vec<String>,
}

/// Source the model asks to see next. Nothing is read or sent until the
/// person attaches it to a later turn.
/// The model often knows a helper only by name, so it may name the
/// function instead of, or as well as, a line; at least one is present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeRequest {
    pub repository: String,
    pub file_path: String,
    pub line: Option<u32>,
    pub symbol: Option<String>,
    pub why: Option<String>,
}

/// Parses the last fenced ```json block of `reply`. A reply without one
/// proposes nothing; a broken block proposes nothing and says why.
pub fn parse_reply(reply: &str) -> ParsedReply {
    let mut parsed = ParsedReply::default();
    let Some(block) = last_json_block(reply) else {
        return parsed;
    };
    let root = match serde_json::from_str::<Value>(block) {
        Ok(Value::Object(root)) => root,
        Ok(_) => {
            parsed.dropped.push("JSON block is not an object".into());
            return parsed;
        }
        Err(e) => {
            parsed
                .dropped
                .push(format!("JSON block does not parse: {e}"));
            return parsed;
        }
    };
    for (i, entry) in entries(&root, "requests", &mut parsed.dropped) {
        match request(entry) {
            Ok(_) if parsed.requests.len() >= MAX_PROPOSALS => parsed.dropped.push(format!(
                "request {i}: more than {MAX_PROPOSALS} in one reply"
            )),
            Ok(p) => parsed.requests.push(p),
            Err(why) => parsed.dropped.push(format!("request {i}: {why}")),
        }
    }
    for (i, entry) in entries(&root, "observations", &mut parsed.dropped) {
        match observation(entry) {
            Ok(_) if parsed.observations.len() >= MAX_OBSERVATIONS => parsed.dropped.push(format!(
                "observation {i}: more than {MAX_OBSERVATIONS} in one reply"
            )),
            Ok(o) => parsed.observations.push(o),
            Err(why) => parsed.dropped.push(format!("observation {i}: {why}")),
        }
    }
    for (i, entry) in entries(&root, "code", &mut parsed.dropped) {
        match code(entry) {
            Ok(_) if parsed.code.len() >= MAX_CODE_REQUESTS => parsed.dropped.push(format!(
                "code {i}: more than {MAX_CODE_REQUESTS} in one reply"
            )),
            Ok(c) => parsed.code.push(c),
            Err(why) => parsed.dropped.push(format!("code {i}: {why}")),
        }
    }
    parsed
}

fn code(entry: &Value) -> Checked<CodeRequest> {
    let obj = entry.as_object().ok_or("not an object")?;
    let repository = text(obj, "repository")?.ok_or("no repository")?;
    let file_path = text(obj, "file")?.ok_or("no file")?;
    let line = match obj.get("line") {
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .filter(|n| *n > 0)
            .map(Some)
            .ok_or_else(|| format!("line {n} is not a line number"))?,
        None | Some(Value::Null) => None,
        Some(_) => return Err("line is not a number".into()),
    };
    let symbol = text(obj, "symbol")?;
    if line.is_none() && symbol.is_none() {
        return Err("no line and no symbol".into());
    }
    Ok(CodeRequest {
        repository,
        file_path,
        line,
        symbol,
        why: text(obj, "why")?,
    })
}

fn last_json_block(reply: &str) -> Option<&str> {
    let start = reply.rfind("```json")? + "```json".len();
    let rest = &reply[start..];
    Some(rest.find("```").map_or(rest, |end| &rest[..end]))
}

/// Numbered from 1 for the notes in `dropped`.
fn entries<'a>(
    root: &'a Map<String, Value>,
    key: &str,
    dropped: &mut Vec<String>,
) -> Vec<(usize, &'a Value)> {
    match root.get(key) {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(list)) => list.iter().enumerate().map(|(i, v)| (i + 1, v)).collect(),
        Some(_) => {
            dropped.push(format!("{key}: not a list"));
            Vec::new()
        }
    }
}

type Checked<T> = Result<T, String>;

fn request(entry: &Value) -> Checked<NewProposal> {
    let obj = entry.as_object().ok_or("not an object")?;
    let method = text(obj, "method")?.ok_or("no method")?;
    if !method.bytes().all(is_tchar) {
        return Err(format!("method {method:?} is not an HTTP token"));
    }
    let url = text(obj, "url")?.ok_or("no url")?;
    check_url(&url)?;
    let mut headers = Vec::new();
    match obj.get("headers") {
        None | Some(Value::Null) => {}
        Some(Value::Object(map)) => {
            for (name, value) in map {
                let name = name.trim().to_ascii_lowercase();
                if name.is_empty() || !name.bytes().all(is_tchar) {
                    return Err(format!("header name {name:?} is not an HTTP token"));
                }
                let value = value.as_str().ok_or("header value is not text")?;
                if value.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
                    return Err(format!("header {name} contains a line break"));
                }
                headers.push((name, value.trim().to_owned()));
            }
        }
        Some(_) => return Err("headers is not an object".into()),
    }
    let body = match obj.get("body") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(body)) => body.clone(),
        Some(_) => return Err("body is not text".into()),
    };
    Ok(NewProposal {
        request: ProposedRequest {
            method: method.to_ascii_uppercase(),
            url,
            headers,
            body,
        },
        rationale: text(obj, "why")?,
    })
}

fn observation(entry: &Value) -> Checked<NewObservation> {
    let obj = entry.as_object().ok_or("not an object")?;
    let title = text(obj, "title")?.ok_or("no title")?;
    let severity = parsed::<Severity>(obj, "severity")?;
    let confidence = parsed::<Confidence>(obj, "confidence")?;
    let vuln_class = text(obj, "vuln_class")?;
    if let Some(class) = &vuln_class {
        let number = class
            .get(..4)
            .filter(|p| p.eq_ignore_ascii_case("cwe-"))
            .map(|_| &class[4..]);
        if number.is_some_and(|n| n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit())) {
            return Err(format!("vuln_class {class:?}: CWE id must be numeric"));
        }
    }
    let location = match text(obj, "url")? {
        None if obj.contains_key("repository") || obj.contains_key("file") => {
            let c = code(entry)?;
            // An observation states where the flaw is, so it needs the line.
            let line = c.line.ok_or("no line")?;
            Some(
                CodeLocation {
                    repository_id: c.repository,
                    file_path: c.file_path,
                    start_line: Some(line),
                    start_column: None,
                    end_line: None,
                    end_column: None,
                }
                .into(),
            )
        }
        None => None,
        Some(_) if obj.contains_key("repository") || obj.contains_key("file") => {
            return Err("give either a url or a repository file, not both".into());
        }
        Some(url) => {
            check_url(&url)?;
            let method = text(obj, "method")?;
            if let Some(m) = &method
                && !m.bytes().all(|b| b.is_ascii_alphabetic())
            {
                return Err(format!("method {m:?} is not an HTTP method"));
            }
            Some(
                HttpLocation {
                    url,
                    method,
                    parameter: text(obj, "parameter")?,
                    http_exchange_id: None,
                }
                .into(),
            )
        }
    };
    Ok(NewObservation {
        title,
        asset_id: None,
        vuln_class,
        location,
        severity,
        confidence,
        detail: text(obj, "detail")?,
        evidence: Vec::new(),
        origin: Actor::Ai,
        origin_detail: Some("copilot".into()),
    })
}

/// Trimmed text of `key`; absent, null and blank all mean "not given".
fn text(obj: &Map<String, Value>, key: &str) -> Checked<Option<String>> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.trim().to_owned()).filter(|s| !s.is_empty())),
        Some(_) => Err(format!("{key} is not text")),
    }
}

fn parsed<T: std::str::FromStr>(obj: &Map<String, Value>, key: &str) -> Checked<Option<T>> {
    text(obj, key)?
        .map(|s| {
            s.to_ascii_lowercase()
                .parse()
                .map_err(|_| format!("{key} {s:?} is not a known value"))
        })
        .transpose()
}

/// Only checks the shape: the URL may still hold placeholders such as
/// `HOST_001`, which a URL parser would rewrite (lower-casing the host)
/// before the data layer restores them.
fn check_url(url: &str) -> Checked<()> {
    let lower = url.to_ascii_lowercase();
    let rest = ["http://", "https://"]
        .iter()
        .find_map(|scheme| lower.strip_prefix(scheme))
        .ok_or_else(|| format!("url {url:?} is not an absolute http(s) URL"))?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if host.is_empty() || url.chars().any(char::is_whitespace) {
        return Err(format!("url {url:?} is not an absolute http(s) URL"));
    }
    Ok(())
}

/// RFC 9110 §5.6.2 token characters.
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}
