//! Typed third-party requests within the existing outbound gateway.
//! Approvals are linear, short-lived and bound to the exact wire request.

use std::net::IpAddr;

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE},
};
use rusqlite::OptionalExtension;
use serde_json::json;
use url::Url;

use crate::audit::{self, Event};
use crate::error::{Error, Result, invalid};
use crate::model::{Actor, OutboundLevel, OutboundPurpose, ServiceLocality, ServiceStatus};
use crate::outbound::{Approval, DecisionRecord, Verdict, parse_endpoint};
use crate::project::{Project, new_id, now_ms};
use crate::redact::{self, Mode, ProjectHosts};
use crate::target::parse_domain;
use crate::traffic::sha256_hex;

pub(crate) const PREVIEW_TTL_MS: i64 = 300_000;
const MAX_INPUT_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewHttpService {
    pub name: String,
    pub endpoint: String,
    pub locality: ServiceLocality,
    pub purpose: OutboundPurpose,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpService {
    pub id: String,
    pub name: String,
    pub endpoint: String,
    pub locality: ServiceLocality,
    pub purpose: OutboundPurpose,
    pub status: ServiceStatus,
}

/// A credential-store slot, not a secret or a caller-selected account.
/// The sender resolves it only for the capability's own project and service.
#[derive(Clone, PartialEq, Eq)]
pub enum HttpCredential {
    Bearer,
    Header(String),
    Query(String),
    /// A protocol-generated session credential, not a value to restore from
    /// arbitrary redacted target data. Never serialize or log the secret.
    InteractshSession {
        secret: String,
        authenticated: bool,
    },
}

impl std::fmt::Debug for HttpCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.description().fmt(f)
    }
}

impl HttpCredential {
    pub fn description(&self) -> serde_json::Value {
        match self {
            Self::Bearer => json!({"kind":"bearer"}),
            Self::Header(name) => json!({"kind":"header","name":name}),
            Self::Query(name) => json!({"kind":"query","name":name}),
            Self::InteractshSession {
                secret,
                authenticated,
            } => json!({
                "kind":"interactsh_session", "session_sha256":sha256_hex(secret.as_bytes()),
                "authenticated":authenticated,
            }),
        }
    }

    pub fn requires_service_key(&self) -> bool {
        !matches!(
            self,
            Self::InteractshSession {
                authenticated: false,
                ..
            }
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpQueryEncoding {
    Base64,
    Base64Url,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpOutboundRequest {
    pub service: String,
    pub purpose: OutboundPurpose,
    /// GET or POST. Redirects and additional pages require their own previews.
    pub method: String,
    /// Relative to the registered service directory; no authority or query.
    pub path: String,
    /// Unencoded fields; the gateway redacts before URL encoding.
    pub query: Vec<(String, String)>,
    /// Provider encoding is applied only after the gateway has redacted plaintext.
    pub query_encodings: Vec<(String, HttpQueryEncoding)>,
    pub headers: Vec<(String, String)>,
    pub body: String,
    /// Exact IP/domain literals, not suffixes or patterns. Still requires approval.
    pub raw_targets: Vec<String>,
    pub credential: Option<HttpCredential>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpPayload {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub credential: Option<HttpCredential>,
}

impl HttpPayload {
    fn content(&self, purpose: OutboundPurpose) -> String {
        json!({"purpose": purpose.as_str(), "method": self.method, "url": self.url,
            "headers": self.headers, "body": self.body,
            "credential": self.credential.as_ref().map(HttpCredential::description)})
        .to_string()
    }
}

#[derive(Debug)]
pub struct HttpOutboundPreview {
    project_id: String,
    service: String,
    locality: ServiceLocality,
    purpose: OutboundPurpose,
    request: HttpPayload,
    raw_targets: Vec<String>,
    query: Vec<(String, String)>,
    verdict: Verdict,
    fingerprint: String,
    used_bytes: u64,
    redactions: u64,
    redaction_version: Option<i64>,
    created_at: i64,
}

impl HttpOutboundPreview {
    pub fn verdict(&self) -> &Verdict {
        &self.verdict
    }
    pub fn request(&self) -> &HttpPayload {
        &self.request
    }
    pub fn raw_targets(&self) -> &[String] {
        &self.raw_targets
    }
    pub fn query(&self) -> &[(String, String)] {
        &self.query
    }
    pub fn content_sha256(&self) -> String {
        sha256_hex(self.request.content(self.purpose).as_bytes())
    }
    pub fn expires_at(&self) -> i64 {
        self.created_at.saturating_add(PREVIEW_TTL_MS)
    }
}

/// Only the gateway constructs this capability. It is deliberately not Clone.
#[derive(Debug)]
pub struct SendableHttp {
    record_id: String,
    project_id: String,
    service: String,
    request: Box<HttpPayload>,
    content_sha256: String,
    fingerprint: String,
    created_at: i64,
}

impl SendableHttp {
    pub fn record_id(&self) -> &str {
        &self.record_id
    }
    pub fn request(&self) -> &HttpPayload {
        &self.request
    }
    pub fn content_sha256(&self) -> &str {
        &self.content_sha256
    }
    pub fn service(&self) -> &str {
        &self.service
    }
}

#[derive(Debug)]
pub enum HttpRelease {
    Sent(SendableHttp),
    Denied { record_id: String, reason: String },
}

impl Project {
    pub fn add_http_service(&mut self, new: NewHttpService) -> Result<HttpService> {
        self.ensure_active()?;
        check_purpose(new.purpose)?;
        let name = new.name.trim();
        if name.is_empty() {
            return Err(invalid("service name", "", "empty"));
        }
        let endpoint = parse_endpoint(&new.endpoint, new.locality)?;
        let url = Url::parse(&endpoint).map_err(|_| invalid("endpoint", "", "invalid URL"))?;
        if url.query().is_some() || url.fragment().is_some() || !url.path().ends_with('/') {
            return Err(invalid(
                "endpoint",
                "",
                "HTTP services use a directory URL without query or fragment",
            ));
        }
        if self.outbound_service(name)?.is_some() {
            return Err(invalid("service name", name, "already exists"));
        }
        let id = new_id();
        let now = now_ms();
        let tx = self.conn.transaction()?;
        // The legacy protocol column belongs to the model variant only.
        tx.execute(
            "INSERT INTO outbound_service (id, name, endpoint, locality, status, origin, created_at, updated_at, transport, purpose)
             VALUES (?1, ?2, ?3, ?4, 'active', 'human', ?5, ?5, 'http', ?6)",
            (&id, name, &endpoint, new.locality.as_str(), now, new.purpose.as_str()),
        )?;
        audit::append(
            &tx,
            Event {
                name: "outbound_service.added",
                actor: Some(Actor::Human),
                data: json!({"id": id, "name": name, "endpoint": endpoint, "locality": new.locality.as_str(), "transport": "http", "purpose": new.purpose.as_str()}),
            },
            now,
        )?;
        tx.commit()?;
        Ok(HttpService {
            id,
            name: name.to_owned(),
            endpoint,
            locality: new.locality,
            purpose: new.purpose,
            status: ServiceStatus::Active,
        })
    }

    pub fn http_services(&self) -> Result<Vec<HttpService>> {
        let mut stmt = self
            .conn
            .prepare("SELECT name FROM outbound_service WHERE transport = 'http' ORDER BY rowid")?;
        let names = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        names
            .into_iter()
            .map(|name| self.http_service(&name)?.ok_or(Error::PreviewStale))
            .collect()
    }

    fn http_service(&self, name: &str) -> Result<Option<HttpService>> {
        let raw = self.conn.query_row(
            "SELECT id, name, endpoint, locality, purpose, status FROM outbound_service WHERE name = ?1 AND transport = 'http'",
            [name], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?, r.get::<_, String>(5)?)),
        ).optional()?;
        raw.map(|r| {
            Ok(HttpService {
                id: r.0,
                name: r.1,
                endpoint: r.2,
                locality: r.3.parse()?,
                purpose: r.4.parse()?,
                status: r.5.parse()?,
            })
        })
        .transpose()
    }

    fn http_fingerprint(&self, service: &str) -> Result<String> {
        let info = self.info()?;
        let limits = self.outbound_limits()?;
        let service = self.http_service(service)?;
        // Include policy history so disabling/re-enabling within one clock tick
        // cannot revive an older approval. Other human changes expire it safely.
        let changes: i64 = self
            .conn
            .query_row("SELECT count(*) FROM state_change", [], |r| r.get(0))?;
        let key: Option<(String, i64)> = self
            .conn
            .query_row(
                "SELECT check_value, created_at FROM redaction_key",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(sha256_hex(
            format!(
                "{}|{}|{:?}|{:?}|{:?}|{}|{:?}",
                self.id(),
                info.outbound_level,
                service,
                limits,
                key,
                changes,
                info.status
            )
            .as_bytes(),
        ))
    }

    pub fn preview_http_outbound(
        &mut self,
        mut request: HttpOutboundRequest,
    ) -> Result<HttpOutboundPreview> {
        self.ensure_active()?;
        check_purpose(request.purpose)?;
        validate_request(&request)?;
        let service = self.http_service(request.service.trim())?;
        let locality = service
            .as_ref()
            .map_or(ServiceLocality::External, |s| s.locality);
        let mut hosts = ProjectHosts::default();
        for target in &request.raw_targets {
            let target = exact_target(target)?;
            hosts.names.insert(target.clone());
            hosts.unredacted_targets.insert(target);
        }
        let mut redactions = 0;
        let mut version = None;
        if locality == ServiceLocality::External {
            let sealer = self.sealer.as_ref().ok_or(Error::RedactionLocked)?;
            let now = now_ms();
            let tx = self.conn.transaction()?;
            hosts.names.extend(redact::known_hosts(&tx, sealer)?);
            let secrets = redact::known_secrets(&tx, sealer)?;
            let mut protect = |s: &str| -> Result<String> {
                let (text, n) = redact::redact(&tx, sealer, s, Mode::Full, &hosts, &secrets, now)?;
                redactions += n;
                Ok(text)
            };
            request.path = protect(&request.path)?;
            request.body = protect(&request.body)?;
            for (name, value) in &mut request.query {
                let prefix = format!("{name}=");
                *value = protect(&format!("{prefix}{value}"))?
                    .strip_prefix(&prefix)
                    .ok_or_else(|| invalid("query", "", "field name changed during redaction"))?
                    .to_owned();
            }
            for (name, value) in &mut request.headers {
                let prefix = format!("{name}: ");
                *value = protect(&format!("{prefix}{value}"))?
                    .strip_prefix(&prefix)
                    .ok_or_else(|| invalid("header", "", "field name changed during redaction"))?
                    .to_owned();
            }
            version = Some(tx.query_row("SELECT count(*) FROM redaction_entry", [], |r| r.get(0))?);
            tx.commit()?;
        }
        let query = request.query.clone();
        for (name, encoding) in &request.query_encodings {
            for (key, value) in &mut request.query {
                if key == name {
                    *value = match encoding {
                        HttpQueryEncoding::Base64 => STANDARD.encode(value.as_bytes()),
                        HttpQueryEncoding::Base64Url => URL_SAFE.encode(value.as_bytes()),
                    };
                }
            }
        }
        let url = match service.as_ref() {
            Some(s) => request_url(&s.endpoint, &request.path, &request.query)?,
            None => String::new(),
        };
        let payload = HttpPayload {
            method: request.method,
            url,
            headers: request.headers,
            body: request.body,
            credential: request.credential,
        };
        let bytes = payload.content(request.purpose).len() as u64;
        let level = self.info()?.outbound_level;
        let limits = self.outbound_limits()?;
        let used_bytes = self.outbound_used_bytes()?;
        let denial = match service.as_ref() {
            None => Some("HTTP service is not allowed in this project"),
            Some(s) if s.status != ServiceStatus::Active => Some("service is disabled"),
            Some(s) if s.purpose != request.purpose => {
                Some("service purpose does not match request")
            }
            _ if locality == ServiceLocality::External && level == OutboundLevel::Strict => {
                Some("outbound level is strict; remote HTTP is forbidden")
            }
            _ if bytes > limits.per_request_bytes => {
                Some("request exceeds the single request limit")
            }
            _ if locality == ServiceLocality::External
                && used_bytes.saturating_add(bytes) > limits.total_bytes =>
            {
                Some("request would exceed the total outbound limit")
            }
            _ => None,
        };
        let fingerprint = self.http_fingerprint(request.service.trim())?;
        Ok(HttpOutboundPreview {
            project_id: self.id().to_owned(),
            service: request.service.trim().to_owned(),
            locality,
            purpose: request.purpose,
            request: payload,
            raw_targets: request.raw_targets,
            query,
            verdict: denial.map_or(Verdict::NeedsApproval, |r| Verdict::Deny(r.into())),
            fingerprint,
            used_bytes,
            redactions,
            redaction_version: version,
            created_at: now_ms(),
        })
    }

    /// Persists only hashes and expiry. Callers must supply the same request
    /// when redeeming the id, so raw input never becomes a preview cache.
    pub fn prepare_http_outbound(
        &mut self,
        request: HttpOutboundRequest,
    ) -> Result<(String, HttpOutboundPreview)> {
        let preview = self.preview_http_outbound(request)?;
        let id = new_id();
        let tx = self.conn.transaction()?;
        tx.execute(
            "DELETE FROM outbound_http_preview WHERE created_at <= ?1 OR created_at > ?2",
            (
                preview.created_at.saturating_sub(PREVIEW_TTL_MS),
                preview.created_at,
            ),
        )?;
        tx.execute(
            "INSERT INTO outbound_http_preview (id, content_sha256, fingerprint, used_bytes, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            (&id, preview.content_sha256(), &preview.fingerprint, preview.used_bytes as i64, preview.created_at),
        )?;
        tx.commit()?;
        Ok((id, preview))
    }

    /// Redeems one project-local preview exactly once, even across processes.
    pub fn release_prepared_http_outbound(
        &mut self,
        id: &str,
        request: HttpOutboundRequest,
        approval: Approval,
    ) -> Result<HttpRelease> {
        self.ensure_active()?;
        let stored = self.conn.query_row(
            "SELECT content_sha256, fingerprint, used_bytes, created_at FROM outbound_http_preview WHERE id = ?1",
            [id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?)),
        ).optional()?.ok_or(Error::PreviewStale)?;
        if expired(stored.3) {
            return Err(Error::PreviewStale);
        }
        let mut preview = self.preview_http_outbound(request)?;
        if preview.content_sha256() != stored.0
            || preview.fingerprint != stored.1
            || i64::try_from(preview.used_bytes).ok() != Some(stored.2)
        {
            return Err(Error::PreviewStale);
        }
        if preview.verdict == Verdict::NeedsApproval && matches!(approval, Approval::Policy) {
            return Err(Error::ApprovalRequired);
        }
        if matches!(&approval, Approval::Approve(reason) | Approval::Reject(reason) if reason.trim().is_empty())
        {
            return Err(Error::ConfirmationRequired);
        }
        if self
            .conn
            .execute("DELETE FROM outbound_http_preview WHERE id = ?1", [id])?
            != 1
        {
            return Err(Error::PreviewStale);
        }
        preview.created_at = stored.3;
        self.release_http_outbound(preview, approval)
    }

    pub fn release_http_outbound(
        &mut self,
        preview: HttpOutboundPreview,
        approval: Approval,
    ) -> Result<HttpRelease> {
        self.ensure_active()?;
        if preview.project_id != self.id()
            || expired(preview.created_at)
            || preview.fingerprint != self.http_fingerprint(&preview.service)?
            || preview.used_bytes != self.outbound_used_bytes()?
        {
            return Err(Error::PreviewStale);
        }
        let content = preview.request.content(preview.purpose);
        let outcome = self.record_outbound_decision(
            DecisionRecord {
                service: &preview.service,
                locality: preview.locality,
                model: "",
                purpose: preview.purpose,
                verdict: &preview.verdict,
                content: &content,
                bytes: content.len() as u64,
                redactions: preview.redactions,
                redaction_version: preview.redaction_version,
            },
            approval,
        )?;
        if !outcome.sent {
            return Ok(HttpRelease::Denied {
                record_id: outcome.record_id,
                reason: outcome.reason.unwrap_or_default(),
            });
        }
        Ok(HttpRelease::Sent(SendableHttp {
            record_id: outcome.record_id,
            project_id: preview.project_id,
            service: preview.service,
            request: Box::new(preview.request),
            content_sha256: sha256_hex(content.as_bytes()),
            fingerprint: preview.fingerprint,
            created_at: preview.created_at,
        }))
    }

    /// Senders must recheck immediately before I/O; policy changes invalidate
    /// even released capabilities. Byte reservations do not invalidate peers.
    pub fn validate_http_outbound(&self, sendable: &SendableHttp) -> Result<()> {
        self.ensure_active()?;
        if sendable.project_id != self.id()
            || expired(sendable.created_at)
            || sendable.fingerprint != self.http_fingerprint(&sendable.service)?
        {
            return Err(Error::PreviewStale);
        }
        Ok(())
    }
}

fn expired(created_at: i64) -> bool {
    let now = now_ms();
    now < created_at || now.saturating_sub(created_at) >= PREVIEW_TTL_MS
}

fn check_purpose(purpose: OutboundPurpose) -> Result<()> {
    if purpose == OutboundPurpose::Model {
        return Err(invalid("purpose", "model", "use the model gateway API"));
    }
    Ok(())
}

fn exact_target(target: &str) -> Result<String> {
    if let Ok(ip) = target.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    if target.is_empty()
        || target
            .chars()
            .any(|c| !c.is_ascii_alphanumeric() && !matches!(c, '.' | '-'))
    {
        return Err(invalid(
            "raw target",
            "",
            "expected an exact IP or domain, not a pattern",
        ));
    }
    parse_domain("raw target", target)
}

fn validate_request(request: &HttpOutboundRequest) -> Result<()> {
    let bytes = request
        .path
        .len()
        .saturating_add(request.body.len())
        .saturating_add(
            request
                .query
                .iter()
                .chain(&request.headers)
                .map(|(k, v)| k.len().saturating_add(v.len()))
                .sum::<usize>(),
        )
        .saturating_add(request.raw_targets.iter().map(String::len).sum::<usize>());
    if bytes > MAX_INPUT_BYTES
        || request.query.len() > 128
        || request.headers.len() > 64
        || request.raw_targets.len() > 128
    {
        return Err(invalid("request", "", "input too large"));
    }
    if !matches!(request.method.as_str(), "GET" | "POST")
        || (request.method == "GET" && !request.body.is_empty())
    {
        return Err(invalid("method", "", "use GET without a body or POST"));
    }
    let mut encoded = std::collections::HashSet::new();
    for (name, _) in &request.query_encodings {
        if !encoded.insert(name) || request.query.iter().filter(|(key, _)| key == name).count() != 1
        {
            return Err(invalid(
                "query encoding",
                "",
                "encode each existing field at most once",
            ));
        }
    }
    if let Some(credential) = &request.credential {
        let valid = match credential {
            HttpCredential::Bearer => true,
            HttpCredential::InteractshSession { secret, .. } => {
                let shape_valid = match (request.method.as_str(), request.path.as_str()) {
                    ("GET", "poll") => !request
                        .query
                        .iter()
                        .any(|(k, _)| k.eq_ignore_ascii_case("secret")),
                    ("POST", "register" | "deregister") => {
                        serde_json::from_str::<serde_json::Value>(&request.body).is_ok_and(|body| {
                            body.as_object()
                                .is_some_and(|fields| !fields.contains_key("secret-key"))
                        })
                    }
                    _ => false,
                };
                request.purpose == OutboundPurpose::Oob
                    && (8..=256).contains(&secret.len())
                    && secret.bytes().all(|b| b.is_ascii_graphic())
                    && shape_valid
            }
            HttpCredential::Header(name) => {
                matches!(
                    name.to_ascii_lowercase().as_str(),
                    "x-api-key" | "api-key" | "x-auth-token" | "x-quaketoken"
                ) || (request.purpose == OutboundPurpose::Oob
                    && name.eq_ignore_ascii_case("authorization"))
            }
            HttpCredential::Query(name) => {
                matches!(
                    name.as_str(),
                    "key" | "api-key" | "api_key" | "access_token" | "token"
                ) && !request
                    .query
                    .iter()
                    .any(|(key, _)| key.eq_ignore_ascii_case(name))
            }
        };
        if !valid {
            return Err(invalid(
                "credential",
                "",
                "unsupported or duplicate credential slot",
            ));
        }
    }
    // Validate against a constant base even when the named service is absent.
    request_url("https://validation.invalid/api/", &request.path, &[])?;
    let mut names = std::collections::HashSet::new();
    for (name, value) in &request.headers {
        let name = name.to_ascii_lowercase();
        if !matches!(
            name.as_str(),
            "content-type" | "accept" | "user-agent" | "x-request-id"
        ) || !names.insert(name)
            || value.bytes().any(|b| b < 32 || b == 127)
        {
            return Err(invalid(
                "header",
                "",
                "unsupported, duplicate or malformed header",
            ));
        }
    }
    for (name, _) in &request.query {
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(invalid("query field", "", "invalid field name"));
        }
    }
    Ok(())
}

fn request_url(endpoint: &str, path: &str, query: &[(String, String)]) -> Result<String> {
    let bad = || {
        invalid(
            "path",
            "",
            "request must stay within the registered service directory",
        )
    };
    if path.starts_with('/')
        || path.contains(['?', '#', '\\', ':'])
        || path.chars().any(char::is_control)
    {
        return Err(bad());
    }
    let base = Url::parse(endpoint).map_err(|_| bad())?;
    let mut url = base.join(path).map_err(|_| bad())?;
    if url.origin() != base.origin() || !url.path().starts_with(base.path()) {
        return Err(bad());
    }
    if !query.is_empty() {
        url.query_pairs_mut()
            .extend_pairs(query.iter().map(|(k, v)| (k, v)));
    }
    Ok(url.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_previews_fail_closed_even_after_clock_rollback() {
        assert!(expired(now_ms().saturating_sub(PREVIEW_TTL_MS)));
        assert!(expired(now_ms().saturating_add(PREVIEW_TTL_MS)));
        assert!(!expired(now_ms()));
    }
}
