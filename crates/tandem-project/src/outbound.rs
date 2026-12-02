//! Outbound gateway: the only path by which project content may reach a model
//! service (design §5.2, §6.5, ADR 0006).
//!
//! A request is first previewed: the gateway picks the service from the
//! project's own allow list, redacts the text for the outbound level, and
//! decides whether it may go, must wait for a human, or is denied. Releasing a
//! preview records the decision and, if allowed, hands back a [`Sendable`]
//! holding exactly the previewed text. The gateway performs no network I/O.

use std::net::IpAddr;

use rusqlite::OptionalExtension;
use serde_json::json;
use url::{Host, Url};

use crate::audit::{self, Event};
use crate::error::{Error, Result, invalid};
use crate::model::{
    Actor, AssetKind, AutonomyLevel, DecidedBy, MessageRole, ModelProtocol, OutboundDecision,
    OutboundLevel, OutboundPurpose, ServiceLocality, ServiceStatus, TargetKind,
};
use crate::project::{Project, new_id, now_ms, record_change};
use crate::redact::{self, Mode, ProjectHosts};
use crate::traffic::{len_i64, sha256_hex, write_blob};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewService {
    pub name: String,
    pub endpoint: String,
    pub locality: ServiceLocality,
    pub protocol: ModelProtocol,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundService {
    pub id: String,
    pub name: String,
    /// Normalized URL.
    pub endpoint: String,
    pub locality: ServiceLocality,
    pub protocol: ModelProtocol,
    pub status: ServiceStatus,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Byte limits on redacted text; the total counts external services only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboundLimits {
    pub per_request_bytes: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundMessage {
    pub role: MessageRole,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundRequest {
    /// Name of a service on the project's allow list.
    pub service: String,
    pub model: String,
    pub messages: Vec<OutboundMessage>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    NeedsApproval,
    Deny(String),
}

/// What would be sent, and the policy's verdict. Only the gateway creates
/// one; releasing it checks that nothing it depends on has changed.
#[derive(Debug)]
pub struct OutboundPreview {
    project_id: String,
    service: String,
    locality: ServiceLocality,
    endpoint: Option<String>,
    model: String,
    messages: Vec<OutboundMessage>,
    redactions: u64,
    redaction_version: Option<i64>,
    bytes: u64,
    verdict: Verdict,
    fingerprint: String,
}

impl OutboundPreview {
    pub fn verdict(&self) -> &Verdict {
        &self.verdict
    }

    /// The redacted messages, exactly as they would be sent.
    pub fn messages(&self) -> &[OutboundMessage] {
        &self.messages
    }

    /// How many values were replaced with placeholders.
    pub fn redactions(&self) -> u64 {
        self.redactions
    }

    /// Size of the message text in bytes, as counted against the limits.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// SHA-256 of the content a release records, so a human can approve
    /// exactly the request they reviewed.
    pub fn content_sha256(&self) -> String {
        sha256_hex(record_content(&self.model, &self.messages).as_bytes())
    }

    pub fn service(&self) -> &str {
        &self.service
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Approval {
    /// No human involved; only requests the policy allows by itself go.
    Policy,
    /// A human approved after reading the preview; the reason is recorded.
    Approve(String),
    Reject(String),
}

/// A released request, ready for a model client to send.
#[derive(Debug)]
pub struct Sendable {
    record_id: String,
    endpoint: String,
    model: String,
    messages: Vec<OutboundMessage>,
}

impl Sendable {
    pub fn record_id(&self) -> &str {
        &self.record_id
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn model(&self) -> &str {
        &self.model
    }

    pub fn messages(&self) -> &[OutboundMessage] {
        &self.messages
    }
}

#[derive(Debug)]
pub enum Release {
    Sent(Sendable),
    Denied { record_id: String, reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundRecord {
    pub id: String,
    pub service: String,
    pub model: String,
    pub purpose: OutboundPurpose,
    pub locality: ServiceLocality,
    /// Blob holding the redacted request as JSON.
    pub content_sha256: String,
    pub redaction_version: Option<i64>,
    pub decision: OutboundDecision,
    pub decided_by: DecidedBy,
    pub bytes_sent: u64,
    pub reason: Option<String>,
    pub created_at: i64,
}

pub(crate) struct DecisionRecord<'a> {
    pub service: &'a str,
    pub locality: ServiceLocality,
    pub model: &'a str,
    pub purpose: OutboundPurpose,
    pub verdict: &'a Verdict,
    pub content: &'a str,
    pub bytes: u64,
    pub redactions: u64,
    pub redaction_version: Option<i64>,
}

pub(crate) struct DecisionOutcome {
    pub record_id: String,
    pub sent: bool,
    pub reason: Option<String>,
}

const SERVICE_COLUMNS: &str =
    "id, name, endpoint, locality, protocol, status, created_at, updated_at";

impl Project {
    pub fn add_outbound_service(&mut self, new: NewService) -> Result<OutboundService> {
        self.ensure_active()?;
        let name = new.name.trim();
        if name.is_empty() {
            return Err(invalid("service name", &new.name, "empty"));
        }
        let endpoint = parse_endpoint(&new.endpoint, new.locality)?;
        if self.outbound_service(name)?.is_some() {
            return Err(invalid("service name", name, "already exists"));
        }
        let now = now_ms();
        let id = new_id();
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO outbound_service (id, name, endpoint, locality, protocol, status, origin, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'active', 'human', ?6, ?6)",
            (
                &id,
                name,
                &endpoint,
                new.locality.as_str(),
                new.protocol.as_str(),
                now,
            ),
        )?;
        audit::append(
            &tx,
            Event {
                name: "outbound_service.added",
                actor: Some(Actor::Human),
                data: json!({
                    "id": id,
                    "name": name,
                    "endpoint": endpoint,
                    "locality": new.locality.as_str(),
                    "protocol": new.protocol.as_str(),
                }),
            },
            now,
        )?;
        tx.commit()?;
        Ok(OutboundService {
            id,
            name: name.to_owned(),
            endpoint,
            locality: new.locality,
            protocol: new.protocol,
            status: ServiceStatus::Active,
            created_at: now,
            updated_at: now,
        })
    }

    pub fn outbound_services(&self) -> Result<Vec<OutboundService>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {SERVICE_COLUMNS} FROM outbound_service WHERE transport = 'model' ORDER BY rowid"
        ))?;
        let rows = stmt.query_map([], service_row)?;
        rows.map(|raw| raw?.into_service()).collect()
    }

    pub fn set_outbound_service_status(&mut self, name: &str, status: ServiceStatus) -> Result<()> {
        self.ensure_active()?;
        let service = self
            .outbound_service(name)?
            .ok_or_else(|| Error::NotFound {
                kind: "outbound service",
                id: name.to_owned(),
            })?;
        if service.status == status {
            return Ok(());
        }
        let now = now_ms();
        let tx = self.conn.transaction()?;
        tx.execute(
            "UPDATE outbound_service SET status = ?1, updated_at = ?2 WHERE id = ?3",
            (status.as_str(), now, &service.id),
        )?;
        record_change(
            &tx,
            "outbound_service",
            &service.id,
            "status",
            Some(service.status.as_str()),
            status.as_str(),
            Actor::Human,
            None,
            now,
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn outbound_limits(&self) -> Result<OutboundLimits> {
        let (per_request, total) = self.conn.query_row(
            "SELECT per_request_bytes, total_bytes FROM outbound_limit WHERE id = 1",
            [],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
        )?;
        Ok(OutboundLimits {
            per_request_bytes: u64::try_from(per_request).unwrap_or(0),
            total_bytes: u64::try_from(total).unwrap_or(0),
        })
    }

    /// Lowering takes effect at once; raising either limit lets more data
    /// leave the machine, so it needs a reason (design §5.3).
    pub fn set_outbound_limits(
        &mut self,
        limits: OutboundLimits,
        reason: Option<&str>,
    ) -> Result<()> {
        self.ensure_active()?;
        let to_i64 = |field, v: u64| {
            i64::try_from(v)
                .ok()
                .filter(|v| *v > 0)
                .ok_or_else(|| invalid(field, &v.to_string(), "must be between 1 and i64::MAX"))
        };
        let per_request = to_i64("per_request_bytes", limits.per_request_bytes)?;
        let total = to_i64("total_bytes", limits.total_bytes)?;
        let current = self.outbound_limits()?;
        if current == limits {
            return Ok(());
        }
        let reason = reason.map(str::trim).filter(|r| !r.is_empty());
        let raised = limits.per_request_bytes > current.per_request_bytes
            || limits.total_bytes > current.total_bytes;
        if raised && reason.is_none() {
            return Err(Error::ConfirmationRequired);
        }
        let show = |l: OutboundLimits| format!("{}/{}", l.per_request_bytes, l.total_bytes);
        let now = now_ms();
        let id = self.id().to_owned();
        let tx = self.conn.transaction()?;
        tx.execute(
            "UPDATE outbound_limit SET per_request_bytes = ?1, total_bytes = ?2, updated_at = ?3 WHERE id = 1",
            (per_request, total, now),
        )?;
        record_change(
            &tx,
            "project",
            &id,
            "outbound_limits",
            Some(&show(current)),
            &show(limits),
            Actor::Human,
            reason,
            now,
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Bytes released to external services so far.
    pub fn outbound_used_bytes(&self) -> Result<u64> {
        let used: i64 = self.conn.query_row(
            "SELECT coalesce(sum(bytes_sent), 0) FROM outbound_record WHERE locality = 'external'",
            [],
            |row| row.get(0),
        )?;
        Ok(u64::try_from(used).unwrap_or(0))
    }

    /// Redacts the request and decides on it without sending or recording
    /// anything. New placeholder mappings are stored so they stay stable.
    pub fn preview_outbound(&mut self, request: OutboundRequest) -> Result<OutboundPreview> {
        self.ensure_active()?;
        let model = request.model.trim().to_owned();
        if model.is_empty() {
            return Err(invalid("model", &request.model, "empty"));
        }
        if request.messages.is_empty() {
            return Err(invalid("messages", "[]", "no messages"));
        }
        let level = self.info()?.outbound_level;
        let service = self.outbound_service(request.service.trim())?;
        // An unknown service is treated as external so its stored record is redacted too.
        let locality = service
            .as_ref()
            .map_or(ServiceLocality::External, |s| s.locality);
        let mode = match (locality, level) {
            (ServiceLocality::Local, _) => None,
            (ServiceLocality::External, OutboundLevel::Open) => Some(Mode::Protected),
            (ServiceLocality::External, _) => Some(Mode::Full),
        };

        let (messages, redactions, redaction_version) = match mode {
            None => (request.messages, 0, None),
            Some(mode) => {
                let sealer = self.sealer.as_ref().ok_or(Error::RedactionLocked)?;
                let mut hosts = self.project_hosts()?;
                let now = now_ms();
                let tx = self.conn.transaction()?;
                hosts.names.extend(redact::known_hosts(&tx, sealer)?);
                let secrets = redact::known_secrets(&tx, sealer)?;
                let mut messages = Vec::with_capacity(request.messages.len());
                let mut count = 0;
                for m in request.messages {
                    let (text, n) =
                        redact::redact(&tx, sealer, &m.text, mode, &hosts, &secrets, now)?;
                    count += n;
                    messages.push(OutboundMessage { role: m.role, text });
                }
                let version: i64 =
                    tx.query_row("SELECT count(*) FROM redaction_entry", [], |row| row.get(0))?;
                tx.commit()?;
                (messages, count, Some(version))
            }
        };
        let bytes = messages.iter().map(|m| m.text.len() as u64).sum();
        let verdict = self.verdict(service.as_ref(), &model, level, bytes)?;
        let fingerprint = self.fingerprint(service.as_ref(), &model)?;
        Ok(OutboundPreview {
            project_id: self.id().to_owned(),
            service: request.service.trim().to_owned(),
            locality,
            endpoint: service.as_ref().map(|s| s.endpoint.clone()),
            model,
            messages,
            redactions,
            redaction_version,
            bytes,
            verdict,
            fingerprint,
        })
    }

    /// Records the decision on a preview. A denied preview stays denied
    /// whatever the approval; a preview needing approval only goes with a
    /// human's approval.
    pub fn release_outbound(
        &mut self,
        preview: OutboundPreview,
        approval: Approval,
    ) -> Result<Release> {
        self.ensure_active()?;
        let service = self.outbound_service(&preview.service)?;
        if preview.project_id != self.id()
            || preview.fingerprint != self.fingerprint(service.as_ref(), &preview.model)?
        {
            return Err(Error::PreviewStale);
        }
        let content = record_content(&preview.model, &preview.messages);
        let outcome = self.record_outbound_decision(
            DecisionRecord {
                service: &preview.service,
                locality: preview.locality,
                model: &preview.model,
                purpose: OutboundPurpose::Model,
                verdict: &preview.verdict,
                content: &content,
                bytes: preview.bytes,
                redactions: preview.redactions,
                redaction_version: preview.redaction_version,
            },
            approval,
        )?;
        match (outcome.sent, preview.endpoint) {
            (true, Some(endpoint)) => Ok(Release::Sent(Sendable {
                record_id: outcome.record_id,
                endpoint,
                model: preview.model,
                messages: preview.messages,
            })),
            _ => Ok(Release::Denied {
                record_id: outcome.record_id,
                reason: outcome.reason.unwrap_or_default(),
            }),
        }
    }

    pub(crate) fn record_outbound_decision(
        &mut self,
        record: DecisionRecord<'_>,
        approval: Approval,
    ) -> Result<DecisionOutcome> {
        let human = |r: &str| Some(r.trim()).filter(|r| !r.is_empty()).map(str::to_owned);
        let (decision, decided_by, reason) = match (record.verdict, approval) {
            (Verdict::Deny(r), _) => (OutboundDecision::Denied, DecidedBy::Policy, Some(r.clone())),
            (Verdict::NeedsApproval, Approval::Policy) => return Err(Error::ApprovalRequired),
            (_, Approval::Approve(r)) => {
                let r = human(&r).ok_or(Error::ConfirmationRequired)?;
                (OutboundDecision::Approved, DecidedBy::Human, Some(r))
            }
            (_, Approval::Reject(r)) => (OutboundDecision::Rejected, DecidedBy::Human, human(&r)),
            (Verdict::Allow, Approval::Policy) => {
                (OutboundDecision::Allowed, DecidedBy::Policy, None)
            }
        };
        let sent = matches!(
            decision,
            OutboundDecision::Allowed | OutboundDecision::Approved
        );
        let bytes_sent = if sent { record.bytes } else { 0 };
        let content = record.content;
        let sha = sha256_hex(content.as_bytes());
        write_blob(&self.blobs_dir(), &sha, content.as_bytes())?;

        let now = now_ms();
        let record_id = new_id();
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO blob (sha256, size, media_type, created_at)
             VALUES (?1, ?2, 'application/json', ?3) ON CONFLICT (sha256) DO NOTHING",
            (&sha, len_i64(content.len()), now),
        )?;
        tx.execute(
            "INSERT INTO outbound_record
               (id, provider, model, content_sha256, redaction_version, decision, decided_by,
                bytes_sent, locality, reason, created_at, purpose)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            rusqlite::params![
                &record_id,
                record.service,
                record.model,
                &sha,
                record.redaction_version,
                decision.as_str(),
                decided_by.as_str(),
                i64::try_from(bytes_sent).unwrap_or(i64::MAX),
                record.locality.as_str(),
                &reason,
                now,
                record.purpose.as_str(),
            ],
        )?;
        // Metadata only: the content lives in the blob, the mapping in the database.
        audit::append(
            &tx,
            Event {
                name: "outbound.decided",
                actor: (decided_by == DecidedBy::Human).then_some(Actor::Human),
                data: json!({
                    "record": record_id,
                    "service": record.service,
                    "locality": record.locality.as_str(),
                    "model": record.model,
                    "purpose": record.purpose.as_str(),
                    "decision": decision.as_str(),
                    "decided_by": decided_by.as_str(),
                    "bytes_sent": bytes_sent,
                    "redactions": record.redactions,
                    "content_sha256": sha,
                }),
            },
            now,
        )?;
        tx.commit()?;

        Ok(DecisionOutcome {
            record_id,
            sent,
            reason,
        })
    }

    pub fn outbound_records(&self) -> Result<Vec<OutboundRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, provider, model, locality, content_sha256, redaction_version, decision,
                    decided_by, bytes_sent, reason, created_at, purpose
             FROM outbound_record ORDER BY rowid",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, Option<i64>>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, i64>(8)?,
                row.get::<_, Option<String>>(9)?,
                row.get::<_, i64>(10)?,
                row.get::<_, String>(11)?,
            ))
        })?;
        let mut records = Vec::new();
        for raw in rows {
            let raw = raw?;
            records.push(OutboundRecord {
                id: raw.0,
                service: raw.1,
                model: raw.2,
                purpose: raw.11.parse()?,
                locality: raw.3.parse()?,
                content_sha256: raw.4,
                redaction_version: raw.5,
                decision: raw.6.parse()?,
                decided_by: raw.7.parse()?,
                bytes_sent: u64::try_from(raw.8).unwrap_or(0),
                reason: raw.9,
                created_at: raw.10,
            });
        }
        Ok(records)
    }

    /// Maps placeholders in a model reply back to the original values, for
    /// local display only.
    pub fn restore_placeholders(&self, text: &str) -> Result<String> {
        redact::restore(&self.conn, self.sealer.as_ref(), text)
    }

    pub(crate) fn outbound_service(&self, name: &str) -> Result<Option<OutboundService>> {
        self.conn
            .query_row(
                &format!("SELECT {SERVICE_COLUMNS} FROM outbound_service WHERE name = ?1"),
                [name],
                service_row,
            )
            .optional()?
            .map(RawService::into_service)
            .transpose()
    }

    fn verdict(
        &self,
        service: Option<&OutboundService>,
        model: &str,
        level: OutboundLevel,
        bytes: u64,
    ) -> Result<Verdict> {
        let deny = |reason: &str| Ok(Verdict::Deny(reason.to_owned()));
        if self.info()?.autonomy_level == AutonomyLevel::Manual {
            return deny("AI autonomy is manual; nothing is sent to models");
        }
        let Some(service) = service.filter(|s| s.status == ServiceStatus::Active) else {
            return deny("service is not allowed in this project");
        };
        let transport: String = self.conn.query_row(
            "SELECT transport FROM outbound_service WHERE id = ?1",
            [&service.id],
            |row| row.get(0),
        )?;
        if transport != "model" {
            return deny("HTTP services cannot be used for model requests");
        }
        let external = service.locality == ServiceLocality::External;
        if external && level == OutboundLevel::Strict {
            return deny("outbound level is strict; only local services may be used");
        }
        let limits = self.outbound_limits()?;
        if bytes > limits.per_request_bytes {
            return deny("request exceeds the single request limit");
        }
        if external && self.outbound_used_bytes()?.saturating_add(bytes) > limits.total_bytes {
            return deny("request would exceed the total outbound limit");
        }
        if let Some(reason) = self.budget_denial(service, model)? {
            return deny(reason);
        }
        Ok(if external && level == OutboundLevel::Controlled {
            Verdict::NeedsApproval
        } else {
            Verdict::Allow
        })
    }

    /// Everything a verdict depends on except the request itself.
    fn fingerprint(&self, service: Option<&OutboundService>, model: &str) -> Result<String> {
        let info = self.info()?;
        let limits = self.outbound_limits()?;
        let service_ref = service;
        let service = service.map_or_else(
            || "-".to_owned(),
            |s| format!("{}|{}|{}|{}", s.id, s.endpoint, s.status, s.updated_at),
        );
        // A reset replaces the key and empties the mapping, so it must void previews.
        let key: Option<(String, i64)> = self
            .conn
            .query_row(
                "SELECT check_value, created_at FROM redaction_key",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let key = key.map_or_else(|| "-".to_owned(), |(c, at)| format!("{c}@{at}"));
        Ok(format!(
            "{}|{}|{}|{}/{}|{}|{}|{}",
            info.outbound_level,
            info.autonomy_level,
            service,
            limits.per_request_bytes,
            limits.total_bytes,
            self.outbound_used_bytes()?,
            key,
            self.cost_fingerprint(service_ref, model)?,
        ))
    }

    /// Host names from scope rules and assets, which identify the target.
    fn project_hosts(&self) -> Result<ProjectHosts> {
        let mut hosts = ProjectHosts::default();
        let add_name = |hosts: &mut ProjectHosts, host: &str| {
            let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
            if !host.is_empty() && host.parse::<IpAddr>().is_err() {
                hosts.names.insert(host);
            }
        };
        let url_host = |text: &str| {
            Url::parse(text)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
        };
        for rule in self.rules()? {
            match rule.target_kind {
                TargetKind::Host => add_name(&mut hosts, &rule.target),
                TargetKind::Domain => hosts.domains.push(rule.target.to_ascii_lowercase()),
                TargetKind::UrlPrefix => {
                    if let Some(h) = url_host(&rule.target) {
                        add_name(&mut hosts, &h);
                    }
                }
                TargetKind::Cidr | TargetKind::Repository => {}
            }
        }
        for asset in self.assets()? {
            match asset.kind {
                AssetKind::Host => add_name(&mut hosts, &asset.value),
                AssetKind::Domain => hosts.domains.push(asset.value.to_ascii_lowercase()),
                AssetKind::Url => {
                    if let Some(h) = url_host(&asset.value) {
                        add_name(&mut hosts, &h);
                    }
                }
                AssetKind::Repository => {}
            }
        }
        Ok(hosts)
    }
}

/// Local services must be loopback, so their content stays on the machine;
/// external ones must use TLS. Credentials in the URL are refused because the
/// endpoint is shown and audited.
pub(crate) fn parse_endpoint(input: &str, locality: ServiceLocality) -> Result<String> {
    const FIELD: &str = "endpoint";
    let url = Url::parse(input.trim()).map_err(|_| invalid(FIELD, input, "not a URL"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(invalid(FIELD, input, "credentials in the URL"));
    }
    let host = url.host().ok_or_else(|| invalid(FIELD, input, "no host"))?;
    match locality {
        ServiceLocality::Local => {
            if !matches!(url.scheme(), "http" | "https") {
                return Err(invalid(FIELD, input, "local services use http or https"));
            }
            let loopback = match host {
                Host::Domain(d) => d.eq_ignore_ascii_case("localhost"),
                Host::Ipv4(ip) => ip.is_loopback(),
                Host::Ipv6(ip) => ip.is_loopback(),
            };
            if !loopback {
                return Err(invalid(
                    FIELD,
                    input,
                    "local services must be on a loopback address",
                ));
            }
        }
        ServiceLocality::External => {
            if url.scheme() != "https" {
                return Err(invalid(FIELD, input, "external services must use https"));
            }
        }
    }
    Ok(url.to_string())
}

/// The redacted request as stored in the record's blob.
fn record_content(model: &str, messages: &[OutboundMessage]) -> String {
    json!({
        "model": model,
        "messages": messages.iter().map(|m| json!({
            "role": m.role.as_str(),
            "text": m.text,
        })).collect::<Vec<_>>(),
    })
    .to_string()
}

struct RawService(String, String, String, String, String, String, i64, i64);

fn service_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawService> {
    Ok(RawService(
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
    ))
}

impl RawService {
    fn into_service(self) -> Result<OutboundService> {
        Ok(OutboundService {
            id: self.0,
            name: self.1,
            endpoint: self.2,
            locality: self.3.parse()?,
            protocol: self.4.parse()?,
            status: self.5.parse()?,
            created_at: self.6,
            updated_at: self.7,
        })
    }
}
