//! Copilot agent loop storage (design §8, ADR 0010).
//!
//! A turn is one model call that already went through the outbound gateway;
//! it may only be recorded against a released outbound record. The model can
//! propose HTTP requests, which wait for a person, and add observations,
//! which are stored as untrusted AI output. Nothing here sends anything.

use rusqlite::{Connection, OptionalExtension, Row, Transaction};
use serde_json::{Value, json};
use url::Url;

use crate::audit::{self, Event};
use crate::error::{Error, Result, invalid};
use crate::findings::insert_observation;
use crate::model::{
    Actor, AutonomyLevel, CodeLocation, HttpLocation, Location, NewObservation, ProposalStatus,
};
use crate::project::{Project, new_id, now_ms};
use crate::redact;

/// Upper bounds on what one reply can propose.
pub const MAX_PROPOSALS: usize = 10;
pub const MAX_OBSERVATIONS: usize = 20;
const MAX_URL: usize = 8 * 1024;
const MAX_HEADERS: usize = 50;
const MAX_BODY: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSession {
    pub id: String,
    pub title: String,
    pub created_at: i64,
    pub updated_at: i64,
}

/// An HTTP request as the model proposed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposedRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

#[derive(Debug, Clone)]
pub struct NewProposal {
    pub request: ProposedRequest,
    pub rationale: Option<String>,
}

/// One model call to record. Text may hold redaction placeholders; they are
/// restored before anything is stored.
#[derive(Debug, Clone)]
pub struct NewAgentTurn {
    pub session_id: String,
    pub outbound_record_id: String,
    pub prompt: String,
    pub reply: String,
    pub requests: Vec<NewProposal>,
    /// Stored with origin `ai` and untrusted, whatever `origin` says.
    pub observations: Vec<NewObservation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentTurnRecorded {
    pub turn_id: String,
    pub proposals: Vec<String>,
    pub observations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentTurn {
    pub id: String,
    pub session_id: String,
    pub outbound_record_id: String,
    pub prompt: String,
    pub reply: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentProposal {
    pub id: String,
    pub turn_id: String,
    pub request: ProposedRequest,
    pub rationale: Option<String>,
    pub status: ProposalStatus,
    /// Why a person approved or rejected it.
    pub reason: Option<String>,
    pub exchange_id: Option<String>,
    pub error: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// What happened when an approved proposal was handed to replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProposalOutcome {
    Sent {
        exchange_id: String,
    },
    /// Blocked or failed; a blocked attempt may still have a recorded exchange.
    Failed {
        exchange_id: Option<String>,
        error: String,
    },
}

const PROPOSAL_SELECT: &str = "SELECT p.id, p.turn_id, p.request, p.rationale, p.status,
       p.reason, p.exchange_id, p.error, p.created_at, p.updated_at
     FROM agent_proposal p";

impl Project {
    pub fn start_agent_session(&mut self, title: &str) -> Result<AgentSession> {
        self.ensure_active()?;
        let title = title.trim();
        if title.is_empty() {
            return Err(invalid("session title", title, "empty"));
        }
        let id = new_id();
        let now = now_ms();
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO session (id, title, status, origin, created_at, updated_at)
             VALUES (?1, ?2, 'open', 'human', ?3, ?3)",
            (&id, title, now),
        )?;
        audit::append(
            &tx,
            Event {
                name: "agent.session_started",
                actor: Some(Actor::Human),
                data: json!({ "session_id": &id }),
            },
            now,
        )?;
        tx.commit()?;
        Ok(AgentSession {
            id,
            title: title.to_owned(),
            created_at: now,
            updated_at: now,
        })
    }

    /// All sessions, oldest first.
    pub fn agent_sessions(&self) -> Result<Vec<AgentSession>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, coalesce(title, ''), created_at, updated_at FROM session ORDER BY rowid",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(AgentSession {
                id: row.get(0)?,
                title: row.get(1)?,
                created_at: row.get(2)?,
                updated_at: row.get(3)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Records a model reply with its proposals and observations in one
    /// transaction; any invalid part refuses the whole turn.
    pub fn record_agent_turn(&mut self, new: NewAgentTurn) -> Result<AgentTurnRecorded> {
        self.ensure_active()?;
        self.ensure_agent_enabled()?;
        if new.requests.len() > MAX_PROPOSALS {
            return Err(invalid("proposals", "", "too many in one turn"));
        }
        if new.observations.len() > MAX_OBSERVATIONS {
            return Err(invalid("observations", "", "too many in one turn"));
        }
        let restore = |text: &str| redact::restore(&self.conn, self.sealer.as_ref(), text);
        let prompt = restore(&new.prompt)?;
        let reply = restore(&new.reply)?;
        let mut requests = Vec::with_capacity(new.requests.len());
        for p in &new.requests {
            let request = ProposedRequest {
                method: p.request.method.clone(),
                url: restore(&p.request.url)?,
                headers: p
                    .request
                    .headers
                    .iter()
                    .map(|(k, v)| Ok((k.clone(), restore(v)?)))
                    .collect::<Result<_>>()?,
                body: restore(&p.request.body)?,
            };
            let rationale = p.rationale.as_deref().map(restore).transpose()?;
            requests.push((normalize_request(request)?, optional_text(rationale)));
        }
        let mut observations = Vec::with_capacity(new.observations.len());
        for o in &new.observations {
            let location = match &o.location {
                Some(Location::Http(l)) => Some(Location::Http(HttpLocation {
                    url: restore(&l.url)?,
                    method: l.method.clone(),
                    parameter: l.parameter.as_deref().map(restore).transpose()?,
                    http_exchange_id: l.http_exchange_id.clone(),
                })),
                Some(Location::Code(l)) => Some(Location::Code(CodeLocation {
                    file_path: restore(&l.file_path)?,
                    ..l.clone()
                })),
                None => None,
            };
            observations.push(NewObservation {
                title: restore(&o.title)?,
                detail: o.detail.as_deref().map(restore).transpose()?,
                location,
                origin: Actor::Ai,
                ..o.clone()
            });
        }

        let dir = self.blobs_dir();
        let tx = self.conn.transaction()?;
        ensure_session(&tx, &new.session_id)?;
        ensure_released(&tx, &new.outbound_record_id)?;
        let turn_id = new_id();
        let now = now_ms();
        tx.execute(
            "INSERT INTO agent_turn (id, session_id, outbound_record_id, prompt, reply, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            (
                &turn_id,
                &new.session_id,
                &new.outbound_record_id,
                &prompt,
                &reply,
                now,
            ),
        )?;
        let mut proposals = Vec::with_capacity(requests.len());
        for (request, rationale) in &requests {
            let id = new_id();
            tx.execute(
                "INSERT INTO agent_proposal
                   (id, turn_id, kind, request, rationale, status, created_at, updated_at)
                 VALUES (?1, ?2, 'http_request', ?3, ?4, 'pending', ?5, ?5)",
                (&id, &turn_id, request_json(request), rationale, now),
            )?;
            proposals.push(id);
        }
        let mut observation_ids = Vec::with_capacity(observations.len());
        for o in &mut observations {
            o.origin_detail = Some(format!("agent turn {turn_id}"));
            observation_ids.push(insert_observation(&tx, &dir, o)?.id);
        }
        tx.execute(
            "UPDATE session SET updated_at = ?2 WHERE id = ?1",
            (&new.session_id, now),
        )?;
        audit::append(
            &tx,
            Event {
                name: "agent.turn_recorded",
                actor: Some(Actor::Ai),
                data: json!({
                    "turn_id": &turn_id,
                    "session_id": &new.session_id,
                    "outbound_record_id": &new.outbound_record_id,
                    "proposal_ids": &proposals,
                    "observation_ids": &observation_ids,
                }),
            },
            now,
        )?;
        tx.commit()?;
        Ok(AgentTurnRecorded {
            turn_id,
            proposals,
            observations: observation_ids,
        })
    }

    /// Turns of a session, oldest first.
    pub fn agent_turns(&self, session_id: &str) -> Result<Vec<AgentTurn>> {
        ensure_session(&self.conn, session_id)?;
        let mut stmt = self.conn.prepare(
            "SELECT id, session_id, outbound_record_id, prompt, reply, created_at
             FROM agent_turn WHERE session_id = ?1 ORDER BY created_at, rowid",
        )?;
        let rows = stmt.query_map([session_id], |row| {
            Ok(AgentTurn {
                id: row.get(0)?,
                session_id: row.get(1)?,
                outbound_record_id: row.get(2)?,
                prompt: row.get(3)?,
                reply: row.get(4)?,
                created_at: row.get(5)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Proposals of a session, oldest first.
    pub fn agent_proposals(&self, session_id: &str) -> Result<Vec<AgentProposal>> {
        ensure_session(&self.conn, session_id)?;
        let mut stmt = self.conn.prepare(&format!(
            "{PROPOSAL_SELECT} JOIN agent_turn t ON t.id = p.turn_id
             WHERE t.session_id = ?1 ORDER BY p.created_at, p.rowid"
        ))?;
        let mut rows = stmt.query([session_id])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(read_proposal(row)?);
        }
        Ok(out)
    }

    pub fn agent_proposal(&self, id: &str) -> Result<AgentProposal> {
        proposal(&self.conn, id)
    }

    /// A person approves a pending proposal and gets the request to hand to
    /// replay, which still checks scope. Each proposal is approved at most once.
    pub fn approve_proposal(&mut self, id: &str, reason: Option<&str>) -> Result<ProposedRequest> {
        self.ensure_active()?;
        self.ensure_agent_enabled()?;
        let request = self
            .decide_proposal(id, ProposalStatus::Approved, reason)?
            .request;
        Ok(request)
    }

    /// Rejecting sends nothing, so it works at any autonomy level.
    pub fn reject_proposal(&mut self, id: &str, reason: Option<&str>) -> Result<()> {
        self.ensure_active()?;
        self.decide_proposal(id, ProposalStatus::Rejected, reason)?;
        Ok(())
    }

    /// Records what replay did with an approved proposal.
    pub fn finish_proposal(&mut self, id: &str, outcome: ProposalOutcome) -> Result<()> {
        self.ensure_active()?;
        let tx = self.conn.transaction()?;
        let current = proposal(&tx, id)?;
        if current.status != ProposalStatus::Approved {
            return Err(Error::ProposalDecided {
                id: id.to_owned(),
                status: current.status,
            });
        }
        let (status, exchange, error) = match &outcome {
            ProposalOutcome::Sent { exchange_id } => {
                (ProposalStatus::Executed, Some(exchange_id.as_str()), None)
            }
            ProposalOutcome::Failed { exchange_id, error } => (
                ProposalStatus::Failed,
                exchange_id.as_deref(),
                Some(error.trim()),
            ),
        };
        if let Some(exchange) = exchange {
            ensure_exchange(&tx, exchange)?;
        }
        let now = now_ms();
        tx.execute(
            "UPDATE agent_proposal SET status = ?2, exchange_id = ?3, error = ?4, updated_at = ?5
             WHERE id = ?1",
            (id, status.as_str(), exchange, error, now),
        )?;
        audit::append(
            &tx,
            Event {
                name: "agent.proposal_finished",
                actor: Some(Actor::Ai),
                data: json!({
                    "proposal_id": id,
                    "status": status.as_str(),
                    "http_exchange_id": exchange,
                }),
            },
            now,
        )?;
        tx.commit()?;
        Ok(())
    }

    fn ensure_agent_enabled(&self) -> Result<()> {
        match self.info()?.autonomy_level {
            AutonomyLevel::Manual => Err(Error::AgentDisabled),
            AutonomyLevel::Copilot | AutonomyLevel::Autonomous => Ok(()),
        }
    }

    /// Moves a pending proposal to `status` in one transaction, so two
    /// decisions on the same proposal cannot both succeed.
    fn decide_proposal(
        &mut self,
        id: &str,
        status: ProposalStatus,
        reason: Option<&str>,
    ) -> Result<AgentProposal> {
        let reason = optional_text(reason.map(str::to_owned));
        let tx = self.conn.transaction()?;
        let current = proposal(&tx, id)?;
        if current.status != ProposalStatus::Pending {
            return Err(Error::ProposalDecided {
                id: id.to_owned(),
                status: current.status,
            });
        }
        let now = now_ms();
        tx.execute(
            "UPDATE agent_proposal SET status = ?2, reason = ?3, updated_at = ?4
             WHERE id = ?1 AND status = 'pending'",
            (id, status.as_str(), &reason, now),
        )?;
        audit::append(
            &tx,
            Event {
                name: "agent.proposal_decided",
                actor: Some(Actor::Human),
                data: json!({ "proposal_id": id, "status": status.as_str() }),
            },
            now,
        )?;
        tx.commit()?;
        Ok(current)
    }
}

pub(crate) fn proposal(conn: &Connection, id: &str) -> Result<AgentProposal> {
    conn.query_row(&format!("{PROPOSAL_SELECT} WHERE p.id = ?1"), [id], |row| {
        Ok(read_proposal(row))
    })
    .optional()?
    .unwrap_or_else(|| {
        Err(Error::NotFound {
            kind: "agent proposal",
            id: id.to_owned(),
        })
    })
}

fn read_proposal(row: &Row<'_>) -> Result<AgentProposal> {
    let id: String = row.get(0)?;
    let request: String = row.get(2)?;
    let status: String = row.get(4)?;
    Ok(AgentProposal {
        request: parse_request_json(&request)
            .ok_or_else(|| invalid("agent proposal request", &id, "corrupt JSON"))?,
        id,
        turn_id: row.get(1)?,
        rationale: row.get(3)?,
        status: status.parse()?,
        reason: row.get(5)?,
        exchange_id: row.get(6)?,
        error: row.get(7)?,
        created_at: row.get(8)?,
        updated_at: row.get(9)?,
    })
}

fn ensure_session(conn: &Connection, id: &str) -> Result<()> {
    exists(
        conn,
        "SELECT 1 FROM session WHERE id = ?1",
        id,
        "agent session",
    )
}

fn ensure_exchange(conn: &Connection, id: &str) -> Result<()> {
    exists(
        conn,
        "SELECT 1 FROM http_exchange WHERE id = ?1",
        id,
        "http exchange",
    )
}

fn exists(conn: &Connection, sql: &str, id: &str, kind: &'static str) -> Result<()> {
    conn.query_row(sql, [id], |_| Ok(()))
        .optional()?
        .ok_or_else(|| Error::NotFound {
            kind,
            id: id.to_owned(),
        })
}

/// Only a record the gateway let through, and not used by another turn.
fn ensure_released(tx: &Transaction<'_>, record: &str) -> Result<()> {
    let decision: Option<String> = tx
        .query_row(
            "SELECT decision FROM outbound_record WHERE id = ?1",
            [record],
            |row| row.get(0),
        )
        .optional()?;
    match decision.as_deref() {
        None => Err(Error::NotFound {
            kind: "outbound record",
            id: record.to_owned(),
        }),
        Some("allowed" | "approved") => {
            let used: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM agent_turn WHERE outbound_record_id = ?1",
                    [record],
                    |row| row.get(0),
                )
                .optional()?;
            if used.is_some() {
                Err(invalid(
                    "outbound record",
                    record,
                    "already used by another turn",
                ))
            } else {
                Ok(())
            }
        }
        Some(_) => Err(Error::NotReleased(record.to_owned())),
    }
}

/// Model output is untrusted: only well-formed http(s) requests within the
/// size limits are kept.
fn normalize_request(r: ProposedRequest) -> Result<ProposedRequest> {
    let method = r.method.trim().to_ascii_uppercase();
    if method.is_empty() || !method.bytes().all(is_tchar) {
        return Err(invalid("proposed method", &r.method, "not an HTTP token"));
    }
    if r.url.len() > MAX_URL {
        return Err(invalid("proposed URL", "", "too long"));
    }
    let url = Url::parse(r.url.trim())
        .ok()
        .filter(|u| matches!(u.scheme(), "http" | "https") && u.host().is_some())
        .ok_or_else(|| invalid("proposed URL", &r.url, "not an absolute http(s) URL"))?;
    if r.headers.len() > MAX_HEADERS {
        return Err(invalid("proposed headers", "", "too many"));
    }
    let mut headers = Vec::with_capacity(r.headers.len());
    for (name, value) in r.headers {
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty() || !name.bytes().all(is_tchar) {
            return Err(invalid("proposed header name", &name, "not an HTTP token"));
        }
        if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(invalid(
                "proposed header value",
                &name,
                "contains a line break",
            ));
        }
        headers.push((name, value.trim().to_owned()));
    }
    if r.body.len() > MAX_BODY {
        return Err(invalid("proposed body", "", "too large"));
    }
    Ok(ProposedRequest {
        method,
        url: url.to_string(),
        headers,
        body: r.body,
    })
}

/// RFC 9110 §5.6.2 token characters.
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn optional_text(value: Option<String>) -> Option<String> {
    value.map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
}

fn request_json(r: &ProposedRequest) -> String {
    json!({
        "method": r.method,
        "url": r.url,
        "headers": r.headers.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
        "body": r.body,
    })
    .to_string()
}

fn parse_request_json(text: &str) -> Option<ProposedRequest> {
    let v: Value = serde_json::from_str(text).ok()?;
    let headers = v["headers"]
        .as_array()?
        .iter()
        .map(|h| Some((h[0].as_str()?.to_owned(), h[1].as_str()?.to_owned())))
        .collect::<Option<_>>()?;
    Some(ProposedRequest {
        method: v["method"].as_str()?.to_owned(),
        url: v["url"].as_str()?.to_owned(),
        headers,
        body: v["body"].as_str()?.to_owned(),
    })
}
