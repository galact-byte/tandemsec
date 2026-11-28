//! Autonomous runs (design §5.1, ADR 0015).
//!
//! A run is a `task` row of kind `agent` bound to one agent session. The
//! process driving it never decides on its own whether it may continue: it
//! asks here before every model call and every request, and each check
//! re-reads the run, the project's autonomy level and the limits in one
//! transaction. A stop issued from another process therefore takes effect
//! before the next step.

use rusqlite::{OptionalExtension, Transaction};
use serde_json::json;

use crate::agent::{ProposedRequest, proposal};
use crate::audit::{self, Event};
use crate::error::{Error, Result, invalid};
use crate::model::{Actor, AutonomyLevel, ProposalStatus, RunStatus};
use crate::project::{Project, new_id, now_ms};

pub const MAX_RUN_TURNS: u32 = 50;
pub const MAX_RUN_REQUESTS: u32 = 200;
pub const MAX_RUN_MINUTES: u32 = 8 * 60;
const MAX_GOAL: usize = 2000;
const MAX_REASON: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunLimits {
    pub max_turns: u32,
    pub max_requests: u32,
    /// Counted again from every start or resume.
    pub max_minutes: u32,
}

#[derive(Debug, Clone)]
pub struct NewAgentRun {
    pub goal: String,
    /// Outbound service name, as for `agent ask`.
    pub service: String,
    pub model: String,
    pub limits: RunLimits,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentRun {
    pub id: String,
    pub session_id: String,
    pub goal: String,
    pub service: String,
    pub model: String,
    pub limits: RunLimits,
    pub status: RunStatus,
    pub stop_reason: Option<String>,
    /// Model turns recorded in the run's session.
    pub turns: u32,
    /// Proposals this run approved by itself.
    pub requests: u32,
    pub deadline_at: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

/// The step a running run asks permission for.
enum Step {
    Turn,
    Request,
}

const RUN_SELECT: &str = "SELECT t.id, s.id, t.params, t.status, t.stop_reason,
       coalesce(t.deadline_at, 0), t.created_at, t.updated_at,
       (SELECT count(*) FROM agent_turn a WHERE a.session_id = s.id),
       (SELECT count(*) FROM agent_proposal p WHERE p.run_id = t.id)
     FROM task t JOIN session s ON s.task_id = t.id
     WHERE t.kind = 'agent'";

impl Project {
    pub fn start_agent_run(&mut self, new: NewAgentRun) -> Result<AgentRun> {
        self.ensure_active()?;
        if self.info()?.autonomy_level != AutonomyLevel::Autonomous {
            return Err(Error::NotAutonomous);
        }
        let goal = new.goal.trim();
        if goal.is_empty() || goal.chars().count() > MAX_GOAL {
            return Err(invalid("run goal", goal, "empty or too long"));
        }
        let model = new.model.trim();
        if model.is_empty() {
            return Err(invalid("run model", model, "empty"));
        }
        check_limits(new.limits)?;
        if !self
            .outbound_services()?
            .iter()
            .any(|s| s.name == new.service)
        {
            return Err(Error::NotFound {
                kind: "outbound service",
                id: new.service,
            });
        }
        let id = new_id();
        let session = new_id();
        let now = now_ms();
        let params = json!({
            "goal": goal,
            "service": &new.service,
            "model": model,
            "max_turns": new.limits.max_turns,
            "max_requests": new.limits.max_requests,
            "max_minutes": new.limits.max_minutes,
        })
        .to_string();
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO task (id, title, kind, status, params, started_at, origin,
                               created_at, updated_at, deadline_at)
             VALUES (?1, ?2, 'agent', 'running', ?3, ?4, 'human', ?4, ?4, ?5)",
            (&id, goal, &params, now, deadline(now, new.limits)),
        )?;
        tx.execute(
            "INSERT INTO session (id, task_id, title, status, origin, created_at, updated_at)
             VALUES (?1, ?2, ?3, 'open', 'human', ?4, ?4)",
            (&session, &id, goal, now),
        )?;
        audit::append(
            &tx,
            Event {
                name: "agent.run_started",
                actor: Some(Actor::Human),
                data: json!({ "run_id": &id, "session_id": &session, "limits": {
                    "turns": new.limits.max_turns,
                    "requests": new.limits.max_requests,
                    "minutes": new.limits.max_minutes,
                }}),
            },
            now,
        )?;
        tx.commit()?;
        self.agent_run(&id)
    }

    /// All runs, oldest first.
    pub fn agent_runs(&self) -> Result<Vec<AgentRun>> {
        let mut stmt = self
            .conn
            .prepare(&format!("{RUN_SELECT} ORDER BY t.rowid"))?;
        let rows = stmt.query_map([], |row| Ok(read_run(row)))?;
        rows.map(|r| r?).collect()
    }

    pub fn agent_run(&self, id: &str) -> Result<AgentRun> {
        run(&self.conn, id)
    }

    /// Asks to make the next model call. Halts the run when it has been
    /// stopped, autonomy was lowered, or a limit is reached.
    pub fn begin_run_turn(&mut self, id: &str) -> Result<()> {
        self.ensure_active()?;
        let tx = self.conn.transaction()?;
        let current = run(&tx, id)?;
        let halt = check_step(&tx, &current, Step::Turn)?;
        tx.commit()?;
        halt.map_or(Ok(()), Err)
    }

    /// Approves one of the run's own pending proposals in place of a person.
    /// The request is still checked against scope when it is replayed.
    pub fn auto_approve_proposal(&mut self, run_id: &str, id: &str) -> Result<ProposedRequest> {
        self.ensure_active()?;
        let tx = self.conn.transaction()?;
        let current = run(&tx, run_id)?;
        if let Some(halt) = check_step(&tx, &current, Step::Request)? {
            // Keep the halt: every later caller sees the stopped run.
            tx.commit()?;
            return Err(halt);
        }
        let p = proposal(&tx, id)?;
        let session: Option<String> = tx
            .query_row(
                "SELECT session_id FROM agent_turn WHERE id = ?1",
                [&p.turn_id],
                |r| r.get(0),
            )
            .optional()?;
        if session.as_deref() != Some(current.session_id.as_str()) {
            return Err(invalid("agent proposal", id, "not proposed in this run"));
        }
        if p.status != ProposalStatus::Pending {
            return Err(Error::ProposalDecided {
                id: id.to_owned(),
                status: p.status,
            });
        }
        let now = now_ms();
        tx.execute(
            "UPDATE agent_proposal SET status = 'approved', reason = ?2, run_id = ?3,
                    updated_at = ?4
             WHERE id = ?1 AND status = 'pending'",
            (
                id,
                format!("approved by autonomous run {run_id}"),
                run_id,
                now,
            ),
        )?;
        audit::append(
            &tx,
            Event {
                name: "agent.proposal_decided",
                actor: Some(Actor::Ai),
                data: json!({ "proposal_id": id, "status": "approved", "run_id": run_id }),
            },
            now,
        )?;
        tx.commit()?;
        Ok(p.request)
    }

    /// Hands a running run to a person; pending proposals stay for review.
    pub fn takeover_agent_run(&mut self, id: &str, reason: Option<&str>) -> Result<AgentRun> {
        self.ensure_active()?;
        let reason = text(reason).unwrap_or_else(|| "taken over by a person".to_owned());
        let tx = self.conn.transaction()?;
        let current = run(&tx, id)?;
        refuse_final(&current)?;
        set_status(
            &tx,
            id,
            RunStatus::Paused,
            Some(&reason),
            None,
            Actor::Human,
        )?;
        tx.commit()?;
        self.agent_run(id)
    }

    /// Continues a paused run with a fresh time limit.
    pub fn resume_agent_run(&mut self, id: &str) -> Result<AgentRun> {
        self.ensure_active()?;
        let tx = self.conn.transaction()?;
        let current = run(&tx, id)?;
        refuse_final(&current)?;
        if current.status == RunStatus::Paused {
            if autonomy(&tx)? != AutonomyLevel::Autonomous {
                return Err(Error::NotAutonomous);
            }
            let until = deadline(now_ms(), current.limits);
            set_status(&tx, id, RunStatus::Running, None, Some(until), Actor::Human)?;
        }
        tx.commit()?;
        self.agent_run(id)
    }

    /// Emergency stop: cancels every running or paused run. It only stops
    /// activity, so it works on archived projects too.
    pub fn stop_agent_runs(&mut self, reason: Option<&str>) -> Result<Vec<String>> {
        let reason = text(reason).unwrap_or_else(|| "emergency stop".to_owned());
        let tx = self.conn.transaction()?;
        let ids = {
            let mut stmt = tx.prepare(
                "SELECT id FROM task WHERE kind = 'agent' AND status IN ('running', 'paused')
                 ORDER BY rowid",
            )?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        for id in &ids {
            set_status(
                &tx,
                id,
                RunStatus::Cancelled,
                Some(&reason),
                None,
                Actor::Human,
            )?;
        }
        tx.commit()?;
        Ok(ids)
    }

    /// Emergency stop of one run; like `stop_agent_runs`, it works on
    /// archived projects too.
    pub fn stop_agent_run(&mut self, id: &str, reason: Option<&str>) -> Result<AgentRun> {
        let reason = text(reason).unwrap_or_else(|| "emergency stop".to_owned());
        let tx = self.conn.transaction()?;
        let current = run(&tx, id)?;
        refuse_final(&current)?;
        set_status(
            &tx,
            id,
            RunStatus::Cancelled,
            Some(&reason),
            None,
            Actor::Human,
        )?;
        tx.commit()?;
        self.agent_run(id)
    }

    /// Records how the process driving a running run ended it. Cancelling
    /// is a person's emergency stop and goes through `stop_agent_runs`.
    pub fn end_agent_run(&mut self, id: &str, status: RunStatus, reason: &str) -> Result<AgentRun> {
        self.ensure_active()?;
        if !matches!(
            status,
            RunStatus::Succeeded | RunStatus::Failed | RunStatus::TimedOut | RunStatus::Paused
        ) {
            return Err(invalid("run status", status.as_str(), "not an end state"));
        }
        let tx = self.conn.transaction()?;
        let current = run(&tx, id)?;
        if current.status != RunStatus::Running {
            return Err(halted(&current));
        }
        let reason = text(Some(reason));
        set_status(&tx, id, status, reason.as_deref(), None, Actor::Ai)?;
        tx.commit()?;
        self.agent_run(id)
    }
}

fn check_limits(l: RunLimits) -> Result<()> {
    if !(1..=MAX_RUN_TURNS).contains(&l.max_turns) {
        return Err(invalid(
            "run turn limit",
            &l.max_turns.to_string(),
            "out of range",
        ));
    }
    if !(1..=MAX_RUN_REQUESTS).contains(&l.max_requests) {
        return Err(invalid(
            "run request limit",
            &l.max_requests.to_string(),
            "out of range",
        ));
    }
    if !(1..=MAX_RUN_MINUTES).contains(&l.max_minutes) {
        return Err(invalid(
            "run time limit",
            &l.max_minutes.to_string(),
            "out of range",
        ));
    }
    Ok(())
}

fn deadline(now: i64, l: RunLimits) -> i64 {
    now + i64::from(l.max_minutes) * 60_000
}

/// Returns the error to report when the run may not take `step`, after
/// recording the stop; the caller commits so the stop is kept.
fn check_step(tx: &Transaction<'_>, current: &AgentRun, step: Step) -> Result<Option<Error>> {
    if current.status != RunStatus::Running {
        return Ok(Some(halted(current)));
    }
    let stop = if autonomy(tx)? != AutonomyLevel::Autonomous {
        Some((RunStatus::Paused, "autonomy level was lowered"))
    } else if now_ms() >= current.deadline_at {
        Some((RunStatus::TimedOut, "time limit reached"))
    } else {
        match step {
            Step::Turn if current.turns >= current.limits.max_turns => {
                Some((RunStatus::TimedOut, "turn limit reached"))
            }
            Step::Request if current.requests >= current.limits.max_requests => {
                Some((RunStatus::TimedOut, "request limit reached"))
            }
            _ => None,
        }
    };
    let Some((status, reason)) = stop else {
        return Ok(None);
    };
    set_status(tx, &current.id, status, Some(reason), None, Actor::Ai)?;
    Ok(Some(Error::RunHalted {
        id: current.id.clone(),
        status,
        reason: Some(reason.to_owned()),
    }))
}

fn refuse_final(current: &AgentRun) -> Result<()> {
    if current.status.is_final() {
        return Err(halted(current));
    }
    Ok(())
}

fn halted(current: &AgentRun) -> Error {
    Error::RunHalted {
        id: current.id.clone(),
        status: current.status,
        reason: current.stop_reason.clone(),
    }
}

fn autonomy(conn: &rusqlite::Connection) -> Result<AutonomyLevel> {
    let level: String = conn.query_row("SELECT autonomy_level FROM project", [], |r| r.get(0))?;
    level.parse()
}

fn set_status(
    tx: &rusqlite::Connection,
    id: &str,
    status: RunStatus,
    reason: Option<&str>,
    deadline_at: Option<i64>,
    actor: Actor,
) -> Result<()> {
    let now = now_ms();
    let finished = status.is_final().then_some(now);
    tx.execute(
        "UPDATE task SET status = ?2, stop_reason = ?3, finished_at = ?4,
                deadline_at = coalesce(?5, deadline_at), updated_at = ?6
         WHERE id = ?1",
        (id, status.as_str(), reason, finished, deadline_at, now),
    )?;
    audit::append(
        tx,
        Event {
            name: "agent.run_status",
            actor: Some(actor),
            data: json!({ "run_id": id, "status": status.as_str(), "reason": reason }),
        },
        now,
    )?;
    Ok(())
}

fn text(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(|v| v.chars().take(MAX_REASON).collect())
}

fn run(conn: &rusqlite::Connection, id: &str) -> Result<AgentRun> {
    conn.query_row(&format!("{RUN_SELECT} AND t.id = ?1"), [id], |row| {
        Ok(read_run(row))
    })
    .optional()?
    .unwrap_or_else(|| {
        Err(Error::NotFound {
            kind: "agent run",
            id: id.to_owned(),
        })
    })
}

fn read_run(row: &rusqlite::Row<'_>) -> Result<AgentRun> {
    let id: String = row.get(0)?;
    let params: String = row.get(2)?;
    let status: String = row.get(3)?;
    let corrupt = || invalid("agent run params", &id, "corrupt JSON");
    let p: serde_json::Value = serde_json::from_str(&params).map_err(|_| corrupt())?;
    let s = |k: &str| p[k].as_str().map(str::to_owned).ok_or_else(corrupt);
    let n = |k: &str| {
        p[k].as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(corrupt)
    };
    let count = |i: usize| -> Result<u32> {
        let v: i64 = row.get(i)?;
        Ok(u32::try_from(v).unwrap_or(u32::MAX))
    };
    Ok(AgentRun {
        session_id: row.get(1)?,
        goal: s("goal")?,
        service: s("service")?,
        model: s("model")?,
        limits: RunLimits {
            max_turns: n("max_turns")?,
            max_requests: n("max_requests")?,
            max_minutes: n("max_minutes")?,
        },
        status: status.parse()?,
        stop_reason: row.get(4)?,
        deadline_at: row.get(5)?,
        created_at: row.get(6)?,
        updated_at: row.get(7)?,
        turns: count(8)?,
        requests: count(9)?,
        id,
    })
}
