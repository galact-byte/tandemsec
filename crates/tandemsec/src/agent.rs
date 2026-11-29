//! `tandemsec agent`: the copilot loop of ADR 0010.
//!
//! One turn is one gateway release: the scope, the chosen traffic and the
//! earlier turns go to the model, its reply is recorded with the requests it
//! proposes, and nothing reaches the target until a person approves a
//! proposal. An approved proposal goes through replay, which checks scope.

use std::io::Write;
use std::path::Path;

use clap::Subcommand;
use tandem_agent::{
    CodeExcerpt, Context, ExchangeSummary, MAX_CODE_EXCERPTS, ParsedReply, PastProposal, PastTurn,
    RecordedObservation, ScopeRule, UrlCheck, parse_reply,
};
use tandem_project::{
    Actor, AgentProposal, AutonomyLevel, CodeSymbol, Location, NewAgentRun, NewAgentTurn,
    Operation, Project, ProposalOutcome, ProposedRequest, RuleStatus, RunLimits, RunStatus,
    SymbolKind, Target,
};
use tandem_proxy::{ProxyError, ReplayRequest};

use crate::keys::KeyStore;
use crate::outbound::{ask_model, write_answer_head};
use crate::{
    Env, Result, Sel, clean, format_ms, local_offset, open, operations, qualified_name, send_replay,
};

/// Characters of the first question kept as the session title.
pub(crate) const TITLE_CHARS: usize = 80;

#[derive(Subcommand)]
pub(crate) enum AgentCmd {
    /// Ask the model; its proposed requests wait for approval
    Ask {
        #[command(flatten)]
        sel: Sel,
        /// Outbound service to ask
        #[arg(long)]
        service: String,
        #[arg(long)]
        model: String,
        /// Continue this session instead of starting a new one
        #[arg(long)]
        session: Option<String>,
        /// Recorded exchange to show the model (repeatable)
        #[arg(long = "exchange", value_name = "ID")]
        exchanges: Vec<String>,
        /// Source to show the model: the function holding the line
        /// (repeatable)
        #[arg(long = "code", value_name = "REPO:FILE:LINE")]
        code: Vec<String>,
        /// Recorded observation to show the model, with the source at its
        /// line when it points at code (repeatable)
        #[arg(long = "observation", value_name = "ID")]
        observations: Vec<String>,
        /// Approve the release when the outbound level requires it
        #[arg(long, value_name = "REASON")]
        approve: Option<String>,
        question: String,
    },
    /// List agent sessions
    List {
        #[command(flatten)]
        sel: Sel,
    },
    /// Show a session's turns and proposals
    Show {
        #[command(flatten)]
        sel: Sel,
        session: String,
    },
    /// Send a pending proposal through replay (scope is still checked)
    Approve {
        #[command(flatten)]
        sel: Sel,
        id: String,
        #[arg(long)]
        reason: Option<String>,
        /// Accept invalid upstream certificates
        #[arg(long)]
        insecure: bool,
        /// Seconds to wait for the target
        #[arg(long, default_value_t = 30)]
        timeout: u64,
    },
    /// Reject a pending proposal; nothing is sent
    Reject {
        #[command(flatten)]
        sel: Sel,
        id: String,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Work toward a goal within limits, approving the model's requests
    /// itself (Autonomous projects only; scope is still checked)
    Run {
        #[command(flatten)]
        sel: Sel,
        /// Outbound service to ask
        #[arg(long)]
        service: String,
        #[arg(long)]
        model: String,
        /// Model turns at most
        #[arg(long, default_value_t = 10)]
        max_turns: u32,
        /// Requests to the target at most
        #[arg(long, default_value_t = 20)]
        max_requests: u32,
        /// Minutes at most, counted again on every resume
        #[arg(long, default_value_t = 30)]
        max_minutes: u32,
        #[command(flatten)]
        drive: Drive,
        goal: String,
    },
    /// List autonomous runs
    Runs {
        #[command(flatten)]
        sel: Sel,
    },
    /// Pause a run before its next step; pending proposals wait for a person
    Takeover {
        #[command(flatten)]
        sel: Sel,
        id: String,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Continue a paused run (or drive a running one) in this terminal
    Resume {
        #[command(flatten)]
        sel: Sel,
        id: String,
        #[command(flatten)]
        drive: Drive,
    },
    /// Emergency stop: cancel one run, or every running and paused run
    Stop {
        #[command(flatten)]
        sel: Sel,
        id: Option<String>,
        #[arg(long)]
        reason: Option<String>,
    },
}

/// How a run's steps are carried out.
#[derive(clap::Args)]
pub(crate) struct Drive {
    /// Approve each model release when the outbound level requires it
    #[arg(long, value_name = "REASON")]
    approve: Option<String>,
    /// Accept invalid upstream certificates
    #[arg(long)]
    insecure: bool,
    /// Seconds to wait for the target per request
    #[arg(long, default_value_t = 30)]
    timeout: u64,
}

pub(crate) fn agent_cmd(
    data: &Path,
    cmd: AgentCmd,
    env: Env<'_>,
    out: &mut dyn Write,
) -> Result<()> {
    match cmd {
        AgentCmd::Ask {
            sel,
            service,
            model,
            session,
            exchanges,
            code,
            observations,
            approve,
            question,
        } => {
            let mut project = open(data, &sel.project)?;
            let turn = Turn {
                service,
                model,
                session,
                exchanges,
                code,
                observations,
                approve,
                question,
            };
            let asked = ask(&mut project, turn, env.keys, out)?;
            if !asked.proposals.is_empty() {
                writeln!(
                    out,
                    "\napprove with `tandemsec agent approve <id>`, or reject with `tandemsec agent reject <id>`"
                )?;
            }
            Ok(())
        }
        AgentCmd::List { sel } => {
            let project = open(data, &sel.project)?;
            let offset = local_offset();
            for s in project.agent_sessions()? {
                writeln!(
                    out,
                    "{}  {}  {}",
                    s.id,
                    format_ms(s.updated_at, offset),
                    clean(&s.title)
                )?;
            }
            Ok(())
        }
        AgentCmd::Show { sel, session } => {
            let project = open(data, &sel.project)?;
            show(&project, &session, out)
        }
        AgentCmd::Approve {
            sel,
            id,
            reason,
            insecure,
            timeout,
        } => {
            let mut project = open(data, &sel.project)?;
            approve(&mut project, &id, reason.as_deref(), insecure, timeout, out)
        }
        AgentCmd::Reject { sel, id, reason } => {
            open(data, &sel.project)?.reject_proposal(&id, reason.as_deref())?;
            writeln!(out, "rejected {id}")?;
            Ok(())
        }
        AgentCmd::Run {
            sel,
            service,
            model,
            max_turns,
            max_requests,
            max_minutes,
            drive: how,
            goal,
        } => {
            let mut project = open(data, &sel.project)?;
            let run = project.start_agent_run(NewAgentRun {
                goal,
                service,
                model,
                limits: RunLimits {
                    max_turns,
                    max_requests,
                    max_minutes,
                },
            })?;
            writeln!(out, "run {} started", run.id)?;
            drive(&mut project, &run.id, &how, env.keys, out)
        }
        AgentCmd::Runs { sel } => {
            let project = open(data, &sel.project)?;
            let offset = local_offset();
            for r in project.agent_runs()? {
                writeln!(
                    out,
                    "{}  {}  {:<9}  turns {}/{}  requests {}/{}  {}",
                    r.id,
                    format_ms(r.created_at, offset),
                    r.status.to_string(),
                    r.turns,
                    r.limits.max_turns,
                    r.requests,
                    r.limits.max_requests,
                    clean(&r.goal)
                )?;
            }
            Ok(())
        }
        AgentCmd::Takeover { sel, id, reason } => {
            let mut project = open(data, &sel.project)?;
            project.takeover_agent_run(&id, reason.as_deref())?;
            report(&project, &id, out)
        }
        AgentCmd::Resume {
            sel,
            id,
            drive: how,
        } => {
            let mut project = open(data, &sel.project)?;
            project.resume_agent_run(&id)?;
            drive(&mut project, &id, &how, env.keys, out)
        }
        AgentCmd::Stop { sel, id, reason } => {
            let mut project = open(data, &sel.project)?;
            let stopped = match id {
                Some(id) => vec![project.stop_agent_run(&id, reason.as_deref())?.id],
                None => project.stop_agent_runs(reason.as_deref())?,
            };
            if stopped.is_empty() {
                writeln!(out, "no running or paused runs")?;
            }
            for id in stopped {
                writeln!(out, "cancelled {id}")?;
            }
            Ok(())
        }
    }
}

struct Turn {
    service: String,
    model: String,
    session: Option<String>,
    exchanges: Vec<String>,
    code: Vec<String>,
    observations: Vec<String>,
    approve: Option<String>,
    question: String,
}

fn ask(
    project: &mut Project,
    turn: Turn,
    keys: &dyn KeyStore,
    out: &mut dyn Write,
) -> Result<Asked> {
    // Refuse before the release, so a manual project records nothing.
    if project.info()?.autonomy_level == AutonomyLevel::Manual {
        return Err(tandem_project::Error::AgentDisabled.into());
    }
    let question = turn.question.trim().to_owned();
    if question.is_empty() {
        return Err("the question is empty".into());
    }
    if let Some(id) = &turn.session
        && !project.agent_sessions()?.iter().any(|s| &s.id == id)
    {
        return Err(format!("agent session not found: {}", clean(id)).into());
    }
    let (observations, located) = recorded_observations(project, &turn.observations)?;
    let mut code = excerpts(project, &turn.code)?;
    for e in located {
        if !code.contains(&e) {
            code.push(e);
        }
    }
    if code.len() > MAX_CODE_EXCERPTS {
        return Err(format!(
            "at most {MAX_CODE_EXCERPTS} code excerpts per turn, those of --observation included"
        )
        .into());
    }
    let mut context = Context {
        question: question.clone(),
        rules: scope(project)?,
        exchanges: summaries(project, turn.session.as_deref(), &turn.exchanges)?,
        history: match &turn.session {
            Some(id) => history(project, id)?,
            None => Vec::new(),
        },
        checked: Vec::new(),
        code,
        observations,
    };
    context.checked = check_urls(project, &context.mentioned_urls())?;
    let answer = ask_model(
        project,
        turn.service,
        turn.model,
        context.messages(),
        turn.approve,
        keys,
    )?;
    write_answer_head(out, &answer)?;
    let record_id = answer.completion.record_id.clone();
    let session_id = match turn.session {
        Some(id) => id,
        None => {
            let title: String = question.chars().take(TITLE_CHARS).collect();
            project.start_agent_session(&title)?.id
        }
    };
    let mut parsed = parse_reply(&answer.completion.text);
    drop_missing_code(project, &mut parsed)?;
    locate_code_requests(project, &mut parsed)?;
    let recorded = project.record_agent_turn(NewAgentTurn {
        session_id: session_id.clone(),
        outbound_record_id: record_id.clone(),
        prompt: question,
        reply: answer.completion.text.clone(),
        requests: parsed.requests,
        observations: parsed.observations,
    });
    let reply = project.restore_placeholders(&answer.completion.text)?;
    writeln!(out, "session     {session_id}")?;
    writeln!(out, "\n{}\n", clean(&reply))?;
    let recorded = recorded.map_err(|e| {
        format!("the reply to release {record_id} was shown but could not be recorded: {e}")
    })?;
    for id in &recorded.proposals {
        let p = project.agent_proposal(id)?;
        writeln!(
            out,
            "proposal    {id}  {} {}",
            clean(&p.request.method),
            clean(&p.request.url)
        )?;
    }
    for id in &recorded.observations {
        writeln!(out, "observation {id}")?;
    }
    for c in &parsed.code {
        write!(
            out,
            "code        {} {}:{}",
            clean(&c.repository),
            clean(&c.file_path),
            c.line.unwrap_or(1)
        )?;
        if let Some(symbol) = &c.symbol {
            write!(out, " {}", clean(symbol))?;
        }
        if let Some(why) = &c.why {
            write!(out, " ({})", clean(why))?;
        }
        writeln!(out)?;
    }
    for dropped in &parsed.dropped {
        writeln!(out, "ignored     {}", clean(dropped))?;
    }
    if let Some(c) = parsed.code.first() {
        writeln!(
            out,
            "
the model asks for more code; to send it, ask again with e.g. `--code {}:{}:{}`",
            clean(&c.repository),
            clean(&c.file_path),
            c.line.unwrap_or(1)
        )?;
    }
    Ok(Asked {
        proposals: recorded.proposals,
        wants_code: !parsed.code.is_empty(),
    })
}

/// What one turn left for the caller.
struct Asked {
    proposals: Vec<String>,
    /// The model asked for source code instead of, or besides, requests.
    wants_code: bool,
}

/// Drives a running run until it halts. Every step asks the data layer
/// first, so a stop or takeover from another terminal ends the loop.
fn drive(
    project: &mut Project,
    id: &str,
    how: &Drive,
    keys: &dyn KeyStore,
    out: &mut dyn Write,
) -> Result<()> {
    loop {
        if halted(project.begin_run_turn(id))? {
            return report(project, id, out);
        }
        let run = project.agent_run(id)?;
        writeln!(out, "--- run {id} turn {}", run.turns + 1)?;
        let question = if run.turns == 0 {
            run.goal.clone()
        } else {
            format!(
                "Continue toward the goal: {}\nThe earlier turns and the results of your \
                 requests are above. Propose the next requests, or none when the goal is \
                 reached or nothing useful is left to try.",
                run.goal
            )
        };
        let turn = Turn {
            service: run.service,
            model: run.model,
            session: Some(run.session_id),
            exchanges: Vec::new(),
            code: Vec::new(),
            observations: Vec::new(),
            approve: how.approve.clone(),
            question,
        };
        let asked = match ask(project, turn, keys, out) {
            Ok(asked) => asked,
            Err(e) => {
                use tandem_project::Error as E;
                if matches!(
                    e.downcast_ref::<E>(),
                    Some(E::ApprovalRequired | E::ConfirmationRequired)
                ) {
                    end(
                        project,
                        id,
                        RunStatus::Paused,
                        "the model release needs a person's approval; resume with --approve",
                    )?;
                    return report(project, id, out);
                }
                end(project, id, RunStatus::Failed, &e.to_string())?;
                report(project, id, out)?;
                return Err(format!("run {id} failed").into());
            }
        };
        if asked.proposals.is_empty() {
            let (status, reason) = if asked.wants_code {
                (
                    RunStatus::Paused,
                    "the model asks for source code; a person decides what to show it",
                )
            } else {
                (
                    RunStatus::Succeeded,
                    "the model proposed no further requests",
                )
            };
            end(project, id, status, reason)?;
            return report(project, id, out);
        }
        for pid in &asked.proposals {
            let request = match project.auto_approve_proposal(id, pid) {
                Ok(request) => request,
                Err(tandem_project::Error::RunHalted { .. }) => return report(project, id, out),
                Err(e) => return Err(e.into()),
            };
            match execute(project, pid, request, how.insecure, how.timeout)? {
                Executed::Sent(line) => writeln!(out, "{line}")?,
                // The model sees the error in the next turn.
                Executed::Failed(error) => writeln!(out, "proposal {pid}: {}", clean(&error))?,
                Executed::Blocked(error) => {
                    writeln!(out, "proposal {pid}: {}", clean(&error))?;
                    let reason = format!(
                        "request {pid} was blocked by the authorized scope; review the run, \
                         then resume or stop it"
                    );
                    end(project, id, RunStatus::Paused, &reason)?;
                    return report(project, id, out);
                }
            }
        }
    }
}

/// `true` when the run may not take its next step.
fn halted(result: std::result::Result<(), tandem_project::Error>) -> Result<bool> {
    match result {
        Ok(()) => Ok(false),
        Err(tandem_project::Error::RunHalted { .. }) => Ok(true),
        Err(e) => Err(e.into()),
    }
}

/// Ends a running run; a run already halted elsewhere keeps its state.
fn end(project: &mut Project, id: &str, status: RunStatus, reason: &str) -> Result<()> {
    match project.end_agent_run(id, status, reason) {
        Ok(_) | Err(tandem_project::Error::RunHalted { .. }) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn report(project: &Project, id: &str, out: &mut dyn Write) -> Result<()> {
    let r = project.agent_run(id)?;
    write!(out, "run {id} {}", r.status)?;
    if let Some(reason) = &r.stop_reason {
        write!(out, ": {}", clean(reason))?;
    }
    writeln!(
        out,
        "  (turns {}/{}, requests {}/{})",
        r.turns, r.limits.max_turns, r.requests, r.limits.max_requests
    )?;
    if r.status == RunStatus::Paused {
        writeln!(
            out,
            "pending proposals wait in session {}; continue with `tandemsec agent resume {id}`, \
             or end with `tandemsec agent stop {id}`",
            r.session_id
        )?;
    }
    Ok(())
}

/// Decides each URL locally, as approval would for a proposal, because
/// redaction can hide that a host belongs to a rule's domain. URLs that are
/// not valid targets are left out.
pub(crate) fn check_urls(project: &Project, urls: &[String]) -> Result<Vec<UrlCheck>> {
    let scope = project.scope_snapshot()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
    let mut checked = Vec::new();
    for url in urls {
        let Ok(target) = Target::url(url) else {
            continue;
        };
        checked.push(UrlCheck {
            url: url.clone(),
            in_scope: scope
                .check(&target, Operation::ActiveScan, now)?
                .is_allowed(),
        });
    }
    Ok(checked)
}

/// The functions holding each `REPO:FILE:LINE`, read from the snapshots
/// before anything is released.
/// The model may point an observation at code the snapshot does not have;
/// such observations are left out so the rest of the turn is still recorded.
pub(crate) fn drop_missing_code(project: &Project, parsed: &mut ParsedReply) -> Result<()> {
    let mut kept = Vec::with_capacity(parsed.observations.len());
    for o in std::mem::take(&mut parsed.observations) {
        if let Some(l) = o.location.as_ref().and_then(Location::as_code) {
            let file = project.restore_placeholders(&l.file_path)?;
            let line = l.start_line.unwrap_or(1);
            if let Err(e) = project.code_snippet(&l.repository_id, &file, line) {
                let title = project.restore_placeholders(&o.title)?;
                parsed
                    .dropped
                    .push(format!("observation {title:?} at {file}:{line}: {e}"));
                continue;
            }
        }
        kept.push(o);
    }
    parsed.observations = kept;
    Ok(())
}

/// Turns a function named in a code request into the line where it
/// starts, so the suggested `--code` shows that function. A name that is
/// not in the file falls back to the line given with it; without one the
/// request is left out.
pub(crate) fn locate_code_requests(project: &Project, parsed: &mut ParsedReply) -> Result<()> {
    let mut kept = Vec::with_capacity(parsed.code.len());
    for mut c in std::mem::take(&mut parsed.code) {
        let Some(symbol) = c.symbol.clone() else {
            kept.push(c);
            continue;
        };
        let file = project.restore_placeholders(&c.file_path)?;
        let wanted = project.restore_placeholders(&symbol)?;
        let found = match project.code_outline(&c.repository, Some(&file)) {
            Ok(outline) => outline
                .symbols
                .iter()
                .find(|s| s.kind != SymbolKind::Class && symbol_matches(s, &wanted))
                .map(|s| s.start_line),
            Err(e) => {
                parsed.dropped.push(format!("code {file} {wanted}: {e}"));
                continue;
            }
        };
        match found.or(c.line) {
            Some(line) => {
                c.line = Some(line);
                kept.push(c);
            }
            None => parsed.dropped.push(format!(
                "code {file} {wanted}: no such function in the file"
            )),
        }
    }
    parsed.code = kept;
    Ok(())
}

/// `name`, `Class.name`, `Class::name` or `Class#name`, with or without
/// a parameter list.
fn symbol_matches(s: &CodeSymbol, wanted: &str) -> bool {
    let wanted = wanted.split('(').next().unwrap_or_default().trim();
    let mut parts = wanted.rsplitn(2, ['.', '#', ':']);
    let name = parts.next().unwrap_or_default();
    let owner = parts.next().map(|o| o.trim_end_matches(':'));
    let owner = owner.map(|o| o.rsplit(['.', ':']).next().unwrap_or(o));
    s.name == name && owner.is_none_or(|o| s.container.as_deref() == Some(o))
}

pub(crate) fn excerpts(project: &Project, selections: &[String]) -> Result<Vec<CodeExcerpt>> {
    if selections.len() > MAX_CODE_EXCERPTS {
        return Err(format!("at most {MAX_CODE_EXCERPTS} --code excerpts per turn").into());
    }
    let mut excerpts = Vec::new();
    for selection in selections {
        let parts = selection
            .split_once(':')
            .and_then(|(repo, rest)| Some((repo, rest.rsplit_once(':')?)));
        let Some((repo, (file, line))) = parts else {
            return Err(format!("--code {}: expected REPO:FILE:LINE", clean(selection)).into());
        };
        let Ok(line) = line.parse::<u32>() else {
            return Err(format!("--code {}: the line is not a number", clean(selection)).into());
        };
        excerpts.push(excerpt(project, repo, file, line)?);
    }
    Ok(excerpts)
}

/// The function holding `line`, as the model is shown it.
fn excerpt(project: &Project, repo: &str, file: &str, line: u32) -> Result<CodeExcerpt> {
    let snippet = project.code_snippet(repo, file, line)?;
    Ok(CodeExcerpt {
        repository: snippet.repository_id,
        file_path: snippet.file_path,
        start_line: snippet.start_line,
        end_line: snippet.end_line,
        symbol: snippet
            .symbol
            .map(|s| format!("{} {}", s.kind, qualified_name(&s))),
        text: snippet.text,
        truncated: snippet.truncated,
    })
}

/// Observations the person named, and the source at those pointing at
/// code. Each brings at most one excerpt, so the count is capped like
/// `--code`.
pub(crate) fn recorded_observations(
    project: &Project,
    ids: &[String],
) -> Result<(Vec<RecordedObservation>, Vec<CodeExcerpt>)> {
    if ids.len() > MAX_CODE_EXCERPTS {
        return Err(format!("at most {MAX_CODE_EXCERPTS} --observation per turn").into());
    }
    let mut seen = std::collections::BTreeSet::new();
    let (mut observations, mut code) = (Vec::new(), Vec::new());
    for id in ids {
        if !seen.insert(id.trim()) {
            continue;
        }
        let o = project.observation(id.trim())?;
        let location = match &o.location {
            Some(l @ Location::Code(c)) => {
                code.push(excerpt(
                    project,
                    &c.repository_id,
                    &c.file_path,
                    c.start_line.unwrap_or(1),
                )?);
                Some(format!("{} {}", c.repository_id, l.label()))
            }
            Some(l) => Some(l.label()),
            None => None,
        };
        observations.push(RecordedObservation {
            id: o.id,
            title: o.title,
            origin: o.origin.to_string(),
            severity: o.severity.map(|s| s.to_string()),
            vuln_class: o.vuln_class,
            location,
            detail: o.detail,
        });
    }
    Ok((observations, code))
}

/// Active rules, as the model is told the scope.
pub(crate) fn scope(project: &Project) -> Result<Vec<ScopeRule>> {
    Ok(project
        .rules()?
        .into_iter()
        .filter(|r| r.status == RuleStatus::Active)
        .map(|r| ScopeRule {
            effect: r.effect.to_string(),
            kind: r.target_kind.to_string(),
            target: r.target,
            operations: operations(&r.operations),
        })
        .collect())
}

/// Exchanges the person named, then those the session's proposals produced.
pub(crate) fn summaries(
    project: &Project,
    session: Option<&str>,
    named: &[String],
) -> Result<Vec<ExchangeSummary>> {
    let mut ids: Vec<String> = named.iter().map(|id| id.trim().to_owned()).collect();
    if let Some(session) = session {
        for p in project.agent_proposals(session)? {
            ids.extend(p.exchange_id);
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut summaries = Vec::new();
    for id in ids {
        if !seen.insert(id.clone()) {
            continue;
        }
        let e = project.exchange(&id)?;
        let response_start = match e.response_body.as_ref().and_then(|b| b.sha256.as_deref()) {
            Some(sha) => Some(String::from_utf8_lossy(&project.read_blob(sha)?).into_owned()),
            None => None,
        };
        summaries.push(ExchangeSummary {
            id: e.id,
            method: e.method,
            url: e.url,
            status: e.status,
            error: e.error,
            response_start,
        });
    }
    Ok(summaries)
}

pub(crate) fn history(project: &Project, session: &str) -> Result<Vec<PastTurn>> {
    let proposals = project.agent_proposals(session)?;
    Ok(project
        .agent_turns(session)?
        .into_iter()
        .map(|t| PastTurn {
            proposals: proposals
                .iter()
                .filter(|p| p.turn_id == t.id)
                .map(past_proposal)
                .collect(),
            question: t.prompt,
            reply: t.reply,
        })
        .collect())
}

fn past_proposal(p: &AgentProposal) -> PastProposal {
    PastProposal {
        id: p.id.clone(),
        method: p.request.method.clone(),
        url: p.request.url.clone(),
        status: p.status.to_string(),
        result: match (&p.exchange_id, &p.error) {
            (_, Some(error)) => Some(error.clone()),
            (Some(exchange), None) => Some(format!("exchange {exchange}")),
            (None, None) => p.reason.clone(),
        },
    }
}

fn show(project: &Project, session: &str, out: &mut dyn Write) -> Result<()> {
    if !project.agent_sessions()?.iter().any(|s| s.id == session) {
        return Err(format!("agent session not found: {}", clean(session)).into());
    }
    let proposals = project.agent_proposals(session)?;
    let offset = local_offset();
    for t in project.agent_turns(session)? {
        writeln!(out, "turn {}  {}", t.id, format_ms(t.created_at, offset))?;
        writeln!(out, "record      {}", t.outbound_record_id)?;
        writeln!(out, "question    {}", clean(&t.prompt))?;
        writeln!(out, "\n{}\n", clean(&t.reply))?;
        for p in proposals.iter().filter(|p| p.turn_id == t.id) {
            write!(
                out,
                "proposal    {}  {}  {} {}",
                p.id,
                p.status,
                clean(&p.request.method),
                clean(&p.request.url)
            )?;
            if let Some(exchange) = &p.exchange_id {
                write!(out, "  exchange {exchange}")?;
            }
            if let Some(error) = &p.error {
                write!(out, "  ({})", clean(error))?;
            }
            writeln!(out)?;
        }
    }
    Ok(())
}

fn approve(
    project: &mut Project,
    id: &str,
    reason: Option<&str>,
    insecure: bool,
    timeout: u64,
    out: &mut dyn Write,
) -> Result<()> {
    let request = project.approve_proposal(id, reason)?;
    match execute(project, id, request, insecure, timeout)? {
        Executed::Sent(line) => {
            writeln!(out, "{line}")?;
            Ok(())
        }
        Executed::Blocked(error) | Executed::Failed(error) => {
            Err(format!("proposal {id}: {}", clean(&error)).into())
        }
    }
}

/// What replaying an approved proposal came to.
enum Executed {
    Sent(String),
    /// Refused by the authorized scope; nothing reached the target.
    Blocked(String),
    Failed(String),
}

fn execute(
    project: &mut Project,
    id: &str,
    request: ProposedRequest,
    insecure: bool,
    timeout: u64,
) -> Result<Executed> {
    let request = ReplayRequest {
        method: request.method,
        url: request.url,
        headers: request.headers,
        body: request.body.into_bytes(),
    };
    // Whatever replay does, the proposal leaves `approved`, so it never runs twice.
    let (outcome, executed) = match send_replay(project, request, insecure, timeout, Actor::Ai) {
        Ok(Ok(replayed)) => match (replayed.status, replayed.error) {
            (Some(status), _) => {
                let line = format!("executed {id} as {}: {status}", replayed.exchange_id);
                let outcome = ProposalOutcome::Sent {
                    exchange_id: replayed.exchange_id,
                };
                (outcome, Executed::Sent(line))
            }
            (None, error) => {
                let error = error.unwrap_or_else(|| "no response".to_owned());
                let message = format!("sent as {}, but failed: {error}", replayed.exchange_id);
                let outcome = ProposalOutcome::Failed {
                    exchange_id: Some(replayed.exchange_id),
                    error,
                };
                (outcome, Executed::Failed(message))
            }
        },
        Ok(Err(ProxyError::Denied {
            exchange_id,
            reason,
        })) => {
            let error = ProxyError::Denied {
                exchange_id: exchange_id.clone(),
                reason,
            }
            .to_string();
            let outcome = ProposalOutcome::Failed {
                exchange_id: Some(exchange_id),
                error: error.clone(),
            };
            (outcome, Executed::Blocked(error))
        }
        Ok(Err(e)) => failed(e.to_string()),
        Err(e) => failed(e.to_string()),
    };
    project.finish_proposal(id, outcome)?;
    Ok(executed)
}

fn failed(error: String) -> (ProposalOutcome, Executed) {
    let outcome = ProposalOutcome::Failed {
        exchange_id: None,
        error: error.clone(),
    };
    (outcome, Executed::Failed(error))
}
