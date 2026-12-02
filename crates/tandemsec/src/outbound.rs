//! `tandemsec outbound`: the outbound gateway's settings, previews and log.
//!
//! `preview` only shows what would be sent and the policy's verdict; `send`
//! releases the request through the gateway, which records the decision,
//! and only then hands it to the model client. API keys go to the system
//! credential store (see `keys`), and so does each project's redaction key
//! (ADR 0009), which `redaction export` shows for backups.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use clap::Subcommand;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::crossterm::terminal;
use tandem_model::{ApiKey, ClientOptions, ModelClient, Protocol};
use tandem_project::{
    Approval, MessageRole, ModelPrice, ModelProtocol, NewService, NewUsage, OutboundLevel,
    OutboundLimits, OutboundMessage, OutboundRequest, OutboundService, Project, ProjectStatus,
    RedactionKey, Release, ServiceLocality, ServiceStatus, Verdict,
};

use crate::keys::{KeyStore, account};
use crate::{Env, Result, Sel, clean, format_ms, local_offset, open, parse, runtime};

#[derive(Subcommand)]
pub(crate) enum OutboundCmd {
    /// Outbound level, AI autonomy, limits and bytes sent so far
    Status {
        #[command(flatten)]
        sel: Sel,
    },
    /// Set the outbound level; raising it needs --reason
    Level {
        #[command(flatten)]
        sel: Sel,
        /// strict, controlled or open
        #[arg(value_parser = parse::<OutboundLevel>)]
        level: OutboundLevel,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Set the byte limits for external services; raising either needs --reason
    Limits {
        #[command(flatten)]
        sel: Sel,
        /// Largest single request, in bytes
        #[arg(long, value_name = "BYTES")]
        per_request: Option<u64>,
        /// Total bytes this project may send to external services
        #[arg(long, value_name = "BYTES")]
        total: Option<u64>,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Model services this project may use
    #[command(subcommand)]
    Service(ServiceCmd),
    /// Show the redacted request and the verdict without sending or recording it
    Preview {
        #[command(flatten)]
        sel: Sel,
        #[arg(long)]
        service: String,
        #[arg(long)]
        model: String,
        /// File with the system prompt
        #[arg(long, value_name = "FILE")]
        system: Option<PathBuf>,
        /// File with the user message
        user: PathBuf,
    },
    /// Release a request through the gateway, send it and show the reply
    /// with placeholders mapped back to the original values
    Send {
        #[command(flatten)]
        sel: Sel,
        #[arg(long)]
        service: String,
        #[arg(long)]
        model: String,
        /// File with the system prompt
        #[arg(long, value_name = "FILE")]
        system: Option<PathBuf>,
        /// Approve a request that needs a human, after reading its preview; recorded
        #[arg(long, value_name = "REASON")]
        approve: Option<String>,
        /// File with the user message
        user: PathBuf,
    },
    /// Third-party HTTP services, exact previews and one-time human approval
    #[command(subcommand)]
    Http(crate::outbound_http::HttpCmd),
    /// Decisions on outbound requests, without their content
    Log {
        #[command(flatten)]
        sel: Sel,
    },
    /// The key that encrypts the redaction mapping
    #[command(subcommand)]
    Redaction(RedactionCmd),
    /// Model prices used to work out the cost of each call
    #[command(subcommand)]
    Price(PriceCmd),
    /// Set the cost budget, or `none`; raising or removing it needs --reason
    Budget {
        #[command(flatten)]
        sel: Sel,
        /// Amount in the currency the prices are set in, e.g. 2.50, or `none`
        #[arg(value_parser = parse_budget)]
        budget: Budget,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Tokens and cost so far, per service and model
    Usage {
        #[command(flatten)]
        sel: Sel,
    },
}

#[derive(Subcommand)]
pub(crate) enum PriceCmd {
    /// Set a model's price per million tokens; lowering either needs --reason
    Set {
        #[command(flatten)]
        sel: Sel,
        #[arg(long)]
        service: String,
        #[arg(long)]
        model: String,
        /// Price per million input tokens, e.g. 1.50
        #[arg(long, value_name = "AMOUNT", value_parser = parse_money)]
        input: u64,
        /// Price per million output tokens
        #[arg(long, value_name = "AMOUNT", value_parser = parse_money)]
        output: u64,
        #[arg(long)]
        reason: Option<String>,
    },
    List {
        #[command(flatten)]
        sel: Sel,
    },
}

/// A budget in millionths of the currency unit; `None` means no budget.
#[derive(Clone, Copy)]
pub(crate) struct Budget(Option<u64>);

fn parse_budget(s: &str) -> std::result::Result<Budget, String> {
    if s.trim().eq_ignore_ascii_case("none") {
        return Ok(Budget(None));
    }
    parse_money(s).map(|m| Budget(Some(m)))
}

/// Parses a non-negative amount with at most six decimals into millionths.
pub(crate) fn parse_money(s: &str) -> std::result::Result<u64, String> {
    let bad = || format!("not an amount (e.g. 2.50, at most 6 decimals): {s:?}");
    let s = s.trim();
    let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
    let digits = |p: &str| p.bytes().all(|b| b.is_ascii_digit());
    if whole.is_empty() || !digits(whole) || !digits(frac) || frac.len() > 6 {
        return Err(bad());
    }
    let frac: u64 = format!("{frac:0<6}").parse().map_err(|_| bad())?;
    whole
        .parse::<u64>()
        .ok()
        .and_then(|w| w.checked_mul(1_000_000))
        .and_then(|w| w.checked_add(frac))
        .ok_or_else(bad)
}

/// Millionths as an amount: at least two decimals, trailing zeros dropped.
pub(crate) fn money(micros: u64) -> String {
    let text = format!("{}.{:06}", micros / 1_000_000, micros % 1_000_000);
    let keep = text.trim_end_matches('0').len().max(text.len() - 4);
    text[..keep].to_owned()
}

#[derive(Subcommand)]
pub(crate) enum RedactionCmd {
    /// Show the key as backup text; keep it with backups of the project
    Export {
        #[command(flatten)]
        sel: Sel,
    },
    /// Store the key from backup text, e.g. after restoring a project; the
    /// text is read from standard input (hidden when typed or pasted)
    Import {
        #[command(flatten)]
        sel: Sel,
    },
    /// Delete the whole mapping and start over with a new key, when the old
    /// key is lost; placeholders in earlier replies can no longer be restored
    Reset {
        #[command(flatten)]
        sel: Sel,
        #[arg(long)]
        reason: String,
    },
}

#[derive(Subcommand)]
pub(crate) enum ServiceCmd {
    Add {
        #[command(flatten)]
        sel: Sel,
        name: String,
        /// Base URL; external services must use https
        endpoint: String,
        /// local (loopback only) or external
        #[arg(long, value_parser = parse::<ServiceLocality>)]
        locality: ServiceLocality,
        /// API the service speaks: ollama, openai (compatible) or anthropic
        #[arg(long, value_parser = parse::<ModelProtocol>)]
        protocol: ModelProtocol,
    },
    List {
        #[command(flatten)]
        sel: Sel,
    },
    Disable {
        #[command(flatten)]
        sel: Sel,
        name: String,
    },
    Enable {
        #[command(flatten)]
        sel: Sel,
        name: String,
    },
    /// Store the service's API key in the system credential store; the key
    /// is read from standard input (hidden when typed or pasted)
    SetKey {
        #[command(flatten)]
        sel: Sel,
        name: String,
    },
    /// Remove the service's API key from the system credential store
    ClearKey {
        #[command(flatten)]
        sel: Sel,
        name: String,
    },
}

pub(crate) fn outbound_cmd(
    data: &Path,
    cmd: OutboundCmd,
    env: Env<'_>,
    out: &mut dyn Write,
) -> Result<()> {
    match cmd {
        OutboundCmd::Status { sel } => {
            let project = open(data, &sel.project)?;
            let info = project.info()?;
            let limits = project.outbound_limits()?;
            writeln!(out, "outbound level  {}", info.outbound_level)?;
            writeln!(out, "AI autonomy     {}", info.autonomy_level)?;
            writeln!(
                out,
                "limits          {} bytes per request, {} bytes in total",
                limits.per_request_bytes, limits.total_bytes
            )?;
            writeln!(
                out,
                "external        used {} of {} bytes",
                project.outbound_used_bytes()?,
                limits.total_bytes
            )?;
            let usage = project.usage_summary()?;
            writeln!(out, "budget          {}", budget_line(&usage))?;
        }
        OutboundCmd::Level { sel, level, reason } => {
            open(data, &sel.project)?.set_outbound_level(level, reason.as_deref())?;
            writeln!(out, "outbound level {level}")?;
        }
        OutboundCmd::Limits {
            sel,
            per_request,
            total,
            reason,
        } => {
            let mut project = open(data, &sel.project)?;
            let current = project.outbound_limits()?;
            let limits = OutboundLimits {
                per_request_bytes: per_request.unwrap_or(current.per_request_bytes),
                total_bytes: total.unwrap_or(current.total_bytes),
            };
            project.set_outbound_limits(limits, reason.as_deref())?;
            writeln!(
                out,
                "limits {} bytes per request, {} bytes in total",
                limits.per_request_bytes, limits.total_bytes
            )?;
        }
        OutboundCmd::Service(cmd) => service_cmd(data, cmd, env, out)?,
        OutboundCmd::Preview {
            sel,
            service,
            model,
            system,
            user,
        } => {
            let messages = read_messages(system.as_deref(), &user)?;
            let mut project = open(data, &sel.project)?;
            write_preview(&mut project, service, model, messages, env.keys, out)?;
        }
        OutboundCmd::Send {
            sel,
            service,
            model,
            system,
            approve,
            user,
        } => {
            let messages = read_messages(system.as_deref(), &user)?;
            send(data, &sel, service, model, messages, approve, env.keys, out)?;
        }
        OutboundCmd::Http(cmd) => crate::outbound_http::command(data, cmd, env, out)?,
        OutboundCmd::Log { sel } => {
            let offset = local_offset();
            for r in open(data, &sel.project)?.outbound_records()? {
                writeln!(
                    out,
                    "{}  {}  {:<8} {:<6} {:<8} {:>8} B  {} / {}  {}",
                    r.id,
                    format_ms(r.created_at, offset),
                    r.decision,
                    r.decided_by,
                    r.locality,
                    r.bytes_sent,
                    clean(&r.service),
                    clean(&r.model),
                    clean(r.reason.as_deref().unwrap_or("-"))
                )?;
            }
        }
        OutboundCmd::Redaction(cmd) => redaction_cmd(data, cmd, env, out)?,
        OutboundCmd::Price(cmd) => price_cmd(data, cmd, out)?,
        OutboundCmd::Budget {
            sel,
            budget: Budget(budget),
            reason,
        } => {
            open(data, &sel.project)?.set_cost_budget(budget, reason.as_deref())?;
            writeln!(out, "budget {}", budget.map_or("none".to_owned(), money))?;
        }
        OutboundCmd::Usage { sel } => {
            let usage = open(data, &sel.project)?.usage_summary()?;
            writeln!(out, "spent {}", budget_line(&usage))?;
            for r in &usage.rows {
                let unpriced = if r.unpriced_calls > 0 {
                    format!("  ({} calls without a price)", r.unpriced_calls)
                } else {
                    String::new()
                };
                writeln!(
                    out,
                    "{} / {}  {} calls  {} in, {} out  {}{unpriced}",
                    clean(&r.service),
                    clean(&r.model),
                    r.calls,
                    r.input_tokens,
                    r.output_tokens,
                    money(r.cost_micros)
                )?;
            }
        }
    }
    Ok(())
}

fn budget_line(usage: &tandem_project::UsageSummary) -> String {
    match usage.budget_micros {
        Some(b) => format!("{} of {}", money(usage.spent_micros), money(b)),
        None => format!("{} (no budget)", money(usage.spent_micros)),
    }
}

fn price_cmd(data: &Path, cmd: PriceCmd, out: &mut dyn Write) -> Result<()> {
    match cmd {
        PriceCmd::Set {
            sel,
            service,
            model,
            input,
            output,
            reason,
        } => {
            let price = ModelPrice {
                input_micros_per_mtok: input,
                output_micros_per_mtok: output,
            };
            open(data, &sel.project)?.set_model_price(
                &service,
                &model,
                price,
                reason.as_deref(),
            )?;
            writeln!(
                out,
                "price {} / {}  {} in, {} out per million tokens",
                clean(&service),
                clean(&model),
                money(input),
                money(output)
            )?;
        }
        PriceCmd::List { sel } => {
            for p in open(data, &sel.project)?.model_prices()? {
                writeln!(
                    out,
                    "{} / {}  {} in, {} out per million tokens",
                    clean(&p.service),
                    clean(&p.model),
                    money(p.price.input_micros_per_mtok),
                    money(p.price.output_micros_per_mtok)
                )?;
            }
        }
    }
    Ok(())
}

fn redaction_account(project: &Project) -> Result<String> {
    Ok(account(&project.info()?.id, "redaction"))
}

fn lost_key(project: &Project) -> Result<crate::Error> {
    let name = clean(&project.info()?.name);
    Ok(format!(
        "the redaction key of project {name} is not in the system credential store; \
         import it from its backup text with `tandemsec outbound redaction import -p {name}`, \
         or delete the mapping with `tandemsec outbound redaction reset -p {name} --reason ...`"
    )
    .into())
}

/// Supplies the project's redaction key from the credential store. A project
/// without one gets a new key, stored before it is bound so that a failing
/// store never leaves a bound key nobody has. A bound key missing from the
/// store is an error: replacing it silently would orphan the mapping.
pub(crate) fn unlock(project: &mut Project, keys: &dyn KeyStore) -> Result<()> {
    let account = redaction_account(project)?;
    match keys.get(&account)? {
        Some(text) => match project.unlock_redaction(RedactionKey::from_recovery(&text)?) {
            Err(tandem_project::Error::RedactionKeyMismatch) => Err(
                "the redaction key in the system credential store does not belong to this project; \
                 import the right one with `tandemsec outbound redaction import`"
                    .into(),
            ),
            other => Ok(other?),
        },
        None if project.redaction_key_bound()? => Err(lost_key(project)?),
        // Nothing new can be mapped in an archived project.
        None if project.info()?.status == ProjectStatus::Archived => Ok(()),
        None => {
            let key = RedactionKey::generate()?;
            keys.set(&account, &key.recovery())?;
            Ok(project.unlock_redaction(key)?)
        }
    }
}

fn redaction_cmd(data: &Path, cmd: RedactionCmd, env: Env<'_>, out: &mut dyn Write) -> Result<()> {
    match cmd {
        RedactionCmd::Export { sel } => {
            let mut project = open(data, &sel.project)?;
            unlock(&mut project, env.keys)?;
            let account = redaction_account(&project)?;
            let text = env.keys.get(&account)?.ok_or_else(|| {
                "this archived project has no redaction key: nothing was mapped".to_owned()
            })?;
            writeln!(
                out,
                "redaction key of project {}; keep this text with every backup of the project:",
                clean(&project.info()?.name)
            )?;
            writeln!(out, "{}", RedactionKey::from_recovery(&text)?.recovery())?;
        }
        RedactionCmd::Import { sel } => {
            let mut project = open(data, &sel.project)?;
            let text = read_secret(env.input, env.interactive, "Redaction key", out)?;
            let key = RedactionKey::from_recovery(&text)?;
            let recovery = key.recovery();
            // Checked (or bound) first, so a wrong key never reaches the store.
            project.unlock_redaction(key)?;
            env.keys.set(&redaction_account(&project)?, &recovery)?;
            writeln!(
                out,
                "stored the redaction key of project {} in the system credential store",
                clean(&project.info()?.name)
            )?;
        }
        RedactionCmd::Reset { sel, reason } => {
            let mut project = open(data, &sel.project)?;
            let account = redaction_account(&project)?;
            let key = RedactionKey::generate()?;
            let recovery = key.recovery();
            // Store the new key first: a reset bound to a key that failed to
            // be stored would lock the new mapping as well. If the reset
            // fails, the old entry goes back.
            let old = env.keys.get(&account)?;
            env.keys.set(&account, &recovery)?;
            let deleted = match project.reset_redaction(key, &reason) {
                Ok(deleted) => deleted,
                Err(e) => {
                    match old {
                        Some(old) => env.keys.set(&account, &old)?,
                        None => {
                            env.keys.delete(&account)?;
                        }
                    }
                    return Err(e.into());
                }
            };
            writeln!(
                out,
                "deleted {deleted} mapped values; new redaction key, keep it with every backup:"
            )?;
            writeln!(out, "{recovery}")?;
        }
    }
    Ok(())
}

fn service_cmd(data: &Path, cmd: ServiceCmd, env: Env<'_>, out: &mut dyn Write) -> Result<()> {
    match cmd {
        ServiceCmd::Add {
            sel,
            name,
            endpoint,
            locality,
            protocol,
        } => {
            let service = open(data, &sel.project)?.add_outbound_service(NewService {
                name,
                endpoint,
                locality,
                protocol,
            })?;
            writeln!(
                out,
                "added service {} ({})",
                clean(&service.name),
                service.id
            )?;
        }
        ServiceCmd::List { sel } => {
            for s in open(data, &sel.project)?.outbound_services()? {
                writeln!(
                    out,
                    "{}  {:<8} {:<8} {:<9} {:<16} {}",
                    s.id,
                    s.status,
                    s.locality,
                    s.protocol,
                    clean(&s.name),
                    clean(&s.endpoint)
                )?;
            }
        }
        ServiceCmd::Disable { sel, name } => {
            open(data, &sel.project)?
                .set_outbound_service_status(&name, ServiceStatus::Disabled)?;
            writeln!(out, "disabled service {}", clean(&name))?;
        }
        ServiceCmd::Enable { sel, name } => {
            open(data, &sel.project)?.set_outbound_service_status(&name, ServiceStatus::Active)?;
            writeln!(out, "enabled service {}", clean(&name))?;
        }
        ServiceCmd::SetKey { sel, name } => {
            let account = key_account(data, &sel, &name)?;
            let key = read_secret(env.input, env.interactive, "API key", out)?;
            // Validate as the model client will, so a bad key fails now.
            tandem_model::ApiKey::new(&key).map_err(|e| e.to_string())?;
            env.keys.set(&account, key.trim())?;
            writeln!(
                out,
                "stored the API key of service {} in the system credential store",
                clean(&name)
            )?;
        }
        ServiceCmd::ClearKey { sel, name } => {
            let account = key_account(data, &sel, &name)?;
            if env.keys.delete(&account)? {
                writeln!(out, "removed the API key of service {}", clean(&name))?;
            } else {
                writeln!(out, "service {} has no stored API key", clean(&name))?;
            }
        }
    }
    Ok(())
}

fn key_account(data: &Path, sel: &Sel, name: &str) -> Result<String> {
    let project = open(data, &sel.project)?;
    let service_id = project
        .outbound_services()?
        .into_iter()
        .find(|s| s.name == name)
        .map(|s| s.id)
        .or(project
            .http_services()?
            .into_iter()
            .find(|s| s.name == name)
            .map(|s| s.id))
        .ok_or_else(|| format!("outbound service not found: {}", clean(name)))?;
    Ok(account(project.id(), &service_id))
}

/// One line from `input`; from a terminal, read without echo.
fn read_secret(
    input: &mut dyn BufRead,
    interactive: bool,
    prompt: &str,
    out: &mut dyn Write,
) -> Result<String> {
    if !interactive {
        let mut line = String::new();
        input.read_line(&mut line)?;
        return Ok(line);
    }
    write!(out, "{prompt} (input is hidden, Enter to finish): ")?;
    out.flush()?;
    terminal::enable_raw_mode()?;
    let key = read_hidden();
    // Restore the terminal even when reading failed.
    let restored = terminal::disable_raw_mode();
    writeln!(out)?;
    let key = key?;
    restored?;
    Ok(key)
}

fn read_hidden() -> Result<String> {
    let mut key = String::new();
    loop {
        let Event::Key(press) = event::read()? else {
            continue;
        };
        if press.kind != KeyEventKind::Press {
            continue;
        }
        match press.code {
            KeyCode::Enter => return Ok(key),
            KeyCode::Esc => return Err("cancelled".into()),
            KeyCode::Char('c') if press.modifiers.contains(KeyModifiers::CONTROL) => {
                return Err("cancelled".into());
            }
            KeyCode::Char(c) => key.push(c),
            KeyCode::Backspace => {
                key.pop();
            }
            _ => {}
        }
    }
}

/// Preview, release, send, restore.
#[allow(clippy::too_many_arguments)]
fn send(
    data: &Path,
    sel: &Sel,
    service: String,
    model: String,
    messages: Vec<OutboundMessage>,
    approve: Option<String>,
    keys: &dyn KeyStore,
    out: &mut dyn Write,
) -> Result<()> {
    let mut project = open(data, &sel.project)?;
    let answer = ask_model(&mut project, service, model, messages, approve, keys)?;
    let reply = project.restore_placeholders(&answer.completion.text)?;
    write_answer_head(out, &answer)?;
    writeln!(out, "\n{}", clean(&reply))?;
    Ok(())
}

/// A model reply that went out through the gateway.
pub(crate) struct Answer {
    pub(crate) decision: &'static str,
    pub(crate) service: String,
    /// The reply text still holds redaction placeholders.
    pub(crate) completion: tandem_model::Completion,
    /// `None` when the model has no price or the service reported no tokens.
    pub(crate) cost_micros: Option<u64>,
}

/// Shows what the gateway would send for `messages` and its verdict, without
/// sending or recording anything.
pub(crate) fn write_preview(
    project: &mut Project,
    service: String,
    model: String,
    messages: Vec<OutboundMessage>,
    keys: &dyn KeyStore,
    out: &mut dyn Write,
) -> Result<()> {
    unlock(project, keys)?;
    let preview = project.preview_outbound(OutboundRequest {
        service,
        model,
        messages,
    })?;
    let verdict = match preview.verdict() {
        Verdict::Allow => "allowed".to_owned(),
        Verdict::NeedsApproval => "needs approval".to_owned(),
        Verdict::Deny(reason) => format!("denied ({reason})"),
    };
    writeln!(out, "verdict     {verdict}")?;
    writeln!(out, "service     {}", clean(preview.service()))?;
    writeln!(
        out,
        "size        {} bytes, {} values replaced",
        preview.bytes(),
        preview.redactions()
    )?;
    for m in preview.messages() {
        writeln!(out, "\n--- {} ---", m.role)?;
        writeln!(out, "{}", clean(&m.text))?;
    }
    Ok(())
}

/// Previews `messages`, releases them through the gateway (which records the
/// decision) and calls the model. Every check that can refuse runs before
/// the release, so a recorded release is one that actually went out.
pub(crate) fn ask_model(
    project: &mut Project,
    service: String,
    model: String,
    messages: Vec<OutboundMessage>,
    approve: Option<String>,
    keys: &dyn KeyStore,
) -> Result<Answer> {
    unlock(project, keys)?;
    let found = project
        .outbound_services()?
        .into_iter()
        .find(|s| s.name == service.trim())
        .ok_or_else(|| format!("outbound service not found: {}", clean(&service)))?;
    let preview = project.preview_outbound(OutboundRequest {
        service,
        model,
        messages,
    })?;
    let key = match preview.verdict() {
        // Denials are recorded below; no key is needed for them.
        Verdict::Deny(_) => None,
        verdict => {
            match approve.as_deref() {
                None if *verdict == Verdict::NeedsApproval => {
                    return Err(tandem_project::Error::ApprovalRequired.into());
                }
                Some(reason) if reason.trim().is_empty() => {
                    return Err(tandem_project::Error::ConfirmationRequired.into());
                }
                _ => {}
            }
            api_key(keys, &account(&project.info()?.id, &found.id), &found)?
        }
    };
    let approval = approve.map_or(Approval::Policy, Approval::Approve);
    let decision = if approval == Approval::Policy {
        "allowed"
    } else {
        "approved"
    };
    let sendable = match project.release_outbound(preview, approval)? {
        Release::Sent(sendable) => sendable,
        Release::Denied { record_id, reason } => {
            return Err(format!("denied ({}); recorded as {record_id}", clean(&reason)).into());
        }
    };
    let record_id = sendable.record_id().to_owned();
    let protocol = protocol(found.protocol);
    let started = std::time::Instant::now();
    let completion = runtime()?
        .block_on(async {
            ModelClient::new(ClientOptions::default())?
                .complete(protocol, sendable, key.as_ref())
                .await
        })
        .map_err(|e| format!("request {record_id} was released, but the model call failed: {e}"))?;
    let usage = project.record_usage(NewUsage {
        outbound_record_id: record_id,
        input_tokens: completion.input_tokens,
        output_tokens: completion.output_tokens,
        duration_ms: u64::try_from(started.elapsed().as_millis()).ok(),
    })?;
    Ok(Answer {
        decision,
        service: found.name,
        completion,
        cost_micros: usage.cost_micros,
    })
}

pub(crate) fn write_answer_head(out: &mut dyn Write, answer: &Answer) -> Result<()> {
    let c = &answer.completion;
    writeln!(out, "verdict     {}", answer.decision)?;
    writeln!(out, "record      {}", c.record_id)?;
    writeln!(out, "service     {}", clean(&answer.service))?;
    if let (Some(input), Some(output)) = (c.input_tokens, c.output_tokens) {
        writeln!(out, "tokens      {input} in, {output} out")?;
    }
    if let Some(cost) = answer.cost_micros {
        writeln!(out, "cost        {}", money(cost))?;
    }
    Ok(())
}

/// External services must have a key; local ones may run without one.
pub(crate) fn api_key(
    keys: &dyn KeyStore,
    account: &str,
    service: &OutboundService,
) -> Result<Option<ApiKey>> {
    match keys.get(account)? {
        Some(key) => Ok(Some(ApiKey::new(&key)?)),
        None if service.locality == ServiceLocality::External => Err(format!(
            "no API key for outbound service {0}; store one with `tandemsec outbound service set-key {0}`",
            clean(&service.name)
        )
        .into()),
        None => Ok(None),
    }
}

pub(crate) fn protocol(protocol: ModelProtocol) -> Protocol {
    match protocol {
        ModelProtocol::Ollama => Protocol::Ollama,
        ModelProtocol::OpenAi => Protocol::OpenAiCompatible,
        ModelProtocol::Anthropic => Protocol::Anthropic,
    }
}

fn read_messages(system: Option<&Path>, user: &Path) -> Result<Vec<OutboundMessage>> {
    let mut messages = Vec::new();
    if let Some(path) = system {
        messages.push(OutboundMessage {
            role: MessageRole::System,
            text: read_text(path)?,
        });
    }
    messages.push(OutboundMessage {
        role: MessageRole::User,
        text: read_text(user)?,
    });
    Ok(messages)
}

fn read_text(path: &Path) -> Result<String> {
    std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()).into())
}
