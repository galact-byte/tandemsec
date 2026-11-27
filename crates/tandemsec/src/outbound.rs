//! `tandemsec outbound`: the outbound gateway's settings, previews and log.
//!
//! Nothing here sends data to a model. `preview` only shows what would be
//! sent and the policy's verdict; releasing happens in the model client.
//! API keys go to the system credential store (see `keys`).

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use clap::Subcommand;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::crossterm::terminal;
use tandem_project::{
    MessageRole, ModelProtocol, NewService, OutboundLevel, OutboundLimits, OutboundMessage,
    OutboundRequest, ServiceLocality, ServiceStatus, Verdict,
};

use crate::keys::account;
use crate::{Env, Result, Sel, clean, format_ms, local_offset, open, parse};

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
    /// Decisions on outbound requests, without their content
    Log {
        #[command(flatten)]
        sel: Sel,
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
            let mut messages = Vec::new();
            if let Some(path) = &system {
                messages.push(OutboundMessage {
                    role: MessageRole::System,
                    text: read_text(path)?,
                });
            }
            messages.push(OutboundMessage {
                role: MessageRole::User,
                text: read_text(&user)?,
            });
            let preview = open(data, &sel.project)?.preview_outbound(OutboundRequest {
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
        }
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
            let key = read_secret(env.input, env.interactive, out)?;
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
    let service = project
        .outbound_services()?
        .into_iter()
        .find(|s| s.name == name)
        .ok_or_else(|| format!("outbound service not found: {}", clean(name)))?;
    Ok(account(&project.info()?.id, &service.id))
}

/// One line from `input`; from a terminal, read without echo.
fn read_secret(input: &mut dyn BufRead, interactive: bool, out: &mut dyn Write) -> Result<String> {
    if !interactive {
        let mut line = String::new();
        input.read_line(&mut line)?;
        return Ok(line);
    }
    write!(out, "API key (input is hidden, Enter to finish): ")?;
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

fn read_text(path: &Path) -> Result<String> {
    std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()).into())
}
