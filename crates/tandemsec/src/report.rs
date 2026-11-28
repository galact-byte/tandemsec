//! `report learn` and `report accept`: report template tier 2 (design §12 M2,
//! ADR 0013). A model proposes edits that turn a sample report into a
//! template; the result is a draft that `report` refuses until a person has
//! reviewed it and run `report accept`.

use std::io::Write;
use std::path::{Path, PathBuf};

use clap::Subcommand;
use tandem_project::OutboundMessage;

use crate::outbound::{ask_model, write_answer_head, write_preview};
use crate::{Env, Result, Sel, clean, open};

/// Longest part of an unusable reply shown in the error.
const REPLY_SHOWN: usize = 4000;

#[derive(Subcommand)]
pub(crate) enum ReportCmd {
    /// Ask a model to turn a finished sample report into a draft template
    Learn {
        #[command(flatten)]
        sel: Sel,
        /// A finished report, best with one or two findings
        #[arg(long, value_name = "FILE")]
        sample: PathBuf,
        /// Where to write the draft template
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
        #[arg(long)]
        service: String,
        #[arg(long)]
        model: String,
        /// Approve a request that needs a human, after reading its preview; recorded
        #[arg(long, value_name = "REASON")]
        approve: Option<String>,
        /// Overwrite an existing output file
        #[arg(long)]
        force: bool,
        /// Show what would be sent and the gateway's verdict; send and write nothing
        #[arg(long)]
        preview: bool,
    },
    /// Mark a reviewed draft template as ready; it must still render
    Accept {
        /// The draft template, changed in place
        template: PathBuf,
    },
}

pub(crate) fn report_cmd(
    data: &Path,
    cmd: ReportCmd,
    env: Env<'_>,
    out: &mut dyn Write,
) -> Result<()> {
    match cmd {
        ReportCmd::Learn {
            sel,
            sample,
            out: path,
            service,
            model,
            approve,
            force,
            preview,
        } => {
            if preview {
                let messages = tandem_report::learn_messages(&read(&sample)?)?;
                let mut project = open(data, &sel.project)?;
                return write_preview(&mut project, service, model, messages, env.keys, out);
            }
            if path.exists() && !force {
                return Err(
                    format!("{} exists; pass --force to overwrite it", path.display()).into(),
                );
            }
            let sample = read(&sample)?;
            // Size and content checks run before anything is released.
            let messages: Vec<OutboundMessage> = tandem_report::learn_messages(&sample)?;
            let mut project = open(data, &sel.project)?;
            let answer = ask_model(&mut project, service, model, messages, approve, env.keys)?;
            let reply = project.restore_placeholders(&answer.completion.text)?;
            write_answer_head(out, &answer)?;
            let (count, draft) = tandem_report::parse_edits(&reply)
                .and_then(|edits| {
                    Ok((edits.len(), tandem_report::draft_template(&sample, &edits)?))
                })
                .map_err(|e| {
                    format!(
                        "{e}; nothing was written (record {})\n--- reply ---\n{}",
                        answer.completion.record_id,
                        clean(&shorten(&reply))
                    )
                })?;
            std::fs::write(&path, draft)
                .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
            writeln!(out, "\nwrote draft {} ({count} edits)", path.display())?;
            writeln!(
                out,
                "Check every placeholder and loop in Word, then run: tandemsec report accept \"{}\"",
                path.display()
            )?;
        }
        ReportCmd::Accept { template } => {
            let accepted = tandem_report::accept_template(&read(&template)?)?;
            std::fs::write(&template, accepted)
                .map_err(|e| format!("cannot write {}: {e}", template.display()))?;
            writeln!(out, "accepted {}", template.display())?;
        }
    }
    Ok(())
}

fn read(path: &Path) -> Result<Vec<u8>> {
    Ok(std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?)
}

fn shorten(text: &str) -> String {
    match text.char_indices().nth(REPLY_SHOWN) {
        Some((at, _)) => format!("{} …", &text[..at]),
        None => text.to_owned(),
    }
}
