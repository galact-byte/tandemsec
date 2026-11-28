//! Runs Gitleaks on a repository snapshot, imports its SARIF output and
//! registers every secret it reports for redaction (design §9.3, M3).
//!
//! Gitleaks' SARIF (`report/sarif.go`) puts the secret itself in the region
//! snippet. Each one is sealed as a `secret` redaction entry and replaced by
//! its placeholder before anything is stored, so the project keeps the value
//! only encrypted and later outbound text gets it replaced wherever it appears.
//! The project's redaction key must therefore be unlocked before the scan.
//!
//! Target files must not switch detection off: inline `gitleaks:allow`
//! comments are ignored, and the rules come from `--config` or the default set
//! (via `GITLEAKS_CONFIG_TOML`), which outrank a `.gitleaks.toml` in the
//! snapshot (`cmd/root.go` `initConfig`). A `.gitleaksignore` in the scan root
//! is always honoured by Gitleaks, so its presence is reported.
//!
//! Gitleaks writes a fixed "v8.0.0" as the SARIF driver version
//! (`report/constants.go`), so the version recorded is the one
//! `gitleaks version` prints, or none.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use rusqlite::Transaction;
use serde_json::{Value, json};

use crate::audit::{self, Event as AuditEvent};
use crate::error::{Error, Result, invalid};
use crate::project::{Project, now_ms};
use crate::redact;
use crate::redaction::Sealer;
use crate::sarif::SarifImport;

const TOOL: &str = "gitleaks";
/// How much of stderr a failure keeps; Gitleaks logs the fatal error last.
const STDERR_TAIL: usize = 2000;
/// The built-in rule set, used unless the scan names a config file.
const DEFAULT_CONFIG: &str = "[extend]\nuseDefault = true\n";
/// Gitleaks tags no CWE; everything it reports is a hard-coded credential.
const SECRET_CWE: &str = "CWE-798: Use of Hard-coded Credentials";
const IGNORE_FILE: &str = ".gitleaksignore";

/// A Gitleaks run over one repository snapshot.
#[derive(Debug, Clone)]
pub struct GitleaksScan {
    /// The Gitleaks executable.
    pub binary: PathBuf,
    /// A local rule file (`--config`); `None` uses the built-in rules.
    pub config: Option<PathBuf>,
}

impl Project {
    /// Scans the snapshot of `repository_id`, registers the secrets found for
    /// redaction and imports the results like [`Project::import_sarif`], in
    /// one transaction. Needs the redaction key unlocked
    /// ([`Error::RedactionLocked`]). A non-zero exit stores nothing and
    /// returns [`Error::ToolFailed`]. Every run is audited as `tool.ran`.
    pub fn scan_gitleaks(
        &mut self,
        repository_id: &str,
        scan: &GitleaksScan,
    ) -> Result<SarifImport> {
        self.ensure_active()?;
        let repository = self.repository(repository_id)?;
        if self.sealer.is_none() {
            return Err(Error::RedactionLocked);
        }
        if !scan.binary.is_file() {
            return Err(invalid(
                "gitleaks binary",
                &scan.binary.display().to_string(),
                "not an existing file",
            ));
        }
        let config = scan.config.as_deref().map(local_config).transpose()?;
        let version = tool_version(&scan.binary, &repository.snapshot_path);

        let mut command = tool_command(&scan.binary, &repository.snapshot_path);
        // The report goes to stdout and findings do not change the exit code,
        // so any non-zero exit is a failed run.
        command
            .arg("dir")
            .args(["--report-format", "sarif", "--report-path", "-"])
            .args(["--exit-code", "0"])
            .args(["--ignore-gitleaks-allow", "--no-banner", "--no-color"]);
        if let Some(config) = &config {
            command.arg("--config").arg(config);
        }
        // Result paths are relative to the scan root; scanning "." from inside
        // the snapshot makes them snapshot-relative, as code locations require.
        command.arg(".");
        if config.is_none() {
            command.env("GITLEAKS_CONFIG_TOML", DEFAULT_CONFIG);
        }
        let output = command.output().map_err(|source| Error::Io {
            path: scan.binary.clone(),
            source,
        })?;

        let exit_code = output.status.code();
        let secrets = serde_json::from_slice::<Value>(&output.stdout)
            .map(|doc| snippets(&doc).len())
            .unwrap_or(0);
        audit::append(
            &self.conn,
            AuditEvent {
                name: "tool.ran",
                actor: None,
                data: json!({
                    "tool": TOOL,
                    "repository_id": repository.id,
                    "binary": scan.binary.display().to_string(),
                    "version": version,
                    "config": config.as_ref().map(|c| c.display().to_string()),
                    "exit_code": exit_code,
                    "stdout_bytes": output.stdout.len(),
                    "secrets": secrets,
                }),
            },
            now_ms(),
        )?;
        if exit_code != Some(0) {
            let status = match exit_code {
                Some(code) => format!("exit code {code}"),
                None => "terminated by a signal".to_owned(),
            };
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stderr = stderr.trim();
            let tail = match stderr.char_indices().rev().nth(STDERR_TAIL) {
                Some((at, _)) => &stderr[at..],
                None => stderr,
            };
            return Err(Error::ToolFailed {
                tool: TOOL,
                reason: format!("{status}: {tail}"),
            });
        }

        let mut out =
            self.import_sarif_with(&repository.id, &output.stdout, |tx, sealer, doc| {
                set_version(doc, version.as_deref());
                seal_secrets(tx, sealer, doc)
            })?;
        if repository.snapshot_path.join(IGNORE_FILE).is_file() {
            out.tool_errors.push(format!(
                "{IGNORE_FILE}: the snapshot's ignore file made Gitleaks skip the findings it lists"
            ));
        }
        Ok(out)
    }
}

/// Gitleaks run inside `dir`, with its own environment variables removed so
/// the local environment cannot change what it does.
fn tool_command(binary: &Path, dir: &Path) -> Command {
    let mut command = Command::new(binary);
    command.current_dir(dir).stdin(Stdio::null());
    for (key, _) in std::env::vars_os() {
        if is_tool_variable(&key) {
            command.env_remove(key);
        }
    }
    command
}

/// What `gitleaks version` prints, if it succeeds with a plain version.
fn tool_version(binary: &Path, dir: &Path) -> Option<String> {
    let output = tool_command(binary, dir).arg("version").output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = std::str::from_utf8(&output.stdout).ok()?.trim();
    let plain = !text.is_empty()
        && text.len() <= 64
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-+_".contains(c));
    plain.then(|| text.to_owned())
}

/// Replaces the driver version Gitleaks hard-codes with the measured one.
fn set_version(doc: &mut Value, version: Option<&str>) {
    let runs = doc.get_mut("runs").and_then(Value::as_array_mut);
    for run in runs.into_iter().flatten() {
        let Some(driver) = run
            .pointer_mut("/tool/driver")
            .and_then(Value::as_object_mut)
        else {
            continue;
        };
        driver.remove("version");
        match version {
            Some(v) => driver.insert("semanticVersion".into(), json!(v)),
            None => driver.remove("semanticVersion"),
        };
    }
}

/// Replaces each reported secret with its redaction placeholder and tags the
/// rules as CWE-798 where they carry no CWE of their own.
fn seal_secrets(tx: &Transaction, sealer: Option<&Sealer>, doc: &mut Value) -> Result<()> {
    let sealer = sealer.ok_or(Error::RedactionLocked)?;
    let now = now_ms();
    for snippet in snippet_texts(doc) {
        if let Some(secret) = snippet.as_str().filter(|s| !s.is_empty()) {
            *snippet = Value::String(redact::register_secret(tx, sealer, secret, now)?);
        }
    }
    let runs = doc.get_mut("runs").and_then(Value::as_array_mut);
    for run in runs.into_iter().flatten() {
        let rules = run
            .pointer_mut("/tool/driver/rules")
            .and_then(Value::as_array_mut);
        for rule in rules.into_iter().flatten().filter(|r| r.is_object()) {
            let properties = rule.as_object_mut().and_then(|r| {
                r.entry("properties")
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
            });
            let Some(properties) = properties else {
                continue;
            };
            let tags = properties.entry("tags").or_insert_with(|| json!([]));
            if let Some(tags) = tags.as_array_mut() {
                let has_cwe = tags
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|t| t.starts_with("CWE-"));
                if !has_cwe {
                    tags.push(json!(SECRET_CWE));
                }
            }
        }
    }
    Ok(())
}

/// The distinct non-empty secrets in a Gitleaks SARIF log.
fn snippets(doc: &Value) -> BTreeSet<&str> {
    let results = doc
        .pointer("/runs")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|run| run.get("results").and_then(Value::as_array))
        .flatten();
    results
        .filter_map(|result| result.get("locations").and_then(Value::as_array))
        .flatten()
        .filter_map(|l| l.pointer("/physicalLocation/region/snippet/text"))
        .filter_map(Value::as_str)
        .filter(|s| !s.is_empty())
        .collect()
}

/// Every `region.snippet.text` value in the log, for rewriting.
fn snippet_texts(doc: &mut Value) -> Vec<&mut Value> {
    let runs = doc.get_mut("runs").and_then(Value::as_array_mut);
    runs.into_iter()
        .flatten()
        .filter_map(|run| run.get_mut("results").and_then(Value::as_array_mut))
        .flatten()
        .filter_map(|result| result.get_mut("locations").and_then(Value::as_array_mut))
        .flatten()
        .filter_map(|l| l.pointer_mut("/physicalLocation/region/snippet/text"))
        .collect()
}

fn local_config(config: &std::path::Path) -> Result<PathBuf> {
    let shown = config.display().to_string();
    if !config.is_file() {
        return Err(invalid(
            "gitleaks config",
            &shown,
            "not an existing local rule file",
        ));
    }
    std::path::absolute(config).map_err(|_| invalid("gitleaks config", &shown, "unresolvable path"))
}

/// `GITLEAKS_CONFIG` / `GITLEAKS_CONFIG_TOML` would replace the rules behind
/// the arguments' back.
fn is_tool_variable(key: &OsStr) -> bool {
    key.to_string_lossy()
        .to_ascii_uppercase()
        .starts_with("GITLEAKS_")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_variables_are_dropped() {
        for key in ["GITLEAKS_CONFIG", "gitleaks_config_toml"] {
            assert!(is_tool_variable(OsStr::new(key)), "{key}");
        }
        for key in ["PATH", "GITLEAKS", "XGITLEAKS_CONFIG"] {
            assert!(!is_tool_variable(OsStr::new(key)), "{key}");
        }
    }
}
