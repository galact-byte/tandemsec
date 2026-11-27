//! Runs Opengrep on a repository snapshot and imports its SARIF output.
//!
//! Scanning reads only the local snapshot and sends nothing to targets, so it
//! is not an active operation for the scope rules. What could leave the machine
//! is Opengrep fetching rules: it treats a `--config` value that is not a
//! local path as a registry name, URL or git remote. Only existing local rule
//! files or directories are therefore passed, as absolute paths.

use std::ffi::OsStr;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde_json::json;

use crate::audit::{self, Event as AuditEvent};
use crate::error::{Error, Result, invalid};
use crate::project::{Project, now_ms};
use crate::sarif::SarifImport;

const TOOL: &str = "opengrep";
/// How much of stderr a failure keeps; Opengrep ends with the actual error.
const STDERR_TAIL: usize = 2000;

/// An Opengrep run over one repository snapshot.
#[derive(Debug, Clone)]
pub struct OpengrepScan {
    /// The Opengrep executable.
    pub binary: PathBuf,
    /// Local rule files or directories (`--config`).
    pub configs: Vec<PathBuf>,
}

impl Project {
    /// Scans the snapshot of `repository_id` and imports the results like
    /// [`Project::import_sarif`]. Exit codes 0 (no findings) and 1 (findings)
    /// are success; anything else stores nothing and returns
    /// [`Error::ToolFailed`]. Every run is audited as `tool.ran`.
    pub fn scan_opengrep(
        &mut self,
        repository_id: &str,
        scan: &OpengrepScan,
    ) -> Result<SarifImport> {
        self.ensure_active()?;
        let repository = self.repository(repository_id)?;
        if !scan.binary.is_file() {
            return Err(invalid(
                "opengrep binary",
                &scan.binary.display().to_string(),
                "not an existing file",
            ));
        }
        let configs = local_configs(&scan.configs)?;

        let mut command = Command::new(&scan.binary);
        // Keep rule ids as written: by default Opengrep prefixes them with the
        // rules directory path, leaking local paths into imported observations.
        command
            .arg("scan")
            .arg("--sarif")
            .arg("--dataflow-traces")
            .arg("--no-rewrite-rule-ids");
        for config in &configs {
            command.arg("--config").arg(config);
        }
        // Result paths are relative to the scan root; scanning "." from inside
        // the snapshot makes them snapshot-relative, as code locations require.
        command
            .arg(".")
            .current_dir(&repository.snapshot_path)
            .stdin(Stdio::null());
        // SEMGREP_*/OPENGREP_* variables can add rules, baselines or endpoints
        // behind the arguments' back.
        for (key, _) in std::env::vars_os() {
            if is_tool_variable(&key) {
                command.env_remove(key);
            }
        }
        let output = command.output().map_err(|source| Error::Io {
            path: scan.binary.clone(),
            source,
        })?;

        let exit_code = output.status.code();
        audit::append(
            &self.conn,
            AuditEvent {
                name: "tool.ran",
                actor: None,
                data: json!({
                    "tool": TOOL,
                    "repository_id": repository.id,
                    "binary": scan.binary.display().to_string(),
                    "configs": configs.iter().map(|c| c.display().to_string()).collect::<Vec<_>>(),
                    "exit_code": exit_code,
                    "stdout_bytes": output.stdout.len(),
                }),
            },
            now_ms(),
        )?;
        if !matches!(exit_code, Some(0 | 1)) {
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
        self.import_sarif(&repository.id, &output.stdout)
    }
}

fn local_configs(configs: &[PathBuf]) -> Result<Vec<PathBuf>> {
    if configs.is_empty() {
        return Err(invalid(
            "opengrep config",
            "",
            "at least one rule file is required",
        ));
    }
    configs
        .iter()
        .map(|config| {
            let shown = config.display().to_string();
            if !config.exists() {
                return Err(invalid(
                    "opengrep config",
                    &shown,
                    "not an existing local rule file or directory",
                ));
            }
            std::path::absolute(config)
                .map_err(|_| invalid("opengrep config", &shown, "unresolvable path"))
        })
        .collect()
}

fn is_tool_variable(key: &OsStr) -> bool {
    let key = key.to_string_lossy().to_ascii_uppercase();
    key.starts_with("SEMGREP_") || key.starts_with("OPENGREP_")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_and_endpoint_variables_are_dropped() {
        for key in ["SEMGREP_RULES", "semgrep_baseline_ref", "OPENGREP_TIMEOUT"] {
            assert!(is_tool_variable(OsStr::new(key)), "{key}");
        }
        for key in ["PATH", "HOME", "SEMGREP", "XSEMGREP_RULES"] {
            assert!(!is_tool_variable(OsStr::new(key)), "{key}");
        }
    }
}
