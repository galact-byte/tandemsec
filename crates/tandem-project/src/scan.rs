//! Runs nuclei, httpx or nmap against authorised targets and imports the
//! results like [`Project::import_tool_output`] (design §8.2).
//!
//! Scanning sends traffic to targets, so every target is checked as an
//! `active_scan` operation before the tool starts, and one denied target stops
//! the whole run. A tool can still wander off on its own: nuclei templates
//! follow redirects and httpx follows them on request. Their traffic is
//! therefore forced through a local proxy, which the caller runs as a tool
//! client so it blocks anything out of scope and records the rest. nmap
//! cannot use an HTTP proxy; it only gets literal addresses and `-n`, so it
//! neither resolves names nor scans anything that was not checked.
//!
//! Arguments follow each tool's flag definitions: nuclei `cmd/nuclei/main.go`,
//! httpx `runner/options.go`, afrog `pkg/config/options.go` and naabu
//! `pkg/runner/options.go` (goflags; `-u`, `-t`, `-host` and `-proxy` split
//! values on commas, so commas are refused), and the nmap reference guide. afrog writes its results to a file (`-json`), which is
//! read back and removed; it also reaches out on its own for update checks and
//! out-of-band callbacks, so `-disable-update-check` is passed and `-oob` never
//! is, and the empty `-config` keeps a user file from re-enabling either.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use serde_json::json;

use crate::audit::{self, Event as AuditEvent};
use crate::error::{Error, Result, invalid};
use crate::model::Operation;
use crate::project::{Project, now_ms};
use crate::rules::Decision;
use crate::target::{HostName, Target, parse_host, parse_web_url};
use crate::tools::{ToolFormat, ToolImport};

/// How much of stderr a failure keeps; the tools end with the actual error.
const STDERR_TAIL: usize = 2000;
/// Variables that point a tool at another proxy, exempt hosts from it, or
/// upload results (ProjectDiscovery Cloud). Compared case-insensitively.
const PROXY_VARIABLES: [&str; 5] = [
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "ENABLE_CLOUD_UPLOAD",
];
const TOOL_PREFIXES: [&str; 5] = ["PDCP_", "NUCLEI_", "HTTPX_", "AFROG_", "NAABU_"];

/// A scanner [`Project::scan_tool`] can run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanTool {
    Nuclei,
    Httpx,
    Nmap,
    Afrog,
    Naabu,
    Masscan,
    Subfinder,
    Kscan,
    Fscan,
}

impl ScanTool {
    pub fn name(self) -> &'static str {
        self.format().name()
    }

    fn format(self) -> ToolFormat {
        match self {
            Self::Nuclei => ToolFormat::Nuclei,
            Self::Httpx => ToolFormat::Httpx,
            Self::Nmap => ToolFormat::Nmap,
            Self::Afrog => ToolFormat::Afrog,
            Self::Naabu => ToolFormat::Naabu,
            Self::Masscan => ToolFormat::Masscan,
            Self::Subfinder => ToolFormat::Subfinder,
            Self::Kscan => ToolFormat::Kscan,
            Self::Fscan => ToolFormat::Fscan,
        }
    }

    /// Whether the tool speaks HTTP and so must go through the proxy.
    pub fn uses_proxy(self) -> bool {
        !self.is_port_scanner() && !self.takes_domains() && !self.fingerprints()
    }

    /// subfinder takes a domain and only queries passive sources, so it is
    /// checked under `passive` and does not touch the target.
    pub fn takes_domains(self) -> bool {
        matches!(self, Self::Subfinder)
    }

    /// kscan probes TCP ports and fingerprints services itself, so it cannot
    /// use an HTTP proxy, but it accepts a URL or an IP (not only an IP).
    pub fn fingerprints(self) -> bool {
        matches!(self, Self::Kscan | Self::Fscan)
    }

    /// The operation a run is authorised as.
    fn scope_operation(self) -> Operation {
        if self.takes_domains() {
            Operation::Passive
        } else {
            Operation::ActiveScan
        }
    }

    /// Port scanners (nmap, naabu) take IP targets and cannot use an HTTP
    /// proxy; their scope guard is the pre-launch address check and `-n`.
    pub fn is_port_scanner(self) -> bool {
        matches!(self, Self::Nmap | Self::Naabu | Self::Masscan)
    }

    /// masscan has no default ports; a port list is required for it.
    fn requires_ports(self) -> bool {
        matches!(self, Self::Masscan)
    }
}

/// One scanner run.
#[derive(Debug, Clone)]
pub struct ToolScan {
    pub tool: ScanTool,
    /// The tool executable.
    pub binary: PathBuf,
    /// http(s) URLs for nuclei and httpx; IP addresses for nmap.
    pub targets: Vec<String>,
    /// The local intercepting proxy, e.g. `http://127.0.0.1:8898`. Required
    /// for nuclei and httpx, refused for nmap.
    pub proxy: Option<String>,
    /// nuclei only: local template files or directories; empty means the
    /// templates nuclei has installed.
    pub templates: Vec<PathBuf>,
    /// nmap only: a port list such as `80,443,8000-8100`.
    pub ports: Option<String>,
}

impl Project {
    /// Runs `scan` and imports its output. Every target must be allowed for
    /// `active_scan`; the first denied one is audited as `tool.denied` and
    /// returned as [`Error::OutOfScope`] without starting the tool. A non-zero
    /// exit stores nothing and returns [`Error::ToolFailed`]. Every run is
    /// audited as `tool.ran`.
    pub fn scan_tool(&mut self, scan: &ToolScan) -> Result<ToolImport> {
        self.ensure_active()?;
        let tool = scan.tool;
        if !scan.binary.is_file() {
            return Err(invalid(
                "scanner binary",
                &scan.binary.display().to_string(),
                "not an existing file",
            ));
        }
        let targets = checked_targets(tool, &scan.targets)?;
        let proxy = checked_proxy(tool, scan.proxy.as_deref())?;
        let templates = checked_templates(tool, &scan.templates)?;
        let ports = checked_ports(tool, scan.ports.as_deref())?;

        let now = now_ms();
        for (raw, target, _) in &targets {
            if let Decision::Deny(reason) = self.check_scope(target, tool.scope_operation(), now)? {
                let reason = format!("{reason:?}");
                audit::append(
                    &self.conn,
                    AuditEvent {
                        name: "tool.denied",
                        actor: None,
                        data: json!({ "tool": tool.name(), "target": raw, "reason": reason }),
                    },
                    now,
                )?;
                return Err(Error::OutOfScope {
                    target: raw.clone(),
                    reason,
                });
            }
        }

        let args: Vec<String> = targets.into_iter().map(|(_, _, arg)| arg).collect();
        let config = EmptyConfig::create(tool)?;
        // afrog reports to a file, not stdout; everything else uses stdout.
        let output = ResultFile::create(tool)?;
        let mut command = Command::new(&scan.binary);
        match tool {
            ScanTool::Nuclei => {
                // HTTP templates only: DNS, network or headless templates
                // would reach targets without passing the proxy. Interactsh
                // would send callbacks to a public OAST server.
                command.args(["-jsonl", "-silent", "-no-color", "-disable-update-check"]);
                command.args(["-no-interactsh", "-type", "http"]);
                for template in &templates {
                    command.arg("-t").arg(template);
                }
            }
            ScanTool::Httpx => {
                // Without -no-fallback-scheme httpx 1.12 tries HTTPS first
                // even for an http:// URL; through the proxy that attempt
                // fails with 502 and is reported instead of the HTTP result.
                command.args(["-json", "-silent", "-no-color", "-disable-update-check"]);
                command.arg("-no-fallback-scheme");
            }
            ScanTool::Afrog => {
                // afrog writes its JSON to a file, so -json points at one we
                // read back. -doh keeps it from also writing an HTML report.
                // afrog has no -no-color flag; -silent already suppresses colour.
                command.args(["-silent", "-disable-update-check", "-doh"]);
                command.arg("-json").arg(output.as_ref().unwrap().path());
            }
            ScanTool::Nmap => {
                command.args(["-n", "-oX", "-"]);
                if args.iter().any(|a| a.contains(':')) {
                    command.arg("-6");
                }
                if let Some(ports) = &ports {
                    command.args(["-p", ports]);
                }
            }
            ScanTool::Naabu => {
                // JSON lines on stdout; -disable-update-check stops the call
                // home. Targets go in with -host (below), ports with -p.
                command.args(["-json", "-silent", "-disable-update-check"]);
                if let Some(ports) = &ports {
                    command.args(["-p", ports]);
                }
            }
            ScanTool::Masscan => {
                // -oJ - writes JSON to stdout (src/out-json.c). A rate is
                // required; keep it modest. Targets are positional (below).
                command.args(["-oJ", "-", "--rate", "1000"]);
                if let Some(ports) = &ports {
                    command.args(["-p", ports]);
                }
            }
            ScanTool::Subfinder => {
                // JSON lines on stdout; -disable-update-check stops the call
                // home. The domain goes in with -d (below).
                command.args(["-oJ", "-silent", "-disable-update-check"]);
            }
            ScanTool::Kscan => {
                // kscan writes a JSON array to the file after -oJ. The target
                // goes in with -t (below).
                command.arg("-oJ").arg(output.as_ref().unwrap().path());
            }
            ScanTool::Fscan => {
                // JSON to the file after -o. Brute force (-nobr) and POC
                // (-nopoc) are off: those HTTP probes would bypass the proxy.
                // The target goes in with -h (below).
                command.args(["-f", "json", "-nobr", "-nopoc"]);
                command.arg("-o").arg(output.as_ref().unwrap().path());
            }
        }
        if let Some(config) = &config {
            command.arg("-config").arg(&config.0);
        }
        if let Some(proxy) = &proxy {
            command.args(["-proxy", proxy]);
        }
        let target_flag = match tool {
            ScanTool::Afrog | ScanTool::Kscan => "-t",
            ScanTool::Naabu => "-host",
            ScanTool::Subfinder => "-d",
            ScanTool::Fscan => "-h",
            _ => "-u",
        };
        if matches!(tool, ScanTool::Nmap | ScanTool::Masscan) {
            command.args(&args);
        } else {
            for arg in &args {
                command.args([target_flag, arg]);
            }
        }
        command.stdin(Stdio::null());
        for key in leaky_variables() {
            command.env_remove(key);
        }
        let stdout = command.output().map_err(|source| Error::Io {
            path: scan.binary.clone(),
            source,
        });
        drop(config);
        let stdout = stdout?;

        let exit_code = stdout.status.code();
        audit::append(
            &self.conn,
            AuditEvent {
                name: "tool.ran",
                actor: None,
                data: json!({
                    "tool": tool.name(),
                    "binary": scan.binary.display().to_string(),
                    "targets": args,
                    "proxy": proxy,
                    "templates": templates.iter().map(|t| t.display().to_string()).collect::<Vec<_>>(),
                    "ports": ports,
                    "exit_code": exit_code,
                    "stdout_bytes": stdout.stdout.len(),
                }),
            },
            now_ms(),
        )?;
        if exit_code != Some(0) {
            return Err(failure(tool.name(), &stdout));
        }
        let results = match &output {
            Some(file) => file.read()?,
            None => stdout.stdout,
        };
        self.import_tool_output(tool.format(), &results)
    }
}

/// Validates every target; returns the input, its scope target and the
/// argument passed to the tool.
fn checked_targets(tool: ScanTool, targets: &[String]) -> Result<Vec<(String, Target, String)>> {
    if targets.is_empty() {
        return Err(invalid(
            "scan target",
            "",
            "at least one target is required",
        ));
    }
    let field = match tool {
        ScanTool::Nmap => "nmap target",
        ScanTool::Naabu => "naabu target",
        ScanTool::Masscan => "masscan target",
        ScanTool::Subfinder => "subfinder domain",
        ScanTool::Kscan => "kscan target",
        ScanTool::Fscan => "fscan target",
        _ => "scan target",
    };
    let mut out = Vec::with_capacity(targets.len());
    for raw in targets {
        let text = raw.trim();
        if text.starts_with('-') || text.contains(',') || text.chars().any(char::is_whitespace) {
            return Err(invalid(
                field,
                raw,
                "commas, spaces and leading dashes are not allowed",
            ));
        }
        if tool.is_port_scanner() {
            // A name would be resolved by the scanner itself, to addresses
            // never checked.
            let HostName::Ip(ip) = parse_host(field, text)? else {
                return Err(invalid(
                    field,
                    raw,
                    "port-scan targets must be IP addresses",
                ));
            };
            out.push((raw.clone(), Target::host(text)?, ip.to_string()));
        } else if tool.takes_domains() {
            // subfinder enumerates a domain name, not a URL or an IP.
            let HostName::Domain(domain) = parse_host(field, text)? else {
                return Err(invalid(field, raw, "subfinder takes a domain name"));
            };
            out.push((raw.clone(), Target::host(text)?, domain));
        } else if tool.fingerprints() {
            // kscan accepts a URL or a bare host; keep the literal as the arg.
            let target = if let Ok(url) = parse_web_url(field, text) {
                if !matches!(url.scheme(), "http" | "https") {
                    return Err(invalid(field, raw, "scheme must be http or https"));
                }
                Target::url(text)?
            } else {
                Target::host(text)?
            };
            out.push((raw.clone(), target, text.to_owned()));
        } else {
            let url = parse_web_url(field, text)?;
            if !matches!(url.scheme(), "http" | "https") {
                return Err(invalid(field, raw, "scheme must be http or https"));
            }
            out.push((raw.clone(), Target::url(text)?, text.to_owned()));
        }
    }
    if tool == ScanTool::Nmap {
        let v6 = out.iter().filter(|(_, _, a)| a.contains(':')).count();
        if v6 != 0 && v6 != out.len() {
            return Err(invalid(
                field,
                &targets.join(" "),
                "nmap cannot mix IPv4 and IPv6 in one run",
            ));
        }
    }
    Ok(out)
}

/// The proxy must be a loopback HTTP endpoint: that is where tandemsec's own
/// proxy listens, and anything else would carry scan traffic unchecked.
fn checked_proxy(tool: ScanTool, proxy: Option<&str>) -> Result<Option<String>> {
    let Some(raw) = proxy else {
        if tool.uses_proxy() {
            return Err(invalid(
                "scan proxy",
                "",
                "nuclei and httpx must run through the local proxy",
            ));
        }
        return Ok(None);
    };
    if !tool.uses_proxy() {
        return Err(invalid(
            "scan proxy",
            raw,
            "port scanners cannot use an HTTP proxy",
        ));
    }
    let text = raw.trim();
    let url = url::Url::parse(text).map_err(|_| invalid("scan proxy", raw, "not a URL"))?;
    let loopback = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    };
    if url.scheme() != "http"
        || !loopback
        || url.port().is_none()
        || !url.username().is_empty()
        || url.path() != "/"
        || url.query().is_some()
        || text.contains(',')
    {
        return Err(invalid(
            "scan proxy",
            raw,
            "must be http://127.0.0.1:<port>",
        ));
    }
    Ok(Some(text.to_owned()))
}

fn checked_templates(tool: ScanTool, templates: &[PathBuf]) -> Result<Vec<PathBuf>> {
    if tool != ScanTool::Nuclei {
        if let Some(first) = templates.first() {
            return Err(invalid(
                "nuclei templates",
                &first.display().to_string(),
                "only nuclei takes templates",
            ));
        }
        return Ok(Vec::new());
    }
    templates
        .iter()
        .map(|template| {
            let shown = template.display().to_string();
            // nuclei fetches anything that is not a local path; goflags splits on commas.
            if !template.exists() || shown.contains(',') {
                return Err(invalid(
                    "nuclei templates",
                    &shown,
                    "not an existing local template file or directory",
                ));
            }
            std::path::absolute(template)
                .map_err(|_| invalid("nuclei templates", &shown, "unresolvable path"))
        })
        .collect()
}

fn checked_ports(tool: ScanTool, ports: Option<&str>) -> Result<Option<String>> {
    let Some(raw) = ports else {
        if tool.requires_ports() {
            return Err(invalid(
                "scan ports",
                "",
                "masscan has no default ports; pass --ports",
            ));
        }
        return Ok(None);
    };
    if !tool.is_port_scanner() {
        return Err(invalid(
            "scan ports",
            raw,
            "only port scanners take a port list",
        ));
    }
    let text = raw.trim();
    let well_formed = !text.is_empty()
        && text.split(',').all(|part| {
            let mut bounds = part.splitn(2, '-');
            bounds.all(|b| b.parse::<u16>().is_ok())
        });
    if !well_formed {
        return Err(invalid(
            "scan ports",
            raw,
            "use numbers and ranges such as 80,443,8000-8100",
        ));
    }
    Ok(Some(text.to_owned()))
}

/// Environment variables to drop, matched case-insensitively since Windows
/// treats them so and Go's proxy lookup reads both spellings.
fn leaky_variables() -> Vec<OsString> {
    std::env::vars_os()
        .map(|(key, _)| key)
        .filter(|key| {
            let upper = key.to_string_lossy().to_ascii_uppercase();
            PROXY_VARIABLES.contains(&upper.as_str())
                || TOOL_PREFIXES.iter().any(|prefix| upper.starts_with(prefix))
        })
        .collect()
}

/// An empty config file passed as `-config`, so the user's default config
/// (`~/.config/<tool>/config.yaml`) cannot re-enable what the arguments turn
/// off. Removed on drop.
struct EmptyConfig(PathBuf);

impl EmptyConfig {
    fn create(tool: ScanTool) -> Result<Option<Self>> {
        if !tool.uses_proxy() {
            return Ok(None);
        }
        let path = std::env::temp_dir().join(format!(
            "tandemsec-{}-{}.yaml",
            tool.name(),
            uuid::Uuid::now_v7()
        ));
        std::fs::write(&path, "{}\n").map_err(|source| Error::Io {
            path: path.clone(),
            source,
        })?;
        Ok(Some(Self(path)))
    }
}

impl Drop for EmptyConfig {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A file afrog writes its JSON results to, read back after the run and
/// removed on drop. Only tools that report to a file (afrog) get one.
struct ResultFile(PathBuf);

impl ResultFile {
    fn create(tool: ScanTool) -> Result<Option<Self>> {
        if !matches!(tool, ScanTool::Afrog | ScanTool::Kscan | ScanTool::Fscan) {
            return Ok(None);
        }
        let path = std::env::temp_dir().join(format!(
            "tandemsec-{}-{}.json",
            tool.name(),
            uuid::Uuid::now_v7()
        ));
        Ok(Some(Self(path)))
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }

    /// The file afrog wrote, or empty if it found nothing and wrote nothing.
    fn read(&self) -> Result<Vec<u8>> {
        match std::fs::read(&self.0) {
            Ok(bytes) => Ok(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(source) => Err(Error::Io {
                path: self.0.clone(),
                source,
            }),
        }
    }
}

impl Drop for ResultFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn failure(tool: &'static str, output: &Output) -> Error {
    let status = match output.status.code() {
        Some(code) => format!("exit code {code}"),
        None => "terminated by a signal".to_owned(),
    };
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stderr = stderr.trim();
    let tail = match stderr.char_indices().rev().nth(STDERR_TAIL) {
        Some((at, _)) => &stderr[at..],
        None => stderr,
    };
    Error::ToolFailed {
        tool,
        reason: format!("{status}: {tail}"),
    }
}
