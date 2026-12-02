//! `tandemsec`: command line and terminal workbench over one data directory.
//!
//! Every subcommand opens the projects under `<data>/projects`; the proxy CA
//! lives in `<data>/ca`. Target content (URLs, headers, bodies, tool titles)
//! is untrusted and printed with control characters escaped.

mod agent;
mod android;
mod keys;
mod outbound;
mod outbound_http;
mod report;
mod scan_runner;
pub mod tui;
pub mod web;

use std::ffi::OsString;
use std::io::{BufRead, IsTerminal, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use agent::{AgentCmd, agent_cmd};
use android::{AndroidCmd, android_cmd};
use clap::{Args, Parser, Subcommand, ValueEnum};
pub use keys::{KeyStore, SystemKeyStore};
use outbound::{OutboundCmd, outbound_cmd, unlock};
use report::{ReportCmd, report_cmd};
use tandem_project::{
    Actor, AssetKind, AuditStatus, AutonomyLevel, BodyRef, CodeSnippet, CodeSymbol,
    DdddScanOptions, Exchange, ExchangeFilter, FieldWrite, FindingField, FindingStatus,
    GitleaksScan, HttpLocation, Location, NewAsset, NewEvidence, NewObservation, NewProject,
    NewRepository, NewRule, ObservationStatus, OpengrepScan, Operation, Operations, Project,
    RuleEffect, SarifImport, ScanCancellation, ScanTool, Scenario, Severity, TargetKind,
    ToolFormat, ToolImport, ToolScan, Workspace,
};
use tandem_proxy::{
    Client, LocalCa, OutOfScope, ProxyConfig, ReplayOptions, ReplayRequest, UpstreamTls,
};

pub type Error = Box<dyn std::error::Error>;
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Storage cap per body for imports, replays and the proxy; longer bodies are
/// kept in part and marked.
pub const MAX_BODY_BYTES: usize = 1 << 20;

/// Default per-project storage warning threshold; see ADR 0004.
pub const STORAGE_WARN_MIB: u64 = 1024;

#[derive(Parser)]
#[command(
    name = "tandemsec",
    version,
    about = "Manual security testing workbench. Without a command it opens the terminal UI."
)]
struct Cli {
    /// Data directory [default: $TANDEMSEC_DATA, else tandemsec-data next to the program]
    #[arg(long, global = true, value_name = "DIR")]
    data: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Args)]
struct DdddArgs {
    /// Use the patched dddd-next native transport; POC/brute require exploit scope
    #[arg(long)]
    dddd_native: bool,
    /// Enable browser templates inside the optional Windows Sandboxie executor
    #[arg(long, requires = "dddd_native", conflicts_with = "no_poc")]
    dddd_headless: bool,
    /// Enable signed code templates inside the optional Windows Sandboxie executor
    #[arg(long, requires = "dddd_native", conflicts_with = "no_poc")]
    dddd_code: bool,
    #[arg(long, requires = "dddd_native", default_value = "tcp", value_parser = ["tcp", "syn"])]
    scan_type: String,
    #[arg(long, requires = "dddd_native", default_value = "none", value_parser = ["none", "icmp", "tcp"])]
    host_discovery: String,
    #[arg(long, requires = "dddd_native")]
    no_poc: bool,
    #[arg(long, requires = "dddd_native")]
    no_brute: bool,
    #[arg(long, requires = "dddd_native")]
    no_host_bind: bool,
    #[arg(long, requires = "dddd_native")]
    subdomains: bool,
    #[arg(long, requires = "dddd_native")]
    no_paths: bool,
    #[arg(long, requires = "dddd_native", default_value_t = 32)]
    concurrency: u32,
    /// JSON array of individually reviewed provider-page previews; no automatic pagination
    #[arg(long, requires = "dddd_native")]
    asset_search_plan: Option<PathBuf>,
    /// Registered OOB service; every registration, poll and deregistration waits for review
    #[arg(long, requires = "dddd_native")]
    oob_service: Option<String>,
}

impl DdddArgs {
    fn options(&self) -> Result<Option<DdddScanOptions>> {
        if !self.dddd_native {
            return Ok(None);
        }
        Ok(Some(DdddScanOptions::from_json(&serde_json::json!({
            "scan_type":self.scan_type, "host_discovery":self.host_discovery,
            "poc":!self.no_poc, "brute":!self.no_brute, "host_bind":!self.no_host_bind,
            "subdomains":self.subdomains, "paths":!self.no_paths, "concurrency":self.concurrency,
            "oob_service":self.oob_service,
            "headless":self.dddd_headless, "code":self.dddd_code,
        }))?))
    }
}

#[derive(Args)]
struct Sel {
    /// Project name or id
    #[arg(short, long, value_name = "PROJECT")]
    project: String,
}

#[derive(Subcommand)]
enum Command {
    /// Create and list projects
    #[command(subcommand)]
    Project(ProjectCmd),
    /// Authorization rules
    #[command(subcommand)]
    Rule(RuleCmd),
    /// Assets
    #[command(subcommand)]
    Asset(AssetCmd),
    /// Source code snapshots for white-box review
    #[command(subcommand)]
    Repo(RepoCmd),
    /// Import a HAR file or structured tool output
    Import {
        #[command(flatten)]
        sel: Sel,
        format: ImportFormat,
        file: PathBuf,
    },
    /// List recorded traffic
    History {
        #[command(flatten)]
        sel: Sel,
        /// Only URLs containing this text (case-insensitive)
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        method: Option<String>,
        #[arg(long, conflicts_with = "out_of_scope")]
        in_scope: bool,
        #[arg(long)]
        out_of_scope: bool,
        #[arg(long, default_value_t = 500)]
        limit: u32,
    },
    /// Show one recorded exchange in full
    Show {
        #[command(flatten)]
        sel: Sel,
        exchange: String,
    },
    /// Send a recorded request again (needs active_scan authorization)
    Replay {
        #[command(flatten)]
        sel: Sel,
        exchange: String,
        /// Accept invalid upstream certificates
        #[arg(long)]
        insecure: bool,
        /// Seconds for connecting, sending and reading the response
        #[arg(long, default_value_t = 30)]
        timeout: u64,
    },
    /// Observations: raw results from tools and people
    #[command(subcommand)]
    Obs(ObsCmd),
    /// Findings: reviewed issues that go into the report
    #[command(subcommand)]
    Finding(FindingCmd),
    /// Fill a Word template with confirmed findings, or learn a template
    /// from a sample report
    #[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
    Report {
        #[command(subcommand)]
        cmd: Option<ReportCmd>,
        /// Project name or id
        #[arg(short, long, value_name = "PROJECT", required = true)]
        project: Option<String>,
        /// Word template; not used when --out ends in .html
        #[arg(long)]
        template: Option<PathBuf>,
        /// Output file: .docx (needs --template) or .html (built-in layout)
        #[arg(long, required = true)]
        out: Option<PathBuf>,
        /// Report date [default: today]
        #[arg(long)]
        date: Option<String>,
        /// Overwrite an existing output file
        #[arg(long)]
        force: bool,
    },
    /// Check the project's audit log
    Audit {
        #[command(flatten)]
        sel: Sel,
    },
    /// Run nuclei, httpx or nmap on authorized targets and import the results.
    /// nuclei and httpx go through a local proxy that blocks anything out of
    /// scope; nmap gets IP addresses only and does not resolve names.
    Scan {
        #[command(flatten)]
        sel: Sel,
        tool: ScanArg,
        /// http(s) URLs for nuclei and httpx; IP addresses for nmap
        #[arg(required = true)]
        targets: Vec<String>,
        /// Scanner executable [default: the tool's name on PATH]
        #[arg(long)]
        bin: Option<PathBuf>,
        /// nuclei: local template file or directory; repeatable
        #[arg(long = "template")]
        templates: Vec<PathBuf>,
        /// nmap: ports such as 80,443,8000-8100
        #[arg(long)]
        ports: Option<String>,
        /// Accept invalid upstream certificates, as the scanners do by default
        #[arg(long)]
        insecure: bool,
        #[command(flatten)]
        dddd: DdddArgs,
    },
    /// Run the recording HTTPS proxy on 127.0.0.1
    Proxy {
        #[command(flatten)]
        sel: Sel,
        #[arg(long, default_value_t = 8899)]
        port: u16,
        /// Stop after this many seconds [default: run until Ctrl+C]
        #[arg(long)]
        seconds: Option<u64>,
        /// Answer out-of-scope requests with 403 instead of forwarding them
        #[arg(long)]
        block: bool,
        /// Accept invalid upstream certificates
        #[arg(long)]
        insecure: bool,
    },
    /// Outbound gateway: level, limits, model services, previews and log
    #[command(subcommand)]
    Outbound(OutboundCmd),
    /// Copilot: ask the model, then approve or reject the requests it proposes
    #[command(subcommand)]
    Agent(AgentCmd),
    /// Show the proxy CA certificate and how to trust it
    Ca,
    /// Rooted Android emulator: trust the proxy CA and set its proxy, or undo it
    #[command(subcommand)]
    Android(AndroidCmd),
    /// Open the terminal UI
    Tui,
    /// Serve the local web interface on 127.0.0.1
    Web {
        /// Port to listen on; 0 picks a free one
        #[arg(long, default_value_t = 8898)]
        port: u16,
        /// Stop after this many seconds [default: run until Ctrl+C]
        #[arg(long)]
        seconds: Option<u64>,
        /// Print the link without opening a browser
        #[arg(long)]
        no_open: bool,
        /// Directory holding nuclei, httpx and nmap for scans started from
        /// the page [default: PATH]
        #[arg(long)]
        scanner_dir: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum ProjectCmd {
    New {
        name: String,
        /// pentest, src, whitebox or research
        #[arg(long, default_value = "pentest", value_parser = parse::<Scenario>)]
        scenario: Scenario,
    },
    List,
    /// Disk space used by a project
    Usage {
        #[command(flatten)]
        sel: Sel,
        /// Warn when the project uses more than this many MiB
        #[arg(long, value_name = "MIB", default_value_t = STORAGE_WARN_MIB)]
        warn_above_mib: u64,
    },
    /// Make a project read-only once the engagement is over
    Archive {
        #[command(flatten)]
        sel: Sel,
        #[arg(long)]
        reason: String,
    },
    /// Set how much the AI may do: manual or copilot (autonomous comes later)
    Autonomy {
        #[command(flatten)]
        sel: Sel,
        #[arg(value_parser = parse::<AutonomyLevel>)]
        level: AutonomyLevel,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Make an archived project writable again
    Reactivate {
        #[command(flatten)]
        sel: Sel,
        #[arg(long)]
        reason: String,
    },
    /// Delete stored request/response bodies of an archived project, keeping
    /// history metadata and the evidence of reported findings
    PurgeBodies {
        #[command(flatten)]
        sel: Sel,
        #[arg(long)]
        reason: String,
    },
}

#[derive(Subcommand)]
enum RuleCmd {
    /// Add a rule: <allow|deny> <host|domain|url_prefix|cidr|repository> <target>
    Add {
        #[command(flatten)]
        sel: Sel,
        #[arg(value_parser = parse::<RuleEffect>)]
        effect: RuleEffect,
        #[arg(value_parser = parse::<TargetKind>)]
        kind: TargetKind,
        target: String,
        /// Comma-separated: passive, active_scan, exploit [default: all]
        #[arg(long, value_delimiter = ',', value_parser = parse::<Operation>)]
        ops: Vec<Operation>,
    },
    List {
        #[command(flatten)]
        sel: Sel,
    },
}

#[derive(Subcommand)]
enum AssetCmd {
    /// Add an asset: <host|domain|url|repository> <value>
    Add {
        #[command(flatten)]
        sel: Sel,
        #[arg(value_parser = parse::<AssetKind>)]
        kind: AssetKind,
        value: String,
    },
    List {
        #[command(flatten)]
        sel: Sel,
    },
}

#[derive(Subcommand)]
enum RepoCmd {
    /// Copy a source tree into a read-only snapshot inside the project
    Import {
        #[command(flatten)]
        sel: Sel,
        /// Directory to copy (only read; .git and links are skipped)
        source: PathBuf,
        /// Display name (defaults to the directory name)
        #[arg(long)]
        name: Option<String>,
        /// Commit the snapshot was taken at, 7 to 64 hex characters
        #[arg(long)]
        commit: Option<String>,
        /// Asset id the code belongs to
        #[arg(long)]
        asset: Option<String>,
    },
    /// Import SARIF 2.1.0 results whose paths are relative to a repository snapshot
    Sarif {
        #[command(flatten)]
        sel: Sel,
        /// Repository id (see `repo list`)
        repository: String,
        /// SARIF file, e.g. from `opengrep scan --sarif`
        file: PathBuf,
    },
    /// Run Opengrep on a repository snapshot and import the results
    Scan {
        #[command(flatten)]
        sel: Sel,
        /// Repository id (see `repo list`)
        repository: String,
        /// Local rule file or directory; repeatable. Registry names and URLs are refused.
        #[arg(long = "config", required = true)]
        configs: Vec<PathBuf>,
        /// Opengrep executable (defaults to `opengrep` on PATH)
        #[arg(long)]
        opengrep: Option<PathBuf>,
    },
    /// Run Gitleaks on a repository snapshot, import the secrets it finds and
    /// register them for redaction (the stored copies keep only placeholders)
    Secrets {
        #[command(flatten)]
        sel: Sel,
        /// Repository id (see `repo list`)
        repository: String,
        /// Local Gitleaks rule file (defaults to the built-in rules)
        #[arg(long)]
        config: Option<PathBuf>,
        /// Gitleaks executable (defaults to `gitleaks` on PATH)
        #[arg(long)]
        gitleaks: Option<PathBuf>,
    },
    /// List the classes, methods and functions of a repository snapshot
    /// (Java, Python and JavaScript)
    Outline {
        #[command(flatten)]
        sel: Sel,
        /// Repository id (see `repo list`)
        repository: String,
        /// Only this file, relative to the snapshot root
        #[arg(long)]
        file: Option<String>,
    },
    /// Show the function holding a line, or the lines around it
    Snippet {
        #[command(flatten)]
        sel: Sel,
        /// Repository id (see `repo list`)
        repository: String,
        /// File relative to the snapshot root
        file: String,
        /// 1-based line number
        line: u32,
    },
    List {
        #[command(flatten)]
        sel: Sel,
    },
}

#[derive(Subcommand)]
enum ObsCmd {
    /// List new observations (all with --all)
    List {
        #[command(flatten)]
        sel: Sel,
        #[arg(long)]
        all: bool,
    },
    /// Record an observation by hand
    Add {
        #[command(flatten)]
        sel: Sel,
        #[arg(long)]
        title: String,
        /// Needed before the observation can become a finding, e.g. xss
        #[arg(long)]
        vuln_class: Option<String>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long, requires = "url")]
        method: Option<String>,
        #[arg(long, requires = "url")]
        param: Option<String>,
        /// info, low, medium, high or critical
        #[arg(long, value_parser = parse::<Severity>)]
        severity: Option<Severity>,
        #[arg(long)]
        detail: Option<String>,
        /// Recorded exchange to attach as evidence (repeatable)
        #[arg(long = "exchange", value_name = "ID")]
        exchanges: Vec<String>,
        /// PNG or JPEG screenshot to attach (repeatable)
        #[arg(long = "screenshot", value_name = "FILE")]
        screenshots: Vec<PathBuf>,
    },
    /// Turn observations into findings
    Promote {
        #[command(flatten)]
        sel: Sel,
        #[arg(required = true)]
        ids: Vec<String>,
        #[arg(long)]
        reason: String,
    },
    /// Show one observation; code locations come with their source lines
    Show {
        #[command(flatten)]
        sel: Sel,
        id: String,
    },
    /// Dismiss an observation
    Dismiss {
        #[command(flatten)]
        sel: Sel,
        id: String,
        #[arg(long)]
        reason: String,
    },
}

#[derive(Subcommand)]
enum FindingCmd {
    List {
        #[command(flatten)]
        sel: Sel,
    },
    Show {
        #[command(flatten)]
        sel: Sel,
        id: String,
    },
    /// Set the status: triage, pending_review, confirmed, false_positive,
    /// not_applicable, insufficient_evidence, fixed, pending_retest
    Status {
        #[command(flatten)]
        sel: Sel,
        id: String,
        #[arg(value_parser = parse::<FindingStatus>)]
        status: FindingStatus,
        #[arg(long)]
        reason: String,
    },
    /// Edit a field; your edit locks it against tools and AI
    Set {
        #[command(flatten)]
        sel: Sel,
        id: String,
        field: FieldArg,
        value: String,
        #[arg(long)]
        reason: Option<String>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum ScanArg {
    Nuclei,
    Httpx,
    Nmap,
    Afrog,
    Naabu,
    Masscan,
    Subfinder,
    Kscan,
    Fscan,
    DdddNext,
}

impl From<ScanArg> for ScanTool {
    fn from(arg: ScanArg) -> Self {
        match arg {
            ScanArg::Nuclei => Self::Nuclei,
            ScanArg::Httpx => Self::Httpx,
            ScanArg::Nmap => Self::Nmap,
            ScanArg::Afrog => Self::Afrog,
            ScanArg::Naabu => Self::Naabu,
            ScanArg::Masscan => Self::Masscan,
            ScanArg::Subfinder => Self::Subfinder,
            ScanArg::Kscan => Self::Kscan,
            ScanArg::Fscan => Self::Fscan,
            ScanArg::DdddNext => Self::DdddNext,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum ImportFormat {
    Har,
    Nuclei,
    Httpx,
    Nmap,
    DdddNext,
    Afrog,
    Naabu,
    Masscan,
    Subfinder,
    Kscan,
    Fscan,
}

#[derive(Clone, Copy, ValueEnum)]
enum FieldArg {
    Title,
    Severity,
    Description,
    Remediation,
}

fn parse<T>(s: &str) -> Result<T, String>
where
    T: FromStr,
    T::Err: std::fmt::Display,
{
    s.parse().map_err(|e: T::Err| e.to_string())
}

/// What a command may use besides its arguments.
pub struct Env<'a> {
    pub input: &'a mut dyn BufRead,
    /// `input` is a terminal: secrets are then read without echo.
    pub interactive: bool,
    pub keys: &'a dyn KeyStore,
}

/// Runs with standard input and the system credential store.
pub fn run<I, T>(args: I, out: &mut dyn Write) -> Result<()>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let interactive = std::io::stdin().is_terminal();
    let mut input = std::io::BufReader::new(std::io::stdin());
    let env = Env {
        input: &mut input,
        interactive,
        keys: &SystemKeyStore,
    };
    run_with(args, env, out)
}

/// Parses `args` (program name first) and runs the command, printing to `out`.
/// Without a command the terminal UI opens.
pub fn run_with<I, T>(args: I, env: Env<'_>, out: &mut dyn Write) -> Result<()>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let args = args.into_iter().map(Into::into).collect::<Vec<OsString>>();
    #[cfg(windows)]
    if args
        .get(1)
        .is_some_and(|value| value == "__isolation-supervisor")
    {
        if args.len() != 3 {
            return Err("isolation supervisor requires exactly one ticket path".into());
        }
        tandem_isolation::supervise(std::path::Path::new(&args[2]))?;
        return Ok(());
    }
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(e) if !e.use_stderr() => {
            write!(out, "{e}")?;
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    };
    let data = data_dir(cli.data)?;
    match cli.command.unwrap_or(Command::Tui) {
        Command::Project(cmd) => project_cmd(&data, cmd, out),
        Command::Rule(cmd) => rule_cmd(&data, cmd, out),
        Command::Asset(cmd) => asset_cmd(&data, cmd, out),
        Command::Repo(cmd) => repo_cmd(&data, cmd, env.keys, out),
        Command::Import { sel, format, file } => import(&data, &sel, format, &file, out),
        Command::History {
            sel,
            url,
            method,
            in_scope,
            out_of_scope,
            limit,
        } => {
            let filter = ExchangeFilter {
                url_contains: url,
                method,
                in_scope: (in_scope || out_of_scope).then_some(in_scope),
                limit: Some(limit),
                ..ExchangeFilter::default()
            };
            history(&open(&data, &sel.project)?, &filter, out)
        }
        Command::Show { sel, exchange } => show(&open(&data, &sel.project)?, &exchange, out),
        Command::Replay {
            sel,
            exchange,
            insecure,
            timeout,
        } => replay(&data, &sel, &exchange, insecure, timeout, out),
        Command::Obs(cmd) => obs_cmd(&data, cmd, out),
        Command::Finding(cmd) => finding_cmd(&data, cmd, out),
        Command::Report { cmd: Some(cmd), .. } => report_cmd(&data, cmd, env, out),
        Command::Report {
            cmd: None,
            project: Some(project),
            template,
            out: Some(path),
            date,
            force,
        } => report(
            &data,
            &Sel { project },
            template.as_deref(),
            &path,
            date,
            force,
            out,
        ),
        // clap requires -p and --out when no subcommand is given.
        Command::Report { .. } => Err("pass -p and --out".into()),
        Command::Audit { sel } => audit(&open(&data, &sel.project)?, out),
        Command::Scan {
            sel,
            tool,
            targets,
            bin,
            templates,
            ports,
            insecure,
            dddd,
        } => {
            let tool = ScanTool::from(tool);
            let binary = match bin {
                Some(path) => path,
                None => find_scanner(tool.name(), None).ok_or_else(|| {
                    format!("{} not found on PATH; pass --bin <path>", tool.name())
                })?,
            };
            let scan = ToolScan {
                tool,
                binary,
                targets,
                proxy: None,
                templates,
                ports,
            };
            run_scan(&data, &sel, scan, insecure, &dddd, env.keys, out)
        }
        Command::Proxy {
            sel,
            port,
            seconds,
            block,
            insecure,
        } => proxy(&data, &sel, port, seconds, block, insecure, out),
        Command::Outbound(cmd) => outbound_cmd(&data, cmd, env, out),
        Command::Agent(cmd) => agent_cmd(&data, cmd, env, out),
        Command::Android(cmd) => android_cmd(&data, cmd, out),
        Command::Ca => {
            let ca = LocalCa::load_or_create(&data.join("ca"))?;
            let path = ca.cert_path();
            writeln!(out, "CA certificate: {}", path.display())?;
            writeln!(
                out,
                "Windows, trust for the current user: certutil -user -addstore Root \"{}\"",
                path.display()
            )?;
            writeln!(
                out,
                "Remove it again with certutil -user -delstore Root <certificate thumbprint>."
            )?;
            Ok(())
        }
        Command::Tui => tui::run(&data),
        Command::Web {
            port,
            seconds,
            no_open,
            scanner_dir,
        } => web_cmd(&data, port, seconds, no_open, scanner_dir, out),
    }
}

fn web_cmd(
    data: &Path,
    port: u16,
    seconds: Option<u64>,
    no_open: bool,
    scanner_dir: Option<PathBuf>,
    out: &mut dyn Write,
) -> Result<()> {
    Workspace::open(data)?;
    if let Some(dir) = &scanner_dir
        && !dir.is_dir()
    {
        return Err(format!("--scanner-dir {} is not a directory", dir.display()).into());
    }
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    let server = web::WebServer::start_with_scanners(
        listener,
        data.to_owned(),
        web::new_token(),
        scanner_dir,
    )?;
    let url = server.url();
    writeln!(out, "web interface: {url}")?;
    writeln!(
        out,
        "the link carries this run's access token; do not share it"
    )?;
    if !no_open && let Err(e) = web::open_browser(&url) {
        writeln!(out, "could not open a browser ({e}); open the link by hand")?;
    }
    out.flush()?;
    match seconds {
        Some(s) => std::thread::sleep(Duration::from_secs(s)),
        None => {
            writeln!(out, "press Ctrl+C to stop")?;
            out.flush()?;
            runtime()?.block_on(tokio::signal::ctrl_c())?;
        }
    }
    server.shutdown();
    writeln!(out, "stopped")?;
    Ok(())
}

fn data_dir(flag: Option<PathBuf>) -> Result<PathBuf> {
    match flag {
        Some(dir) => Ok(dir),
        None => default_data_dir(),
    }
}

/// The data directory used without `--data`: `TANDEMSEC_DATA`, else
/// `tandemsec-data` next to the running program.
pub fn default_data_dir() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("TANDEMSEC_DATA").filter(|d| !d.is_empty()) {
        return Ok(dir.into());
    }
    // Portable default: data stays next to the program, not in the user profile.
    let exe = std::env::current_exe()?;
    let dir = exe.parent().ok_or("cannot locate the program directory")?;
    Ok(dir.join("tandemsec-data"))
}

/// Opens a project by exact id, else by its unique name.
pub fn open(data: &Path, name_or_id: &str) -> Result<Project> {
    let ws = Workspace::open(data)?;
    let list = ws.list_projects()?;
    if list.iter().any(|p| p.id == name_or_id) {
        return Ok(ws.open_project(name_or_id)?);
    }
    let named: Vec<&str> = list
        .iter()
        .filter(|p| p.name == name_or_id)
        .map(|p| p.id.as_str())
        .collect();
    match named.as_slice() {
        [] => Err(format!(
            "no project named or with id {name_or_id:?}; see `tandemsec project list`"
        )
        .into()),
        [id] => Ok(ws.open_project(id)?),
        many => Err(format!(
            "project name {name_or_id:?} is ambiguous; use one of the ids: {}",
            many.join(", ")
        )
        .into()),
    }
}

fn project_cmd(data: &Path, cmd: ProjectCmd, out: &mut dyn Write) -> Result<()> {
    let ws = Workspace::open(data)?;
    match cmd {
        ProjectCmd::New { name, scenario } => {
            let project = ws.create_project(&NewProject {
                name,
                scenario,
                outbound_level: None,
            })?;
            writeln!(out, "created project {}", project.id())?;
        }
        ProjectCmd::List => {
            for p in ws.list_projects()? {
                writeln!(
                    out,
                    "{}  {:<9} {:<8} {}",
                    p.id,
                    p.scenario,
                    p.status,
                    clean(&p.name)
                )?;
            }
        }
        ProjectCmd::Usage {
            sel,
            warn_above_mib,
        } => {
            let usage = open(data, &sel.project)?.storage_usage()?;
            writeln!(out, "database   {}", human_size(usage.database))?;
            writeln!(
                out,
                "bodies     {} ({} files)",
                human_size(usage.bodies),
                usage.body_files
            )?;
            writeln!(out, "audit log  {}", human_size(usage.audit_log))?;
            writeln!(
                out,
                "total      {} (warning threshold {warn_above_mib} MiB)",
                human_size(usage.total())
            )?;
            if let Some(warning) = storage_warning(usage.total(), warn_above_mib) {
                writeln!(out, "{warning}")?;
            }
        }
        ProjectCmd::Archive { sel, reason } => {
            open(data, &sel.project)?.archive(&reason)?;
            writeln!(out, "archived {}", sel.project)?;
        }
        ProjectCmd::Autonomy { sel, level, reason } => {
            open(data, &sel.project)?.set_autonomy_level(level, reason.as_deref())?;
            writeln!(out, "AI autonomy {level}")?;
        }
        ProjectCmd::Reactivate { sel, reason } => {
            open(data, &sel.project)?.reactivate(&reason)?;
            writeln!(out, "reactivated {}", sel.project)?;
        }
        ProjectCmd::PurgeBodies { sel, reason } => {
            let purge = open(data, &sel.project)?.purge_traffic_bodies(&reason)?;
            writeln!(
                out,
                "removed {} bodies ({}) from {} exchanges",
                purge.blobs,
                human_size(purge.bytes),
                purge.exchanges
            )?;
        }
    }
    Ok(())
}

fn storage_warning(total: u64, limit_mib: u64) -> Option<String> {
    (total > limit_mib.saturating_mul(1 << 20)).then(|| {
        format!(
            "warning: project uses {}, above {limit_mib} MiB; consider exporting what you need and starting a new project",
            human_size(total)
        )
    })
}

/// Size in binary units with one decimal, e.g. `1.5 KiB`.
pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

fn rule_cmd(data: &Path, cmd: RuleCmd, out: &mut dyn Write) -> Result<()> {
    match cmd {
        RuleCmd::Add {
            sel,
            effect,
            kind,
            target,
            ops,
        } => {
            let mut project = open(data, &sel.project)?;
            let mut rule = NewRule::new(effect, kind, target);
            if !ops.is_empty() {
                rule.operations = Operations::Only(ops);
            }
            let rule = project.add_rule(rule)?;
            writeln!(out, "added rule {}", rule.id)?;
        }
        RuleCmd::List { sel } => {
            for r in open(data, &sel.project)?.rules()? {
                writeln!(
                    out,
                    "{}  {:<8} {:<5} {:<10} {:<24} {}",
                    r.id,
                    r.status,
                    r.effect,
                    r.target_kind,
                    operations(&r.operations),
                    clean(&r.target)
                )?;
            }
        }
    }
    Ok(())
}

pub(crate) fn operations(ops: &Operations) -> String {
    match ops {
        Operations::All => "all".to_owned(),
        Operations::Only(ops) => ops.iter().map(|o| o.as_str()).collect::<Vec<_>>().join(","),
    }
}

fn asset_cmd(data: &Path, cmd: AssetCmd, out: &mut dyn Write) -> Result<()> {
    match cmd {
        AssetCmd::Add { sel, kind, value } => {
            let added = open(data, &sel.project)?.add_asset(NewAsset {
                kind,
                value,
                origin: Actor::Human,
                origin_detail: None,
            })?;
            let verb = if added.created {
                "added"
            } else {
                "already have"
            };
            writeln!(out, "{verb} asset {}", added.id)?;
        }
        AssetCmd::List { sel } => {
            for a in open(data, &sel.project)?.assets()? {
                writeln!(
                    out,
                    "{}  {:<12} {:<6} {:<5} {}",
                    a.id,
                    a.status,
                    a.kind,
                    a.origin,
                    clean(&a.value)
                )?;
            }
        }
    }
    Ok(())
}

fn repo_cmd(data: &Path, cmd: RepoCmd, keys: &dyn KeyStore, out: &mut dyn Write) -> Result<()> {
    match cmd {
        RepoCmd::Import {
            sel,
            source,
            name,
            commit,
            asset,
        } => {
            let name = name.unwrap_or_else(|| {
                source
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default()
            });
            let imported = open(data, &sel.project)?.import_repository(&NewRepository {
                name,
                source,
                commit_hash: commit,
                asset_id: asset,
                origin: Actor::Human,
            })?;
            writeln!(
                out,
                "imported repository {}: {} file(s), {}, {} skipped entr(ies)",
                imported.repository.id,
                imported.files,
                human_size(imported.bytes),
                imported.skipped
            )?;
        }
        RepoCmd::Sarif {
            sel,
            repository,
            file,
        } => {
            let bytes =
                std::fs::read(&file).map_err(|e| format!("cannot read {}: {e}", file.display()))?;
            let imported = open(data, &sel.project)?.import_sarif(&repository, &bytes)?;
            report_sarif_import(&imported, out)?;
        }
        RepoCmd::Scan {
            sel,
            repository,
            configs,
            opengrep,
        } => {
            let binary = match opengrep {
                Some(path) => path,
                None => find_on_path("opengrep")
                    .ok_or("opengrep not found on PATH; pass --opengrep <path>")?,
            };
            let scan = OpengrepScan { binary, configs };
            let imported = open(data, &sel.project)?.scan_opengrep(&repository, &scan)?;
            report_sarif_import(&imported, out)?;
        }
        RepoCmd::Secrets {
            sel,
            repository,
            config,
            gitleaks,
        } => {
            let binary = match gitleaks {
                Some(path) => path,
                None => find_on_path("gitleaks")
                    .ok_or("gitleaks not found on PATH; pass --gitleaks <path>")?,
            };
            let mut project = open(data, &sel.project)?;
            unlock(&mut project, keys)?;
            let imported = project.scan_gitleaks(&repository, &GitleaksScan { binary, config })?;
            report_sarif_import(&imported, out)?;
        }
        RepoCmd::Outline {
            sel,
            repository,
            file,
        } => {
            let outline = open(data, &sel.project)?.code_outline(&repository, file.as_deref())?;
            for s in &outline.symbols {
                writeln!(
                    out,
                    "{:<6} {}  {}:{}-{}",
                    s.kind.to_string(),
                    clean(&qualified_name(s)),
                    clean(&s.file_path),
                    s.start_line,
                    s.end_line
                )?;
            }
            for s in &outline.skipped {
                writeln!(out, "skipped {}: {}", clean(&s.file_path), s.reason)?;
            }
            writeln!(
                out,
                "{} file(s), {} symbol(s)",
                outline.files,
                outline.symbols.len()
            )?;
        }
        RepoCmd::Snippet {
            sel,
            repository,
            file,
            line,
        } => {
            let snippet = open(data, &sel.project)?.code_snippet(&repository, &file, line)?;
            out.write_all(snippet_text(&snippet).as_bytes())?;
        }
        RepoCmd::List { sel } => {
            for r in open(data, &sel.project)?.repositories()? {
                writeln!(
                    out,
                    "{}  {:<12} {:<20} {}",
                    r.id,
                    r.commit_hash.as_deref().unwrap_or("-"),
                    clean(&r.name),
                    r.snapshot_path.display()
                )?;
            }
        }
    }
    Ok(())
}

/// Heading line (`file:start-end (kind name)`) and numbered source lines.
fn snippet_text(snippet: &CodeSnippet) -> String {
    let mut s = format!(
        "{}:{}-{}",
        clean(&snippet.file_path),
        snippet.start_line,
        snippet.end_line
    );
    if let Some(sym) = &snippet.symbol {
        s.push_str(&format!(" ({} {})", sym.kind, clean(&qualified_name(sym))));
    }
    if snippet.truncated {
        s.push_str(" [truncated]");
    }
    s.push('\n');
    for (n, text) in (snippet.start_line..).zip(snippet.text.split('\n')) {
        s.push_str(&format!("{n:>4} | {}\n", clean(text)));
    }
    s
}

/// The enclosing function of a code location, read from the local snapshot.
/// Locations without a line start at the top of the file.
pub(crate) fn location_source(
    project: &Project,
    location: Option<&Location>,
) -> Option<Result<CodeSnippet>> {
    match location {
        Some(Location::Code(c)) => Some(
            project
                .code_snippet(&c.repository_id, &c.file_path, c.start_line.unwrap_or(1))
                .map_err(Into::into),
        ),
        _ => None,
    }
}

/// `source:` block for a detail view; empty for locations without code.
pub(crate) fn source_text(project: &Project, location: Option<&Location>) -> String {
    match location_source(project, location) {
        None => String::new(),
        Some(Ok(snippet)) => format!("source:      {}", snippet_text(&snippet)),
        Some(Err(e)) => format!("source unavailable: {}\n", clean(&e.to_string())),
    }
}

pub(crate) fn qualified_name(s: &CodeSymbol) -> String {
    match &s.container {
        Some(c) => format!("{c}.{}", s.name),
        None => s.name.clone(),
    }
}

fn import(
    data: &Path,
    sel: &Sel,
    format: ImportFormat,
    file: &Path,
    out: &mut dyn Write,
) -> Result<()> {
    let bytes = std::fs::read(file).map_err(|e| format!("cannot read {}: {e}", file.display()))?;
    let mut project = open(data, &sel.project)?;
    let tool = match format {
        ImportFormat::Har => {
            let recorded = project.import_har(&bytes, MAX_BODY_BYTES)?;
            let outside = recorded
                .iter()
                .filter(|r| r.in_scope == Some(false))
                .count();
            writeln!(
                out,
                "imported {} exchanges ({outside} outside the authorized scope)",
                recorded.len()
            )?;
            return Ok(());
        }
        ImportFormat::Nuclei => ToolFormat::Nuclei,
        ImportFormat::Httpx => ToolFormat::Httpx,
        ImportFormat::Nmap => ToolFormat::Nmap,
        ImportFormat::DdddNext => ToolFormat::DdddNext,
        ImportFormat::Afrog => ToolFormat::Afrog,
        ImportFormat::Naabu => ToolFormat::Naabu,
        ImportFormat::Masscan => ToolFormat::Masscan,
        ImportFormat::Subfinder => ToolFormat::Subfinder,
        ImportFormat::Kscan => ToolFormat::Kscan,
        ImportFormat::Fscan => ToolFormat::Fscan,
    };
    let imported = project.import_tool_output(tool, &bytes)?;
    report_tool_import(&imported, out)
}

fn report_tool_import(imported: &ToolImport, out: &mut dyn Write) -> Result<()> {
    let attached = imported
        .observations
        .iter()
        .filter(|o| o.finding_id.is_some())
        .count();
    writeln!(
        out,
        "imported {} observations ({attached} attached to existing findings), {} new assets, {} records skipped",
        imported.observations.len(),
        imported.assets_created,
        imported.skipped
    )?;
    Ok(())
}

fn report_sarif_import(imported: &SarifImport, out: &mut dyn Write) -> Result<()> {
    let attached = imported
        .observations
        .iter()
        .filter(|o| o.finding_id.is_some())
        .count();
    writeln!(
        out,
        "imported {} observations ({attached} attached to existing findings), {} results skipped",
        imported.observations.len(),
        imported.skipped
    )?;
    if !imported.tool_errors.is_empty() {
        writeln!(
            out,
            "warning: the tool reported {} problems; affected files may be unscanned:",
            imported.tool_errors.len()
        )?;
        for e in &imported.tool_errors {
            writeln!(out, "  {}", clean(e))?;
        }
    }
    Ok(())
}

/// The first `name` executable in PATH (with the `.exe` suffix on Windows).
pub(crate) fn find_on_path(name: &str) -> Option<PathBuf> {
    let file = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|dir| dir.join(&file))
        .find(|path| path.is_file())
}

/// Prefer the configured scanner directory over PATH, including aliases.
/// dddd-next ships as `dddd` in some distributions and `dddd-next` in others.
pub(crate) fn find_scanner(name: &str, dir: Option<&Path>) -> Option<PathBuf> {
    let names = if name == "dddd-next" {
        &["dddd", "dddd-next"][..]
    } else {
        std::slice::from_ref(&name)
    };
    dir.and_then(|dir| {
        names
            .iter()
            .map(|name| dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX)))
            .find(|path| path.is_file())
    })
    .or_else(|| names.iter().find_map(|name| find_on_path(name)))
}

fn history(project: &Project, filter: &ExchangeFilter, out: &mut dyn Write) -> Result<()> {
    let offset = local_offset();
    for e in project.exchanges(filter)? {
        writeln!(
            out,
            "{}  {}  {:<7} {:>3}  {:<3}  {}",
            e.id,
            format_ms(e.started_at, offset),
            clean(&e.method),
            status_text(&e),
            scope_mark(e.in_scope),
            clean(&e.url)
        )?;
    }
    Ok(())
}

pub(crate) fn status_text(e: &Exchange) -> String {
    match (e.status, &e.error) {
        (Some(s), _) => s.to_string(),
        (None, Some(_)) => "ERR".to_owned(),
        (None, None) => "-".to_owned(),
    }
}

pub(crate) fn scope_mark(in_scope: Option<bool>) -> &'static str {
    match in_scope {
        Some(true) => "in",
        Some(false) => "OUT",
        None => "?",
    }
}

fn show(project: &Project, id: &str, out: &mut dyn Write) -> Result<()> {
    out.write_all(exchange_text(project, &project.exchange(id)?)?.as_bytes())?;
    Ok(())
}

/// Full text of an exchange, control characters escaped.
pub(crate) fn exchange_text(project: &Project, e: &Exchange) -> Result<String> {
    use std::fmt::Write as _;
    let mut s = String::new();
    writeln!(
        s,
        "exchange {} ({}, {}, scope: {})",
        e.id,
        e.source,
        format_ms(e.started_at, local_offset()),
        scope_mark(e.in_scope)
    )?;
    writeln!(
        s,
        "{} {} {}",
        clean(&e.method),
        clean(&e.url),
        clean(&e.http_version)
    )?;
    for (name, value) in &e.request_headers {
        writeln!(s, "{}: {}", clean(name), clean(value))?;
    }
    body_text(project, e.request_body.as_ref(), &mut s)?;
    writeln!(s, "\n--- response ---")?;
    if let Some(status) = e.status {
        writeln!(s, "{status}")?;
    }
    for (name, value) in e.response_headers.iter().flatten() {
        writeln!(s, "{}: {}", clean(name), clean(value))?;
    }
    body_text(project, e.response_body.as_ref(), &mut s)?;
    if let Some(error) = &e.error {
        writeln!(s, "error: {}", clean(error))?;
    }
    Ok(s)
}

fn body_text(project: &Project, body: Option<&BodyRef>, s: &mut String) -> Result<()> {
    use std::fmt::Write as _;
    let Some(body) = body.filter(|b| b.size > 0) else {
        return Ok(());
    };
    writeln!(s)?;
    let Some(sha) = &body.sha256 else {
        writeln!(s, "[body of {} bytes not stored]", body.size)?;
        return Ok(());
    };
    let bytes = project.read_blob(sha)?;
    match std::str::from_utf8(&bytes) {
        Ok(text) => writeln!(s, "{}", clean(text))?,
        Err(_) => writeln!(s, "[binary body, {} bytes]", bytes.len())?,
    }
    if body.stored.is_some_and(|kept| kept < body.size) {
        writeln!(s, "[stored {} of {} bytes]", bytes.len(), body.size)?;
    }
    Ok(())
}

pub(crate) fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?)
}

pub(crate) fn upstream(insecure: bool) -> UpstreamTls {
    if insecure {
        UpstreamTls::AcceptInvalid
    } else {
        UpstreamTls::Verify
    }
}

fn replay(
    data: &Path,
    sel: &Sel,
    exchange: &str,
    insecure: bool,
    timeout: u64,
    out: &mut dyn Write,
) -> Result<()> {
    let mut project = open(data, &sel.project)?;
    let request = ReplayRequest::from_history(&project, exchange)?;
    let replayed = replay_request(&mut project, request, insecure, timeout)?;
    match (replayed.status, replayed.error) {
        (Some(status), _) => writeln!(out, "replayed as {}: {status}", replayed.exchange_id)?,
        (None, error) => writeln!(
            out,
            "replayed as {}: no response ({})",
            replayed.exchange_id,
            clean(error.as_deref().unwrap_or("unknown error"))
        )?,
    }
    Ok(())
}

pub(crate) fn replay_request(
    project: &mut Project,
    request: ReplayRequest,
    insecure: bool,
    timeout: u64,
) -> Result<tandem_proxy::Replayed> {
    Ok(send_replay(
        project,
        request,
        insecure,
        timeout,
        Actor::Human,
    )??)
}

/// Replay with the proxy's own error, so callers can tell a scope denial
/// (which was recorded) from other failures.
pub(crate) fn send_replay(
    project: &mut Project,
    request: ReplayRequest,
    insecure: bool,
    timeout: u64,
    origin: Actor,
) -> Result<std::result::Result<tandem_proxy::Replayed, tandem_proxy::ProxyError>> {
    let options = ReplayOptions {
        upstream_tls: upstream(insecure),
        max_body_bytes: MAX_BODY_BYTES,
        timeout: Duration::from_secs(timeout),
        origin,
    };
    Ok(runtime()?.block_on(tandem_proxy::replay(project, request, &options)))
}

fn obs_cmd(data: &Path, cmd: ObsCmd, out: &mut dyn Write) -> Result<()> {
    match cmd {
        ObsCmd::List { sel, all } => {
            for o in open(data, &sel.project)?.observations()? {
                if !all && o.status != ObservationStatus::New {
                    continue;
                }
                writeln!(
                    out,
                    "{}  {:<9} {:<8} {:<5} {}  {}",
                    o.id,
                    o.status,
                    o.severity.map_or("-", |s| s.as_str()),
                    o.origin,
                    clean(&o.title),
                    o.location
                        .as_ref()
                        .map_or(String::new(), |l| clean(&l.label()))
                )?;
            }
        }
        ObsCmd::Add {
            sel,
            title,
            vuln_class,
            url,
            method,
            param,
            severity,
            detail,
            exchanges,
            screenshots,
        } => {
            let mut evidence: Vec<NewEvidence> = exchanges
                .iter()
                .map(|id| NewEvidence::Exchange {
                    http_exchange_id: id.clone(),
                    caption: None,
                })
                .collect();
            for path in &screenshots {
                evidence.push(screenshot(path)?);
            }
            let location = url.map(|url| {
                Location::Http(HttpLocation {
                    url,
                    method,
                    parameter: param,
                    http_exchange_id: exchanges.first().cloned(),
                })
            });
            let added = open(data, &sel.project)?.add_observation(NewObservation {
                title,
                asset_id: None,
                vuln_class,
                location,
                severity,
                confidence: None,
                detail,
                evidence,
                origin: Actor::Human,
                origin_detail: None,
            })?;
            write!(out, "added observation {}", added.id)?;
            match added.finding_id {
                Some(f) => writeln!(out, " (attached to finding {f})")?,
                None => writeln!(out)?,
            }
        }
        ObsCmd::Promote { sel, ids, reason } => {
            let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
            let findings = open(data, &sel.project)?.promote_observations(&ids, &reason)?;
            for (obs, finding) in ids.iter().zip(findings) {
                writeln!(out, "{obs} -> finding {finding}")?;
            }
        }
        ObsCmd::Show { sel, id } => {
            let project = open(data, &sel.project)?;
            out.write_all(observation_text(&project, &id)?.as_bytes())?;
        }
        ObsCmd::Dismiss { sel, id, reason } => {
            open(data, &sel.project)?.dismiss_observation(&id, &reason)?;
            writeln!(out, "dismissed {id}")?;
        }
    }
    Ok(())
}

/// Reads a screenshot, accepting only what the report can embed.
pub(crate) fn screenshot(path: &Path) -> Result<NewEvidence> {
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let media_type = if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        "image/png"
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        "image/jpeg"
    } else {
        return Err(format!("{} is not a PNG or JPEG image", path.display()).into());
    };
    Ok(NewEvidence::Content {
        kind: tandem_project::EvidenceKind::Screenshot,
        bytes,
        media_type: Some(media_type.to_owned()),
        caption: path.file_name().map(|n| n.to_string_lossy().into_owned()),
    })
}

fn finding_cmd(data: &Path, cmd: FindingCmd, out: &mut dyn Write) -> Result<()> {
    match cmd {
        FindingCmd::List { sel } => {
            for f in open(data, &sel.project)?.findings()? {
                writeln!(
                    out,
                    "{}  {:<21} {:<8} {}",
                    f.id,
                    f.status,
                    f.severity,
                    clean(&f.title)
                )?;
            }
        }
        FindingCmd::Show { sel, id } => {
            let project = open(data, &sel.project)?;
            out.write_all(finding_text(&project, &id)?.as_bytes())?;
        }
        FindingCmd::Status {
            sel,
            id,
            status,
            reason,
        } => {
            let write =
                open(data, &sel.project)?.set_finding_status(&id, status, Actor::Human, &reason)?;
            writeln!(out, "{id}: status {status} ({})", write_text(write))?;
        }
        FindingCmd::Set {
            sel,
            id,
            field,
            value,
            reason,
        } => {
            let field = match field {
                FieldArg::Title => FindingField::Title,
                FieldArg::Severity => FindingField::Severity,
                FieldArg::Description => FindingField::Description,
                FieldArg::Remediation => FindingField::Remediation,
            };
            let write = open(data, &sel.project)?.update_finding(
                &id,
                field,
                &value,
                Actor::Human,
                reason.as_deref(),
            )?;
            writeln!(out, "{id}: {}", write_text(write))?;
        }
    }
    Ok(())
}

fn write_text(write: FieldWrite) -> &'static str {
    match write {
        FieldWrite::Applied => "updated",
        FieldWrite::Unchanged => "unchanged",
        FieldWrite::SkippedLocked => "locked, not changed",
    }
}

fn observation_text(project: &Project, id: &str) -> Result<String> {
    use std::fmt::Write as _;
    let o = project.observation(id)?;
    let mut s = String::new();
    writeln!(s, "observation {}", o.id)?;
    writeln!(s, "title:       {}", clean(&o.title))?;
    writeln!(s, "status:      {}", o.status)?;
    writeln!(s, "severity:    {}", o.severity.map_or("-", |v| v.as_str()))?;
    writeln!(
        s,
        "class:       {}",
        clean(o.vuln_class.as_deref().unwrap_or("-"))
    )?;
    match &o.location {
        Some(Location::Http(l)) => writeln!(
            s,
            "location:    {} {}",
            clean(l.method.as_deref().unwrap_or("")),
            clean(&l.url)
        )?,
        Some(l @ Location::Code(c)) => writeln!(
            s,
            "location:    {}  repository: {}",
            clean(&l.label()),
            c.repository_id
        )?,
        None => {}
    }
    s.push_str(&source_text(project, o.location.as_ref()));
    writeln!(s, "origin:      {}", o.origin)?;
    if let Some(f) = &o.finding_id {
        writeln!(s, "finding:     {f}")?;
    }
    writeln!(
        s,
        "detail:      {}",
        clean(o.detail.as_deref().unwrap_or(""))
    )?;
    Ok(s)
}

pub(crate) fn finding_text(project: &Project, id: &str) -> Result<String> {
    use std::fmt::Write as _;
    let f = project.finding(id)?;
    let mut s = String::new();
    writeln!(s, "finding {}", f.id)?;
    writeln!(s, "title:       {}", clean(&f.title))?;
    writeln!(s, "status:      {}", f.status)?;
    writeln!(s, "severity:    {}", f.severity)?;
    writeln!(s, "class:       {}", clean(&f.vuln_class))?;
    match &f.location {
        Some(Location::Http(l)) => writeln!(
            s,
            "location:    {} {}{}",
            clean(l.method.as_deref().unwrap_or("")),
            clean(&l.url),
            l.parameter
                .as_deref()
                .map_or(String::new(), |p| format!("  parameter: {}", clean(p)))
        )?,
        Some(l @ Location::Code(c)) => writeln!(
            s,
            "location:    {}  repository: {}",
            clean(&l.label()),
            c.repository_id
        )?,
        None => {}
    }
    s.push_str(&source_text(project, f.location.as_ref()));
    writeln!(s, "origin:      {}", f.origin)?;
    writeln!(
        s,
        "description: {}",
        clean(f.description.as_deref().unwrap_or(""))
    )?;
    writeln!(
        s,
        "remediation: {}",
        clean(f.remediation.as_deref().unwrap_or(""))
    )?;
    writeln!(s, "evidence:")?;
    for e in project.finding_evidence(id)? {
        writeln!(
            s,
            "  {} {:<13} {}{}",
            e.id,
            e.kind,
            clean(e.caption.as_deref().unwrap_or("")),
            e.http_exchange_id
                .as_deref()
                .map_or(String::new(), |x| format!(" exchange {x}"))
        )?;
    }
    Ok(s)
}

fn report(
    data: &Path,
    sel: &Sel,
    template: Option<&Path>,
    path: &Path,
    date: Option<String>,
    force: bool,
    out: &mut dyn Write,
) -> Result<()> {
    let html = path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("html") || e.eq_ignore_ascii_case("htm"));
    match (html, template) {
        (true, Some(_)) => {
            return Err("an HTML report uses the built-in layout; drop --template".into());
        }
        (false, None) => {
            return Err(
                "pass --template for a Word report, or an --out path ending in .html".into(),
            );
        }
        _ => {}
    }
    if path.exists() && !force {
        return Err(format!("{} exists; pass --force to overwrite it", path.display()).into());
    }
    let template = template
        .map(|t| std::fs::read(t).map_err(|e| format!("cannot read template {}: {e}", t.display())))
        .transpose()?;
    let project = open(data, &sel.project)?;
    let date = date.unwrap_or_else(today);
    let bytes = match template {
        Some(t) => tandem_report::render_report(&project, &t, &date)?,
        None => tandem_report::render_html(&project, &date)?.into_bytes(),
    };
    std::fs::write(path, bytes).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    writeln!(out, "wrote {}", path.display())?;
    Ok(())
}

fn audit(project: &Project, out: &mut dyn Write) -> Result<()> {
    writeln!(out, "{}", audit_text(project)?)?;
    Ok(())
}

/// One-line audit summary; a damaged log is an error.
pub(crate) fn audit_text(project: &Project) -> Result<String> {
    match project.verify_audit()? {
        AuditStatus::Intact {
            entries,
            uncommitted: 0,
        } => Ok(format!("audit log intact: {entries} entries")),
        AuditStatus::Intact {
            entries,
            uncommitted,
        } => Ok(format!(
            "audit log intact: {entries} entries; {uncommitted} uncommitted line(s) after them are dropped by the next change"
        )),
        AuditStatus::Broken { line, reason } => {
            Err(format!("audit log broken at line {line}: {reason}").into())
        }
        AuditStatus::Truncated { anchored, found } => Err(format!(
            "audit log broken: truncated, {found} of {anchored} entries present"
        )
        .into()),
    }
}

fn proxy(
    data: &Path,
    sel: &Sel,
    port: u16,
    seconds: Option<u64>,
    block: bool,
    insecure: bool,
    out: &mut dyn Write,
) -> Result<()> {
    let project = open(data, &sel.project)?;
    let used = project.storage_usage()?.total();
    let ca = LocalCa::load_or_create(&data.join("ca"))?;
    let cert = ca.cert_path();
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    runtime()?.block_on(async {
        let proxy = tandem_proxy::start(ProxyConfig {
            listener,
            project,
            ca,
            client: Client::Browser,
            out_of_scope: if block {
                OutOfScope::Block
            } else {
                OutOfScope::Mark
            },
            upstream_tls: upstream(insecure),
            max_body_bytes: MAX_BODY_BYTES,
        })
        .await?;
        writeln!(out, "listening on {}", proxy.addr())?;
        writeln!(out, "CA certificate: {}", cert.display())?;
        if let Some(warning) = storage_warning(used, STORAGE_WARN_MIB) {
            writeln!(out, "{warning}")?;
        }
        match seconds {
            Some(s) => {
                out.flush()?;
                tokio::time::sleep(Duration::from_secs(s)).await;
            }
            None => {
                writeln!(out, "press Ctrl+C to stop")?;
                out.flush()?;
                tokio::signal::ctrl_c().await?;
            }
        }
        proxy.shutdown().await;
        writeln!(out, "stopped")?;
        Ok(())
    })
}

/// Runs `scan`; nuclei and httpx get a proxy on a free loopback port that
/// checks their requests against the active-scan scope, blocks the rest and
/// records everything as this tool's traffic.
fn run_scan(
    data: &Path,
    sel: &Sel,
    scan: ToolScan,
    insecure: bool,
    dddd: &DdddArgs,
    keys: &dyn KeyStore,
    out: &mut dyn Write,
) -> Result<()> {
    let mut project = open(data, &sel.project)?;
    let recorder = open(data, &sel.project)?;
    let options = dddd.options()?;
    let plans = dddd
        .asset_search_plan
        .as_deref()
        .map(outbound_http::read_search_plan)
        .transpose()?
        .unwrap_or_default();
    let imported = runtime()?.block_on(async {
        if let Some(options) = options {
            let mut scan = scan;
            let cancel = ScanCancellation::default();
            let running = async {
                outbound_http::run_search_plan(
                    &mut project,
                    &mut scan,
                    plans,
                    keys,
                    options.operation(),
                    &cancel,
                )
                .await?;
                scan_runner::run(
                    data,
                    project,
                    recorder,
                    scan,
                    scan_runner::RunOptions {
                        insecure,
                        native: options,
                        cancellation: cancel.clone(),
                        keys,
                    },
                )
                .await
            };
            tokio::pin!(running);
            tokio::select! {
                result = &mut running => result,
                _ = tokio::signal::ctrl_c() => { cancel.cancel(); running.await },
            }
        } else {
            scan_through_proxy(data, project, recorder, scan, insecure).await
        }
    })?;
    report_tool_import(&imported, out)
}

/// The scan itself, shared by the CLI and the web interface. `recorder` is a
/// second handle on the same project for the proxy to store traffic with.
pub(crate) async fn scan_through_proxy(
    data: &Path,
    mut project: Project,
    recorder: Project,
    mut scan: ToolScan,
    insecure: bool,
) -> Result<ToolImport> {
    if !scan.tool.uses_proxy() {
        return Ok(tokio::task::spawn_blocking(move || project.scan_tool(&scan)).await??);
    }
    let ca = LocalCa::load_or_create(&data.join("ca"))?;
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let proxy = tandem_proxy::start(ProxyConfig {
        listener,
        project: recorder,
        ca,
        client: Client::Tool(scan.tool.name().to_owned()),
        out_of_scope: OutOfScope::Block,
        upstream_tls: upstream(insecure),
        max_body_bytes: MAX_BODY_BYTES,
    })
    .await?;
    scan.proxy = Some(format!("http://{}", proxy.addr()));
    let ran = tokio::task::spawn_blocking(move || project.scan_tool(&scan)).await;
    // Shutting down first lets the recorder store the last exchanges.
    proxy.shutdown().await;
    Ok(ran??)
}

/// Escapes control characters so target content cannot drive the terminal.
pub fn clean(text: &str) -> String {
    let mut s = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\n' | '\t' => s.push(c),
            '\r' if chars.peek() == Some(&'\n') => {}
            c if c.is_control() => s.extend(c.escape_default()),
            c => s.push(c),
        }
    }
    s
}

fn local_offset() -> time::UtcOffset {
    time::UtcOffset::current_local_offset().unwrap_or(time::UtcOffset::UTC)
}

pub(crate) fn format_ms(ms: i64, offset: time::UtcOffset) -> String {
    let Ok(t) = time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000) else {
        return ms.to_string();
    };
    let t = t.to_offset(offset);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

pub(crate) fn today() -> String {
    let now = time::OffsetDateTime::now_utc().to_offset(local_offset());
    format!(
        "{:04}-{:02}-{:02}",
        now.year(),
        u8::from(now.month()),
        now.day()
    )
}
