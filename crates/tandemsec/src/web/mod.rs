//! Local web interface (design §8, ADR 0012): a JSON API over the same project
//! calls as the CLI and TUI, plus a static page compiled into the binary.
//!
//! The server listens on loopback only. Every request needs the random token
//! of this run, carried as a `SameSite=Strict` cookie set by the start link;
//! the `Host` header must name the loopback address (DNS rebinding) and writes
//! need a JSON body from the page's own origin (cross-site requests). Target
//! content is returned as JSON data and only ever rendered as text.

mod copilot_ops;
mod core_ops;
mod outbound_http;
mod proxy_repo;
mod report_ops;
mod scan_jobs;

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::convert::Infallible;
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{self, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Value, json};
use tandem_project::{
    Actor, AuditStatus, BodyRef, Error as ProjectError, Evidence, Exchange, ExchangeFilter,
    Finding, FindingStatus, Location, NewProject, Observation, ObservationStatus, Project,
    ProjectInfo, Rule, ScanTool, Scenario, ToolFormat, ToolImport, ToolScan, Workspace,
};
use tandem_proxy::{ProxyError, ProxyHandle, ReplayOptions, ReplayRequest};
use tokio::sync::oneshot;

use crate::keys::{KeyStore, SystemKeyStore};
use crate::{MAX_BODY_BYTES, find_scanner, operations, scan_through_proxy, upstream};

const COOKIE: &str = "tandemsec";
/// Request bodies are small JSON commands; nothing legitimate comes close.
const MAX_REQUEST_BYTES: usize = 64 * 1024;
/// Pasted or uploaded scanner output, SARIF, DOCX templates and HAR files are larger.
const MAX_IMPORT_BYTES: usize = 32 * 1024 * 1024;
const MAX_EXCHANGES: u32 = 500;
const REPLAY_TIMEOUT: Duration = Duration::from_secs(30);
const CSP: &str = "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

const INDEX_HTML: &str = include_str!("../../web/index.html");
const APP_JS: &str = include_str!("../../web/app.js");
const APP_CSS: &str = include_str!("../../web/app.css");

/// 32 random bytes from the system generator, as lowercase hex.
pub fn new_token() -> String {
    let mut bytes = [0u8; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .expect("system random number generator unavailable");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A running web interface; stops on [`WebServer::shutdown`] or drop.
pub struct WebServer {
    addr: SocketAddr,
    token: String,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl WebServer {
    /// Serves `data` on `listener`, which must be bound to a loopback address.
    pub fn start(listener: TcpListener, data: PathBuf, token: String) -> io::Result<Self> {
        Self::start_with_scanners(listener, data, token, None)
    }

    /// Like [`WebServer::start`]; scans take the scanner executables from
    /// `scanner_dir` first, then from `PATH`. The page never names a binary.
    pub fn start_with_scanners(
        listener: TcpListener,
        data: PathBuf,
        token: String,
        scanner_dir: Option<PathBuf>,
    ) -> io::Result<Self> {
        Self::start_with_keys(listener, data, token, scanner_dir, Arc::new(SystemKeyStore))
    }

    /// Like [`WebServer::start_with_scanners`], using an in-memory credential
    /// store so integration tests do not touch the host OS keyring.
    pub fn start_with_memory_keys(
        listener: TcpListener,
        data: PathBuf,
        token: String,
        scanner_dir: Option<PathBuf>,
    ) -> io::Result<Self> {
        Self::start_with_shared_memory_keys(
            listener,
            data,
            token,
            scanner_dir,
            &MemoryKeys::default(),
        )
    }

    /// Like [`WebServer::start_with_memory_keys`], sharing one in-memory
    /// credential store across server restarts in integration tests.
    pub fn start_with_shared_memory_keys(
        listener: TcpListener,
        data: PathBuf,
        token: String,
        scanner_dir: Option<PathBuf>,
        keys: &MemoryKeys,
    ) -> io::Result<Self> {
        Self::start_with_keys(
            listener,
            data,
            token,
            scanner_dir,
            Arc::clone(&keys.0) as Arc<dyn KeyStore + Send + Sync>,
        )
    }

    /// Starts the web server with an explicit credential store (used in tests
    /// so API keys and redaction keys do not touch the host credential store).
    pub(crate) fn start_with_keys(
        listener: TcpListener,
        data: PathBuf,
        token: String,
        scanner_dir: Option<PathBuf>,
        keys: Arc<dyn KeyStore + Send + Sync>,
    ) -> io::Result<Self> {
        let addr = listener.local_addr()?;
        if !addr.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "the web interface listens on loopback only, not {}",
                    addr.ip()
                ),
            ));
        }
        if token.len() < 32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "access token too short",
            ));
        }
        listener.set_nonblocking(true)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let (stop, stopped) = oneshot::channel();
        let ctx = Ctx {
            data,
            token: token.clone(),
            port: addr.port(),
            scanner_dir,
            keys,
            proxy: RefCell::new(None),
            active_runs: RefCell::new(HashMap::new()),
            next_run_gen: Cell::new(0),
            scan_jobs: RefCell::new(HashMap::new()),
            http_sends: RefCell::new(HashMap::new()),
        };
        let thread = std::thread::Builder::new()
            .name("tandemsec-web".to_owned())
            .spawn(move || serve(runtime, listener, ctx, stopped))?;
        Ok(Self {
            addr,
            token,
            stop: Some(stop),
            thread: Some(thread),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The start link: opening it sets the cookie and drops the token from
    /// the address bar.
    pub fn url(&self) -> String {
        format!("http://{}/?token={}", self.addr, self.token)
    }

    pub fn shutdown(mut self) {
        self.stop_now();
    }

    fn stop_now(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Leaves the token out so it does not end up in logs or panic messages.
impl std::fmt::Debug for WebServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebServer")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

impl Drop for WebServer {
    fn drop(&mut self) {
        self.stop_now();
    }
}

/// Reusable in-memory credential store for integration tests that restart a
/// [`WebServer`] without touching the host OS keyring.
#[derive(Clone, Default)]
pub struct MemoryKeys(Arc<MemoryKeyStore>);

#[derive(Default)]
struct MemoryKeyStore(Mutex<HashMap<String, String>>);

impl KeyStore for MemoryKeyStore {
    fn get(&self, account: &str) -> crate::Result<Option<String>> {
        Ok(self
            .0
            .lock()
            .expect("memory keystore poisoned")
            .get(account)
            .cloned())
    }

    fn set(&self, account: &str, key: &str) -> crate::Result<()> {
        self.0
            .lock()
            .expect("memory keystore poisoned")
            .insert(account.to_owned(), key.to_owned());
        Ok(())
    }

    fn delete(&self, account: &str) -> crate::Result<bool> {
        Ok(self
            .0
            .lock()
            .expect("memory keystore poisoned")
            .remove(account)
            .is_some())
    }
}

struct RunningProxy {
    project_id: String,
    addr: SocketAddr,
    block: bool,
    handle: ProxyHandle,
}

pub(super) struct ActiveRun {
    pub(super) pid: String,
    pub(super) generation: u64,
    pub(super) handle: tokio::task::JoinHandle<()>,
}

struct Ctx {
    data: PathBuf,
    token: String,
    port: u16,
    scanner_dir: Option<PathBuf>,
    keys: Arc<dyn KeyStore + Send + Sync>,
    proxy: RefCell<Option<RunningProxy>>,
    active_runs: RefCell<HashMap<String, ActiveRun>>,
    next_run_gen: Cell<u64>,
    scan_jobs: RefCell<HashMap<String, scan_jobs::ScanJob>>,
    http_sends: RefCell<HashMap<(String, String), tandem_project::ScanCancellation>>,
}

fn sync_proxy_scope(ctx: &Ctx, pid: &str, project: &Project) {
    scan_jobs::cancel_project(ctx, pid);
    let guard = ctx.proxy.borrow();
    if let Some(running) = guard.as_ref()
        && running.project_id == pid
        && let Ok(snapshot) = project.scope_snapshot()
    {
        running.handle.set_scope(snapshot);
    }
}

/// One thread, one current-thread runtime: project handles are not shared
/// between threads, and a single user does not need more.
fn serve(
    runtime: tokio::runtime::Runtime,
    listener: TcpListener,
    ctx: Ctx,
    mut stopped: oneshot::Receiver<()>,
) {
    let local = tokio::task::LocalSet::new();
    local.block_on(&runtime, async move {
        let Ok(listener) = tokio::net::TcpListener::from_std(listener) else {
            return;
        };
        let ctx = Rc::new(ctx);
        loop {
            let stream = tokio::select! {
                _ = &mut stopped => {
                    for cancellation in ctx.http_sends.borrow().values() {
                        cancellation.cancel();
                    }
                    scan_jobs::shutdown(&ctx).await;
                    let running = ctx.proxy.borrow_mut().take();
                    if let Some(r) = running {
                        r.handle.shutdown().await;
                    }
                    copilot_ops::pause_active_runs_on_shutdown(&ctx);
                    return;
                }
                accepted = listener.accept() => match accepted {
                    Ok((stream, _)) => stream,
                    Err(_) => continue,
                },
            };
            let ctx = Rc::clone(&ctx);
            tokio::task::spawn_local(async move {
                let service = service_fn(move |req| {
                    let ctx = Rc::clone(&ctx);
                    async move { Ok::<_, Infallible>(handle(&ctx, req).await) }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
}

/// A failed request: status plus a JSON `{"error": ...}` body.
struct Fail {
    status: StatusCode,
    message: String,
    extra: Option<(&'static str, String)>,
}

impl Fail {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
            extra: None,
        }
    }
}

impl From<ProjectError> for Fail {
    fn from(e: ProjectError) -> Self {
        let status = match &e {
            ProjectError::InvalidValue { .. }
            | ProjectError::InvalidProjectId(_)
            | ProjectError::InvalidHar(_)
            | ProjectError::InvalidToolOutput { .. }
            | ProjectError::ConfirmationRequired
            | ProjectError::ApprovalRequired => StatusCode::BAD_REQUEST,
            ProjectError::ProjectNotFound(_) | ProjectError::NotFound { .. } => {
                StatusCode::NOT_FOUND
            }
            ProjectError::Archived
            | ProjectError::NotArchived
            | ProjectError::AgentDisabled
            | ProjectError::NotAutonomous
            | ProjectError::RunHalted { .. }
            | ProjectError::ProposalDecided { .. }
            | ProjectError::PreviewStale
            | ProjectError::NotReleased(_) => StatusCode::CONFLICT,
            ProjectError::NotPermitted { .. } | ProjectError::OutOfScope { .. } => {
                StatusCode::FORBIDDEN
            }
            ProjectError::ToolFailed { .. } => StatusCode::BAD_GATEWAY,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self::new(status, e.to_string())
    }
}

type Reply = std::result::Result<Response<Full<Bytes>>, Fail>;

async fn handle(ctx: &Rc<Ctx>, req: Request<Incoming>) -> Response<Full<Bytes>> {
    match route(ctx, req).await {
        Ok(response) => response,
        Err(fail) => {
            let mut body = json!({ "error": fail.message });
            if let Some((key, value)) = fail.extra {
                body[key] = Value::String(value);
            }
            let mut response = json_response(&body);
            *response.status_mut() = fail.status;
            response
        }
    }
}

async fn route(ctx: &Rc<Ctx>, req: Request<Incoming>) -> Reply {
    if !host_allowed(&req, ctx.port) {
        return Err(Fail::new(StatusCode::FORBIDDEN, "unexpected Host header"));
    }
    let path = req.uri().path().to_owned();
    let query = Query::parse(req.uri().query());

    if path == "/"
        && req.method() == Method::GET
        && let Some(token) = query.get("token")
    {
        return start_link(ctx, token);
    }
    if !has_token(&req, &ctx.token) {
        return Err(Fail::new(
            StatusCode::FORBIDDEN,
            "missing or wrong access token; open the link printed by `tandemsec web`",
        ));
    }

    let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    let method = req.method().clone();
    match segments.as_slice() {
        [""] => get_only(&method, || {
            Ok(asset("text/html; charset=utf-8", INDEX_HTML))
        }),
        ["app.js"] => get_only(&method, || {
            Ok(asset("text/javascript; charset=utf-8", APP_JS))
        }),
        ["app.css"] => get_only(&method, || Ok(asset("text/css; charset=utf-8", APP_CSS))),
        ["api", "ca"] => get_only(&method, || proxy_repo::ca_info(ctx)),
        ["api", "ca.pem"] => get_only(&method, || proxy_repo::ca_pem(ctx)),
        ["api", "projects"] => {
            if method == Method::GET {
                projects(ctx)
            } else {
                let body = read_json(req).await?;
                let scenario: Scenario = text(&body, "scenario")?.parse()?;
                let project = Workspace::open(&ctx.data)?.create_project(&NewProject {
                    name: text(&body, "name")?.to_owned(),
                    scenario,
                    outbound_level: None,
                })?;
                let mut response = json_response(&project_summary(project.info()?));
                *response.status_mut() = StatusCode::CREATED;
                Ok(response)
            }
        }
        ["api", "projects", pid, rest @ ..] => {
            let pid = (*pid).to_owned();
            let rest: Vec<String> = rest.iter().map(|s| (*s).to_owned()).collect();
            project_route(ctx, req, &pid, &rest, &query).await
        }
        _ => Err(Fail::new(StatusCode::NOT_FOUND, "not found")),
    }
}

async fn project_route(
    ctx: &Rc<Ctx>,
    req: Request<Incoming>,
    pid: &str,
    rest: &[String],
    query: &Query,
) -> Reply {
    let rest: Vec<&str> = rest.iter().map(String::as_str).collect();
    let method = req.method().clone();
    let open = || open_project(ctx, pid);
    match rest.as_slice() {
        ["archive"] => {
            let body = read_json(req).await?;
            core_ops::archive(ctx, pid, &body).await
        }
        ["reactivate"] => {
            let body = read_json(req).await?;
            core_ops::reactivate(ctx, pid, &body)
        }
        ["purge-bodies"] => {
            let body = read_json(req).await?;
            core_ops::purge_bodies(ctx, pid, &body)
        }
        ["autonomy"] => {
            let body = read_json(req).await?;
            core_ops::set_autonomy(ctx, pid, &body)
        }
        ["exchanges"] => get_only(&method, || exchanges(&open()?, query)),
        ["exchanges", id] => get_only(&method, || exchange(&open()?, id)),
        ["exchanges", id, "replay"] => {
            let id = (*id).to_owned();
            read_json(req).await?;
            replay(&mut open()?, &id).await
        }
        ["observations"] => {
            if method == Method::GET {
                observations(&open()?, query)
            } else {
                let body = read_json(req).await?;
                core_ops::add_observation(ctx, pid, &body)
            }
        }
        ["observations", "promote"] => {
            let body = read_json(req).await?;
            let ids = string_list(&body, "ids")?;
            let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
            let findings = open()?.promote_observations(&ids, text(&body, "reason")?)?;
            Ok(json_response(&json!({ "findings": findings })))
        }
        ["observations", id] => get_only(&method, || observation(&open()?, id)),
        ["observations", id, "dismiss"] => {
            let id = (*id).to_owned();
            let body = read_json(req).await?;
            open()?.dismiss_observation(&id, text(&body, "reason")?)?;
            Ok(json_response(&json!({ "ok": true })))
        }
        ["findings"] => get_only(&method, || findings(&open()?)),
        ["findings", id] => get_only(&method, || finding(&open()?, id)),
        ["findings", id, "status"] => {
            let id = (*id).to_owned();
            let body = read_json(req).await?;
            let status: FindingStatus = text(&body, "status")?.parse()?;
            open()?.set_finding_status(&id, status, Actor::Human, text(&body, "reason")?)?;
            Ok(json_response(&json!({ "ok": true })))
        }
        ["findings", id, "update"] => {
            let id = (*id).to_owned();
            let body = read_json(req).await?;
            core_ops::update_finding(ctx, pid, &id, &body)
        }
        ["import"] => {
            let body = read_json_up_to(req, MAX_IMPORT_BYTES).await?;
            import(&mut open()?, &body)
        }
        ["scan"] => {
            let body = read_json(req).await?;
            scan(ctx, pid, &body).await
        }
        ["scans"] => {
            let body = read_json(req).await?;
            scan_jobs::start(ctx, pid, &body)
        }
        ["scans", id] => get_only(&method, || scan_jobs::status(ctx, pid, id)),
        ["scans", id, "stop"] => {
            read_json(req).await?;
            scan_jobs::stop(ctx, pid, id)
        }
        ["rules"] => {
            if method == Method::GET {
                rules(&open()?)
            } else {
                let body = read_json(req).await?;
                core_ops::add_rule(ctx, pid, &body)
            }
        }
        ["rules", id, "status"] => {
            let id = (*id).to_owned();
            let body = read_json(req).await?;
            core_ops::set_rule_status(ctx, pid, &id, &body)
        }
        ["assets"] => {
            if method == Method::GET {
                assets(&open()?)
            } else {
                let body = read_json(req).await?;
                core_ops::add_asset(ctx, pid, &body)
            }
        }
        ["assets", id, "status"] => {
            let id = (*id).to_owned();
            let body = read_json(req).await?;
            core_ops::set_asset_status(ctx, pid, &id, &body)
        }
        ["audit"] => get_only(&method, || audit(&open()?)),
        ["report", "summary"] => get_only(&method, || report_ops::summary(&open()?)),
        ["report", "html"] => {
            let body = read_json(req).await?;
            report_ops::render_html(&open()?, &body)
        }
        ["report", "docx"] => {
            let body = read_json_up_to(req, MAX_IMPORT_BYTES).await?;
            report_ops::render_docx(&open()?, &body)
        }
        ["report", "learn"] => {
            let body = read_json_up_to(req, MAX_IMPORT_BYTES).await?;
            report_ops::learn_template(ctx, pid, &body).await
        }
        ["report", "accept"] => {
            let body = read_json_up_to(req, MAX_IMPORT_BYTES).await?;
            let project = open()?;
            project.ensure_active()?;
            report_ops::accept_template(&body)
        }
        ["proxy", "status"] => get_only(&method, || proxy_repo::proxy_status(ctx, pid)),
        ["proxy", "start"] => {
            let body = read_json(req).await?;
            proxy_repo::proxy_start(ctx, pid, &body).await
        }
        ["proxy", "stop"] => {
            let body = read_json(req).await?;
            proxy_repo::proxy_stop(ctx, pid, &body).await
        }
        ["repos"] => get_only(&method, || proxy_repo::repos(&open()?)),
        ["repos", "import"] => {
            let body = read_json(req).await?;
            proxy_repo::import_repo(ctx, pid, &body).await
        }
        ["repos", rid, "scan"] => {
            let rid = (*rid).to_owned();
            let body = read_json(req).await?;
            proxy_repo::scan_repo(ctx, pid, &rid, &body).await
        }
        ["repos", rid, "sarif"] => {
            let rid = (*rid).to_owned();
            let body = read_json_up_to(req, MAX_IMPORT_BYTES).await?;
            proxy_repo::import_sarif(ctx, pid, &rid, &body)
        }
        ["repos", rid, "outline"] => {
            let rid = (*rid).to_owned();
            get_only(&method, || proxy_repo::repo_outline(&open()?, &rid, query))
        }
        ["outbound", "http", "services"] => {
            if method == Method::GET {
                outbound_http::services(ctx, pid)
            } else {
                let body = read_json(req).await?;
                outbound_http::add_service(ctx, pid, &body)
            }
        }
        ["outbound", "http", "services", name, "key"] => {
            let body = read_json(req).await?;
            outbound_http::set_key(ctx, pid, name, &body)
        }
        ["outbound", "http", "pending"] => get_only(&method, || outbound_http::pending(ctx, pid)),
        ["outbound", "http", "pending", id, "decide"] => {
            let body = read_json(req).await?;
            outbound_http::decide(ctx, pid, id, &body)
        }
        ["outbound", "http", "preview"] => {
            let body = read_json(req).await?;
            outbound_http::preview(ctx, pid, &body)
        }
        ["outbound", "http", "send"] => {
            let body = read_json(req).await?;
            outbound_http::send(ctx, pid, &body).await
        }
        ["outbound", "http", id, "stop"] => {
            let _ = read_json(req).await?;
            outbound_http::stop(ctx, pid, id)
        }
        ["outbound"] => get_only(&method, || copilot_ops::outbound_overview(ctx, pid)),
        ["outbound", "level"] => {
            let body = read_json(req).await?;
            copilot_ops::set_level(ctx, pid, &body)
        }
        ["outbound", "limits"] => {
            let body = read_json(req).await?;
            copilot_ops::set_limits(ctx, pid, &body)
        }
        ["outbound", "budget"] => {
            let body = read_json(req).await?;
            copilot_ops::set_budget(ctx, pid, &body)
        }
        ["outbound", "services"] => {
            let body = read_json(req).await?;
            copilot_ops::add_service(ctx, pid, &body)
        }
        ["outbound", "services", name, "status"] => {
            let name = decode_segment(name)?;
            let body = read_json(req).await?;
            copilot_ops::set_service_status(ctx, pid, &name, &body)
        }
        ["outbound", "services", name, "key"] => {
            let name = decode_segment(name)?;
            let body = read_json(req).await?;
            copilot_ops::set_service_key(ctx, pid, &name, &body)
        }
        ["outbound", "prices"] => {
            let body = read_json(req).await?;
            copilot_ops::set_price(ctx, pid, &body)
        }
        ["agent", "sessions"] => get_only(&method, || copilot_ops::sessions(&open()?)),
        ["agent", "sessions", sid] => {
            let sid = (*sid).to_owned();
            get_only(&method, || copilot_ops::session_detail(ctx, pid, &sid))
        }
        ["agent", "ask"] => {
            let body = read_json(req).await?;
            copilot_ops::ask(ctx, pid, &body).await
        }
        ["agent", "proposals", prop_id, "approve"] => {
            let prop_id = (*prop_id).to_owned();
            let body = read_json(req).await?;
            copilot_ops::approve_proposal(ctx, pid, &prop_id, &body).await
        }
        ["agent", "proposals", prop_id, "reject"] => {
            let prop_id = (*prop_id).to_owned();
            let body = read_json(req).await?;
            copilot_ops::reject_proposal(ctx, pid, &prop_id, &body)
        }
        ["agent", "runs"] => {
            if method == Method::GET {
                copilot_ops::runs(ctx, &open()?)
            } else {
                let body = read_json(req).await?;
                copilot_ops::start_run(ctx, pid, &body)
            }
        }
        ["agent", "runs", run_id, "resume"] => {
            let run_id = (*run_id).to_owned();
            let body = read_json(req).await?;
            copilot_ops::resume_run(ctx, pid, &run_id, &body)
        }
        ["agent", "runs", run_id, "takeover"] => {
            let run_id = (*run_id).to_owned();
            let body = read_json(req).await?;
            copilot_ops::takeover_run(ctx, pid, &run_id, &body)
        }
        ["agent", "runs", run_id, "stop"] => {
            let run_id = (*run_id).to_owned();
            let body = read_json(req).await?;
            copilot_ops::stop_run(ctx, pid, &run_id, &body)
        }
        _ => Err(Fail::new(StatusCode::NOT_FOUND, "not found")),
    }
}

fn get_only(method: &Method, f: impl FnOnce() -> Reply) -> Reply {
    if method == Method::GET {
        f()
    } else {
        Err(Fail::new(StatusCode::METHOD_NOT_ALLOWED, "use GET"))
    }
}

fn open_project(ctx: &Ctx, pid: &str) -> std::result::Result<Project, Fail> {
    Ok(Workspace::open(&ctx.data)?.open_project(pid)?)
}

/// `Host` must be the loopback address this server answers on; a page on
/// another name that resolves to 127.0.0.1 (DNS rebinding) is refused.
fn host_allowed<B>(req: &Request<B>, port: u16) -> bool {
    let Some(host) = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
    else {
        return false;
    };
    ["127.0.0.1", "localhost", "[::1]"]
        .iter()
        .any(|name| host == format!("{name}:{port}"))
}

fn has_token<B>(req: &Request<B>, token: &str) -> bool {
    req.headers()
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .any(|(name, value)| name == COOKIE && same(value, token))
}

/// Compares without stopping at the first differing byte.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

fn start_link(ctx: &Ctx, token: &str) -> Reply {
    if !same(token, &ctx.token) {
        return Err(Fail::new(StatusCode::FORBIDDEN, "wrong access token"));
    }
    let mut response = with_headers(Response::new(Full::new(Bytes::new())));
    *response.status_mut() = StatusCode::SEE_OTHER;
    let headers = response.headers_mut();
    headers.insert(header::LOCATION, HeaderValue::from_static("/"));
    let cookie = format!("{COOKIE}={}; Path=/; HttpOnly; SameSite=Strict", ctx.token);
    headers.insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie)
            .map_err(|e| Fail::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
    );
    Ok(response)
}

/// Reads a JSON object body from the page itself. A cross-site form cannot
/// send `application/json` without a preflight, and the page's fetch always
/// carries its own `Origin`.
async fn read_json(req: Request<Incoming>) -> std::result::Result<Value, Fail> {
    read_json_up_to(req, MAX_REQUEST_BYTES).await
}

async fn read_json_up_to(req: Request<Incoming>, limit: usize) -> std::result::Result<Value, Fail> {
    if req.method() != Method::POST {
        return Err(Fail::new(StatusCode::METHOD_NOT_ALLOWED, "use POST"));
    }
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let essence = content_type.split(';').next().unwrap_or("").trim();
    if !essence.eq_ignore_ascii_case("application/json") {
        return Err(Fail::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "expected application/json",
        ));
    }
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok());
    if origin != Some(&format!("http://{host}")) {
        return Err(Fail::new(
            StatusCode::FORBIDDEN,
            "cross-origin request refused",
        ));
    }
    let bytes = read_body(req.into_body(), limit).await?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|e| Fail::new(StatusCode::BAD_REQUEST, format!("invalid JSON: {e}")))?;
    if !value.is_object() {
        return Err(Fail::new(StatusCode::BAD_REQUEST, "expected a JSON object"));
    }
    Ok(value)
}

/// Collects at most `limit` bytes. A somewhat larger body is still read to
/// the end and dropped, so the client gets the 413 instead of a connection
/// reset; a much larger one is cut off.
async fn read_body(mut body: Incoming, limit: usize) -> std::result::Result<Vec<u8>, Fail> {
    let mut bytes = Vec::new();
    let mut seen = 0usize;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| Fail::new(StatusCode::BAD_REQUEST, e.to_string()))?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        seen += data.len();
        if seen > limit + MAX_REQUEST_BYTES * 16 {
            break;
        }
        if seen <= limit {
            bytes.extend_from_slice(&data);
        }
    }
    if seen > limit {
        return Err(Fail::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body too large",
        ));
    }
    Ok(bytes)
}

fn text<'a>(body: &'a Value, key: &str) -> std::result::Result<&'a str, Fail> {
    body[key]
        .as_str()
        .ok_or_else(|| Fail::new(StatusCode::BAD_REQUEST, format!("`{key}` must be a string")))
}

fn opt_text<'a>(body: &'a Value, key: &str) -> std::result::Result<Option<&'a str>, Fail> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let s = v.as_str().ok_or_else(|| {
                Fail::new(StatusCode::BAD_REQUEST, format!("`{key}` must be a string"))
            })?;
            let trimmed = s.trim();
            Ok((!trimmed.is_empty()).then_some(trimmed))
        }
    }
}

fn decode_segment(seg: &str) -> std::result::Result<String, Fail> {
    let bytes = seg.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(Fail::new(
                    StatusCode::BAD_REQUEST,
                    "invalid percent-encoding in URL path segment",
                ));
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).map_err(|_| {
                Fail::new(
                    StatusCode::BAD_REQUEST,
                    "invalid percent-encoding in URL path segment",
                )
            })?;
            let val = u8::from_str_radix(hex, 16).map_err(|_| {
                Fail::new(
                    StatusCode::BAD_REQUEST,
                    "invalid percent-encoding in URL path segment",
                )
            })?;
            out.push(val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| Fail::new(StatusCode::BAD_REQUEST, "invalid UTF-8 in URL path segment"))
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_decode(input: &str) -> std::result::Result<Vec<u8>, Fail> {
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !bytes.len().is_multiple_of(4) {
        return Err(Fail::new(StatusCode::BAD_REQUEST, "invalid base64 length"));
    }
    let val = |b: u8| -> std::result::Result<u32, Fail> {
        match b {
            b'A'..=b'Z' => Ok(u32::from(b - b'A')),
            b'a'..=b'z' => Ok(u32::from(b - b'a' + 26)),
            b'0'..=b'9' => Ok(u32::from(b - b'0' + 52)),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(Fail::new(
                StatusCode::BAD_REQUEST,
                "invalid base64 character",
            )),
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let last = idx * 4 + 4 == bytes.len();
        let v0 = val(chunk[0])?;
        let v1 = val(chunk[1])?;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        if (pad2 || pad3) && !last {
            return Err(Fail::new(
                StatusCode::BAD_REQUEST,
                "unexpected base64 padding",
            ));
        }
        if pad2 && !pad3 {
            return Err(Fail::new(
                StatusCode::BAD_REQUEST,
                "malformed base64 padding",
            ));
        }
        let v2 = if pad2 { 0 } else { val(chunk[2])? };
        let v3 = if pad3 { 0 } else { val(chunk[3])? };
        let n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(((n >> 16) & 0xff) as u8);
        if !pad2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if !pad3 {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

fn string_list(body: &Value, key: &str) -> std::result::Result<Vec<String>, Fail> {
    let bad = || {
        Fail::new(
            StatusCode::BAD_REQUEST,
            format!("`{key}` must be a list of strings"),
        )
    };
    body[key]
        .as_array()
        .ok_or_else(bad)?
        .iter()
        .map(|v| v.as_str().map(str::to_owned).ok_or_else(bad))
        .collect()
}

/// Decoded `application/x-www-form-urlencoded` query pairs.
struct Query(Vec<(String, String)>);

impl Query {
    fn parse(query: Option<&str>) -> Self {
        Self(
            url::form_urlencoded::parse(query.unwrap_or("").as_bytes())
                .into_owned()
                .collect(),
        )
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    fn flag(&self, key: &str) -> std::result::Result<Option<bool>, Fail> {
        match self.get(key) {
            None | Some("") => Ok(None),
            Some("true") => Ok(Some(true)),
            Some("false") => Ok(Some(false)),
            Some(other) => Err(Fail::new(
                StatusCode::BAD_REQUEST,
                format!("`{key}` must be true or false, not {other:?}"),
            )),
        }
    }
}

fn with_headers(mut response: Response<Full<Bytes>>) -> Response<Full<Bytes>> {
    let headers = response.headers_mut();
    for (name, value) in [
        (header::CACHE_CONTROL, "no-store"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::CONTENT_SECURITY_POLICY, CSP),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

fn asset(content_type: &'static str, body: &'static str) -> Response<Full<Bytes>> {
    let mut response = with_headers(Response::new(Full::new(Bytes::from_static(
        body.as_bytes(),
    ))));
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    response
}

fn json_response(value: &Value) -> Response<Full<Bytes>> {
    let mut response = with_headers(Response::new(Full::new(Bytes::from(value.to_string()))));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    response
}

fn projects(ctx: &Ctx) -> Reply {
    let list: Vec<Value> = Workspace::open(&ctx.data)?
        .list_projects()?
        .into_iter()
        .map(project_summary)
        .collect();
    Ok(json_response(&Value::Array(list)))
}

fn project_summary(p: ProjectInfo) -> Value {
    json!({
        "id": p.id,
        "name": p.name,
        "scenario": p.scenario.as_str(),
        "autonomy_level": p.autonomy_level.as_str(),
        "outbound_level": p.outbound_level.as_str(),
        "status": p.status.as_str(),
        "created_at": p.created_at,
        "updated_at": p.updated_at,
    })
}

fn exchange_summary(e: &Exchange) -> Value {
    json!({
        "id": e.id,
        "source": e.source.as_str(),
        "started_at": e.started_at,
        "duration_ms": e.duration_ms,
        "method": e.method,
        "url": e.url,
        "status": e.status,
        "error": e.error,
        "in_scope": e.in_scope,
        "origin": e.origin.as_str(),
        "origin_detail": e.origin_detail,
    })
}

fn exchanges(project: &Project, query: &Query) -> Reply {
    let filter = ExchangeFilter {
        url_contains: query
            .get("url")
            .filter(|u| !u.is_empty())
            .map(str::to_owned),
        in_scope: query.flag("in_scope")?,
        limit: Some(MAX_EXCHANGES),
        ..ExchangeFilter::default()
    };
    let list: Vec<Value> = project
        .exchanges(&filter)?
        .iter()
        .map(exchange_summary)
        .collect();
    Ok(json_response(&Value::Array(list)))
}

fn exchange(project: &Project, id: &str) -> Reply {
    let e = project.exchange(id)?;
    let mut value = exchange_summary(&e);
    value["http_version"] = json!(e.http_version);
    value["client_addr"] = json!(e.client_addr);
    value["request_headers"] = json!(e.request_headers);
    value["response_headers"] = json!(e.response_headers);
    value["request_body"] = body(project, e.request_body.as_ref())?;
    value["response_body"] = body(project, e.response_body.as_ref())?;
    Ok(json_response(&value))
}

/// `text` is set for UTF-8 bodies only; the page shows the others as a size.
fn body(project: &Project, body: Option<&BodyRef>) -> std::result::Result<Value, Fail> {
    let Some(body) = body else {
        return Ok(Value::Null);
    };
    let bytes = match &body.sha256 {
        Some(sha) if body.size > 0 => Some(project.read_blob(sha)?),
        _ => None,
    };
    let text = bytes.as_deref().and_then(|b| std::str::from_utf8(b).ok());
    Ok(json!({
        "size": body.size,
        "stored": body.stored,
        "missing": body.size > 0 && body.sha256.is_none(),
        "binary": bytes.is_some() && text.is_none(),
        "text": text,
    }))
}

async fn replay(project: &mut Project, id: &str) -> Reply {
    let request = ReplayRequest::from_history(project, id).map_err(proxy_fail)?;
    let options = ReplayOptions {
        upstream_tls: upstream(false),
        max_body_bytes: MAX_BODY_BYTES,
        timeout: REPLAY_TIMEOUT,
        origin: Actor::Human,
    };
    let replayed = tandem_proxy::replay(project, request, &options)
        .await
        .map_err(proxy_fail)?;
    Ok(json_response(&json!({
        "exchange_id": replayed.exchange_id,
        "status": replayed.status,
        "error": replayed.error,
    })))
}

/// `{"format": "har" | "nuclei" | "httpx" | "nmap" | "dddd-next" | "afrog" | "naabu" | "masscan" | "subfinder" | "kscan" | "fscan",
/// "content": "..."}`, the same imports as `tandemsec import`.
fn import(project: &mut Project, body: &Value) -> Reply {
    let content = text(body, "content")?.as_bytes();
    let format = match text(body, "format")? {
        "har" => {
            let recorded = project.import_har(content, MAX_BODY_BYTES)?;
            let outside = recorded
                .iter()
                .filter(|r| r.in_scope == Some(false))
                .count();
            return Ok(json_response(&json!({
                "exchanges": recorded.len(),
                "outside_scope": outside,
            })));
        }
        "nuclei" => ToolFormat::Nuclei,
        "httpx" => ToolFormat::Httpx,
        "nmap" => ToolFormat::Nmap,
        "dddd-next" => ToolFormat::DdddNext,
        "afrog" => ToolFormat::Afrog,
        "naabu" => ToolFormat::Naabu,
        "masscan" => ToolFormat::Masscan,
        "subfinder" => ToolFormat::Subfinder,
        "kscan" => ToolFormat::Kscan,
        "fscan" => ToolFormat::Fscan,
        other => {
            return Err(Fail::new(
                StatusCode::BAD_REQUEST,
                format!("unknown import format `{other}`"),
            ));
        }
    };
    Ok(tool_import_reply(
        &project.import_tool_output(format, content)?,
    ))
}

fn tool_import_reply(imported: &ToolImport) -> Response<Full<Bytes>> {
    json_response(&tool_import_summary(imported))
}

fn tool_import_summary(imported: &ToolImport) -> Value {
    let attached = imported
        .observations
        .iter()
        .filter(|o| o.finding_id.is_some())
        .count();
    json!({
        "observations": imported.observations.len(),
        "attached": attached,
        "assets_created": imported.assets_created,
        "skipped": imported.skipped,
    })
}

/// `{"tool": "nuclei" | "httpx" | "nmap" | "afrog" | "naabu" | "masscan" | "subfinder" | "kscan" | "fscan" | "dddd-next", "targets": [...], "templates"?:
/// [...], "ports"?: "...", "insecure"?: bool}`, run as `tandemsec scan` does:
/// the scope is checked before the tool starts and HTTP scanners go through a
/// proxy that blocks anything else.
async fn scan(ctx: &Ctx, pid: &str, body: &Value) -> Reply {
    let request = prepare_scan(ctx, pid, body)?;
    let imported = request
        .run(&ctx.data, tandem_project::ScanCancellation::default())
        .await
        .map_err(scan_fail)?;
    Ok(tool_import_reply(&imported))
}

struct PreparedScan {
    project: Project,
    recorder: Project,
    scan: ToolScan,
    insecure: bool,
    options: Option<tandem_project::DdddScanOptions>,
    searches: Vec<crate::outbound_http::SearchApproval>,
    keys: Arc<dyn KeyStore + Send + Sync>,
}
impl PreparedScan {
    async fn run(
        mut self,
        data: &std::path::Path,
        cancellation: tandem_project::ScanCancellation,
    ) -> crate::Result<ToolImport> {
        if let Some(options) = self.options {
            crate::outbound_http::run_search_plan(
                &mut self.project,
                &mut self.scan,
                self.searches,
                self.keys.as_ref(),
                options.operation(),
                &cancellation,
            )
            .await?;
            crate::scan_runner::run(
                data,
                self.project,
                self.recorder,
                self.scan,
                crate::scan_runner::RunOptions {
                    insecure: self.insecure,
                    native: options,
                    cancellation,
                    keys: self.keys.as_ref(),
                },
            )
            .await
        } else {
            scan_through_proxy(data, self.project, self.recorder, self.scan, self.insecure).await
        }
    }
}

fn prepare_scan(ctx: &Ctx, pid: &str, body: &Value) -> Result<PreparedScan, Fail> {
    let tool = match text(body, "tool")? {
        "nuclei" => ScanTool::Nuclei,
        "httpx" => ScanTool::Httpx,
        "nmap" => ScanTool::Nmap,
        "afrog" => ScanTool::Afrog,
        "naabu" => ScanTool::Naabu,
        "masscan" => ScanTool::Masscan,
        "subfinder" => ScanTool::Subfinder,
        "kscan" => ScanTool::Kscan,
        "fscan" => ScanTool::Fscan,
        "dddd-next" => ScanTool::DdddNext,
        other => {
            return Err(Fail::new(
                StatusCode::BAD_REQUEST,
                format!("unknown scanner `{other}`"),
            ));
        }
    };
    let targets = string_list(body, "targets")?;
    if targets.is_empty() {
        return Err(Fail::new(StatusCode::BAD_REQUEST, "no targets"));
    }
    let templates = match body.get("templates") {
        None | Some(Value::Null) => Vec::new(),
        Some(_) => string_list(body, "templates")?
            .into_iter()
            .map(PathBuf::from)
            .collect(),
    };
    let ports = match body.get("ports") {
        None | Some(Value::Null) => None,
        Some(_) => Some(text(body, "ports")?.to_owned()),
    };
    let insecure = body["insecure"].as_bool().unwrap_or(false);
    let binary = scanner(ctx, tool.name())?;
    let scan = ToolScan {
        tool,
        binary,
        targets,
        proxy: None,
        templates,
        ports,
    };
    let options = body
        .get("dddd")
        .map(tandem_project::DdddScanOptions::from_json)
        .transpose()?;
    if options.is_some() && tool != ScanTool::DdddNext {
        return Err(Fail::new(
            StatusCode::BAD_REQUEST,
            "native options require dddd-next",
        ));
    }
    let searches = body
        .get("asset_search")
        .map(crate::outbound_http::search_plan)
        .transpose()
        .map_err(|e| Fail::new(StatusCode::BAD_REQUEST, e.to_string()))?
        .unwrap_or_default();
    if body.get("asset_search").is_some() && options.is_none() {
        return Err(Fail::new(
            StatusCode::BAD_REQUEST,
            "asset_search requires native dddd-next",
        ));
    }
    Ok(PreparedScan {
        project: open_project(ctx, pid)?,
        recorder: open_project(ctx, pid)?,
        scan,
        insecure,
        options,
        searches,
        keys: Arc::clone(&ctx.keys),
    })
}

fn scan_fail(e: crate::Error) -> Fail {
    match e.downcast::<ProjectError>() {
        Ok(e) => Fail::from(*e),
        Err(e) => match e.downcast::<ProxyError>() {
            Ok(e) => proxy_fail(*e),
            Err(e) => Fail::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        },
    }
}

/// The page never names an executable: `--scanner-dir` first, then `PATH`.
fn scanner(ctx: &Ctx, name: &str) -> std::result::Result<PathBuf, Fail> {
    find_scanner(name, ctx.scanner_dir.as_deref()).ok_or_else(|| {
        Fail::new(
            StatusCode::BAD_REQUEST,
            format!(
                "{name} not found; put it on PATH or start `tandemsec web --scanner-dir <dir>`"
            ),
        )
    })
}

fn proxy_fail(e: ProxyError) -> Fail {
    match e {
        ProxyError::Project(e) => e.into(),
        ProxyError::InvalidRequest(m) => Fail::new(StatusCode::BAD_REQUEST, m),
        ProxyError::Denied {
            exchange_id,
            reason,
        } => Fail {
            status: StatusCode::FORBIDDEN,
            message: format!("not sent, outside authorized scope ({reason})"),
            extra: Some(("exchange_id", exchange_id)),
        },
        other => Fail::new(StatusCode::BAD_GATEWAY, other.to_string()),
    }
}

fn location(l: &Option<Location>) -> Value {
    match l {
        None => Value::Null,
        Some(Location::Code(l)) => json!({
            "kind": "code",
            "repository_id": l.repository_id,
            "file_path": l.file_path,
            "start_line": l.start_line,
            "start_column": l.start_column,
            "end_line": l.end_line,
            "end_column": l.end_column,
        }),
        Some(Location::Http(l)) => json!({
            "kind": "http",
            "url": l.url,
            "method": l.method,
            "parameter": l.parameter,
            "http_exchange_id": l.http_exchange_id,
        }),
    }
}

fn evidence(list: &[Evidence]) -> Value {
    Value::Array(
        list.iter()
            .map(|e| {
                json!({
                    "id": e.id,
                    "kind": e.kind.as_str(),
                    "http_exchange_id": e.http_exchange_id,
                    "caption": e.caption,
                    "origin": e.origin.as_str(),
                    "created_at": e.created_at,
                })
            })
            .collect(),
    )
}

fn observation_json(o: &Observation) -> Value {
    json!({
        "id": o.id,
        "title": o.title,
        "vuln_class": o.vuln_class,
        "location": location(&o.location),
        "severity": o.severity.map(|s| s.as_str()),
        "confidence": o.confidence.map(|c| c.as_str()),
        "detail": o.detail,
        "status": o.status.as_str(),
        "finding_id": o.finding_id,
        "origin": o.origin.as_str(),
        "origin_detail": o.origin_detail,
        "trusted": o.trusted,
        "created_at": o.created_at,
    })
}

/// Lines around a code location, or why they could not be read.
fn source(project: &Project, location: &Option<Location>) -> Value {
    match crate::location_source(project, location.as_ref()) {
        None => Value::Null,
        Some(Ok(s)) => json!({
            "file_path": s.file_path,
            "start_line": s.start_line,
            "end_line": s.end_line,
            "symbol": s.symbol.as_ref().map(|y| format!("{} {}", y.kind, crate::qualified_name(y))),
            "truncated": s.truncated,
            "text": s.text,
        }),
        Some(Err(e)) => json!({ "error": e.to_string() }),
    }
}

fn observation(project: &Project, id: &str) -> Reply {
    let o = project.observation(id)?;
    let mut value = observation_json(&o);
    value["source"] = source(project, &o.location);
    Ok(json_response(&value))
}

fn observations(project: &Project, query: &Query) -> Reply {
    let all = query.flag("all")?.unwrap_or(false);
    let list: Vec<Value> = project
        .observations()?
        .iter()
        .filter(|o| all || o.status == ObservationStatus::New)
        .map(observation_json)
        .collect();
    Ok(json_response(&Value::Array(list)))
}

fn finding_json(f: &Finding) -> Value {
    json!({
        "id": f.id,
        "title": f.title,
        "vuln_class": f.vuln_class,
        "location": location(&f.location),
        "severity": f.severity.as_str(),
        "description": f.description,
        "remediation": f.remediation,
        "status": f.status.as_str(),
        "origin": f.origin.as_str(),
        "origin_detail": f.origin_detail,
        "trusted": f.trusted,
        "created_at": f.created_at,
        "updated_at": f.updated_at,
    })
}

fn findings(project: &Project) -> Reply {
    let list: Vec<Value> = project.findings()?.iter().map(finding_json).collect();
    Ok(json_response(&Value::Array(list)))
}

fn finding(project: &Project, id: &str) -> Reply {
    let f = project.finding(id)?;
    let mut value = finding_json(&f);
    value["evidence"] = evidence(&project.finding_evidence(id)?);
    value["source"] = source(project, &f.location);
    value["locked_fields"] = json!(project.finding_locked_fields(id)?);
    Ok(json_response(&value))
}

fn rule_json(r: &Rule) -> Value {
    json!({
        "id": r.id,
        "effect": r.effect.as_str(),
        "target_kind": r.target_kind.as_str(),
        "target": r.target,
        "operations": operations(&r.operations),
        "window_start": r.window_start,
        "window_end": r.window_end,
        "rate_limit_rps": r.rate_limit_rps,
        "status": r.status.as_str(),
    })
}

fn rules(project: &Project) -> Reply {
    let list: Vec<Value> = project.rules()?.iter().map(rule_json).collect();
    Ok(json_response(&Value::Array(list)))
}

fn assets(project: &Project) -> Reply {
    let list: Vec<Value> = project
        .assets()?
        .iter()
        .map(|a| {
            json!({
                "id": a.id,
                "kind": a.kind.as_str(),
                "value": a.value,
                "origin": a.origin.as_str(),
                "trusted": a.trusted,
                "status": a.status.as_str(),
            })
        })
        .collect();
    Ok(json_response(&Value::Array(list)))
}

fn audit(project: &Project) -> Reply {
    let value = match project.verify_audit()? {
        AuditStatus::Intact {
            entries,
            uncommitted,
        } => json!({ "status": "intact", "entries": entries, "uncommitted": uncommitted }),
        AuditStatus::Broken { line, reason } => {
            json!({ "status": "broken", "line": line, "reason": reason })
        }
        AuditStatus::Truncated { anchored, found } => {
            json!({ "status": "truncated", "anchored": anchored, "found": found })
        }
    };
    Ok(json_response(&value))
}

/// Opens `url` in the default browser, passing it as one argument.
pub(crate) fn open_browser(url: &str) -> io::Result<()> {
    let mut command = if cfg!(windows) {
        let mut c = std::process::Command::new("rundll32");
        c.arg("url.dll,FileProtocolHandler");
        c
    } else if cfg!(target_os = "macos") {
        std::process::Command::new("open")
    } else {
        std::process::Command::new("xdg-open")
    };
    command.arg(url).spawn().map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_compares_whole_strings() {
        assert!(same("abc", "abc"));
        assert!(!same("abc", "abd"));
        assert!(!same("abc", "abcd"));
        assert!(!same("", "a"));
    }
}
