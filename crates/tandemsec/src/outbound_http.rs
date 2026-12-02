//! Machine-facing entry points for typed third-party HTTP requests.
//! Interactive controls are implemented separately by the web frontend.

use crate::{Env, Result, Sel, open, parse, runtime};
use base64::{Engine, engine::general_purpose::STANDARD};
use clap::Subcommand;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use tandem_project::{
    Approval, AssetSearchRequest, HttpCredential, HttpOutboundPreview, HttpOutboundRequest,
    HttpRelease, NewHttpService, OutboundPurpose, ScanCancellation, ServiceLocality, Verdict,
};
use tandem_proxy::{HttpResponse, HttpSendOptions, send_http_outbound_with_credential};

#[derive(Subcommand)]
pub(crate) enum HttpCmd {
    #[command(subcommand)]
    Service(HttpServiceCmd),
    /// List redacted runtime requests waiting for a per-request human decision
    Pending {
        #[command(flatten)]
        sel: Sel,
    },
    /// Decide one runtime request; the waiting worker sends only after revalidation
    Decide {
        #[command(flatten)]
        sel: Sel,
        id: String,
        #[arg(long, required_unless_present = "reject", conflicts_with = "reject")]
        approve: Option<String>,
        #[arg(long, required_unless_present = "approve", conflicts_with = "approve")]
        reject: Option<String>,
    },
    /// Preview one provider page, or redeem that exact preview with --approve
    Search {
        #[command(flatten)]
        sel: Sel,
        #[command(flatten)]
        request: SearchInput,
        #[arg(long)]
        preview: Option<String>,
        #[arg(long, requires = "preview")]
        approve: Option<String>,
    },
    /// Show the exact redacted request and save a five-minute, one-time preview id
    Preview {
        #[command(flatten)]
        sel: Sel,
        request: PathBuf,
    },
    /// Redeem a preview once; no redirects, retries or automatic pagination
    Send {
        #[command(flatten)]
        sel: Sel,
        #[arg(long)]
        preview: String,
        #[arg(long, value_name = "REASON")]
        approve: Option<String>,
        request: PathBuf,
    },
    /// Reject a preview and record the decision without contacting the service
    Reject {
        #[command(flatten)]
        sel: Sel,
        #[arg(long)]
        preview: String,
        #[arg(long)]
        reason: String,
        request: PathBuf,
    },
}

#[derive(Subcommand)]
pub(crate) enum HttpServiceCmd {
    Add {
        #[command(flatten)]
        sel: Sel,
        name: String,
        /// Directory URL ending in /; external services require HTTPS
        endpoint: String,
        #[arg(long, value_parser = parse::<ServiceLocality>)]
        locality: ServiceLocality,
        #[arg(long, value_parser = parse::<OutboundPurpose>)]
        purpose: OutboundPurpose,
    },
    List {
        #[command(flatten)]
        sel: Sel,
    },
}

#[derive(clap::Args, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SearchInput {
    #[arg(long)]
    service: String,
    #[arg(long, value_parser = ["hunter", "fofa", "quake"])]
    provider: String,
    #[arg(long)]
    query: String,
    #[arg(long, default_value_t = 1)]
    #[serde(default = "first_page")]
    page: u32,
    #[arg(long, default_value_t = 100)]
    #[serde(default = "page_size")]
    page_size: u32,
    #[arg(long = "raw-target")]
    #[serde(default)]
    raw_targets: Vec<String>,
}

fn first_page() -> u32 {
    1
}
fn page_size() -> u32 {
    100
}

impl SearchInput {
    fn into_http(self) -> Result<HttpOutboundRequest> {
        Ok(AssetSearchRequest {
            service: self.service,
            provider: self.provider,
            query: self.query,
            page: self.page,
            page_size: self.page_size,
            raw_targets: self.raw_targets,
        }
        .into_http()?)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SearchApproval {
    preview: String,
    approve: String,
    request: SearchInput,
}

pub(crate) fn search_plan(value: &Value) -> Result<Vec<SearchApproval>> {
    let plan: Vec<SearchApproval> = serde_json::from_value(value.clone())?;
    if plan.len() > 10
        || plan
            .iter()
            .any(|p| p.preview.trim().is_empty() || p.approve.trim().is_empty())
    {
        return Err("search plan requires up to 10 individually approved previews".into());
    }
    Ok(plan)
}

pub(crate) fn read_search_plan(path: &Path) -> Result<Vec<SearchApproval>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take((crate::MAX_BODY_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > crate::MAX_BODY_BYTES {
        return Err("search plan exceeds 1 MiB".into());
    }
    search_plan(&serde_json::from_slice(&bytes)?)
}

pub(crate) async fn run_search_plan(
    project: &mut tandem_project::Project,
    scan: &mut tandem_project::ToolScan,
    plans: Vec<SearchApproval>,
    keys: &dyn crate::KeyStore,
    operation: tandem_project::Operation,
    cancellation: &ScanCancellation,
) -> Result<()> {
    if plans.is_empty() {
        return Ok(());
    }
    crate::outbound::unlock(project, keys)?;
    for plan in plans {
        if cancellation.is_cancelled() {
            return Err("scan cancelled".into());
        }
        let provider = plan.request.provider.clone();
        let request = plan.request.into_http()?;
        let key = credential(project, &request, keys)?;
        let sendable = match project.release_prepared_http_outbound(
            &plan.preview,
            request,
            Approval::Approve(plan.approve),
        )? {
            HttpRelease::Sent(sendable) => sendable,
            HttpRelease::Denied { .. } => {
                return Err("asset search denied by outbound gateway".into());
            }
        };
        let response = send_http_outbound_with_credential(
            project,
            sendable,
            key.as_deref(),
            &HttpSendOptions::default(),
            cancellation,
        )
        .await?;
        if cancellation.is_cancelled() {
            return Err("scan cancelled".into());
        }
        let imported =
            project.import_asset_search(&provider, response.status, &response.body, operation)?;
        for target in imported.targets {
            if !scan.targets.contains(&target) {
                scan.targets.push(target);
            }
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InteractshInput {
    protocol: String,
    service: String,
    operation: String,
    correlation_id: String,
    secret: String,
    #[serde(default)]
    public_key: Option<String>,
    #[serde(default)]
    authenticated: bool,
}

impl InteractshInput {
    fn into_http(self) -> Result<HttpOutboundRequest> {
        use tandem_project::{InteractshOperation, InteractshRequest};
        if self.protocol != "interactsh" {
            return Err("unsupported OOB protocol".into());
        }
        let operation = match self.operation.as_str() {
            "register" => InteractshOperation::Register,
            "poll" => InteractshOperation::Poll,
            "deregister" => InteractshOperation::Deregister,
            _ => return Err("expected register, poll or deregister".into()),
        };
        Ok(InteractshRequest {
            service: self.service,
            operation,
            correlation_id: self.correlation_id,
            secret: self.secret,
            public_key: self.public_key,
            authenticated: self.authenticated,
        }
        .into_http()?)
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum CredentialInput {
    Bearer,
    Header { name: String },
    Query { name: String },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestInput {
    service: String,
    purpose: String,
    method: String,
    path: String,
    #[serde(default)]
    query: Vec<(String, String)>,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    body: String,
    #[serde(default)]
    raw_targets: Vec<String>,
    #[serde(default)]
    credential: Option<CredentialInput>,
}

pub(crate) fn request_input(value: &Value) -> Result<HttpOutboundRequest> {
    if value.get("protocol").is_some() {
        return serde_json::from_value::<InteractshInput>(value.clone())?.into_http();
    }
    if value.get("provider").is_some() {
        return serde_json::from_value::<SearchInput>(value.clone())?.into_http();
    }
    let input: RequestInput = serde_json::from_value(value.clone())?;
    Ok(HttpOutboundRequest {
        service: input.service,
        purpose: input.purpose.parse()?,
        method: input.method,
        path: input.path,
        query: input.query,
        query_encodings: vec![],
        headers: input.headers,
        body: input.body,
        raw_targets: input.raw_targets,
        credential: input.credential.map(|slot| match slot {
            CredentialInput::Bearer => HttpCredential::Bearer,
            CredentialInput::Header { name } => HttpCredential::Header(name),
            CredentialInput::Query { name } => HttpCredential::Query(name),
        }),
    })
}

pub(crate) fn credential(
    project: &tandem_project::Project,
    request: &HttpOutboundRequest,
    keys: &dyn crate::KeyStore,
) -> Result<Option<String>> {
    if !request
        .credential
        .as_ref()
        .is_some_and(HttpCredential::requires_service_key)
    {
        return Ok(None);
    }
    let service = project
        .http_services()?
        .into_iter()
        .find(|s| s.name == request.service.trim())
        .ok_or("HTTP service not found")?;
    let account = crate::keys::account(project.id(), &service.id);
    let key = keys
        .get(&account)?
        .ok_or("HTTP service has no API key in the system credential store")?;
    tandem_model::ApiKey::new(&key).map_err(|_| "invalid HTTP service API key")?;
    Ok(Some(key))
}

fn read_request(path: &Path) -> Result<HttpOutboundRequest> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take((crate::MAX_BODY_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > crate::MAX_BODY_BYTES {
        return Err("HTTP request input exceeds 1 MiB".into());
    }
    request_input(&serde_json::from_slice(&bytes)?)
}

pub(crate) fn preview_json(id: &str, preview: &HttpOutboundPreview) -> Value {
    let (verdict, reason) = match preview.verdict() {
        Verdict::Allow => ("allow", None),
        Verdict::NeedsApproval => ("needs_approval", None),
        Verdict::Deny(reason) => ("deny", Some(reason)),
    };
    let p = preview.request();
    json!({"id":id, "content_sha256":preview.content_sha256(), "expires_at":preview.expires_at(),
        "verdict":verdict, "reason":reason, "raw_targets":preview.raw_targets(), "query":preview.query(),
        "request":{"method":p.method,"url":p.url,"headers":p.headers,"body":p.body,
            "credential":p.credential.as_ref().map(HttpCredential::description)}})
}

pub(crate) fn response_json(response: HttpResponse) -> Value {
    json!({"record_id":response.record_id,"status":response.status,"headers":response.headers,
        "body_text":std::str::from_utf8(&response.body).ok(),"body_base64":STANDARD.encode(&response.body)})
}

pub(crate) fn command(data: &Path, cmd: HttpCmd, env: Env<'_>, out: &mut dyn Write) -> Result<()> {
    let (sel, request, id, approval) = match cmd {
        HttpCmd::Pending { sel } => {
            let pending = open(data, &sel.project)?.pending_http_outbound()?;
            writeln!(out, "{}", serde_json::to_string_pretty(&pending)?)?;
            return Ok(());
        }
        HttpCmd::Decide {
            sel,
            id,
            approve,
            reject,
        } => {
            let approval = match (approve, reject) {
                (Some(reason), None) => Approval::Approve(reason),
                (None, Some(reason)) => Approval::Reject(reason),
                _ => return Err("choose exactly one of approve or reject".into()),
            };
            open(data, &sel.project)?.decide_http_outbound(&id, approval)?;
            writeln!(out, "{}", json!({"id":id,"decided":true}))?;
            return Ok(());
        }
        HttpCmd::Service(cmd) => {
            let value = match cmd {
                HttpServiceCmd::Add { sel, name, endpoint, locality, purpose } => {
                    let s = open(data, &sel.project)?.add_http_service(NewHttpService { name, endpoint, locality, purpose })?;
                    json!({"id":s.id,"name":s.name,"endpoint":s.endpoint,"locality":s.locality.as_str(),"purpose":s.purpose.as_str(),"status":s.status.as_str()})
                }
                HttpServiceCmd::List { sel } => json!(open(data, &sel.project)?.http_services()?.into_iter().map(|s|
                    json!({"id":s.id,"name":s.name,"endpoint":s.endpoint,"locality":s.locality.as_str(),"purpose":s.purpose.as_str(),"status":s.status.as_str()})
                ).collect::<Vec<_>>()),
            };
            writeln!(out, "{}", serde_json::to_string_pretty(&value)?)?;
            return Ok(());
        }
        HttpCmd::Search {
            sel,
            request,
            preview,
            approve,
        } => {
            let approval = preview
                .as_ref()
                .map(|_| approve.map_or(Approval::Policy, Approval::Approve));
            (sel, request.into_http()?, preview, approval)
        }
        HttpCmd::Preview { sel, request } => (sel, read_request(&request)?, None, None),
        HttpCmd::Send {
            sel,
            preview,
            approve,
            request,
        } => (
            sel,
            read_request(&request)?,
            Some(preview),
            Some(approve.map_or(Approval::Policy, Approval::Approve)),
        ),
        HttpCmd::Reject {
            sel,
            preview,
            reason,
            request,
        } => (
            sel,
            read_request(&request)?,
            Some(preview),
            Some(Approval::Reject(reason)),
        ),
    };
    let mut project = open(data, &sel.project)?;
    crate::outbound::unlock(&mut project, env.keys)?;
    let value = if let (Some(id), Some(approval)) = (id, approval) {
        let key = if matches!(approval, Approval::Reject(_)) {
            None
        } else {
            credential(&project, &request, env.keys)?
        };
        match project.release_prepared_http_outbound(&id, request, approval)? {
            HttpRelease::Denied { record_id, reason } => {
                json!({"decision":"denied","record_id":record_id,"reason":reason})
            }
            HttpRelease::Sent(sendable) => runtime()?.block_on(async {
                let cancellation = ScanCancellation::default();
                let stop = cancellation.clone();
                let handler = tokio::spawn(async move {
                    let _ = tokio::signal::ctrl_c().await;
                    stop.cancel();
                });
                let response = send_http_outbound_with_credential(
                    &project,
                    sendable,
                    key.as_deref(),
                    &HttpSendOptions {
                        timeout: Duration::from_secs(30),
                        ..Default::default()
                    },
                    &cancellation,
                )
                .await;
                handler.abort();
                response.map(response_json)
            })?,
        }
    } else {
        let (id, preview) = project.prepare_http_outbound(request)?;
        preview_json(&id, &preview)
    };
    writeln!(out, "{}", serde_json::to_string_pretty(&value)?)?;
    Ok(())
}
