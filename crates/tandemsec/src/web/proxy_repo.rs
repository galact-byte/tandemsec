//! Local loopback HTTPS recording proxy controls, read-only CA certificate
//! download, and white-box code repository snapshot & scanning endpoints.

use std::net::TcpListener;
use std::path::PathBuf;

use bytes::Bytes;
use http_body_util::Full;
use hyper::header::{self, HeaderValue};
use hyper::{Response, StatusCode};
use serde_json::{Value, json};
use tandem_project::{
    Actor, CodeRepository, GitleaksScan, NewRepository, OpengrepScan, Project, SarifImport,
};
use tandem_proxy::{Client, LocalCa, OutOfScope, ProxyConfig};

use super::{
    Ctx, Fail, Query, Reply, RunningProxy, json_response, open_project, opt_text, proxy_fail,
    scanner, string_list, text, with_headers,
};
use crate::outbound::unlock;
use crate::{MAX_BODY_BYTES, qualified_name, upstream};

pub(super) fn ca_info(ctx: &Ctx) -> Reply {
    let ca_dir = ctx.data.join("ca");
    let ca = LocalCa::load_or_create(&ca_dir).map_err(proxy_fail)?;
    let cert_path = ca.cert_path();
    Ok(json_response(&json!({
        "cert_path": cert_path.display().to_string(),
        "exists": cert_path.is_file(),
        "download_url": "/api/ca.pem",
    })))
}

pub(super) fn ca_pem(ctx: &Ctx) -> Reply {
    let ca_dir = ctx.data.join("ca");
    let ca = LocalCa::load_or_create(&ca_dir).map_err(proxy_fail)?;
    let pem = ca.cert_pem().to_owned();
    let mut response = with_headers(Response::new(Full::new(Bytes::from(pem))));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-pem-file"),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"tandemsec-ca.pem\""),
    );
    Ok(response)
}

pub(super) fn proxy_status(ctx: &Ctx, pid: &str) -> Reply {
    let guard = ctx.proxy.borrow();
    let value = match guard.as_ref() {
        Some(running) => json!({
            "running": true,
            "addr": running.addr.to_string(),
            "port": running.addr.port(),
            "project_id": running.project_id,
            "same_project": running.project_id == pid,
            "block": running.block,
        }),
        None => json!({
            "running": false,
            "addr": null,
            "port": null,
            "project_id": null,
            "same_project": false,
            "block": false,
        }),
    };
    Ok(json_response(&value))
}

pub(super) async fn proxy_start(ctx: &Ctx, pid: &str, body: &Value) -> Reply {
    if let Some(running) = ctx.proxy.borrow().as_ref() {
        return Err(Fail::new(
            StatusCode::CONFLICT,
            format!(
                "proxy is already listening on {} for project {}; stop it first",
                running.addr, running.project_id
            ),
        ));
    }
    let project = open_project(ctx, pid)?;
    project.ensure_active()?;
    let port = match body.get("port") {
        None | Some(Value::Null) => 0u16,
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                Fail::new(
                    StatusCode::BAD_REQUEST,
                    "`port` must be an integer 0..=65535",
                )
            })?;
            u16::try_from(n).map_err(|_| {
                Fail::new(
                    StatusCode::BAD_REQUEST,
                    "`port` must be an integer 0..=65535",
                )
            })?
        }
    };
    let block = body["block"].as_bool().unwrap_or(false);
    let insecure = body["insecure"].as_bool().unwrap_or(false);
    let ca = LocalCa::load_or_create(&ctx.data.join("ca")).map_err(proxy_fail)?;
    // Strictly loopback only: never expose the recording proxy beyond 127.0.0.1.
    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| {
        Fail::new(
            StatusCode::BAD_REQUEST,
            format!("cannot bind 127.0.0.1:{port}: {e}"),
        )
    })?;
    let handle = tandem_proxy::start(ProxyConfig {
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
    .await
    .map_err(proxy_fail)?;
    let addr = handle.addr();
    let conflict = {
        ctx.proxy.borrow().as_ref().map(|existing| {
            format!(
                "proxy is already listening on {} for project {}; stop it first",
                existing.addr, existing.project_id
            )
        })
    };
    if let Some(msg) = conflict {
        handle.shutdown().await;
        return Err(Fail::new(StatusCode::CONFLICT, msg));
    }
    *ctx.proxy.borrow_mut() = Some(RunningProxy {
        project_id: pid.to_owned(),
        addr,
        block,
        handle,
    });
    Ok(json_response(&json!({
        "running": true,
        "addr": addr.to_string(),
        "port": addr.port(),
        "project_id": pid,
        "same_project": true,
        "block": block,
    })))
}

pub(super) async fn proxy_stop(ctx: &Ctx, pid: &str, body: &Value) -> Reply {
    // Verify the project exists before acting on the proxy.
    let _ = open_project(ctx, pid)?;
    let force = body["force"].as_bool().unwrap_or(false);
    let running = {
        let mut guard = ctx.proxy.borrow_mut();
        if let Some(existing) = guard.as_ref()
            && existing.project_id != pid
            && !force
        {
            return Err(Fail::new(
                StatusCode::CONFLICT,
                format!(
                    "proxy is running for another project ({}); confirm force stop to interrupt it",
                    existing.project_id
                ),
            ));
        }
        guard.take()
    };
    if let Some(r) = running {
        r.handle.shutdown().await;
    }
    Ok(json_response(&json!({ "running": false })))
}

fn repo_json(r: &CodeRepository) -> Value {
    json!({
        "id": r.id,
        "name": r.name,
        "asset_id": r.asset_id,
        "snapshot_path": r.snapshot_path.display().to_string(),
        "commit_hash": r.commit_hash,
        "origin": r.origin.as_str(),
        "created_at": r.created_at,
    })
}

pub(super) fn repos(project: &Project) -> Reply {
    let list: Vec<Value> = project.repositories()?.iter().map(repo_json).collect();
    Ok(json_response(&Value::Array(list)))
}

pub(super) async fn import_repo(ctx: &Ctx, pid: &str, body: &Value) -> Reply {
    let source = PathBuf::from(text(body, "source")?.trim());
    if source.as_os_str().is_empty() {
        return Err(Fail::new(
            StatusCode::BAD_REQUEST,
            "`source` directory path must not be empty",
        ));
    }
    let name = match opt_text(body, "name")? {
        Some(n) => n.to_owned(),
        None => source
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
    };
    let commit_hash = opt_text(body, "commit_hash")?.map(str::to_owned);
    let asset_id = opt_text(body, "asset_id")?.map(str::to_owned);
    let mut project = open_project(ctx, pid)?;
    let imported = tokio::task::spawn_blocking(move || {
        project.import_repository(&NewRepository {
            name,
            source,
            commit_hash,
            asset_id,
            origin: Actor::Human,
        })
    })
    .await
    .map_err(|e| Fail::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))??;

    let mut resp = json_response(&json!({
        "repository": repo_json(&imported.repository),
        "files": imported.files,
        "bytes": imported.bytes,
        "skipped": imported.skipped,
    }));
    *resp.status_mut() = StatusCode::CREATED;
    Ok(resp)
}

pub(super) fn import_sarif(ctx: &Ctx, pid: &str, repo_id: &str, body: &Value) -> Reply {
    let content = text(body, "content")?.as_bytes();
    let mut project = open_project(ctx, pid)?;
    let imported = project.import_sarif(repo_id, content)?;
    Ok(sarif_reply(&imported))
}

pub(super) async fn scan_repo(ctx: &Ctx, pid: &str, repo_id: &str, body: &Value) -> Reply {
    let kind = text(body, "kind")?;
    let repo_id = repo_id.to_owned();
    match kind {
        "opengrep" => {
            let binary = scanner(ctx, "opengrep")?;
            let configs: Vec<PathBuf> = match body.get("configs") {
                None | Some(Value::Null) => Vec::new(),
                Some(_) => string_list(body, "configs")?
                    .into_iter()
                    .map(PathBuf::from)
                    .collect(),
            };
            let mut project = open_project(ctx, pid)?;
            let imported = tokio::task::spawn_blocking(move || {
                project.scan_opengrep(&repo_id, &OpengrepScan { binary, configs })
            })
            .await
            .map_err(|e| Fail::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))??;
            Ok(sarif_reply(&imported))
        }
        "gitleaks" => {
            let binary = scanner(ctx, "gitleaks")?;
            let config = opt_text(body, "config")?.map(PathBuf::from);
            let mut project = open_project(ctx, pid)?;
            unlock(&mut project, ctx.keys.as_ref())
                .map_err(|e| Fail::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let imported = tokio::task::spawn_blocking(move || {
                project.scan_gitleaks(&repo_id, &GitleaksScan { binary, config })
            })
            .await
            .map_err(|e| Fail::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))??;
            Ok(sarif_reply(&imported))
        }
        other => Err(Fail::new(
            StatusCode::BAD_REQUEST,
            format!("unknown repository scan kind `{other}`; use `opengrep` or `gitleaks`"),
        )),
    }
}

pub(super) fn repo_outline(project: &Project, repo_id: &str, query: &Query) -> Reply {
    let file = query.get("file").filter(|s| !s.is_empty());
    let outline = project.code_outline(repo_id, file)?;
    let symbols: Vec<Value> = outline
        .symbols
        .iter()
        .map(|s| {
            json!({
                "kind": s.kind.to_string(),
                "name": qualified_name(s),
                "file_path": s.file_path,
                "start_line": s.start_line,
                "end_line": s.end_line,
            })
        })
        .collect();
    let skipped: Vec<Value> = outline
        .skipped
        .iter()
        .map(|s| json!({ "file_path": s.file_path, "reason": s.reason }))
        .collect();
    Ok(json_response(&json!({
        "files": outline.files,
        "symbols": symbols,
        "skipped": skipped,
    })))
}

fn sarif_reply(imported: &SarifImport) -> Response<Full<Bytes>> {
    let attached = imported
        .observations
        .iter()
        .filter(|o| o.finding_id.is_some())
        .count();
    json_response(&json!({
        "observations": imported.observations.len(),
        "attached": attached,
        "skipped": imported.skipped,
    }))
}
