//! Authenticated, project-bound third-party HTTP preview and redemption routes.

use super::{Ctx, Fail, Reply, json_response, open_project, opt_text, text};
use crate::outbound_http::{credential, preview_json, request_input, response_json};
use hyper::StatusCode;
use serde_json::{Value, json};
use tandem_project::{Approval, HttpRelease, NewHttpService, Project, ScanCancellation};
use tandem_proxy::{HttpSendOptions, send_http_outbound_with_credential};

fn unlocked(ctx: &Ctx, pid: &str) -> Result<Project, Fail> {
    let mut p = open_project(ctx, pid)?;
    crate::outbound::unlock(&mut p, ctx.keys.as_ref())
        .map_err(|e| Fail::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(p)
}

pub(super) fn services(ctx: &Ctx, pid: &str) -> Reply {
    let list: Vec<_> = open_project(ctx, pid)?.http_services()?.into_iter().map(|s|
        json!({"id":s.id,"name":s.name,"endpoint":s.endpoint,"locality":s.locality.as_str(),"purpose":s.purpose.as_str(),"status":s.status.as_str()})
    ).collect();
    Ok(json_response(&json!(list)))
}

pub(super) fn add_service(ctx: &Ctx, pid: &str, body: &Value) -> Reply {
    let service = open_project(ctx, pid)?.add_http_service(NewHttpService {
        name: text(body, "name")?.into(),
        endpoint: text(body, "endpoint")?.into(),
        locality: text(body, "locality")?.parse()?,
        purpose: text(body, "purpose")?.parse()?,
    })?;
    let mut response = json_response(&json!({"id":service.id,"name":service.name}));
    *response.status_mut() = StatusCode::CREATED;
    Ok(response)
}

pub(super) fn set_key(ctx: &Ctx, pid: &str, name: &str, body: &Value) -> Reply {
    let project = open_project(ctx, pid)?;
    project.ensure_active()?;
    let service = project
        .http_services()?
        .into_iter()
        .find(|s| s.name == name)
        .ok_or_else(|| Fail::new(StatusCode::NOT_FOUND, "HTTP service not found"))?;
    let account = crate::keys::account(project.id(), &service.id);
    let result = if body.get("clear") == Some(&Value::Bool(true)) {
        if body.get("api_key").is_some() {
            return Err(Fail::new(
                StatusCode::BAD_REQUEST,
                "choose api_key or clear, not both",
            ));
        }
        ctx.keys.delete(&account).map(|_| false)
    } else {
        let key = text(body, "api_key")?;
        tandem_model::ApiKey::new(key)
            .map_err(|_| Fail::new(StatusCode::BAD_REQUEST, "invalid API key"))?;
        if key.len() > 8192 {
            return Err(Fail::new(StatusCode::BAD_REQUEST, "API key too long"));
        }
        ctx.keys.set(&account, key.trim()).map(|_| true)
    }
    .map_err(|e| Fail::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(json_response(&json!({"has_key":result})))
}

pub(super) fn pending(ctx: &Ctx, pid: &str) -> Reply {
    Ok(json_response(&json!(
        open_project(ctx, pid)?.pending_http_outbound()?
    )))
}

pub(super) fn decide(ctx: &Ctx, pid: &str, id: &str, body: &Value) -> Reply {
    let approval = match (opt_text(body, "approve")?, opt_text(body, "reject")?) {
        (Some(reason), None) => Approval::Approve(reason.into()),
        (None, Some(reason)) => Approval::Reject(reason.into()),
        _ => {
            return Err(Fail::new(
                StatusCode::BAD_REQUEST,
                "choose exactly one of approve or reject",
            ));
        }
    };
    open_project(ctx, pid)?.decide_http_outbound(id, approval)?;
    Ok(json_response(&json!({"id":id,"decided":true})))
}

pub(super) fn preview(ctx: &Ctx, pid: &str, body: &Value) -> Reply {
    let request = request_input(&body["request"])
        .map_err(|e| Fail::new(StatusCode::BAD_REQUEST, e.to_string()))?;
    let (id, preview) = unlocked(ctx, pid)?.prepare_http_outbound(request)?;
    Ok(json_response(&preview_json(&id, &preview)))
}

struct Active<'a> {
    ctx: &'a Ctx,
    key: (String, String),
}
impl Drop for Active<'_> {
    fn drop(&mut self) {
        self.ctx.http_sends.borrow_mut().remove(&self.key);
    }
}

pub(super) async fn send(ctx: &Ctx, pid: &str, body: &Value) -> Reply {
    let id = text(body, "id")?;
    let request = request_input(&body["request"])
        .map_err(|e| Fail::new(StatusCode::BAD_REQUEST, e.to_string()))?;
    let approval = match (opt_text(body, "approve")?, opt_text(body, "reject")?) {
        (Some(reason), None) => Approval::Approve(reason.into()),
        (None, Some(reason)) => Approval::Reject(reason.into()),
        (None, None) => Approval::Policy,
        _ => {
            return Err(Fail::new(
                StatusCode::BAD_REQUEST,
                "choose approve or reject, not both",
            ));
        }
    };
    let mut project = unlocked(ctx, pid)?;
    let api_key = if matches!(approval, Approval::Reject(_)) {
        None
    } else {
        credential(&project, &request, ctx.keys.as_ref())
            .map_err(|e| Fail::new(StatusCode::BAD_REQUEST, e.to_string()))?
    };
    let sendable = match project.release_prepared_http_outbound(id, request, approval)? {
        HttpRelease::Sent(sendable) => sendable,
        HttpRelease::Denied { record_id, reason } => {
            return Ok(json_response(
                &json!({"decision":"denied","record_id":record_id,"reason":reason}),
            ));
        }
    };
    let cancellation = ScanCancellation::default();
    let key = (project.id().to_owned(), id.to_owned());
    ctx.http_sends
        .borrow_mut()
        .insert(key.clone(), cancellation.clone());
    let _active = Active { ctx, key };
    let response = send_http_outbound_with_credential(
        &project,
        sendable,
        api_key.as_deref(),
        &HttpSendOptions::default(),
        &cancellation,
    )
    .await
    .map_err(|e| Fail::new(StatusCode::BAD_GATEWAY, e.to_string()))?;
    Ok(json_response(&response_json(response)))
}

pub(super) fn stop(ctx: &Ctx, pid: &str, id: &str) -> Reply {
    let project = open_project(ctx, pid)?;
    let key = (project.id().to_owned(), id.to_owned());
    let active = ctx.http_sends.borrow();
    let cancellation = active.get(&key).ok_or_else(|| {
        Fail::new(
            StatusCode::NOT_FOUND,
            "no active HTTP request for this project and preview",
        )
    })?;
    cancellation.cancel();
    Ok(json_response(&json!({"stopping":true})))
}
