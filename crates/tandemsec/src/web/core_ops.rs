//! Project lifecycle, authorization rule management, asset management,
//! manual observation entry, and locked finding field edits.

use hyper::StatusCode;
use serde_json::{Value, json};
use tandem_project::{
    Actor, AssetKind, AssetStatus, AutonomyLevel, FieldWrite, FindingField, HttpLocation, Location,
    NewAsset, NewObservation, NewRule, Operation, Operations, RuleEffect, RuleStatus, Severity,
    TargetKind,
};

use super::{
    Ctx, Fail, Reply, json_response, open_project, opt_text, project_summary, rule_json,
    sync_proxy_scope, text,
};

pub(super) async fn archive(ctx: &Ctx, pid: &str, body: &Value) -> Reply {
    let reason = text(body, "reason")?.trim();
    if reason.is_empty() {
        return Err(Fail::new(
            StatusCode::BAD_REQUEST,
            "reason must not be empty",
        ));
    }
    let mut project = open_project(ctx, pid)?;
    project.archive(reason)?;
    let running = {
        let mut guard = ctx.proxy.borrow_mut();
        if guard.as_ref().is_some_and(|r| r.project_id == pid) {
            guard.take()
        } else {
            None
        }
    };
    if let Some(r) = running {
        r.handle.shutdown().await;
    } else {
        sync_proxy_scope(ctx, pid, &project);
    }
    Ok(json_response(&project_summary(project.info()?)))
}

pub(super) fn reactivate(ctx: &Ctx, pid: &str, body: &Value) -> Reply {
    let reason = text(body, "reason")?.trim();
    if reason.is_empty() {
        return Err(Fail::new(
            StatusCode::BAD_REQUEST,
            "reason must not be empty",
        ));
    }
    let mut project = open_project(ctx, pid)?;
    project.reactivate(reason)?;
    sync_proxy_scope(ctx, pid, &project);
    Ok(json_response(&project_summary(project.info()?)))
}

pub(super) fn purge_bodies(ctx: &Ctx, pid: &str, body: &Value) -> Reply {
    let reason = text(body, "reason")?.trim();
    if reason.is_empty() {
        return Err(Fail::new(
            StatusCode::BAD_REQUEST,
            "reason must not be empty",
        ));
    }
    let mut project = open_project(ctx, pid)?;
    let purged = project.purge_traffic_bodies(reason)?;
    Ok(json_response(&json!({
        "exchanges": purged.exchanges,
        "blobs": purged.blobs,
        "bytes": purged.bytes,
    })))
}

pub(super) fn set_autonomy(ctx: &Ctx, pid: &str, body: &Value) -> Reply {
    let level: AutonomyLevel = text(body, "autonomy_level")?.parse()?;
    let reason = opt_text(body, "reason")?;
    let mut project = open_project(ctx, pid)?;
    project.set_autonomy_level(level, reason)?;
    Ok(json_response(&project_summary(project.info()?)))
}

pub(super) fn add_rule(ctx: &Ctx, pid: &str, body: &Value) -> Reply {
    let effect: RuleEffect = text(body, "effect")?.parse()?;
    let target_kind: TargetKind = text(body, "target_kind")?.parse()?;
    let target = text(body, "target")?.to_owned();
    let mut rule = NewRule::new(effect, target_kind, target);
    if let Some(ops_val) = body.get("operations")
        && !ops_val.is_null()
    {
        if let Some(s) = ops_val.as_str() {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Err(Fail::new(
                    StatusCode::BAD_REQUEST,
                    "`operations` must not be empty; omit it or use \"all\"",
                ));
            }
            if trimmed != "all" {
                let parsed: Vec<Operation> = trimmed
                    .split(',')
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .map(str::parse)
                    .collect::<std::result::Result<_, _>>()?;
                if parsed.is_empty() {
                    return Err(Fail::new(
                        StatusCode::BAD_REQUEST,
                        "`operations` must not be empty; omit it or use \"all\"",
                    ));
                }
                rule.operations = Operations::Only(parsed);
            }
        } else if let Some(arr) = ops_val.as_array() {
            if arr.is_empty() {
                return Err(Fail::new(
                    StatusCode::BAD_REQUEST,
                    "`operations` must not be empty; omit it or use \"all\"",
                ));
            }
            let mut has_all = false;
            let mut parsed = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    Fail::new(
                        StatusCode::BAD_REQUEST,
                        "`operations` items must be strings",
                    )
                })?;
                if s == "all" {
                    has_all = true;
                    parsed.clear();
                    break;
                }
                parsed.push(s.parse::<Operation>()?);
            }
            if !has_all {
                rule.operations = Operations::Only(parsed);
            }
        } else {
            return Err(Fail::new(
                StatusCode::BAD_REQUEST,
                "`operations` must be a string or list of strings",
            ));
        }
    }
    if let Some(rps) = body.get("rate_limit_rps")
        && !rps.is_null()
    {
        let value = rps.as_f64().ok_or_else(|| {
            Fail::new(StatusCode::BAD_REQUEST, "`rate_limit_rps` must be a number")
        })?;
        rule.rate_limit_rps = Some(value);
    }
    let mut project = open_project(ctx, pid)?;
    let added = project.add_rule(rule)?;
    sync_proxy_scope(ctx, pid, &project);
    let mut resp = json_response(&rule_json(&added));
    *resp.status_mut() = StatusCode::CREATED;
    Ok(resp)
}

pub(super) fn set_rule_status(ctx: &Ctx, pid: &str, id: &str, body: &Value) -> Reply {
    let status: RuleStatus = text(body, "status")?.parse()?;
    let reason = text(body, "reason")?.trim();
    if reason.is_empty() {
        return Err(Fail::new(
            StatusCode::BAD_REQUEST,
            "reason must not be empty",
        ));
    }
    let mut project = open_project(ctx, pid)?;
    project.set_rule_status(id, status, reason)?;
    sync_proxy_scope(ctx, pid, &project);
    Ok(json_response(
        &json!({ "ok": true, "status": status.as_str() }),
    ))
}

pub(super) fn add_asset(ctx: &Ctx, pid: &str, body: &Value) -> Reply {
    let kind: AssetKind = text(body, "kind")?.parse()?;
    let value = text(body, "value")?.to_owned();
    let mut project = open_project(ctx, pid)?;
    let added = project.add_asset(NewAsset {
        kind,
        value,
        origin: Actor::Human,
        origin_detail: None,
    })?;
    let mut resp = json_response(&json!({
        "id": added.id,
        "created": added.created,
    }));
    if added.created {
        *resp.status_mut() = StatusCode::CREATED;
    }
    Ok(resp)
}

pub(super) fn set_asset_status(ctx: &Ctx, pid: &str, id: &str, body: &Value) -> Reply {
    let status: AssetStatus = text(body, "status")?.parse()?;
    let reason = text(body, "reason")?.trim();
    if reason.is_empty() {
        return Err(Fail::new(
            StatusCode::BAD_REQUEST,
            "reason must not be empty",
        ));
    }
    let mut project = open_project(ctx, pid)?;
    project.set_asset_status(id, status, Actor::Human, Some(reason))?;
    Ok(json_response(
        &json!({ "ok": true, "status": status.as_str() }),
    ))
}

pub(super) fn add_observation(ctx: &Ctx, pid: &str, body: &Value) -> Reply {
    let title = text(body, "title")?.trim().to_owned();
    if title.is_empty() {
        return Err(Fail::new(
            StatusCode::BAD_REQUEST,
            "title must not be empty",
        ));
    }
    let severity = match opt_text(body, "severity")? {
        None => None,
        Some(s) => Some(s.parse::<Severity>()?),
    };
    let vuln_class = opt_text(body, "vuln_class")?.map(str::to_owned);
    let detail = opt_text(body, "detail")?.map(str::to_owned);
    let url = opt_text(body, "url")?.map(str::to_owned);
    let method = opt_text(body, "method")?.map(str::to_owned);
    let parameter = opt_text(body, "parameter")?.map(str::to_owned);
    let location = url.map(|url| {
        Location::Http(HttpLocation {
            url,
            method,
            parameter,
            http_exchange_id: None,
        })
    });
    let mut project = open_project(ctx, pid)?;
    let added = project.add_observation(NewObservation {
        title,
        asset_id: None,
        vuln_class,
        location,
        severity,
        confidence: None,
        detail,
        evidence: Vec::new(),
        origin: Actor::Human,
        origin_detail: None,
    })?;
    let mut resp = json_response(&json!({
        "id": added.id,
        "finding_id": added.finding_id,
    }));
    *resp.status_mut() = StatusCode::CREATED;
    Ok(resp)
}

pub(super) fn update_finding(ctx: &Ctx, pid: &str, id: &str, body: &Value) -> Reply {
    let field = match text(body, "field")? {
        "title" => FindingField::Title,
        "severity" => FindingField::Severity,
        "description" => FindingField::Description,
        "remediation" => FindingField::Remediation,
        other => {
            return Err(Fail::new(
                StatusCode::BAD_REQUEST,
                format!("unknown finding field `{other}`"),
            ));
        }
    };
    let value = text(body, "value")?;
    let reason = opt_text(body, "reason")?;
    let mut project = open_project(ctx, pid)?;
    let write = project.update_finding(id, field, value, Actor::Human, reason)?;
    let write_str = match write {
        FieldWrite::Applied => "applied",
        FieldWrite::Unchanged => "unchanged",
        FieldWrite::SkippedLocked => "skipped_locked",
    };
    Ok(json_response(&json!({ "ok": true, "write": write_str })))
}
