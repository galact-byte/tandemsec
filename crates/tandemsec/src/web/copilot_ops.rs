//! Outbound gateway configuration, system credential store API key management,
//! budget/usage views, and Copilot sessions (strict preview -> release -> send,
//! human proposal approval through scope-checked replay, and autonomous run controls).

use std::rc::Rc;

use hyper::StatusCode;
use serde_json::{Value, json};
use tandem_agent::{CodeRequest, Context, MAX_CODE_EXCERPTS, parse_reply};
use tandem_model::{ApiKey, ClientOptions, ModelClient};
use tandem_project::{
    Actor, AgentProposal, AgentRun, Approval, AutonomyLevel, Error as ProjectError, ModelPrice,
    ModelProtocol, NewAgentRun, NewAgentTurn, NewService, NewUsage, OutboundLevel, OutboundLimits,
    OutboundMessage, OutboundPreview, OutboundRequest, Project, ProposalOutcome, Release,
    RunLimits, RunStatus, ServiceLocality, ServiceStatus, Verdict,
};
use tandem_proxy::{ProxyError, ReplayOptions, ReplayRequest};

use super::{
    ActiveRun, Ctx, Fail, MAX_BODY_BYTES, REPLAY_TIMEOUT, Reply, json_response, open_project,
    opt_text, string_list, text,
};
use crate::agent::{
    TITLE_CHARS, check_urls, drop_missing_code, excerpts, history, locate_code_requests,
    recorded_observations, scope, summaries,
};
use crate::keys::{KeyStore, account};
use crate::outbound::{Answer, api_key, money, parse_money, protocol, unlock};
use crate::upstream;

pub(super) fn preview_json(preview: &OutboundPreview) -> Value {
    let (verdict, deny_reason) = match preview.verdict() {
        Verdict::Allow => ("allow", None),
        Verdict::NeedsApproval => ("needs_approval", None),
        Verdict::Deny(reason) => ("deny", Some(reason.as_str())),
    };
    let messages: Vec<Value> = preview
        .messages()
        .iter()
        .map(|m| json!({ "role": m.role.as_str(), "text": m.text }))
        .collect();
    json!({
        "preview": true,
        "service": preview.service(),
        "verdict": verdict,
        "deny_reason": deny_reason,
        "redactions": preview.redactions(),
        "bytes": preview.bytes(),
        "content_sha256": preview.content_sha256(),
        "messages": messages,
    })
}

/// Async version of `outbound::ask_model` safe to call inside the web Tokio
/// runtime, with optional SHA-256 check tying confirmation back to the preview
/// the user just read.
pub(super) async fn ask_model_async(
    project: &mut Project,
    service: String,
    model: String,
    messages: Vec<OutboundMessage>,
    approve: Option<String>,
    expected_sha256: Option<&str>,
    keys: &dyn KeyStore,
) -> std::result::Result<Answer, Fail> {
    unlock(project, keys)
        .map_err(|e| Fail::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let found = project
        .outbound_services()?
        .into_iter()
        .find(|s| s.name == service.trim())
        .ok_or_else(|| {
            Fail::new(
                StatusCode::NOT_FOUND,
                format!("outbound service not found: {}", service.trim()),
            )
        })?;
    let preview = project.preview_outbound(OutboundRequest {
        service,
        model,
        messages,
    })?;
    if let Some(expected) = expected_sha256
        && preview.content_sha256() != expected
    {
        return Err(Fail::new(
            StatusCode::CONFLICT,
            "outbound preview is stale because inputs or redactions changed; preview again",
        ));
    }
    let key = match preview.verdict() {
        Verdict::Deny(_) => None,
        verdict => {
            match approve.as_deref() {
                None if *verdict == Verdict::NeedsApproval => {
                    return Err(Fail::from(tandem_project::Error::ApprovalRequired));
                }
                Some(reason) if reason.trim().is_empty() => {
                    return Err(Fail::from(tandem_project::Error::ConfirmationRequired));
                }
                _ => {}
            }
            api_key(keys, &account(&project.info()?.id, &found.id), &found)
                .map_err(|e| Fail::new(StatusCode::BAD_REQUEST, e.to_string()))?
        }
    };
    let approval = approve.map_or(Approval::Policy, Approval::Approve);
    let decision = if approval == Approval::Policy {
        "allowed"
    } else {
        "approved"
    };
    let sendable = match project.release_outbound(preview, approval)? {
        Release::Sent(sendable) => sendable,
        Release::Denied { record_id, reason } => {
            return Err(Fail::new(
                StatusCode::FORBIDDEN,
                format!("denied ({reason}); recorded as {record_id}"),
            ));
        }
    };
    let record_id = sendable.record_id().to_owned();
    let proto = protocol(found.protocol);
    let started = std::time::Instant::now();
    let client = ModelClient::new(ClientOptions::default())
        .map_err(|e| Fail::new(StatusCode::BAD_GATEWAY, e.to_string()))?;
    let completion = client
        .complete(proto, sendable, key.as_ref())
        .await
        .map_err(|e| {
            Fail::new(
                StatusCode::BAD_GATEWAY,
                format!("request {record_id} was released, but the model call failed: {e}"),
            )
        })?;
    let usage = project.record_usage(NewUsage {
        outbound_record_id: record_id,
        input_tokens: completion.input_tokens,
        output_tokens: completion.output_tokens,
        duration_ms: u64::try_from(started.elapsed().as_millis()).ok(),
    })?;
    Ok(Answer {
        decision,
        service: found.name,
        completion,
        cost_micros: usage.cost_micros,
    })
}

pub(super) fn outbound_overview(ctx: &Ctx, pid: &str) -> Reply {
    let project = open_project(ctx, pid)?;
    let info = project.info()?;
    let limits = project.outbound_limits()?;
    let used_bytes = project.outbound_used_bytes()?;
    let usage = project.usage_summary()?;
    let services: Vec<Value> = project
        .outbound_services()?
        .into_iter()
        .map(|s| {
            let acct = account(&info.id, &s.id);
            let has_key = ctx.keys.get(&acct).ok().flatten().is_some();
            json!({
                "id": s.id,
                "name": s.name,
                "endpoint": s.endpoint,
                "locality": s.locality.as_str(),
                "protocol": s.protocol.as_str(),
                "status": s.status.as_str(),
                "has_key": has_key,
                "created_at": s.created_at,
            })
        })
        .collect();
    let prices: Vec<Value> = project
        .model_prices()?
        .into_iter()
        .map(|p| {
            json!({
                "service": p.service,
                "model": p.model,
                "input_micros_per_mtok": p.price.input_micros_per_mtok,
                "output_micros_per_mtok": p.price.output_micros_per_mtok,
                "input_display": money(p.price.input_micros_per_mtok),
                "output_display": money(p.price.output_micros_per_mtok),
                "updated_at": p.updated_at,
            })
        })
        .collect();
    let usage_rows: Vec<Value> = usage
        .rows
        .iter()
        .map(|r| {
            json!({
                "service": r.service,
                "model": r.model,
                "calls": r.calls,
                "input_tokens": r.input_tokens,
                "output_tokens": r.output_tokens,
                "cost_micros": r.cost_micros,
                "cost_display": money(r.cost_micros),
                "unpriced_calls": r.unpriced_calls,
            })
        })
        .collect();
    let records: Vec<Value> = project
        .outbound_records()?
        .into_iter()
        .rev()
        .take(50)
        .map(|r| {
            json!({
                "id": r.id,
                "service": r.service,
                "model": r.model,
                "locality": r.locality.as_str(),
                "decision": r.decision.as_str(),
                "decided_by": r.decided_by.as_str(),
                "bytes_sent": r.bytes_sent,
                "reason": r.reason,
                "created_at": r.created_at,
            })
        })
        .collect();

    Ok(json_response(&json!({
        "outbound_level": info.outbound_level.as_str(),
        "autonomy_level": info.autonomy_level.as_str(),
        "status": info.status.as_str(),
        "limits": {
            "per_request_bytes": limits.per_request_bytes,
            "total_bytes": limits.total_bytes,
            "used_bytes": used_bytes,
        },
        "usage": {
            "budget_micros": usage.budget_micros,
            "budget_display": usage.budget_micros.map(money),
            "spent_micros": usage.spent_micros,
            "spent_display": money(usage.spent_micros),
            "rows": usage_rows,
        },
        "services": services,
        "prices": prices,
        "records": records,
    })))
}

pub(super) fn set_level(ctx: &Ctx, pid: &str, body: &Value) -> Reply {
    let level: OutboundLevel = text(body, "level")?.parse()?;
    let reason = opt_text(body, "reason")?;
    let mut project = open_project(ctx, pid)?;
    project.set_outbound_level(level, reason)?;
    Ok(json_response(
        &json!({ "ok": true, "outbound_level": level.as_str() }),
    ))
}

pub(super) fn set_limits(ctx: &Ctx, pid: &str, body: &Value) -> Reply {
    let mut project = open_project(ctx, pid)?;
    let current = project.outbound_limits()?;
    let per_request_bytes = match body.get("per_request_bytes") {
        None | Some(Value::Null) => current.per_request_bytes,
        Some(v) => v.as_u64().ok_or_else(|| {
            Fail::new(
                StatusCode::BAD_REQUEST,
                "`per_request_bytes` must be a non-negative integer",
            )
        })?,
    };
    let total_bytes = match body.get("total_bytes") {
        None | Some(Value::Null) => current.total_bytes,
        Some(v) => v.as_u64().ok_or_else(|| {
            Fail::new(
                StatusCode::BAD_REQUEST,
                "`total_bytes` must be a non-negative integer",
            )
        })?,
    };
    let reason = opt_text(body, "reason")?;
    project.set_outbound_limits(
        OutboundLimits {
            per_request_bytes,
            total_bytes,
        },
        reason,
    )?;
    Ok(json_response(&json!({
        "ok": true,
        "per_request_bytes": per_request_bytes,
        "total_bytes": total_bytes,
    })))
}

pub(super) fn set_budget(ctx: &Ctx, pid: &str, body: &Value) -> Reply {
    let clear = body["clear"].as_bool().unwrap_or(false);
    let budget = if clear {
        None
    } else {
        let raw = text(body, "budget")?;
        Some(parse_money(raw).map_err(|e| Fail::new(StatusCode::BAD_REQUEST, e))?)
    };
    let reason = opt_text(body, "reason")?;
    let mut project = open_project(ctx, pid)?;
    project.set_cost_budget(budget, reason)?;
    Ok(json_response(&json!({
        "ok": true,
        "budget_micros": budget,
        "budget_display": budget.map(money),
    })))
}

pub(super) fn add_service(ctx: &Ctx, pid: &str, body: &Value) -> Reply {
    let name = text(body, "name")?.to_owned();
    let endpoint = text(body, "endpoint")?.to_owned();
    let locality: ServiceLocality = text(body, "locality")?.parse()?;
    let protocol: ModelProtocol = text(body, "protocol")?.parse()?;
    let key = opt_text(body, "api_key")?;
    if let Some(k) = key {
        ApiKey::new(k).map_err(|e| Fail::new(StatusCode::BAD_REQUEST, e.to_string()))?;
    }
    let mut project = open_project(ctx, pid)?;
    let info = project.info()?;
    let service = project.add_outbound_service(NewService {
        name,
        endpoint,
        locality,
        protocol,
    })?;
    let mut has_key = false;
    if let Some(k) = key {
        let acct = account(&info.id, &service.id);
        ctx.keys.set(&acct, k.trim()).map_err(|e| {
            Fail::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!(
                    "service '{}' was added, but storing the API key in the system credential store failed: {e}",
                    service.name
                ),
            )
        })?;
        has_key = true;
    }
    let mut resp = json_response(&json!({
        "id": service.id,
        "name": service.name,
        "endpoint": service.endpoint,
        "locality": service.locality.as_str(),
        "protocol": service.protocol.as_str(),
        "status": service.status.as_str(),
        "has_key": has_key,
    }));
    *resp.status_mut() = StatusCode::CREATED;
    Ok(resp)
}

pub(super) fn set_service_status(ctx: &Ctx, pid: &str, name: &str, body: &Value) -> Reply {
    let status: ServiceStatus = text(body, "status")?.parse()?;
    let mut project = open_project(ctx, pid)?;
    project.set_outbound_service_status(name, status)?;
    Ok(json_response(
        &json!({ "ok": true, "status": status.as_str() }),
    ))
}

pub(super) fn set_service_key(ctx: &Ctx, pid: &str, name: &str, body: &Value) -> Reply {
    let project = open_project(ctx, pid)?;
    project.ensure_active()?;
    let info = project.info()?;
    let found = project
        .outbound_services()?
        .into_iter()
        .find(|s| s.name == name)
        .ok_or_else(|| Fail::new(StatusCode::NOT_FOUND, format!("service not found: {name}")))?;
    let acct = account(&info.id, &found.id);
    if body["delete"].as_bool().unwrap_or(false) {
        let removed = ctx
            .keys
            .delete(&acct)
            .map_err(|e| Fail::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        return Ok(json_response(
            &json!({ "ok": true, "has_key": false, "removed": removed }),
        ));
    }
    let raw = text(body, "api_key")?;
    ApiKey::new(raw).map_err(|e| Fail::new(StatusCode::BAD_REQUEST, e.to_string()))?;
    ctx.keys
        .set(&acct, raw.trim())
        .map_err(|e| Fail::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(json_response(&json!({ "ok": true, "has_key": true })))
}

pub(super) fn set_price(ctx: &Ctx, pid: &str, body: &Value) -> Reply {
    let service = text(body, "service")?;
    let model = text(body, "model")?;
    let input =
        parse_money(text(body, "input")?).map_err(|e| Fail::new(StatusCode::BAD_REQUEST, e))?;
    let output =
        parse_money(text(body, "output")?).map_err(|e| Fail::new(StatusCode::BAD_REQUEST, e))?;
    let reason = opt_text(body, "reason")?;
    let mut project = open_project(ctx, pid)?;
    project.set_model_price(
        service,
        model,
        ModelPrice {
            input_micros_per_mtok: input,
            output_micros_per_mtok: output,
        },
        reason,
    )?;
    Ok(json_response(&json!({ "ok": true })))
}

fn proposal_json(p: &AgentProposal) -> Value {
    json!({
        "id": p.id,
        "turn_id": p.turn_id,
        "method": p.request.method,
        "url": p.request.url,
        "headers": p.request.headers,
        "body": p.request.body,
        "rationale": p.rationale,
        "status": p.status.as_str(),
        "reason": p.reason,
        "exchange_id": p.exchange_id,
        "error": p.error,
        "created_at": p.created_at,
        "updated_at": p.updated_at,
    })
}

fn run_json(r: &AgentRun, driver_active: bool) -> Value {
    let active = r.status == RunStatus::Running && driver_active;
    let interrupted = r.status == RunStatus::Running && !active;
    json!({
        "id": r.id,
        "session_id": r.session_id,
        "goal": r.goal,
        "service": r.service,
        "model": r.model,
        "status": r.status.as_str(),
        "driver_active": active,
        "interrupted": interrupted,
        "stop_reason": r.stop_reason,
        "turns": r.turns,
        "max_turns": r.limits.max_turns,
        "requests": r.requests,
        "max_requests": r.limits.max_requests,
        "deadline_at": r.deadline_at,
        "created_at": r.created_at,
        "updated_at": r.updated_at,
    })
}

pub(super) fn sessions(project: &Project) -> Reply {
    let list: Vec<Value> = project
        .agent_sessions()?
        .into_iter()
        .rev()
        .map(|s| {
            json!({
                "id": s.id,
                "title": s.title,
                "created_at": s.created_at,
                "updated_at": s.updated_at,
            })
        })
        .collect();
    Ok(json_response(&Value::Array(list)))
}

fn code_requests_json(items: &[CodeRequest]) -> Vec<Value> {
    items
        .iter()
        .map(|c| {
            json!({
                "repository": c.repository,
                "file_path": c.file_path,
                "line": c.line.unwrap_or(1),
                "symbol": c.symbol,
                "why": c.why,
                "spec": format!("{}:{}:{}", c.repository, c.file_path, c.line.unwrap_or(1)),
            })
        })
        .collect()
}

pub(super) fn session_detail(ctx: &Ctx, pid: &str, sid: &str) -> Reply {
    let mut project = open_project(ctx, pid)?;
    let _ = unlock(&mut project, ctx.keys.as_ref());
    let session = project
        .agent_sessions()?
        .into_iter()
        .find(|s| s.id == sid)
        .ok_or_else(|| Fail::new(StatusCode::NOT_FOUND, format!("session not found: {sid}")))?;
    let proposals = project.agent_proposals(sid)?;
    let turns: Vec<Value> = project
        .agent_turns(sid)?
        .into_iter()
        .map(|t| {
            let reply = project
                .restore_placeholders(&t.reply)
                .unwrap_or_else(|_| t.reply.clone());
            let mut parsed = parse_reply(&reply);
            let _ = drop_missing_code(&project, &mut parsed);
            let _ = locate_code_requests(&project, &mut parsed);
            let code_requests = code_requests_json(&parsed.code);
            let turn_props: Vec<Value> = proposals
                .iter()
                .filter(|p| p.turn_id == t.id)
                .map(proposal_json)
                .collect();
            json!({
                "id": t.id,
                "outbound_record_id": t.outbound_record_id,
                "prompt": t.prompt,
                "reply": reply,
                "created_at": t.created_at,
                "proposals": turn_props,
                "code_requests": code_requests,
                "dropped": parsed.dropped,
            })
        })
        .collect();
    Ok(json_response(&json!({
        "id": session.id,
        "title": session.title,
        "created_at": session.created_at,
        "updated_at": session.updated_at,
        "turns": turns,
    })))
}

pub(super) async fn ask(ctx: &Ctx, pid: &str, body: &Value) -> Reply {
    let mut project = open_project(ctx, pid)?;
    if project.info()?.autonomy_level == AutonomyLevel::Manual {
        return Err(Fail::from(tandem_project::Error::AgentDisabled));
    }
    let question = text(body, "question")?.trim().to_owned();
    if question.is_empty() {
        return Err(Fail::new(
            StatusCode::BAD_REQUEST,
            "question must not be empty",
        ));
    }
    let service = text(body, "service")?.to_owned();
    let model = text(body, "model")?.to_owned();
    let session_opt = opt_text(body, "session_id")?.map(str::to_owned);
    if let Some(sid) = &session_opt
        && !project.agent_sessions()?.iter().any(|s| &s.id == sid)
    {
        return Err(Fail::new(
            StatusCode::NOT_FOUND,
            format!("agent session not found: {sid}"),
        ));
    }
    let exchange_ids = match body.get("exchanges") {
        None | Some(Value::Null) => Vec::new(),
        Some(_) => string_list(body, "exchanges")?,
    };
    let obs_ids = match body.get("observations") {
        None | Some(Value::Null) => Vec::new(),
        Some(_) => string_list(body, "observations")?,
    };
    let code_refs = match body.get("code") {
        None | Some(Value::Null) => Vec::new(),
        Some(_) => string_list(body, "code")?,
    };

    let (observations, located) = recorded_observations(&project, &obs_ids)
        .map_err(|e| Fail::new(StatusCode::BAD_REQUEST, e.to_string()))?;
    let mut code = excerpts(&project, &code_refs)
        .map_err(|e| Fail::new(StatusCode::BAD_REQUEST, e.to_string()))?;
    for e in located {
        if !code.contains(&e) {
            code.push(e);
        }
    }
    if code.len() > MAX_CODE_EXCERPTS {
        return Err(Fail::new(
            StatusCode::BAD_REQUEST,
            format!("at most {MAX_CODE_EXCERPTS} code excerpts per turn"),
        ));
    }
    let mut context = Context {
        question: question.clone(),
        rules: scope(&project)
            .map_err(|e| Fail::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
        exchanges: summaries(&project, session_opt.as_deref(), &exchange_ids)
            .map_err(|e| Fail::new(StatusCode::BAD_REQUEST, e.to_string()))?,
        history: match &session_opt {
            Some(id) => history(&project, id)
                .map_err(|e| Fail::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
            None => Vec::new(),
        },
        checked: Vec::new(),
        code,
        observations,
    };
    context.checked = check_urls(&project, &context.mentioned_urls())
        .map_err(|e| Fail::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let confirm = body["confirm"].as_bool().unwrap_or(false);
    if !confirm {
        unlock(&mut project, ctx.keys.as_ref())
            .map_err(|e| Fail::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let preview = project.preview_outbound(OutboundRequest {
            service,
            model,
            messages: context.messages(),
        })?;
        return Ok(json_response(&preview_json(&preview)));
    }

    let approve = opt_text(body, "approve")?.map(str::to_owned);
    let confirm_sha256 = opt_text(body, "confirm_sha256")?.map(str::to_owned);
    let answer = ask_model_async(
        &mut project,
        service,
        model,
        context.messages(),
        approve,
        confirm_sha256.as_deref(),
        ctx.keys.as_ref(),
    )
    .await?;

    let record_id = answer.completion.record_id.clone();
    let session_id = match session_opt {
        Some(id) => id,
        None => {
            let title: String = question.chars().take(TITLE_CHARS).collect();
            project.start_agent_session(&title)?.id
        }
    };
    let mut parsed = parse_reply(&answer.completion.text);
    drop_missing_code(&project, &mut parsed)
        .map_err(|e| Fail::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    locate_code_requests(&project, &mut parsed)
        .map_err(|e| Fail::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let recorded = project.record_agent_turn(NewAgentTurn {
        session_id: session_id.clone(),
        outbound_record_id: record_id.clone(),
        prompt: question,
        reply: answer.completion.text.clone(),
        requests: parsed.requests,
        observations: parsed.observations,
    })?;
    let reply = project.restore_placeholders(&answer.completion.text)?;
    let proposals: Vec<Value> = recorded
        .proposals
        .iter()
        .filter_map(|id| project.agent_proposal(id).ok())
        .map(|p| proposal_json(&p))
        .collect();
    let code_requests = code_requests_json(&parsed.code);
    Ok(json_response(&json!({
        "session_id": session_id,
        "turn_id": recorded.turn_id,
        "record_id": record_id,
        "decision": answer.decision,
        "reply": reply,
        "proposals": proposals,
        "observations": recorded.observations,
        "code_requests": code_requests,
        "dropped": parsed.dropped,
        "input_tokens": answer.completion.input_tokens,
        "output_tokens": answer.completion.output_tokens,
        "cost_micros": answer.cost_micros,
    })))
}

pub(super) async fn approve_proposal(ctx: &Ctx, pid: &str, prop_id: &str, body: &Value) -> Reply {
    let reason = opt_text(body, "reason")?;
    let insecure = body["insecure"].as_bool().unwrap_or(false);
    let mut project = open_project(ctx, pid)?;
    let req = project.approve_proposal(prop_id, reason)?;
    let replay_req = ReplayRequest {
        method: req.method,
        url: req.url,
        headers: req.headers,
        body: req.body.into_bytes(),
    };
    let options = ReplayOptions {
        upstream_tls: upstream(insecure),
        max_body_bytes: MAX_BODY_BYTES,
        timeout: REPLAY_TIMEOUT,
        origin: Actor::Ai,
    };
    let (outcome, reply_body, status_code) =
        match tandem_proxy::replay(&mut project, replay_req, &options).await {
            Ok(replayed) => match (replayed.status, replayed.error) {
                (Some(status), _) => (
                    ProposalOutcome::Sent {
                        exchange_id: replayed.exchange_id.clone(),
                    },
                    json!({
                        "status": "sent",
                        "exchange_id": replayed.exchange_id,
                        "http_status": status,
                    }),
                    StatusCode::OK,
                ),
                (None, err) => {
                    let msg = err.unwrap_or_else(|| "no response".to_owned());
                    (
                        ProposalOutcome::Failed {
                            exchange_id: Some(replayed.exchange_id.clone()),
                            error: msg.clone(),
                        },
                        json!({
                            "status": "failed",
                            "exchange_id": replayed.exchange_id,
                            "error": msg,
                        }),
                        StatusCode::BAD_GATEWAY,
                    )
                }
            },
            Err(ProxyError::Denied {
                exchange_id,
                reason,
            }) => {
                let msg = format!("not sent, outside authorized scope ({reason})");
                (
                    ProposalOutcome::Failed {
                        exchange_id: Some(exchange_id.clone()),
                        error: msg.clone(),
                    },
                    json!({
                        "status": "blocked",
                        "exchange_id": exchange_id,
                        "error": msg,
                    }),
                    StatusCode::FORBIDDEN,
                )
            }
            Err(e) => {
                let msg = e.to_string();
                (
                    ProposalOutcome::Failed {
                        exchange_id: None,
                        error: msg.clone(),
                    },
                    json!({
                        "status": "failed",
                        "error": msg,
                    }),
                    StatusCode::BAD_GATEWAY,
                )
            }
        };
    project.finish_proposal(prop_id, outcome)?;
    let mut resp = json_response(&reply_body);
    *resp.status_mut() = status_code;
    Ok(resp)
}

pub(super) fn reject_proposal(ctx: &Ctx, pid: &str, prop_id: &str, body: &Value) -> Reply {
    let reason = text(body, "reason")?.trim();
    if reason.is_empty() {
        return Err(Fail::new(
            StatusCode::BAD_REQUEST,
            "reason must not be empty",
        ));
    }
    let mut project = open_project(ctx, pid)?;
    project.reject_proposal(prop_id, Some(reason))?;
    Ok(json_response(&json!({ "ok": true, "status": "rejected" })))
}

pub(super) fn runs(ctx: &Ctx, project: &Project) -> Reply {
    let active = ctx.active_runs.borrow();
    let list: Vec<Value> = project
        .agent_runs()?
        .into_iter()
        .rev()
        .map(|r| run_json(&r, active.contains_key(&r.id)))
        .collect();
    Ok(json_response(&Value::Array(list)))
}

pub(super) fn pause_active_runs_on_shutdown(ctx: &Ctx) {
    let drained: Vec<(String, ActiveRun)> = ctx.active_runs.borrow_mut().drain().collect();
    for (run_id, active) in drained {
        active.handle.abort();
        if let Ok(mut project) = open_project(ctx, &active.pid) {
            end_run_if_active(
                &mut project,
                &run_id,
                RunStatus::Paused,
                "web server stopped; review and resume to continue",
            );
        }
    }
}

fn opt_u32(body: &Value, key: &str, default: u32) -> std::result::Result<u32, Fail> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                Fail::new(
                    StatusCode::BAD_REQUEST,
                    format!("`{key}` must be a positive integer"),
                )
            })?;
            u32::try_from(n)
                .map_err(|_| Fail::new(StatusCode::BAD_REQUEST, format!("`{key}` is out of range")))
        }
    }
}

pub(super) fn start_run(ctx: &Rc<Ctx>, pid: &str, body: &Value) -> Reply {
    let goal = text(body, "goal")?.trim().to_owned();
    let service = text(body, "service")?.trim().to_owned();
    let model = text(body, "model")?.trim().to_owned();
    let limits = RunLimits {
        max_turns: opt_u32(body, "max_turns", 10)?,
        max_requests: opt_u32(body, "max_requests", 20)?,
        max_minutes: opt_u32(body, "max_minutes", 30)?,
    };
    let approve = opt_text(body, "approve")?.map(str::to_owned);
    let insecure = body["insecure"].as_bool().unwrap_or(false);

    let mut project = open_project(ctx, pid)?;
    let run = project.start_agent_run(NewAgentRun {
        goal,
        service,
        model,
        limits,
    })?;
    spawn_run_driver(
        Rc::clone(ctx),
        pid.to_owned(),
        run.id.clone(),
        approve,
        insecure,
    );
    let mut resp = json_response(&run_json(&run, true));
    *resp.status_mut() = StatusCode::CREATED;
    Ok(resp)
}

pub(super) fn resume_run(ctx: &Rc<Ctx>, pid: &str, run_id: &str, body: &Value) -> Reply {
    let approve = opt_text(body, "approve")?.map(str::to_owned);
    let insecure = body["insecure"].as_bool().unwrap_or(false);

    if ctx.active_runs.borrow().contains_key(run_id) {
        return Err(Fail::new(
            StatusCode::CONFLICT,
            "autonomous run already has an active driver",
        ));
    }

    let mut project = open_project(ctx, pid)?;
    let current = project.agent_run(run_id)?;
    if current.status == RunStatus::Running {
        // Orphaned running row left after an ungraceful server exit: validate project
        // state before transitioning to paused, then resume cleanly with fresh limits
        // and only the options explicitly provided in this request.
        project.ensure_active()?;
        if project.info()?.autonomy_level != AutonomyLevel::Autonomous {
            return Err(Fail::from(ProjectError::NotAutonomous));
        }
        project.end_agent_run(
            run_id,
            RunStatus::Paused,
            "interrupted after web server restart",
        )?;
    }

    let run = project.resume_agent_run(run_id)?;
    spawn_run_driver(
        Rc::clone(ctx),
        pid.to_owned(),
        run.id.clone(),
        approve,
        insecure,
    );
    Ok(json_response(&run_json(&run, true)))
}

fn spawn_run_driver(
    ctx: Rc<Ctx>,
    pid: String,
    run_id: String,
    approve: Option<String>,
    insecure: bool,
) {
    if ctx.active_runs.borrow().contains_key(&run_id) {
        return;
    }
    let generation = ctx.next_run_gen.get().wrapping_add(1);
    ctx.next_run_gen.set(generation);
    let ctx_task = Rc::clone(&ctx);
    let pid_task = pid.clone();
    let run_id_task = run_id.clone();
    let handle = tokio::task::spawn_local(async move {
        drive_run_async(
            &ctx_task,
            &pid_task,
            &run_id_task,
            approve.as_deref(),
            insecure,
        )
        .await;
        let mut active = ctx_task.active_runs.borrow_mut();
        if active
            .get(&run_id_task)
            .is_some_and(|entry| entry.generation == generation)
        {
            active.remove(&run_id_task);
        }
    });
    ctx.active_runs.borrow_mut().insert(
        run_id,
        ActiveRun {
            pid,
            generation,
            handle,
        },
    );
}

fn end_run_if_active(project: &mut Project, run_id: &str, status: RunStatus, reason: &str) {
    let _ = project.end_agent_run(run_id, status, reason);
}

async fn drive_run_async(
    ctx: &Ctx,
    pid: &str,
    run_id: &str,
    approve: Option<&str>,
    insecure: bool,
) {
    loop {
        let (run, messages, question) = {
            let Ok(mut project) = open_project(ctx, pid) else {
                return;
            };
            match project.begin_run_turn(run_id) {
                Ok(()) => {}
                Err(tandem_project::Error::RunHalted { .. }) => return,
                Err(e) => {
                    end_run_if_active(&mut project, run_id, RunStatus::Failed, &e.to_string());
                    return;
                }
            }
            let Ok(run) = project.agent_run(run_id) else {
                return;
            };
            let question = if run.turns == 0 {
                run.goal.clone()
            } else {
                format!(
                    "Continue toward the goal: {}\nThe earlier turns and the results of your \
                     requests are above. Propose the next requests, or none when the goal is \
                     reached or nothing useful is left to try.",
                    run.goal
                )
            };
            let built = (|| -> crate::Result<Vec<OutboundMessage>> {
                let mut context = Context {
                    question: question.clone(),
                    rules: scope(&project)?,
                    exchanges: summaries(&project, Some(&run.session_id), &[])?,
                    history: history(&project, &run.session_id)?,
                    checked: Vec::new(),
                    code: Vec::new(),
                    observations: Vec::new(),
                };
                context.checked = check_urls(&project, &context.mentioned_urls())?;
                Ok(context.messages())
            })();
            match built {
                Ok(messages) => (run, messages, question),
                Err(e) => {
                    end_run_if_active(&mut project, run_id, RunStatus::Failed, &e.to_string());
                    return;
                }
            }
        };

        let asked = {
            let Ok(mut project) = open_project(ctx, pid) else {
                return;
            };
            // Autonomous runs never auto-approve outbound releases that require human approval (ADR 0015).
            if let Err(e) = unlock(&mut project, ctx.keys.as_ref()) {
                end_run_if_active(&mut project, run_id, RunStatus::Failed, &e.to_string());
                return;
            }
            let preview_verdict = match project.preview_outbound(OutboundRequest {
                service: run.service.clone(),
                model: run.model.clone(),
                messages: messages.clone(),
            }) {
                Ok(p) => p.verdict().clone(),
                Err(e) => {
                    end_run_if_active(&mut project, run_id, RunStatus::Failed, &e.to_string());
                    return;
                }
            };
            if preview_verdict == Verdict::NeedsApproval && approve.is_none() {
                end_run_if_active(
                    &mut project,
                    run_id,
                    RunStatus::Paused,
                    "the model release needs a person's approval; resume with an approval reason",
                );
                return;
            }
            let answer = match ask_model_async(
                &mut project,
                run.service.clone(),
                run.model.clone(),
                messages,
                approve.map(str::to_owned),
                None,
                ctx.keys.as_ref(),
            )
            .await
            {
                Ok(ans) => ans,
                Err(fail) => {
                    end_run_if_active(&mut project, run_id, RunStatus::Failed, &fail.message);
                    return;
                }
            };
            let mut parsed = parse_reply(&answer.completion.text);
            if let Err(e) = drop_missing_code(&project, &mut parsed)
                .and_then(|()| locate_code_requests(&project, &mut parsed))
            {
                end_run_if_active(&mut project, run_id, RunStatus::Failed, &e.to_string());
                return;
            }
            let wants_code = !parsed.code.is_empty();
            let recorded = match project.record_agent_turn(NewAgentTurn {
                session_id: run.session_id.clone(),
                outbound_record_id: answer.completion.record_id.clone(),
                prompt: question,
                reply: answer.completion.text.clone(),
                requests: parsed.requests,
                observations: parsed.observations,
            }) {
                Ok(rec) => rec,
                Err(e) => {
                    end_run_if_active(&mut project, run_id, RunStatus::Failed, &e.to_string());
                    return;
                }
            };
            (recorded.proposals, wants_code)
        };

        let (proposals, wants_code) = asked;
        if proposals.is_empty() {
            let Ok(mut project) = open_project(ctx, pid) else {
                return;
            };
            let (status, reason) = if wants_code {
                (
                    RunStatus::Paused,
                    "the model asks for source code; a person decides what to show it",
                )
            } else {
                (
                    RunStatus::Succeeded,
                    "the model proposed no further requests",
                )
            };
            end_run_if_active(&mut project, run_id, status, reason);
            return;
        }

        for prop_id in &proposals {
            let Ok(mut project) = open_project(ctx, pid) else {
                return;
            };
            let req = match project.auto_approve_proposal(run_id, prop_id) {
                Ok(req) => req,
                Err(tandem_project::Error::RunHalted { .. }) => return,
                Err(e) => {
                    end_run_if_active(&mut project, run_id, RunStatus::Failed, &e.to_string());
                    return;
                }
            };
            let replay_req = ReplayRequest {
                method: req.method,
                url: req.url,
                headers: req.headers,
                body: req.body.into_bytes(),
            };
            let options = ReplayOptions {
                upstream_tls: upstream(insecure),
                max_body_bytes: MAX_BODY_BYTES,
                timeout: REPLAY_TIMEOUT,
                origin: Actor::Ai,
            };
            let mut blocked = false;
            let outcome = match tandem_proxy::replay(&mut project, replay_req, &options).await {
                Ok(replayed) => match (replayed.status, replayed.error) {
                    (Some(_), _) => ProposalOutcome::Sent {
                        exchange_id: replayed.exchange_id,
                    },
                    (None, err) => ProposalOutcome::Failed {
                        exchange_id: Some(replayed.exchange_id),
                        error: err.unwrap_or_else(|| "no response".to_owned()),
                    },
                },
                Err(ProxyError::Denied {
                    exchange_id,
                    reason,
                }) => {
                    blocked = true;
                    ProposalOutcome::Failed {
                        exchange_id: Some(exchange_id),
                        error: format!("not sent, outside authorized scope ({reason})"),
                    }
                }
                Err(e) => ProposalOutcome::Failed {
                    exchange_id: None,
                    error: e.to_string(),
                },
            };
            if let Err(e) = project.finish_proposal(prop_id, outcome) {
                end_run_if_active(&mut project, run_id, RunStatus::Failed, &e.to_string());
                return;
            }
            if blocked {
                let reason = format!(
                    "request {prop_id} was blocked by the authorized scope; review the run, \
                     then resume or stop it"
                );
                end_run_if_active(&mut project, run_id, RunStatus::Paused, &reason);
                return;
            }
        }
    }
}

pub(super) fn takeover_run(ctx: &Ctx, pid: &str, run_id: &str, body: &Value) -> Reply {
    let reason = opt_text(body, "reason")?;
    let mut project = open_project(ctx, pid)?;
    let run = project.takeover_agent_run(run_id, reason)?;
    if let Some(active) = ctx.active_runs.borrow_mut().remove(run_id) {
        active.handle.abort();
    }
    Ok(json_response(&run_json(&run, false)))
}

pub(super) fn stop_run(ctx: &Ctx, pid: &str, run_id: &str, body: &Value) -> Reply {
    let reason = opt_text(body, "reason")?;
    let mut project = open_project(ctx, pid)?;
    let run = project.stop_agent_run(run_id, reason)?;
    if let Some(active) = ctx.active_runs.borrow_mut().remove(run_id) {
        active.handle.abort();
    }
    Ok(json_response(&run_json(&run, false)))
}
