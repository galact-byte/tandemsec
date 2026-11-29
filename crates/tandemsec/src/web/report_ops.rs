//! Report preview, HTML / Word DOCX export, and tier-2 template learning
//! (always through the outbound gateway preview -> approval -> release path)
//! plus draft template acceptance.

use bytes::Bytes;
use http_body_util::Full;
use hyper::header::{self, HeaderValue};
use hyper::{Response, StatusCode};
use serde_json::{Value, json};
use tandem_project::{OutboundRequest, Project};

use super::copilot_ops::{ask_model_async, preview_json};
use super::{
    Ctx, Fail, Reply, b64_decode, b64_encode, json_response, open_project, opt_text, text,
    with_headers,
};
use crate::outbound::unlock;
use crate::today;

const DOCX_MIME: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";

fn report_fail(e: tandem_report::Error) -> Fail {
    match e {
        tandem_report::Error::Project(p) => p.into(),
        tandem_report::Error::DraftTemplate
        | tandem_report::Error::NotDraft
        | tandem_report::Error::Render(_)
        | tandem_report::Error::Edit(_)
        | tandem_report::Error::Learn(_) => Fail::new(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

pub(super) fn summary(project: &Project) -> Reply {
    let date = today();
    let report = tandem_report::report_data(project, &date).map_err(report_fail)?;
    let findings = report.data["findings"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let preview: Vec<Value> = findings
        .iter()
        .map(|f| {
            json!({
                "id": f["id"],
                "title": f["title"],
                "severity": f["severity"],
                "status": f["status"],
                "vuln_class": f["vuln_class"],
            })
        })
        .collect();
    Ok(json_response(&json!({
        "report_date": date,
        "counts": report.data["summary"],
        "total": findings.len(),
        "findings": preview,
    })))
}

pub(super) fn render_html(project: &Project, body: &Value) -> Reply {
    let date = match opt_text(body, "report_date")? {
        Some(d) => d.to_owned(),
        None => today(),
    };
    let html = tandem_report::render_html(project, &date).map_err(report_fail)?;
    let mut response = with_headers(Response::new(Full::new(Bytes::from(html))));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"tandemsec-report.html\""),
    );
    Ok(response)
}

pub(super) fn render_docx(project: &Project, body: &Value) -> Reply {
    let template_b64 = text(body, "template_base64")?;
    let template = b64_decode(template_b64)?;
    let date = match opt_text(body, "report_date")? {
        Some(d) => d.to_owned(),
        None => today(),
    };
    let docx = tandem_report::render_report(project, &template, &date).map_err(report_fail)?;
    docx_download(docx, "tandemsec-report.docx")
}

pub(super) async fn learn_template(ctx: &Ctx, pid: &str, body: &Value) -> Reply {
    let sample_b64 = text(body, "sample_base64")?;
    let sample = b64_decode(sample_b64)?;
    let service = text(body, "service")?.to_owned();
    let model = text(body, "model")?.to_owned();
    let confirm = body["confirm"].as_bool().unwrap_or(false);
    let approve = opt_text(body, "approve")?.map(str::to_owned);
    let confirm_sha256 = opt_text(body, "confirm_sha256")?.map(str::to_owned);

    let messages = tandem_report::learn_messages(&sample).map_err(report_fail)?;
    let mut project = open_project(ctx, pid)?;
    unlock(&mut project, ctx.keys.as_ref())
        .map_err(|e| Fail::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    if !confirm {
        let preview = project.preview_outbound(OutboundRequest {
            service,
            model,
            messages,
        })?;
        return Ok(json_response(&preview_json(&preview)));
    }

    let answer = ask_model_async(
        &mut project,
        service,
        model,
        messages,
        approve,
        confirm_sha256.as_deref(),
        ctx.keys.as_ref(),
    )
    .await?;
    let reply = project.restore_placeholders(&answer.completion.text)?;
    let edits = tandem_report::parse_edits(&reply).map_err(report_fail)?;
    let edit_count = edits.len();
    let draft = tandem_report::draft_template(&sample, &edits).map_err(report_fail)?;
    Ok(json_response(&json!({
        "decision": answer.decision,
        "record_id": answer.completion.record_id,
        "service": answer.service,
        "edit_count": edit_count,
        "input_tokens": answer.completion.input_tokens,
        "output_tokens": answer.completion.output_tokens,
        "cost_micros": answer.cost_micros,
        "draft_base64": b64_encode(&draft),
    })))
}

pub(super) fn accept_template(body: &Value) -> Reply {
    let draft_b64 = text(body, "draft_base64")?;
    let draft = b64_decode(draft_b64)?;
    let accepted = tandem_report::accept_template(&draft).map_err(report_fail)?;
    docx_download(accepted, "tandemsec-template.docx")
}

fn docx_download(bytes: Vec<u8>, filename: &str) -> Reply {
    let mut response = with_headers(Response::new(Full::new(Bytes::from(bytes))));
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(DOCX_MIME));
    if let Ok(disp) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        headers.insert(header::CONTENT_DISPOSITION, disp);
    }
    Ok(response)
}
