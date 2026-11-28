//! Report template tier 1 (design §12 M1): fills a Word template the user marked
//! up with placeholders. Field names are a user-facing contract documented in
//! `docs/report-template.md`; every documented field is always present (null
//! when empty) so a template never fails on a finding that lacks a value.
//!
//! Only findings a person has confirmed are reported (design §10.2).

mod html;
mod learn;

pub use html::render_html;
pub use learn::{
    STATUS_PROPERTY, accept_template, draft_template, example_report, is_draft, learn_messages,
    parse_edits,
};

use std::cmp::Reverse;
use std::collections::HashMap;

use serde_json::{Map, Value, json};
use tandem_docx::{Image, Images};
use tandem_project::{
    BodyRef, Evidence, EvidenceKind, Exchange, Finding, FindingStatus, Project, Scenario, Severity,
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Project(#[from] tandem_project::Error),
    #[error("report template: {0}")]
    Render(#[from] tandem_docx::RenderError),
    #[error("report template: {0}")]
    Edit(#[from] tandem_docx::EditError),
    #[error("report template learning: {0}")]
    Learn(String),
    #[error("the template is a draft; review it, then run `tandemsec report accept`")]
    DraftTemplate,
    #[error("the template is not a draft")]
    NotDraft,
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Template data plus the screenshots it refers to by key.
#[derive(Debug, Clone)]
pub struct Report {
    pub data: Value,
    pub images: Images,
}

/// Statuses a person has settled; triage, review and rejected findings stay out.
const REPORTED: [FindingStatus; 3] = [
    FindingStatus::Confirmed,
    FindingStatus::Fixed,
    FindingStatus::PendingRetest,
];

/// Bytes of a body or tool output shown in the report; the rest is noted, not printed.
const TEXT_LIMIT: usize = 4096;

pub fn render_report(project: &Project, template: &[u8], report_date: &str) -> Result<Vec<u8>> {
    if learn::is_draft(template)? {
        return Err(Error::DraftTemplate);
    }
    let report = report_data(project, report_date)?;
    Ok(tandem_docx::render(template, &report.data, &report.images)?)
}

pub fn report_data(project: &Project, report_date: &str) -> Result<Report> {
    let info = project.info()?;
    let assets: HashMap<String, String> = project
        .assets()?
        .into_iter()
        .map(|a| (a.id, a.value))
        .collect();

    let mut findings: Vec<Finding> = project
        .findings()?
        .into_iter()
        .filter(|f| REPORTED.contains(&f.status))
        .collect();
    findings.sort_by_key(|f| {
        (
            Reverse(severity_rank(f.severity)),
            f.created_at,
            f.id.clone(),
        )
    });

    let mut images = Images::default();
    let mut counts = [0u64; 5];
    let mut list = Vec::with_capacity(findings.len());
    for (i, f) in findings.iter().enumerate() {
        counts[severity_rank(f.severity)] += 1;
        let evidence = project
            .finding_evidence(&f.id)?
            .iter()
            .enumerate()
            .map(|(j, e)| evidence_value(project, j + 1, e, &mut images))
            .collect::<Result<Vec<_>>>()?;
        // Code locations get their own report fields in M3-E.
        let loc = f.location.as_ref().and_then(|l| l.as_http());
        list.push(json!({
            "no": i + 1,
            "id": f.id,
            "title": f.title,
            "severity": f.severity.as_str(),
            "severity_label": severity_label(f.severity),
            "status": f.status.as_str(),
            "status_label": status_label(f.status),
            "vuln_class": f.vuln_class,
            "asset": f.asset_id.as_ref().and_then(|id| assets.get(id)),
            "url": loc.map(|l| &l.url),
            "method": loc.and_then(|l| l.method.as_ref()),
            "parameter": loc.and_then(|l| l.parameter.as_ref()),
            "description": f.description,
            "remediation": f.remediation,
            "evidence": evidence,
        }));
    }

    let [info_n, low, medium, high, critical] = counts;
    let data = json!({
        "report_date": report_date,
        "project": {
            "id": info.id,
            "name": info.name,
            "scenario": info.scenario.as_str(),
            "scenario_label": scenario_label(info.scenario),
        },
        "summary": {
            "total": findings.len(),
            "critical": critical,
            "high": high,
            "medium": medium,
            "low": low,
            "info": info_n,
        },
        "findings": list,
    });
    Ok(Report { data, images })
}

fn evidence_value(
    project: &Project,
    no: usize,
    e: &Evidence,
    images: &mut Images,
) -> Result<Value> {
    let mut v = Map::new();
    v.insert("no".into(), json!(no));
    v.insert("kind".into(), json!(e.kind.as_str()));
    v.insert("caption".into(), json!(e.caption));
    let (mut image, mut text, mut request, mut response) = (None, None, None, None);
    match (e.kind, &e.http_exchange_id, &e.blob_sha256) {
        (EvidenceKind::HttpExchange, Some(id), _) => {
            let ex = project.exchange(id)?;
            request = Some(request_text(project, &ex)?);
            response = response_text(project, &ex)?;
        }
        (EvidenceKind::Screenshot, _, Some(sha)) => {
            match Image::from_bytes(project.read_blob(sha)?) {
                Ok(img) => {
                    let key = format!("evidence-{}", e.id);
                    images.insert(key.clone(), img);
                    image = Some(key);
                }
                Err(_) => text = Some("[截图格式不受支持，仅支持 PNG 与 JPEG]".to_owned()),
            }
        }
        (_, _, Some(sha)) => {
            let bytes = project.read_blob(sha)?;
            text = Some(body_text(&bytes, len_u64(bytes.len())));
        }
        _ => {}
    }
    v.insert("image".into(), json!(image));
    v.insert("text".into(), json!(text));
    v.insert("request".into(), json!(request));
    v.insert("response".into(), json!(response));
    Ok(Value::Object(v))
}

fn request_text(project: &Project, ex: &Exchange) -> Result<String> {
    let mut s = format!("{} {} {}", ex.method, ex.url, ex.http_version);
    push_headers(&mut s, &ex.request_headers);
    push_body(project, &mut s, ex.request_body.as_ref())?;
    Ok(s)
}

fn response_text(project: &Project, ex: &Exchange) -> Result<Option<String>> {
    let Some(status) = ex.status else {
        return Ok(ex.error.as_ref().map(|e| format!("[请求失败：{e}]")));
    };
    let mut s = format!("{} {status}", ex.http_version);
    if let Some(headers) = &ex.response_headers {
        push_headers(&mut s, headers);
    }
    push_body(project, &mut s, ex.response_body.as_ref())?;
    Ok(Some(s))
}

fn push_headers(s: &mut String, headers: &[(String, String)]) {
    for (name, value) in headers {
        s.push('\n');
        s.push_str(name);
        s.push_str(": ");
        s.push_str(value);
    }
}

fn push_body(project: &Project, s: &mut String, body: Option<&BodyRef>) -> Result<()> {
    let Some(body) = body.filter(|b| b.size > 0) else {
        return Ok(());
    };
    s.push_str("\n\n");
    match &body.sha256 {
        Some(sha) => s.push_str(&body_text(&project.read_blob(sha)?, body.size)),
        None => s.push_str(&format!("[正文未保存，{} 字节]", body.size)),
    }
    Ok(())
}

/// Shows at most `TEXT_LIMIT` bytes of text; binary content is only described.
fn body_text(bytes: &[u8], total: u64) -> String {
    let head = &bytes[..bytes.len().min(TEXT_LIMIT)];
    if head.contains(&0) {
        return format!("[二进制内容，{total} 字节]");
    }
    let mut text = match std::str::from_utf8(head) {
        Ok(s) => s.to_owned(),
        // A character cut at the limit is dropped rather than shown as U+FFFD.
        Err(e) if e.error_len().is_none() => {
            String::from_utf8_lossy(&head[..e.valid_up_to()]).into_owned()
        }
        Err(_) => String::from_utf8_lossy(head).into_owned(),
    };
    if len_u64(head.len()) < total {
        text.push_str(&format!("\n[已截断，共 {total} 字节]"));
    }
    text
}

fn len_u64(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

/// Index into the summary counts, lowest severity first.
fn severity_rank(s: Severity) -> usize {
    match s {
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}

fn severity_label(s: Severity) -> &'static str {
    match s {
        Severity::Info => "信息",
        Severity::Low => "低危",
        Severity::Medium => "中危",
        Severity::High => "高危",
        Severity::Critical => "严重",
    }
}

fn status_label(s: FindingStatus) -> &'static str {
    match s {
        FindingStatus::Triage => "待分析",
        FindingStatus::PendingReview => "待复核",
        FindingStatus::Confirmed => "已确认",
        FindingStatus::FalsePositive => "误报",
        FindingStatus::NotApplicable => "不适用",
        FindingStatus::InsufficientEvidence => "证据不足",
        FindingStatus::Fixed => "已修复",
        FindingStatus::PendingRetest => "待重新验证",
    }
}

fn scenario_label(s: Scenario) -> &'static str {
    match s {
        Scenario::Pentest => "渗透测试",
        Scenario::Src => "SRC 安全研究",
        Scenario::Whitebox => "白盒代码审计",
        Scenario::Research => "安全研究",
    }
}
