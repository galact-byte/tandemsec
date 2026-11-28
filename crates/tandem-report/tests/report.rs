mod common;

use common::{document_xml, docx, p};

use serde_json::{Value, json};
use tandem_project::{
    Actor, Confidence, EvidenceKind, ExchangeSource, FindingField, FindingStatus, HttpLocation,
    NewBody, NewEvidence, NewExchange, NewObservation, NewProject, Project, Scenario, Severity,
    Workspace,
};
use tandem_report::{Error, render_html, render_report, report_data};

/// Workspace under the system temp dir, removed on drop. Declare before any `Project`.
struct TempRoot(std::path::PathBuf);

impl TempRoot {
    fn new() -> Self {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "tandem-report-test-{}-{nanos}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn project(&self) -> Project {
        Workspace::open(&self.0)
            .unwrap()
            .create_project(&NewProject {
                name: "靶场演练".into(),
                scenario: Scenario::Pentest,
                outbound_level: None,
            })
            .unwrap()
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fake_png(width: u32, height: u32) -> Vec<u8> {
    let mut v = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13];
    v.extend_from_slice(b"IHDR");
    v.extend_from_slice(&width.to_be_bytes());
    v.extend_from_slice(&height.to_be_bytes());
    v.extend_from_slice(&[8, 2, 0, 0, 0, 0, 0, 0, 0]);
    v
}

fn exchange(p: &mut Project) -> String {
    p.record_exchange(NewExchange {
        source: ExchangeSource::Proxy,
        started_at: 1_800_000_000_000,
        duration_ms: Some(5),
        client_addr: None,
        method: "GET".into(),
        url: "https://shop.example.com/search?q=%3Cscript%3E".into(),
        http_version: "HTTP/1.1".into(),
        request_headers: vec![("host".into(), "shop.example.com".into())],
        request_body: None,
        status: Some(200),
        response_headers: Some(vec![("content-type".into(), "text/html".into())]),
        response_body: Some(NewBody {
            bytes: b"<p><script></p>".to_vec(),
            original_size: 15,
        }),
        error: None,
        origin: Actor::Tool,
        origin_detail: Some("tandem-proxy".into()),
    })
    .unwrap()
    .id
}

fn observation(
    title: &str,
    class: &str,
    severity: Severity,
    evidence: Vec<NewEvidence>,
) -> NewObservation {
    NewObservation {
        title: title.into(),
        asset_id: None,
        vuln_class: Some(class.into()),
        location: Some(
            HttpLocation {
                url: format!("https://shop.example.com/{class}"),
                method: Some("GET".into()),
                parameter: Some("q".into()),
                http_exchange_id: None,
            }
            .into(),
        ),
        severity: Some(severity),
        confidence: Some(Confidence::High),
        detail: Some("detail".into()),
        evidence,
        origin: Actor::Tool,
        origin_detail: Some("nuclei 3.4.0".into()),
    }
}

/// Adds an observation, promotes it and sets the finding status; returns the finding id.
fn finding(p: &mut Project, obs: NewObservation, status: FindingStatus) -> String {
    let added = p.add_observation(obs).unwrap();
    let id = p
        .promote_observations(&[added.id.as_str()], "reviewed")
        .unwrap()
        .remove(0);
    if status != FindingStatus::Triage {
        p.set_finding_status(&id, status, Actor::Human, "checked by hand")
            .unwrap();
    }
    id
}

fn findings(data: &Value) -> &Vec<Value> {
    data["findings"].as_array().unwrap()
}

#[test]
fn only_human_confirmed_findings_are_reported_most_severe_first() {
    let root = TempRoot::new();
    let mut p = root.project();
    finding(
        &mut p,
        observation("低危", "CWE-200", Severity::Low, vec![]),
        FindingStatus::Confirmed,
    );
    finding(
        &mut p,
        observation("严重", "CWE-89", Severity::Critical, vec![]),
        FindingStatus::Fixed,
    );
    finding(
        &mut p,
        observation("待复核", "CWE-79", Severity::High, vec![]),
        FindingStatus::PendingReview,
    );
    finding(
        &mut p,
        observation("误报", "CWE-22", Severity::High, vec![]),
        FindingStatus::FalsePositive,
    );
    finding(
        &mut p,
        observation("复测", "CWE-352", Severity::Medium, vec![]),
        FindingStatus::PendingRetest,
    );
    finding(
        &mut p,
        observation("待分析", "CWE-601", Severity::High, vec![]),
        FindingStatus::Triage,
    );

    let report = report_data(&p, "2026-11-26").unwrap();
    let titles: Vec<&str> = findings(&report.data)
        .iter()
        .map(|f| f["title"].as_str().unwrap())
        .collect();
    assert_eq!(titles, ["严重", "复测", "低危"]);
    let numbers: Vec<u64> = findings(&report.data)
        .iter()
        .map(|f| f["no"].as_u64().unwrap())
        .collect();
    assert_eq!(numbers, [1, 2, 3]);
    assert_eq!(
        report.data["summary"],
        json!({"total": 3, "critical": 1, "high": 0, "medium": 1, "low": 1, "info": 0})
    );
}

#[test]
fn project_and_finding_fields_use_fixed_names_and_labels() {
    let root = TempRoot::new();
    let mut p = root.project();
    let id = finding(
        &mut p,
        observation("SQL 注入", "CWE-89", Severity::High, vec![]),
        FindingStatus::Confirmed,
    );
    p.update_finding(
        &id,
        FindingField::Remediation,
        "使用参数化查询",
        Actor::Human,
        None,
    )
    .unwrap();

    let report = report_data(&p, "2026-11-26").unwrap();
    assert_eq!(report.data["report_date"], "2026-11-26");
    assert_eq!(report.data["project"]["name"], "靶场演练");
    assert_eq!(report.data["project"]["scenario"], "pentest");
    assert_eq!(report.data["project"]["scenario_label"], "渗透测试");

    let f = &findings(&report.data)[0];
    assert_eq!(f["id"], id.as_str());
    assert_eq!(f["severity"], "high");
    assert_eq!(f["severity_label"], "高危");
    assert_eq!(f["status"], "confirmed");
    assert_eq!(f["status_label"], "已确认");
    assert_eq!(f["vuln_class"], "CWE-89");
    assert_eq!(f["url"], "https://shop.example.com/CWE-89");
    assert_eq!(f["method"], "GET");
    assert_eq!(f["parameter"], "q");
    assert_eq!(f["remediation"], "使用参数化查询");
    // Absent values are present as null so templates never hit a missing field.
    assert!(f.as_object().unwrap().contains_key("asset"));
    assert_eq!(f["asset"], Value::Null);
}

#[test]
fn exchange_evidence_is_rendered_as_request_and_response_text() {
    let root = TempRoot::new();
    let mut p = root.project();
    let ex = exchange(&mut p);
    let ev = vec![NewEvidence::Exchange {
        http_exchange_id: ex,
        caption: Some("回显".into()),
    }];
    finding(
        &mut p,
        observation("XSS", "CWE-79", Severity::Medium, ev),
        FindingStatus::Confirmed,
    );

    let report = report_data(&p, "2026-11-26").unwrap();
    let evidence = findings(&report.data)[0]["evidence"].as_array().unwrap();
    assert_eq!(evidence.len(), 1);
    let e = &evidence[0];
    assert_eq!(e["no"], 1);
    assert_eq!(e["kind"], "http_exchange");
    assert_eq!(e["caption"], "回显");
    assert_eq!(e["image"], Value::Null);
    assert_eq!(
        e["request"],
        "GET https://shop.example.com/search?q=%3Cscript%3E HTTP/1.1\nhost: shop.example.com"
    );
    assert_eq!(
        e["response"],
        "HTTP/1.1 200\ncontent-type: text/html\n\n<p><script></p>"
    );
}

#[test]
fn screenshot_evidence_becomes_an_image_and_tool_output_text() {
    let root = TempRoot::new();
    let mut p = root.project();
    let ev = vec![
        NewEvidence::Content {
            kind: EvidenceKind::Screenshot,
            bytes: fake_png(640, 480),
            media_type: Some("image/png".into()),
            caption: Some("弹窗".into()),
        },
        NewEvidence::Content {
            kind: EvidenceKind::ToolOutput,
            bytes: b"{\"template-id\":\"xss\"}".to_vec(),
            media_type: None,
            caption: None,
        },
    ];
    finding(
        &mut p,
        observation("XSS", "CWE-79", Severity::Medium, ev),
        FindingStatus::Confirmed,
    );

    let report = report_data(&p, "2026-11-26").unwrap();
    let evidence = findings(&report.data)[0]["evidence"].as_array().unwrap();
    let key = evidence[0]["image"].as_str().unwrap();
    assert!(report.images.get(key).is_some(), "image {key} not supplied");
    assert_eq!(evidence[0]["text"], Value::Null);
    assert_eq!(evidence[1]["kind"], "tool_output");
    assert_eq!(evidence[1]["image"], Value::Null);
    assert_eq!(evidence[1]["text"], "{\"template-id\":\"xss\"}");
}

#[test]
fn long_or_binary_bodies_are_cut_for_the_report() {
    let root = TempRoot::new();
    let mut p = root.project();
    let ev = vec![
        NewEvidence::Content {
            kind: EvidenceKind::ToolOutput,
            bytes: vec![b'a'; 10_000],
            media_type: None,
            caption: None,
        },
        NewEvidence::Content {
            kind: EvidenceKind::File,
            bytes: vec![0, 1, 2, 3],
            media_type: None,
            caption: None,
        },
    ];
    finding(
        &mut p,
        observation("XSS", "CWE-79", Severity::Medium, ev),
        FindingStatus::Confirmed,
    );

    let report = report_data(&p, "2026-11-26").unwrap();
    let evidence = findings(&report.data)[0]["evidence"].as_array().unwrap();
    let text = evidence[0]["text"].as_str().unwrap();
    assert!(text.starts_with(&"a".repeat(4096)));
    assert!(text.ends_with("[已截断，共 10000 字节]"), "{text}");
    assert_eq!(evidence[1]["text"], "[二进制内容，4 字节]");
}

// ------------------------------------------------------------------ rendering

#[test]
fn renders_a_template_with_findings_and_screenshots() {
    let root = TempRoot::new();
    let mut p_ = root.project();
    let ev = vec![NewEvidence::Content {
        kind: EvidenceKind::Screenshot,
        bytes: fake_png(64, 32),
        media_type: Some("image/png".into()),
        caption: Some("弹窗".into()),
    }];
    finding(
        &mut p_,
        observation("反射型 XSS", "CWE-79", Severity::Medium, ev),
        FindingStatus::Confirmed,
    );

    let body = [
        p("{{project.name}} 报告日期 {{report_date}} 共 {{summary.total}} 项"),
        p("{{#each findings}}"),
        p("{{no}}. {{title}}（{{severity_label}}）"),
        p("{{#each evidence}}"),
        p("{{#if image}}"),
        p("{{%image}}"),
        p("{{/if}}"),
        p("{{caption}}"),
        p("{{/each}}"),
        p("{{/each}}"),
    ]
    .concat();
    let out = render_report(&p_, &docx(&body), "2026-11-26").unwrap();
    let xml = document_xml(&out);
    assert!(
        xml.contains("靶场演练 报告日期 2026-11-26 共 1 项"),
        "{xml}"
    );
    assert!(xml.contains("1. 反射型 XSS（中危）"), "{xml}");
    assert!(xml.contains("<w:drawing>"), "{xml}");
    assert!(xml.contains("弹窗"), "{xml}");
}

#[test]
fn unknown_template_fields_are_reported_not_silently_blank() {
    let root = TempRoot::new();
    let p_ = root.project();
    let err = render_report(&p_, &docx(&p("{{project.owner}}")), "2026-11-26").unwrap_err();
    assert!(matches!(err, Error::Render(_)), "{err:?}");
    assert!(err.to_string().contains("project.owner"), "{err}");
}

/// Field paths of `v`; a list contributes the paths of its first item.
fn paths(v: &Value, prefix: &str, out: &mut Vec<String>) {
    match v {
        Value::Object(map) => {
            for (k, v) in map {
                let path = format!("{prefix}{k}");
                out.push(path.clone());
                paths(v, &format!("{path}."), out);
            }
        }
        Value::Array(items) => {
            if let Some(first) = items.first() {
                paths(first, prefix, out);
            }
        }
        _ => {}
    }
}

#[test]
fn the_example_data_has_exactly_the_fields_a_real_report_has() {
    let root = TempRoot::new();
    let mut p_ = root.project();
    let ev = vec![NewEvidence::Content {
        kind: EvidenceKind::Screenshot,
        bytes: fake_png(4, 4),
        media_type: Some("image/png".into()),
        caption: Some("弹窗".into()),
    }];
    finding(
        &mut p_,
        observation("反射型 XSS", "CWE-79", Severity::Medium, ev),
        FindingStatus::Confirmed,
    );
    let (mut real, mut example) = (Vec::new(), Vec::new());
    paths(&report_data(&p_, "2026-11-26").unwrap().data, "", &mut real);
    paths(&tandem_report::example_report().data, "", &mut example);
    real.sort();
    example.sort();
    assert_eq!(example, real);
}

#[test]
fn html_report_embeds_screenshots_and_escapes_target_content() {
    let root = TempRoot::new();
    let mut p = root.project();
    let ex = exchange(&mut p);
    let ev = vec![
        NewEvidence::Exchange {
            http_exchange_id: ex,
            caption: Some("回显".into()),
        },
        NewEvidence::Content {
            kind: EvidenceKind::Screenshot,
            bytes: fake_png(64, 32),
            media_type: Some("image/png".into()),
            caption: Some("弹窗".into()),
        },
    ];
    finding(
        &mut p,
        observation("<img src=x onerror=alert(1)>", "CWE-79", Severity::High, ev),
        FindingStatus::Confirmed,
    );
    finding(
        &mut p,
        observation("待复核项", "CWE-89", Severity::Critical, vec![]),
        FindingStatus::PendingReview,
    );

    let html = render_html(&p, "2026-11-26").unwrap();
    assert!(html.starts_with("<!doctype html>"), "{html}");
    assert!(html.contains("靶场演练 安全测试报告"), "{html}");
    assert!(html.contains("2026-11-26"), "{html}");
    assert!(html.contains("高危"), "{html}");
    assert!(html.contains("data:image/png;base64,"), "{html}");
    assert!(html.contains("弹窗"), "{html}");
    // Target content and finding text are data, never markup.
    assert!(html.contains("&lt;p&gt;&lt;script&gt;&lt;/p&gt;"), "{html}");
    assert!(!html.contains("<script"), "{html}");
    assert!(!html.contains("<img src=x"), "{html}");
    assert!(html.contains("default-src 'none'"), "{html}");
    assert!(!html.contains("待复核项"), "{html}");
}

#[test]
fn html_report_without_findings_says_so() {
    let root = TempRoot::new();
    let p = root.project();
    let html = render_html(&p, "2026-11-26").unwrap();
    assert!(html.contains("没有已确认的问题"), "{html}");
}

#[test]
fn a_draft_template_is_refused_until_accepted() {
    let root = TempRoot::new();
    let p_ = root.project();
    let draft = tandem_docx::set_custom_property(
        &docx(&p("{{project.name}}")),
        tandem_report::STATUS_PROPERTY,
        Some("draft"),
    )
    .unwrap();
    let err = render_report(&p_, &draft, "2026-11-26").unwrap_err();
    assert!(matches!(err, Error::DraftTemplate), "{err:?}");
    assert!(err.to_string().contains("report accept"), "{err}");

    let accepted = tandem_report::accept_template(&draft).unwrap();
    let xml = document_xml(&render_report(&p_, &accepted, "2026-11-26").unwrap());
    assert!(xml.contains("靶场演练"), "{xml}");
}
