mod common;

use std::thread::JoinHandle;

use common::{TempData, document_xml, docx, p, serve_once};

/// An Ollama endpoint answering one chat call with `content`.
fn fake_ollama(content: &str) -> (String, JoinHandle<String>) {
    let body = serde_json::json!({
        "model": "m-1",
        "message": {"role": "assistant", "content": content},
        "done": true,
        "done_reason": "stop",
    })
    .to_string();
    let (addr, handle) = serve_once("application/json", body);
    (format!("http://{addr}/"), handle)
}

/// Copilot project `t` with a local Ollama service `lab` at `endpoint`.
fn project(data: &TempData, endpoint: &str) {
    data.ok(&["project", "new", "t"]);
    data.ok(&["project", "autonomy", "-p", "t", "copilot"]);
    data.ok(&[
        "outbound",
        "service",
        "add",
        "-p",
        "t",
        "lab",
        endpoint,
        "--locality",
        "local",
        "--protocol",
        "ollama",
    ]);
}

fn sample(data: &TempData) -> String {
    data.write(
        "sample.docx",
        &docx(
            &[
                p("靶场演练 渗透测试报告"),
                p("反射型 XSS 中危"),
                p("SQL 注入 高危"),
            ]
            .concat(),
        ),
    )
}

const GOOD: &str = r#"```json
{"edits": [
  {"op": "replace", "at": "p0", "find": "靶场演练", "with": "{{project.name}}"},
  {"op": "replace", "at": "p1", "find": "反射型 XSS", "with": "{{title}}"},
  {"op": "replace", "at": "p1", "find": "中危", "with": "{{severity_label}}"},
  {"op": "wrap_paragraphs", "first": "p1", "last": "p1", "open": "{{#each findings}}", "close": "{{/each}}"},
  {"op": "remove", "first": "p2", "last": "p2"}
]}
```"#;

fn learn(data: &TempData, sample: &str, out: &str, extra: &[&str]) -> Result<String, String> {
    let mut args = vec![
        "report",
        "learn",
        "-p",
        "t",
        "--sample",
        sample,
        "--out",
        out,
        "--service",
        "lab",
        "--model",
        "m-1",
    ];
    args.extend_from_slice(extra);
    data.run(&args)
}

fn render(data: &TempData, template: &str, out: &str) -> Result<String, String> {
    data.run(&[
        "report",
        "-p",
        "t",
        "--template",
        template,
        "--out",
        out,
        "--date",
        "2026-11-27",
        "--force",
    ])
}

#[test]
fn learn_sends_the_outline_and_writes_a_draft_that_must_be_accepted() {
    let data = TempData::new();
    let (endpoint, server) = fake_ollama(GOOD);
    project(&data, &endpoint);
    let sample = sample(&data);
    let draft = data.path().join("draft.docx").display().to_string();

    let shown = learn(&data, &sample, &draft, &[]).unwrap();
    let request = server.join().unwrap();
    assert!(request.contains("p0\\t靶场演练 渗透测试报告"), "{request}");
    assert!(request.contains("project.name"), "{request}");
    assert!(shown.contains("5 edits"), "{shown}");
    assert!(shown.contains("report accept"), "{shown}");
    assert_eq!(data.project().outbound_records().unwrap().len(), 1);

    let report = data.path().join("report.docx").display().to_string();
    let err = render(&data, &draft, &report).unwrap_err();
    assert!(err.contains("draft"), "{err}");
    assert!(!std::path::Path::new(&report).exists());

    let accepted = data.ok(&["report", "accept", &draft]);
    assert!(accepted.contains("accepted"), "{accepted}");
    render(&data, &draft, &report).unwrap();
    let xml = document_xml(&std::fs::read(&report).unwrap());
    assert!(xml.contains("t 渗透测试报告"), "{xml}");
    assert!(!xml.contains("SQL 注入"), "{xml}");

    let err = data.run(&["report", "accept", &draft]).unwrap_err();
    assert!(err.contains("not a draft"), "{err}");
}

#[test]
fn an_existing_output_is_refused_before_anything_is_sent() {
    let data = TempData::new();
    // Nothing listens here; a send attempt would fail differently.
    project(&data, "http://127.0.0.1:9/");
    let sample = sample(&data);
    let draft = data.write("draft.docx", b"keep me");

    let err = learn(&data, &sample, &draft, &[]).unwrap_err();
    assert!(err.contains("exists"), "{err}");
    assert_eq!(std::fs::read(&draft).unwrap(), b"keep me");
    assert!(data.project().outbound_records().unwrap().is_empty());
}

#[test]
fn preview_shows_the_request_without_sending_or_writing() {
    let data = TempData::new();
    // Nothing listens here; a send attempt would fail.
    project(&data, "http://127.0.0.1:9/");
    let sample = sample(&data);
    let draft = data.path().join("draft.docx").display().to_string();

    let shown = learn(&data, &sample, &draft, &["--preview"]).unwrap();
    assert!(shown.contains("verdict     allowed"), "{shown}");
    assert!(shown.contains("p0	靶场演练 渗透测试报告"), "{shown}");
    assert!(!std::path::Path::new(&draft).exists());
    assert!(data.project().outbound_records().unwrap().is_empty());
}

#[test]
fn an_unusable_reply_writes_nothing() {
    let bad = [
        // Not one of the allowed edits.
        r#"{"edits": [{"op": "delete_file", "at": "p0"}]}"#,
        // A field the report data does not have.
        r#"{"edits": [{"op": "replace", "at": "p0", "find": "靶场演练", "with": "{{project.owner}}"}]}"#,
    ];
    for reply in bad {
        let data = TempData::new();
        let (endpoint, server) = fake_ollama(reply);
        project(&data, &endpoint);
        let sample = sample(&data);
        let draft = data.path().join("draft.docx").display().to_string();
        let err = learn(&data, &sample, &draft, &[]).unwrap_err();
        server.join().unwrap();
        assert!(
            err.contains("op") || err.contains("project.owner"),
            "{reply}: {err}"
        );
        assert!(!std::path::Path::new(&draft).exists(), "{reply}");
    }
}

#[test]
fn the_gateway_decides_and_a_denial_writes_nothing() {
    let data = TempData::new();
    project(&data, "http://127.0.0.1:9/");
    data.ok(&["project", "autonomy", "-p", "t", "manual"]);
    let sample = sample(&data);
    let draft = data.path().join("draft.docx").display().to_string();
    let err = learn(&data, &sample, &draft, &[]).unwrap_err();
    assert!(err.contains("denied"), "{err}");
    assert!(!std::path::Path::new(&draft).exists());
    assert_eq!(data.project().outbound_records().unwrap().len(), 1);
}

#[test]
fn accept_refuses_a_file_that_is_not_a_draft() {
    let data = TempData::new();
    let plain = data.write("plain.docx", &docx(&p("{{project.name}}")));
    let before = std::fs::read(&plain).unwrap();
    let err = data.run(&["report", "accept", &plain]).unwrap_err();
    assert!(err.contains("not a draft"), "{err}");
    assert_eq!(std::fs::read(&plain).unwrap(), before);
}
