//! M2 acceptance: with AI switched off (autonomy `manual`) or the outbound
//! level `strict`, no project data reaches an external model. A listener
//! stands in for the model endpoints and counts every connection; the audit
//! log must show each attempt as a denial with nothing sent.

mod common;

use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use common::{NUCLEI_LOG4J, TempData, docx, p};
use tandem_project::{AuditStatus, OutboundDecision};

const SENTINEL: &str = "ACCEPTANCE-SENTINEL-7f3a";

/// Counts connections to a loopback port; each one is closed at once, so a
/// client that does connect fails instead of waiting.
struct Watch {
    addr: String,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: JoinHandle<()>,
}

impl Watch {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (h, s) = (hits.clone(), stop.clone());
        let handle = thread::spawn(move || {
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        h.fetch_add(1, Ordering::SeqCst);
                        drop(stream);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if s.load(Ordering::SeqCst) {
                            break;
                        }
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("accept failed: {e}"),
                }
            }
        });
        Self {
            addr,
            hits,
            stop,
            handle,
        }
    }

    /// Connections seen so far, after draining any still queued.
    fn finish(self) -> usize {
        self.stop.store(true, Ordering::SeqCst);
        self.handle.join().unwrap();
        self.hits.load(Ordering::SeqCst)
    }
}

/// Project `t` with an imported finding, an external OpenAI-style service
/// `cloud` (with a stored key) and a local Ollama service `lab`, both
/// pointing at `watch`.
fn project(data: &TempData, watch: &Watch) {
    data.ok(&["project", "new", "t"]);
    data.ok(&["rule", "add", "-p", "t", "allow", "domain", "example.com"]);
    let nuclei = data.write("nuclei.jsonl", NUCLEI_LOG4J.as_bytes());
    data.ok(&["import", "-p", "t", "nuclei", &nuclei]);
    let cloud = format!("https://{}/v1", watch.addr);
    let lab = format!("http://{}/", watch.addr);
    for (name, endpoint, locality, protocol) in [
        ("cloud", cloud.as_str(), "external", "openai"),
        ("lab", lab.as_str(), "local", "ollama"),
    ] {
        data.ok(&[
            "outbound",
            "service",
            "add",
            "-p",
            "t",
            name,
            endpoint,
            "--locality",
            locality,
            "--protocol",
            protocol,
        ]);
    }
    data.ok_input(
        &["outbound", "service", "set-key", "-p", "t", "cloud"],
        "sk-acceptance-111\n",
    );
}

/// Every command that sends project data to a model, aimed at `service`.
fn ai_commands(data: &TempData, service: &str) -> Vec<Result<String, String>> {
    let user = data.write("user.txt", format!("look at {SENTINEL}").as_bytes());
    let sample = data.write("sample.docx", &docx(&p(SENTINEL)));
    let out = data.path().join("learned.docx").display().to_string();
    let common = ["-p", "t", "--service", service, "--model", "m-1"];
    let approve = ["--approve", "reviewed"];
    let mut send = vec!["outbound", "send"];
    send.extend(common);
    send.extend(approve);
    send.push(&user);
    let question = format!("is {SENTINEL} exploitable?");
    let mut ask = vec!["agent", "ask"];
    ask.extend(common);
    ask.extend(approve);
    ask.push(&question);
    let mut learn = vec!["report", "learn", "--sample", &sample, "--out", &out];
    learn.extend(common);
    learn.extend(approve);
    let results = [send, ask, learn].iter().map(|a| data.run(a)).collect();
    assert!(
        !std::path::Path::new(&out).exists(),
        "a refused report learn must not write a template"
    );
    results
}

fn audit_log(data: &TempData) -> String {
    let id = data.project().info().unwrap().id;
    std::fs::read_to_string(data.path().join("projects").join(id).join("audit.jsonl")).unwrap()
}

/// Outbound decisions in the audit log: (service, decision, bytes sent).
fn audited_decisions(log: &str) -> Vec<(String, String, u64)> {
    log.lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .filter(|e| e["event"] == "outbound.decided")
        .map(|e| {
            let d = &e["data"];
            (
                d["service"].as_str().unwrap().to_owned(),
                d["decision"].as_str().unwrap().to_owned(),
                d["bytes_sent"].as_u64().unwrap(),
            )
        })
        .collect()
}

/// Every attempt is a recorded denial: nothing sent, no text in the log,
/// the log intact.
fn assert_all_denied(data: &TempData, attempts: usize) {
    let records = data.project().outbound_records().unwrap();
    assert_eq!(records.len(), attempts, "{records:?}");
    for r in &records {
        assert_eq!(r.decision, OutboundDecision::Denied, "{r:?}");
        assert_eq!(r.bytes_sent, 0, "{r:?}");
    }
    let log = audit_log(data);
    let decisions = audited_decisions(&log);
    assert_eq!(decisions.len(), attempts, "{log}");
    assert!(
        decisions.iter().all(|(_, d, b)| d == "denied" && *b == 0),
        "{decisions:?}"
    );
    assert!(!log.contains(SENTINEL), "message text leaked into the log");
    assert!(!log.contains("sk-acceptance-111"), "API key in the log");
    assert!(matches!(
        data.project().verify_audit().unwrap(),
        AuditStatus::Intact { .. }
    ));
}

#[test]
fn with_ai_off_no_model_is_contacted_and_m1_still_works() {
    let data = TempData::new();
    let watch = Watch::new();
    project(&data, &watch);
    let status = data.ok(&["outbound", "status", "-p", "t"]);
    assert!(status.contains("manual"), "AI is off by default: {status}");

    for service in ["cloud", "lab"] {
        for result in ai_commands(&data, service) {
            let err = result.expect_err("manual must refuse");
            assert!(err.contains("manual"), "{err}");
        }
    }

    // M1 work with services configured but AI off.
    let obs = data.project().observations().unwrap();
    data.ok(&["obs", "promote", "-p", "t", &obs[0].id, "--reason", "复现"]);
    let finding = data.project().findings().unwrap().remove(0);
    data.ok(&[
        "finding",
        "status",
        "-p",
        "t",
        &finding.id,
        "confirmed",
        "--reason",
        "人工确认",
    ]);
    let template = data.write(
        "template.docx",
        &docx(&[p("{{#each findings}}"), p("{{title}}"), p("{{/each}}")].concat()),
    );
    let report = data.path().join("report.docx").display().to_string();
    data.ok(&[
        "report",
        "-p",
        "t",
        "--template",
        &template,
        "--out",
        &report,
    ]);
    let xml = common::document_xml(&std::fs::read(&report).unwrap());
    assert!(xml.contains("Apache Log4j2 RCE"), "{xml}");

    assert_eq!(watch.finish(), 0, "a model endpoint was contacted");
    let records = data.project().outbound_records().unwrap();
    assert!(
        records
            .iter()
            .all(|r| r.decision == OutboundDecision::Denied && r.bytes_sent == 0),
        "{records:?}"
    );
    assert!(audit_log(&data).lines().count() > 0);
    assert!(!audit_log(&data).contains(SENTINEL));
}

#[test]
fn strict_sends_nothing_to_external_models_and_audits_each_denial() {
    let data = TempData::new();
    let watch = Watch::new();
    project(&data, &watch);
    data.ok(&["project", "autonomy", "-p", "t", "copilot"]);
    data.ok(&["outbound", "level", "-p", "t", "strict"]);

    for result in ai_commands(&data, "cloud") {
        let err = result.expect_err("strict must refuse external services");
        assert!(err.contains("denied") && err.contains("strict"), "{err}");
    }
    assert_all_denied(&data, 3);
    assert_eq!(
        watch.finish(),
        0,
        "an external model endpoint was contacted"
    );
}

#[test]
fn the_watch_sees_a_release_once_strict_is_lifted() {
    // Control: the same setup at the controlled level does connect, so a
    // zero count above means nothing was sent rather than a blind watch.
    let data = TempData::new();
    let watch = Watch::new();
    project(&data, &watch);
    data.ok(&["project", "autonomy", "-p", "t", "copilot"]);
    let user = data.write("user.txt", b"hello");
    let err = data
        .run(&[
            "outbound",
            "send",
            "-p",
            "t",
            "--service",
            "cloud",
            "--model",
            "m-1",
            "--approve",
            "reviewed",
            &user,
        ])
        .unwrap_err();
    assert!(err.contains("model call failed"), "{err}");
    assert!(watch.finish() >= 1, "the watch missed a connection");
    let log = audit_log(&data);
    let decisions = audited_decisions(&log);
    assert_eq!(decisions.len(), 1, "{log}");
    assert_eq!(decisions[0].0, "cloud");
    assert_ne!(decisions[0].1, "denied");
    assert!(decisions[0].2 > 0);
}
