mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::thread::JoinHandle;

use common::{TempData, serve_once};
use tandem_project::{Actor, NewAgentRun, ProposalStatus, RunLimits, RunStatus};

/// A model reply proposing `requests` (JSON objects, comma separated).
fn reply(text: &str, requests: &str) -> String {
    format!("{text}\n```json\n{{\"requests\": [{requests}], \"observations\": []}}\n```")
}

/// An Ollama endpoint answering one chat call per entry of `contents`, in
/// order; the handle returns the request bodies it saw.
fn fake_ollama(contents: Vec<String>) -> (String, JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let mut seen = Vec::new();
        for content in contents {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let mut length = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap();
                }
                if line == "\r\n" || line.is_empty() {
                    break;
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            seen.push(String::from_utf8_lossy(&body).into_owned());
            let answer = serde_json::json!({
                "model": "m-1",
                "message": {"role": "assistant", "content": content},
                "done": true,
                "done_reason": "stop",
            })
            .to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{answer}",
                answer.len()
            );
            reader.get_mut().write_all(response.as_bytes()).unwrap();
        }
        seen
    });
    (format!("http://{addr}/"), handle)
}

/// Project `t` at `level` with `rule` in scope and a local Ollama service
/// `lab` at `endpoint`.
fn project(data: &TempData, level: &str, rule: &[&str], endpoint: &str) {
    data.ok(&["project", "new", "t"]);
    let mut add = vec!["rule", "add", "-p", "t"];
    add.extend_from_slice(rule);
    data.ok(&add);
    data.ok(&["project", "autonomy", "-p", "t", level, "--reason", "lab"]);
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

fn run(data: &TempData, limits: &[&str], goal: &str) -> Result<String, String> {
    let mut args = vec![
        "agent",
        "run",
        "-p",
        "t",
        "--service",
        "lab",
        "--model",
        "m-1",
    ];
    args.extend_from_slice(limits);
    args.push(goal);
    data.run(&args)
}

fn probe(url: &str) -> String {
    format!(r#"{{"method": "GET", "url": "{url}", "why": "see the response"}}"#)
}

#[test]
fn a_run_executes_in_scope_proposals_and_succeeds_when_the_model_stops_proposing() {
    let data = TempData::new();
    let (target, target_seen) = serve_once("text/plain", "probe ok".to_owned());
    let url = format!("http://{target}/probe?q=1");
    let (endpoint, model) = fake_ollama(vec![
        reply("Probe it.", &probe(&url)),
        reply("Nothing more to try.", ""),
    ]);
    project(
        &data,
        "autonomous",
        &["allow", "host", "127.0.0.1"],
        &endpoint,
    );

    let out = run(&data, &[], "find the probe endpoint").unwrap();
    let asked = model.join().unwrap();
    let seen = target_seen.join().unwrap();
    assert!(seen.starts_with("GET /probe?q=1 "), "{seen}");
    assert!(asked[0].contains("find the probe endpoint"), "{}", asked[0]);
    assert!(
        asked[1].contains("probe ok") || asked[1].contains("200"),
        "the second turn carries the result: {}",
        asked[1]
    );

    let project = data.project();
    let runs = project.agent_runs().unwrap();
    assert_eq!(runs.len(), 1, "{runs:?}");
    let r = &runs[0];
    assert_eq!(r.status, RunStatus::Succeeded, "{r:?}");
    assert_eq!((r.turns, r.requests), (2, 1));
    assert!(out.contains(&r.id) && out.contains("succeeded"), "{out}");
    let proposals = project.agent_proposals(&r.session_id).unwrap();
    assert_eq!(proposals[0].status, ProposalStatus::Executed);
    let exchange = project
        .exchange(proposals[0].exchange_id.as_deref().unwrap())
        .unwrap();
    assert_eq!(exchange.origin, Actor::Ai);
}

#[test]
fn a_run_is_refused_below_autonomous_before_anything_is_released() {
    let data = TempData::new();
    project(
        &data,
        "copilot",
        &["allow", "host", "127.0.0.1"],
        "http://127.0.0.1:9/",
    );

    let err = run(&data, &[], "anything").unwrap_err();
    assert!(err.contains("autonomous"), "{err}");
    let project = data.project();
    assert!(project.agent_runs().unwrap().is_empty());
    assert!(project.outbound_records().unwrap().is_empty());
}

#[test]
fn a_proposal_outside_scope_is_blocked_and_hands_the_run_back() {
    let data = TempData::new();
    let (endpoint, model) = fake_ollama(vec![reply("Scan it.", &probe("http://example.com/"))]);
    project(
        &data,
        "autonomous",
        &["allow", "domain", "example.com", "--ops", "passive"],
        &endpoint,
    );

    let out = run(&data, &[], "scan example.com").unwrap();
    model.join().unwrap();
    let project = data.project();
    let r = &project.agent_runs().unwrap()[0];
    assert_eq!(r.status, RunStatus::Paused, "{r:?}");
    assert!(r.stop_reason.as_deref().unwrap().contains("scope"), "{r:?}");
    assert!(out.contains("paused"), "{out}");
    let p = &project.agent_proposals(&r.session_id).unwrap()[0];
    assert_eq!(p.status, ProposalStatus::Failed);
}

#[test]
fn a_run_stops_at_its_turn_limit() {
    let data = TempData::new();
    let (target, target_seen) = serve_once("text/plain", "ok".to_owned());
    let url = format!("http://{target}/a");
    let (endpoint, model) = fake_ollama(vec![reply("Try a.", &probe(&url))]);
    project(
        &data,
        "autonomous",
        &["allow", "host", "127.0.0.1"],
        &endpoint,
    );

    let out = run(&data, &["--max-turns", "1"], "keep going").unwrap();
    assert_eq!(model.join().unwrap().len(), 1, "no second model call");
    target_seen.join().unwrap();
    let r = &data.project().agent_runs().unwrap()[0];
    assert_eq!(r.status, RunStatus::TimedOut, "{r:?}");
    assert!(out.contains("turn limit"), "{out}");
}

#[test]
fn runs_can_be_listed_taken_over_resumed_and_stopped_from_another_terminal() {
    let data = TempData::new();
    let (endpoint, model) = fake_ollama(vec![reply("Done.", "")]);
    project(
        &data,
        "autonomous",
        &["allow", "host", "127.0.0.1"],
        &endpoint,
    );
    let started = |goal: &str| {
        data.project()
            .start_agent_run(NewAgentRun {
                goal: goal.to_owned(),
                service: "lab".to_owned(),
                model: "m-1".to_owned(),
                limits: RunLimits {
                    max_turns: 3,
                    max_requests: 3,
                    max_minutes: 5,
                },
            })
            .unwrap()
            .id
    };
    let first = started("first");
    let second = started("second");
    let third = started("third");

    let listed = data.ok(&["agent", "runs", "-p", "t"]);
    assert!(
        listed.contains(&first) && listed.contains("running"),
        "{listed}"
    );

    let out = data.ok(&[
        "agent",
        "takeover",
        "-p",
        "t",
        &first,
        "--reason",
        "look myself",
    ]);
    assert!(out.contains("paused"), "{out}");
    let out = data.ok(&["agent", "resume", "-p", "t", &first]);
    model.join().unwrap();
    assert!(out.contains("succeeded"), "{out}");

    let out = data.ok(&[
        "agent",
        "stop",
        "-p",
        "t",
        &second,
        "--reason",
        "wrong target",
    ]);
    assert!(out.contains(&second) && out.contains("cancelled"), "{out}");
    assert_eq!(
        data.project().agent_run(&third).unwrap().status,
        RunStatus::Running,
        "stopping one run leaves the others"
    );
    let out = data.ok(&["agent", "stop", "-p", "t"]);
    assert!(out.contains(&third) && !out.contains(&second), "{out}");
    let project = data.project();
    assert_eq!(
        project.agent_run(&third).unwrap().status,
        RunStatus::Cancelled
    );
    assert_eq!(
        project.agent_run(&first).unwrap().status,
        RunStatus::Succeeded
    );
    assert_eq!(
        project.agent_run(&second).unwrap().status,
        RunStatus::Cancelled
    );
    let err = data
        .run(&["agent", "resume", "-p", "t", &second])
        .unwrap_err();
    assert!(err.contains("cancelled"), "{err}");
}

#[test]
fn a_run_pauses_when_the_model_asks_for_source_code() {
    let data = TempData::new();
    data.ok(&["project", "new", "t", "--scenario", "whitebox"]);
    data.ok(&[
        "project",
        "autonomy",
        "-p",
        "t",
        "autonomous",
        "--reason",
        "lab",
    ]);
    let src = data.path().join("app-src");
    std::fs::create_dir_all(src.join("src")).unwrap();
    std::fs::write(
        src.join("src").join("Login.java"),
        "class Login {}
",
    )
    .unwrap();
    data.ok(&["repo", "import", "-p", "t", src.to_str().unwrap()]);
    let repo = data.project().repositories().unwrap()[0].id.clone();
    let (endpoint, model) = fake_ollama(vec![format!(
        "Need the class.
```json
{{\"requests\": [], \"code\": [{{\"repository\": \"{repo}\",          \"file\": \"src/Login.java\", \"line\": 1}}]}}
```"
    )]);
    data.ok(&[
        "outbound",
        "service",
        "add",
        "-p",
        "t",
        "lab",
        &endpoint,
        "--locality",
        "local",
        "--protocol",
        "ollama",
    ]);

    let out = run(&data, &[], "review login").unwrap();
    model.join().unwrap();
    let r = &data.project().agent_runs().unwrap()[0];
    assert_eq!(r.status, RunStatus::Paused, "{r:?}");
    assert!(
        r.stop_reason.as_deref().unwrap().contains("source code"),
        "{r:?}"
    );
    assert!(out.contains("agent resume"), "{out}");
}
