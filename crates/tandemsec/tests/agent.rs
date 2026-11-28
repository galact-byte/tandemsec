mod common;

use std::thread::JoinHandle;

use common::{TempData, serve_once};
use tandem_project::{Actor, ExchangeFilter, ProposalStatus};

/// A model reply with `requests` and `observations` in its JSON block.
fn reply(text: &str, requests: &str, observations: &str) -> String {
    format!(
        "{text}\n```json\n{{\"requests\": [{requests}], \"observations\": [{observations}]}}\n```"
    )
}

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

/// A copilot project `t` with `rule` in scope and a local Ollama service
/// `lab` at `endpoint`.
fn copilot(data: &TempData, rule: &[&str], endpoint: &str) {
    data.ok(&["project", "new", "t"]);
    let mut add = vec!["rule", "add", "-p", "t"];
    add.extend_from_slice(rule);
    data.ok(&add);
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

fn ask(data: &TempData, extra: &[&str], question: &str) -> Result<String, String> {
    let mut args = vec![
        "agent",
        "ask",
        "-p",
        "t",
        "--service",
        "lab",
        "--model",
        "m-1",
    ];
    args.extend_from_slice(extra);
    args.push(question);
    data.run(&args)
}

fn only_session(data: &TempData) -> String {
    let sessions = data.project().agent_sessions().unwrap();
    assert_eq!(sessions.len(), 1, "{sessions:?}");
    sessions[0].id.clone()
}

#[test]
fn ask_sends_scope_and_question_and_records_proposals_and_ai_observations() {
    let data = TempData::new();
    let content = reply(
        "Try the admin page.",
        r#"{"method": "GET", "url": "https://example.com/admin", "why": "check access"}"#,
        r#"{"title": "Server banner shown", "severity": "info", "confidence": "high",
            "url": "https://example.com/", "detail": "nginx"}"#,
    );
    let (endpoint, server) = fake_ollama(&content);
    copilot(&data, &["allow", "domain", "example.com"], &endpoint);

    let out = ask(&data, &[], "What should I look at?").unwrap();
    let seen = server.join().unwrap();
    assert!(seen.contains("What should I look at?"), "{seen}");
    assert!(seen.contains("example.com"), "the scope is sent: {seen}");
    assert!(seen.contains("untrusted-data"), "{seen}");

    let project = data.project();
    let session = only_session(&data);
    let turns = project.agent_turns(&session).unwrap();
    assert_eq!(turns.len(), 1);
    let records = project.outbound_records().unwrap();
    assert_eq!(records.len(), 1, "one gateway release per turn");
    assert_eq!(turns[0].outbound_record_id, records[0].id);

    let proposals = project.agent_proposals(&session).unwrap();
    assert_eq!(proposals.len(), 1);
    assert_eq!(proposals[0].status, ProposalStatus::Pending);
    assert_eq!(proposals[0].request.url, "https://example.com/admin");
    assert!(out.contains(&proposals[0].id), "{out}");
    assert!(out.contains("Try the admin page."), "{out}");
    assert!(out.contains(&session), "{out}");

    let observations = project.observations().unwrap();
    assert_eq!(observations.len(), 1);
    assert_eq!(observations[0].origin, Actor::Ai);
    assert!(out.contains(&observations[0].id), "{out}");
    assert!(
        project
            .exchanges(&ExchangeFilter::default())
            .unwrap()
            .is_empty(),
        "nothing is sent to the target"
    );
}

#[test]
fn a_later_turn_carries_earlier_turns_as_untrusted_data() {
    let data = TempData::new();
    let (endpoint, server) = fake_ollama(&reply("First answer ZX81.", "", ""));
    copilot(&data, &["allow", "domain", "example.com"], &endpoint);
    ask(&data, &[], "first question").unwrap();
    server.join().unwrap();
    let session = only_session(&data);

    let (endpoint2, server2) = fake_ollama(&reply("Second answer.", "", ""));
    data.ok(&[
        "outbound",
        "service",
        "add",
        "-p",
        "t",
        "lab2",
        &endpoint2,
        "--locality",
        "local",
        "--protocol",
        "ollama",
    ]);
    let out = data
        .run(&[
            "agent",
            "ask",
            "-p",
            "t",
            "--service",
            "lab2",
            "--model",
            "m-1",
            "--session",
            &session,
            "second question",
        ])
        .unwrap();
    let seen = server2.join().unwrap();
    let open = seen.find("untrusted-data").expect(&seen);
    let earlier = seen.find("First answer ZX81.").expect(&seen);
    assert!(open < earlier, "the earlier reply is inside the data block");
    assert!(seen.contains("first question"), "{seen}");
    assert!(out.contains("Second answer."), "{out}");
    assert_eq!(only_session(&data), session, "no new session");
    assert_eq!(data.project().agent_turns(&session).unwrap().len(), 2);

    let shown = data.ok(&["agent", "show", "-p", "t", &session]);
    assert!(shown.contains("first question"), "{shown}");
    assert!(shown.contains("Second answer."), "{shown}");
    let listed = data.ok(&["agent", "list", "-p", "t"]);
    assert!(listed.contains(&session), "{listed}");
}

#[test]
fn ask_in_manual_mode_is_refused_before_anything_is_released() {
    let data = TempData::new();
    data.ok(&["project", "new", "t"]);
    data.ok(&[
        "outbound",
        "service",
        "add",
        "-p",
        "t",
        "lab",
        "http://127.0.0.1:9/",
        "--locality",
        "local",
        "--protocol",
        "ollama",
    ]);
    let err = ask(&data, &[], "anything?").unwrap_err();
    assert!(err.contains("manual"), "{err}");
    let project = data.project();
    assert!(project.outbound_records().unwrap().is_empty());
    assert!(project.agent_sessions().unwrap().is_empty());
}

#[test]
fn an_approved_proposal_is_replayed_in_scope_and_recorded_as_ai_traffic() {
    let data = TempData::new();
    let (target, target_seen) = serve_once("text/plain", "probe ok".to_owned());
    let url = format!("http://{target}/probe?q=1");
    let content = reply(
        "Probe it.",
        &format!(r#"{{"method": "GET", "url": "{url}", "why": "see the response"}}"#),
        "",
    );
    let (endpoint, server) = fake_ollama(&content);
    copilot(&data, &["allow", "host", "127.0.0.1"], &endpoint);
    ask(&data, &[], "probe?").unwrap();
    server.join().unwrap();
    let session = only_session(&data);
    let id = data.project().agent_proposals(&session).unwrap()[0]
        .id
        .clone();

    let out = data.ok(&["agent", "approve", "-p", "t", &id, "--reason", "looks safe"]);
    let seen = target_seen.join().unwrap();
    assert!(seen.starts_with("GET /probe?q=1 "), "{seen}");
    assert!(out.contains("200"), "{out}");

    let project = data.project();
    let proposal = project.agent_proposal(&id).unwrap();
    assert_eq!(proposal.status, ProposalStatus::Executed);
    assert_eq!(proposal.reason.as_deref(), Some("looks safe"));
    let exchange = project
        .exchange(proposal.exchange_id.as_deref().unwrap())
        .unwrap();
    assert_eq!(exchange.origin, Actor::Ai);
    assert_eq!(exchange.status, Some(200));
    assert!(out.contains(&exchange.id), "{out}");

    let again = data.run(&["agent", "approve", "-p", "t", &id]).unwrap_err();
    assert!(
        again.contains("already"),
        "each proposal runs at most once: {again}"
    );
}

#[test]
fn an_approved_proposal_outside_active_scan_scope_is_blocked_and_marked_failed() {
    let data = TempData::new();
    let content = reply(
        "Scan it.",
        r#"{"method": "GET", "url": "http://example.com/", "why": "x"}"#,
        "",
    );
    let (endpoint, server) = fake_ollama(&content);
    copilot(
        &data,
        &["allow", "domain", "example.com", "--ops", "passive"],
        &endpoint,
    );
    ask(&data, &[], "scan?").unwrap();
    server.join().unwrap();
    let session = only_session(&data);
    let id = data.project().agent_proposals(&session).unwrap()[0]
        .id
        .clone();

    let err = data.run(&["agent", "approve", "-p", "t", &id]).unwrap_err();
    assert!(err.contains("outside authorized scope"), "{err}");
    let project = data.project();
    let proposal = project.agent_proposal(&id).unwrap();
    assert_eq!(proposal.status, ProposalStatus::Failed);
    let blocked = project
        .exchange(proposal.exchange_id.as_deref().unwrap())
        .unwrap();
    assert_eq!(blocked.status, None, "the blocked attempt is recorded");
    assert_eq!(blocked.origin, Actor::Ai);
}

#[test]
fn a_rejected_proposal_sends_nothing_and_cannot_be_approved() {
    let data = TempData::new();
    let content = reply(
        "Maybe.",
        r#"{"method": "POST", "url": "https://example.com/delete", "body": "all=1"}"#,
        "",
    );
    let (endpoint, server) = fake_ollama(&content);
    copilot(&data, &["allow", "domain", "example.com"], &endpoint);
    ask(&data, &[], "next?").unwrap();
    server.join().unwrap();
    let session = only_session(&data);
    let id = data.project().agent_proposals(&session).unwrap()[0]
        .id
        .clone();

    data.ok(&["agent", "reject", "-p", "t", &id, "--reason", "destructive"]);
    let project = data.project();
    let proposal = project.agent_proposal(&id).unwrap();
    assert_eq!(proposal.status, ProposalStatus::Rejected);
    assert_eq!(proposal.reason.as_deref(), Some("destructive"));
    let err = data.run(&["agent", "approve", "-p", "t", &id]).unwrap_err();
    assert!(err.contains("already"), "{err}");
    assert!(
        project
            .exchanges(&ExchangeFilter::default())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn named_exchanges_are_shown_to_the_model_and_unknown_ones_send_nothing() {
    let data = TempData::new();
    let (target, target_seen) = serve_once("text/plain", "banner QW7731".to_owned());
    let url = format!("http://{target}/banner");
    let content = reply(
        "Fetch it.",
        &format!(r#"{{"method": "GET", "url": "{url}"}}"#),
        "",
    );
    let (endpoint, server) = fake_ollama(&content);
    copilot(&data, &["allow", "host", "127.0.0.1"], &endpoint);
    ask(&data, &[], "fetch?").unwrap();
    server.join().unwrap();
    let session = only_session(&data);
    let id = data.project().agent_proposals(&session).unwrap()[0]
        .id
        .clone();
    data.ok(&["agent", "approve", "-p", "t", &id]);
    target_seen.join().unwrap();
    let exchange = data
        .project()
        .agent_proposal(&id)
        .unwrap()
        .exchange_id
        .unwrap();

    let before = data.project().outbound_records().unwrap().len();
    let err = ask(&data, &["--exchange", "no-such-exchange"], "what is it?").unwrap_err();
    assert!(!err.is_empty());
    assert_eq!(data.project().outbound_records().unwrap().len(), before);

    let (endpoint2, server2) = fake_ollama(&reply("A banner.", "", ""));
    data.ok(&[
        "outbound",
        "service",
        "add",
        "-p",
        "t",
        "lab2",
        &endpoint2,
        "--locality",
        "local",
        "--protocol",
        "ollama",
    ]);
    data.ok(&[
        "agent",
        "ask",
        "-p",
        "t",
        "--service",
        "lab2",
        "--model",
        "m-1",
        "--exchange",
        &exchange,
        "what is it?",
    ]);
    let seen = server2.join().unwrap();
    let open = seen.find("untrusted-data").expect(&seen);
    let shown = seen.find(&format!("[{exchange}]")).expect(&seen);
    assert!(open < shown, "the exchange is inside the data block");
    assert!(seen.contains("banner QW7731"), "{seen}");
    assert!(seen.contains("/banner"), "{seen}");
}

#[test]
fn urls_in_the_question_are_checked_locally_against_active_scan_scope() {
    let data = TempData::new();
    let (endpoint, server) = fake_ollama(&reply("Noted.", "", ""));
    copilot(&data, &["allow", "domain", "example.com"], &endpoint);

    ask(
        &data,
        &[],
        "Look at https://api.example.com/login and https://evil.test/",
    )
    .unwrap();
    let seen = server.join().unwrap();
    assert!(
        seen.contains("- https://api.example.com/login: in scope"),
        "{seen}"
    );
    assert!(
        seen.contains("- https://evil.test/: outside scope"),
        "{seen}"
    );
}

#[test]
fn selected_code_is_shown_as_untrusted_data_and_code_requests_are_listed() {
    let data = TempData::new();
    data.ok(&["project", "new", "t", "--scenario", "whitebox"]);
    let src = data.path().join("shop-src");
    std::fs::create_dir_all(src.join("src")).unwrap();
    std::fs::write(
        src.join("src").join("Login.java"),
        "class Login {\n    void q(String u) {\n        run(u);\n    }\n}\n",
    )
    .unwrap();
    data.ok(&["repo", "import", "-p", "t", src.to_str().unwrap()]);
    let repo = data.project().repositories().unwrap()[0].id.clone();
    let content = format!(
        "Concatenated.\n```json\n{{\"code\": [{{\"repository\": \"{repo}\", \
         \"file\": \"src/Db.java\", \"line\": 2, \"why\": \"see run()\"}}], \
         \"observations\": [{{\"title\": \"run() gets raw input\", \"severity\": \"high\", \
         \"repository\": \"{repo}\", \"file\": \"src/Login.java\", \"line\": 3}}, \
         {{\"title\": \"made up\", \"repository\": \"{repo}\", \"file\": \"src/Nope.java\", \
         \"line\": 1}}, \
         {{\"title\": \"past the end\", \"repository\": \"{repo}\", \"file\": \"src/Login.java\", \
         \"line\": 99}}]}}\n```"
    );
    let (endpoint, server) = fake_ollama(&content);
    data.ok(&["project", "autonomy", "-p", "t", "copilot"]);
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

    // Bad selections are refused before anything is released.
    let bad = [
        "no-line".to_owned(),
        format!("{repo}:src/Login.java:x"),
        format!("{repo}:src/Login.java:99"),
        format!("{repo}:../outside.java:1"),
        "no-such-repo:src/Login.java:1".to_owned(),
    ];
    for code in &bad {
        let err = ask(&data, &["--code", code], "is it injectable?").unwrap_err();
        assert!(!err.is_empty(), "{code}");
    }
    let one = format!("{repo}:src/Login.java:3");
    let mut too_many = Vec::new();
    for _ in 0..=tandem_agent::MAX_CODE_EXCERPTS {
        too_many.extend(["--code", one.as_str()]);
    }
    let err = ask(&data, &too_many, "is it injectable?").unwrap_err();
    assert!(err.contains("--code"), "{err}");
    assert!(data.project().outbound_records().unwrap().is_empty());

    let out = ask(&data, &["--code", &one], "is it injectable?").unwrap();
    let seen = server.join().unwrap();
    let open = seen.find("<untrusted-data>").expect(&seen);
    let head = seen
        .find(&format!("[{repo} src/Login.java:2-4 (method Login.q)]"))
        .expect(&seen);
    assert!(open < head, "the code is inside the data block: {seen}");
    assert!(seen.contains("   3 |         run(u);"), "{seen}");
    assert!(
        !seen.contains("class Login {"),
        "only the method is sent: {seen}"
    );
    assert!(
        out.contains(&format!("{repo} src/Db.java:2 (see run())")),
        "{out}"
    );
    assert!(
        out.contains(&format!("--code {repo}:src/Db.java:2")),
        "{out}"
    );

    // Observations at code the snapshot does not have are dropped, not the turn.
    let observations = data.project().observations().unwrap();
    assert_eq!(observations.len(), 1, "{out}");
    let o = &observations[0];
    assert_eq!(o.title, "run() gets raw input");
    assert_eq!(o.origin, tandem_project::Actor::Ai);
    let l = o.location.as_ref().unwrap().as_code().unwrap();
    assert_eq!(
        (l.repository_id.as_str(), l.file_path.as_str()),
        (repo.as_str(), "src/Login.java")
    );
    assert_eq!(l.start_line, Some(3));
    assert!(out.contains("src/Nope.java"), "{out}");
    assert!(out.contains("past the end"), "{out}");
    assert_eq!(out.matches("ignored     observation").count(), 2, "{out}");
}

#[test]
fn code_requested_by_function_name_is_listed_at_the_line_where_it_starts() {
    let data = TempData::new();
    data.ok(&["project", "new", "t", "--scenario", "whitebox"]);
    let src = data.path().join("shop-src");
    std::fs::create_dir_all(src.join("src")).unwrap();
    std::fs::write(
        src.join("src").join("Req.java"),
        "class Req {
    String id;

    String getTheValue(String p) {
        return \"bar\";
    }
}
",
    )
    .unwrap();
    data.ok(&["repo", "import", "-p", "t", src.to_str().unwrap()]);
    let repo = data.project().repositories().unwrap()[0].id.clone();
    let content = format!(
        "Need the helper.
```json
{{\"code\": [         {{\"repository\": \"{repo}\", \"file\": \"src/Req.java\", \"symbol\": \"Req.getTheValue\",          \"line\": 1, \"why\": \"is it a pass-through?\"}},          {{\"repository\": \"{repo}\", \"file\": \"src/Req.java\", \"symbol\": \"nope\"}},          {{\"repository\": \"{repo}\", \"file\": \"src/Gone.java\", \"symbol\": \"getTheValue\"}}]}}
```"
    );
    let (endpoint, server) = fake_ollama(&content);
    data.ok(&["project", "autonomy", "-p", "t", "copilot"]);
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

    let out = ask(&data, &[], "where does the value come from?").unwrap();
    let seen = server.join().unwrap();
    assert!(
        seen.contains("\\\"symbol\\\""),
        "the model is told it may name a function: {seen}"
    );
    assert!(
        out.contains(&format!(
            "code        {repo} src/Req.java:4 Req.getTheValue (is it a pass-through?)"
        )),
        "{out}"
    );
    assert!(
        out.contains(&format!("--code {repo}:src/Req.java:4`")),
        "{out}"
    );
    assert_eq!(out.matches("code        ").count(), 1, "{out}");
    assert_eq!(out.matches("ignored     code").count(), 2, "{out}");
    assert!(out.contains("nope"), "{out}");
    assert!(out.contains("src/Gone.java"), "{out}");
}

#[test]
fn named_observations_are_shown_with_their_code_to_a_local_model_under_strict() {
    let data = TempData::new();
    data.ok(&["project", "new", "t", "--scenario", "whitebox"]);
    let src = data.path().join("shop-src");
    std::fs::create_dir_all(src.join("src")).unwrap();
    std::fs::write(
        src.join("src").join("Login.java"),
        "class Login {\n    void q(String u) {\n        run(u);\n    }\n}\n",
    )
    .unwrap();
    data.ok(&["repo", "import", "-p", "t", src.to_str().unwrap()]);
    let repo = data.project().repositories().unwrap()[0].id.clone();
    let sarif = data.path().join("scan.sarif");
    let doc = serde_json::json!({
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Opengrep", "rules": [{"id": "java.sqli",
                "properties": {"tags": ["CWE-89: SQL Injection"]}}]}},
            "results": [{"ruleId": "java.sqli", "message": {"text": "SQL injection via u"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/Login.java"},
                    "region": {"startLine": 3}}}]}]
        }]
    });
    std::fs::write(&sarif, serde_json::to_vec(&doc).unwrap()).unwrap();
    data.ok(&["repo", "sarif", "-p", "t", &repo, sarif.to_str().unwrap()]);
    let id = data.project().observations().unwrap()[0].id.clone();

    let (endpoint, server) = fake_ollama("Looks real: u reaches run() unchecked.");
    data.ok(&["project", "autonomy", "-p", "t", "copilot"]);
    data.ok(&["outbound", "level", "-p", "t", "strict"]);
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

    // Unknown ids and too much source are refused before anything is released.
    let err = ask(&data, &["--observation", "no-such-id"], "false positive?").unwrap_err();
    assert!(!err.is_empty());
    let mut too_many = vec!["--observation", id.as_str()];
    let line_one = format!("{repo}:src/Login.java:1");
    for _ in 0..tandem_agent::MAX_CODE_EXCERPTS {
        too_many.extend(["--code", line_one.as_str()]);
    }
    let err = ask(&data, &too_many, "false positive?").unwrap_err();
    assert!(err.contains("excerpts"), "{err}");
    let mut repeated = Vec::new();
    for _ in 0..=tandem_agent::MAX_CODE_EXCERPTS {
        repeated.extend(["--observation", id.as_str()]);
    }
    let err = ask(&data, &repeated, "false positive?").unwrap_err();
    assert!(err.contains("--observation"), "{err}");
    assert!(data.project().outbound_records().unwrap().is_empty());

    // The same function asked for by --code too is sent once.
    let line_three = format!("{repo}:src/Login.java:3");
    ask(
        &data,
        &["--observation", &id, "--code", &line_three],
        "false positive?",
    )
    .unwrap();
    let seen = server.join().unwrap();
    let open = seen.find("<untrusted-data>").expect(&seen);
    let close = seen.rfind("</untrusted-data>").expect(&seen);
    let head = seen
        .find(&format!("[{id}] SQL injection via u"))
        .expect(&seen);
    assert!(open < head && head < close, "{seen}");
    assert!(
        seen.contains(&format!("at {repo} src/Login.java:3")),
        "{seen}"
    );
    let code = seen
        .find(&format!("[{repo} src/Login.java:2-4 (method Login.q)]"))
        .expect(&seen);
    assert!(open < code && code < close, "{seen}");
    assert_eq!(seen.matches("   3 |         run(u);").count(), 1, "{seen}");
    assert_eq!(data.project().outbound_records().unwrap().len(), 1);
}
