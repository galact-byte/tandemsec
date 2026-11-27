mod common;

use common::TempData;
use tandem_project::{
    Approval, AutonomyLevel, DecidedBy, MessageRole, OutboundDecision, OutboundLevel,
    OutboundLimits, OutboundMessage, OutboundRequest, Release, ServiceLocality, ServiceStatus,
};

const SECRET: &str = "s3cr3t-Pa55";

/// A pentest project (controlled) with `example.com` in scope.
fn pentest(data: &TempData) {
    data.ok(&["project", "new", "t"]);
    data.ok(&["rule", "add", "-p", "t", "allow", "domain", "example.com"]);
}

#[test]
fn outbound_and_autonomy_levels_are_shown_and_raising_needs_a_reason() {
    let data = TempData::new();
    pentest(&data);
    let status = data.ok(&["outbound", "status", "-p", "t"]);
    for expected in ["controlled", "manual", "65536", "2097152"] {
        assert!(status.contains(expected), "{expected} missing: {status}");
    }

    let err = data
        .run(&["outbound", "level", "-p", "t", "open"])
        .unwrap_err();
    assert!(err.contains("confirmation reason"), "{err}");
    assert_eq!(
        data.project().info().unwrap().outbound_level,
        OutboundLevel::Controlled
    );
    data.ok(&[
        "outbound", "level", "-p", "t", "open", "--reason", "own lab",
    ]);
    assert_eq!(
        data.project().info().unwrap().outbound_level,
        OutboundLevel::Open
    );
    data.ok(&["outbound", "level", "-p", "t", "strict"]);
    assert_eq!(
        data.project().info().unwrap().outbound_level,
        OutboundLevel::Strict
    );

    data.ok(&["project", "autonomy", "-p", "t", "copilot"]);
    assert_eq!(
        data.project().info().unwrap().autonomy_level,
        AutonomyLevel::Copilot
    );
    let err = data
        .run(&["project", "autonomy", "-p", "t", "nope"])
        .unwrap_err();
    assert!(err.contains("nope"), "{err}");
    let err = data
        .run(&[
            "project",
            "autonomy",
            "-p",
            "t",
            "autonomous",
            "--reason",
            "x",
        ])
        .unwrap_err();
    assert!(err.contains("not available yet"), "{err}");
    assert_eq!(
        data.project().info().unwrap().autonomy_level,
        AutonomyLevel::Copilot
    );
}

#[test]
fn services_are_added_listed_disabled_and_enabled() {
    let data = TempData::new();
    pentest(&data);
    data.ok(&[
        "outbound",
        "service",
        "add",
        "-p",
        "t",
        "ollama",
        "http://127.0.0.1:11434",
        "--locality",
        "local",
        "--protocol",
        "ollama",
    ]);
    data.ok(&[
        "outbound",
        "service",
        "add",
        "-p",
        "t",
        "cloud",
        "https://api.model.test/v1",
        "--locality",
        "external",
        "--protocol",
        "anthropic",
    ]);
    let err = data
        .run(&[
            "outbound",
            "service",
            "add",
            "-p",
            "t",
            "plain",
            "http://api.model.test",
            "--locality",
            "external",
            "--protocol",
            "openai",
        ])
        .unwrap_err();
    assert!(err.contains("https"), "{err}");
    let err = data
        .run(&[
            "outbound",
            "service",
            "add",
            "-p",
            "t",
            "other",
            "https://api.model.test/v1",
            "--locality",
            "external",
            "--protocol",
            "gemini",
        ])
        .unwrap_err();
    assert!(err.contains("gemini"), "{err}");

    let list = data.ok(&["outbound", "service", "list", "-p", "t"]);
    assert!(
        list.contains("ollama") && list.contains("127.0.0.1:11434") && list.contains("local"),
        "{list}"
    );
    assert!(
        list.contains("cloud") && list.contains("api.model.test") && list.contains("external"),
        "{list}"
    );
    assert!(
        list.contains("ollama ") && list.contains("anthropic"),
        "{list}"
    );
    assert!(!list.contains("plain"), "{list}");

    data.ok(&["outbound", "service", "disable", "-p", "t", "cloud"]);
    let statuses = |data: &TempData| {
        data.project()
            .outbound_services()
            .unwrap()
            .into_iter()
            .map(|s| (s.name, s.status))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        statuses(&data),
        [
            ("ollama".to_owned(), ServiceStatus::Active),
            ("cloud".to_owned(), ServiceStatus::Disabled)
        ]
    );
    let list = data.ok(&["outbound", "service", "list", "-p", "t"]);
    assert!(list.contains("disabled"), "{list}");
    data.ok(&["outbound", "service", "enable", "-p", "t", "cloud"]);
    assert_eq!(statuses(&data)[1].1, ServiceStatus::Active);

    let err = data
        .run(&["outbound", "service", "disable", "-p", "t", "nope"])
        .unwrap_err();
    assert!(err.contains("nope"), "{err}");
}

#[test]
fn limits_are_lowered_freely_and_raised_only_with_a_reason() {
    let data = TempData::new();
    pentest(&data);
    data.ok(&["outbound", "limits", "-p", "t", "--per-request", "1000"]);
    let limits = |data: &TempData| data.project().outbound_limits().unwrap();
    assert_eq!(
        limits(&data),
        OutboundLimits {
            per_request_bytes: 1000,
            total_bytes: 2 << 20
        }
    );

    let err = data
        .run(&["outbound", "limits", "-p", "t", "--total", "99999999"])
        .unwrap_err();
    assert!(err.contains("confirmation reason"), "{err}");
    assert_eq!(limits(&data).total_bytes, 2 << 20);
    data.ok(&[
        "outbound",
        "limits",
        "-p",
        "t",
        "--total",
        "99999999",
        "--reason",
        "long engagement",
    ]);
    assert_eq!(
        limits(&data),
        OutboundLimits {
            per_request_bytes: 1000,
            total_bytes: 99_999_999
        }
    );
    let status = data.ok(&["outbound", "status", "-p", "t"]);
    assert!(
        status.contains("1000") && status.contains("99999999"),
        "{status}"
    );

    let err = data
        .run(&["outbound", "limits", "-p", "t", "--per-request", "0"])
        .unwrap_err();
    assert!(err.contains("per_request_bytes"), "{err}");
}

#[test]
fn preview_shows_the_redacted_request_and_verdict_without_recording_it() {
    let data = TempData::new();
    pentest(&data);
    data.ok(&["project", "autonomy", "-p", "t", "copilot"]);
    data.ok(&[
        "outbound",
        "service",
        "add",
        "-p",
        "t",
        "cloud",
        "https://api.model.test/v1",
        "--locality",
        "external",
        "--protocol",
        "anthropic",
    ]);
    let system = data.write("system.txt", b"You review HTTP traffic.");
    let user = data.write(
        "user.txt",
        format!("GET https://shop.example.com/login?password={SECRET}\nfrom 10.20.30.40\n")
            .as_bytes(),
    );
    let preview = |data: &TempData| {
        data.ok(&[
            "outbound",
            "preview",
            "-p",
            "t",
            "--service",
            "cloud",
            "--model",
            "m-1",
            "--system",
            &system,
            &user,
        ])
    };
    let out = preview(&data);
    for leaked in [SECRET, "10.20.30.40", "example.com"] {
        assert!(!out.contains(leaked), "{leaked} leaked: {out}");
    }
    for expected in [
        "needs approval",
        "SECRET_001",
        "IP_001",
        "HOST_001",
        "You review HTTP traffic.",
        "--- system ---",
        "--- user ---",
    ] {
        assert!(out.contains(expected), "{expected} missing: {out}");
    }
    assert!(data.project().outbound_records().unwrap().is_empty());
    let log = data.ok(&["outbound", "log", "-p", "t"]);
    assert!(log.trim().is_empty(), "{log}");

    data.ok(&["outbound", "level", "-p", "t", "strict"]);
    let out = preview(&data);
    assert!(
        out.contains("denied") && out.contains("strict"),
        "strict must deny external services: {out}"
    );

    let err = data
        .run(&[
            "outbound",
            "preview",
            "-p",
            "t",
            "--service",
            "cloud",
            "--model",
            "m-1",
            "missing.txt",
        ])
        .unwrap_err();
    assert!(err.contains("missing.txt"), "{err}");
}

#[test]
fn log_lists_decisions_without_message_text() {
    let data = TempData::new();
    pentest(&data);
    data.ok(&["project", "autonomy", "-p", "t", "copilot"]);
    data.ok(&[
        "outbound",
        "service",
        "add",
        "-p",
        "t",
        "cloud",
        "https://api.model.test/v1",
        "--locality",
        "external",
        "--protocol",
        "anthropic",
    ]);
    let mut project = data.project();
    let request = || OutboundRequest {
        service: "cloud".into(),
        model: "m-1".into(),
        messages: vec![OutboundMessage {
            role: MessageRole::User,
            text: format!("password={SECRET}"),
        }],
    };
    let preview = project.preview_outbound(request()).unwrap();
    let Release::Sent(_) = project
        .release_outbound(preview, Approval::Approve("checked preview".into()))
        .unwrap()
    else {
        panic!("approved request must be sendable");
    };
    let preview = project.preview_outbound(request()).unwrap();
    project
        .release_outbound(preview, Approval::Reject("too much context".into()))
        .unwrap();
    let records = project.outbound_records().unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].decision, OutboundDecision::Approved);
    assert_eq!(records[1].decided_by, DecidedBy::Human);
    assert_eq!(records[0].locality, ServiceLocality::External);
    drop(project);

    let log = data.ok(&["outbound", "log", "-p", "t"]);
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(lines.len(), 2, "{log}");
    assert!(
        lines[0].contains(&records[0].id)
            && lines[0].contains("approved")
            && lines[0].contains("human")
            && lines[0].contains("cloud")
            && lines[0].contains("m-1")
            && lines[0].contains("checked preview"),
        "{log}"
    );
    assert!(
        lines[1].contains("rejected") && lines[1].contains("too much context"),
        "{log}"
    );
    assert!(
        !log.contains(SECRET) && !log.contains("SECRET_001"),
        "{log}"
    );
    let status = data.ok(&["outbound", "status", "-p", "t"]);
    assert!(
        status.contains(&format!("used {}", records[0].bytes_sent)),
        "{status}"
    );
}

/// Every file under the data directory, for checking that a key never lands there.
fn all_bytes(dir: &std::path::Path) -> Vec<u8> {
    let mut bytes = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            bytes.extend(all_bytes(&path));
        } else {
            bytes.extend(std::fs::read(&path).unwrap());
        }
    }
    bytes
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w == needle.as_bytes())
}

#[test]
fn api_keys_go_to_the_key_store_and_never_into_the_project() {
    let data = TempData::new();
    pentest(&data);
    data.ok(&[
        "outbound",
        "service",
        "add",
        "-p",
        "t",
        "cloud",
        "https://api.example.com/v1",
        "--locality",
        "external",
        "--protocol",
        "openai",
    ]);
    let set_key = ["outbound", "service", "set-key", "-p", "t", "cloud"];
    let out = data.ok_input(&set_key, "  sk-first-111  \n");
    assert!(out.contains("cloud"), "{out}");
    assert!(!out.contains("sk-first"), "{out}");

    let project = data.project().info().unwrap().id;
    let service = data.project().outbound_services().unwrap()[0].id.clone();
    let stored = data.keys().entries();
    assert_eq!(stored.len(), 1, "{stored:?}");
    assert!(stored[0].0.contains(&project), "{stored:?}");
    assert!(stored[0].0.contains(&service), "{stored:?}");
    assert_eq!(stored[0].1, "sk-first-111");

    data.ok_input(&set_key, "sk-second-222\n");
    assert_eq!(
        data.keys().entries(),
        vec![(stored[0].0.clone(), "sk-second-222".to_owned())]
    );
    let everything = all_bytes(data.path());
    assert!(!contains(&everything, "sk-first-111"));
    assert!(!contains(&everything, "sk-second-222"));

    for (input, reason) in [("\n", "empty"), ("sk with space\n", "visible ASCII")] {
        let err = data.run_input(&set_key, input).unwrap_err();
        assert!(err.contains(reason), "{err}");
    }
    let err = data
        .run_input(
            &["outbound", "service", "set-key", "-p", "t", "nope"],
            "sk-x\n",
        )
        .unwrap_err();
    assert!(err.contains("outbound service not found: nope"), "{err}");
    assert_eq!(data.keys().entries()[0].1, "sk-second-222");

    let clear = ["outbound", "service", "clear-key", "-p", "t", "cloud"];
    let out = data.ok(&clear);
    assert!(out.contains("removed"), "{out}");
    assert!(data.keys().entries().is_empty());
    let out = data.ok(&clear);
    assert!(out.contains("no stored API key"), "{out}");
}

#[test]
fn a_failing_key_store_is_reported_and_changes_nothing() {
    let data = TempData::new();
    pentest(&data);
    data.ok(&[
        "outbound",
        "service",
        "add",
        "-p",
        "t",
        "cloud",
        "https://api.example.com/v1",
        "--locality",
        "external",
        "--protocol",
        "anthropic",
    ]);
    data.keys().fail(true);
    let err = data
        .run_input(
            &["outbound", "service", "set-key", "-p", "t", "cloud"],
            "sk-a\n",
        )
        .unwrap_err();
    assert!(err.contains("credential store"), "{err}");
    let err = data
        .run(&["outbound", "service", "clear-key", "-p", "t", "cloud"])
        .unwrap_err();
    assert!(err.contains("credential store"), "{err}");
    data.keys().fail(false);
    assert!(data.keys().entries().is_empty());
}
