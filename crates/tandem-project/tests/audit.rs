mod common;

use std::path::PathBuf;

use common::{TempRoot, new_project};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tandem_project::{
    Actor, AuditStatus, ExchangeSource, FindingStatus, NewExchange, NewObservation, NewRule,
    OutboundLevel, Project, RuleEffect, RuleStatus, Scenario, TargetKind, ToolFormat,
};

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn audit_path(p: &Project) -> PathBuf {
    p.path().parent().unwrap().join("audit.jsonl")
}

fn events(p: &Project) -> Vec<Value> {
    std::fs::read_to_string(audit_path(p))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn names(p: &Project) -> Vec<String> {
    events(p)
        .iter()
        .map(|e| e["event"].as_str().unwrap().to_owned())
        .collect()
}

fn intact(entries: u64) -> AuditStatus {
    AuditStatus::Intact {
        entries,
        uncommitted: 0,
    }
}

fn observation() -> NewObservation {
    NewObservation {
        title: "Reflected XSS in q".into(),
        asset_id: None,
        vuln_class: Some("CWE-79".into()),
        location: None,
        severity: None,
        confidence: None,
        detail: None,
        evidence: Vec::new(),
        origin: Actor::Tool,
        origin_detail: None,
    }
}

fn replay(url: &str) -> NewExchange {
    NewExchange {
        source: ExchangeSource::Replay,
        started_at: 1_800_000_000_000,
        duration_ms: None,
        client_addr: None,
        method: "POST".into(),
        url: url.into(),
        http_version: String::new(),
        request_headers: Vec::new(),
        request_body: None,
        status: None,
        response_headers: None,
        response_body: None,
        error: None,
        origin: Actor::Human,
        origin_detail: None,
    }
}

/// Replaces `from` with `to` in the audit file; `from` must occur once.
fn edit_log(p: &Project, from: &str, to: &str) {
    let path = audit_path(p);
    let text = std::fs::read_to_string(&path).unwrap();
    assert_eq!(text.matches(from).count(), 1, "{from} in {text}");
    std::fs::write(&path, text.replace(from, to)).unwrap();
}

fn drop_line(p: &Project, index: usize) {
    let path = audit_path(p);
    let text = std::fs::read_to_string(&path).unwrap();
    let mut lines: Vec<&str> = text.lines().collect();
    lines.remove(index);
    let mut kept = lines.join("\n");
    if !kept.is_empty() {
        kept.push('\n');
    }
    std::fs::write(&path, kept).unwrap();
}

/// A project with a few audited changes: created, rule added, level raised.
fn busy_project(root: &TempRoot) -> Project {
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    p.add_rule(NewRule::new(
        RuleEffect::Allow,
        TargetKind::Domain,
        "example.com",
    ))
    .unwrap();
    p.set_outbound_level(OutboundLevel::Open, Some("client agreed"))
        .unwrap();
    p
}

#[test]
fn new_projects_start_the_chain_with_their_creation() {
    let root = TempRoot::new();
    let p = new_project(&root.workspace(), Scenario::Src);
    let log = events(&p);
    assert_eq!(log.len(), 1);
    let first = &log[0];
    assert_eq!(first["seq"], 1);
    assert_eq!(first["event"], "project.created");
    assert_eq!(first["prev"], GENESIS);
    assert_eq!(first["data"]["project_id"], p.id());
    assert_eq!(first["data"]["scenario"], "src");
    assert_eq!(first["data"]["outbound_level"], "controlled");
    assert_eq!(first["hash"].as_str().unwrap().len(), 64);
    assert!(first["at"].as_i64().unwrap() > 0);
    assert_eq!(p.verify_audit().unwrap(), intact(1));
}

#[test]
fn each_entry_links_to_the_one_before() {
    let root = TempRoot::new();
    let p = busy_project(&root);
    let log = events(&p);
    assert_eq!(
        names(&p),
        ["project.created", "rule.added", "state.changed"]
    );
    for (i, pair) in log.windows(2).enumerate() {
        assert_eq!(pair[1]["seq"], i as u64 + 2);
        assert_eq!(pair[1]["prev"], pair[0]["hash"]);
    }
    let rule = &log[1]["data"];
    assert_eq!(rule["effect"], "allow");
    assert_eq!(rule["target_kind"], "domain");
    assert_eq!(rule["target"], "example.com");
    assert_eq!(rule["operations"], serde_json::json!(["*"]));
    assert_eq!(log[1]["actor"], "human");

    let change = &log[2];
    assert_eq!(change["actor"], "human");
    assert_eq!(change["data"]["object_type"], "project");
    assert_eq!(change["data"]["field"], "outbound_level");
    assert_eq!(change["data"]["old"], "controlled");
    assert_eq!(change["data"]["new"], "open");
    assert_eq!(change["data"]["reason"], "client agreed");
    assert_eq!(p.verify_audit().unwrap(), intact(3));
}

#[test]
fn state_changes_of_every_kind_are_logged() {
    let root = TempRoot::new();
    let mut p = busy_project(&root);
    let rule = p.rules().unwrap().remove(0).id;
    p.set_rule_status(&rule, RuleStatus::Disabled, "window over")
        .unwrap();
    let obs = p.add_observation(observation()).unwrap();
    let finding = p
        .promote_observations(&[obs.id.as_str()], "real")
        .unwrap()
        .remove(0);
    p.set_finding_status(&finding, FindingStatus::Confirmed, Actor::Human, "verified")
        .unwrap();
    p.archive("engagement closed").unwrap();

    let changed: Vec<(String, String)> = events(&p)
        .iter()
        .filter(|e| e["event"] == "state.changed")
        .map(|e| {
            (
                e["data"]["object_type"].as_str().unwrap().to_owned(),
                e["data"]["new"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    let expected = [
        ("project", "open"),
        ("authorization_rule", "disabled"),
        ("finding", "triage"),
        ("observation", "merged"),
        ("finding", "confirmed"),
        ("project", "archived"),
    ];
    assert_eq!(changed, expected.map(|(a, b)| (a.to_owned(), b.to_owned())));
    // Archived projects are read-only but can still be checked.
    assert!(matches!(
        p.verify_audit().unwrap(),
        AuditStatus::Intact { uncommitted: 0, .. }
    ));
}

#[test]
fn imports_and_replays_are_logged_without_their_content() {
    let root = TempRoot::new();
    let mut p = busy_project(&root);
    let httpx = br#"{"url":"https://shop.example.com","input":"shop.example.com","host":"shop.example.com","status_code":200,"failed":false}"#;
    p.import_tool_output(ToolFormat::Httpx, httpx).unwrap();
    let har = br#"{"log":{"entries":[{"startedDateTime":"2026-01-02T03:04:05Z","request":{"method":"GET","url":"https://app.example.com/"}}]}}"#;
    p.import_har(har, 1024).unwrap();
    let allowed = p
        .record_exchange(replay("https://app.example.com/login"))
        .unwrap();
    let denied = p.record_exchange(replay("https://other.test/")).unwrap();

    let log = events(&p);
    let tail: Vec<&Value> = log.iter().skip(3).collect();
    let names: Vec<&str> = tail.iter().map(|e| e["event"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        [
            "tool.imported",
            "har.imported",
            "replay.recorded",
            "replay.recorded"
        ]
    );

    let tool = &tail[0]["data"];
    assert_eq!(tool["tool"], "httpx");
    assert_eq!(tool["bytes"], httpx.len());
    assert_eq!(tool["sha256"].as_str().unwrap().len(), 64);
    assert_eq!(tool["observations"], 1);

    let imported = &tail[1]["data"];
    assert_eq!(imported["entries"], 1);
    assert_eq!(imported["bytes"], har.len());

    assert_eq!(tail[2]["actor"], "human");
    assert_eq!(tail[2]["data"]["exchange_id"], allowed.id.as_str());
    assert_eq!(tail[2]["data"]["operation"], "active_scan");
    assert_eq!(tail[2]["data"]["in_scope"], true);
    assert_eq!(tail[3]["data"]["exchange_id"], denied.id.as_str());
    assert_eq!(tail[3]["data"]["in_scope"], false);

    let text = std::fs::read_to_string(audit_path(&p)).unwrap();
    assert!(
        !text.contains("shop.example.com"),
        "tool output leaked: {text}"
    );
    assert_eq!(p.verify_audit().unwrap(), intact(7));
}

#[test]
fn proxied_traffic_is_not_logged() {
    let root = TempRoot::new();
    let mut p = busy_project(&root);
    p.record_exchange(NewExchange {
        source: ExchangeSource::Proxy,
        ..replay("https://app.example.com/")
    })
    .unwrap();
    assert_eq!(p.verify_audit().unwrap(), intact(3));
}

#[test]
fn edited_entries_break_the_chain() {
    let root = TempRoot::new();
    let p = busy_project(&root);
    // A middle entry: the next entry still links to its stored hash, so only
    // the entry's own hash can give the edit away.
    edit_log(&p, "\"target\":\"example.com\"", "\"target\":\"com\"");
    match p.verify_audit().unwrap() {
        AuditStatus::Broken { line, .. } => assert_eq!(line, 2),
        other => panic!("{other:?}"),
    }
}

#[test]
fn rehashing_an_edit_still_breaks_the_next_link() {
    let root = TempRoot::new();
    let p = busy_project(&root);
    // Widen the rule and give the entry a hash that matches its new content.
    let path = audit_path(&p);
    let text = std::fs::read_to_string(&path).unwrap();
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let mut entry: Value = serde_json::from_str(&lines[1]).unwrap();
    entry["data"]["target"] = "com".into();
    entry.as_object_mut().unwrap().remove("hash");
    let digest = Sha256::digest(entry.to_string().as_bytes());
    entry["hash"] = digest
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
        .into();
    lines[1] = entry.to_string();
    std::fs::write(
        &path,
        lines.join(
            "
",
        ) + "
",
    )
    .unwrap();
    match p.verify_audit().unwrap() {
        AuditStatus::Broken { line, .. } => assert_eq!(line, 3),
        other => panic!("{other:?}"),
    }
}

#[test]
fn removed_entries_are_detected() {
    let root = TempRoot::new();
    let p = busy_project(&root);
    drop_line(&p, 1);
    assert!(matches!(
        p.verify_audit().unwrap(),
        AuditStatus::Broken { line: 2, .. }
    ));
}

#[test]
fn a_cut_tail_is_caught_by_the_database_anchor() {
    let root = TempRoot::new();
    let p = busy_project(&root);
    drop_line(&p, 2);
    assert_eq!(
        p.verify_audit().unwrap(),
        AuditStatus::Truncated {
            anchored: 3,
            found: 2
        }
    );
    std::fs::remove_file(audit_path(&p)).unwrap();
    assert_eq!(
        p.verify_audit().unwrap(),
        AuditStatus::Truncated {
            anchored: 3,
            found: 0
        }
    );
}

#[test]
fn rolled_back_writes_leave_an_uncommitted_tail_that_the_next_write_drops() {
    let root = TempRoot::new();
    let mut p = busy_project(&root);
    let obs = p.add_observation(observation()).unwrap();
    // The first id is promoted inside the transaction before the second fails.
    assert!(
        p.promote_observations(&[obs.id.as_str(), "missing"], "real")
            .is_err()
    );
    match p.verify_audit().unwrap() {
        AuditStatus::Intact {
            entries,
            uncommitted,
        } => {
            assert_eq!(entries, 3);
            assert!(uncommitted > 0);
        }
        other => panic!("{other:?}"),
    }

    p.set_outbound_level(OutboundLevel::Strict, None).unwrap();
    assert_eq!(p.verify_audit().unwrap(), intact(4));
    let log = events(&p);
    assert_eq!(log[3]["data"]["new"], "strict");
    assert_eq!(log[3]["prev"], log[2]["hash"]);
}

#[test]
fn garbage_after_the_anchor_is_reported_and_dropped() {
    let root = TempRoot::new();
    let mut p = busy_project(&root);
    let path = audit_path(&p);
    let mut text = std::fs::read_to_string(&path).unwrap();
    text.push_str("not json\n");
    std::fs::write(&path, text).unwrap();
    assert_eq!(
        p.verify_audit().unwrap(),
        AuditStatus::Intact {
            entries: 3,
            uncommitted: 1
        }
    );
    p.set_outbound_level(OutboundLevel::Strict, None).unwrap();
    assert_eq!(p.verify_audit().unwrap(), intact(4));
}
