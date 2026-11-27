mod common;

use common::{TempRoot, new_project};
use tandem_project::{
    Actor, Approval, AssetKind, AuditStatus, AutonomyLevel, DecidedBy, Error, MessageRole,
    ModelProtocol, NewAsset, NewRule, NewService, OutboundDecision, OutboundLevel, OutboundLimits,
    OutboundMessage, OutboundRequest, Project, RedactionKey, Release, RuleEffect, Scenario,
    ServiceLocality, ServiceStatus, TargetKind, Verdict,
};

const SECRET: &str = "s3cr3t-Pa55";
const TOKEN: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl";

/// A pentest project (controlled by default) with AI switched to Copilot,
/// one local and one external service, and `example.com` in scope.
fn copilot(root: &TempRoot) -> Project {
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    p.set_autonomy_level(AutonomyLevel::Copilot, None).unwrap();
    p.add_outbound_service(NewService {
        name: "ollama".into(),
        endpoint: "http://127.0.0.1:11434".into(),
        locality: ServiceLocality::Local,
        protocol: ModelProtocol::Ollama,
    })
    .unwrap();
    p.add_outbound_service(NewService {
        name: "cloud".into(),
        endpoint: "https://api.model.test/v1".into(),
        locality: ServiceLocality::External,
        protocol: ModelProtocol::Anthropic,
    })
    .unwrap();
    p.add_rule(NewRule::new(
        RuleEffect::Allow,
        TargetKind::Domain,
        "example.com",
    ))
    .unwrap();
    p.unlock_redaction(RedactionKey::generate().unwrap())
        .unwrap();
    p
}

fn request(service: &str, text: &str) -> OutboundRequest {
    OutboundRequest {
        service: service.into(),
        model: "m-1".into(),
        messages: vec![
            OutboundMessage {
                role: MessageRole::System,
                text: "You review HTTP traffic.".into(),
            },
            OutboundMessage {
                role: MessageRole::User,
                text: text.into(),
            },
        ],
    }
}

fn traffic() -> String {
    format!(
        "GET https://shop.example.com/login?password={SECRET} HTTP/1.1\n\
         Host: shop.example.com\n\
         Authorization: Bearer {TOKEN}\n\
         X-Forwarded-For: 10.20.30.40\n\
         \n\
         contact admin@example.com"
    )
}

fn user_text(preview_messages: &[OutboundMessage]) -> &str {
    &preview_messages[1].text
}

fn audit_entries(p: &Project) -> u64 {
    match p.verify_audit().unwrap() {
        AuditStatus::Intact { entries, .. } => entries,
        other => panic!("audit log not intact: {other:?}"),
    }
}

#[test]
fn new_projects_have_no_services_and_default_limits() {
    let root = TempRoot::new();
    let p = new_project(&root.workspace(), Scenario::Pentest);
    assert!(p.outbound_services().unwrap().is_empty());
    assert_eq!(
        p.outbound_limits().unwrap(),
        OutboundLimits {
            per_request_bytes: 64 * 1024,
            total_bytes: 2 * 1024 * 1024,
        }
    );
    assert_eq!(p.outbound_used_bytes().unwrap(), 0);
}

#[test]
fn local_services_must_be_loopback_and_external_ones_https() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let add = |p: &mut Project, name: &str, endpoint: &str, locality| {
        p.add_outbound_service(NewService {
            name: name.into(),
            endpoint: endpoint.into(),
            locality,
            protocol: ModelProtocol::OpenAi,
        })
    };
    for endpoint in [
        "http://10.0.0.5:11434",
        "http://ollama.lan:11434",
        "ftp://127.0.0.1",
    ] {
        let err = add(&mut p, "x", endpoint, ServiceLocality::Local).unwrap_err();
        assert!(
            matches!(err, Error::InvalidValue { .. }),
            "{endpoint}: {err}"
        );
    }
    for endpoint in ["http://api.model.test", "https://user:pw@api.model.test"] {
        let err = add(&mut p, "x", endpoint, ServiceLocality::External).unwrap_err();
        assert!(
            matches!(err, Error::InvalidValue { .. }),
            "{endpoint}: {err}"
        );
    }

    let before = audit_entries(&p);
    add(
        &mut p,
        "a",
        "http://localhost:8080/v1",
        ServiceLocality::Local,
    )
    .unwrap();
    add(&mut p, "b", "http://[::1]:8080", ServiceLocality::Local).unwrap();
    add(
        &mut p,
        "c",
        "https://api.model.test",
        ServiceLocality::External,
    )
    .unwrap();
    assert_eq!(audit_entries(&p), before + 3);

    let err = add(&mut p, "c", "https://other.test", ServiceLocality::External).unwrap_err();
    assert!(matches!(err, Error::InvalidValue { .. }), "{err}");
    let names: Vec<_> = p
        .outbound_services()
        .unwrap()
        .into_iter()
        .map(|s| (s.name, s.locality, s.status))
        .collect();
    assert_eq!(
        names,
        [
            ("a".into(), ServiceLocality::Local, ServiceStatus::Active),
            ("b".into(), ServiceLocality::Local, ServiceStatus::Active),
            ("c".into(), ServiceLocality::External, ServiceStatus::Active),
        ]
    );
}

#[test]
fn manual_projects_send_nothing() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    p.set_autonomy_level(AutonomyLevel::Manual, None).unwrap();
    for service in ["ollama", "cloud"] {
        let preview = p.preview_outbound(request(service, "hi")).unwrap();
        assert!(matches!(preview.verdict(), Verdict::Deny(r) if r.contains("manual")));
        let release = p
            .release_outbound(preview, Approval::Approve("try".into()))
            .unwrap();
        assert!(matches!(release, Release::Denied { .. }));
    }
    let records = p.outbound_records().unwrap();
    assert_eq!(records.len(), 2);
    assert!(
        records
            .iter()
            .all(|r| r.decision == OutboundDecision::Denied
                && r.decided_by == DecidedBy::Policy
                && r.bytes_sent == 0)
    );
}

#[test]
fn strict_projects_reach_local_models_only_and_approval_cannot_override() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    p.set_outbound_level(OutboundLevel::Strict, None).unwrap();

    let preview = p.preview_outbound(request("cloud", &traffic())).unwrap();
    assert!(matches!(preview.verdict(), Verdict::Deny(r) if r.contains("strict")));
    let release = p
        .release_outbound(preview, Approval::Approve("please".into()))
        .unwrap();
    assert!(matches!(release, Release::Denied { .. }));

    let preview = p.preview_outbound(request("ollama", &traffic())).unwrap();
    assert_eq!(preview.verdict(), &Verdict::Allow);
    // Nothing leaves the machine, so nothing is replaced.
    assert_eq!(user_text(preview.messages()), traffic());
    let Release::Sent(sendable) = p.release_outbound(preview, Approval::Policy).unwrap() else {
        panic!("local model should be allowed");
    };
    assert_eq!(sendable.endpoint(), "http://127.0.0.1:11434/");
    assert_eq!(
        p.outbound_used_bytes().unwrap(),
        0,
        "local bytes do not count"
    );

    let records = p.outbound_records().unwrap();
    assert_eq!(
        records
            .iter()
            .map(|r| (r.service.as_str(), r.decision))
            .collect::<Vec<_>>(),
        [
            ("cloud", OutboundDecision::Denied),
            ("ollama", OutboundDecision::Allowed)
        ]
    );
}

#[test]
fn controlled_projects_redact_and_wait_for_a_human() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    let preview = p.preview_outbound(request("cloud", &traffic())).unwrap();
    assert_eq!(preview.verdict(), &Verdict::NeedsApproval);
    let sent = user_text(preview.messages()).to_owned();
    for original in [
        SECRET,
        TOKEN,
        "10.20.30.40",
        "admin@example.com",
        "example.com",
    ] {
        assert!(!sent.contains(original), "{original} leaked: {sent}");
    }
    for placeholder in [
        "SECRET_001",
        "SECRET_002",
        "IP_001",
        "EMAIL_001",
        "HOST_001",
    ] {
        assert!(sent.contains(placeholder), "{placeholder} missing: {sent}");
    }
    assert!(preview.redactions() >= 5);
    assert_eq!(
        preview.bytes(),
        preview
            .messages()
            .iter()
            .map(|m| m.text.len() as u64)
            .sum::<u64>()
    );

    let err = p.release_outbound(preview, Approval::Policy).unwrap_err();
    assert!(matches!(err, Error::ApprovalRequired), "{err}");
    assert!(p.outbound_records().unwrap().is_empty());

    // The same values map to the same placeholders across requests.
    let again = p.preview_outbound(request("cloud", &traffic())).unwrap();
    assert_eq!(user_text(again.messages()), sent);
    let bytes = again.bytes();
    let Release::Sent(sendable) = p
        .release_outbound(again, Approval::Approve("checked preview".into()))
        .unwrap()
    else {
        panic!("approved request should be sent");
    };
    assert_eq!(user_text(sendable.messages()), sent);
    assert_eq!(sendable.model(), "m-1");
    assert_eq!(p.outbound_used_bytes().unwrap(), bytes);

    let preview = p.preview_outbound(request("cloud", "hello")).unwrap();
    let release = p
        .release_outbound(preview, Approval::Reject("not needed".into()))
        .unwrap();
    assert!(matches!(release, Release::Denied { ref reason, .. } if reason == "not needed"));

    let records = p.outbound_records().unwrap();
    assert_eq!(
        records
            .iter()
            .map(|r| (r.decision, r.decided_by, r.bytes_sent))
            .collect::<Vec<_>>(),
        [
            (OutboundDecision::Approved, DecidedBy::Human, bytes),
            (OutboundDecision::Rejected, DecidedBy::Human, 0)
        ]
    );
}

#[test]
fn open_projects_still_protect_secrets_and_personal_data() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    p.set_outbound_level(OutboundLevel::Open, Some("own lab"))
        .unwrap();
    let preview = p.preview_outbound(request("cloud", &traffic())).unwrap();
    assert_eq!(preview.verdict(), &Verdict::Allow);
    let sent = user_text(preview.messages()).to_owned();
    for original in [SECRET, TOKEN, "admin@example.com"] {
        assert!(!sent.contains(original), "{original} leaked: {sent}");
    }
    assert!(sent.contains("shop.example.com") && sent.contains("10.20.30.40"));
    assert!(matches!(
        p.release_outbound(preview, Approval::Policy).unwrap(),
        Release::Sent(_)
    ));
}

#[test]
fn project_hosts_and_url_hosts_are_replaced_consistently() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    p.add_asset(NewAsset {
        kind: AssetKind::Host,
        value: "intranet-db01".into(),
        origin: Actor::Human,
        origin_detail: None,
    })
    .unwrap();
    let text = "api.example.com calls intranet-db01 and https://cdn.vendor.test/x.js; \
                API.EXAMPLE.COM again; notes.txt stays";
    let preview = p.preview_outbound(request("cloud", text)).unwrap();
    let sent = user_text(preview.messages());
    for original in [
        "example.com",
        "EXAMPLE.COM",
        "intranet-db01",
        "cdn.vendor.test",
    ] {
        assert!(!sent.contains(original), "{original} leaked: {sent}");
    }
    assert!(sent.contains("notes.txt"), "{sent}");
    assert_eq!(sent.matches("HOST_001").count(), 2, "{sent}");
}

#[test]
fn replies_get_their_placeholders_restored() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    let preview = p.preview_outbound(request("cloud", &traffic())).unwrap();
    let sent = user_text(preview.messages()).to_owned();
    assert_eq!(p.restore_placeholders(&sent).unwrap(), traffic());
    assert_eq!(
        p.restore_placeholders("HOST_001 uses SECRET_001; HOST_999 is unknown")
            .unwrap(),
        format!("shop.example.com uses {SECRET}; HOST_999 is unknown")
    );
}

#[test]
fn unknown_and_disabled_services_are_denied() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    let preview = p.preview_outbound(request("nowhere", "hi")).unwrap();
    assert!(matches!(preview.verdict(), Verdict::Deny(r) if r.contains("not allowed")));

    p.set_outbound_service_status("ollama", ServiceStatus::Disabled)
        .unwrap();
    let preview = p.preview_outbound(request("ollama", "hi")).unwrap();
    assert!(matches!(preview.verdict(), Verdict::Deny(r) if r.contains("not allowed")));
    let err = p
        .set_outbound_service_status("nowhere", ServiceStatus::Active)
        .unwrap_err();
    assert!(matches!(err, Error::NotFound { .. }), "{err}");
}

#[test]
fn single_and_cumulative_limits_are_enforced() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    p.set_outbound_level(OutboundLevel::Open, Some("lab"))
        .unwrap();
    p.set_outbound_limits(
        OutboundLimits {
            per_request_bytes: 100,
            total_bytes: 120,
        },
        None,
    )
    .unwrap();
    let big = "x".repeat(200);
    let preview = p.preview_outbound(request("ollama", &big)).unwrap();
    assert!(matches!(preview.verdict(), Verdict::Deny(r) if r.contains("single")));

    // 24 bytes of system prompt + 60 = 84 per request: one fits, two do not.
    let text = "y".repeat(60);
    let first = p.preview_outbound(request("cloud", &text)).unwrap();
    assert_eq!(first.verdict(), &Verdict::Allow);
    assert!(matches!(
        p.release_outbound(first, Approval::Policy).unwrap(),
        Release::Sent(_)
    ));
    let second = p.preview_outbound(request("cloud", &text)).unwrap();
    assert!(matches!(second.verdict(), Verdict::Deny(r) if r.contains("total")));
    // Local models do not use up the external allowance.
    let local = p.preview_outbound(request("ollama", &text)).unwrap();
    assert_eq!(local.verdict(), &Verdict::Allow);
}

#[test]
fn raising_limits_needs_a_reason() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    let raised = OutboundLimits {
        per_request_bytes: 1 << 20,
        total_bytes: 1 << 30,
    };
    let err = p.set_outbound_limits(raised, None).unwrap_err();
    assert!(matches!(err, Error::ConfirmationRequired), "{err}");
    let err = p.set_outbound_limits(raised, Some("  ")).unwrap_err();
    assert!(matches!(err, Error::ConfirmationRequired), "{err}");
    p.set_outbound_limits(raised, Some("large codebase"))
        .unwrap();
    assert_eq!(p.outbound_limits().unwrap(), raised);

    let lowered = OutboundLimits {
        per_request_bytes: 10,
        total_bytes: 1 << 30,
    };
    p.set_outbound_limits(lowered, None).unwrap();
    assert_eq!(p.outbound_limits().unwrap(), lowered);
    let err = p
        .set_outbound_limits(
            OutboundLimits {
                per_request_bytes: 0,
                total_bytes: 1,
            },
            None,
        )
        .unwrap_err();
    assert!(matches!(err, Error::InvalidValue { .. }), "{err}");
}

#[test]
fn a_preview_is_stale_once_the_outbound_level_changes() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    p.set_outbound_level(OutboundLevel::Open, Some("lab"))
        .unwrap();
    let preview = p.preview_outbound(request("cloud", &traffic())).unwrap();
    p.set_outbound_level(OutboundLevel::Controlled, None)
        .unwrap();
    let err = p.release_outbound(preview, Approval::Policy).unwrap_err();
    assert!(matches!(err, Error::PreviewStale), "{err}");
    assert!(p.outbound_records().unwrap().is_empty());
}

#[test]
fn archived_projects_cannot_send() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    let preview = p.preview_outbound(request("ollama", "hi")).unwrap();
    p.archive("done").unwrap();
    assert!(matches!(
        p.preview_outbound(request("ollama", "hi")).unwrap_err(),
        Error::Archived
    ));
    assert!(matches!(
        p.release_outbound(preview, Approval::Policy).unwrap_err(),
        Error::Archived
    ));
}

#[test]
fn sent_content_is_stored_and_the_audit_log_holds_metadata_only() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    let before = audit_entries(&p);
    let preview = p.preview_outbound(request("cloud", &traffic())).unwrap();
    let digest = preview.content_sha256();
    p.release_outbound(preview, Approval::Approve("ok".into()))
        .unwrap();
    let preview = p.preview_outbound(request("cloud", "hi")).unwrap();
    assert_ne!(preview.content_sha256(), digest);
    p.release_outbound(preview, Approval::Reject("no".into()))
        .unwrap();
    assert_eq!(audit_entries(&p), before + 2);

    let records = p.outbound_records().unwrap();
    // The digest shown with a preview names exactly the content that is recorded.
    assert_eq!(records[0].content_sha256, digest);
    let stored = String::from_utf8(p.read_blob(&records[0].content_sha256).unwrap()).unwrap();
    assert!(
        stored.contains("SECRET_001") && !stored.contains(SECRET),
        "{stored}"
    );

    let log = std::fs::read_to_string(p.path().with_file_name("audit.jsonl")).unwrap();
    assert!(log.contains("outbound.decided"));
    assert!(log.contains(&records[0].content_sha256));
    for leaked in [
        SECRET,
        TOKEN,
        "SECRET_001",
        "shop.example.com",
        "You review HTTP traffic.",
    ] {
        assert!(!log.contains(leaked), "{leaked} in audit log");
    }
}

#[test]
fn version_0_databases_are_migrated_on_open() {
    let root = TempRoot::new();
    let ws = root.workspace();
    let p = new_project(&ws, Scenario::Pentest);
    let info = p.info().unwrap();
    let db = p.path().to_owned();
    drop(p);

    std::fs::remove_file(&db).unwrap();
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute_batch(include_str!("../../../docs/schema/project-v0.sql"))
        .unwrap();
    conn.execute(
        "INSERT INTO project (id, name, scenario, autonomy_level, outbound_level, status, created_at, updated_at)
         VALUES (?1, 'old', 'pentest', 'manual', 'controlled', 'active', 1, 1)",
        [&info.id],
    )
    .unwrap();
    drop(conn);

    let mut p = ws.open_project(&info.id).unwrap();
    assert!(p.outbound_services().unwrap().is_empty());
    assert_eq!(p.outbound_limits().unwrap().per_request_bytes, 64 * 1024);
    p.set_autonomy_level(AutonomyLevel::Copilot, None).unwrap();
    p.add_outbound_service(NewService {
        name: "ollama".into(),
        endpoint: "http://127.0.0.1:11434".into(),
        locality: ServiceLocality::Local,
        protocol: ModelProtocol::Ollama,
    })
    .unwrap();
    assert_eq!(
        p.outbound_services().unwrap()[0].protocol,
        ModelProtocol::Ollama
    );
    let preview = p.preview_outbound(request("ollama", "hi")).unwrap();
    assert!(matches!(
        p.release_outbound(preview, Approval::Policy).unwrap(),
        Release::Sent(_)
    ));
    drop(p);
    // Opening again does not migrate twice.
    ws.open_project(&info.id).unwrap();
}

#[test]
fn services_keep_their_protocol() {
    let root = TempRoot::new();
    let p = copilot(&root);
    let protocols: Vec<_> = p
        .outbound_services()
        .unwrap()
        .into_iter()
        .map(|s| (s.name, s.protocol))
        .collect();
    assert_eq!(
        protocols,
        [
            ("ollama".to_owned(), ModelProtocol::Ollama),
            ("cloud".to_owned(), ModelProtocol::Anthropic),
        ]
    );
    for (text, protocol) in [
        ("ollama", ModelProtocol::Ollama),
        ("openai", ModelProtocol::OpenAi),
        ("anthropic", ModelProtocol::Anthropic),
    ] {
        assert_eq!(text.parse::<ModelProtocol>().unwrap(), protocol);
        assert_eq!(protocol.as_str(), text);
    }
    assert!("gemini".parse::<ModelProtocol>().is_err());
}

#[test]
fn version_1_services_default_to_the_openai_protocol() {
    let root = TempRoot::new();
    let ws = root.workspace();
    let p = new_project(&ws, Scenario::Pentest);
    let info = p.info().unwrap();
    let db = p.path().to_owned();
    drop(p);

    std::fs::remove_file(&db).unwrap();
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute_batch(include_str!("../../../docs/schema/project-v0.sql"))
        .unwrap();
    conn.execute_batch(include_str!("../../../docs/schema/project-v1.sql"))
        .unwrap();
    conn.execute(
        "INSERT INTO project (id, name, scenario, autonomy_level, outbound_level, status, created_at, updated_at)
         VALUES (?1, 'old', 'pentest', 'copilot', 'controlled', 'active', 1, 1)",
        [&info.id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO outbound_service (id, name, endpoint, locality, status, origin, created_at, updated_at)
         VALUES ('s1', 'cloud', 'https://api.model.test/v1', 'external', 'active', 'human', 1, 1)",
        [],
    )
    .unwrap();
    drop(conn);

    let p = ws.open_project(&info.id).unwrap();
    let services = p.outbound_services().unwrap();
    assert_eq!(services.len(), 1);
    assert_eq!(services[0].protocol, ModelProtocol::OpenAi);
    drop(p);
    ws.open_project(&info.id).unwrap();
}
