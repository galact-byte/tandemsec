mod common;

use std::path::Path;

use common::{TempRoot, new_project};
use tandem_project::{
    Approval, AutonomyLevel, Error, MessageRole, ModelProtocol, NewRule, NewService,
    OutboundMessage, OutboundRequest, Project, RedactionKey, RuleEffect, Scenario, ServiceLocality,
    TargetKind,
};

const SECRET: &str = "s3cr3t-Pa55";

/// A Copilot pentest project with one local and one external service.
fn project(root: &TempRoot) -> Project {
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    p.set_autonomy_level(AutonomyLevel::Copilot, None).unwrap();
    for (name, endpoint, locality, protocol) in [
        (
            "ollama",
            "http://127.0.0.1:11434",
            ServiceLocality::Local,
            ModelProtocol::Ollama,
        ),
        (
            "cloud",
            "https://api.model.test/v1",
            ServiceLocality::External,
            ModelProtocol::Anthropic,
        ),
    ] {
        p.add_outbound_service(NewService {
            name: name.into(),
            endpoint: endpoint.into(),
            locality,
            protocol,
        })
        .unwrap();
    }
    p.add_rule(NewRule::new(
        RuleEffect::Allow,
        TargetKind::Domain,
        "example.com",
    ))
    .unwrap();
    p
}

fn request(service: &str, text: &str) -> OutboundRequest {
    OutboundRequest {
        service: service.into(),
        model: "m-1".into(),
        messages: vec![OutboundMessage {
            role: MessageRole::User,
            text: text.into(),
        }],
    }
}

fn text() -> String {
    format!("POST /login HTTP/1.1\nHost: shop.example.com\n\npassword={SECRET}&user=alice")
}

fn sent(p: &mut Project, text: &str) -> String {
    let preview = p.preview_outbound(request("cloud", text)).unwrap();
    preview.messages()[0].text.clone()
}

fn key() -> (RedactionKey, String) {
    let key = RedactionKey::generate().unwrap();
    let recovery = key.recovery();
    (key, recovery)
}

fn reopen(root: &TempRoot, p: Project) -> Project {
    let id = p.info().unwrap().id;
    drop(p);
    root.workspace().open_project(&id).unwrap()
}

/// Every byte of the database files, WAL included.
fn database_bytes(db: &Path) -> Vec<u8> {
    let dir = db.parent().unwrap();
    let mut all = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if name.starts_with("project.db") {
            all.extend(std::fs::read(&path).unwrap());
        }
    }
    all
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w == needle.as_bytes())
}

#[test]
fn external_previews_need_the_redaction_key_and_local_ones_do_not() {
    let root = TempRoot::new();
    let mut p = project(&root);
    assert!(!p.redaction_key_bound().unwrap());
    assert!(matches!(
        p.preview_outbound(request("cloud", &text())).unwrap_err(),
        Error::RedactionLocked
    ));
    p.preview_outbound(request("ollama", &text())).unwrap();

    p.unlock_redaction(key().0).unwrap();
    assert!(p.redaction_key_bound().unwrap());
    assert!(sent(&mut p, &text()).contains("SECRET_001"));
}

#[test]
fn mapped_values_never_reach_the_database_in_plaintext() {
    let root = TempRoot::new();
    let mut p = project(&root);
    p.unlock_redaction(key().0).unwrap();
    let out = sent(&mut p, &text());
    assert!(!out.contains(SECRET), "{out}");
    let db = p.path().to_owned();
    drop(p);

    let bytes = database_bytes(&db);
    assert!(!bytes.is_empty());
    for value in [SECRET, "shop.example.com"] {
        assert!(!contains(&bytes, value), "{value} stored in plaintext");
    }
}

#[test]
fn the_same_key_keeps_placeholders_and_restores_replies_after_reopening() {
    let root = TempRoot::new();
    let mut p = project(&root);
    let (k, recovery) = key();
    p.unlock_redaction(k).unwrap();
    let first = sent(&mut p, &text());

    let mut p = reopen(&root, p);
    p.unlock_redaction(RedactionKey::from_recovery(&recovery).unwrap())
        .unwrap();
    assert_eq!(sent(&mut p, &text()), first);
    assert_eq!(p.restore_placeholders(&first).unwrap(), text());
}

#[test]
fn ciphertexts_swapped_between_entries_are_rejected() {
    let root = TempRoot::new();
    let mut p = project(&root);
    let (k, recovery) = key();
    p.unlock_redaction(k).unwrap();
    let redacted = sent(&mut p, "password=first-Pa55&token=second-T0k");
    assert_eq!(redacted, "password=SECRET_001&token=SECRET_002");
    let db = p.path().to_owned();
    let id = p.info().unwrap().id;
    drop(p);

    // Swap the ciphertexts of the two entries behind the project's back.
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute_batch(
        "UPDATE redaction_entry SET sealed = CASE placeholder
             WHEN 'SECRET_001' THEN (SELECT sealed FROM redaction_entry WHERE placeholder = 'SECRET_002')
             WHEN 'SECRET_002' THEN (SELECT sealed FROM redaction_entry WHERE placeholder = 'SECRET_001')
         END
         WHERE placeholder IN ('SECRET_001', 'SECRET_002')",
    )
    .unwrap();
    drop(conn);

    let mut p = root.workspace().open_project(&id).unwrap();
    p.unlock_redaction(RedactionKey::from_recovery(&recovery).unwrap())
        .unwrap();
    assert!(matches!(
        p.restore_placeholders("SECRET_001").unwrap_err(),
        Error::RedactionCorrupt(ph) if ph == "SECRET_001"
    ));
}

#[test]
fn sealed_entries_cannot_be_restored_without_the_key() {
    let root = TempRoot::new();
    let mut p = project(&root);
    p.unlock_redaction(key().0).unwrap();
    let first = sent(&mut p, &text());

    let p = reopen(&root, p);
    assert!(p.redaction_key_bound().unwrap());
    assert!(matches!(
        p.restore_placeholders(&first).unwrap_err(),
        Error::RedactionLocked
    ));
    assert_eq!(
        p.restore_placeholders("no placeholders here").unwrap(),
        "no placeholders here"
    );
}

#[test]
fn a_key_of_another_project_is_refused() {
    let root = TempRoot::new();
    let mut p = project(&root);
    let (k, recovery) = key();
    p.unlock_redaction(k).unwrap();
    let first = sent(&mut p, &text());

    let mut p = reopen(&root, p);
    assert!(matches!(
        p.unlock_redaction(key().0).unwrap_err(),
        Error::RedactionKeyMismatch
    ));
    // The refused key changed nothing: the right one still works.
    p.unlock_redaction(RedactionKey::from_recovery(&recovery).unwrap())
        .unwrap();
    assert_eq!(p.restore_placeholders(&first).unwrap(), text());
}

#[test]
fn recovery_text_round_trips_and_garbage_is_rejected() {
    let (k, recovery) = key();
    assert_eq!(recovery.len(), 64);
    assert!(recovery.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(
        RedactionKey::from_recovery(&format!("  {}\n", recovery.to_uppercase()))
            .unwrap()
            .recovery(),
        recovery
    );
    assert_ne!(key().1, recovery, "keys must be random");
    assert!(!format!("{k:?}").contains(&recovery));
    for bad in [
        "",
        "abc",
        &recovery[..62],
        &format!("{}zz", &recovery[..62]),
    ] {
        assert!(
            matches!(
                RedactionKey::from_recovery(bad).unwrap_err(),
                Error::InvalidValue { .. }
            ),
            "{bad:?}"
        );
    }
}

#[test]
fn reset_starts_a_new_mapping_with_a_new_key() {
    let root = TempRoot::new();
    let mut p = project(&root);
    p.unlock_redaction(key().0).unwrap();
    sent(&mut p, &text());
    sent(&mut p, "token=another-secret-value");

    // The old key is lost: only an explicit, reasoned reset helps.
    let mut p = reopen(&root, p);
    assert!(matches!(
        p.reset_redaction(key().0, "  ").unwrap_err(),
        Error::ConfirmationRequired
    ));
    assert_eq!(
        p.reset_redaction(key().0, "credential store was wiped")
            .unwrap(),
        3
    );
    assert_eq!(p.restore_placeholders("SECRET_002").unwrap(), "SECRET_002");
    let again = sent(&mut p, &text());
    assert!(again.contains("SECRET_001"), "{again}");
    assert_eq!(p.restore_placeholders(&again).unwrap(), text());

    let log = std::fs::read_to_string(p.path().with_file_name("audit.jsonl")).unwrap();
    assert!(log.contains("redaction.reset"), "{log}");
    assert!(log.contains("credential store was wiped"), "{log}");
    assert!(!log.contains(SECRET));
    assert!(matches!(
        p.verify_audit().unwrap(),
        tandem_project::AuditStatus::Intact { .. }
    ));
}

#[test]
fn a_preview_made_before_a_reset_cannot_be_released() {
    let root = TempRoot::new();
    let mut p = project(&root);
    p.unlock_redaction(key().0).unwrap();
    let preview = p.preview_outbound(request("cloud", &text())).unwrap();
    p.reset_redaction(key().0, "start over").unwrap();
    assert!(matches!(
        p.release_outbound(preview, Approval::Approve("ok".into()))
            .unwrap_err(),
        Error::PreviewStale
    ));
}

#[test]
fn archived_projects_cannot_reset_the_mapping() {
    let root = TempRoot::new();
    let mut p = project(&root);
    p.archive("done").unwrap();
    assert!(matches!(
        p.reset_redaction(key().0, "why not").unwrap_err(),
        Error::Archived
    ));
}

#[test]
fn version_2_plaintext_mappings_are_encrypted_on_first_unlock() {
    let root = TempRoot::new();
    let ws = root.workspace();
    let p = new_project(&ws, Scenario::Pentest);
    let info = p.info().unwrap();
    let db = p.path().to_owned();
    drop(p);

    std::fs::remove_file(&db).unwrap();
    let conn = rusqlite::Connection::open(&db).unwrap();
    for sql in [
        include_str!("../../../docs/schema/project-v0.sql"),
        include_str!("../../../docs/schema/project-v1.sql"),
        include_str!("../../../docs/schema/project-v2.sql"),
    ] {
        conn.execute_batch(sql).unwrap();
    }
    conn.execute(
        "INSERT INTO project (id, name, scenario, autonomy_level, outbound_level, status, created_at, updated_at)
         VALUES (?1, 'old', 'pentest', 'copilot', 'controlled', 'active', 1, 1)",
        [&info.id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO redaction_entry (placeholder, kind, value, created_at)
         VALUES ('SECRET_001', 'secret', ?1, 1)",
        [SECRET],
    )
    .unwrap();
    drop(conn);

    let mut p = ws.open_project(&info.id).unwrap();
    // Old plaintext entries stay readable until a key is supplied.
    assert!(!p.redaction_key_bound().unwrap());
    assert_eq!(p.restore_placeholders("SECRET_001").unwrap(), SECRET);
    p.add_outbound_service(NewService {
        name: "cloud".into(),
        endpoint: "https://api.model.test/v1".into(),
        locality: ServiceLocality::External,
        protocol: ModelProtocol::Anthropic,
    })
    .unwrap();
    p.unlock_redaction(key().0).unwrap();
    assert_eq!(p.restore_placeholders("SECRET_001").unwrap(), SECRET);
    assert_eq!(
        sent(&mut p, &format!("password={SECRET}")),
        "password=SECRET_001"
    );
    drop(p);

    assert!(!contains(&database_bytes(&db), SECRET));
}
