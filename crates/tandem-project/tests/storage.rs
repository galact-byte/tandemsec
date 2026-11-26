mod common;

use common::{TempRoot, new_project};
use tandem_project::{
    Actor, ExchangeSource, NewBody, NewExchange, Project, Scenario, StorageUsage,
};

fn exchange(url: &str, content_type: &str, body: &[u8]) -> NewExchange {
    NewExchange {
        source: ExchangeSource::Proxy,
        started_at: 1_800_000_000_000,
        duration_ms: Some(5),
        client_addr: None,
        method: "GET".into(),
        url: url.into(),
        http_version: "HTTP/1.1".into(),
        request_headers: vec![("host".into(), "example.com".into())],
        request_body: None,
        status: Some(200),
        response_headers: Some(vec![("content-type".into(), content_type.into())]),
        response_body: Some(NewBody {
            bytes: body.to_vec(),
            original_size: body.len() as u64,
        }),
        error: None,
        origin: Actor::Tool,
        origin_detail: None,
    }
}

fn file_len(p: &Project, name: &str) -> u64 {
    std::fs::metadata(p.path().with_file_name(name))
        .map(|m| m.len())
        .unwrap_or(0)
}

#[test]
fn usage_adds_up_database_bodies_and_audit_log() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let empty = p.storage_usage().unwrap();
    assert_eq!(empty.body_files, 0);
    assert_eq!(empty.bodies, 0);

    let js = vec![b'a'; 3000];
    let css = vec![b'b'; 500];
    p.record_exchange(exchange("https://example.com/a.js", "text/javascript", &js))
        .unwrap();
    // Same body again: stored once.
    p.record_exchange(exchange("https://example.com/b.js", "text/javascript", &js))
        .unwrap();
    p.record_exchange(exchange("https://example.com/c.css", "text/css", &css))
        .unwrap();
    // Static media keeps metadata only and takes no body space.
    p.record_exchange(exchange(
        "https://example.com/d.png",
        "image/png",
        &[7; 4000],
    ))
    .unwrap();

    let usage = p.storage_usage().unwrap();
    assert_eq!(usage.body_files, 2, "{usage:?}");
    assert_eq!(usage.bodies, 3500, "{usage:?}");
    assert_eq!(usage.database, file_len(&p, "project.db"), "{usage:?}");
    assert!(usage.database > 0);
    assert_eq!(usage.audit_log, file_len(&p, "audit.jsonl"), "{usage:?}");
    assert_eq!(
        usage.total(),
        usage.database + usage.bodies + usage.audit_log,
        "{usage:?}"
    );
}

#[test]
fn total_is_the_sum_of_its_parts() {
    let usage = StorageUsage {
        database: 10,
        bodies: 200,
        body_files: 3,
        audit_log: 4,
    };
    assert_eq!(usage.total(), 214);
}
