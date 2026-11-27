mod common;

use common::{TempRoot, new_project};
use serde_json::Value;
use tandem_project::{
    Actor, AuditStatus, Error, EvidenceKind, ExchangeSource, FindingStatus, HttpLocation, NewBody,
    NewEvidence, NewExchange, NewObservation, Project, Scenario,
};

fn exchange(p: &mut Project, path: &str, body: &[u8]) -> String {
    p.record_exchange(NewExchange {
        source: ExchangeSource::Proxy,
        started_at: 1_800_000_000_000,
        duration_ms: Some(5),
        client_addr: None,
        method: "POST".into(),
        url: format!("https://shop.example.com{path}"),
        http_version: "HTTP/1.1".into(),
        request_headers: vec![("host".into(), "shop.example.com".into())],
        request_body: Some(NewBody {
            bytes: format!("req {path}").into_bytes(),
            original_size: 4 + path.len() as u64,
        }),
        status: Some(200),
        response_headers: Some(vec![("content-type".into(), "text/html".into())]),
        response_body: Some(NewBody {
            bytes: body.to_vec(),
            original_size: body.len() as u64,
        }),
        error: None,
        origin: Actor::Tool,
        origin_detail: Some("tandem-proxy".into()),
    })
    .unwrap()
    .id
}

/// A finding backed by `exchange_id`, moved to `status` by a human.
fn finding(p: &mut Project, param: &str, exchange_id: &str, status: FindingStatus) -> String {
    let obs = p
        .add_observation(NewObservation {
            title: format!("XSS in {param}"),
            asset_id: None,
            vuln_class: Some("CWE-79".into()),
            location: Some(
                HttpLocation {
                    url: "https://shop.example.com/search".into(),
                    method: Some("post".into()),
                    parameter: Some(param.into()),
                    http_exchange_id: None,
                }
                .into(),
            ),
            severity: None,
            confidence: None,
            detail: None,
            evidence: vec![NewEvidence::Exchange {
                http_exchange_id: exchange_id.into(),
                caption: None,
            }],
            origin: Actor::Tool,
            origin_detail: None,
        })
        .unwrap();
    let id = p
        .promote_observations(&[obs.id.as_str()], "worth a look")
        .unwrap()
        .remove(0);
    if status != FindingStatus::Triage {
        p.set_finding_status(&id, status, Actor::Human, "checked by hand")
            .unwrap();
    }
    id
}

fn audit_events(p: &Project) -> Vec<Value> {
    std::fs::read_to_string(p.path().with_file_name("audit.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn response_sha(p: &Project, id: &str) -> Option<String> {
    p.exchange(id).unwrap().response_body.unwrap().sha256
}

#[test]
fn purge_keeps_only_evidence_of_reported_findings() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);

    let confirmed = exchange(&mut p, "/confirmed", b"<p>confirmed</p>");
    let fixed = exchange(&mut p, "/fixed", b"<p>fixed</p>");
    let triage = exchange(&mut p, "/triage", b"<p>triage only</p>");
    let plain = exchange(&mut p, "/plain", &[b'x'; 2000]);
    // Same response as the confirmed exchange: the blob must survive.
    let shared = exchange(&mut p, "/shared", b"<p>confirmed</p>");

    finding(&mut p, "a", &confirmed, FindingStatus::Confirmed);
    finding(&mut p, "b", &fixed, FindingStatus::Fixed);
    finding(&mut p, "c", &triage, FindingStatus::Triage);

    // Tool output is evidence content, not traffic, and is never purged.
    let tool_obs = p
        .add_observation(NewObservation {
            title: "open port".into(),
            asset_id: None,
            vuln_class: None,
            location: None,
            severity: None,
            confidence: None,
            detail: None,
            evidence: vec![
                NewEvidence::Content {
                    kind: EvidenceKind::ToolOutput,
                    bytes: b"80/tcp open".to_vec(),
                    media_type: Some("text/plain".into()),
                    caption: None,
                },
                // Same bytes as a purged request body: evidence keeps the blob.
                NewEvidence::Content {
                    kind: EvidenceKind::ToolOutput,
                    bytes: b"req /triage".to_vec(),
                    media_type: None,
                    caption: None,
                },
            ],
            origin: Actor::Tool,
            origin_detail: None,
        })
        .unwrap();

    let before = p.storage_usage().unwrap();
    p.archive("engagement closed").unwrap();
    let purge = p.purge_traffic_bodies("report delivered").unwrap();

    // triage, plain and shared lose both bodies; the shared response and the
    // triage request (also tool evidence) stay on disk.
    assert_eq!(purge.exchanges, 3);
    let freed: u64 = [
        "<p>triage only</p>".len(),
        "req /plain".len(),
        2000,
        "req /shared".len(),
    ]
    .iter()
    .map(|n| *n as u64)
    .sum();
    assert_eq!(purge.blobs, 4);
    assert_eq!(purge.bytes, freed);

    for id in [&confirmed, &fixed] {
        let ex = p.exchange(id).unwrap();
        let sha = ex.response_body.unwrap().sha256.expect("kept");
        assert!(!p.read_blob(&sha).unwrap().is_empty());
        assert!(ex.request_body.unwrap().sha256.is_some());
    }
    for id in [&triage, &plain, &shared] {
        let ex = p.exchange(id).unwrap();
        let resp = ex.response_body.unwrap();
        assert_eq!(resp.sha256, None);
        assert_eq!(resp.stored, None);
        assert!(resp.size > 0, "original size is metadata and stays");
        assert_eq!(ex.request_body.unwrap().sha256, None);
    }
    assert!(response_sha(&p, &confirmed).is_some());

    let tool_evidence = p.observation_evidence(&tool_obs.id).unwrap();
    let tool_sha = tool_evidence[0].blob_sha256.clone().unwrap();
    assert_eq!(p.read_blob(&tool_sha).unwrap(), b"80/tcp open");
    let shared_sha = tool_evidence[1].blob_sha256.clone().unwrap();
    assert_eq!(p.read_blob(&shared_sha).unwrap(), b"req /triage");

    let after = p.storage_usage().unwrap();
    assert_eq!(after.body_files, before.body_files - 4);
    assert_eq!(after.bodies, before.bodies - freed);

    assert!(matches!(
        p.verify_audit().unwrap(),
        AuditStatus::Intact { .. }
    ));
    let events = audit_events(&p);
    let last = events.last().unwrap();
    assert_eq!(last["event"], "traffic.bodies_purged");
    assert_eq!(last["actor"], "human");
    assert_eq!(last["data"]["reason"], "report delivered");
    assert_eq!(last["data"]["exchanges"], 3);
    assert_eq!(last["data"]["blobs"], 4);
    assert_eq!(last["data"]["bytes"], freed);

    // Nothing left to remove; a repeat changes nothing and logs nothing.
    let again = p.purge_traffic_bodies("again").unwrap();
    assert_eq!((again.exchanges, again.blobs, again.bytes), (0, 0, 0));
    assert_eq!(audit_events(&p).len(), events.len());
}

#[test]
fn purge_needs_an_archived_project_and_a_reason() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let id = exchange(&mut p, "/page", b"<p>body</p>");
    let audit_len = audit_events(&p).len();

    assert!(matches!(
        p.purge_traffic_bodies("done"),
        Err(Error::NotArchived)
    ));
    p.archive("closed").unwrap();
    let audit_len = audit_len + 1;
    assert!(matches!(
        p.purge_traffic_bodies("  "),
        Err(Error::InvalidValue {
            field: "reason",
            ..
        })
    ));

    assert!(response_sha(&p, &id).is_some());
    assert_eq!(p.storage_usage().unwrap().body_files, 2);
    assert_eq!(audit_events(&p).len(), audit_len);
}
