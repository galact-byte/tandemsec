mod common;

use common::{TempRoot, new_project};
use tandem_project::{
    Actor, Confidence, Error, EvidenceKind, ExchangeSource, FieldWrite, FindingField,
    FindingStatus, HttpLocation, NewBody, NewEvidence, NewExchange, NewObservation,
    ObservationStatus, Project, Scenario, Severity,
};

fn record_exchange(p: &mut Project) -> String {
    p.record_exchange(NewExchange {
        source: ExchangeSource::Proxy,
        started_at: 1_800_000_000_000,
        duration_ms: Some(5),
        client_addr: None,
        method: "GET".into(),
        url: "https://shop.example.com/search?q=%3Cscript%3E".into(),
        http_version: "HTTP/1.1".into(),
        request_headers: vec![("host".into(), "shop.example.com".into())],
        request_body: None,
        status: Some(200),
        response_headers: Some(vec![("content-type".into(), "text/html".into())]),
        response_body: Some(NewBody {
            bytes: b"<script>".to_vec(),
            original_size: 8,
        }),
        error: None,
        origin: Actor::Tool,
        origin_detail: Some("tandem-proxy".into()),
    })
    .unwrap()
    .id
}

fn location(url: &str, parameter: &str) -> HttpLocation {
    HttpLocation {
        url: url.into(),
        method: Some("get".into()),
        parameter: Some(parameter.into()),
        http_exchange_id: None,
    }
}

fn xss(origin: Actor, url: &str) -> NewObservation {
    NewObservation {
        title: "Reflected XSS in q".into(),
        asset_id: None,
        vuln_class: Some("CWE-79".into()),
        location: Some(location(url, "q").into()),
        severity: Some(Severity::Medium),
        confidence: Some(Confidence::High),
        detail: Some("payload echoed unescaped".into()),
        evidence: Vec::new(),
        origin,
        origin_detail: Some("nuclei 3.4.0".into()),
    }
}

/// A tool observation promoted by a human; returns the finding id.
fn confirmed_finding(p: &mut Project) -> String {
    let obs = p
        .add_observation(xss(Actor::Tool, "https://shop.example.com/search?q=1"))
        .unwrap();
    p.promote_observations(&[obs.id.as_str()], "looks real")
        .unwrap()
        .remove(0)
}

#[test]
fn tool_observations_start_new_and_untrusted() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let added = p
        .add_observation(xss(Actor::Tool, "https://shop.example.com/search"))
        .unwrap();
    assert_eq!(added.finding_id, None);

    let obs = p.observation(&added.id).unwrap();
    assert_eq!(obs.status, ObservationStatus::New);
    assert!(!obs.trusted);
    assert_eq!(obs.vuln_class.as_deref(), Some("CWE-79"));
    assert_eq!(obs.severity, Some(Severity::Medium));
    assert_eq!(obs.confidence, Some(Confidence::High));
    assert_eq!(obs.finding_id, None);
    let loc = obs.location.unwrap();
    let loc = loc.as_http().unwrap();
    assert_eq!(loc.method.as_deref(), Some("GET"));
    assert_eq!(p.observations().unwrap().len(), 1);
    assert!(p.findings().unwrap().is_empty());
}

#[test]
fn promoting_creates_a_triage_finding_with_the_evidence() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let exchange = record_exchange(&mut p);
    let mut new = xss(Actor::Tool, "https://shop.example.com/search?q=1");
    new.evidence = vec![
        NewEvidence::Exchange {
            http_exchange_id: exchange.clone(),
            caption: Some("request with payload".into()),
        },
        NewEvidence::Content {
            kind: EvidenceKind::ToolOutput,
            bytes: b"[xss] matched".to_vec(),
            media_type: Some("text/plain".into()),
            caption: None,
        },
    ];
    let obs = p.add_observation(new).unwrap();

    let ids = p
        .promote_observations(&[obs.id.as_str()], "verified by hand")
        .unwrap();
    let finding = p.finding(&ids[0]).unwrap();
    assert_eq!(finding.status, FindingStatus::Triage);
    assert_eq!(finding.severity, Severity::Medium);
    assert_eq!(finding.vuln_class, "CWE-79");
    assert_eq!(finding.title, "Reflected XSS in q");
    assert_eq!(
        finding.description.as_deref(),
        Some("payload echoed unescaped")
    );
    assert_eq!(finding.origin, Actor::Tool);
    assert!(!finding.trusted);

    let evidence = p.finding_evidence(&finding.id).unwrap();
    assert_eq!(evidence.len(), 2);
    assert_eq!(evidence[0].kind, EvidenceKind::HttpExchange);
    assert_eq!(
        evidence[0].http_exchange_id.as_deref(),
        Some(exchange.as_str())
    );
    assert_eq!(evidence[0].caption.as_deref(), Some("request with payload"));
    assert_eq!(evidence[1].kind, EvidenceKind::ToolOutput);
    let sha = evidence[1].blob_sha256.as_deref().unwrap();
    assert_eq!(p.read_blob(sha).unwrap(), b"[xss] matched");

    let obs = p.observation(&obs.id).unwrap();
    assert_eq!(obs.status, ObservationStatus::Merged);
    assert_eq!(obs.finding_id.as_deref(), Some(finding.id.as_str()));

    let history = p.history("finding", &finding.id).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].new_value, "triage");
    assert_eq!(history[0].actor, Actor::Human);
    assert_eq!(history[0].reason.as_deref(), Some("verified by hand"));
}

#[test]
fn same_key_observations_join_the_existing_finding() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let finding = confirmed_finding(&mut p);

    // Query string, host case and default port do not change the location;
    // vuln class spelling is normalized.
    let mut again = xss(Actor::Ai, "https://SHOP.example.com:443/search?q=2#x");
    again.vuln_class = Some(" cwe-79".into());
    again.evidence = vec![NewEvidence::Content {
        kind: EvidenceKind::Screenshot,
        bytes: vec![0x89, b'P', b'N', b'G'],
        media_type: Some("image/png".into()),
        caption: None,
    }];
    let added = p.add_observation(again).unwrap();
    assert_eq!(added.finding_id.as_deref(), Some(finding.as_str()));
    assert_eq!(
        p.observation(&added.id).unwrap().status,
        ObservationStatus::Merged
    );
    assert_eq!(p.findings().unwrap().len(), 1);
    assert_eq!(p.finding_evidence(&finding).unwrap().len(), 1);

    // Another parameter is another location, so it stays a separate observation.
    let mut other = xss(Actor::Tool, "https://shop.example.com/search");
    other.location = Some(location("https://shop.example.com/search", "sort").into());
    assert_eq!(p.add_observation(other).unwrap().finding_id, None);
}

#[test]
fn tools_and_ai_cannot_confirm_or_reject() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let finding = confirmed_finding(&mut p);

    for (actor, status) in [
        (Actor::Tool, FindingStatus::Confirmed),
        (Actor::Ai, FindingStatus::FalsePositive),
        (Actor::Ai, FindingStatus::Fixed),
    ] {
        let err = p
            .set_finding_status(&finding, status, actor, "model says so")
            .unwrap_err();
        assert!(matches!(err, Error::NotPermitted { .. }), "{err}");
    }
    assert_eq!(
        p.set_finding_status(
            &finding,
            FindingStatus::PendingReview,
            Actor::Ai,
            "reproduced"
        )
        .unwrap(),
        FieldWrite::Applied
    );
    assert_eq!(
        p.finding(&finding).unwrap().status,
        FindingStatus::PendingReview
    );
}

#[test]
fn human_status_changes_lock_out_tools() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let finding = confirmed_finding(&mut p);

    assert_eq!(
        p.set_finding_status(
            &finding,
            FindingStatus::Confirmed,
            Actor::Human,
            "reproduced"
        )
        .unwrap(),
        FieldWrite::Applied
    );
    assert_eq!(
        p.set_finding_status(
            &finding,
            FindingStatus::PendingReview,
            Actor::Tool,
            "rescan"
        )
        .unwrap(),
        FieldWrite::SkippedLocked
    );
    assert_eq!(
        p.finding(&finding).unwrap().status,
        FindingStatus::Confirmed
    );
    assert_eq!(
        p.set_finding_status(&finding, FindingStatus::Confirmed, Actor::Human, "again")
            .unwrap(),
        FieldWrite::Unchanged
    );

    let history = p.history("finding", &finding).unwrap();
    let last = history.last().unwrap();
    assert_eq!(last.old_value.as_deref(), Some("triage"));
    assert_eq!(last.new_value, "confirmed");
    assert_eq!(last.reason.as_deref(), Some("reproduced"));
}

#[test]
fn status_changes_need_a_reason() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let finding = confirmed_finding(&mut p);
    let err = p
        .set_finding_status(&finding, FindingStatus::Confirmed, Actor::Human, "  ")
        .unwrap_err();
    assert!(matches!(err, Error::InvalidValue { .. }), "{err}");
    let err = p.promote_observations(&["missing"], " ").unwrap_err();
    assert!(matches!(err, Error::InvalidValue { .. }), "{err}");
}

#[test]
fn human_edits_are_not_overwritten() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let finding = confirmed_finding(&mut p);

    assert_eq!(
        p.update_finding(&finding, FindingField::Severity, "high", Actor::Human, None)
            .unwrap(),
        FieldWrite::Applied
    );
    assert_eq!(
        p.update_finding(&finding, FindingField::Severity, "low", Actor::Tool, None)
            .unwrap(),
        FieldWrite::SkippedLocked
    );
    assert_eq!(
        p.update_finding(
            &finding,
            FindingField::Remediation,
            "encode output",
            Actor::Ai,
            None
        )
        .unwrap(),
        FieldWrite::Applied
    );
    let f = p.finding(&finding).unwrap();
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.remediation.as_deref(), Some("encode output"));

    let err = p
        .update_finding(
            &finding,
            FindingField::Severity,
            "severe",
            Actor::Human,
            None,
        )
        .unwrap_err();
    assert!(matches!(err, Error::InvalidValue { .. }), "{err}");
    let err = p
        .update_finding(&finding, FindingField::Title, " ", Actor::Human, None)
        .unwrap_err();
    assert!(matches!(err, Error::InvalidValue { .. }), "{err}");
}

#[test]
fn promotion_needs_a_vuln_class_and_a_new_observation() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let mut note = xss(Actor::Human, "https://shop.example.com/");
    note.vuln_class = None;
    let note = p.add_observation(note).unwrap();
    assert!(p.observation(&note.id).unwrap().trusted);
    let err = p
        .promote_observations(&[note.id.as_str()], "ok")
        .unwrap_err();
    assert!(matches!(err, Error::InvalidValue { .. }), "{err}");
    assert_eq!(
        p.observation(&note.id).unwrap().status,
        ObservationStatus::New
    );

    let obs = p
        .add_observation(xss(Actor::Tool, "https://shop.example.com/a"))
        .unwrap();
    p.dismiss_observation(&obs.id, "scanner noise").unwrap();
    assert_eq!(
        p.observation(&obs.id).unwrap().status,
        ObservationStatus::Dismissed
    );
    let err = p
        .promote_observations(&[obs.id.as_str()], "ok")
        .unwrap_err();
    assert!(matches!(err, Error::InvalidValue { .. }), "{err}");
    assert!(p.findings().unwrap().is_empty());
}

#[test]
fn batch_promotion_is_all_or_nothing() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let a = p
        .add_observation(xss(Actor::Tool, "https://shop.example.com/a"))
        .unwrap();
    let err = p
        .promote_observations(&[a.id.as_str(), "missing"], "batch")
        .unwrap_err();
    assert!(matches!(err, Error::NotFound { .. }), "{err}");
    assert!(p.findings().unwrap().is_empty());
    assert_eq!(p.observation(&a.id).unwrap().status, ObservationStatus::New);

    // Two observations with one key in one batch end up in one finding.
    let b = p
        .add_observation(xss(Actor::Tool, "https://shop.example.com/a?x=1"))
        .unwrap();
    let ids = p
        .promote_observations(&[a.id.as_str(), b.id.as_str()], "batch")
        .unwrap();
    assert_eq!(ids[0], ids[1]);
    assert_eq!(p.findings().unwrap().len(), 1);
}

#[test]
fn bad_evidence_stores_nothing() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let mut new = xss(Actor::Tool, "https://shop.example.com/");
    new.evidence = vec![NewEvidence::Exchange {
        http_exchange_id: "no-such-exchange".into(),
        caption: None,
    }];
    let err = p.add_observation(new).unwrap_err();
    assert!(matches!(err, Error::NotFound { .. }), "{err}");

    let mut new = xss(Actor::Tool, "https://shop.example.com/");
    new.evidence = vec![NewEvidence::Content {
        kind: EvidenceKind::HttpExchange,
        bytes: b"x".to_vec(),
        media_type: None,
        caption: None,
    }];
    let err = p.add_observation(new).unwrap_err();
    assert!(matches!(err, Error::InvalidValue { .. }), "{err}");

    let mut new = xss(Actor::Tool, "not a url");
    new.evidence = Vec::new();
    let err = p.add_observation(new).unwrap_err();
    assert!(matches!(err, Error::InvalidValue { .. }), "{err}");
    assert!(p.observations().unwrap().is_empty());
}

#[test]
fn archived_projects_refuse_observations() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    p.archive("done").unwrap();
    let err = p
        .add_observation(xss(Actor::Tool, "https://shop.example.com/"))
        .unwrap_err();
    assert!(matches!(err, Error::Archived), "{err}");
}
