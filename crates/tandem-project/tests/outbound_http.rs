mod common;

use common::{TempRoot, new_project};
use tandem_project::{
    Approval, AutonomyLevel, Error, HttpOutboundRequest, HttpRelease, MessageRole, ModelProtocol,
    NewHttpService, NewService, OutboundLevel, OutboundMessage, OutboundPurpose, OutboundRequest,
    RedactionKey, Scenario, ServiceLocality, ServiceStatus, Verdict,
};

fn project(root: &TempRoot) -> tandem_project::Project {
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    p.unlock_redaction(RedactionKey::generate().unwrap())
        .unwrap();
    p.add_http_service(NewHttpService {
        name: "search".into(),
        endpoint: "https://search.example.test/api/".into(),
        locality: ServiceLocality::External,
        purpose: OutboundPurpose::AssetSearch,
    })
    .unwrap();
    p
}

fn request() -> HttpOutboundRequest {
    HttpOutboundRequest {
        service: "search".into(),
        purpose: OutboundPurpose::AssetSearch,
        method: "POST".into(),
        path: "search".into(),
        query: vec![("page".into(), "1".into())],
        headers: vec![("content-type".into(), "application/json".into())],
        body: r#"{"query":"ip=10.20.30.40","password":"must-not-leave","email":"a@example.test"}"#
            .into(),
        raw_targets: vec!["10.20.30.40".into()],
        credential: None,
        query_encodings: vec![],
    }
}

#[test]
fn manual_http_requires_explicit_approval_and_retains_model_manual_denial() {
    let root = TempRoot::new();
    let mut p = project(&root);
    assert_eq!(p.info().unwrap().autonomy_level, AutonomyLevel::Manual);
    let preview = p.preview_http_outbound(request()).unwrap();
    assert_eq!(preview.verdict(), &Verdict::NeedsApproval);
    assert!(preview.request().body.contains("10.20.30.40"));
    assert!(!preview.request().body.contains("must-not-leave"));
    assert!(!preview.request().body.contains("a@example.test"));
    assert_eq!(
        preview.request().url,
        "https://search.example.test/api/search?page=1"
    );
    assert!(matches!(
        p.release_http_outbound(preview, Approval::Policy),
        Err(Error::ApprovalRequired)
    ));
    assert!(p.outbound_records().unwrap().is_empty());

    let preview = p.preview_http_outbound(request()).unwrap();
    let expected = preview.content_sha256();
    let HttpRelease::Sent(sendable) = p
        .release_http_outbound(preview, Approval::Approve("specific search".into()))
        .unwrap()
    else {
        panic!("approved search should be released")
    };
    assert_eq!(sendable.content_sha256(), expected);
    assert!(sendable.request().body.contains("10.20.30.40"));
    assert_eq!(p.info().unwrap().outbound_level, OutboundLevel::Controlled);
    let records = p.outbound_records().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].purpose, OutboundPurpose::AssetSearch);
    assert_eq!(records[0].content_sha256, expected);
    assert!(p.outbound_used_bytes().unwrap() > 0);
    assert!(matches!(
        p.verify_audit().unwrap(),
        tandem_project::AuditStatus::Intact { .. }
    ));

    p.add_outbound_service(NewService {
        name: "model".into(),
        endpoint: "https://model.example.test".into(),
        locality: ServiceLocality::External,
        protocol: ModelProtocol::OpenAi,
    })
    .unwrap();
    let preview = p
        .preview_outbound(OutboundRequest {
            service: "model".into(),
            model: "m".into(),
            messages: vec![OutboundMessage {
                role: MessageRole::User,
                text: "hello".into(),
            }],
        })
        .unwrap();
    assert!(matches!(preview.verdict(), Verdict::Deny(reason) if reason.contains("manual")));
}

#[test]
fn raw_exception_is_exact_and_never_exempts_secrets_or_other_targets() {
    let root = TempRoot::new();
    let mut p = project(&root);
    let mut req = request();
    req.body = r#"{"ip":"10.20.30.40","other":"10.20.30.41","password":"10.20.30.40"}"#.into();
    let preview = p.preview_http_outbound(req).unwrap();
    let body: serde_json::Value = serde_json::from_str(&preview.request().body).unwrap();
    assert_eq!(body["ip"], "10.20.30.40");
    assert_ne!(body["other"], "10.20.30.41");
    assert_ne!(body["password"], "10.20.30.40");

    let mut req = request();
    req.raw_targets.clear();
    let preview = p.preview_http_outbound(req).unwrap();
    assert!(!preview.request().body.contains("10.20.30.40"));
}

#[test]
fn strict_disabled_wrong_purpose_and_unknown_services_cannot_be_approved() {
    let root = TempRoot::new();
    let mut p = project(&root);
    p.set_outbound_level(OutboundLevel::Strict, None).unwrap();
    let preview = p.preview_http_outbound(request()).unwrap();
    assert!(matches!(preview.verdict(), Verdict::Deny(reason) if reason.contains("strict")));
    assert!(matches!(
        p.release_http_outbound(preview, Approval::Approve("cannot override".into()))
            .unwrap(),
        HttpRelease::Denied { .. }
    ));
    p.set_outbound_level(OutboundLevel::Controlled, Some("restore test policy"))
        .unwrap();
    for (service, purpose) in [
        ("missing", OutboundPurpose::AssetSearch),
        ("search", OutboundPurpose::Oob),
    ] {
        let mut req = request();
        req.service = service.into();
        req.purpose = purpose;
        let preview = p.preview_http_outbound(req).unwrap();
        assert!(matches!(preview.verdict(), Verdict::Deny(_)));
        assert!(matches!(
            p.release_http_outbound(preview, Approval::Approve("cannot override".into()))
                .unwrap(),
            HttpRelease::Denied { .. }
        ));
    }
    p.set_outbound_service_status("search", ServiceStatus::Disabled)
        .unwrap();
    let preview = p.preview_http_outbound(request()).unwrap();
    assert!(matches!(preview.verdict(), Verdict::Deny(_)));
}

#[test]
fn previews_are_bound_to_project_service_and_live_policy() {
    let root = TempRoot::new();
    let mut p = project(&root);
    let preview = p.preview_http_outbound(request()).unwrap();
    p.set_outbound_service_status("search", ServiceStatus::Disabled)
        .unwrap();
    assert!(matches!(
        p.release_http_outbound(preview, Approval::Approve("old review".into())),
        Err(Error::PreviewStale)
    ));
    p.set_outbound_service_status("search", ServiceStatus::Active)
        .unwrap();
    let preview = p.preview_http_outbound(request()).unwrap();
    let root2 = TempRoot::new();
    let mut other = project(&root2);
    assert!(matches!(
        other.release_http_outbound(preview, Approval::Approve("wrong project".into())),
        Err(Error::PreviewStale)
    ));
}

#[test]
fn prepared_approvals_survive_reopening_but_cannot_be_replayed() {
    let root = TempRoot::new();
    let mut p = project(&root);
    // A local service needs no unlocked redaction key after reopening.
    p.add_http_service(NewHttpService {
        name: "local".into(),
        endpoint: "http://127.0.0.1:18080/api/".into(),
        locality: ServiceLocality::Local,
        purpose: OutboundPurpose::AssetSearch,
    })
    .unwrap();
    let mut req = request();
    req.service = "local".into();
    let (id, preview) = p.prepare_http_outbound(req.clone()).unwrap();
    let sha = preview.content_sha256();
    let pid = p.id().to_owned();
    drop(p);
    let mut p = root.workspace().open_project(&pid).unwrap();
    assert!(matches!(
        p.release_prepared_http_outbound(&id, req.clone(), Approval::Policy),
        Err(Error::ApprovalRequired)
    ));
    let HttpRelease::Sent(sendable) = p
        .release_prepared_http_outbound(&id, req.clone(), Approval::Approve("reviewed".into()))
        .unwrap()
    else {
        panic!("expected release")
    };
    assert_eq!(sendable.content_sha256(), sha);
    assert!(matches!(
        p.release_prepared_http_outbound(&id, req, Approval::Approve("repeat".into())),
        Err(Error::PreviewStale)
    ));
    assert_eq!(p.outbound_records().unwrap().len(), 1);
}

#[test]
fn prepared_approval_rejects_changed_content_and_policy() {
    let root = TempRoot::new();
    let mut p = project(&root);
    let (id, _) = p.prepare_http_outbound(request()).unwrap();
    let mut changed = request();
    changed.query[0].1 = "2".into();
    assert!(matches!(
        p.release_prepared_http_outbound(&id, changed, Approval::Approve("wrong page".into())),
        Err(Error::PreviewStale)
    ));
    p.set_outbound_service_status("search", ServiceStatus::Disabled)
        .unwrap();
    p.set_outbound_service_status("search", ServiceStatus::Active)
        .unwrap();
    assert!(matches!(
        p.release_prepared_http_outbound(&id, request(), Approval::Approve("old policy".into())),
        Err(Error::PreviewStale)
    ));
}

#[test]
fn prepared_approval_expires_and_cannot_cross_projects() {
    let root = TempRoot::new();
    let mut p = project(&root);
    let (id, _) = p.prepare_http_outbound(request()).unwrap();
    let root2 = TempRoot::new();
    let mut other = project(&root2);
    assert!(matches!(
        other.release_prepared_http_outbound(
            &id,
            request(),
            Approval::Approve("other project".into())
        ),
        Err(Error::PreviewStale)
    ));
    let conn = rusqlite::Connection::open(p.path()).unwrap();
    conn.execute(
        "UPDATE outbound_http_preview SET created_at = 0 WHERE id = ?1",
        [&id],
    )
    .unwrap();
    assert!(matches!(
        p.release_prepared_http_outbound(&id, request(), Approval::Approve("expired".into())),
        Err(Error::PreviewStale)
    ));
}

#[test]
fn requests_cannot_escape_service_path_or_smuggle_transport_headers() {
    let root = TempRoot::new();
    let mut p = project(&root);
    for path in [
        "https://other.test/",
        "//other.test/",
        "../outside",
        "%2e%2e/outside",
        "search?hidden=1",
        "search#fragment",
        "\\\\other.test\\",
    ] {
        let mut req = request();
        req.path = path.into();
        assert!(
            p.preview_http_outbound(req).is_err(),
            "accepted path {path}"
        );
    }
    for name in [
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "proxy-authorization",
        "x-bad\r\nheader",
    ] {
        let mut req = request();
        req.headers.push((name.into(), "unsafe".into()));
        assert!(
            p.preview_http_outbound(req).is_err(),
            "accepted header {name}"
        );
    }
    for target in [
        "example.test/path",
        "password=secret",
        "a@example.test",
        "https://example.test",
        "*.example.test",
    ] {
        let mut req = request();
        req.raw_targets = vec![target.into()];
        assert!(
            p.preview_http_outbound(req).is_err(),
            "accepted raw target {target}"
        );
    }
}
