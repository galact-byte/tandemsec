mod common;

use common::{TempRoot, new_project};
use serde_json::Value;
use tandem_project::{
    Approval, Error, HttpRelease, InteractshOperation, InteractshRequest, NewHttpService,
    OutboundPurpose, RedactionKey, Scenario, ServiceLocality, Verdict,
};

fn request(operation: InteractshOperation) -> InteractshRequest {
    InteractshRequest {
        service: "oob".into(),
        operation,
        correlation_id: "a123456789abcdefghij".into(),
        secret: "locally-generated-session-secret".into(),
        public_key: None,
        authenticated: false,
    }
}

#[test]
fn register_poll_and_deregister_keep_one_redacted_session_and_separate_approvals() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    p.unlock_redaction(RedactionKey::generate().unwrap())
        .unwrap();
    p.add_http_service(NewHttpService {
        name: "oob".into(),
        endpoint: "https://oob.example.test/".into(),
        locality: ServiceLocality::External,
        purpose: OutboundPurpose::Oob,
    })
    .unwrap();
    let mut register = request(InteractshOperation::Register);
    register.public_key = Some(base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        "-----BEGIN RSA PUBLIC KEY-----\nZmFrZS10ZXN0LWtleQ==\n-----END RSA PUBLIC KEY-----\n",
    ));
    let mut ids = Vec::new();

    for input in [
        register,
        request(InteractshOperation::Poll),
        request(InteractshOperation::Deregister),
    ] {
        let operation = input.operation;
        let wire = input.into_http().unwrap();
        assert_eq!(wire.purpose, OutboundPurpose::Oob);
        let (id, preview) = p.prepare_http_outbound(wire.clone()).unwrap();
        assert_eq!(preview.verdict(), &Verdict::NeedsApproval);
        let description = preview.request().credential.as_ref().unwrap().description();
        assert_eq!(description["kind"], "interactsh_session");
        assert!(!format!("{preview:?}").contains("locally-generated-session-secret"));
        assert!(
            !preview
                .request()
                .body
                .contains("locally-generated-session-secret")
        );
        assert!(
            !preview
                .request()
                .url
                .contains("locally-generated-session-secret")
        );
        assert!(matches!(
            p.release_prepared_http_outbound(&id, wire.clone(), Approval::Policy),
            Err(Error::ApprovalRequired)
        ));
        match operation {
            InteractshOperation::Register => {
                let body: Value = serde_json::from_str(&preview.request().body).unwrap();
                assert!(body.get("secret-key").is_none());
                assert_eq!(body["correlation-id"], "a123456789abcdefghij");
                assert_eq!(preview.request().method, "POST");
            }
            InteractshOperation::Poll => {
                assert_eq!(preview.request().method, "GET");
                assert!(preview.request().url.ends_with("?id=a123456789abcdefghij"));
            }
            InteractshOperation::Deregister => {
                let body: Value = serde_json::from_str(&preview.request().body).unwrap();
                assert!(body.get("secret-key").is_none());
            }
        }
        assert!(matches!(
            p.release_prepared_http_outbound(
                &id,
                wire.clone(),
                Approval::Approve("reviewed one operation".into())
            )
            .unwrap(),
            HttpRelease::Sent(_)
        ));
        assert!(
            p.release_prepared_http_outbound(&id, wire, Approval::Approve("cannot replay".into()))
                .is_err()
        );
        ids.push(id);
    }
    assert_ne!(ids[0], ids[1]);
    assert_ne!(ids[1], ids[2]);
    assert_eq!(p.outbound_records().unwrap().len(), 3);
    assert!(
        !format!("{:?}", p.outbound_records().unwrap())
            .contains("locally-generated-session-secret")
    );
    p.verify_audit().unwrap();
}

#[test]
fn changing_only_session_secret_cannot_redeem_an_existing_preview() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    p.add_http_service(NewHttpService {
        name: "oob".into(),
        endpoint: "http://127.0.0.1:12345/".into(),
        locality: ServiceLocality::Local,
        purpose: OutboundPurpose::Oob,
    })
    .unwrap();
    let original = request(InteractshOperation::Poll).into_http().unwrap();
    let (id, preview) = p.prepare_http_outbound(original.clone()).unwrap();
    assert!(!format!("{preview:?}").contains("locally-generated-session-secret"));
    let mut changed = request(InteractshOperation::Poll);
    changed.secret = "different-session-secret".into();
    assert!(matches!(
        p.release_prepared_http_outbound(
            &id,
            changed.into_http().unwrap(),
            Approval::Approve("reviewed".into())
        ),
        Err(Error::PreviewStale)
    ));
    assert!(matches!(
        p.release_prepared_http_outbound(
            &id,
            original,
            Approval::Approve("reviewed original".into())
        )
        .unwrap(),
        HttpRelease::Sent(_)
    ));
}

#[test]
fn malformed_interactsh_input_is_rejected_without_echoing_session_secrets() {
    for field in ["id", "secret", "key", "poll-key"] {
        let mut input = request(InteractshOperation::Poll);
        match field {
            "id" => input.correlation_id = "../../poll?secret=leak".into(),
            "secret" => input.secret = "leak\r\nInjected: secret".into(),
            "key" => input.operation = InteractshOperation::Register,
            _ => input.public_key = Some("unexpected-poll-key".into()),
        }
        let error = input.into_http().unwrap_err();
        assert!(!error.to_string().contains("leak"));
        assert!(
            !error
                .to_string()
                .contains("locally-generated-session-secret")
        );
    }
}
