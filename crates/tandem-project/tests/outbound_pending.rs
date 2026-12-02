mod common;
use common::{TempRoot, new_project};
use serde_json::Value;
use tandem_project::{
    Approval, HttpRelease, InteractshOperation, InteractshRequest, NewHttpService, OutboundPurpose,
    Project, ServiceLocality,
};

fn project() -> (TempRoot, Project) {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), tandem_project::Scenario::Pentest);
    p.add_http_service(NewHttpService {
        name: "oob".into(),
        endpoint: "http://127.0.0.1:19001/".into(),
        locality: ServiceLocality::Local,
        purpose: OutboundPurpose::Oob,
    })
    .unwrap();
    (root, p)
}
fn request() -> tandem_project::HttpOutboundRequest {
    InteractshRequest {
        service: "oob".into(),
        operation: InteractshOperation::Poll,
        correlation_id: "a123456789abcdefghij".into(),
        secret: "private-random-session-secret".into(),
        public_key: None,
        authenticated: false,
    }
    .into_http()
    .unwrap()
}

#[test]
fn pending_requests_require_individual_human_decisions_without_persisting_secrets() {
    let (_root, mut p) = project();
    let id = p.queue_http_outbound("run-1", request()).unwrap();
    assert!(p.http_approval_decision(&id).unwrap().is_none());
    let pending: Vec<Value> = p.pending_http_outbound().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0]["id"], id);
    assert_eq!(pending[0]["run"], "run-1");
    assert!(!format!("{pending:?}").contains("private-random-session-secret"));
    assert!(p.decide_http_outbound(&id, Approval::Policy).is_err());
    assert!(
        p.decide_http_outbound(&id, Approval::Approve(" ".into()))
            .is_err()
    );
    p.decide_http_outbound(&id, Approval::Approve("reviewed this poll".into()))
        .unwrap();
    assert!(
        p.decide_http_outbound(&id, Approval::Approve("repeat".into()))
            .is_err()
    );
    let approval = p.http_approval_decision(&id).unwrap().unwrap();
    assert!(matches!(
        p.release_prepared_http_outbound(&id, request(), approval)
            .unwrap(),
        HttpRelease::Sent(_)
    ));
    assert!(p.pending_http_outbound().unwrap().is_empty());
    let second = p.queue_http_outbound("run-1", request()).unwrap();
    assert_ne!(id, second);
    assert!(p.http_approval_decision(&second).unwrap().is_none());
    p.decide_http_outbound(&second, Approval::Reject("not this poll".into()))
        .unwrap();
    let approval = p.http_approval_decision(&second).unwrap().unwrap();
    assert!(matches!(
        p.release_prepared_http_outbound(&second, request(), approval)
            .unwrap(),
        HttpRelease::Denied { .. }
    ));
    p.verify_audit().unwrap();
}

#[test]
fn cancellation_removes_only_its_run_and_makes_approval_unredeemable() {
    let (_root, mut p) = project();
    let one = p.queue_http_outbound("run-1", request()).unwrap();
    let two = p.queue_http_outbound("run-2", request()).unwrap();
    assert_eq!(p.cancel_http_outbound_run("run-1").unwrap(), 1);
    assert!(
        p.decide_http_outbound(&one, Approval::Approve("too late".into()))
            .is_err()
    );
    assert!(
        p.release_prepared_http_outbound(&one, request(), Approval::Approve("too late".into()))
            .is_err()
    );
    assert_eq!(p.pending_http_outbound().unwrap()[0]["id"], two);
    assert_eq!(p.cancel_http_outbound_run("run-1").unwrap(), 0);
    p.verify_audit().unwrap();
}

#[test]
fn pending_queue_is_bounded_and_project_bound() {
    let (_root, mut p) = project();
    for _ in 0..32 {
        p.queue_http_outbound("run", request()).unwrap();
    }
    assert!(p.queue_http_outbound("run", request()).is_err());
    let id = p.pending_http_outbound().unwrap()[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_other, mut other) = project();
    assert!(
        other
            .decide_http_outbound(&id, Approval::Approve("wrong project".into()))
            .is_err()
    );
    assert!(other.http_approval_decision(&id).is_err());
    assert_eq!(p.cancel_http_outbound_run("run").unwrap(), 32);
    assert!(p.queue_http_outbound("new-run", request()).is_ok());
}
