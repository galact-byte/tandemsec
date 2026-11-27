mod common;

use common::{TempRoot, new_project};
use tandem_project::{
    Actor, Approval, AuditStatus, AutonomyLevel, Error, ExchangeSource, MessageRole, ModelProtocol,
    NewAgentTurn, NewExchange, NewObservation, NewProposal, NewRule, NewService, ObservationStatus,
    OutboundMessage, OutboundRequest, Project, ProposalOutcome, ProposalStatus, ProposedRequest,
    RedactionKey, Release, RuleEffect, Scenario, ServiceLocality, Severity, TargetKind,
};

/// Copilot project with one local and one external service and
/// `example.com` in scope.
fn copilot(root: &TempRoot) -> Project {
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    p.set_autonomy_level(AutonomyLevel::Copilot, None).unwrap();
    for (name, endpoint, locality) in [
        ("ollama", "http://127.0.0.1:11434", ServiceLocality::Local),
        (
            "cloud",
            "https://api.model.test/v1",
            ServiceLocality::External,
        ),
    ] {
        p.add_outbound_service(NewService {
            name: name.into(),
            endpoint: endpoint.into(),
            locality,
            protocol: ModelProtocol::Ollama,
        })
        .unwrap();
    }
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

fn messages(text: &str) -> Vec<OutboundMessage> {
    vec![OutboundMessage {
        role: MessageRole::User,
        text: text.into(),
    }]
}

/// Releases a request and returns its record id and the text as sent.
fn released(p: &mut Project, service: &str, text: &str) -> (String, String) {
    let preview = p
        .preview_outbound(OutboundRequest {
            service: service.into(),
            model: "m-1".into(),
            messages: messages(text),
        })
        .unwrap();
    let approval = if service == "cloud" {
        Approval::Approve("reviewed".into())
    } else {
        Approval::Policy
    };
    match p.release_outbound(preview, approval).unwrap() {
        Release::Sent(s) => (s.record_id().to_owned(), s.messages()[0].text.clone()),
        Release::Denied { reason, .. } => panic!("denied: {reason}"),
    }
}

fn get(url: &str) -> ProposedRequest {
    ProposedRequest {
        method: "GET".into(),
        url: url.into(),
        headers: vec![("accept".into(), "text/html".into())],
        body: String::new(),
    }
}

fn turn(session: &str, record: &str, requests: Vec<ProposedRequest>) -> NewAgentTurn {
    NewAgentTurn {
        session_id: session.into(),
        outbound_record_id: record.into(),
        prompt: "What next?".into(),
        reply: "Check the admin page.".into(),
        requests: requests
            .into_iter()
            .map(|request| NewProposal {
                request,
                rationale: Some("admin pages often leak".into()),
            })
            .collect(),
        observations: Vec::new(),
    }
}

fn observation(title: &str) -> NewObservation {
    NewObservation {
        title: title.into(),
        asset_id: None,
        vuln_class: None,
        location: None,
        severity: Some(Severity::Low),
        confidence: None,
        detail: Some("seen in the login response".into()),
        evidence: Vec::new(),
        // The data layer stamps AI turns as AI whatever the caller says.
        origin: Actor::Human,
        origin_detail: None,
    }
}

fn audit_entries(p: &Project) -> u64 {
    match p.verify_audit().unwrap() {
        AuditStatus::Intact { entries, .. } => entries,
        other => panic!("audit log not intact: {other:?}"),
    }
}

fn exchange(p: &mut Project) -> String {
    p.record_exchange(NewExchange {
        source: ExchangeSource::Replay,
        started_at: 1_800_000_000_000,
        duration_ms: Some(5),
        client_addr: None,
        method: "GET".into(),
        url: "https://shop.example.com/admin".into(),
        http_version: "HTTP/1.1".into(),
        request_headers: Vec::new(),
        request_body: None,
        status: Some(403),
        response_headers: None,
        response_body: None,
        error: None,
        origin: Actor::Ai,
        origin_detail: Some("replay".into()),
    })
    .unwrap()
    .id
}

/// A session with one recorded turn proposing one request.
fn proposed(p: &mut Project) -> (String, String) {
    let session = p.start_agent_session("login review").unwrap().id;
    let (record, _) = released(p, "ollama", "look at the login");
    let recorded = p
        .record_agent_turn(turn(
            &session,
            &record,
            vec![get("https://shop.example.com/admin")],
        ))
        .unwrap();
    (session, recorded.proposals[0].clone())
}

#[test]
fn sessions_start_empty_and_are_listed() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    let session = p.start_agent_session("  login review ").unwrap();
    assert_eq!(session.title, "login review");
    assert!(p.agent_turns(&session.id).unwrap().is_empty());
    assert!(p.agent_proposals(&session.id).unwrap().is_empty());
    let all = p.agent_sessions().unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].id, session.id);

    assert!(matches!(
        p.start_agent_session("  "),
        Err(Error::InvalidValue { .. })
    ));
    assert!(matches!(
        p.agent_turns("missing"),
        Err(Error::NotFound { .. })
    ));
}

#[test]
fn a_turn_records_the_reply_pending_proposals_and_ai_observations() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    let session = p.start_agent_session("login review").unwrap().id;
    let before = audit_entries(&p);
    let (record, _) = released(&mut p, "ollama", "look at the login");
    let mut new = turn(
        &session,
        &record,
        vec![
            get("https://shop.example.com/admin"),
            get("https://shop.example.com/debug"),
        ],
    );
    new.observations.push(observation("Verbose login errors"));
    let recorded = p.record_agent_turn(new).unwrap();
    assert_eq!(recorded.proposals.len(), 2);
    assert_eq!(recorded.observations.len(), 1);

    let turns = p.agent_turns(&session).unwrap();
    assert_eq!(turns.len(), 1);
    assert_eq!(turns[0].id, recorded.turn_id);
    assert_eq!(turns[0].outbound_record_id, record);
    assert_eq!(turns[0].prompt, "What next?");
    assert_eq!(turns[0].reply, "Check the admin page.");

    let proposals = p.agent_proposals(&session).unwrap();
    assert_eq!(proposals.len(), 2);
    assert!(
        proposals
            .iter()
            .all(|x| x.status == ProposalStatus::Pending)
    );
    assert_eq!(proposals[0].id, recorded.proposals[0]);
    assert_eq!(proposals[0].turn_id, recorded.turn_id);
    assert_eq!(proposals[0].request, get("https://shop.example.com/admin"));
    assert_eq!(
        proposals[0].rationale.as_deref(),
        Some("admin pages often leak")
    );

    let obs = p.observation(&recorded.observations[0]).unwrap();
    assert_eq!(obs.origin, Actor::Ai);
    assert!(!obs.trusted);
    assert_eq!(obs.status, ObservationStatus::New);
    assert!(audit_entries(&p) > before + 1);
}

#[test]
fn placeholders_in_external_replies_are_restored_before_recording() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    let session = p.start_agent_session("hosts").unwrap().id;
    let (record, sent) = released(&mut p, "cloud", "look at shop.example.com");
    assert!(!sent.contains("shop.example.com"));
    let host = sent
        .split_whitespace()
        .find(|w| w.starts_with("HOST_"))
        .expect("host placeholder")
        .to_owned();

    let mut new = turn(
        &session,
        &record,
        vec![get(&format!("https://{host}/admin"))],
    );
    new.reply = format!("Try {host}/admin");
    new.observations
        .push(observation(&format!("Banner on {host}")));
    let recorded = p.record_agent_turn(new).unwrap();

    assert_eq!(
        p.agent_turns(&session).unwrap()[0].reply,
        "Try shop.example.com/admin"
    );
    let proposal = p.agent_proposal(&recorded.proposals[0]).unwrap();
    assert_eq!(proposal.request.url, "https://shop.example.com/admin");
    let obs = p.observation(&recorded.observations[0]).unwrap();
    assert_eq!(obs.title, "Banner on shop.example.com");
}

#[test]
fn a_turn_needs_its_own_released_outbound_record() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    let session = p.start_agent_session("s").unwrap().id;

    assert!(matches!(
        p.record_agent_turn(turn(&session, "no-such-record", Vec::new())),
        Err(Error::NotFound { .. })
    ));

    let preview = p
        .preview_outbound(OutboundRequest {
            service: "ollama".into(),
            model: "m-1".into(),
            messages: messages("hello"),
        })
        .unwrap();
    let rejected = match p
        .release_outbound(preview, Approval::Reject("no".into()))
        .unwrap()
    {
        Release::Denied { record_id, .. } => record_id,
        Release::Sent(_) => panic!("a rejected request was sent"),
    };
    assert!(matches!(
        p.record_agent_turn(turn(&session, &rejected, vec![get("https://example.com/")])),
        Err(Error::NotReleased(id)) if id == rejected
    ));

    let (record, _) = released(&mut p, "ollama", "hello");
    assert!(matches!(
        p.record_agent_turn(turn("no-such-session", &record, Vec::new())),
        Err(Error::NotFound { .. })
    ));
    p.record_agent_turn(turn(&session, &record, Vec::new()))
        .unwrap();
    assert!(matches!(
        p.record_agent_turn(turn(&session, &record, vec![get("https://example.com/")])),
        Err(Error::InvalidValue { .. })
    ));
    // Refused turns leave nothing behind.
    assert_eq!(p.agent_turns(&session).unwrap().len(), 1);
    assert!(p.agent_proposals(&session).unwrap().is_empty());
}

#[test]
fn invalid_proposals_or_observations_refuse_the_whole_turn() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    let session = p.start_agent_session("s").unwrap().id;
    let (record, _) = released(&mut p, "ollama", "hello");

    for request in [
        get("ftp://example.com/"),
        get("/relative"),
        ProposedRequest {
            method: "GE T".into(),
            ..get("https://example.com/")
        },
        ProposedRequest {
            headers: vec![("bad header".into(), "x".into())],
            ..get("https://example.com/")
        },
    ] {
        assert!(
            matches!(
                p.record_agent_turn(turn(&session, &record, vec![request.clone()])),
                Err(Error::InvalidValue { .. })
            ),
            "{request:?} was accepted"
        );
    }
    let mut new = turn(&session, &record, Vec::new());
    new.observations.push(observation(" "));
    assert!(matches!(
        p.record_agent_turn(new),
        Err(Error::InvalidValue { .. })
    ));
    assert!(p.agent_turns(&session).unwrap().is_empty());
    assert!(p.observations().unwrap().is_empty());
}

#[test]
fn an_approved_proposal_runs_at_most_once() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    let (session, id) = proposed(&mut p);

    let request = p.approve_proposal(&id, Some("looks safe")).unwrap();
    assert_eq!(request, get("https://shop.example.com/admin"));
    let proposal = p.agent_proposal(&id).unwrap();
    assert_eq!(proposal.status, ProposalStatus::Approved);
    assert_eq!(proposal.reason.as_deref(), Some("looks safe"));

    assert!(matches!(
        p.approve_proposal(&id, None),
        Err(Error::ProposalDecided {
            status: ProposalStatus::Approved,
            ..
        })
    ));
    assert!(matches!(
        p.reject_proposal(&id, None),
        Err(Error::ProposalDecided { .. })
    ));

    let exchange = exchange(&mut p);
    p.finish_proposal(
        &id,
        ProposalOutcome::Sent {
            exchange_id: exchange.clone(),
        },
    )
    .unwrap();
    let done = p.agent_proposal(&id).unwrap();
    assert_eq!(done.status, ProposalStatus::Executed);
    assert_eq!(done.exchange_id.as_deref(), Some(exchange.as_str()));
    assert!(matches!(
        p.finish_proposal(
            &id,
            ProposalOutcome::Failed {
                exchange_id: None,
                error: "again".into(),
            },
        ),
        Err(Error::ProposalDecided {
            status: ProposalStatus::Executed,
            ..
        })
    ));
    assert_eq!(p.agent_proposals(&session).unwrap().len(), 1);
}

#[test]
fn only_approved_proposals_can_finish_and_failures_keep_the_error() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    let (_, id) = proposed(&mut p);
    let outcome = ProposalOutcome::Failed {
        exchange_id: None,
        error: "outside authorized scope".into(),
    };
    assert!(matches!(
        p.finish_proposal(&id, outcome.clone()),
        Err(Error::ProposalDecided {
            status: ProposalStatus::Pending,
            ..
        })
    ));
    p.approve_proposal(&id, None).unwrap();
    assert!(matches!(
        p.finish_proposal(
            &id,
            ProposalOutcome::Sent {
                exchange_id: "no-such-exchange".into(),
            },
        ),
        Err(Error::NotFound { .. })
    ));
    p.finish_proposal(&id, outcome).unwrap();
    let failed = p.agent_proposal(&id).unwrap();
    assert_eq!(failed.status, ProposalStatus::Failed);
    assert_eq!(failed.error.as_deref(), Some("outside authorized scope"));
    assert!(failed.exchange_id.is_none());
}

#[test]
fn rejected_proposals_keep_the_reason_and_cannot_be_approved() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    let (_, id) = proposed(&mut p);
    let before = audit_entries(&p);
    p.reject_proposal(&id, Some("  too noisy ")).unwrap();
    let rejected = p.agent_proposal(&id).unwrap();
    assert_eq!(rejected.status, ProposalStatus::Rejected);
    assert_eq!(rejected.reason.as_deref(), Some("too noisy"));
    assert!(audit_entries(&p) > before);
    assert!(matches!(
        p.approve_proposal(&id, None),
        Err(Error::ProposalDecided {
            status: ProposalStatus::Rejected,
            ..
        })
    ));
    assert!(matches!(
        p.agent_proposal("missing"),
        Err(Error::NotFound { .. })
    ));
}

#[test]
fn manual_autonomy_stops_approvals_and_new_turns() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    let (session, id) = proposed(&mut p);
    let (record, _) = released(&mut p, "ollama", "more");
    p.set_autonomy_level(AutonomyLevel::Manual, None).unwrap();

    assert!(matches!(
        p.approve_proposal(&id, Some("go")),
        Err(Error::AgentDisabled)
    ));
    assert_eq!(
        p.agent_proposal(&id).unwrap().status,
        ProposalStatus::Pending
    );
    assert!(matches!(
        p.record_agent_turn(turn(&session, &record, Vec::new())),
        Err(Error::AgentDisabled)
    ));
    // Rejecting still works: it sends nothing.
    p.reject_proposal(&id, None).unwrap();
}

#[test]
fn archived_projects_refuse_agent_writes() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    let (session, id) = proposed(&mut p);
    let (record, _) = released(&mut p, "ollama", "more");
    p.archive("done").unwrap();
    assert!(matches!(p.start_agent_session("new"), Err(Error::Archived)));
    assert!(matches!(
        p.record_agent_turn(turn(&session, &record, Vec::new())),
        Err(Error::Archived)
    ));
    assert!(matches!(
        p.approve_proposal(&id, None),
        Err(Error::Archived)
    ));
    assert!(matches!(p.reject_proposal(&id, None), Err(Error::Archived)));
    assert_eq!(p.agent_proposals(&session).unwrap().len(), 1);
}
