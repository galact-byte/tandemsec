//! Autonomous runs (ADR 0015): limits and stops are enforced in the data
//! layer before every step.

mod common;

use common::{TempRoot, new_project};
use tandem_project::{
    Approval, AuditStatus, AutonomyLevel, Error, MessageRole, ModelProtocol, NewAgentRun,
    NewAgentTurn, NewProposal, NewService, OutboundMessage, OutboundRequest, Project,
    ProposalStatus, ProposedRequest, Release, RunLimits, RunStatus, Scenario, ServiceLocality,
};

fn autonomous(root: &TempRoot) -> Project {
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    p.set_autonomy_level(AutonomyLevel::Autonomous, Some("lab run"))
        .unwrap();
    p.add_outbound_service(NewService {
        name: "ollama".into(),
        endpoint: "http://127.0.0.1:11434".into(),
        locality: ServiceLocality::Local,
        protocol: ModelProtocol::Ollama,
    })
    .unwrap();
    p
}

fn new_run(turns: u32, requests: u32) -> NewAgentRun {
    NewAgentRun {
        goal: "  map the admin area ".into(),
        service: "ollama".into(),
        model: "m-1".into(),
        limits: RunLimits {
            max_turns: turns,
            max_requests: requests,
            max_minutes: 30,
        },
    }
}

fn get(url: &str) -> ProposedRequest {
    ProposedRequest {
        method: "GET".into(),
        url: url.into(),
        headers: Vec::new(),
        body: String::new(),
    }
}

/// Records one model turn in `session` proposing `requests`.
fn record_turn(p: &mut Project, session: &str, requests: Vec<ProposedRequest>) -> Vec<String> {
    let preview = p
        .preview_outbound(OutboundRequest {
            service: "ollama".into(),
            model: "m-1".into(),
            messages: vec![OutboundMessage {
                role: MessageRole::User,
                text: "next step".into(),
            }],
        })
        .unwrap();
    let record = match p.release_outbound(preview, Approval::Policy).unwrap() {
        Release::Sent(s) => s.record_id().to_owned(),
        Release::Denied { reason, .. } => panic!("denied: {reason}"),
    };
    p.record_agent_turn(NewAgentTurn {
        session_id: session.into(),
        outbound_record_id: record,
        prompt: "What next?".into(),
        reply: "Try these.".into(),
        requests: requests
            .into_iter()
            .map(|request| NewProposal {
                request,
                rationale: None,
            })
            .collect(),
        observations: Vec::new(),
    })
    .unwrap()
    .proposals
}

fn run_turn(p: &mut Project, run: &str, requests: Vec<ProposedRequest>) -> Vec<String> {
    p.begin_run_turn(run).unwrap();
    let session = p.agent_run(run).unwrap().session_id;
    record_turn(p, &session, requests)
}

fn halted<T: std::fmt::Debug>(result: Result<T, Error>) -> (RunStatus, Option<String>) {
    match result {
        Err(Error::RunHalted { status, reason, .. }) => (status, reason),
        other => panic!("expected the run to be halted: {other:?}"),
    }
}

fn audit_entries(p: &Project) -> u64 {
    match p.verify_audit().unwrap() {
        AuditStatus::Intact { entries, .. } => entries,
        other => panic!("audit log not intact: {other:?}"),
    }
}

#[test]
fn a_run_needs_the_autonomous_level_and_bounded_limits() {
    let root = TempRoot::new();
    let mut p = autonomous(&root);
    p.set_autonomy_level(AutonomyLevel::Copilot, None).unwrap();
    assert!(matches!(
        p.start_agent_run(new_run(3, 5)),
        Err(Error::NotAutonomous)
    ));
    assert!(p.agent_runs().unwrap().is_empty());

    assert!(
        matches!(
            p.set_autonomy_level(AutonomyLevel::Autonomous, Some("  ")),
            Err(Error::ConfirmationRequired)
        ),
        "letting the AI act alone is a loosening and needs a reason"
    );
    assert_eq!(p.info().unwrap().autonomy_level, AutonomyLevel::Copilot);
    p.set_autonomy_level(AutonomyLevel::Autonomous, Some("lab"))
        .unwrap();
    let mut no_minutes = new_run(3, 5);
    no_minutes.limits.max_minutes = 0;
    for bad in [
        new_run(0, 5),
        new_run(3, 0),
        new_run(51, 5),
        new_run(3, 201),
        no_minutes,
    ] {
        assert!(
            matches!(p.start_agent_run(bad), Err(Error::InvalidValue { .. })),
            "limits must be bounded"
        );
    }
    let mut empty = new_run(3, 5);
    empty.goal = "  ".into();
    assert!(matches!(
        p.start_agent_run(empty),
        Err(Error::InvalidValue { .. })
    ));
    let mut unknown = new_run(3, 5);
    unknown.service = "nope".into();
    assert!(p.start_agent_run(unknown).is_err());
    assert!(p.agent_runs().unwrap().is_empty());

    let before = audit_entries(&p);
    let run = p.start_agent_run(new_run(3, 5)).unwrap();
    assert_eq!(run.goal, "map the admin area");
    assert_eq!(run.status, RunStatus::Running);
    assert_eq!((run.turns, run.requests), (0, 0));
    assert!(run.deadline_at > run.created_at);
    let sessions = p.agent_sessions().unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].id, run.session_id);
    assert_eq!(p.agent_runs().unwrap(), vec![run.clone()]);
    assert_eq!(p.agent_run(&run.id).unwrap(), run);
    assert!(audit_entries(&p) > before);
}

#[test]
fn a_run_approves_its_own_proposals_and_counts_them() {
    let root = TempRoot::new();
    let mut p = autonomous(&root);
    let run = p.start_agent_run(new_run(3, 5)).unwrap();
    let ids = run_turn(&mut p, &run.id, vec![get("https://shop.example.com/admin")]);
    let before = audit_entries(&p);

    let request = p.auto_approve_proposal(&run.id, &ids[0]).unwrap();
    assert_eq!(request.url, "https://shop.example.com/admin");
    let proposal = p.agent_proposal(&ids[0]).unwrap();
    assert_eq!(proposal.status, ProposalStatus::Approved);
    assert!(proposal.reason.unwrap().contains(&run.id));
    assert!(audit_entries(&p) > before);
    let now = p.agent_run(&run.id).unwrap();
    assert_eq!((now.turns, now.requests), (1, 1));

    assert!(matches!(
        p.auto_approve_proposal(&run.id, &ids[0]),
        Err(Error::ProposalDecided { .. })
    ));
    // A proposal from another session is not the run's to approve.
    let other_session = p.start_agent_session("by hand").unwrap().id;
    let other = record_turn(
        &mut p,
        &other_session,
        vec![get("https://shop.example.com/x")],
    );
    assert!(matches!(
        p.auto_approve_proposal(&run.id, &other[0]),
        Err(Error::InvalidValue { .. })
    ));
    assert_eq!(
        p.agent_proposal(&other[0]).unwrap().status,
        ProposalStatus::Pending
    );
}

#[test]
fn turn_and_request_limits_end_the_run_as_timed_out() {
    let root = TempRoot::new();
    let mut p = autonomous(&root);
    let run = p.start_agent_run(new_run(1, 1)).unwrap();
    let ids = run_turn(
        &mut p,
        &run.id,
        vec![
            get("https://shop.example.com/a"),
            get("https://shop.example.com/b"),
        ],
    );
    p.auto_approve_proposal(&run.id, &ids[0]).unwrap();
    let (status, reason) = halted(p.auto_approve_proposal(&run.id, &ids[1]));
    assert_eq!(status, RunStatus::TimedOut);
    assert!(reason.unwrap().contains("request limit"));
    assert_eq!(
        p.agent_proposal(&ids[1]).unwrap().status,
        ProposalStatus::Pending,
        "a person can still decide it"
    );

    let run = p.start_agent_run(new_run(1, 5)).unwrap();
    run_turn(&mut p, &run.id, Vec::new());
    let (status, reason) = halted(p.begin_run_turn(&run.id));
    assert_eq!(status, RunStatus::TimedOut);
    assert!(reason.unwrap().contains("turn limit"));
    assert_eq!(p.agent_run(&run.id).unwrap().status, RunStatus::TimedOut);
}

#[test]
fn a_run_past_its_deadline_times_out() {
    let root = TempRoot::new();
    let mut p = autonomous(&root);
    let run = p.start_agent_run(new_run(3, 5)).unwrap();
    let conn = rusqlite::Connection::open(p.path()).unwrap();
    conn.execute("UPDATE task SET deadline_at = 1 WHERE id = ?1", [&run.id])
        .unwrap();
    drop(conn);
    let (status, reason) = halted(p.begin_run_turn(&run.id));
    assert_eq!(status, RunStatus::TimedOut);
    assert!(reason.unwrap().contains("time limit"));
}

#[test]
fn lowering_autonomy_pauses_a_running_run_before_its_next_step() {
    let root = TempRoot::new();
    let mut p = autonomous(&root);
    let run = p.start_agent_run(new_run(3, 5)).unwrap();
    let ids = run_turn(&mut p, &run.id, vec![get("https://shop.example.com/admin")]);
    p.set_autonomy_level(AutonomyLevel::Copilot, None).unwrap();

    let (status, reason) = halted(p.auto_approve_proposal(&run.id, &ids[0]));
    assert_eq!(status, RunStatus::Paused);
    assert!(reason.unwrap().contains("autonomy"));
    assert_eq!(
        p.agent_proposal(&ids[0]).unwrap().status,
        ProposalStatus::Pending
    );
    // A person takes over in copilot mode.
    p.approve_proposal(&ids[0], Some("checked by hand"))
        .unwrap();
    assert!(matches!(
        p.resume_agent_run(&run.id),
        Err(Error::NotAutonomous)
    ));
    p.set_autonomy_level(AutonomyLevel::Autonomous, Some("again"))
        .unwrap();
    let resumed = p.resume_agent_run(&run.id).unwrap();
    assert_eq!(resumed.status, RunStatus::Running);
    assert_eq!(resumed.requests, 0, "hand approvals are not the run's");
    p.begin_run_turn(&run.id).unwrap();
}

#[test]
fn takeover_pauses_and_emergency_stop_cancels_for_good() {
    let root = TempRoot::new();
    let mut p = autonomous(&root);
    let run = p.start_agent_run(new_run(3, 5)).unwrap();
    let ids = run_turn(&mut p, &run.id, vec![get("https://shop.example.com/admin")]);

    let paused = p.takeover_agent_run(&run.id, Some("I'll drive")).unwrap();
    assert_eq!(paused.status, RunStatus::Paused);
    assert_eq!(paused.stop_reason.as_deref(), Some("I'll drive"));
    let (status, _) = halted(p.auto_approve_proposal(&run.id, &ids[0]));
    assert_eq!(status, RunStatus::Paused);
    let (status, _) = halted(p.begin_run_turn(&run.id));
    assert_eq!(status, RunStatus::Paused);

    let resumed = p.resume_agent_run(&run.id).unwrap();
    assert_eq!(resumed.status, RunStatus::Running);
    assert_eq!(resumed.stop_reason, None);

    let other = p.start_agent_run(new_run(3, 5)).unwrap();
    let mut stopped = p.stop_agent_runs(Some("panic button")).unwrap();
    stopped.sort();
    let mut expected = vec![run.id.clone(), other.id.clone()];
    expected.sort();
    assert_eq!(stopped, expected);
    for id in &expected {
        let r = p.agent_run(id).unwrap();
        assert_eq!(r.status, RunStatus::Cancelled);
        assert_eq!(r.stop_reason.as_deref(), Some("panic button"));
    }
    let (status, _) = halted(p.auto_approve_proposal(&run.id, &ids[0]));
    assert_eq!(status, RunStatus::Cancelled);
    let (status, _) = halted(p.resume_agent_run(&run.id));
    assert_eq!(status, RunStatus::Cancelled);
    let (status, _) = halted(p.takeover_agent_run(&run.id, None));
    assert_eq!(status, RunStatus::Cancelled);
    assert!(p.stop_agent_runs(None).unwrap().is_empty());
    assert!(matches!(
        p.agent_run("missing"),
        Err(Error::NotFound { .. })
    ));
}

#[test]
fn the_runner_records_how_a_run_ended() {
    let root = TempRoot::new();
    let mut p = autonomous(&root);
    let run = p.start_agent_run(new_run(3, 5)).unwrap();
    let done = p
        .end_agent_run(&run.id, RunStatus::Succeeded, "nothing more to try")
        .unwrap();
    assert_eq!(done.status, RunStatus::Succeeded);
    assert_eq!(done.stop_reason.as_deref(), Some("nothing more to try"));
    let (status, _) = halted(p.end_agent_run(&run.id, RunStatus::Failed, "late"));
    assert_eq!(status, RunStatus::Succeeded);

    let run = p.start_agent_run(new_run(3, 5)).unwrap();
    // The runner cannot cancel or resume through this path.
    for status in [RunStatus::Running, RunStatus::Cancelled, RunStatus::Pending] {
        assert!(matches!(
            p.end_agent_run(&run.id, status, "x"),
            Err(Error::InvalidValue { .. })
        ));
    }
    p.end_agent_run(&run.id, RunStatus::Paused, "needs a person")
        .unwrap();
    p.archive("done").unwrap();
    assert!(p.resume_agent_run(&run.id).is_err());
    // An emergency stop still works on an archived project.
    assert_eq!(p.stop_agent_runs(None).unwrap(), vec![run.id.clone()]);
}

#[test]
fn an_older_project_gains_run_columns_on_open() {
    let root = TempRoot::new();
    let p = autonomous(&root);
    let conn = rusqlite::Connection::open(p.path()).unwrap();
    let version: String = conn
        .query_row(
            "SELECT value FROM schema_meta WHERE key = 'schema_version'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(version, "6");
    conn.execute("INSERT INTO task (id, title, kind, status, origin, created_at, updated_at, stop_reason, deadline_at) VALUES ('x', 't', 'agent', 'paused', 'ai', 1, 1, 'why', 2)", [])
        .unwrap();
}

#[test]
fn one_run_can_be_stopped_without_touching_the_others() {
    let root = TempRoot::new();
    let mut p = autonomous(&root);
    let first = p.start_agent_run(new_run(3, 5)).unwrap();
    let second = p.start_agent_run(new_run(3, 5)).unwrap();
    let stopped = p.stop_agent_run(&first.id, Some("wrong target")).unwrap();
    assert_eq!(stopped.status, RunStatus::Cancelled);
    assert_eq!(stopped.stop_reason.as_deref(), Some("wrong target"));
    assert_eq!(p.agent_run(&second.id).unwrap().status, RunStatus::Running);
    let (status, _) = halted(p.stop_agent_run(&first.id, None));
    assert_eq!(status, RunStatus::Cancelled);
    assert!(matches!(
        p.stop_agent_run("missing", None),
        Err(Error::NotFound { .. })
    ));
    p.archive("done").unwrap();
    let stopped = p.stop_agent_run(&second.id, None).unwrap();
    assert_eq!(stopped.stop_reason.as_deref(), Some("emergency stop"));
}
