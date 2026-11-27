mod common;

use common::{TempRoot, new_project};
use tandem_project::{
    Approval, AuditStatus, AutonomyLevel, Error, MessageRole, ModelPrice, ModelProtocol,
    NewService, NewUsage, OutboundLevel, OutboundMessage, OutboundRequest, Project, RedactionKey,
    Release, Scenario, ServiceLocality, Verdict,
};

/// Copilot project at the open outbound level, so external requests go
/// without approval, with one local and one external service.
fn copilot(root: &TempRoot) -> Project {
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    p.set_autonomy_level(AutonomyLevel::Copilot, None).unwrap();
    p.set_outbound_level(OutboundLevel::Open, Some("lab"))
        .unwrap();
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
    p.unlock_redaction(RedactionKey::generate().unwrap())
        .unwrap();
    p
}

fn request(service: &str) -> OutboundRequest {
    OutboundRequest {
        service: service.into(),
        model: "m-1".into(),
        messages: vec![OutboundMessage {
            role: MessageRole::User,
            text: "hello".into(),
        }],
    }
}

fn verdict(p: &mut Project, service: &str) -> Verdict {
    p.preview_outbound(request(service))
        .unwrap()
        .verdict()
        .clone()
}

/// Releases a request and returns its record id.
fn released(p: &mut Project, service: &str) -> String {
    let preview = p.preview_outbound(request(service)).unwrap();
    match p.release_outbound(preview, Approval::Policy).unwrap() {
        Release::Sent(s) => s.record_id().to_owned(),
        Release::Denied { reason, .. } => panic!("denied: {reason}"),
    }
}

fn usage(record: &str, input: Option<u64>, output: Option<u64>) -> NewUsage {
    NewUsage {
        outbound_record_id: record.into(),
        input_tokens: input,
        output_tokens: output,
        duration_ms: Some(40),
    }
}

/// 3.00 per million input tokens, 15.00 per million output tokens.
fn price() -> ModelPrice {
    ModelPrice {
        input_micros_per_mtok: 3_000_000,
        output_micros_per_mtok: 15_000_000,
    }
}

fn audit_entries(p: &Project) -> u64 {
    match p.verify_audit().unwrap() {
        AuditStatus::Intact { entries, .. } => entries,
        other => panic!("audit log not intact: {other:?}"),
    }
}

#[test]
fn usage_is_recorded_with_the_cost_from_the_model_price() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    p.set_model_price("cloud", " m-1 ", price(), None).unwrap();
    let prices = p.model_prices().unwrap();
    assert_eq!(prices.len(), 1);
    assert_eq!(
        (prices[0].service.as_str(), prices[0].model.as_str()),
        ("cloud", "m-1")
    );
    assert_eq!(prices[0].price, price());

    let record = released(&mut p, "cloud");
    let before = audit_entries(&p);
    let recorded = p
        .record_usage(usage(&record, Some(1_000), Some(200)))
        .unwrap();
    // 1000 × 3 + 200 × 15 micros.
    assert_eq!(recorded.cost_micros, Some(6_000));
    assert_eq!(recorded.service, "cloud");
    assert_eq!(recorded.model, "m-1");
    assert_eq!(recorded.outbound_record_id, record);
    assert_eq!(audit_entries(&p), before + 1);

    let summary = p.usage_summary().unwrap();
    assert_eq!(summary.spent_micros, 6_000);
    assert_eq!(summary.budget_micros, None);
    assert_eq!(summary.rows.len(), 1);
    let row = &summary.rows[0];
    assert_eq!((row.service.as_str(), row.model.as_str()), ("cloud", "m-1"));
    assert_eq!(
        (row.calls, row.input_tokens, row.output_tokens),
        (1, 1_000, 200)
    );
    assert_eq!((row.cost_micros, row.unpriced_calls), (6_000, 0));
}

#[test]
fn costs_round_up_to_the_next_micro() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    p.set_model_price(
        "cloud",
        "m-1",
        ModelPrice {
            input_micros_per_mtok: 1,
            output_micros_per_mtok: 0,
        },
        None,
    )
    .unwrap();
    let record = released(&mut p, "cloud");
    let recorded = p.record_usage(usage(&record, Some(1), Some(0))).unwrap();
    assert_eq!(recorded.cost_micros, Some(1));
}

#[test]
fn usage_without_a_price_or_token_counts_has_no_cost() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    let local = released(&mut p, "ollama");
    let recorded = p.record_usage(usage(&local, Some(50), Some(9))).unwrap();
    assert_eq!(recorded.cost_micros, None);

    p.set_model_price("cloud", "m-1", price(), None).unwrap();
    let cloud = released(&mut p, "cloud");
    let recorded = p.record_usage(usage(&cloud, None, Some(9))).unwrap();
    assert_eq!(recorded.cost_micros, None);
    assert_eq!(recorded.input_tokens, None);

    let summary = p.usage_summary().unwrap();
    assert_eq!(summary.spent_micros, 0);
    assert_eq!(summary.rows.len(), 2);
    assert!(summary.rows.iter().all(|r| r.unpriced_calls == 1));
    let local_row = summary.rows.iter().find(|r| r.service == "ollama").unwrap();
    assert_eq!((local_row.input_tokens, local_row.output_tokens), (50, 9));
}

#[test]
fn usage_needs_a_released_record_and_is_recorded_once() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    assert!(matches!(
        p.record_usage(usage("no-such-record", Some(1), Some(1))),
        Err(Error::NotFound { .. })
    ));

    let preview = p.preview_outbound(request("ollama")).unwrap();
    let rejected = match p
        .release_outbound(preview, Approval::Reject("no".into()))
        .unwrap()
    {
        Release::Denied { record_id, .. } => record_id,
        Release::Sent(_) => panic!("a rejected request was sent"),
    };
    assert!(matches!(
        p.record_usage(usage(&rejected, Some(1), Some(1))),
        Err(Error::NotReleased(id)) if id == rejected
    ));

    let record = released(&mut p, "ollama");
    p.record_usage(usage(&record, Some(1), Some(1))).unwrap();
    assert!(matches!(
        p.record_usage(usage(&record, Some(1), Some(1))),
        Err(Error::InvalidValue { .. })
    ));
    assert_eq!(p.usage_summary().unwrap().rows[0].calls, 1);
}

#[test]
fn a_used_up_budget_stops_priced_models_but_not_free_local_ones() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    p.set_model_price("cloud", "m-1", price(), None).unwrap();
    p.set_cost_budget(Some(6_001), None).unwrap();
    assert_eq!(p.cost_budget().unwrap(), Some(6_001));

    let record = released(&mut p, "cloud");
    p.record_usage(usage(&record, Some(1_000), Some(200)))
        .unwrap();
    // 6000 of 6001 spent: still under the budget.
    assert_eq!(verdict(&mut p, "cloud"), Verdict::Allow);
    // Spending exactly the budget uses it up.
    p.set_cost_budget(Some(6_000), None).unwrap();
    assert!(matches!(verdict(&mut p, "cloud"), Verdict::Deny(r) if r.contains("budget")));
    p.set_cost_budget(Some(6_001), Some("one more")).unwrap();

    let record = released(&mut p, "cloud");
    p.record_usage(usage(&record, Some(1), Some(0))).unwrap();
    assert!(matches!(verdict(&mut p, "cloud"), Verdict::Deny(r) if r.contains("budget")));
    // An unpriced local model costs nothing.
    assert_eq!(verdict(&mut p, "ollama"), Verdict::Allow);
    // A priced one counts against the budget like any other.
    p.set_model_price("ollama", "m-1", price(), None).unwrap();
    assert!(matches!(verdict(&mut p, "ollama"), Verdict::Deny(r) if r.contains("budget")));

    let summary = p.usage_summary().unwrap();
    assert_eq!(
        (summary.spent_micros, summary.budget_micros),
        (6_003, Some(6_001))
    );
}

#[test]
fn under_a_budget_unpriced_external_models_are_denied() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    assert_eq!(verdict(&mut p, "cloud"), Verdict::Allow);
    p.set_cost_budget(Some(1_000_000), None).unwrap();
    assert!(matches!(verdict(&mut p, "cloud"), Verdict::Deny(r) if r.contains("price")));
    p.set_model_price("cloud", "m-1", price(), None).unwrap();
    assert_eq!(verdict(&mut p, "cloud"), Verdict::Allow);
}

#[test]
fn raising_or_removing_the_budget_needs_a_reason() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    assert_eq!(p.cost_budget().unwrap(), None);
    p.set_cost_budget(Some(100), None).unwrap();
    p.set_cost_budget(Some(50), None).unwrap();
    assert!(matches!(
        p.set_cost_budget(Some(200), None),
        Err(Error::ConfirmationRequired)
    ));
    assert!(matches!(
        p.set_cost_budget(Some(200), Some("  ")),
        Err(Error::ConfirmationRequired)
    ));
    assert!(matches!(
        p.set_cost_budget(None, None),
        Err(Error::ConfirmationRequired)
    ));
    assert_eq!(p.cost_budget().unwrap(), Some(50));
    p.set_cost_budget(Some(200), Some("longer test")).unwrap();
    assert_eq!(p.cost_budget().unwrap(), Some(200));
    p.set_cost_budget(None, Some("lab model")).unwrap();
    assert_eq!(p.cost_budget().unwrap(), None);
}

#[test]
fn lowering_a_price_needs_a_reason() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    p.set_model_price("cloud", "m-1", price(), None).unwrap();
    let cheaper = ModelPrice {
        input_micros_per_mtok: 1_000_000,
        ..price()
    };
    assert!(matches!(
        p.set_model_price("cloud", "m-1", cheaper, None),
        Err(Error::ConfirmationRequired)
    ));
    assert_eq!(p.model_prices().unwrap()[0].price, price());
    p.set_model_price("cloud", "m-1", cheaper, Some("new price list"))
        .unwrap();
    assert_eq!(p.model_prices().unwrap()[0].price, cheaper);
    p.set_model_price("cloud", "m-1", price(), None).unwrap();
    assert_eq!(p.model_prices().unwrap().len(), 1);

    assert!(matches!(
        p.set_model_price("nope", "m-1", price(), None),
        Err(Error::NotFound { .. })
    ));
    assert!(matches!(
        p.set_model_price("cloud", "  ", price(), None),
        Err(Error::InvalidValue { .. })
    ));
}

#[test]
fn a_preview_is_stale_once_the_budget_price_or_spending_changes() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    p.set_model_price("cloud", "m-1", price(), None).unwrap();

    let preview = p.preview_outbound(request("cloud")).unwrap();
    p.set_cost_budget(Some(10), None).unwrap();
    assert!(matches!(
        p.release_outbound(preview, Approval::Policy),
        Err(Error::PreviewStale)
    ));

    p.set_cost_budget(Some(1_000_000), Some("more")).unwrap();
    let preview = p.preview_outbound(request("cloud")).unwrap();
    p.set_model_price(
        "cloud",
        "m-1",
        ModelPrice {
            input_micros_per_mtok: 1,
            output_micros_per_mtok: 1,
        },
        Some("cheaper"),
    )
    .unwrap();
    assert!(matches!(
        p.release_outbound(preview, Approval::Policy),
        Err(Error::PreviewStale)
    ));

    // A local release leaves the external byte count alone; only its cost moves.
    p.set_model_price("ollama", "m-1", price(), None).unwrap();
    let other = released(&mut p, "ollama");
    let preview = p.preview_outbound(request("cloud")).unwrap();
    p.record_usage(usage(&other, Some(10), Some(10))).unwrap();
    assert!(matches!(
        p.release_outbound(preview, Approval::Policy),
        Err(Error::PreviewStale)
    ));
}

#[test]
fn archived_projects_refuse_price_and_budget_changes() {
    let root = TempRoot::new();
    let mut p = copilot(&root);
    p.archive("done").unwrap();
    assert!(matches!(
        p.set_model_price("cloud", "m-1", price(), None),
        Err(Error::Archived)
    ));
    assert!(matches!(
        p.set_cost_budget(Some(1), None),
        Err(Error::Archived)
    ));
}

#[test]
fn version_4_databases_gain_prices_and_a_budget_on_open() {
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
        include_str!("../../../docs/schema/project-v3.sql"),
        include_str!("../../../docs/schema/project-v4.sql"),
    ] {
        conn.execute_batch(sql).unwrap();
    }
    conn.execute(
        "INSERT INTO project (id, name, scenario, autonomy_level, outbound_level, status, created_at, updated_at)
         VALUES (?1, 'old', 'pentest', 'manual', 'controlled', 'active', 1, 1)",
        [&info.id],
    )
    .unwrap();
    // Usage written before v5 has no outbound record and still counts.
    conn.execute(
        "INSERT INTO usage_record (id, provider, model, input_tokens, output_tokens, cost_micros, created_at)
         VALUES ('u-old', 'cloud', 'm-0', 10, 5, 70, 1)",
        [],
    )
    .unwrap();
    drop(conn);

    let mut p = ws.open_project(&info.id).unwrap();
    assert_eq!(p.cost_budget().unwrap(), None);
    assert!(p.model_prices().unwrap().is_empty());
    let summary = p.usage_summary().unwrap();
    assert_eq!(summary.spent_micros, 70);
    assert_eq!(summary.rows.len(), 1);
    p.set_cost_budget(Some(100), None).unwrap();
    drop(p);
    // Opening again does not migrate twice.
    let p = ws.open_project(&info.id).unwrap();
    assert_eq!(p.cost_budget().unwrap(), Some(100));
}
