mod common;

use common::{TempRoot, new_project};
use tandem_project::{
    Actor, AssetKind, AssetStatus, AutonomyLevel, Decision, Denial, Error, FieldWrite, NewAsset,
    NewProject, NewRule, Operation, OutboundLevel, ProjectStatus, RuleEffect, Scenario, Target,
    TargetKind,
};

const NOW: i64 = 1_800_000_000_000;

fn asset(kind: AssetKind, value: &str, origin: Actor) -> NewAsset {
    NewAsset {
        kind,
        value: value.into(),
        origin,
        origin_detail: None,
    }
}

#[test]
fn create_reopen_and_list() {
    let root = TempRoot::new();
    let ws = root.workspace();
    let p = ws
        .create_project(&NewProject {
            name: "  Client A  ".into(),
            scenario: Scenario::Pentest,
            outbound_level: None,
        })
        .unwrap();
    let info = p.info().unwrap();
    assert_eq!(info.name, "Client A");
    assert_eq!(info.scenario, Scenario::Pentest);
    assert_eq!(info.outbound_level, OutboundLevel::Controlled);
    assert_eq!(info.autonomy_level, AutonomyLevel::Manual);
    assert_eq!(info.status, ProjectStatus::Active);
    assert_eq!(info.created_at, info.updated_at);
    assert!(
        root.path()
            .join("projects")
            .join(&info.id)
            .join("project.db")
            .is_file()
    );
    drop(p);

    let reopened = ws.open_project(&info.id).unwrap();
    assert_eq!(reopened.info().unwrap(), info);
    drop(reopened);

    // Stray entries under projects/ are not projects.
    std::fs::create_dir_all(root.path().join("projects").join("notes")).unwrap();
    std::fs::create_dir_all(
        root.path()
            .join("projects")
            .join("0190a000-0000-7000-8000-000000000000"),
    )
    .unwrap();
    std::fs::write(root.path().join("projects").join("readme.txt"), "x").unwrap();
    let listed = ws.list_projects().unwrap();
    assert_eq!(listed, vec![info]);
}

#[test]
fn default_outbound_level_follows_scenario() {
    let root = TempRoot::new();
    let ws = root.workspace();
    for (scenario, level) in [
        (Scenario::Pentest, OutboundLevel::Controlled),
        (Scenario::Src, OutboundLevel::Controlled),
        (Scenario::Whitebox, OutboundLevel::Strict),
        (Scenario::Research, OutboundLevel::Open),
    ] {
        let p = new_project(&ws, scenario);
        assert_eq!(p.info().unwrap().outbound_level, level, "{scenario}");
    }
    let p = ws
        .create_project(&NewProject {
            name: "lab".into(),
            scenario: Scenario::Research,
            outbound_level: Some(OutboundLevel::Strict),
        })
        .unwrap();
    assert_eq!(p.info().unwrap().outbound_level, OutboundLevel::Strict);
}

#[test]
fn create_rejects_blank_name() {
    let root = TempRoot::new();
    let ws = root.workspace();
    let r = ws.create_project(&NewProject {
        name: " \t".into(),
        scenario: Scenario::Pentest,
        outbound_level: None,
    });
    assert!(matches!(r, Err(Error::InvalidValue { .. })));
    assert!(ws.list_projects().unwrap().is_empty());
}

#[test]
fn open_rejects_non_canonical_ids() {
    let root = TempRoot::new();
    let ws = root.workspace();
    let p = new_project(&ws, Scenario::Pentest);
    let id = p.info().unwrap().id;
    drop(p);

    for bad in [
        "",
        "..",
        "../projects",
        "not-a-uuid",
        &id.to_uppercase(),
        &id.replace('-', ""),
        &format!("{{{id}}}"),
    ] {
        assert!(
            matches!(ws.open_project(bad), Err(Error::InvalidProjectId(_))),
            "accepted {bad:?}"
        );
    }
    assert!(matches!(
        ws.open_project("0190a000-0000-7000-8000-000000000000"),
        Err(Error::ProjectNotFound(_))
    ));
}

#[test]
fn projects_are_isolated() {
    let root = TempRoot::new();
    let ws = root.workspace();
    let mut a = new_project(&ws, Scenario::Pentest);
    let b = new_project(&ws, Scenario::Pentest);
    a.add_rule(NewRule::new(
        RuleEffect::Allow,
        TargetKind::Domain,
        "example.com",
    ))
    .unwrap();
    a.add_asset(asset(AssetKind::Domain, "example.com", Actor::Human))
        .unwrap();

    let target = Target::url("https://example.com/").unwrap();
    assert!(
        a.check_scope(&target, Operation::Passive, NOW)
            .unwrap()
            .is_allowed()
    );
    assert!(
        !b.check_scope(&target, Operation::Passive, NOW)
            .unwrap()
            .is_allowed()
    );
    assert!(b.rules().unwrap().is_empty());
    assert!(b.assets().unwrap().is_empty());

    // A database file moved into another project's directory is refused.
    let a_id = a.info().unwrap().id;
    let b_id = b.info().unwrap().id;
    drop(a);
    drop(b);
    let projects = root.path().join("projects");
    std::fs::copy(
        projects.join(&a_id).join("project.db"),
        projects.join(&b_id).join("project.db"),
    )
    .unwrap();
    assert!(matches!(
        ws.open_project(&b_id),
        Err(Error::ProjectMismatch { .. })
    ));
}

#[test]
fn unsupported_schema_version_is_refused() {
    let root = TempRoot::new();
    let ws = root.workspace();
    let p = new_project(&ws, Scenario::Pentest);
    let id = p.info().unwrap().id;
    drop(p);

    let db = root.path().join("projects").join(&id).join("project.db");
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute(
        "UPDATE schema_meta SET value = '99' WHERE key = 'schema_version'",
        [],
    )
    .unwrap();
    drop(conn);

    assert!(matches!(
        ws.open_project(&id),
        Err(Error::UnsupportedSchema(v)) if v == "99"
    ));
}

#[test]
fn lowering_outbound_level_is_immediate_raising_needs_reason() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let id = p.info().unwrap().id;

    p.set_outbound_level(OutboundLevel::Strict, None).unwrap();
    assert_eq!(p.info().unwrap().outbound_level, OutboundLevel::Strict);

    for reason in [None, Some(""), Some("   ")] {
        assert!(matches!(
            p.set_outbound_level(OutboundLevel::Open, reason),
            Err(Error::ConfirmationRequired)
        ));
    }
    assert_eq!(p.info().unwrap().outbound_level, OutboundLevel::Strict);

    p.set_outbound_level(OutboundLevel::Open, Some("client approved in writing"))
        .unwrap();
    assert_eq!(p.info().unwrap().outbound_level, OutboundLevel::Open);

    let history = p.history("project", &id).unwrap();
    let changes: Vec<_> = history
        .iter()
        .filter(|c| c.field == "outbound_level")
        .map(|c| {
            (
                c.old_value.as_deref(),
                c.new_value.as_str(),
                c.actor,
                c.reason.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        changes,
        vec![
            (Some("controlled"), "strict", Actor::Human, None),
            (
                Some("strict"),
                "open",
                Actor::Human,
                Some("client approved in writing")
            ),
        ]
    );
}

#[test]
fn setting_same_outbound_level_records_nothing() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let id = p.info().unwrap().id;
    p.set_outbound_level(OutboundLevel::Controlled, None)
        .unwrap();
    assert!(
        p.history("project", &id)
            .unwrap()
            .iter()
            .all(|c| c.field != "outbound_level")
    );
}

#[test]
fn autonomy_level_changes_are_recorded() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Research);
    let id = p.info().unwrap().id;
    p.set_autonomy_level(AutonomyLevel::Copilot, Some("try it"))
        .unwrap();
    assert_eq!(p.info().unwrap().autonomy_level, AutonomyLevel::Copilot);
    let last = p.history("project", &id).unwrap().pop().unwrap();
    assert_eq!(last.field, "autonomy_level");
    assert_eq!(last.old_value.as_deref(), Some("manual"));
    assert_eq!(last.new_value, "copilot");
}

#[test]
fn archived_project_is_read_only_and_denies_traffic() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    p.add_rule(NewRule::new(
        RuleEffect::Allow,
        TargetKind::Domain,
        "example.com",
    ))
    .unwrap();
    p.archive("engagement finished").unwrap();
    assert_eq!(p.info().unwrap().status, ProjectStatus::Archived);

    let target = Target::url("https://example.com/").unwrap();
    assert_eq!(
        p.check_scope(&target, Operation::Passive, NOW).unwrap(),
        Decision::Deny(Denial::ProjectArchived)
    );
    assert!(matches!(
        p.add_rule(NewRule::new(RuleEffect::Allow, TargetKind::Domain, "a.com")),
        Err(Error::Archived)
    ));
    assert!(matches!(
        p.add_asset(asset(AssetKind::Domain, "a.com", Actor::Human)),
        Err(Error::Archived)
    ));
    assert!(matches!(
        p.set_outbound_level(OutboundLevel::Strict, None),
        Err(Error::Archived)
    ));

    p.reactivate("follow-up test").unwrap();
    assert!(
        p.check_scope(&target, Operation::Passive, NOW)
            .unwrap()
            .is_allowed()
    );
}

#[test]
fn assets_are_normalized_deduplicated_and_trusted_only_from_humans() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);

    let first = p
        .add_asset(asset(AssetKind::Domain, " WWW.Example.COM. ", Actor::Tool))
        .unwrap();
    assert!(first.created);
    let again = p
        .add_asset(asset(AssetKind::Domain, "www.example.com", Actor::Ai))
        .unwrap();
    assert_eq!(
        again,
        tandem_project::AssetAdded {
            id: first.id.clone(),
            created: false
        }
    );

    p.add_asset(asset(
        AssetKind::Url,
        "HTTPS://App.Example.com:443/login#top",
        Actor::Human,
    ))
    .unwrap();
    p.add_asset(asset(AssetKind::Host, "[::FFFF:10.0.0.5]", Actor::Tool))
        .unwrap();

    let assets = p.assets().unwrap();
    let summary: Vec<_> = assets
        .iter()
        .map(|a| (a.kind, a.value.as_str(), a.origin, a.trusted, a.status))
        .collect();
    assert_eq!(
        summary,
        vec![
            (
                AssetKind::Domain,
                "www.example.com",
                Actor::Tool,
                false,
                AssetStatus::Active
            ),
            (
                AssetKind::Url,
                "https://app.example.com/login",
                Actor::Human,
                true,
                AssetStatus::Active
            ),
            (
                AssetKind::Host,
                "10.0.0.5",
                Actor::Tool,
                false,
                AssetStatus::Active
            ),
        ]
    );

    for (kind, value) in [
        (AssetKind::Domain, "exa mple.com"),
        (AssetKind::Domain, "10.0.0.1"),
        (AssetKind::Host, "example.com:80"),
        (AssetKind::Url, "not a url"),
        (AssetKind::Repository, ""),
    ] {
        assert!(
            matches!(
                p.add_asset(asset(kind, value, Actor::Human)),
                Err(Error::InvalidValue { .. })
            ),
            "accepted {kind} {value:?}"
        );
    }
}

#[test]
fn human_asset_status_is_locked_against_tools_and_ai() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let id = p
        .add_asset(asset(AssetKind::Host, "app.example.com", Actor::Tool))
        .unwrap()
        .id;

    assert_eq!(
        p.set_asset_status(&id, AssetStatus::Retired, Actor::Tool, None)
            .unwrap(),
        FieldWrite::Applied
    );
    assert_eq!(
        p.set_asset_status(&id, AssetStatus::Active, Actor::Human, Some("still live"))
            .unwrap(),
        FieldWrite::Applied
    );
    assert_eq!(
        p.set_asset_status(&id, AssetStatus::Retired, Actor::Ai, None)
            .unwrap(),
        FieldWrite::SkippedLocked
    );
    assert_eq!(
        p.set_asset_status(&id, AssetStatus::Active, Actor::Human, None)
            .unwrap(),
        FieldWrite::Unchanged
    );
    assert_eq!(p.assets().unwrap()[0].status, AssetStatus::Active);

    let history: Vec<_> = p
        .history("asset", &id)
        .unwrap()
        .into_iter()
        .map(|c| (c.new_value, c.actor))
        .collect();
    assert_eq!(
        history,
        vec![
            ("retired".to_owned(), Actor::Tool),
            ("active".to_owned(), Actor::Human)
        ]
    );

    assert!(matches!(
        p.set_asset_status(
            "0190a000-0000-7000-8000-000000000000",
            AssetStatus::Retired,
            Actor::Human,
            None
        ),
        Err(Error::NotFound { .. })
    ));
}
