mod common;

use common::{TempRoot, new_project};
use tandem_project::{
    Decision, Denial, Error, NewRule, Operation, Operations, Project, RuleEffect, RuleStatus,
    Scenario, Target, TargetKind,
};

const NOW: i64 = 1_800_000_000_000;

fn allow(p: &mut Project, kind: TargetKind, target: &str) -> String {
    p.add_rule(NewRule::new(RuleEffect::Allow, kind, target))
        .unwrap()
        .id
}

fn deny(p: &mut Project, kind: TargetKind, target: &str) -> String {
    p.add_rule(NewRule::new(RuleEffect::Deny, kind, target))
        .unwrap()
        .id
}

fn check_url(p: &Project, url: &str, op: Operation) -> Decision {
    p.check_scope(&Target::url(url).unwrap(), op, NOW).unwrap()
}

fn allowed(p: &Project, url: &str) -> bool {
    check_url(p, url, Operation::ActiveScan).is_allowed()
}

#[test]
fn no_rules_denies_everything() {
    let root = TempRoot::new();
    let p = new_project(&root.workspace(), Scenario::Pentest);
    assert_eq!(
        check_url(&p, "https://example.com/", Operation::Passive),
        Decision::Deny(Denial::NoMatchingAllow)
    );
}

#[test]
fn domain_rule_covers_subdomains_but_not_lookalikes() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let id = allow(&mut p, TargetKind::Domain, "Example.COM");

    assert_eq!(
        check_url(&p, "https://example.com/", Operation::ActiveScan),
        Decision::Allow { rule_id: id }
    );
    assert!(allowed(&p, "https://api.EXAMPLE.com:8443/x?y=1"));
    assert!(allowed(&p, "http://a.b.example.com./"));
    assert!(!allowed(&p, "https://badexample.com/"));
    assert!(!allowed(&p, "https://example.com.evil.net/"));
    assert!(!allowed(&p, "https://example.org/"));
}

#[test]
fn host_rule_is_exact() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    allow(&mut p, TargetKind::Host, "app.example.com");

    assert!(allowed(&p, "https://app.example.com/login"));
    assert!(!allowed(&p, "https://sub.app.example.com/"));
    assert!(!allowed(&p, "https://example.com/"));
}

#[test]
fn deny_rule_overrides_allow() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    allow(&mut p, TargetKind::Domain, "example.com");
    let deny_id = deny(&mut p, TargetKind::Host, "admin.example.com");

    assert_eq!(
        check_url(&p, "https://admin.example.com/", Operation::Passive),
        Decision::Deny(Denial::Rule { rule_id: deny_id })
    );
    assert!(allowed(&p, "https://www.example.com/"));
}

#[test]
fn operations_are_granted_separately() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Src);
    let mut rule = NewRule::new(RuleEffect::Allow, TargetKind::Domain, "example.com");
    rule.operations = Operations::Only(vec![Operation::Passive]);
    p.add_rule(rule).unwrap();

    assert!(check_url(&p, "https://example.com/", Operation::Passive).is_allowed());
    assert_eq!(
        check_url(&p, "https://example.com/", Operation::ActiveScan),
        Decision::Deny(Denial::NoMatchingAllow)
    );
    assert!(!check_url(&p, "https://example.com/", Operation::Exploit).is_allowed());
}

#[test]
fn deny_rule_limited_to_some_operations() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Src);
    allow(&mut p, TargetKind::Domain, "example.com");
    let mut rule = NewRule::new(RuleEffect::Deny, TargetKind::Domain, "example.com");
    rule.operations = Operations::Only(vec![Operation::Exploit]);
    p.add_rule(rule).unwrap();

    assert!(check_url(&p, "https://example.com/", Operation::ActiveScan).is_allowed());
    assert!(!check_url(&p, "https://example.com/", Operation::Exploit).is_allowed());
}

#[test]
fn time_window_is_half_open() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let mut rule = NewRule::new(RuleEffect::Allow, TargetKind::Domain, "example.com");
    rule.window_start = Some(NOW);
    rule.window_end = Some(NOW + 1000);
    p.add_rule(rule).unwrap();

    let target = Target::url("https://example.com/").unwrap();
    let at = |t| p.check_scope(&target, Operation::Passive, t).unwrap();
    assert!(!at(NOW - 1).is_allowed());
    assert!(at(NOW).is_allowed());
    assert!(at(NOW + 999).is_allowed());
    assert!(!at(NOW + 1000).is_allowed());
}

#[test]
fn expired_deny_rule_no_longer_applies() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    allow(&mut p, TargetKind::Domain, "example.com");
    let mut rule = NewRule::new(RuleEffect::Deny, TargetKind::Domain, "example.com");
    rule.window_end = Some(NOW);
    p.add_rule(rule).unwrap();

    assert!(allowed(&p, "https://example.com/"));
}

#[test]
fn disabled_rule_is_ignored() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let id = allow(&mut p, TargetKind::Domain, "example.com");
    assert!(allowed(&p, "https://example.com/"));

    p.set_rule_status(&id, RuleStatus::Disabled, "scope ended")
        .unwrap();
    assert!(!allowed(&p, "https://example.com/"));
}

#[test]
fn url_prefix_respects_scheme_port_and_path_segments() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    allow(&mut p, TargetKind::UrlPrefix, "HTTPS://Example.com:443/app");

    assert!(allowed(&p, "https://example.com/app"));
    assert!(allowed(&p, "https://example.com/app/"));
    assert!(allowed(&p, "https://example.com/app/x?q=1"));
    assert!(!allowed(&p, "https://example.com/application"));
    assert!(!allowed(&p, "https://example.com/"));
    assert!(!allowed(&p, "http://example.com/app"));
    assert!(!allowed(&p, "https://example.com:8443/app"));
    assert!(!allowed(&p, "https://sub.example.com/app"));
}

#[test]
fn url_prefix_is_checked_after_dot_segment_resolution() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    allow(&mut p, TargetKind::UrlPrefix, "https://example.com/app");

    assert!(!allowed(&p, "https://example.com/app/../admin"));
    assert!(!allowed(&p, "https://example.com/app/%2e%2e/admin"));
    assert!(allowed(&p, "https://example.com/other/../app/x"));
}

#[test]
fn url_prefix_with_trailing_slash() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    allow(&mut p, TargetKind::UrlPrefix, "https://example.com/api/");

    assert!(allowed(&p, "https://example.com/api/v1"));
    assert!(!allowed(&p, "https://example.com/api"));
    assert!(!allowed(&p, "https://example.com/apiv2"));
}

#[test]
fn cidr_rule_matches_ip_hosts_only() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    allow(&mut p, TargetKind::Cidr, "10.1.2.3/16");
    allow(&mut p, TargetKind::Cidr, "2001:DB8::/32");

    assert!(allowed(&p, "http://10.1.200.7:8080/"));
    assert!(!allowed(&p, "http://10.2.0.1/"));
    assert!(allowed(&p, "http://[2001:db8::1]/"));
    assert!(!allowed(&p, "http://[2001:db9::1]/"));
    assert!(!allowed(&p, "http://ten.example/"));
    assert!(
        p.check_scope(
            &Target::host("10.1.0.1").unwrap(),
            Operation::ActiveScan,
            NOW
        )
        .unwrap()
        .is_allowed()
    );
}

#[test]
fn ipv4_mapped_ipv6_is_treated_as_ipv4() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    allow(&mut p, TargetKind::Cidr, "10.0.0.0/8");
    deny(&mut p, TargetKind::Host, "10.0.0.9");

    assert!(allowed(&p, "http://[::ffff:10.0.0.5]/"));
    assert!(!allowed(&p, "http://[::ffff:10.0.0.9]/"));
    assert!(!allowed(&p, "http://[::ffff:a00:9]/"));
}

#[test]
fn ip_host_rule_and_bare_ipv6_targets() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    allow(&mut p, TargetKind::Host, "::1");

    assert!(allowed(&p, "http://[::1]:8080/"));
    let t = Target::host("[0:0:0:0:0:0:0:1]").unwrap();
    assert!(
        p.check_scope(&t, Operation::Passive, NOW)
            .unwrap()
            .is_allowed()
    );
}

#[test]
fn repository_targets_only_match_repository_rules() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Whitebox);
    allow(&mut p, TargetKind::Domain, "example.com");
    let repo = Target::repository("client/webapp").unwrap();
    assert!(
        !p.check_scope(&repo, Operation::Passive, NOW)
            .unwrap()
            .is_allowed()
    );

    allow(&mut p, TargetKind::Repository, "client/webapp");
    assert!(
        p.check_scope(&repo, Operation::Passive, NOW)
            .unwrap()
            .is_allowed()
    );
    assert!(
        !p.check_scope(
            &Target::repository("client/other").unwrap(),
            Operation::Passive,
            NOW
        )
        .unwrap()
        .is_allowed()
    );
}

#[test]
fn invalid_rules_are_rejected() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let bad = [
        NewRule::new(RuleEffect::Allow, TargetKind::Domain, "10.0.0.1"),
        NewRule::new(RuleEffect::Allow, TargetKind::Domain, ""),
        NewRule::new(RuleEffect::Allow, TargetKind::Host, "example.com:8080"),
        NewRule::new(RuleEffect::Allow, TargetKind::Host, "exa mple.com"),
        NewRule::new(RuleEffect::Allow, TargetKind::Cidr, "10.0.0.0/33"),
        NewRule::new(RuleEffect::Allow, TargetKind::Cidr, "10.0.0.0"),
        NewRule::new(RuleEffect::Allow, TargetKind::Cidr, "example.com/8"),
        NewRule::new(
            RuleEffect::Allow,
            TargetKind::UrlPrefix,
            "ftp://example.com/",
        ),
        NewRule::new(RuleEffect::Allow, TargetKind::UrlPrefix, "example.com/app"),
        NewRule::new(RuleEffect::Allow, TargetKind::Repository, "  "),
        NewRule {
            operations: Operations::Only(vec![]),
            ..NewRule::new(RuleEffect::Allow, TargetKind::Domain, "example.com")
        },
        NewRule {
            window_start: Some(NOW),
            window_end: Some(NOW),
            ..NewRule::new(RuleEffect::Allow, TargetKind::Domain, "example.com")
        },
        NewRule {
            rate_limit_rps: Some(0.0),
            ..NewRule::new(RuleEffect::Allow, TargetKind::Domain, "example.com")
        },
        NewRule {
            rate_limit_rps: Some(f64::NAN),
            ..NewRule::new(RuleEffect::Allow, TargetKind::Domain, "example.com")
        },
    ];
    for rule in bad {
        let shown = format!("{rule:?}");
        assert!(
            matches!(p.add_rule(rule), Err(Error::InvalidValue { .. })),
            "accepted {shown}"
        );
    }
    assert!(p.rules().unwrap().is_empty());
}

#[test]
fn rules_are_stored_normalized_and_round_trip() {
    let root = TempRoot::new();
    let ws = root.workspace();
    let mut p = new_project(&ws, Scenario::Pentest);
    let mut rule = NewRule::new(RuleEffect::Allow, TargetKind::Domain, "*.Example.COM.");
    rule.operations = Operations::Only(vec![Operation::Passive, Operation::ActiveScan]);
    rule.window_start = Some(NOW);
    rule.rate_limit_rps = Some(2.5);
    let added = p.add_rule(rule).unwrap();
    assert_eq!(added.target, "example.com");
    p.add_rule(NewRule::new(
        RuleEffect::Deny,
        TargetKind::Cidr,
        "10.9.8.7/8",
    ))
    .unwrap();
    p.add_rule(NewRule::new(
        RuleEffect::Allow,
        TargetKind::UrlPrefix,
        "HTTPS://Example.com:443/a#frag",
    ))
    .unwrap();
    let id = p.info().unwrap().id;
    drop(p);

    let p = ws.open_project(&id).unwrap();
    let rules = p.rules().unwrap();
    assert_eq!(rules.len(), 3);
    assert_eq!(rules[0], added);
    assert_eq!(rules[1].target, "10.0.0.0/8");
    assert_eq!(rules[2].target, "https://example.com/a");
}

#[test]
fn target_parsing_rejects_garbage() {
    assert!(Target::url("not a url").is_err());
    assert!(Target::url("mailto:a@example.com").is_err());
    assert!(Target::host("").is_err());
    assert!(Target::host("a/b").is_err());
    assert!(Target::repository("").is_err());
}
