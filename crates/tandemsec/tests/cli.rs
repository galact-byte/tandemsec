mod common;

use common::{HAR, NUCLEI_LOG4J, TempData, document_xml, docx, fake_png, p};
use tandem_project::{
    Actor, AuditStatus, EvidenceKind, ExchangeFilter, FindingStatus, ObservationStatus, Operation,
    Operations, RuleEffect, Scenario, TargetKind,
};

#[test]
fn projects_are_created_listed_and_selected_by_name_or_id() {
    let data = TempData::new();
    let out = data.ok(&["project", "new", "靶场演练", "--scenario", "src"]);
    let project = data.project();
    assert!(out.contains(project.id()), "{out}");
    assert_eq!(project.info().unwrap().scenario, Scenario::Src);

    let list = data.ok(&["project", "list"]);
    assert!(
        list.contains("靶场演练") && list.contains(project.id()),
        "{list}"
    );

    data.ok(&["rule", "list", "-p", "靶场演练"]);
    data.ok(&["rule", "list", "-p", project.id()]);
    let err = data.run(&["rule", "list", "-p", "nope"]).unwrap_err();
    assert!(err.contains("no project"), "{err}");
}

#[test]
fn ambiguous_project_names_are_refused() {
    let data = TempData::new();
    data.ok(&["project", "new", "same"]);
    data.ok(&["project", "new", "same"]);
    let err = data.run(&["rule", "list", "-p", "same"]).unwrap_err();
    assert!(err.contains("ambiguous"), "{err}");
}

#[test]
fn rules_and_assets_are_added_and_listed() {
    let data = TempData::new();
    data.ok(&["project", "new", "t"]);
    data.ok(&[
        "rule",
        "add",
        "-p",
        "t",
        "allow",
        "domain",
        "example.com",
        "--ops",
        "passive,active_scan",
    ]);
    data.ok(&[
        "rule",
        "add",
        "-p",
        "t",
        "deny",
        "url_prefix",
        "https://example.com/admin",
    ]);
    let rules = data.project().rules().unwrap();
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0].effect, RuleEffect::Allow);
    assert_eq!(rules[0].target_kind, TargetKind::Domain);
    assert_eq!(
        rules[0].operations,
        Operations::Only(vec![Operation::Passive, Operation::ActiveScan])
    );
    assert_eq!(rules[1].operations, Operations::All);
    let listed = data.ok(&["rule", "list", "-p", "t"]);
    assert!(
        listed.contains("example.com/admin") && listed.contains("deny"),
        "{listed}"
    );

    let err = data
        .run(&["rule", "add", "-p", "t", "allow", "planet", "x"])
        .unwrap_err();
    assert!(!err.is_empty());
    assert_eq!(data.project().rules().unwrap().len(), 2);

    data.ok(&["asset", "add", "-p", "t", "domain", "shop.example.com"]);
    let assets = data.ok(&["asset", "list", "-p", "t"]);
    assert!(assets.contains("shop.example.com"), "{assets}");
}

#[test]
fn har_import_history_and_show() {
    let data = TempData::new();
    data.ok(&["project", "new", "t"]);
    data.ok(&["rule", "add", "-p", "t", "allow", "domain", "example.com"]);
    let har = data.write("traffic.har", HAR.as_bytes());
    let out = data.ok(&["import", "-p", "t", "har", &har]);
    assert!(out.contains('2'), "{out}");

    let all = data.ok(&["history", "-p", "t"]);
    assert!(all.contains("https://app.example.com/login") && all.contains("other.test"));
    let only_out = data.ok(&["history", "-p", "t", "--out-of-scope"]);
    assert!(!only_out.contains("app.example.com") && only_out.contains("other.test"));
    let by_url = data.ok(&["history", "-p", "t", "--url", "LOGIN"]);
    assert!(by_url.contains("app.example.com") && !by_url.contains("other.test"));

    let id = data
        .project()
        .exchanges(&ExchangeFilter::default())
        .unwrap()[0]
        .id
        .clone();
    let shown = data.ok(&["show", "-p", "t", &id]);
    for needle in [
        "POST https://app.example.com/login",
        "user=a&pass=b",
        "<html>ok</html>",
    ] {
        assert!(shown.contains(needle), "missing {needle} in {shown}");
    }
}

#[test]
fn replay_outside_active_scan_scope_is_refused_and_recorded() {
    let data = TempData::new();
    data.ok(&["project", "new", "t"]);
    data.ok(&[
        "rule",
        "add",
        "-p",
        "t",
        "allow",
        "domain",
        "example.com",
        "--ops",
        "passive",
    ]);
    let har = data.write("traffic.har", HAR.as_bytes());
    data.ok(&["import", "-p", "t", "har", &har]);
    let id = data
        .project()
        .exchanges(&ExchangeFilter::default())
        .unwrap()[0]
        .id
        .clone();

    let err = data.run(&["replay", "-p", "t", &id]).unwrap_err();
    assert!(err.contains("outside authorized scope"), "{err}");
    let history = data
        .project()
        .exchanges(&ExchangeFilter::default())
        .unwrap();
    assert_eq!(history.len(), 3, "the refused replay is recorded");
    assert!(history[2].error.is_some() && history[2].status.is_none());
}

#[test]
fn tool_findings_go_from_import_to_a_report() {
    let data = TempData::new();
    data.ok(&["project", "new", "靶场"]);
    let nuclei = data.write("nuclei.jsonl", NUCLEI_LOG4J.as_bytes());
    data.ok(&["import", "-p", "靶场", "nuclei", &nuclei]);

    let obs = data.project().observations().unwrap();
    assert_eq!(obs.len(), 1);
    let listed = data.ok(&["obs", "list", "-p", "靶场"]);
    assert!(listed.contains(&obs[0].id) && listed.contains("Apache Log4j2 RCE"));

    let err = data
        .run(&["obs", "promote", "-p", "靶场", &obs[0].id, "--reason", " "])
        .unwrap_err();
    assert!(err.contains("reason"), "{err}");
    data.ok(&[
        "obs",
        "promote",
        "-p",
        "靶场",
        &obs[0].id,
        "--reason",
        "复现成功",
    ]);
    let finding = data.project().findings().unwrap().remove(0);
    data.ok(&[
        "finding",
        "status",
        "-p",
        "靶场",
        &finding.id,
        "confirmed",
        "--reason",
        "人工确认",
    ]);
    data.ok(&[
        "finding",
        "set",
        "-p",
        "靶场",
        &finding.id,
        "remediation",
        "升级 log4j",
    ]);
    let finding = data.project().finding(&finding.id).unwrap();
    assert_eq!(finding.status, FindingStatus::Confirmed);
    assert_eq!(finding.remediation.as_deref(), Some("升级 log4j"));
    let shown = data.ok(&["finding", "show", "-p", "靶场", &finding.id]);
    assert!(
        shown.contains("升级 log4j") && shown.contains("confirmed"),
        "{shown}"
    );

    let template = data.write(
        "template.docx",
        &docx(
            &[
                p("{{project.name}} {{report_date}}"),
                p("{{#each findings}}"),
                p("{{title}} {{severity_label}} {{remediation}}"),
                p("{{/each}}"),
            ]
            .concat(),
        ),
    );
    let out = data.path().join("report.docx").display().to_string();
    data.ok(&[
        "report",
        "-p",
        "靶场",
        "--template",
        &template,
        "--out",
        &out,
        "--date",
        "2026-11-26",
    ]);
    let xml = document_xml(&std::fs::read(&out).unwrap());
    for needle in ["靶场 2026-11-26", "Apache Log4j2 RCE", "升级 log4j"] {
        assert!(xml.contains(needle), "missing {needle}");
    }

    let err = data
        .run(&[
            "report",
            "-p",
            "靶场",
            "--template",
            &template,
            "--out",
            &out,
        ])
        .unwrap_err();
    assert!(err.contains("exists"), "{err}");
    data.ok(&[
        "report",
        "-p",
        "靶场",
        "--template",
        &template,
        "--out",
        &out,
        "--force",
    ]);

    let html = data.path().join("report.html").display().to_string();
    data.ok(&[
        "report",
        "-p",
        "靶场",
        "--out",
        &html,
        "--date",
        "2026-11-26",
    ]);
    let page = std::fs::read_to_string(&html).unwrap();
    for needle in ["靶场 安全测试报告", "Apache Log4j2 RCE", "升级 log4j"] {
        assert!(page.contains(needle), "missing {needle}");
    }
    let err = data
        .run(&[
            "report",
            "-p",
            "靶场",
            "--template",
            &template,
            "--out",
            &html,
            "--force",
        ])
        .unwrap_err();
    assert!(err.contains("HTML"), "{err}");
    let docx_out = data.path().join("plain.docx").display().to_string();
    let err = data
        .run(&["report", "-p", "靶场", "--out", &docx_out])
        .unwrap_err();
    assert!(err.contains("--template"), "{err}");
}

#[test]
fn manual_observations_carry_exchange_and_screenshot_evidence() {
    let data = TempData::new();
    data.ok(&["project", "new", "t"]);
    data.ok(&["rule", "add", "-p", "t", "allow", "domain", "example.com"]);
    let har = data.write("traffic.har", HAR.as_bytes());
    data.ok(&["import", "-p", "t", "har", &har]);
    let exchange = data
        .project()
        .exchanges(&ExchangeFilter::default())
        .unwrap()[0]
        .id
        .clone();
    let shot = data.write("xss.png", &fake_png(10, 10));
    data.write("notes.txt", b"not an image");

    data.ok(&[
        "obs",
        "add",
        "-p",
        "t",
        "--title",
        "登录处反射型 XSS",
        "--vuln-class",
        "xss",
        "--url",
        "https://app.example.com/login",
        "--method",
        "POST",
        "--param",
        "user",
        "--severity",
        "medium",
        "--exchange",
        &exchange,
        "--screenshot",
        &shot,
    ]);
    let project = data.project();
    let obs = project.observations().unwrap().remove(0);
    assert_eq!(obs.title, "登录处反射型 XSS");
    let location = obs.location.as_ref().unwrap().as_http().unwrap();
    assert_eq!(location.parameter.as_deref(), Some("user"));
    let kinds: Vec<EvidenceKind> = project
        .observation_evidence(&obs.id)
        .unwrap()
        .into_iter()
        .map(|e| e.kind)
        .collect();
    assert_eq!(
        kinds,
        [EvidenceKind::HttpExchange, EvidenceKind::Screenshot]
    );
    drop(project);

    let txt = data.path().join("notes.txt").display().to_string();
    let err = data
        .run(&[
            "obs",
            "add",
            "-p",
            "t",
            "--title",
            "x",
            "--url",
            "https://example.com/",
            "--screenshot",
            &txt,
        ])
        .unwrap_err();
    assert!(err.contains("PNG or JPEG"), "{err}");

    data.ok(&["obs", "dismiss", "-p", "t", &obs.id, "--reason", "误报"]);
    assert_eq!(
        data.project().observation(&obs.id).unwrap().status,
        ObservationStatus::Dismissed
    );
    assert!(!data.ok(&["obs", "list", "-p", "t"]).contains(&obs.id));
    assert!(
        data.ok(&["obs", "list", "-p", "t", "--all"])
            .contains(&obs.id)
    );
}

#[test]
fn audit_verification_reports_a_broken_log() {
    let data = TempData::new();
    data.ok(&["project", "new", "t"]);
    data.ok(&["rule", "add", "-p", "t", "allow", "host", "127.0.0.1"]);
    data.ok(&["rule", "add", "-p", "t", "allow", "host", "127.0.0.2"]);
    data.ok(&["rule", "add", "-p", "t", "allow", "host", "127.0.0.3"]);
    let out = data.ok(&["audit", "-p", "t"]);
    assert!(out.contains("intact"), "{out}");

    let project = data.project();
    assert!(matches!(
        project.verify_audit().unwrap(),
        AuditStatus::Intact { .. }
    ));
    let log = project.path().parent().unwrap().join("audit.jsonl");
    drop(project);
    let text = std::fs::read_to_string(&log).unwrap();
    let edited = text.replacen("127.0.0.2", "127.0.0.9", 1);
    assert_ne!(text, edited);
    std::fs::write(&log, edited).unwrap();
    let err = data.run(&["audit", "-p", "t"]).unwrap_err();
    assert!(err.contains("broken"), "{err}");
}

#[test]
fn proxy_runs_for_the_given_time_and_reports_its_address() {
    let data = TempData::new();
    data.ok(&["project", "new", "t"]);
    let out = data.ok(&["proxy", "-p", "t", "--port", "0", "--seconds", "1"]);
    assert!(out.contains("listening on 127.0.0.1:"), "{out}");
    assert!(data.path().join("ca").join("tandemsec-ca.cer").exists());
    let ca = data.ok(&["ca"]);
    assert!(ca.contains("tandemsec-ca.cer"), "{ca}");
}

#[test]
fn project_usage_reports_sizes_and_warns_above_the_threshold() {
    let data = TempData::new();
    data.ok(&["project", "new", "t"]);
    let har = data.write("traffic.har", HAR.as_bytes());
    data.ok(&["import", "-p", "t", "har", &har]);

    let usage = data.project().storage_usage().unwrap();
    assert!(usage.body_files > 0 && usage.database > 0, "{usage:?}");
    let out = data.ok(&["project", "usage", "-p", "t"]);
    for needle in ["database", "bodies", "audit log", "total"] {
        assert!(out.contains(needle), "missing {needle} in {out}");
    }
    assert!(
        out.contains(&format!("({} files)", usage.body_files)),
        "{out}"
    );
    assert!(
        out.contains("1024 MiB") && !out.contains("warning:"),
        "{out}"
    );

    let warned = data.ok(&["project", "usage", "-p", "t", "--warn-above-mib", "0"]);
    let line = warned.lines().find(|l| l.starts_with("warning:")).unwrap();
    assert!(!line.contains("  "), "stray spacing in {line:?}");
    assert!(line.contains("above 0 MiB"), "{line}");
}

#[test]
fn sizes_are_shown_in_binary_units() {
    assert_eq!(tandemsec::human_size(0), "0 B");
    assert_eq!(tandemsec::human_size(1023), "1023 B");
    assert_eq!(tandemsec::human_size(1536), "1.5 KiB");
    assert_eq!(tandemsec::human_size(19 * 1024 * 1024 + 1), "19.0 MiB");
    assert_eq!(tandemsec::human_size(3 << 30), "3.0 GiB");
}

#[test]
fn archived_projects_can_have_their_traffic_bodies_purged() {
    let data = TempData::new();
    data.ok(&["project", "new", "t"]);
    let har = data.write("traffic.har", HAR.as_bytes());
    data.ok(&["import", "-p", "t", "har", &har]);
    let before = data.project().storage_usage().unwrap();
    assert!(before.body_files > 0);

    let err = data
        .run(&["project", "purge-bodies", "-p", "t", "--reason", "done"])
        .unwrap_err();
    assert!(err.contains("archive the project"), "{err}");

    data.ok(&["project", "archive", "-p", "t", "--reason", "closed"]);
    assert!(data.ok(&["project", "list"]).contains("archived"));
    let out = data.ok(&[
        "project",
        "purge-bodies",
        "-p",
        "t",
        "--reason",
        "report sent",
    ]);
    assert!(
        out.contains(&format!("removed {} bodies", before.body_files)),
        "{out}"
    );
    assert_eq!(data.project().storage_usage().unwrap().body_files, 0);
    // History metadata survives the purge.
    assert!(data.ok(&["history", "-p", "t"]).contains("example"));

    data.ok(&["project", "reactivate", "-p", "t", "--reason", "retest"]);
    assert!(data.ok(&["project", "list"]).contains("active"));
}

#[test]
fn repositories_are_imported_as_snapshots_and_listed() {
    let data = TempData::new();
    data.ok(&["project", "new", "t", "--scenario", "whitebox"]);
    let src = data.path().join("shop-src");
    std::fs::create_dir_all(src.join("src")).unwrap();
    std::fs::write(src.join("src").join("Login.java"), "class Login {}\n").unwrap();
    let src = src.to_str().unwrap();

    let out = data.ok(&[
        "repo", "import", "-p", "t", src, "--name", "shop", "--commit", "ABC1234",
    ]);
    assert!(out.contains("1 file"), "{out}");
    let repos = data.project().repositories().unwrap();
    assert_eq!(repos.len(), 1);
    assert_eq!(repos[0].origin, Actor::Human);

    let listed = data.ok(&["repo", "list", "-p", "t"]);
    assert!(
        listed.contains(&repos[0].id) && listed.contains("shop") && listed.contains("abc1234"),
        "{listed}"
    );
    assert!(
        data.run(&["repo", "import", "-p", "t", src, "--commit", "xyz"])
            .is_err()
    );
    assert_eq!(data.project().repositories().unwrap().len(), 1);
}

#[test]
fn code_outlines_and_snippets_are_read_from_a_snapshot() {
    let data = TempData::new();
    data.ok(&["project", "new", "t", "--scenario", "whitebox"]);
    let src = data.path().join("shop-src");
    std::fs::create_dir_all(src.join("src")).unwrap();
    std::fs::write(
        src.join("src").join("Login.java"),
        "class Login {\n    void q(String u) {\n        run(u);\n    }\n}\n",
    )
    .unwrap();
    std::fs::write(src.join("notes.txt"), "plain\ntext\n").unwrap();
    data.ok(&["repo", "import", "-p", "t", src.to_str().unwrap()]);
    let repo = data.project().repositories().unwrap()[0].id.clone();

    let out = data.ok(&["repo", "outline", "-p", "t", &repo]);
    assert!(out.contains("class  Login  src/Login.java:1-5"), "{out}");
    assert!(out.contains("method Login.q  src/Login.java:2-4"), "{out}");
    assert!(out.contains("1 file(s), 2 symbol(s)"), "{out}");
    let one = data.ok(&[
        "repo",
        "outline",
        "-p",
        "t",
        &repo,
        "--file",
        "src/Login.java",
    ]);
    assert_eq!(one, out);

    let out = data.ok(&["repo", "snippet", "-p", "t", &repo, "src/Login.java", "3"]);
    assert!(
        out.starts_with("src/Login.java:2-4 (method Login.q)\n"),
        "{out}"
    );
    assert!(out.contains("   3 |         run(u);"), "{out}");
    assert!(!out.contains("class Login"), "{out}");

    let out = data.ok(&["repo", "snippet", "-p", "t", &repo, "notes.txt", "1"]);
    assert!(out.starts_with("notes.txt:1-2\n"), "{out}");

    let err = data
        .run(&["repo", "snippet", "-p", "t", &repo, "../outside.txt", "1"])
        .unwrap_err();
    assert!(!err.is_empty());
    let err = data
        .run(&["repo", "snippet", "-p", "t", &repo, "notes.txt", "9"])
        .unwrap_err();
    assert!(err.contains("line"), "{err}");
}

#[test]
fn code_locations_are_shown_with_their_source() {
    let data = TempData::new();
    common::whitebox(&data, "t");
    let sqli = common::observation_id(&data, "java.sqli");
    let out = data.ok(&["obs", "show", "-p", "t", &sqli]);
    assert!(out.contains("src/Login.java:3"), "{out}");
    assert!(
        out.contains("source:      src/Login.java:2-4 (method Login.q)"),
        "{out}"
    );
    assert!(out.contains("   3 |         run(u);"), "{out}");
    assert!(!out.contains("class Login {"), "{out}");

    let stale = common::observation_id(&data, "java.stale");
    let out = data.ok(&["obs", "show", "-p", "t", &stale]);
    assert!(out.contains("source unavailable"), "{out}");
    assert!(data.run(&["obs", "show", "-p", "t", "no-such-id"]).is_err());

    let promoted = data.ok(&["obs", "promote", "-p", "t", &sqli, "--reason", "read it"]);
    let fid = data.project().findings().unwrap()[0].id.clone();
    assert!(promoted.contains(&fid), "{promoted}");
    let out = data.ok(&["finding", "show", "-p", "t", &fid]);
    assert!(out.contains("   3 |         run(u);"), "{out}");
}

#[test]
fn sarif_results_are_imported_against_a_repository() {
    let data = TempData::new();
    data.ok(&["project", "new", "t", "--scenario", "whitebox"]);
    let src = data.path().join("shop-src");
    std::fs::create_dir_all(src.join("src")).unwrap();
    std::fs::write(src.join("src").join("Login.java"), "class Login {}\n").unwrap();
    data.ok(&["repo", "import", "-p", "t", src.to_str().unwrap()]);
    let repo = data.project().repositories().unwrap().remove(0).id;

    let sarif = data.path().join("scan.sarif");
    let doc = serde_json::json!({
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Opengrep", "rules": [{"id": "java.sqli",
                "properties": {"tags": ["CWE-89: SQL Injection"]}}]}},
            "results": [{"ruleId": "java.sqli", "message": {"text": "SQL injection"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/Login.java"},
                    "region": {"startLine": 1}}}]}]
        }]
    });
    std::fs::write(&sarif, serde_json::to_vec(&doc).unwrap()).unwrap();
    let out = data.ok(&["repo", "sarif", "-p", "t", &repo, sarif.to_str().unwrap()]);
    assert!(out.contains("imported 1 observation"), "{out}");
    let observations = data.project().observations().unwrap();
    assert_eq!(observations.len(), 1);
    assert_eq!(observations[0].vuln_class.as_deref(), Some("CWE-89"));

    assert!(
        data.run(&[
            "repo",
            "sarif",
            "-p",
            "t",
            "no-such-repo",
            sarif.to_str().unwrap()
        ])
        .is_err()
    );
    assert_eq!(data.project().observations().unwrap().len(), 1);
}

#[test]
fn opengrep_scans_refuse_missing_binaries_and_remote_rules() {
    let data = TempData::new();
    data.ok(&["project", "new", "t", "--scenario", "whitebox"]);
    let src = data.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(
        src.join("a.py"),
        "print(1)
",
    )
    .unwrap();
    data.ok(&["repo", "import", "-p", "t", src.to_str().unwrap()]);
    let repo = data.project().repositories().unwrap().remove(0).id;
    let rules = data.path().join("rules.yml");
    std::fs::write(
        &rules,
        "rules: []
",
    )
    .unwrap();
    let rules = rules.to_str().unwrap();

    let missing = data.path().join("no-opengrep");
    let err = data
        .run(&[
            "repo",
            "scan",
            "-p",
            "t",
            &repo,
            "--config",
            rules,
            "--opengrep",
            missing.to_str().unwrap(),
        ])
        .unwrap_err();
    assert!(err.contains("opengrep"), "{err}");
    // An existing file stands in for the binary: the remote config is refused first.
    let err = data
        .run(&[
            "repo",
            "scan",
            "-p",
            "t",
            &repo,
            "--config",
            "p/python",
            "--opengrep",
            rules,
        ])
        .unwrap_err();
    assert!(err.contains("opengrep config"), "{err}");
    assert!(data.project().observations().unwrap().is_empty());
}

#[test]
fn gitleaks_scans_refuse_missing_binaries_and_keep_the_key_in_the_store() {
    let data = TempData::new();
    data.ok(&["project", "new", "t", "--scenario", "whitebox"]);
    let src = data.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("a.py"), "print(1)\n").unwrap();
    data.ok(&["repo", "import", "-p", "t", src.to_str().unwrap()]);
    let repo = data.project().repositories().unwrap().remove(0).id;

    let missing = data.path().join("no-gitleaks");
    let err = data
        .run(&[
            "repo",
            "secrets",
            "-p",
            "t",
            &repo,
            "--gitleaks",
            missing.to_str().unwrap(),
        ])
        .unwrap_err();
    assert!(err.contains("gitleaks binary"), "{err}");
    // The scan unlocked redaction first, so the new key is already stored.
    assert_eq!(data.keys().entries().len(), 1);

    let err = data
        .run(&[
            "repo",
            "secrets",
            "-p",
            "t",
            &repo,
            "--gitleaks",
            missing.to_str().unwrap(),
            "--config",
            data.path().join("no-rules.toml").to_str().unwrap(),
        ])
        .unwrap_err();
    assert!(err.contains("gitleaks"), "{err}");
    assert!(data.project().observations().unwrap().is_empty());
}
