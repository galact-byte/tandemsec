//! Runs `Project::scan_gitleaks` against a stand-in for the Gitleaks binary:
//! this test executable itself. Invoked as `<exe> dir …` it reads
//! `fake-gitleaks.json` from its working directory (the snapshot), logs its
//! arguments, working directory and Gitleaks variables to the path named
//! there, prints the canned SARIF and exits with the canned code. That keeps
//! the process boundary real on all three CI platforms without shipping
//! Gitleaks. Hence `harness = false`.

mod common;

use std::path::{Path, PathBuf};

use common::{TempRoot, new_project};
use serde_json::{Value, json};
use tandem_project::{
    Actor, AutonomyLevel, Error, GitleaksScan, MessageRole, ModelProtocol, NewRepository,
    NewService, OutboundLevel, OutboundMessage, OutboundRequest, Project, RedactionKey, Scenario,
    ServiceLocality,
};

/// No built-in pattern knows this shape; only the scan can teach it.
const SECRET: &str = "vnd9f8e7d6c5b4a3f2e1d0c";

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("dir") => fake_gitleaks(&args[1..]),
        Some("version") => fake_version(),
        _ => {}
    }
    // The tests run in a child with Gitleaks' own variables planted, which the
    // scan must keep away from the tool (setting them here would need unsafe).
    if std::env::var_os("GITLEAKS_CONFIG").is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(&args[1..])
            .env("GITLEAKS_CONFIG", "planted.toml")
            .env("GITLEAKS_CONFIG_TOML", "planted")
            .status()
            .unwrap();
        std::process::exit(status.code().unwrap_or(1));
    }
    let tests: [(&str, fn()); 7] = [
        (
            "scan_registers_secrets_and_imports_findings",
            scan_registers_secrets_and_imports_findings,
        ),
        (
            "locked_projects_are_refused_before_running",
            locked_projects_are_refused_before_running,
        ),
        ("failed_runs_store_nothing", failed_runs_store_nothing),
        (
            "bad_inputs_are_refused_before_running",
            bad_inputs_are_refused_before_running,
        ),
        (
            "a_project_config_replaces_the_default_rules",
            a_project_config_replaces_the_default_rules,
        ),
        (
            "short_secrets_are_not_replaced_everywhere",
            short_secrets_are_not_replaced_everywhere,
        ),
        (
            "unknown_versions_are_not_guessed",
            unknown_versions_are_not_guessed,
        ),
    ];
    for (name, test) in tests {
        test();
        println!("test {name} ... ok");
    }
    println!("test result: ok. {} passed", tests.len());
}

fn fake_gitleaks(args: &[String]) -> ! {
    let control: Value =
        serde_json::from_slice(&std::fs::read("fake-gitleaks.json").unwrap()).unwrap();
    let log = json!({
        "args": args,
        "cwd": std::env::current_dir().unwrap(),
        "config_toml": std::env::var("GITLEAKS_CONFIG_TOML").ok(),
        "config_env": std::env::var("GITLEAKS_CONFIG").ok(),
    });
    std::fs::write(control["log"].as_str().unwrap(), log.to_string()).unwrap();
    print!("{}", control["sarif"]);
    eprint!("{}", control["stderr"].as_str().unwrap_or(""));
    std::process::exit(control["exit"].as_i64().unwrap_or(0) as i32);
}

/// `gitleaks version` prints the build's version; `"version": null` in the
/// control file makes it fail.
fn fake_version() -> ! {
    let control: Value =
        serde_json::from_slice(&std::fs::read("fake-gitleaks.json").unwrap()).unwrap();
    match control["version"].as_str() {
        Some(v) => {
            println!("{v}");
            std::process::exit(0)
        }
        None => std::process::exit(1),
    }
}

/// Gitleaks' SARIF shape (`report/sarif.go`): no levels, no CWE tags, the
/// secret itself in the region snippet.
fn sarif() -> Value {
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "gitleaks",
                "semanticVersion": "v8.0.0",
                "informationUri": "https://github.com/gitleaks/gitleaks",
                "rules": [{"id": "generic-api-key", "shortDescription": {"text": "Generic API Key"}}]
            }},
            "results": [{
                "message": {"text": "generic-api-key has detected secret for file src/settings.py."},
                "ruleId": "generic-api-key",
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": "src/settings.py"},
                    "region": {"startLine": 2, "startColumn": 11, "endLine": 2, "endColumn": 35,
                               "snippet": {"text": SECRET}}
                }}],
                "partialFingerprints": {"commitSha": "", "email": "", "author": "", "date": "", "commitMessage": ""},
                "properties": {"tags": []}
            }]
        }]
    })
}

/// A whitebox project with Copilot, one external model service and the
/// redaction key unlocked; the repository snapshot carries the fake's
/// control file.
fn whitebox(root: &TempRoot, sarif: Value, exit: i32, stderr: &str) -> (Project, String, PathBuf) {
    whitebox_with(root, sarif, exit, stderr, Some("8.30.1"))
}

fn whitebox_with(
    root: &TempRoot,
    sarif: Value,
    exit: i32,
    stderr: &str,
    version: Option<&str>,
) -> (Project, String, PathBuf) {
    let src = root.path().join("source");
    std::fs::create_dir_all(src.join("src")).unwrap();
    std::fs::write(
        src.join("src/settings.py"),
        format!("DEBUG = False\nVENDOR = \"{SECRET}\"\n"),
    )
    .unwrap();
    let log = root.path().join("gitleaks.log");
    let control =
        json!({"sarif": sarif, "exit": exit, "stderr": stderr, "log": log, "version": version});
    std::fs::write(src.join("fake-gitleaks.json"), control.to_string()).unwrap();
    std::fs::write(
        src.join(".gitleaksignore"),
        "src/settings.py:generic-api-key:2\n",
    )
    .unwrap();

    let mut p = new_project(&root.workspace(), Scenario::Whitebox);
    p.set_autonomy_level(AutonomyLevel::Copilot, None).unwrap();
    p.set_outbound_level(OutboundLevel::Controlled, Some("review"))
        .unwrap();
    p.add_outbound_service(NewService {
        name: "cloud".into(),
        endpoint: "https://api.model.test/v1".into(),
        locality: ServiceLocality::External,
        protocol: ModelProtocol::Anthropic,
    })
    .unwrap();
    p.unlock_redaction(RedactionKey::generate().unwrap())
        .unwrap();
    let repo = p
        .import_repository(&NewRepository {
            name: "demo".into(),
            source: src,
            commit_hash: None,
            asset_id: None,
            origin: Actor::Human,
        })
        .unwrap()
        .repository
        .id;
    (p, repo, log)
}

fn scan() -> GitleaksScan {
    GitleaksScan {
        binary: std::env::current_exe().unwrap(),
        config: None,
    }
}

fn ran(log: &Path) -> Option<Value> {
    let log = std::fs::read(log).ok()?;
    Some(serde_json::from_slice(&log).unwrap())
}

fn args(log: &Value) -> Vec<&str> {
    log["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a.as_str().unwrap())
        .collect()
}

fn events(p: &Project) -> Vec<Value> {
    std::fs::read_to_string(p.path().parent().unwrap().join("audit.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// What the external service would receive for `text`.
fn sent(p: &mut Project, text: &str) -> String {
    let preview = p
        .preview_outbound(OutboundRequest {
            service: "cloud".into(),
            model: "m-1".into(),
            messages: vec![OutboundMessage {
                role: MessageRole::User,
                text: text.into(),
            }],
        })
        .unwrap();
    preview.messages()[0].text.clone()
}

/// Every byte the project keeps on disk (database, WAL, audit log, blobs)
/// apart from the snapshot, which is the target's own code.
fn stored_bytes(p: &Project, snapshot: &Path) -> Vec<u8> {
    fn walk(dir: &Path, skip: &Path, all: &mut Vec<u8>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path == skip {
                continue;
            }
            if path.is_dir() {
                walk(&path, skip, all);
            } else {
                all.extend(std::fs::read(path).unwrap());
            }
        }
    }
    let mut all = Vec::new();
    walk(p.path().parent().unwrap(), snapshot, &mut all);
    all
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w == needle.as_bytes())
}

fn scan_registers_secrets_and_imports_findings() {
    let root = TempRoot::new();
    let (mut p, repo, log) = whitebox(&root, sarif(), 0, "");
    let code = format!("VENDOR = {SECRET}  # also inside {SECRET}x");
    assert!(
        sent(&mut p, &code).contains(SECRET),
        "built-in patterns alone miss this shape"
    );

    let out = p.scan_gitleaks(&repo, &scan()).unwrap();
    assert_eq!(out.observations.len(), 1);
    assert!(
        out.tool_errors
            .iter()
            .any(|e| e.contains(".gitleaksignore")),
        "Gitleaks always honours the target's ignore file: {:?}",
        out.tool_errors
    );
    let o = p.observation(&out.observations[0].id).unwrap();
    assert_eq!(o.vuln_class.as_deref(), Some("CWE-798"));
    assert_eq!(o.origin, Actor::Tool);

    let redacted = sent(&mut p, &code);
    assert!(!redacted.contains(SECRET), "{redacted}");
    assert!(redacted.starts_with("VENDOR = SECRET_"), "{redacted}");
    let snapshot = p.repository(&repo).unwrap().snapshot_path;
    assert!(
        !contains(&stored_bytes(&p, &snapshot), SECRET),
        "the secret is only kept sealed"
    );

    let log = ran(&log).expect("fake gitleaks ran");
    assert_eq!(
        PathBuf::from(log["cwd"].as_str().unwrap())
            .canonicalize()
            .unwrap(),
        snapshot.canonicalize().unwrap(),
        "scans run inside the snapshot so result paths are snapshot-relative"
    );
    let args = args(&log);
    assert_eq!(args[0], "dir");
    assert_eq!(args.last(), Some(&"."));
    for pair in [
        ["--report-format", "sarif"],
        ["--report-path", "-"],
        ["--exit-code", "0"],
    ] {
        assert!(
            args.windows(2).any(|w| w == pair),
            "{pair:?} missing: {args:?}"
        );
    }
    // Target files must not switch detection off: inline allow comments are
    // ignored, and the default rules replace a `.gitleaks.toml` in the snapshot.
    for flag in ["--ignore-gitleaks-allow", "--no-banner", "--no-color"] {
        assert!(args.contains(&flag), "{flag} missing: {args:?}");
    }
    assert!(!args.iter().any(|a| a.starts_with("--redact")), "{args:?}");
    let toml = log["config_toml"].as_str().expect("default config set");
    assert!(toml.contains("useDefault = true"), "{toml}");

    let events = events(&p);
    let run = events
        .iter()
        .find(|e| e["event"] == "tool.ran")
        .expect("tool.ran audited");
    assert_eq!(run["data"]["tool"], "gitleaks");
    assert_eq!(run["data"]["exit_code"], 0);
    assert_eq!(run["data"]["secrets"], 1);
    assert_eq!(run["data"]["version"], "8.30.1");
    // Gitleaks hard-codes "v8.0.0" in its SARIF driver; the build's own
    // `gitleaks version` is the real one.
    let imported = events
        .iter()
        .find(|e| e["event"] == "tool.imported")
        .unwrap();
    assert_eq!(imported["data"]["origin_detail"], "gitleaks 8.30.1");
    assert!(events.iter().any(|e| e["event"] == "tool.imported"));
}

fn locked_projects_are_refused_before_running() {
    let root = TempRoot::new();
    let (p, repo, log) = whitebox(&root, sarif(), 0, "");
    let id = p.id().to_owned();
    drop(p);
    let mut p = root.workspace().open_project(&id).unwrap();
    assert!(matches!(
        p.scan_gitleaks(&repo, &scan()),
        Err(Error::RedactionLocked)
    ));
    assert!(ran(&log).is_none(), "nothing was executed");
}

fn failed_runs_store_nothing() {
    let root = TempRoot::new();
    let (mut p, repo, log) = whitebox(&root, sarif(), 1, "unable to load config");
    match p.scan_gitleaks(&repo, &scan()) {
        Err(Error::ToolFailed { tool, reason }) => {
            assert_eq!(tool, "gitleaks");
            assert!(reason.contains("unable to load config"), "{reason}");
        }
        other => panic!("{other:?}"),
    }
    assert!(ran(&log).is_some());
    assert!(p.observations().unwrap().is_empty());
    assert!(
        sent(&mut p, SECRET).contains(SECRET),
        "a failed run registers no secrets"
    );
    let events = events(&p);
    let failed = events
        .iter()
        .find(|e| e["event"] == "tool.ran")
        .expect("failed runs are audited too");
    assert_eq!(failed["data"]["exit_code"], 1);
    assert!(!events.iter().any(|e| e["event"] == "tool.imported"));

    let root = TempRoot::new();
    let (mut p, repo, _) = whitebox(&root, json!("not sarif"), 0, "");
    assert!(matches!(
        p.scan_gitleaks(&repo, &scan()),
        Err(Error::InvalidToolOutput { .. })
    ));
    assert!(p.observations().unwrap().is_empty());
}

fn bad_inputs_are_refused_before_running() {
    let root = TempRoot::new();
    let (mut p, repo, log) = whitebox(&root, sarif(), 0, "");
    let invalid = |r: Result<_, Error>, field: &str| match r {
        Err(Error::InvalidValue { field: f, .. }) => assert_eq!(f, field),
        other => panic!("{field}: {other:?}"),
    };

    let mut s = scan();
    s.binary = root.path().join("no-such-gitleaks");
    invalid(p.scan_gitleaks(&repo, &s), "gitleaks binary");
    let mut s = scan();
    s.config = Some(root.path().join("no-such-config.toml"));
    invalid(p.scan_gitleaks(&repo, &s), "gitleaks config");

    assert!(matches!(
        p.scan_gitleaks("no-such-repo", &scan()),
        Err(Error::NotFound {
            kind: "repository",
            ..
        })
    ));
    p.archive("done").unwrap();
    assert!(matches!(
        p.scan_gitleaks(&repo, &scan()),
        Err(Error::Archived)
    ));
    assert!(ran(&log).is_none(), "nothing was executed");
}

fn a_project_config_replaces_the_default_rules() {
    let root = TempRoot::new();
    let (mut p, repo, log) = whitebox(&root, sarif(), 0, "");
    let config = root.path().join("rules.toml");
    std::fs::write(&config, "[extend]\nuseDefault = true\n").unwrap();
    let mut s = scan();
    s.config = Some(config);
    p.scan_gitleaks(&repo, &s).unwrap();
    let log = ran(&log).unwrap();
    let args = args(&log);
    let at = args
        .iter()
        .position(|a| *a == "--config")
        .expect("--config");
    assert!(Path::new(args[at + 1]).is_absolute(), "{args:?}");
    assert!(
        log["config_toml"].is_null(),
        "the file is the only rule source"
    );
    assert!(log["config_env"].is_null(), "{log}");
}

fn short_secrets_are_not_replaced_everywhere() {
    let root = TempRoot::new();
    let mut doc = sarif();
    doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["snippet"]["text"] =
        json!("abc");
    let (mut p, repo, _) = whitebox(&root, doc, 0, "");
    let out = p.scan_gitleaks(&repo, &scan()).unwrap();
    assert_eq!(out.observations.len(), 1);
    assert_eq!(sent(&mut p, "abc def"), "abc def");
}

fn unknown_versions_are_not_guessed() {
    let root = TempRoot::new();
    // Neither driver field is trusted once `gitleaks version` has failed.
    let mut doc = sarif();
    doc["runs"][0]["tool"]["driver"]["version"] = json!("8.0.0");
    let (mut p, repo, _) = whitebox_with(&root, doc, 0, "", None);
    let out = p.scan_gitleaks(&repo, &scan()).unwrap();
    assert_eq!(out.observations.len(), 1);
    let events = events(&p);
    let imported = events
        .iter()
        .find(|e| e["event"] == "tool.imported")
        .unwrap();
    assert_eq!(imported["data"]["origin_detail"], "gitleaks");
    let run = events.iter().find(|e| e["event"] == "tool.ran").unwrap();
    assert!(run["data"]["version"].is_null(), "{run}");
}
