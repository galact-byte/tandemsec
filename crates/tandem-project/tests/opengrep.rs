//! Runs `Project::scan_opengrep` against a stand-in for the Opengrep binary:
//! this test executable itself. Invoked as `<exe> scan …` it reads the
//! control file passed with `--config`, logs its arguments and working
//! directory next to it, prints the canned SARIF and exits with the canned
//! code. That keeps the process boundary real on all three CI platforms
//! without shipping Opengrep. Hence `harness = false`.

mod common;

use std::path::{Path, PathBuf};

use common::{TempRoot, new_project};
use serde_json::{Value, json};
use tandem_project::{Actor, Error, NewRepository, OpengrepScan, Project, Scenario};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("scan") {
        fake_opengrep(&args[1..]);
    }
    let tests: [(&str, fn()); 4] = [
        (
            "scan_imports_results_from_the_snapshot",
            scan_imports_results_from_the_snapshot,
        ),
        ("failed_runs_store_nothing", failed_runs_store_nothing),
        (
            "bad_inputs_are_refused_before_running",
            bad_inputs_are_refused_before_running,
        ),
        ("tool_errors_are_reported", tool_errors_are_reported),
    ];
    for (name, test) in tests {
        test();
        println!("test {name} ... ok");
    }
    println!("test result: ok. {} passed", tests.len());
}

fn fake_opengrep(args: &[String]) -> ! {
    let config = args
        .iter()
        .position(|a| a == "--config")
        .map(|i| PathBuf::from(&args[i + 1]))
        .expect("--config");
    let control: Value = serde_json::from_slice(&std::fs::read(&config).unwrap()).unwrap();
    let log = json!({
        "args": args,
        "cwd": std::env::current_dir().unwrap(),
    });
    std::fs::write(config.with_extension("log"), log.to_string()).unwrap();
    print!("{}", control["sarif"]);
    eprint!("{}", control["stderr"].as_str().unwrap_or(""));
    std::process::exit(control["exit"].as_i64().unwrap_or(0) as i32);
}

fn whitebox(root: &TempRoot) -> (Project, String) {
    let src = root.path().join("source");
    std::fs::create_dir_all(src.join("src")).unwrap();
    std::fs::write(src.join("src/Login.java"), "class Login {\n  run(q);\n}\n").unwrap();
    let mut p = new_project(&root.workspace(), Scenario::Whitebox);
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
    (p, repo)
}

fn sarif(notifications: Value) -> Value {
    json!({
        "version": "2.1.0",
        "runs": [{
            "invocations": [{"executionSuccessful": true, "toolExecutionNotifications": notifications}],
            "tool": {"driver": {"name": "Opengrep", "semanticVersion": "1.12.1", "rules": [
                {"id": "java.sqli", "defaultConfiguration": {"level": "error"},
                 "properties": {"tags": ["CWE-89: SQL Injection", "HIGH CONFIDENCE"]}}
            ]}},
            "results": [{
                "ruleId": "java.sqli",
                "message": {"text": "SQL injection"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": "src/Login.java", "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": 2, "startColumn": 3, "endLine": 2, "endColumn": 9}
                }}]
            }]
        }]
    })
}

/// Writes a control file for the fake and returns its path.
fn control(root: &TempRoot, name: &str, sarif: Value, exit: i32, stderr: &str) -> PathBuf {
    let path = root.path().join(format!("{name}.yml"));
    let body = json!({"sarif": sarif, "exit": exit, "stderr": stderr});
    std::fs::write(&path, body.to_string()).unwrap();
    path
}

fn scan(config: &Path) -> OpengrepScan {
    OpengrepScan {
        binary: std::env::current_exe().unwrap(),
        configs: vec![config.to_owned()],
    }
}

fn ran(config: &Path) -> Option<Value> {
    let log = std::fs::read(config.with_extension("log")).ok()?;
    Some(serde_json::from_slice(&log).unwrap())
}

fn events(p: &Project) -> Vec<Value> {
    std::fs::read_to_string(p.path().parent().unwrap().join("audit.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn scan_imports_results_from_the_snapshot() {
    let root = TempRoot::new();
    let (mut p, repo) = whitebox(&root);
    // Opengrep exits 1 when it has findings and --error is set; both 0 and 1 are success.
    let config = control(&root, "rules", sarif(json!([])), 1, "");
    let out = p.scan_opengrep(&repo, &scan(&config)).unwrap();
    assert_eq!(out.observations.len(), 1);
    assert!(out.tool_errors.is_empty());
    let o = p.observation(&out.observations[0].id).unwrap();
    assert_eq!(o.vuln_class.as_deref(), Some("CWE-89"));
    assert_eq!(o.origin, Actor::Tool);

    let log = ran(&config).expect("fake opengrep ran");
    let snapshot = p.repository(&repo).unwrap().snapshot_path;
    assert_eq!(
        PathBuf::from(log["cwd"].as_str().unwrap())
            .canonicalize()
            .unwrap(),
        snapshot.canonicalize().unwrap(),
        "scans run inside the snapshot so result paths are snapshot-relative"
    );
    let args: Vec<&str> = log["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a.as_str().unwrap())
        .collect();
    assert_eq!(args[0], "scan");
    // Without this, Opengrep prefixes rule ids with the rules directory path,
    // which leaks local paths into observations and changes with the checkout.
    for flag in ["--sarif", "--dataflow-traces", "--no-rewrite-rule-ids"] {
        assert!(args.contains(&flag), "{args:?}");
    }
    let config_arg = args[args.iter().position(|a| *a == "--config").unwrap() + 1];
    assert!(Path::new(config_arg).is_absolute(), "{config_arg}");
    assert_eq!(args.last(), Some(&"."));

    let events = events(&p);
    let run = events
        .iter()
        .find(|e| e["event"] == "tool.ran")
        .expect("tool.ran audited");
    assert_eq!(run["data"]["tool"], "opengrep");
    assert_eq!(run["data"]["exit_code"], 1);
    assert_eq!(run["data"]["repository_id"], repo.as_str());
    assert!(events.iter().any(|e| e["event"] == "tool.imported"));
}

fn failed_runs_store_nothing() {
    let root = TempRoot::new();
    let (mut p, repo) = whitebox(&root);
    let config = control(&root, "rules", sarif(json!([])), 7, "missing configuration");
    match p.scan_opengrep(&repo, &scan(&config)) {
        Err(Error::ToolFailed { tool, reason }) => {
            assert_eq!(tool, "opengrep");
            assert!(
                reason.contains("7") && reason.contains("missing configuration"),
                "{reason}"
            );
        }
        other => panic!("{other:?}"),
    }
    let config = control(&root, "garbage", json!("not sarif"), 0, "");
    assert!(matches!(
        p.scan_opengrep(&repo, &scan(&config)),
        Err(Error::InvalidToolOutput { .. })
    ));
    assert!(p.observations().unwrap().is_empty());
    let events = events(&p);
    let failed = events
        .iter()
        .find(|e| e["event"] == "tool.ran")
        .expect("failed runs are audited too");
    assert_eq!(failed["data"]["exit_code"], 7);
    assert!(!events.iter().any(|e| e["event"] == "tool.imported"));
}

fn bad_inputs_are_refused_before_running() {
    let root = TempRoot::new();
    let (mut p, repo) = whitebox(&root);
    let config = control(&root, "rules", sarif(json!([])), 0, "");
    let invalid = |r: Result<_, Error>, field: &str| match r {
        Err(Error::InvalidValue { field: f, .. }) => assert_eq!(f, field),
        other => panic!("{field}: {other:?}"),
    };

    let mut s = scan(&config);
    s.binary = root.path().join("no-such-opengrep");
    invalid(p.scan_opengrep(&repo, &s), "opengrep binary");

    // Opengrep reads non-paths as registry names, URLs or git remotes and
    // fetches them; only existing local rule files or directories are passed.
    for remote in [
        "auto",
        "p/java",
        "https://example.com/r.yml",
        "git+https://example.com/r",
    ] {
        let mut s = scan(&config);
        s.configs = vec![PathBuf::from(remote)];
        invalid(p.scan_opengrep(&repo, &s), "opengrep config");
    }
    let mut s = scan(&config);
    s.configs.clear();
    invalid(p.scan_opengrep(&repo, &s), "opengrep config");

    assert!(matches!(
        p.scan_opengrep("no-such-repo", &scan(&config)),
        Err(Error::NotFound {
            kind: "repository",
            ..
        })
    ));
    p.archive("done").unwrap();
    assert!(matches!(
        p.scan_opengrep(&repo, &scan(&config)),
        Err(Error::Archived)
    ));
    assert!(ran(&config).is_none(), "nothing was executed");
}

fn tool_errors_are_reported() {
    let root = TempRoot::new();
    let (mut p, repo) = whitebox(&root);
    let notes = json!([{
        "descriptor": {"id": "Syntax error"},
        "level": "warning",
        "message": {"text": "Syntax error at line src/Broken.java:1"}
    }]);
    let config = control(&root, "rules", sarif(notes), 0, "");
    let out = p.scan_opengrep(&repo, &scan(&config)).unwrap();
    assert_eq!(out.observations.len(), 1);
    assert_eq!(
        out.tool_errors,
        ["Syntax error: Syntax error at line src/Broken.java:1"]
    );
    let imported = events(&p)
        .into_iter()
        .find(|e| e["event"] == "tool.imported")
        .unwrap();
    assert_eq!(imported["data"]["tool_errors"], 1);
}
