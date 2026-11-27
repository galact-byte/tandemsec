mod common;

use std::path::PathBuf;

use common::{TempRoot, new_project};
use serde_json::{Value, json};
use tandem_project::{
    Actor, CodeLocation, Confidence, Error, EvidenceKind, Location, NewRepository,
    ObservationStatus, Project, Scenario, Severity,
};

// Shape follows Opengrep's SARIF writer (src/osemgrep/reporting/Sarif_output.ml)
// and its recorded e2e snapshots: results carry ruleId, message, fingerprints,
// physicalLocation with a %SRCROOT%-relative uri, optional codeFlows and
// suppressions; rules carry defaultConfiguration.level and properties.tags
// (CWE, "<X> CONFIDENCE") plus an optional "security-severity".
fn opengrep_doc() -> Value {
    json!({
        "version": "2.1.0",
        "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json",
        "runs": [{
            "invocations": [{"executionSuccessful": true, "toolExecutionNotifications": []}],
            "results": [
                {
                    "codeFlows": [{
                        "message": {"text": "Untrusted dataflow from src/main/java/Login.java:2 to src/main/java/Login.java:3"},
                        "threadFlows": [{"locations": [
                            {"location": {"message": {"text": "Source: 'u' @ 'src/main/java/Login.java:2'"},
                                "physicalLocation": {"artifactLocation": {"uri": "src/main/java/Login.java"},
                                    "region": {"startLine": 2, "startColumn": 17, "endLine": 2, "endColumn": 25}}},
                             "nestingLevel": 0},
                            {"location": {"message": {"text": "Sink: 'run(...)' @ 'src/main/java/Login.java:3'"},
                                "physicalLocation": {"artifactLocation": {"uri": "src/main/java/Login.java"},
                                    "region": {"startLine": 3, "startColumn": 5, "endLine": 3, "endColumn": 52}}},
                             "nestingLevel": 0}
                        ]}]
                    }],
                    "fingerprints": {"matchBasedId/v1": "75717e6c_0"},
                    "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": "src/main/java/Login.java", "uriBaseId": "%SRCROOT%"},
                        "region": {"startLine": 3, "startColumn": 5, "endLine": 3, "endColumn": 52,
                                   "snippet": {"text": "    run(\"SELECT * FROM t WHERE u='\" + u + \"'\");"}}
                    }}],
                    "message": {"text": "User input flows into a SQL query"},
                    "properties": {},
                    "ruleId": "java.sqli.tainted-sql"
                },
                {
                    "fingerprints": {"matchBasedId/v1": "811e6ee5_0"},
                    "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": "README.md", "uriBaseId": "%SRCROOT%"},
                        "region": {"startLine": 1, "startColumn": 1, "endLine": 1, "endColumn": 5}
                    }}],
                    "message": {"text": "Debug marker"},
                    "properties": {},
                    "ruleId": "generic.debug-marker",
                    "suppressions": [{"kind": "inSource"}]
                },
                {
                    "fingerprints": {"matchBasedId/v1": "811e6ee5_1"},
                    "level": "note",
                    "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": "./README.md", "uriBaseId": "%SRCROOT%"},
                        "region": {"startLine": 1}
                    }}],
                    "message": {"text": "Debug marker"},
                    "properties": {},
                    "ruleId": "generic.debug-marker"
                }
            ],
            "tool": {"driver": {
                "name": "Opengrep",
                "semanticVersion": "1.12.1",
                "rules": [
                    {"defaultConfiguration": {"level": "error"},
                     "id": "java.sqli.tainted-sql", "name": "java.sqli.tainted-sql",
                     "shortDescription": {"text": "Opengrep Finding: java.sqli.tainted-sql"},
                     "fullDescription": {"text": "Tainted SQL string"},
                     "properties": {"precision": "very-high", "security-severity": "9.8",
                                    "tags": ["CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
                                             "HIGH CONFIDENCE", "OWASP-A03:2021 - Injection", "security"]}},
                    {"defaultConfiguration": {"level": "warning"},
                     "id": "generic.debug-marker", "name": "generic.debug-marker",
                     "shortDescription": {"text": "Opengrep Finding: generic.debug-marker"},
                     "properties": {"precision": "very-high", "tags": ["LOW CONFIDENCE"]}}
                ]
            }}
        }]
    })
}

fn bytes(doc: &Value) -> Vec<u8> {
    serde_json::to_vec(doc).unwrap()
}

fn whitebox(root: &TempRoot) -> (Project, String) {
    let src = root.path().join("source");
    std::fs::create_dir_all(src.join("src/main/java")).unwrap();
    std::fs::write(
        src.join("src/main/java/Login.java"),
        "class Login {\n  void q(String u) {\n    run(\"SELECT * FROM t WHERE u='\" + u + \"'\");\n  }\n}\n",
    )
    .unwrap();
    std::fs::write(src.join("README.md"), "TODO debug\n").unwrap();
    let mut p = new_project(&root.workspace(), Scenario::Whitebox);
    let repo = p
        .import_repository(&NewRepository {
            name: "demo".into(),
            source: PathBuf::from(&src),
            commit_hash: None,
            asset_id: None,
            origin: Actor::Human,
        })
        .unwrap()
        .repository
        .id;
    (p, repo)
}

fn code(l: &Option<Location>) -> &CodeLocation {
    match l.as_ref().unwrap() {
        Location::Code(c) => c,
        other => panic!("{other:?}"),
    }
}

fn events(p: &Project) -> Vec<Value> {
    std::fs::read_to_string(p.path().parent().unwrap().join("audit.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn opengrep_results_become_code_observations() {
    let root = TempRoot::new();
    let (mut p, repo) = whitebox(&root);
    let out = p.import_sarif(&repo, &bytes(&opengrep_doc())).unwrap();
    assert_eq!(out.skipped, 1, "suppressed results are not stored");
    assert!(out.tool_errors.is_empty());
    assert_eq!(out.observations.len(), 2);

    let sqli = p.observation(&out.observations[0].id).unwrap();
    assert_eq!(sqli.title, "User input flows into a SQL query");
    assert_eq!(sqli.vuln_class.as_deref(), Some("CWE-89"));
    assert_eq!(
        sqli.severity,
        Some(Severity::Critical),
        "security-severity 9.8"
    );
    assert_eq!(sqli.confidence, Some(Confidence::High));
    assert_eq!(sqli.origin, Actor::Tool);
    assert!(!sqli.trusted);
    assert_eq!(sqli.status, ObservationStatus::New);
    let loc = code(&sqli.location);
    assert_eq!(loc.repository_id, repo);
    assert_eq!(loc.file_path, "src/main/java/Login.java");
    assert_eq!(
        (
            loc.start_line,
            loc.start_column,
            loc.end_line,
            loc.end_column
        ),
        (Some(3), Some(5), Some(3), Some(52))
    );
    let detail = sqli.detail.as_deref().unwrap();
    assert!(detail.contains("java.sqli.tainted-sql"), "{detail}");
    assert!(detail.contains("Tainted SQL string"), "{detail}");
    assert!(
        detail.contains("Source: 'u' @ 'src/main/java/Login.java:2'"),
        "{detail}"
    );
    assert!(detail.contains("Sink: 'run(...)'"), "{detail}");

    let evidence = p.observation_evidence(&sqli.id).unwrap();
    assert_eq!(evidence.len(), 1);
    assert_eq!(evidence[0].kind, EvidenceKind::ToolOutput);
    let raw: Value = serde_json::from_slice(
        &p.read_blob(evidence[0].blob_sha256.as_deref().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(raw, opengrep_doc()["runs"][0]["results"][0]);

    // Result level overrides the rule's default; ./ is normalized away.
    let note = p.observation(&out.observations[1].id).unwrap();
    assert_eq!(note.title, "Debug marker");
    assert_eq!(note.vuln_class.as_deref(), Some("generic.debug-marker"));
    assert_eq!(note.severity, Some(Severity::Low));
    assert_eq!(note.confidence, Some(Confidence::Low));
    let loc = code(&note.location);
    assert_eq!(loc.file_path, "README.md");
    assert_eq!((loc.start_line, loc.end_line), (Some(1), None));

    let event = events(&p)
        .into_iter()
        .rfind(|e| e["event"] == "tool.imported")
        .unwrap();
    assert_eq!(event["data"]["tool"], "sarif");
    assert_eq!(event["data"]["origin_detail"], "Opengrep 1.12.1");
    assert_eq!(event["data"]["repository_id"], repo.as_str());
    assert_eq!(event["data"]["observations"], 2);
    assert_eq!(event["data"]["skipped"], 1);
}

#[test]
fn rule_default_level_applies_without_security_severity() {
    let root = TempRoot::new();
    let (mut p, repo) = whitebox(&root);
    let mut doc = opengrep_doc();
    let run = &mut doc["runs"][0];
    run["results"][2].as_object_mut().unwrap().remove("level");
    run["tool"]["driver"]["rules"][0]["properties"]
        .as_object_mut()
        .unwrap()
        .remove("security-severity");
    let out = p.import_sarif(&repo, &bytes(&doc)).unwrap();
    let sqli = p.observation(&out.observations[0].id).unwrap();
    assert_eq!(sqli.severity, Some(Severity::High), "error");
    let note = p.observation(&out.observations[1].id).unwrap();
    assert_eq!(note.severity, Some(Severity::Medium), "warning");
}

#[test]
fn encoded_uris_and_passing_results() {
    let root = TempRoot::new();
    let (mut p, repo) = whitebox(&root);
    let mut doc = opengrep_doc();
    let results = &mut doc["runs"][0]["results"];
    results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] =
        json!("src/main/java/Login%2Ejava");
    results[2]["kind"] = json!("pass");
    let out = p.import_sarif(&repo, &bytes(&doc)).unwrap();
    assert_eq!(out.skipped, 2);
    assert_eq!(out.observations.len(), 1);
    let sqli = p.observation(&out.observations[0].id).unwrap();
    assert_eq!(code(&sqli.location).file_path, "src/main/java/Login.java");
}

#[test]
fn reimported_results_join_the_promoted_finding() {
    let root = TempRoot::new();
    let (mut p, repo) = whitebox(&root);
    let first = p.import_sarif(&repo, &bytes(&opengrep_doc())).unwrap();
    let finding = p
        .promote_observations(&[first.observations[0].id.as_str()], "confirmed")
        .unwrap()
        .remove(0);

    // Another engine reporting the same CWE on the same line, other columns.
    let mut doc = opengrep_doc();
    let region = &mut doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"];
    region["startColumn"] = json!(9);
    let again = p.import_sarif(&repo, &bytes(&doc)).unwrap();
    assert_eq!(
        again.observations[0].finding_id.as_deref(),
        Some(finding.as_str())
    );
    assert_eq!(p.findings().unwrap().len(), 1);
}

#[test]
fn bad_documents_reject_the_whole_import() {
    let root = TempRoot::new();
    let (mut p, repo) = whitebox(&root);
    let sarif_error =
        |p: &mut Project, doc: &[u8], expect: &str| match p.import_sarif(&repo, doc).unwrap_err() {
            Error::InvalidToolOutput { tool, reason } => {
                assert_eq!(tool, "sarif");
                assert!(reason.contains(expect), "{reason}");
            }
            other => panic!("{other}"),
        };
    sarif_error(&mut p, b"{not json", "not JSON");
    sarif_error(&mut p, b"\xff\xfe", "UTF-8");
    let mut doc = opengrep_doc();
    doc["version"] = json!("2.0.0");
    sarif_error(&mut p, &bytes(&doc), "2.1.0");
    let mut doc = opengrep_doc();
    doc["runs"][0]["invocations"][0]["executionSuccessful"] = json!(false);
    sarif_error(&mut p, &bytes(&doc), "did not finish");
    let mut doc = opengrep_doc();
    doc["runs"][0]["results"][0]
        .as_object_mut()
        .unwrap()
        .remove("message");
    sarif_error(&mut p, &bytes(&doc), "result 1");

    let mut doc = opengrep_doc();
    doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] =
        json!(-1);
    sarif_error(&mut p, &bytes(&doc), "startLine");
    let mut doc = opengrep_doc();
    doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] =
        json!("Login%zz.java");
    sarif_error(&mut p, &bytes(&doc), "percent escape");
    let mut doc = opengrep_doc();
    doc["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["security-severity"] = json!("high");
    sarif_error(&mut p, &bytes(&doc), "security-severity");

    // Locations must name files inside the snapshot.
    for uri in ["../outside.java", "C:/abs/Login.java", "src/Missing.java"] {
        let mut doc = opengrep_doc();
        doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] =
            json!(uri);
        let err = p.import_sarif(&repo, &bytes(&doc)).unwrap_err();
        assert!(matches!(err, Error::InvalidValue { .. }), "{uri}: {err}");
    }

    assert!(p.observations().unwrap().is_empty());
    assert!(
        events(&p).iter().all(|e| e["event"] != "tool.imported"),
        "failed imports leave no audit entry"
    );
}

#[test]
fn unknown_repositories_and_archived_projects_are_refused() {
    let root = TempRoot::new();
    let (mut p, repo) = whitebox(&root);
    assert!(matches!(
        p.import_sarif("no-such-repo", &bytes(&opengrep_doc())),
        Err(Error::NotFound {
            kind: "repository",
            ..
        })
    ));
    p.archive("done").unwrap();
    assert!(matches!(
        p.import_sarif(&repo, &bytes(&opengrep_doc())),
        Err(Error::Archived)
    ));
}
