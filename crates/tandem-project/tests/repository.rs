mod common;

use std::path::{Path, PathBuf};

use common::{TempRoot, new_project};
use serde_json::Value;
use tandem_project::{
    Actor, CodeLocation, Error, Location, NewObservation, NewRepository, Project, Scenario,
};

/// A small source tree outside the workspace, removed with the root.
fn source_tree(root: &TempRoot) -> PathBuf {
    let src = root.path().join("source");
    std::fs::create_dir_all(src.join("src/main/java")).unwrap();
    std::fs::create_dir_all(src.join(".git/objects")).unwrap();
    std::fs::write(
        src.join("src/main/java/Login.java"),
        "class Login {\n  void q(String u) {\n    run(\"SELECT * FROM t WHERE u='\" + u + \"'\");\n  }\n}\n",
    )
    .unwrap();
    std::fs::write(src.join("README.md"), "demo\n").unwrap();
    std::fs::write(src.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(src.join(".git/objects/blob"), "history").unwrap();
    src
}

fn new_repo(source: &Path) -> NewRepository {
    NewRepository {
        name: "demo".into(),
        source: source.to_path_buf(),
        commit_hash: Some("0123456789ABCDEF0123456789abcdef01234567".into()),
        asset_id: None,
        origin: Actor::Human,
    }
}

fn events(p: &Project) -> Vec<Value> {
    std::fs::read_to_string(p.path().parent().unwrap().join("audit.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn code(repo: &str, path: &str, line: Option<u32>) -> Location {
    Location::Code(CodeLocation {
        repository_id: repo.into(),
        file_path: path.into(),
        start_line: line,
        start_column: None,
        end_line: line,
        end_column: None,
    })
}

fn sqli(location: Location) -> NewObservation {
    NewObservation {
        title: "SQL injection in Login.q".into(),
        asset_id: None,
        vuln_class: Some("CWE-89".into()),
        location: Some(location),
        severity: None,
        confidence: None,
        detail: None,
        evidence: Vec::new(),
        origin: Actor::Tool,
        origin_detail: Some("opengrep".into()),
    }
}

#[test]
fn imports_a_read_only_snapshot_without_git_metadata() {
    let root = TempRoot::new();
    let src = source_tree(&root);
    let mut p = new_project(&root.workspace(), Scenario::Whitebox);

    let imported = p.import_repository(&new_repo(&src)).unwrap();
    assert_eq!(imported.files, 2);
    assert_eq!(imported.skipped, 0);
    let repo = &imported.repository;
    assert_eq!(repo.name, "demo");
    assert_eq!(
        repo.commit_hash.as_deref(),
        Some("0123456789abcdef0123456789abcdef01234567")
    );

    let snap = &repo.snapshot_path;
    assert!(snap.starts_with(p.path().parent().unwrap()));
    let copied = snap.join("src/main/java/Login.java");
    assert_eq!(
        std::fs::read(&copied).unwrap(),
        std::fs::read(src.join("src/main/java/Login.java")).unwrap()
    );
    assert!(std::fs::metadata(&copied).unwrap().permissions().readonly());
    assert!(!snap.join(".git").exists());
    // The source is left alone.
    assert!(src.join(".git/HEAD").exists());

    assert_eq!(p.repositories().unwrap(), vec![repo.clone()]);
    assert_eq!(p.repository(&repo.id).unwrap(), *repo);

    let event = events(&p)
        .into_iter()
        .find(|e| e["event"] == "repository.imported")
        .unwrap();
    assert_eq!(event["data"]["id"], repo.id.as_str());
    assert_eq!(event["data"]["files"], 2);
}

#[cfg(unix)]
#[test]
fn symbolic_links_are_skipped_not_followed() {
    let root = TempRoot::new();
    let src = source_tree(&root);
    let outside = root.path().join("secret.txt");
    std::fs::write(&outside, "do not copy").unwrap();
    std::os::unix::fs::symlink(&outside, src.join("link.txt")).unwrap();
    let mut p = new_project(&root.workspace(), Scenario::Whitebox);

    let imported = p.import_repository(&new_repo(&src)).unwrap();
    assert_eq!(imported.files, 2);
    assert_eq!(imported.skipped, 1);
    assert!(!imported.repository.snapshot_path.join("link.txt").exists());
}

#[test]
fn rejects_bad_repository_input() {
    let root = TempRoot::new();
    let src = source_tree(&root);
    let mut p = new_project(&root.workspace(), Scenario::Whitebox);

    let mut blank = new_repo(&src);
    blank.name = "  ".into();
    assert!(matches!(
        p.import_repository(&blank),
        Err(Error::InvalidValue { .. })
    ));
    for bad in ["not-a-hash", "abc12", &"a".repeat(65)] {
        let mut hash = new_repo(&src);
        hash.commit_hash = Some(bad.into());
        assert!(
            matches!(p.import_repository(&hash), Err(Error::InvalidValue { .. })),
            "{bad}"
        );
    }
    let mut file = new_repo(&src);
    file.source = src.join("README.md");
    assert!(matches!(
        p.import_repository(&file),
        Err(Error::InvalidValue { .. })
    ));
    let mut missing = new_repo(&src);
    missing.asset_id = Some("no-such-asset".into());
    assert!(p.import_repository(&missing).is_err());

    assert!(p.repositories().unwrap().is_empty());
    let repos = p.path().parent().unwrap().join("repos");
    let leftovers = std::fs::read_dir(&repos).map_or(0, |d| d.count());
    assert_eq!(
        leftovers, 0,
        "failed imports must not leave snapshots behind"
    );
}

#[test]
fn archived_projects_refuse_repository_imports() {
    let root = TempRoot::new();
    let src = source_tree(&root);
    let mut p = new_project(&root.workspace(), Scenario::Whitebox);
    p.archive("done").unwrap();
    assert!(matches!(
        p.import_repository(&new_repo(&src)),
        Err(Error::Archived)
    ));
}

#[test]
fn code_locations_are_normalized_and_read_back() {
    let root = TempRoot::new();
    let src = source_tree(&root);
    let mut p = new_project(&root.workspace(), Scenario::Whitebox);
    let repo = p.import_repository(&new_repo(&src)).unwrap().repository.id;

    let added = p
        .add_observation(sqli(code(&repo, ".\\src\\main\\java\\Login.java", Some(3))))
        .unwrap();
    let obs = p.observation(&added.id).unwrap();
    assert_eq!(
        obs.location,
        Some(code(&repo, "src/main/java/Login.java", Some(3)))
    );
}

#[test]
fn code_locations_must_point_into_the_snapshot() {
    let root = TempRoot::new();
    let src = source_tree(&root);
    let mut p = new_project(&root.workspace(), Scenario::Whitebox);
    let repo = p.import_repository(&new_repo(&src)).unwrap().repository.id;

    for bad in [
        code("no-such-repo", "README.md", None),
        code(&repo, "../outside.txt", None),
        // Resolves to the project database itself, which does exist.
        code(&repo, "../../project.db", None),
        code(&repo, "src/../../x", None),
        code(&repo, "/etc/passwd", None),
        code(&repo, "C:/Windows/win.ini", None),
        code(&repo, "", None),
        code(&repo, "missing.java", None),
        code(&repo, "src/main", None),
        code(&repo, ".git/HEAD", None),
        code(&repo, "README.md", Some(0)),
    ] {
        assert!(
            matches!(
                p.add_observation(sqli(bad.clone())),
                Err(Error::InvalidValue { .. } | Error::NotFound { .. })
            ),
            "{bad:?}"
        );
    }
    let mut reversed = code(&repo, "README.md", Some(5));
    if let Location::Code(c) = &mut reversed {
        c.end_line = Some(2);
    }
    assert!(p.add_observation(sqli(reversed)).is_err());
    assert!(p.observations().unwrap().is_empty());
}

#[test]
fn same_file_and_line_joins_the_finding() {
    let root = TempRoot::new();
    let src = source_tree(&root);
    let mut p = new_project(&root.workspace(), Scenario::Whitebox);
    let repo = p.import_repository(&new_repo(&src)).unwrap().repository.id;
    let path = "src/main/java/Login.java";

    let first = p.add_observation(sqli(code(&repo, path, Some(3)))).unwrap();
    let finding = p.promote_observations(&[&first.id], "real").unwrap()[0].clone();

    // A different column on the same line is the same place.
    let mut again = code(&repo, path, Some(3));
    if let Location::Code(c) = &mut again {
        c.start_column = Some(9);
    }
    let joined = p.add_observation(sqli(again)).unwrap();
    assert_eq!(joined.finding_id.as_deref(), Some(finding.as_str()));

    let other_line = p.add_observation(sqli(code(&repo, path, Some(4)))).unwrap();
    assert_eq!(other_line.finding_id, None);

    let f = p.finding(&finding).unwrap();
    assert_eq!(f.location, Some(code(&repo, path, Some(3))));
}
