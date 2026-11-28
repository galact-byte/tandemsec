mod common;

use std::path::Path;

use common::{TempRoot, new_project};
use tandem_project::{
    Actor, CodeLanguage, Error, MAX_SNIPPET_LINE_CHARS, MAX_SNIPPET_LINES, NewRepository, Project,
    SNIPPET_CONTEXT_LINES, Scenario, SymbolKind,
};

const JAVA: &str = "package demo;

public class Login {
    private final Db db;

    public Login(Db db) {
        this.db = db;
    }

    public void q(String u) {
        db.run(\"SELECT * FROM t WHERE u='\" + u + \"'\");
    }

    interface Hook {
        void call();
    }
}
";

const PYTHON: &str = "import os


class Store:
    def get(self, key):
        def inner():
            return os.environ[key]
        return inner()


def helper(x):
    return x * 2
";

const JS: &str = "function render(req, res) {
  res.send(req.query.q);
}

class Api {
  list() {
    return [];
  }
}

const handler = (req) => {
  return eval(req.body);
};
";

fn write(root: &Path, rel: &str, bytes: &[u8]) {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
}

/// A whitebox project with one imported repository; returns its id.
fn setup(root: &TempRoot, files: &[(&str, &[u8])]) -> (Project, String) {
    let src = root.path().join("source");
    for (rel, bytes) in files {
        write(&src, rel, bytes);
    }
    let mut p = new_project(&root.workspace(), Scenario::Whitebox);
    let imported = p
        .import_repository(&NewRepository {
            name: "demo".into(),
            source: src,
            commit_hash: None,
            asset_id: None,
            origin: Actor::Human,
        })
        .unwrap();
    (p, imported.repository.id)
}

fn summary(p: &Project, repo: &str, file: Option<&str>) -> Vec<String> {
    p.code_outline(repo, file)
        .unwrap()
        .symbols
        .iter()
        .map(|s| {
            format!(
                "{} {} {}{} {}-{}",
                s.file_path,
                s.kind,
                s.container
                    .as_deref()
                    .map(|c| format!("{c}."))
                    .unwrap_or_default(),
                s.name,
                s.start_line,
                s.end_line
            )
        })
        .collect()
}

#[test]
fn outlines_java_python_and_javascript() {
    let root = TempRoot::new();
    let (p, repo) = setup(
        &root,
        &[
            ("src/Login.java", JAVA.as_bytes()),
            ("app/store.py", PYTHON.as_bytes()),
            ("web/api.js", JS.as_bytes()),
            ("README.md", b"# demo\n"),
        ],
    );

    assert_eq!(
        summary(&p, &repo, Some("src/Login.java")),
        [
            "src/Login.java class Login 3-17",
            "src/Login.java method Login.Login 6-8",
            "src/Login.java method Login.q 10-12",
            "src/Login.java class Login.Hook 14-16",
            "src/Login.java method Hook.call 15-15",
        ]
    );
    assert_eq!(
        summary(&p, &repo, Some("app/store.py")),
        [
            "app/store.py class Store 4-8",
            "app/store.py method Store.get 5-8",
            "app/store.py function get.inner 6-7",
            "app/store.py function helper 11-12",
        ]
    );
    assert_eq!(
        summary(&p, &repo, Some("web/api.js")),
        [
            "web/api.js function render 1-3",
            "web/api.js class Api 5-9",
            "web/api.js method Api.list 6-8",
            "web/api.js function handler 11-13",
        ]
    );

    // The whole repository: files in path order, unsupported ones left out.
    let outline = p.code_outline(&repo, None).unwrap();
    assert_eq!(outline.files, 3);
    assert!(outline.skipped.is_empty());
    let files: Vec<&str> = outline
        .symbols
        .iter()
        .map(|s| s.file_path.as_str())
        .collect();
    let mut sorted = files.clone();
    sorted.sort();
    assert_eq!(files, sorted);
    assert_eq!(outline.symbols.len(), 13);
    assert_eq!(outline.symbols[0].language, CodeLanguage::Python);
    assert_eq!(outline.symbols[0].kind, SymbolKind::Class);
}

#[test]
fn oversized_files_are_skipped_with_a_reason() {
    let root = TempRoot::new();
    let big = "var a = 1;\n".repeat(100_000);
    let (p, repo) = setup(
        &root,
        &[
            ("big.min.js", big.as_bytes()),
            ("ok.py", b"def f():\n    pass\n"),
        ],
    );
    let outline = p.code_outline(&repo, None).unwrap();
    assert_eq!(outline.files, 1);
    assert_eq!(outline.skipped.len(), 1);
    assert_eq!(outline.skipped[0].file_path, "big.min.js");
    assert!(outline.skipped[0].reason.contains("larger than"));
    assert_eq!(summary(&p, &repo, None), ["ok.py function f 1-2"]);
}

#[test]
fn snippet_is_the_innermost_enclosing_function() {
    let root = TempRoot::new();
    let (p, repo) = setup(
        &root,
        &[
            ("src/Login.java", JAVA.as_bytes()),
            ("app/store.py", PYTHON.as_bytes()),
        ],
    );

    let s = p.code_snippet(&repo, "src/Login.java", 11).unwrap();
    assert_eq!(s.repository_id, repo);
    assert_eq!(s.file_path, "src/Login.java");
    assert_eq!((s.start_line, s.end_line), (10, 12));
    assert_eq!(s.symbol.as_ref().unwrap().name, "q");
    assert!(!s.truncated);
    assert_eq!(
        s.text,
        "    public void q(String u) {\n        db.run(\"SELECT * FROM t WHERE u='\" + u + \"'\");\n    }"
    );

    let s = p.code_snippet(&repo, "app/store.py", 7).unwrap();
    assert_eq!(s.symbol.as_ref().unwrap().name, "inner");
    assert_eq!((s.start_line, s.end_line), (6, 7));

    // Backslashes and `./` are accepted like in code locations.
    let s = p.code_snippet(&repo, ".\\app\\store.py", 8).unwrap();
    assert_eq!(s.file_path, "app/store.py");
    assert_eq!(s.symbol.as_ref().unwrap().name, "get");
}

#[test]
fn snippet_outside_functions_is_a_window_around_the_line() {
    let root = TempRoot::new();
    let lines: String = (1..=100).map(|i| format!("line {i}\n")).collect();
    let (p, repo) = setup(
        &root,
        &[
            ("conf/app.properties", lines.as_bytes()),
            ("src/Login.java", JAVA.as_bytes()),
        ],
    );

    let s = p.code_snippet(&repo, "conf/app.properties", 50).unwrap();
    assert!(s.symbol.is_none());
    assert_eq!(
        (s.start_line, s.end_line),
        (50 - SNIPPET_CONTEXT_LINES, 50 + SNIPPET_CONTEXT_LINES)
    );
    assert!(
        s.text
            .starts_with(&format!("line {}\n", 50 - SNIPPET_CONTEXT_LINES))
    );
    assert!(
        s.text
            .ends_with(&format!("line {}", 50 + SNIPPET_CONTEXT_LINES))
    );

    // Clipped at the ends of the file.
    let s = p.code_snippet(&repo, "conf/app.properties", 2).unwrap();
    assert_eq!((s.start_line, s.end_line), (1, 2 + SNIPPET_CONTEXT_LINES));
    let s = p.code_snippet(&repo, "conf/app.properties", 100).unwrap();
    assert_eq!(
        (s.start_line, s.end_line),
        (100 - SNIPPET_CONTEXT_LINES, 100)
    );

    // A field declaration sits in a class but in no function.
    let s = p.code_snippet(&repo, "src/Login.java", 4).unwrap();
    assert!(s.symbol.is_none());
    assert_eq!((s.start_line, s.end_line), (1, 17));
}

#[test]
fn long_functions_are_cut_around_the_line() {
    let root = TempRoot::new();
    let body: String = (0..400).map(|i| format!("    x = {i}\n")).collect();
    let src = format!("def long():\n{body}");
    let (p, repo) = setup(&root, &[("long.py", src.as_bytes())]);

    let s = p.code_snippet(&repo, "long.py", 200).unwrap();
    assert_eq!(s.symbol.as_ref().unwrap().name, "long");
    assert!(s.truncated);
    assert_eq!(s.end_line - s.start_line + 1, MAX_SNIPPET_LINES);
    assert!(s.start_line <= 200 && 200 <= s.end_line);
    assert_eq!(s.text.lines().count() as u32, MAX_SNIPPET_LINES);

    let s = p.code_snippet(&repo, "long.py", 1).unwrap();
    assert_eq!((s.start_line, s.end_line), (1, MAX_SNIPPET_LINES));
    let s = p.code_snippet(&repo, "long.py", 400).unwrap();
    assert_eq!((s.start_line, s.end_line), (402 - MAX_SNIPPET_LINES, 401));
}

#[test]
fn very_long_lines_are_shortened() {
    let root = TempRoot::new();
    let src = format!(
        "var x = \"{}\";
var y = 1;
",
        "a".repeat(5000)
    );
    let (p, repo) = setup(&root, &[("min.js", src.as_bytes())]);
    let s = p.code_snippet(&repo, "min.js", 2).unwrap();
    assert!(s.truncated);
    let first = s.text.lines().next().unwrap();
    assert_eq!(
        first.chars().count(),
        MAX_SNIPPET_LINE_CHARS + " [line cut]".len()
    );
    assert!(first.ends_with(" [line cut]"));
    assert!(s.text.ends_with("var y = 1;"));
}

#[test]
fn snippets_read_files_that_are_not_utf8() {
    let root = TempRoot::new();
    // GBK-encoded comment, common in older Java projects.
    let mut java = b"class A {\n    // \xd6\xd0\xce\xc4\n    void f() {}\n}\n".to_vec();
    java.extend_from_slice(b"\n");
    let (p, repo) = setup(&root, &[("A.java", &java)]);
    let s = p.code_snippet(&repo, "A.java", 3).unwrap();
    assert_eq!(s.symbol.as_ref().unwrap().name, "f");
    assert_eq!(s.text, "    void f() {}");
    assert_eq!(summary(&p, &repo, None).len(), 2);
}

#[test]
fn rejects_bad_snippet_requests() {
    let root = TempRoot::new();
    let (p, repo) = setup(&root, &[("src/Login.java", JAVA.as_bytes())]);

    for (file, line) in [
        ("src/Login.java", 0),
        ("src/Login.java", 18),
        ("../outside.txt", 1),
        ("/etc/passwd", 1),
        ("C:/Windows/win.ini", 1),
        ("src/Missing.java", 1),
        ("src", 1),
    ] {
        match p.code_snippet(&repo, file, line) {
            Err(Error::InvalidValue { .. }) => {}
            other => panic!("{file}:{line} gave {other:?}"),
        }
    }
    assert!(matches!(
        p.code_snippet("no-such-repo", "src/Login.java", 1),
        Err(Error::NotFound {
            kind: "repository",
            ..
        })
    ));
    assert!(matches!(
        p.code_outline("no-such-repo", None),
        Err(Error::NotFound {
            kind: "repository",
            ..
        })
    ));
    assert!(matches!(
        p.code_outline(&repo, Some("../x.java")),
        Err(Error::InvalidValue { .. })
    ));
}

#[test]
fn archived_projects_still_read_code() {
    let root = TempRoot::new();
    let (mut p, repo) = setup(&root, &[("src/Login.java", JAVA.as_bytes())]);
    p.archive("audit finished").unwrap();
    assert_eq!(
        p.code_snippet(&repo, "src/Login.java", 7)
            .unwrap()
            .start_line,
        6
    );
    assert_eq!(p.code_outline(&repo, None).unwrap().symbols.len(), 5);
}
