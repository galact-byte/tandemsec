#![allow(dead_code)]

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};

use tandem_project::{Project, Workspace};
use tandemsec::{Env, KeyStore};
use zip::write::SimpleFileOptions;

/// In-memory key store, so tests never touch the system credential store.
#[derive(Default)]
pub struct MemoryKeys {
    keys: RefCell<BTreeMap<String, String>>,
    fail: Cell<bool>,
    fail_writes: Cell<bool>,
}

impl MemoryKeys {
    /// Stored (account, key) pairs.
    pub fn entries(&self) -> Vec<(String, String)> {
        let keys = self.keys.borrow();
        keys.iter().map(|(a, k)| (a.clone(), k.clone())).collect()
    }

    /// Makes every later call fail until switched off again.
    pub fn fail(&self, fail: bool) {
        self.fail.set(fail);
    }

    /// Makes later writes and deletes fail while reads still work.
    pub fn fail_writes(&self, fail: bool) {
        self.fail_writes.set(fail);
    }

    fn check(&self) -> tandemsec::Result<()> {
        if self.fail.get() {
            return Err("system credential store: locked".into());
        }
        Ok(())
    }

    fn check_write(&self) -> tandemsec::Result<()> {
        self.check()?;
        if self.fail_writes.get() {
            return Err("system credential store: locked".into());
        }
        Ok(())
    }
}

impl KeyStore for MemoryKeys {
    fn get(&self, account: &str) -> tandemsec::Result<Option<String>> {
        self.check()?;
        Ok(self.keys.borrow().get(account).cloned())
    }

    fn set(&self, account: &str, key: &str) -> tandemsec::Result<()> {
        self.check_write()?;
        self.keys
            .borrow_mut()
            .insert(account.to_owned(), key.to_owned());
        Ok(())
    }

    fn delete(&self, account: &str) -> tandemsec::Result<bool> {
        self.check_write()?;
        Ok(self.keys.borrow_mut().remove(account).is_some())
    }
}

/// Data directory under the system temp dir, removed on drop.
pub struct TempData(pub PathBuf, pub MemoryKeys);

impl TempData {
    pub fn new() -> Self {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "tandemsec-test-{}-{nanos}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir, MemoryKeys::default())
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn keys(&self) -> &MemoryKeys {
        &self.1
    }

    /// Runs `tandemsec --data <dir> <args>` and returns what it printed.
    pub fn run(&self, args: &[&str]) -> Result<String, String> {
        self.run_input(args, "")
    }

    /// Like [`run`](Self::run), with `input` as standard input (not a terminal).
    pub fn run_input(&self, args: &[&str], input: &str) -> Result<String, String> {
        let mut argv = vec![
            "tandemsec".to_owned(),
            "--data".to_owned(),
            self.0.display().to_string(),
        ];
        argv.extend(args.iter().map(|a| (*a).to_owned()));
        let mut out = Vec::new();
        let env = Env {
            input: &mut input.as_bytes(),
            interactive: false,
            keys: &self.1,
        };
        let result = tandemsec::run_with(argv, env, &mut out);
        let text = String::from_utf8(out).unwrap();
        result.map(|()| text).map_err(|e| e.to_string())
    }

    pub fn ok(&self, args: &[&str]) -> String {
        self.ok_input(args, "")
    }

    pub fn ok_input(&self, args: &[&str], input: &str) -> String {
        self.run_input(args, input)
            .unwrap_or_else(|e| panic!("tandemsec {args:?} failed: {e}"))
    }

    /// Opens the only project in the data directory.
    pub fn project(&self) -> Project {
        let ws = Workspace::open(&self.0).unwrap();
        let list = ws.list_projects().unwrap();
        assert_eq!(list.len(), 1, "expected exactly one project");
        ws.open_project(&list[0].id).unwrap()
    }

    pub fn write(&self, name: &str, bytes: &[u8]) -> String {
        let path = self.0.join(name);
        std::fs::write(&path, bytes).unwrap();
        path.display().to_string()
    }
}

impl Drop for TempData {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Whitebox project `project` with a snapshot of `Login.java` and two
/// SARIF results: one inside `Login.q` (line 3) and one past the end of the
/// file (line 99). Returns the repository id.
pub fn whitebox(data: &TempData, project: &str) -> String {
    data.ok(&["project", "new", project, "--scenario", "whitebox"]);
    let src = data.path().join("shop-src");
    std::fs::create_dir_all(src.join("src")).unwrap();
    std::fs::write(
        src.join("src").join("Login.java"),
        "class Login {\n    void q(String u) {\n        run(u);\n    }\n}\n",
    )
    .unwrap();
    data.ok(&["repo", "import", "-p", project, src.to_str().unwrap()]);
    let ws = Workspace::open(data.path()).unwrap();
    let info = ws
        .list_projects()
        .unwrap()
        .into_iter()
        .find(|p| p.name == project)
        .unwrap();
    let repo = ws.open_project(&info.id).unwrap().repositories().unwrap()[0]
        .id
        .clone();
    let result = |rule: &str, line: u32| {
        serde_json::json!({"ruleId": rule, "message": {"text": rule},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/Login.java"},
                "region": {"startLine": line}}}]})
    };
    let doc = serde_json::json!({
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Opengrep", "rules": [
                {"id": "java.sqli", "properties": {"tags": ["CWE-89: SQL Injection"]}},
                {"id": "java.stale", "properties": {"tags": ["CWE-20"]}}]}},
            "results": [result("java.sqli", 3), result("java.stale", 99)]
        }]
    });
    let sarif = data.write("scan.sarif", &serde_json::to_vec(&doc).unwrap());
    data.ok(&["repo", "sarif", "-p", project, &repo, &sarif]);
    repo
}

/// Id of the observation whose title is `title`.
pub fn observation_id(data: &TempData, title: &str) -> String {
    data.project()
        .observations()
        .unwrap()
        .into_iter()
        .find(|o| o.title == title)
        .unwrap()
        .id
}

pub const NUCLEI_LOG4J: &str = r#"{"template-id":"CVE-2021-44228","info":{"name":"Apache Log4j2 RCE","author":["pdteam"],"severity":"critical"},"type":"http","host":"shop.example.com","port":"443","scheme":"https","url":"https://shop.example.com","matched-at":"https://shop.example.com/api/login?u=x","request":"GET /api/login?u=x HTTP/1.1\r\nHost: shop.example.com\r\n\r\n","response":"HTTP/1.1 200 OK\r\n\r\n","ip":"203.0.113.10","timestamp":"2026-11-26T10:00:00.123+08:00","matcher-status":true}"#;

pub const HAR: &str = r#"{
  "log": {
    "version": "1.2",
    "creator": { "name": "WebInspector", "version": "537.36" },
    "entries": [
      {
        "startedDateTime": "2026-01-02T03:04:05.678Z",
        "time": 42.6,
        "request": {
          "method": "POST",
          "url": "https://app.example.com/login",
          "httpVersion": "HTTP/1.1",
          "headers": [
            { "name": "content-type", "value": "application/x-www-form-urlencoded" }
          ],
          "postData": { "mimeType": "application/x-www-form-urlencoded", "text": "user=a&pass=b" }
        },
        "response": {
          "status": 200,
          "httpVersion": "HTTP/1.1",
          "headers": [{ "name": "content-type", "value": "text/html" }],
          "content": { "size": 15, "mimeType": "text/html", "text": "<html>ok</html>" }
        }
      },
      {
        "startedDateTime": "2026-01-02T03:04:06Z",
        "time": 3,
        "request": {
          "method": "GET",
          "url": "https://other.test/admin",
          "httpVersion": "HTTP/1.1",
          "headers": []
        },
        "response": {
          "status": 403,
          "httpVersion": "HTTP/1.1",
          "headers": [],
          "content": { "size": 0, "mimeType": "text/html" }
        }
      }
    ]
  }
}"#;

/// Minimal PNG header: enough for the report to read its size.
pub fn fake_png(width: u32, height: u32) -> Vec<u8> {
    let mut v = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    v.extend_from_slice(&13u32.to_be_bytes());
    v.extend_from_slice(b"IHDR");
    v.extend_from_slice(&width.to_be_bytes());
    v.extend_from_slice(&height.to_be_bytes());
    v.extend_from_slice(&[8, 6, 0, 0, 0, 0, 0, 0, 0]);
    v
}

const W_NS: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";

pub fn p(text: &str) -> String {
    format!(r#"<w:p><w:r><w:t xml:space="preserve">{text}</w:t></w:r></w:p>"#)
}

pub fn docx(body: &str) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default();
    let parts = [
        (
            "[Content_Types].xml",
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#.to_owned(),
        ),
        (
            "_rels/.rels",
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#.to_owned(),
        ),
        (
            "word/_rels/document.xml.rels",
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"></Relationships>"#.to_owned(),
        ),
        (
            "word/document.xml",
            format!(
                r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="{W_NS}" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><w:body>{body}</w:body></w:document>"#
            ),
        ),
    ];
    for (name, content) in parts {
        zip.start_file(name, opts).unwrap();
        zip.write_all(content.as_bytes()).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

pub fn document_xml(docx: &[u8]) -> String {
    let mut archive = zip::ZipArchive::new(Cursor::new(docx)).unwrap();
    let mut s = String::new();
    archive
        .by_name("word/document.xml")
        .unwrap()
        .read_to_string(&mut s)
        .unwrap();
    s
}

/// Answers one HTTP request on 127.0.0.1 with `200 OK` and `body`; the
/// handle returns the request as received. Returns `host:port`.
pub fn serve_once(
    content_type: &'static str,
    body: String,
) -> (String, std::thread::JoinHandle<String>) {
    use std::io::BufRead;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let handle = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = std::io::BufReader::new(stream);
        let mut head = String::new();
        let mut length = 0;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = v.trim().parse().unwrap();
            }
            head.push_str(&line);
            if line == "\r\n" || line.is_empty() {
                break;
            }
        }
        let mut request = vec![0; length];
        reader.read_exact(&mut request).unwrap();
        let response = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        reader.get_mut().write_all(response.as_bytes()).unwrap();
        head + &String::from_utf8_lossy(&request)
    });
    (addr, handle)
}
