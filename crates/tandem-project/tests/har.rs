mod common;

use common::{TempRoot, new_project};
use tandem_project::{
    Actor, Error, ExchangeFilter, ExchangeSource, NewRule, Project, RuleEffect, Scenario,
    TargetKind,
};

const LIMIT: usize = 1024 * 1024;

fn allow_example(p: &mut Project) {
    p.add_rule(NewRule::new(
        RuleEffect::Allow,
        TargetKind::Domain,
        "example.com",
    ))
    .unwrap();
}

fn all(p: &Project) -> Vec<tandem_project::Exchange> {
    let mut list = p.exchanges(&ExchangeFilter::default()).unwrap();
    list.sort_by_key(|e| e.started_at);
    list
}

const SAMPLE: &str = r#"{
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
          "httpVersion": "h2",
          "headers": [
            { "name": ":authority", "value": "app.example.com" },
            { "name": "content-type", "value": "application/x-www-form-urlencoded" }
          ],
          "postData": { "mimeType": "application/x-www-form-urlencoded", "text": "user=a&pass=b" }
        },
        "response": {
          "status": 200,
          "httpVersion": "h2",
          "headers": [
            { "name": ":status", "value": "200" },
            { "name": "content-type", "value": "text/html" }
          ],
          "content": { "size": 15, "mimeType": "text/html", "text": "<html>ok</html>" }
        }
      },
      {
        "startedDateTime": "2026-01-02T11:04:06+08:00",
        "time": -1,
        "request": {
          "method": "GET",
          "url": "https://other.test/logo.bin",
          "httpVersion": "HTTP/1.1",
          "headers": []
        },
        "response": {
          "status": 200,
          "httpVersion": "HTTP/1.1",
          "headers": [{ "name": "Content-Type", "value": "application/octet-stream" }],
          "content": { "size": 4096, "mimeType": "application/octet-stream", "encoding": "base64", "text": "iVBOR2JpbmFyeQA=" }
        }
      },
      {
        "startedDateTime": "2026-01-02T03:04:07.5-00:30",
        "time": 0,
        "request": {
          "method": "GET",
          "url": "https://example.com/blocked",
          "httpVersion": "http/1.1",
          "headers": []
        },
        "response": {
          "status": 0,
          "httpVersion": "",
          "headers": [],
          "content": { "size": 0, "mimeType": "x-unknown" },
          "_error": "net::ERR_BLOCKED_BY_CLIENT"
        }
      }
    ]
  }
}"#;

#[test]
fn imports_entries_as_passive_har_traffic() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    allow_example(&mut p);

    let recorded = p.import_har(SAMPLE.as_bytes(), LIMIT).unwrap();
    assert_eq!(recorded.len(), 3);
    assert_eq!(recorded[0].in_scope, Some(true), "passive grant covers HAR");
    assert_eq!(recorded[1].in_scope, Some(false));

    let list = all(&p);
    assert_eq!(list.len(), 3);
    let login = &list[0];
    assert_eq!(login.source, ExchangeSource::HarImport);
    assert_eq!(login.origin, Actor::Human);
    assert!(
        login
            .origin_detail
            .as_deref()
            .unwrap()
            .contains("WebInspector")
    );
    assert_eq!(login.started_at, 1_767_323_045_678);
    assert_eq!(login.duration_ms, Some(43));
    assert_eq!(login.method, "POST");
    assert_eq!(login.url, "https://app.example.com/login");
    assert_eq!(login.http_version, "HTTP/2.0");
    assert_eq!(login.status, Some(200));
    assert!(
        login
            .request_headers
            .iter()
            .all(|(n, _)| !n.starts_with(':')),
        "HTTP/2 pseudo-headers are not replayable headers"
    );
    assert_eq!(login.request_headers.len(), 1);
    assert_eq!(login.response_headers.as_ref().unwrap().len(), 1);
    let req = login.request_body.as_ref().unwrap();
    assert_eq!(
        p.read_blob(req.sha256.as_deref().unwrap()).unwrap(),
        b"user=a&pass=b"
    );
    let res = login.response_body.as_ref().unwrap();
    assert_eq!(
        p.read_blob(res.sha256.as_deref().unwrap()).unwrap(),
        b"<html>ok</html>"
    );
}

#[test]
fn decodes_base64_and_keeps_declared_size() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    p.import_har(SAMPLE.as_bytes(), LIMIT).unwrap();

    let bin = &all(&p)[1];
    assert_eq!(bin.started_at, 1_767_323_046_000);
    assert_eq!(bin.duration_ms, None, "HAR uses -1 for unknown timings");
    assert_eq!(bin.http_version, "HTTP/1.1");
    let res = bin.response_body.as_ref().unwrap();
    assert_eq!(res.size, 4096, "declared size survives a partial body");
    assert_eq!(
        p.read_blob(res.sha256.as_deref().unwrap()).unwrap(),
        b"\x89PNGbinary\x00"
    );
}

#[test]
fn entries_without_a_response_keep_the_error() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    p.import_har(SAMPLE.as_bytes(), LIMIT).unwrap();

    let failed = &all(&p)[2];
    assert_eq!(failed.started_at, 1_767_324_847_500);
    assert_eq!(failed.http_version, "HTTP/1.1");
    assert_eq!(failed.status, None);
    assert!(failed.response_headers.is_none());
    assert!(failed.response_body.is_none());
    assert_eq!(failed.error.as_deref(), Some("net::ERR_BLOCKED_BY_CLIENT"));
}

#[test]
fn bodies_are_capped_at_the_limit() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    p.import_har(SAMPLE.as_bytes(), 4).unwrap();

    let login = &all(&p)[0];
    let res = login.response_body.as_ref().unwrap();
    assert_eq!(res.size, 15);
    assert_eq!(
        p.read_blob(res.sha256.as_deref().unwrap()).unwrap(),
        b"<htm"
    );
}

#[test]
fn malformed_documents_store_nothing() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);

    let bad_date = SAMPLE.replace("2026-01-02T11:04:06+08:00", "yesterday");
    let bad_base64 = SAMPLE.replace("iVBOR2JpbmFyeQA=", "%%%");
    let no_url = SAMPLE.replace(r#""url": "https://other.test/logo.bin","#, "");
    for doc in [
        "not json",
        r#"{"log": {}}"#,
        r#"{"log": {"entries": {}}}"#,
        bad_date.as_str(),
        bad_base64.as_str(),
        no_url.as_str(),
    ] {
        let err = p.import_har(doc.as_bytes(), LIMIT).unwrap_err();
        assert!(matches!(err, Error::InvalidHar(_)), "{doc:.40}: {err}");
    }
    assert!(
        all(&p).is_empty(),
        "a bad entry must not leave earlier ones"
    );
}

#[test]
fn archived_projects_refuse_imports() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    p.archive("done").unwrap();
    let err = p.import_har(SAMPLE.as_bytes(), LIMIT).unwrap_err();
    assert!(matches!(err, Error::Archived), "{err}");
}
