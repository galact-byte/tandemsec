mod common;

use common::{TempRoot, new_project};
use tandem_project::{
    Actor, Error, ExchangeFilter, ExchangeSource, NewBody, NewExchange, NewRule, Operation,
    Project, RuleEffect, Scenario, Target, TargetKind,
};

const T0: i64 = 1_800_000_000_000;

fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
        .collect()
}

fn body(bytes: &[u8]) -> NewBody {
    NewBody {
        bytes: bytes.to_vec(),
        original_size: bytes.len() as u64,
    }
}

fn exchange(method: &str, url: &str, status: u16, started_at: i64) -> NewExchange {
    NewExchange {
        source: ExchangeSource::Proxy,
        started_at,
        duration_ms: Some(12),
        client_addr: Some("127.0.0.1:50000".into()),
        method: method.into(),
        url: url.into(),
        http_version: "HTTP/1.1".into(),
        request_headers: headers(&[("host", "example.com")]),
        request_body: None,
        status: Some(status),
        response_headers: Some(headers(&[("content-type", "text/html")])),
        response_body: Some(body(b"<html>ok</html>")),
        error: None,
        origin: Actor::Tool,
        origin_detail: Some("tandem-proxy".into()),
    }
}

fn allow(p: &mut Project, kind: TargetKind, target: &str) {
    p.add_rule(NewRule::new(RuleEffect::Allow, kind, target))
        .unwrap();
}

fn blob_files(p: &Project) -> usize {
    let blobs = p.path().parent().unwrap().join("blobs");
    let Ok(dirs) = std::fs::read_dir(blobs) else {
        return 0;
    };
    dirs.map(|d| std::fs::read_dir(d.unwrap().path()).unwrap().count())
        .sum()
}

#[test]
fn records_and_reads_back_an_exchange() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let mut new = exchange("POST", "https://example.com/login?x=1", 200, T0);
    new.request_headers = headers(&[
        ("host", "example.com"),
        ("cookie", "a=1"),
        ("Cookie", "b=2"),
    ]);
    new.request_body = Some(body(b"user=admin"));

    let id = p.record_exchange(new).unwrap().id;
    let got = p.exchange(&id).unwrap();

    assert_eq!(got.source, ExchangeSource::Proxy);
    assert_eq!(got.method, "POST");
    assert_eq!(got.url, "https://example.com/login?x=1");
    assert_eq!(got.started_at, T0);
    assert_eq!(got.duration_ms, Some(12));
    assert_eq!(got.status, Some(200));
    // Order and duplicate names are kept as sent.
    assert_eq!(
        got.request_headers,
        headers(&[
            ("host", "example.com"),
            ("cookie", "a=1"),
            ("Cookie", "b=2")
        ])
    );
    assert_eq!(got.origin, Actor::Tool);

    let req = got.request_body.unwrap();
    assert_eq!(req.size, 10);
    assert_eq!(req.stored, Some(10));
    assert_eq!(
        p.read_blob(req.sha256.as_deref().unwrap()).unwrap(),
        b"user=admin"
    );

    let res = got.response_body.unwrap();
    let sha = res.sha256.unwrap();
    assert_eq!(p.read_blob(&sha).unwrap(), b"<html>ok</html>");
    let file = p
        .path()
        .parent()
        .unwrap()
        .join("blobs")
        .join(&sha[..2])
        .join(&sha);
    assert!(file.is_file(), "{file:?}");
}

#[test]
fn identical_bodies_are_stored_once() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let a = p
        .record_exchange(exchange("GET", "https://example.com/a", 200, T0))
        .unwrap();
    let b = p
        .record_exchange(exchange("GET", "https://example.com/b", 200, T0 + 1))
        .unwrap();
    let sha_a = p.exchange(&a.id).unwrap().response_body.unwrap().sha256;
    let sha_b = p.exchange(&b.id).unwrap().response_body.unwrap().sha256;
    assert!(sha_a.is_some());
    assert_eq!(sha_a, sha_b);
    assert_eq!(blob_files(&p), 1);
}

#[test]
fn truncated_body_keeps_original_size() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let mut new = exchange("GET", "https://example.com/big", 200, T0);
    new.response_body = Some(NewBody {
        bytes: b"head".to_vec(),
        original_size: 4096,
    });
    let id = p.record_exchange(new).unwrap().id;
    let res = p.exchange(&id).unwrap().response_body.unwrap();
    assert_eq!(res.size, 4096);
    assert_eq!(res.stored, Some(4));
    assert_eq!(
        p.read_blob(res.sha256.as_deref().unwrap()).unwrap(),
        b"head"
    );
}

#[test]
fn static_media_bodies_keep_metadata_only() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    for (i, ct) in [
        "image/png",
        "font/woff2",
        "video/mp4",
        "audio/mpeg; x=1",
        "Image/JPEG",
    ]
    .iter()
    .enumerate()
    {
        let mut new = exchange("GET", "https://example.com/static", 200, T0 + i as i64);
        new.response_headers = Some(headers(&[("Content-Type", ct)]));
        new.response_body = Some(body(b"\x89PNG...."));
        let id = p.record_exchange(new).unwrap().id;
        let res = p.exchange(&id).unwrap().response_body.unwrap();
        assert_eq!(res.sha256, None, "{ct}");
        assert_eq!(res.stored, None, "{ct}");
        assert_eq!(res.size, 8, "{ct}");
    }
    assert_eq!(blob_files(&p), 0);
}

#[test]
fn empty_bodies_store_nothing() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let mut new = exchange("GET", "https://example.com/", 204, T0);
    new.request_body = Some(body(b""));
    new.response_body = Some(body(b""));
    let id = p.record_exchange(new).unwrap().id;
    let got = p.exchange(&id).unwrap();
    for b in [got.request_body.unwrap(), got.response_body.unwrap()] {
        assert_eq!(b.size, 0);
        assert_eq!(b.sha256, None);
    }
    assert_eq!(blob_files(&p), 0);
}

#[test]
fn failed_exchange_has_no_response() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let mut new = exchange("GET", "https://example.com/", 0, T0);
    new.status = None;
    new.response_headers = None;
    new.response_body = None;
    new.error = Some("connection refused".into());
    let id = p.record_exchange(new).unwrap().id;
    let got = p.exchange(&id).unwrap();
    assert_eq!(got.status, None);
    assert_eq!(got.response_headers, None);
    assert_eq!(got.response_body, None);
    assert_eq!(got.error.as_deref(), Some("connection refused"));
}

#[test]
fn marks_scope_at_record_time() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    allow(&mut p, TargetKind::Domain, "example.com");
    p.add_rule(NewRule::new(
        RuleEffect::Deny,
        TargetKind::UrlPrefix,
        "https://example.com/admin",
    ))
    .unwrap();

    let cases = [
        ("https://example.com/", Some(true)),
        ("https://api.example.com/v1", Some(true)),
        ("https://example.com/admin/users", Some(false)),
        ("https://other.test/", Some(false)),
        // CONNECT targets and other non-URLs cannot be judged.
        ("example.com:443", None),
    ];
    for (i, (url, want)) in cases.iter().enumerate() {
        let id = p
            .record_exchange(exchange("GET", url, 200, T0 + i as i64))
            .unwrap()
            .id;
        assert_eq!(p.exchange(&id).unwrap().in_scope, *want, "{url}");
    }
}

#[test]
fn scope_uses_the_passive_grant_and_start_time() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let mut only_scan = NewRule::new(RuleEffect::Allow, TargetKind::Host, "scan.test");
    only_scan.operations = tandem_project::Operations::Only(vec![Operation::ActiveScan]);
    p.add_rule(only_scan).unwrap();
    let mut windowed = NewRule::new(RuleEffect::Allow, TargetKind::Host, "window.test");
    windowed.window_start = Some(T0);
    windowed.window_end = Some(T0 + 1000);
    p.add_rule(windowed).unwrap();

    let scan = p
        .record_exchange(exchange("GET", "https://scan.test/", 200, T0))
        .unwrap();
    let inside = p
        .record_exchange(exchange("GET", "https://window.test/", 200, T0 + 999))
        .unwrap();
    let after = p
        .record_exchange(exchange("GET", "https://window.test/", 200, T0 + 1000))
        .unwrap();
    assert_eq!(scan.in_scope, Some(false));
    assert_eq!(inside.in_scope, Some(true));
    assert_eq!(after.in_scope, Some(false));
}

#[test]
fn program_sent_traffic_is_judged_as_active_scan() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let mut only_passive = NewRule::new(RuleEffect::Allow, TargetKind::Host, "passive.test");
    only_passive.operations = tandem_project::Operations::Only(vec![Operation::Passive]);
    p.add_rule(only_passive).unwrap();
    let mut only_scan = NewRule::new(RuleEffect::Allow, TargetKind::Host, "scan.test");
    only_scan.operations = tandem_project::Operations::Only(vec![Operation::ActiveScan]);
    p.add_rule(only_scan).unwrap();

    let mut verdicts = Vec::new();
    for source in [
        ExchangeSource::Proxy,
        ExchangeSource::HarImport,
        ExchangeSource::Replay,
        ExchangeSource::Tool,
    ] {
        for host in ["passive.test", "scan.test"] {
            let mut e = exchange("GET", &format!("https://{host}/"), 200, T0);
            e.source = source;
            verdicts.push(p.record_exchange(e).unwrap().in_scope);
        }
    }
    let (yes, no) = (Some(true), Some(false));
    assert_eq!(verdicts, [yes, no, yes, no, no, yes, no, yes]);
}

#[test]
fn archived_project_rejects_traffic() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    p.archive("done").unwrap();
    let err = p
        .record_exchange(exchange("GET", "https://example.com/", 200, T0))
        .unwrap_err();
    assert!(matches!(err, Error::Archived), "{err:?}");
    assert_eq!(blob_files(&p), 0);
}

#[test]
fn filters_history() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    allow(&mut p, TargetKind::Host, "example.com");
    let rows = [
        ("GET", "https://example.com/Search?q=1", 200),
        ("POST", "https://example.com/login", 302),
        ("GET", "https://other.test/search", 404),
        ("GET", "https://example.com/static/app.js", 500),
    ];
    for (i, (m, u, s)) in rows.iter().enumerate() {
        p.record_exchange(exchange(m, u, *s, T0 + i as i64))
            .unwrap();
    }
    let urls = |f: ExchangeFilter| -> Vec<String> {
        p.exchanges(&f)
            .unwrap()
            .into_iter()
            .map(|e| e.url)
            .collect()
    };

    assert_eq!(urls(ExchangeFilter::default()).len(), 4);
    // Oldest first.
    assert_eq!(
        urls(ExchangeFilter::default())[0],
        "https://example.com/Search?q=1"
    );
    assert_eq!(
        urls(ExchangeFilter {
            url_contains: Some("search".into()),
            ..Default::default()
        }),
        [
            "https://example.com/Search?q=1",
            "https://other.test/search"
        ]
    );
    assert_eq!(
        urls(ExchangeFilter {
            method: Some("post".into()),
            ..Default::default()
        }),
        ["https://example.com/login"]
    );
    assert_eq!(
        urls(ExchangeFilter {
            status_min: Some(400),
            ..Default::default()
        }),
        [
            "https://other.test/search",
            "https://example.com/static/app.js"
        ]
    );
    assert_eq!(
        urls(ExchangeFilter {
            in_scope: Some(false),
            ..Default::default()
        }),
        ["https://other.test/search"]
    );
    assert_eq!(
        urls(ExchangeFilter {
            started_from: Some(T0 + 1),
            started_before: Some(T0 + 3),
            ..Default::default()
        }),
        ["https://example.com/login", "https://other.test/search"]
    );
    assert_eq!(
        urls(ExchangeFilter {
            limit: Some(1),
            offset: 2,
            ..Default::default()
        }),
        ["https://other.test/search"]
    );
    // LIKE wildcards in the search text are literal.
    assert!(
        urls(ExchangeFilter {
            url_contains: Some("%".into()),
            ..Default::default()
        })
        .is_empty()
    );
}

#[test]
fn read_blob_rejects_bad_hashes() {
    let root = TempRoot::new();
    let p = new_project(&root.workspace(), Scenario::Pentest);
    let (g, upper) = ("g".repeat(64), "A".repeat(64));
    for bad in ["../project.db", "ABC", g.as_str(), upper.as_str()] {
        let err = p.read_blob(bad).unwrap_err();
        assert!(matches!(err, Error::InvalidValue { .. }), "{bad}: {err:?}");
    }
    let missing = p.read_blob(&"0".repeat(64)).unwrap_err();
    assert!(matches!(missing, Error::NotFound { .. }), "{missing:?}");
}

#[test]
fn read_blob_detects_tampering() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    let id = p
        .record_exchange(exchange("GET", "https://example.com/", 200, T0))
        .unwrap()
        .id;
    let sha = p
        .exchange(&id)
        .unwrap()
        .response_body
        .unwrap()
        .sha256
        .unwrap();
    let file = p
        .path()
        .parent()
        .unwrap()
        .join("blobs")
        .join(&sha[..2])
        .join(&sha);
    std::fs::write(&file, b"changed").unwrap();
    let err = p.read_blob(&sha).unwrap_err();
    assert!(matches!(err, Error::BlobCorrupt { .. }), "{err:?}");
}

#[test]
fn scope_snapshot_matches_live_check() {
    let root = TempRoot::new();
    let mut p = new_project(&root.workspace(), Scenario::Pentest);
    allow(&mut p, TargetKind::Domain, "example.com");
    let snap = p.scope_snapshot().unwrap();
    for url in ["https://example.com/", "https://other.test/"] {
        let t = Target::url(url).unwrap();
        assert_eq!(
            snap.check(&t, Operation::Passive, T0).unwrap(),
            p.check_scope(&t, Operation::Passive, T0).unwrap(),
            "{url}"
        );
    }
    p.archive("done").unwrap();
    let archived = p.scope_snapshot().unwrap();
    let t = Target::url("https://example.com/").unwrap();
    assert!(
        !archived
            .check(&t, Operation::Passive, T0)
            .unwrap()
            .is_allowed()
    );
}

#[test]
fn scope_snapshot_is_shareable_across_threads() {
    fn assert_send_sync<T: Send + Sync + Clone>() {}
    assert_send_sync::<tandem_project::ScopeSnapshot>();
}
